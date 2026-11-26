using System.Text.Json.Nodes;
using Edr.Core;

namespace Edr.Engine;

internal sealed class ClipboardReports(Context ctx)
{
    public const int PerHour = 30;
    private readonly Dictionary<string, Queue<DateTime>> _recent = new(StringComparer.OrdinalIgnoreCase);
    private long _written, _limited;

    public PipeServer.Outcome Report(JsonObject cmd)
    {
        if (!PatternRules.IsValidOp(cmd)) return new(false, "refused: not a valid clipboard report", false);
        var user = cmd.Str("user");
        if (user.Length == 0 || user == "unknown") return new(false, "refused: the caller could not be identified", false);
        if (ctx.State.IsPaused("realtime")) return new(true, "Running programs is paused: not recorded", false);
        var rule = cmd.Str("rule");
        var app = cmd.Str("app");
        if (Allowed(ctx.Excl["realtime"], rule, app)) return new(true, "allowed", false);
        var q = _recent.TryGetValue(user, out var r) ? r : _recent[user] = new Queue<DateTime>();
        while (q.Count > 0 && DateTime.Now - q.Peek() > TimeSpan.FromHours(1)) q.Dequeue();
        if (q.Count >= PerHour)
        {
            _limited++;
            return new(false, $"refused: more than {PerHour} clipboard findings in an hour", true);
        }
        q.Enqueue(DateTime.Now);
        if (_recent.Count > 1000) _recent.Clear();
        var excerpt = ModelBuilder.Short(SecretScrub.Text(cmd.Str("excerpt")), 2 * ClipboardRules.ExcerptLength);
        var fg = cmd.Str("foreground");
        var by = app.Length > 0 ? app : "a program FreeEDR could not identify";
        var detail = $"Copied text: {excerpt}\nPut on the clipboard by: {by}" + (fg.Length > 0 && !Ps.Eq(fg, app) ? $"\nWindow in front at the time: {fg}" : "") +
                     $"\nAccount: {user}. FreeEDR did not change or clear the clipboard.";
        ctx.Event("clipboard", ClipboardRules.Severity[rule], rule, app, detail, new()
        {
            ["kind"] = "clipboard", ["rule"] = rule, ["user"] = user, ["excerpt"] = excerpt, ["foreground"] = fg,
        });
        _written++;
        return new(true, "recorded", false);
    }

    internal static bool Allowed(IEnumerable<JsonObject> realtimeAllows, string rule, string app) =>
        app.Length > 0 && realtimeAllows.Any(x => x.Str("rule") == rule && x.Str("image").Length > 0 && Ps.Like(app, x.Str("image")));

    public JsonObject Status() => new() { ["written"] = _written, ["limited"] = _limited };
}
