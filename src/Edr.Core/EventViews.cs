using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed record ViewAccount(string Sid, bool Admin, IReadOnlyCollection<string> Names);

public sealed class EventViews(EdrPaths paths, long rotateBytes = EventViews.RotateBytes)
{
    public const long RotateBytes = 20L * 1024 * 1024;
    public const int ArchivesKept = 1;

    private static readonly string[] SharedBlades = ["system", "defender", "exposure", "network", "patch", "cve"];

    private volatile IReadOnlyList<ViewAccount> _accounts = [];
    private long _failures;

    public IReadOnlyList<ViewAccount> Accounts => _accounts;
    public long Failures => Interlocked.Read(ref _failures);
    public string LastError { get; private set; } = "";

    private readonly Dictionary<string, AppendFile> _files = new(StringComparer.OrdinalIgnoreCase);
    private bool _holdOpen;

    public bool HoldOpen
    {
        get => _holdOpen;
        set
        {
            _holdOpen = value;
            foreach (var f in _files.Values) { f.HoldOpen = value; if (!value) f.Close(); }
        }
    }

    public void SetAccounts(IReadOnlyList<ViewAccount> accounts) => _accounts = accounts;

    public static bool Visible(JsonObject e, ViewAccount a)
    {
        if (a.Admin) return true;
        var owner = e.Str("owner");
        if (owner.Length > 0) return Ps.Eq(owner, a.Sid);
        var blade = e.Str("blade");
        if (Ps.Eq(blade, "wail2ban")) return !Ps.Eq(e.Str("kind"), "login") || IsUser(e.Str("user"), a);
        if (SharedBlades.Any(b => Ps.Eq(b, blade))) return true;
        return IsUser(e.Str("user"), a);
    }

    public static bool IsUser(string user, ViewAccount a)
    {
        var u = user.Trim();
        if (u.Length == 0) return false;
        if (Ps.Eq(u, a.Sid)) return true;
        return a.Names.Any(n => Ps.Eq(n, u));
    }

    public static bool VisibleCve(JsonObject v, ViewAccount a) => a.Admin || v.Str("owner").Length == 0 || Ps.Eq(v.Str("owner"), a.Sid);

    public void Append(JsonObject e, string line)
    {
        byte[]? bytes = null;
        var accounts = _accounts;
        foreach (var a in accounts)
        {
            if (!Visible(e, a)) continue;
            var file = paths.ViewEventsFile(a.Sid);
            try
            {
                if (!Directory.Exists(Path.GetDirectoryName(file))) continue;
                var f = FileFor(file);
                Rotate(f);
                bytes ??= JsonFile.Utf8NoBom.GetBytes(line + '\n');
                if (!f.Write(bytes)) Failed($"{a.Sid}: the view is not writable ({f.LastError})");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Failed($"{a.Sid}: {ex.Message}"); }
        }
        if (_files.Count > accounts.Count + 8)
            foreach (var stale in _files.Keys.Where(k => !accounts.Any(a => Ps.Eq(paths.ViewEventsFile(a.Sid), k))).ToList())
            {
                _files[stale].Dispose();
                _files.Remove(stale);
            }
    }

    private AppendFile FileFor(string file)
    {
        if (!_files.TryGetValue(file, out var f)) _files[file] = f = new AppendFile(file, withDelete: true) { HoldOpen = _holdOpen };
        return f;
    }

    public void WriteCve(JsonObject cve)
    {
        foreach (var a in _accounts)
        {
            var dir = paths.ViewDir(a.Sid);
            if (!Directory.Exists(dir)) continue;
            var items = new JsonArray((cve["items"] as JsonArray ?? []).OfType<JsonObject>().Where(v => VisibleCve(v, a)).Select(v => (JsonNode)v.DeepClone()).ToArray());
            var copy = new JsonObject { ["scanned"] = cve["scanned"]?.DeepClone(), ["items"] = items };
            try { JsonFile.WriteAtomic(paths.ViewCveFile(a.Sid), copy); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Failed($"{a.Sid}: {ex.Message}"); }
        }
    }

    private void Rotate(AppendFile f)
    {
        if (f.Length() <= rotateBytes) return;
        var dir = Path.GetDirectoryName(f.Path)!;
        if (!f.Rotate(Path.Combine(dir, $"events-{DateTime.Now:yyyyMMdd-HHmmss}.jsonl"))) { Failed(f.LastError); return; }
        var archives = new DirectoryInfo(dir).GetFiles("events-*.jsonl").OrderBy(x => x.LastWriteTimeUtc).ToList();
        foreach (var old in archives.Take(Math.Max(0, archives.Count - ArchivesKept))) JsonFile.TryDelete(old.FullName);
    }

    private void Failed(string why)
    {
        LastError = why;
        Interlocked.Increment(ref _failures);
    }
}
