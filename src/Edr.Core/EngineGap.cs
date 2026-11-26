using System.Globalization;
using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed record GapVerdict(string Severity, string Title, string Detail);

public static class EngineGap
{
    public const string PlannedName = "planned-stop.json";
    public static readonly TimeSpan PlanValid = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan Tolerated = TimeSpan.FromMinutes(3);

    public static string PlannedFile(EdrPaths p) => Path.Combine(p.DataDir, PlannedName);

    public static void Plan(EdrPaths p, string by, string reason)
    {
        try
        {
            Directory.CreateDirectory(p.DataDir);
            var o = new JsonObject { ["by"] = by, ["reason"] = reason, ["at"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture) };
            Native.AdminOnly.WriteAllBytes(PlannedFile(p), JsonFile.Utf8NoBom.GetBytes(JsonFile.ToText(o)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    public static GapVerdict? Assess(DateTime? lastAlive, string lastStop, DateTime boot, DateTime now, JsonObject? planned)
    {
        if (lastAlive is not { } alive || alive > now) return null;
        var when = $"{alive:yyyy-MM-dd HH:mm}";
        if (planned is not null && Ps.ToDate(planned.Str("at")) is { } at && at >= alive - PlanValid && at <= now) return null;
        var rebooted = boot > alive;
        if (rebooted)
        {
            if (lastStop == "shutdown") return null;
            if (lastStop == "stop")
                return new("High", "FreeEDR's engine was stopped before the PC restarted",
                           $"The FreeEDR service was stopped at about {when}, not by FreeEDR's dashboard or Setup, and the PC was restarted at {boot:yyyy-MM-dd HH:mm}. Nothing was detected in between. If you did not stop it, someone may have switched FreeEDR off on purpose.");
            return boot - alive > TimeSpan.FromMinutes(10)
                ? new("Medium", "FreeEDR's engine stopped unexpectedly",
                      $"The FreeEDR engine stopped reporting at about {when}, well before the PC was restarted at {boot:yyyy-MM-dd HH:mm} (a crash, a power cut or a forced stop). Nothing was detected in between.")
                : null;
        }
        var gap = now - alive;
        if (gap <= Tolerated) return null;
        var length = gap.TotalHours >= 1 ? $"{gap.TotalHours:0.#} hours" : $"{Math.Max(1, (int)gap.TotalMinutes)} minutes";
        return lastStop == "stop"
            ? new("High", "FreeEDR's engine was stopped",
                  $"The FreeEDR service was stopped from {when} to {now:yyyy-MM-dd HH:mm} ({length}), not by FreeEDR's dashboard or Setup. Nothing was detected while it was stopped. If you did not stop it, someone may have switched FreeEDR off on purpose.")
            : new("Medium", "FreeEDR's engine stopped unexpectedly",
                  $"The FreeEDR engine stopped reporting from {when} to {now:yyyy-MM-dd HH:mm} ({length}) and Windows started it again. Nothing was detected in between.");
    }
}
