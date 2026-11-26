namespace Edr.Core;

public static class WinEventLogs
{
    public static readonly string[] TurnOn = ["Microsoft-Windows-TaskScheduler/Operational"];

    public static bool? ParseEnabled(string wevtutilOutput)
    {
        foreach (var line in wevtutilOutput.Split('\n'))
        {
            var t = line.Trim();
            if (!t.StartsWith("enabled:", StringComparison.OrdinalIgnoreCase)) continue;
            var v = t["enabled:".Length..].Trim();
            return Ps.Eq(v, "true") ? true : Ps.Eq(v, "false") ? false : null;
        }
        return null;
    }

    private static string Wevtutil => Path.Combine(EdrPaths.System32, "wevtutil.exe");

    public static bool? IsEnabled(string channel)
    {
        var (exit, output) = Tools.RunCapture(Wevtutil, ["gl", channel], EdrPaths.System32, 30);
        return exit == 0 ? ParseEnabled(output) : null;
    }

    public static bool SetEnabled(string channel, bool on) =>
        Tools.RunCapture(Wevtutil, ["sl", channel, on ? "/e:true" : "/e:false"], EdrPaths.System32, 30).Exit == 0 && IsEnabled(channel) == on;
}
