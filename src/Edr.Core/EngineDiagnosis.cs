using Edr.Core.Native;

namespace Edr.Core;

public sealed record EngineProblem(string Kind, string Title, string Text, bool CanRestart);

public static class EngineDiagnosis
{
    public const string Quarantined = "quarantined";
    public const string FileMissing = "file-missing";
    public const string ServiceMissing = "service-missing";
    public const string Stopped = "stopped";

    public static EngineProblem Explain(bool fileExists, bool serviceExists, string? defenderThreat) =>
        defenderThreat is { Length: > 0 } threat && (!fileExists || !serviceExists)
            ? new(Quarantined, "Microsoft Defender removed FreeEDR's engine by mistake",
                $"Defender took FreeEDR's engine for \"{threat}\" (a guess by its machine-learning model) and removed it. Nothing is detected until it is back. Fix: run FreeEDR Setup again. It puts the engine back and tells Defender to leave it alone. Or restore it in Windows Security > Protection history.",
                false)
            : !fileExists
                ? new(FileMissing, "FreeEDR's engine file is missing",
                    "The engine program is gone from FreeEDR's folder, so nothing is detected. Fix: run FreeEDR Setup again (it repairs the install).", false)
                : !serviceExists
                    ? new(ServiceMissing, "FreeEDR's engine service is missing",
                        "Windows no longer knows FreeEDR's engine service, so it cannot start. Fix: run FreeEDR Setup again (it repairs the install).", false)
                    : new(Stopped, "The FreeEDR engine is not responding",
                        "Nothing is detected until it runs again. Press \"Restart engine\" (Windows asks for administrator approval); Windows also restarts it by itself after a failure.", true);

    public static EngineProblem Diagnose(EdrPaths paths)
    {
        var file = File.Exists(paths.EnginePath);
        var service = Services.Exists(EdrPaths.ServiceName);
        string? threat = null;
        if (!file || !service) threat = DefenderThreatOn(paths.EnginePath);
        return Explain(file, service, threat);
    }

    public static string? DefenderThreatOn(string enginePath)
    {
        try
        {
            foreach (var r in EventSubscription.Query("Microsoft-Windows-Windows Defender/Operational", "(EventID=1116 or EventID=1117)", TimeSpan.FromDays(60)).AsEnumerable().Reverse())
                if (r["Path"].Contains(enginePath, StringComparison.OrdinalIgnoreCase) || r["Path"].Contains(Path.GetFileName(enginePath), StringComparison.OrdinalIgnoreCase))
                    return r["Threat Name"].Length > 0 ? r["Threat Name"] : "malware";
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException) { return null; }
        return null;
    }
}
