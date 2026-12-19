using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed record EnforcePlan(string Part, int Pid, string Image, bool Kill, bool Quarantine, string BlockIp, string Why);

public static class Enforcement
{
    public const int MaxPerMinute = 5;

    private static readonly HashSet<string> Core = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe",
        "explorer.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe", "spoolsv.exe", "msmpeng.exe", "nissrv.exe",
        "securityhealthservice.exe", "mssense.exe", "sysmon64.exe", "sysmon.exe", "audiodg.exe", "conhost.exe", "runtimebroker.exe", "searchindexer.exe",
        "startmenuexperiencehost.exe", "shellexperiencehost.exe", "logonui.exe", "userinit.exe", "wudfhost.exe", "dllhost.exe", "memory compression",
    };

    public static bool IsCoreWindows(string image) =>
        image.Length == 0 || Core.Contains(Ps.Leaf(image)) || Ps.Leaf(image).StartsWith("FreeEDR", StringComparison.OrdinalIgnoreCase);

    public static bool UnderWindows(string image) => image.StartsWith(EdrPaths.SystemRoot + "\\", StringComparison.OrdinalIgnoreCase);

    public static bool SignedByMicrosoft(string image, Func<string, string?> signerOf) =>
        Path.IsPathRooted(image) && signerOf(image) is { } s && s.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);

    public static string? NeverStop(string image, string freeEdrRoot, Func<string, string?> signerOf)
    {
        if (IsCoreWindows(image)) return "it is a core part of Windows (or FreeEDR itself); ending it could freeze or restart the PC";
        if (freeEdrRoot.Length > 0 && image.StartsWith(freeEdrRoot.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) return "it is part of FreeEDR";
        if (UnderWindows(image) && !Verdicts.IsLolbin(image) && SignedByMicrosoft(image, signerOf)) return "it is a signed part of Windows";
        return null;
    }

    public static bool MayQuarantine(string image, string freeEdrRoot, Func<string, string?> signerOf) =>
        image.Length > 0 && Path.IsPathRooted(image) && !UnderWindows(image) && !Verdicts.IsLolbin(image) && !IsCoreWindows(image) &&
        !(freeEdrRoot.Length > 0 && image.StartsWith(freeEdrRoot.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) &&
        !image.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) && !SignedByMicrosoft(image, signerOf);

    public static EnforcePlan? Plan(Rec e, EdrConfig cfg, string freeEdrRoot, Func<string, string?> signerOf, Func<Rec, string, string, bool>? calm = null)
    {
        var part = EnforceConfig.PartOfBlade(e.S("blade"));
        if (part.Length == 0 || !cfg.Enforce.On(part)) return null;
        if (e.T("allowedBehaviour") && Ps.Eq(e.S("blade"), "realtime")) return null;
        var pinned = Ps.Match(e.S("title"), Catalog.ConfirmPattern);
        if (pinned) return null;
        var (verdict, _) = Verdicts.Of(e, 1, false, signerOf, calm);
        if (verdict != Verdicts.NeedsYou) return null;
        if (part == "network")
        {
            var ip = e.S("destIp");
            return ip.Length > 0 && Ps.Eq(e.S("kind"), "bad-ip") && Lookups.IsPublicIp(ip)
                ? new EnforcePlan(part, 0, "", false, false, ip, $"Blocked {ip} for every program (on the threat list \"{e.S("list")}\")")
                : null;
        }
        var image = e.S("process");
        var pid = int.TryParse(e.S("pid"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) && p > 4 ? p : 0;
        var never = NeverStop(image, freeEdrRoot, signerOf);
        var kill = pid > 0 && never is null;
        var quarantine = never is null && MayQuarantine(image, freeEdrRoot, signerOf) && File.Exists(image);
        if (!kill && !quarantine) return null;
        return new EnforcePlan(part, kill ? pid : 0, image, kill, quarantine, "",
            kill && quarantine ? $"Ended {Ps.Leaf(image)} and locked its file away" : kill ? $"Ended this run of {Ps.Leaf(image)}" : $"Locked {Ps.Leaf(image)} away");
    }

    public sealed class RateGuard(int max = MaxPerMinute)
    {
        private readonly Queue<DateTime> _recent = new();

        public bool Allow(DateTime now)
        {
            while (_recent.Count > 0 && now - _recent.Peek() > TimeSpan.FromMinutes(1)) _recent.Dequeue();
            if (_recent.Count >= max) return false;
            _recent.Enqueue(now);
            return true;
        }
    }

    public static JsonObject Quarantine(string quarantineDir, string file, Rec alert, bool lockDown = true)
    {
        Directory.CreateDirectory(quarantineDir);
        var id = Guid.NewGuid().ToString("N");
        string hash;
        using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read)) hash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        var target = Path.Combine(quarantineDir, id + ".quarantine");
        File.Move(file, target);
        if (lockDown)
        {
            try { Native.AdminOnly.File(target); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { }
        }
        var meta = new JsonObject
        {
            ["id"] = id, ["path"] = file, ["sha256"] = hash, ["time"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture),
            ["alertId"] = alert.S("id"), ["title"] = alert.S("title"), ["blade"] = alert.S("blade"),
        };
        JsonFile.WriteAtomic(Path.Combine(quarantineDir, id + ".json"), meta);
        return meta;
    }

    public static bool IsQuarantineId(string id) => id.Length == 32 && id.All(Uri.IsHexDigit);

    public static (bool Ok, string Message, JsonObject? Meta) Restore(string quarantineDir, string id)
    {
        if (!IsQuarantineId(id)) return (false, "unknown quarantine item", null);
        var metaFile = Path.Combine(quarantineDir, id + ".json");
        var data = Path.Combine(quarantineDir, id + ".quarantine");
        if (JsonFile.ReadObject(metaFile) is not { } meta || !File.Exists(data)) return (false, "the quarantined file is gone", null);
        var path = meta.Str("path");
        if (!Path.IsPathRooted(path)) return (false, "the original location is not valid", meta);
        if (File.Exists(path)) return (false, $"a file already exists at {path}; move it away first", meta);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.Move(data, path);
        try
        {
            var inherit = new System.Security.AccessControl.FileSecurity();
            inherit.SetAccessRuleProtection(false, false);
            new FileInfo(path).SetAccessControl(inherit);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { }
        JsonFile.TryDelete(metaFile);
        return (true, $"{path} is back", meta);
    }

    public static List<JsonObject> List(string quarantineDir)
    {
        if (!Directory.Exists(quarantineDir)) return [];
        return Directory.GetFiles(quarantineDir, "*.json").Select(JsonFile.ReadObject).OfType<JsonObject>().Where(m => IsQuarantineId(m.Str("id"))).ToList();
    }
}
