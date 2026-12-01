using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static class Detection
{
    public static bool ParentMatches(JsonObject x, string parent, Func<int, IReadOnlyList<string>>? ancestors, ISignerLookup signers)
    {
        var n = x.Int("ancestors");
        IEnumerable<string> cands = n > 1 && ancestors is not null ? ancestors(n) : [parent];
        foreach (var c in cands)
        {
            if (c.Length == 0 || !Ps.Like(c, x.Str("parent"))) continue;
            if (x.Str("parentSigner").Length > 0 && !Ps.Eq(signers.SignerOf(c), x.Str("parentSigner"))) continue;
            return true;
        }
        return false;
    }

    public static string[] ChainOf(string chain) => chain.Length == 0 ? [] : chain.Split('|');

    public static bool ChainMatches(string chain, IReadOnlyList<string> above)
    {
        var pats = ChainOf(chain);
        if (pats.Length == 0) return true;
        if (above.Count < pats.Length) return false;
        for (var i = 0; i < pats.Length; i++)
            if (above[i].Length == 0 || !Ps.Like(above[i], pats[i])) return false;
        return true;
    }

    public static string Sha256Of(string text)
    {
        var bytes = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text.Trim()));
        return Convert.ToHexString(bytes);
    }

    public static string? EncodedSha256(string commandLine)
    {
        var m = EncodedArgRx.Match(commandLine);
        return m.Success ? Sha256Of(m.Groups[1].Value) : null;
    }

    private static readonly Regex EncodedArgRx = new(@"\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+""?([A-Za-z0-9+/=]{16,})""?(?:\s|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static bool DetailMatches(string detail, string pattern, string match)
    {
        if (pattern.Length == 0) return true;
        if (Matches(detail, pattern, match)) return true;
        var hidden = SecretScrub.Text(detail);
        return hidden != detail && Matches(hidden, pattern, match);
    }

    private static bool Matches(string detail, string pattern, string match)
    {
        return match switch
        {
            "exact" => string.Equals(detail.Trim(), pattern.Trim(), StringComparison.OrdinalIgnoreCase),
            "sha256" => detail.Trim().Length > 0 && string.Equals(Sha256Of(detail), pattern.Trim(), StringComparison.OrdinalIgnoreCase),
            "encoded-sha256" => EncodedSha256(detail) is { } h && string.Equals(h, pattern.Trim(), StringComparison.OrdinalIgnoreCase),
            _ => Ps.Like(detail.Trim(), pattern.Trim()),
        };
    }

    private static readonly Regex OpenUrlRx = new(
        @"^""?(?:[a-z]:\\windows\\(?:system32|syswow64)\\)?rundll32(?:\.exe)?""?\s+url(?:\.dll)?,\s*(?:OpenURL|FileProtocolHandler)A?\s+""?https?://[^\s""]+""?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static string? BuiltInBenign(string rule, int sysmonId, string image, string detail, string eventType)
    {
        var sys32 = EdrPaths.System32;
        if (Ps.Eq(rule, "Code injected into LSASS") && Ps.Eq(image, $@"{sys32}\csrss.exe"))
            return "csrss.exe is a core Windows process that starts helper threads in LSASS during normal work";
        if (Ps.Eq(rule, "Event log cleared") && sysmonId == 1 && image.Length > 0 &&
            !Ps.Match(Ps.Leaf(image), @"^(wevtutil|powershell|pwsh|powershell_ise|cmd)\.exe$"))
            return "the words only appeared in another program's command line (for example a text search), nothing was cleared";
        if (sysmonId == 1 && rule is "FreeEDR or Sysmon tampering" or "Defender tampering" or "Shadow copy or recovery tampering" or "Credential dumping tool" or "LSASS memory dump" or "New user or admin group change")
        {
            if (IsTextSearch(image)) return "a text search (grep / ripgrep / findstr) only looked for these words; a search tool cannot change anything";
            if (IsUnixShell(image))
                return "the words only appear in a Git-bash / sh command line (for example a script or a file being edited); a real change would start sc.exe, PowerShell or another Windows tool, which FreeEDR checks on its own";
        }
        if (sysmonId is 12 or 13 or 14 && Ps.Eq(rule, "Defender exclusion added") && Ps.Eq(Ps.Leaf(image), "MsMpEng.exe") && IsOwnEngineExclusion(detail))
            return "Microsoft Defender recorded the exclusion FreeEDR Setup adds for FreeEDR's own engine only";
        if (Ps.Eq(rule, "regsvr32/rundll32 script abuse") && OpenUrlRx.IsMatch(detail.Trim()))
            return "Windows opening a web link (https://) in your browser";
        if (sysmonId is 12 or 14 && Ps.Eq(rule, "Startup entry added or changed (Run key)") &&
            (eventType.StartsWith("Delete", StringComparison.OrdinalIgnoreCase) || (eventType.Length == 0 && sysmonId == 12 && Ps.Eq(image, $@"{sys32}\runonce.exe") && !detail.Contains(" = "))))
            return "a start-up entry was removed, not added";
        return null;
    }

    public static bool IsUnixShell(string image) => image.Length > 0 && Ps.Match(Ps.Leaf(image), @"^(bash|sh|dash|zsh)\.exe$") &&
        !image.StartsWith(EdrPaths.SystemRoot + "\\", StringComparison.OrdinalIgnoreCase);

    public static bool IsOwnEngineExclusion(string detail)
    {
        var root = EdrPaths.DefaultRoot;
        var key = detail.Split(" = ")[0].Trim();
        foreach (var kind in new[] { @"\Exclusions\Processes\", @"\Exclusions\Paths\" })
        {
            var i = key.LastIndexOf(kind, StringComparison.OrdinalIgnoreCase);
            if (i < 0) continue;
            var target = key[(i + kind.Length)..];
            if (OwnProcess.IsOwnExe(target, root) is not null || Ps.Eq(target, Path.Combine(root, "setup-src"))) return true;
        }
        return false;
    }

    public static bool IsTextSearch(string image) => image.Length > 0 && Ps.Match(Ps.Leaf(image), @"^(grep|egrep|fgrep|rg|findstr|ag)\.exe$");

    public static JsonObject? RealtimeExcluded(IEnumerable<JsonObject> realtimePath, IEnumerable<JsonObject> realtime, string rule, string image, string parent,
                                               string detail, Func<int, IReadOnlyList<string>>? ancestors, ISignerLookup signers)
    {
        var critical = Catalog.NeverAllowedByWildcard.Contains(rule);
        if (!critical)
            foreach (var p in realtimePath)
                if (image.Length > 0 && PatternRules.IsSpecific(p.Str("prefix"), "image") && PatternRules.UnderFolder(image, p.Str("prefix"))) return p;
        foreach (var x in realtime)
        {
            var r = x.Str("rule");
            if (r.Length > 0 && r != "*" && r != rule) continue;
            if (critical && (r.Length == 0 || r == "*")) continue;
            if (x.Str("image").Length > 0 && !Ps.Like(image, x.Str("image"))) continue;
            if (x.Str("detail").Length > 0 && !DetailMatches(detail, x.Str("detail"), x.Str("match"))) continue;
            if (x.Str("parent").Length > 0 && !ParentMatches(x, parent, ancestors, signers)) continue;
            if (x.Str("chain").Length > 0 && (ancestors is null || !ChainMatches(x.Str("chain"), ancestors(ChainOf(x.Str("chain")).Length + 1).Skip(1).ToList()))) continue;
            if (x.Str("signer").Length > 0 && !Ps.Eq(signers.SignerOf(image), x.Str("signer"))) continue;
            var specific = (x.Str("image").Length > 0 && PatternRules.IsSpecific(x.Str("image"), "image")) ||
                           (x.Str("parent").Length > 0 && PatternRules.IsSpecific(x.Str("parent"), "parent", x.Str("parentSigner"))) ||
                           (x.Str("detail").Length > 0 && PatternRules.IsSpecificDetail(x.Str("detail"), x.Str("match"))) ||
                           (x.Str("signer").Length > 0 && !PatternRules.IsUnsafeSigner(x.Str("signer")));
            if (!specific) continue;
            return x;
        }
        return null;
    }

    public static JsonObject? SigmaExcluded(IEnumerable<JsonObject> sigma, string title, string parent, ISignerLookup signers, string image = "", string cmdLine = "")
    {
        foreach (var x in sigma)
        {
            var anyRule = x.Str("title").Length == 0 || x.Str("title") == "*";
            if (!anyRule && x.Str("title") != title) continue;
            if (x.Str("parent").Length > 0 && !ParentMatches(x, parent, null, signers)) continue;
            if (x.Str("image").Length > 0 && (image.Length == 0 || !Ps.Like(image, x.Str("image")))) continue;
            if (x.Str("detail").Length > 0 && (cmdLine.Length == 0 || !DetailMatches(cmdLine, x.Str("detail"), x.Str("match")))) continue;
            if (anyRule && !SigmaAnyRuleSpecific(x)) continue;
            return x;
        }
        return null;
    }

    public static bool SigmaAnyRuleSpecific(JsonObject x) =>
        (x.Str("parent").Length > 0 && PatternRules.IsSpecific(x.Str("parent"), "parent", x.Str("parentSigner"))) ||
        (x.Str("image").Length > 0 && PatternRules.IsSpecific(x.Str("image"), "image")) ||
        (x.Str("detail").Length > 0 && PatternRules.IsSpecificDetail(x.Str("detail"), x.Str("match")));

    public static bool DefenderExcluded(IEnumerable<JsonObject> defender, string threatId, string threatName = "") =>
        defender.Any(x => x.Str("kind") == "threat" &&
                          ((threatId.Length > 0 && x.Str("path") == threatId) ||
                           (threatId.Length == 0 && threatName.Trim().Length > 0 && Ps.Eq(x.Str("note").Trim(), threatName.Trim()))));
}

public static partial class OwnProcess
{
    public enum Verdict { NotOwn, Own, NearMiss }

    private static readonly string[] ElevatedParents = [EdrPaths.EngineExe, EdrPaths.ControlExe, EdrPaths.InstallerExe];

    public static Verdict Check(IReadOnlyDictionary<string, string> d, string root)
    {
        string F(string k) => d.TryGetValue(k, out var v) ? v ?? "" : "";
        var rootFull = SafeFull(root).TrimEnd('\\');
        var img = F("Image").Length > 0 ? F("Image") : F("SourceImage").Length > 0 ? F("SourceImage") : F("ImageLoaded");
        var cmd = F("CommandLine");
        var parent = F("ParentImage");
        var pCmd = F("ParentCommandLine");

        if (IsOwnExe(img, rootFull) is not null) return Verdict.Own;

        var parentExe = IsOwnExe(parent, rootFull);
        if (parentExe is not null)
        {
            if (ElevatedParents.Any(e => Ps.Eq(e, parentExe)) && IsElevated(F("IntegrityLevel"), F("User"))) return Verdict.Own;
            if (Ps.Eq(parentExe, EdrPaths.TrayExe) && IsTrayChild(img)) return Verdict.Own;
        }

        if (OwnNameRx().IsMatch(cmd) || OwnNameRx().IsMatch(pCmd)) return Verdict.NearMiss;
        return Verdict.NotOwn;
    }

    public static string? IsOwnExe(string path, string rootFull)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = SafeFull(path.Trim('"'));
        if (p.Length == 0) return null;
        string[] names = [EdrPaths.EngineExe, EdrPaths.ControlExe, EdrPaths.InstallerExe];
        foreach (var n in names)
            if (Ps.Eq(p, $@"{rootFull}\bin\{n}") || Ps.Eq(p, $@"{rootFull}\setup-src\bin\{n}")) return n;
        if (Ps.Eq(p, $@"{rootFull}\bin\tray\{EdrPaths.TrayExe}")) return EdrPaths.TrayExe;
        return null;
    }

    public static bool IsElevated(string integrity, string user)
    {
        if (integrity.Length > 0) return integrity is "High" or "System";
        return SystemUserRx().IsMatch(user);
    }

    public static bool IsTrayChild(string image)
    {
        if (string.IsNullOrWhiteSpace(image)) return false;
        var leaf = Ps.Leaf(image).ToLowerInvariant();
        var sys = EdrPaths.SystemRoot;
        return leaf switch
        {
            "explorer.exe" => Ps.Eq(image, $@"{sys}\explorer.exe"),
            "notepad.exe" => image.StartsWith(sys + "\\", StringComparison.OrdinalIgnoreCase) || image.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase),
            "winget.exe" => image.Contains(@"\Microsoft.DesktopAppInstaller_", StringComparison.OrdinalIgnoreCase),
            "mpcmdrun.exe" => image.Contains(@"\Windows Defender\", StringComparison.OrdinalIgnoreCase),
            "cmd.exe" or "conhost.exe" => image.StartsWith(sys + "\\", StringComparison.OrdinalIgnoreCase),
            "windowsterminal.exe" or "wt.exe" => image.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    private static string SafeFull(string p)
    {
        try { return Path.IsPathRooted(p) ? Path.GetFullPath(p) : ""; }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { return ""; }
    }

    [GeneratedRegex(@"FreeEDR-(Engine|Control|Installer|Tray)\.exe|EDR-(Engine|Scan|Tray|Control)\.ps1", RegexOptions.IgnoreCase)]
    private static partial Regex OwnNameRx();

    [GeneratedRegex(@"^(NT AUTHORITY|AUTORITE NT)\\(SYSTEM|SYST.ME)$|\\SYSTEM$|^SYSTEM$", RegexOptions.IgnoreCase)]
    private static partial Regex SystemUserRx();
}
