using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static partial class PatternRules
{
    public static readonly string[] PauseBlades = ["edr", "realtime", "malware", "sigma", "cve", "wail2ban"];
    public static readonly string[] BatchActions = ["unban", "exclude", "unexclude", "block", "unblock", "restore"];
    public static readonly string[] AdminActions = ["pause", "resume", "scan-now", "unban", "exclude", "unexclude", "block", "unblock", "batch", "restart-engine", "set-config", "restore-defaults", "update-tool", "forensics", "close-door", "open-door", "limit-rdp", "restore", UpdateStage.Action];
    public static readonly string[] InboxActions = ["resume", "scan-now"];
    public static readonly string[] UserPipeActions = ["clipboard"];
    public static readonly string[] NoteSeverities = ["Info", "Medium", "High"];
    public static readonly string[] NoteKinds = ["status", "health", "tool-update"];
    public static readonly string[] ToolNames = ["Hayabusa", "YARA", "OSV-Scanner", "Velociraptor"];
    public const int MaxBatch = 100;
    public const int MinTrustV4Bits = 8;
    public const int MinTrustV6Bits = 16;
    public const int MaxPayload = 65_536;

    public static bool IsUnsafeSigner(string? s) => Catalog.UnsafeSigners.Any(u => Ps.Eq(u, s));

    public static bool IsSpecific(string? pattern, string kind, string? signer = null)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return false;
        var pat = pattern.Trim();
        if (pat.Length > 2048) return false;
        var k = kind.ToLowerInvariant();
        if (k == "threat") return DigitsRx().IsMatch(pat);

        var stripped = StripRx().Replace(Literal(pat), "");
        var safeSigner = !string.IsNullOrEmpty(signer) && !IsUnsafeSigner(signer);
        if (stripped.Length == 0) return k == "parent" && safeSigner;

        switch (k)
        {
            case "detail":
                return stripped.Length >= 3;
            case "cfa" or "defender-cfa":
            {
                if (pat.Contains('*') || pat.Contains('?')) return false;
                var ex = Environment.ExpandEnvironmentVariables(pat);
                return IsRooted(ex) && !IsDriveRoot(ex) && Segments(ex).Any();
            }
            case "asr" or "defender-asr" or "defender":
            {
                var ex = Environment.ExpandEnvironmentVariables(pat);
                if (!IsRooted(ex) || IsDriveRoot(ex)) return false;
                return NamedSegments(ex).Any(s => StemLiteral(s).Length >= 2);
            }
            case "image" or "parent":
            {
                if (k == "parent" && safeSigner) return true;
                foreach (var s in pat.Split('\\', '/'))
                    if (ExeSegmentRx().IsMatch(s)) return true;
                var ex = Environment.ExpandEnvironmentVariables(pat);
                if (IsRooted(ex))
                {
                    if (IsDriveRoot(ex)) return false;
                    return NamedSegments(ex).Any(s => StemLiteral(s).Length >= 3);
                }
                return false;
            }
            default:
                return stripped.Length >= 3;
        }
    }

    public static readonly string[] DetailMatchModes = ["", "exact", "sha256", "encoded-sha256"];

    public static bool IsSpecificDetail(string? detail, string? match) =>
        match is "sha256" or "encoded-sha256" ? Sha256Rx().IsMatch(detail?.Trim() ?? "") : DetailMatchModes.Contains(match ?? "") && IsSpecific(detail, "detail");

    internal static string Literal(string pattern)
    {
        var sb = new System.Text.StringBuilder(pattern.Length);
        for (var i = 0; i < pattern.Length; i++)
        {
            var c = pattern[i];
            if (c == '`' && i + 1 < pattern.Length) { sb.Append(pattern[++i]); continue; }
            if (c is '*' or '?') continue;
            if (c == '[' && pattern.IndexOf(']', i + 1) is var end and > 0) { i = end; continue; }
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static string StemLiteral(string segment)
    {
        var dot = segment.LastIndexOf('.');
        var stem = dot > 0 ? segment[..dot] : dot == 0 ? "" : segment;
        return Literal(stem).Replace(".", "").Trim();
    }

    public static readonly string[] GenericFolders =
    [
        "Users", "Windows", "System32", "SysWOW64", "SysNative", "Program Files", "Program Files (x86)", "ProgramData",
        "AppData", "Local", "LocalLow", "Roaming", "Temp", "Tmp", "Downloads", "Desktop", "Documents", "Public", "Default", "WindowsApps",
    ];

    private static IEnumerable<string> NamedSegments(string p)
    {
        var segs = Segments(p).ToArray();
        for (var i = 0; i < segs.Length; i++)
        {
            var lit = Literal(segs[i]).Trim();
            if (GenericFolders.Any(g => Ps.Eq(g, lit))) continue;
            if (i == 1 && Ps.Eq(Literal(segs[0]).Trim(), "Users")) continue;
            yield return segs[i];
        }
    }

    public static bool UnderFolder(string path, string folder)
    {
        if (folder.Length == 0 || !path.StartsWith(folder, StringComparison.OrdinalIgnoreCase)) return false;
        return folder[^1] is '\\' or '/' || path.Length > folder.Length && path[folder.Length] is '\\' or '/';
    }

    private static bool IsRooted(string p) => RootedRx().IsMatch(p) || UncRx().IsMatch(p);
    private static bool IsDriveRoot(string p) => DriveRx().IsMatch(p.TrimEnd('\\', '/', '*', '?'));
    private static IEnumerable<string> Segments(string p) => p.Split('\\', '/').Where(s => s.Length > 0 && !DriveRx().IsMatch(s));

    public static bool IsValidOp(JsonObject? op)
    {
        if (op is null) return false;
        var action = op.Str("action");
        string F(string n) => op.Str(n);
        switch (action)
        {
            case "exclude":
                switch (F("blade"))
                {
                    case "realtime":
                        if (F("image").Length == 0 && F("parent").Length == 0 && F("signer").Length == 0 && F("detail").Length == 0) return false;
                        if (!DetailMatchModes.Contains(F("match"))) return false;
                        if (F("match").Length > 0 && F("detail").Length == 0) return false;
                        if (F("image").Length > 0 && !IsSpecific(F("image"), "image")) return false;
                        if (F("parent").Length > 0 && !IsSpecific(F("parent"), "parent", F("parentSigner"))) return false;
                        if (F("detail").Length > 0 && !IsSpecificDetail(F("detail"), F("match"))) return false;
                        if (F("signer").Length > 0 && IsUnsafeSigner(F("signer")) && F("image").Length == 0) return false;
                        if (F("parentSigner").Length > 0 && IsUnsafeSigner(F("parentSigner")) && !IsSpecific(F("parent"), "parent")) return false;
                        if (F("chain").Length > 0 && !IsValidChain(F("chain"), F("parent"))) return false;
                        return true;
                    case "sigma":
                        if (F("title").Length == 0 && F("parent").Length == 0 && F("image").Length == 0 && F("detail").Length == 0) return false;
                        if (!DetailMatchModes.Contains(F("match")) || (F("match").Length > 0 && F("detail").Length == 0)) return false;
                        if (F("parent").Length > 0 && !IsSpecific(F("parent"), "parent", F("parentSigner"))) return false;
                        if (F("image").Length > 0 && !IsSpecific(F("image"), "image")) return false;
                        if (F("detail").Length > 0 && !IsSpecificDetail(F("detail"), F("match"))) return false;
                        if (F("parentSigner").Length > 0 && IsUnsafeSigner(F("parentSigner")) && !IsSpecific(F("parent"), "parent")) return false;
                        var anyRule = F("title").Length == 0 || F("title") == "*";
                        return !anyRule || F("parent").Length > 0 || F("image").Length > 0 || F("detail").Length > 0;
                    case "defender":
                    {
                        var path = F("path");
                        if (path.Length == 0) return false;
                        var k = F("kind").Length > 0 ? F("kind") : "asr";
                        return k switch { "threat" => DigitsRx().IsMatch(path), "cfa" => IsSpecific(path, "cfa"), "asr" => IsSpecific(path, "asr"), _ => false };
                    }
                    case "ioc": return Sha256Rx().IsMatch(F("sha256"));
                    case "yara": return F("image").Length > 0 && IsSpecific(F("image"), "image");
                    case "cve": return F("cve").Length is > 0 and < 128 && F("package").Length is > 0 and < 256;
                    case "wail2ban": return Ip.IsValidCidr(F("cidr")) && Ip.PrefixBits(F("cidr")) >= (Ip.Normalize(F("cidr").Split('/')[0])?.Contains(':') == true ? MinTrustV6Bits : MinTrustV4Bits);
                    case "network":
                        if (F("cidr").Length > 0 == F("domain").Length > 0) return false;
                        if (F("cidr").Length > 0) return Ip.IsValidCidr(F("cidr")) && NetFeeds.NormalizeCidr(F("cidr")) is not null;
                        return NetFeeds.NormalizeDomain(F("domain")) == F("domain").Trim().ToLowerInvariant();
                    default: return false;
                }
            case "pause": return PauseBlades.Contains(F("blade")) && op.Int("minutes") is >= 0 and <= 525_600;
            case "resume": return PauseBlades.Contains(F("blade"));
            case "scan-now" or "restart-engine" or "restore-defaults": return true;
            case "unban": return Ip.NormalizeBanTarget(F("ip")) is not null;
            case "unexclude" or "unblock": return IdRx().IsMatch(F("id"));
            case "block":
                return F("blade") switch
                {
                    "realtime" or "ioc" or "yara" => F("image").Length > 0 && Path.IsPathRooted(F("image")) && IsSpecific(F("image"), "image"),
                    "sigma" => F("title").Length is > 0 and < 512,
                    "wail2ban" => Ip.NormalizeBanTarget(F("ip")) is not null,
                    _ => false,
                };
            case "close-door" or "open-door": return Doors.IsClosable(op.Int("port")) && op.All(kv => kv.Key is "action" or "port" or "user");
            case "limit-rdp":
                return op.All(kv => kv.Key is "action" or "keep" or "user") &&
                       (op["keep"] is null || (op["keep"] is System.Text.Json.Nodes.JsonArray keep && keep.Count <= RdpScope.MaxKeep && keep.All(k => RdpScope.IsValidKeep(Ps.Str(k)))));
            case "restore":
                return (Enforcement.IsQuarantineId(F("id")) ^ (F("ip").Length > 0 && Ip.NormalizeBanTarget(F("ip")) is not null))
                       && op.All(kv => kv.Key is "action" or "id" or "ip" or "user");
            case "set-config": return op["config"] is JsonObject;
            case "update-tool": return ToolNames.Contains(F("name"));
            case "forensics": return op.All(kv => kv.Key is "action" or "user");
            case UpdateStage.Action: return UpdateStage.IsValid(op);
            case "clipboard":
                return ClipboardRules.IsRule(F("rule")) && F("excerpt").Length <= 2 * ClipboardRules.ExcerptLength && F("app").Length <= 260 && F("foreground").Length <= 260
                       && op.All(kv => kv.Key is "action" or "rule" or "excerpt" or "app" or "foreground" or "user");
            case "note":
                return F("blade") == "system" && NoteSeverities.Contains(F("severity")) && F("title").Length is > 0 and <= 200
                       && F("process").Length <= 260 && F("detail").Length <= 4000 && NoteKinds.Contains(F("kind"))
                       && F("tool").Length <= 64 && op.All(kv => kv.Key is "action" or "blade" or "severity" or "title" or "process" or "detail" or "kind" or "tool" or "ok" or "user");
            default: return false;
        }
    }

    public const int MaxChain = 6;

    public static bool IsValidChain(string chain, string parent)
    {
        if (parent.Length == 0 || chain.Length > 4096) return false;
        var parts = chain.Split('|');
        return parts.Length is > 0 and <= MaxChain && parts.All(p => p.Length > 0 && IsSpecific(p, "parent"));
    }

    public static bool IsValidCommand(JsonObject? cmd, out string reason)
    {
        reason = "";
        if (cmd is null || cmd.Str("action").Length == 0) { reason = "no action"; return false; }
        var action = cmd.Str("action");
        if (!AdminActions.Contains(action)) { reason = $"unknown action '{action}'"; return false; }
        if (action == "batch")
        {
            if (cmd["ops"] is not JsonArray ops || ops.Count == 0 || ops.Count > MaxBatch) { reason = "batch needs 1-100 ops"; return false; }
            foreach (var o in ops)
            {
                if (o is not JsonObject op || !BatchActions.Contains(op.Str("action")) || !IsValidOp(op)) { reason = $"invalid batch op {o?.ToJsonString()}"; return false; }
            }
            return true;
        }
        if (!IsValidOp(cmd)) { reason = $"invalid {action} request"; return false; }
        return true;
    }

    public static string VersionlessPattern(string path) =>
        string.Join('\\', path.Split('\\').Select(p => VersionSegRx().IsMatch(p) || HexSegRx().IsMatch(p) || p.StartsWith("app-", StringComparison.OrdinalIgnoreCase) && p.Length > 4 && char.IsDigit(p[4]) ? "*"
            : MsixSegRx().Match(p) is { Success: true } m ? $"{string.Join("*", NameVersionRx().Split(m.Groups[1].Value).Select(EscapeWildcards))}_*_{m.Groups[3].Value}_{EscapeWildcards(m.Groups[4].Value)}_{m.Groups[5].Value}"
            : EscapeWildcards(p)));

    public static string EscapeWildcards(string s)
    {
        var sb = new System.Text.StringBuilder(s.Length + 4);
        foreach (var c in s)
        {
            if (c is '*' or '?' or '[' or ']' or '`') sb.Append('`');
            sb.Append(c);
        }
        return sb.ToString();
    }

    public static string UnescapeWildcards(string s) => UnescapeRx().Replace(s, "$1");

    public static bool HasWildcards(string s) => WildcardRx().IsMatch(s);

    [GeneratedRegex(@"^\d+$")] private static partial Regex DigitsRx();
    [GeneratedRegex(@"[\*\?\\/\s\.]")] private static partial Regex StripRx();
    [GeneratedRegex(@"^[^\*\?/\\:\[\]`]{3,}.*\.exe$", RegexOptions.IgnoreCase)] private static partial Regex ExeSegmentRx();
    [GeneratedRegex(@"^[a-zA-Z]:[\\/]")] private static partial Regex RootedRx();
    [GeneratedRegex(@"^\\\\[^\\]+[\\/][^\\]+")] private static partial Regex UncRx();
    [GeneratedRegex(@"^[a-zA-Z]:$")] private static partial Regex DriveRx();
    [GeneratedRegex(@"^[0-9a-fA-F]{64}$")] private static partial Regex Sha256Rx();
    [GeneratedRegex(@"^[A-Za-z0-9\-]{1,64}$")] private static partial Regex IdRx();
    [GeneratedRegex(@"^v?\d+(\.\d+)+$")] private static partial Regex VersionSegRx();
    [GeneratedRegex(@"^[0-9a-fA-F]{8,}$")] private static partial Regex HexSegRx();
    [GeneratedRegex(@"^([A-Za-z0-9][A-Za-z0-9.\-]*)_(\d+(?:\.\d+){1,3})_(x64|x86|arm64|arm|neutral)_([A-Za-z0-9\-~]*)_([a-z0-9]{13})$", RegexOptions.IgnoreCase)] private static partial Regex MsixSegRx();
    [GeneratedRegex(@"v?\d+(?:[.\-]\d+)+", RegexOptions.IgnoreCase)] private static partial Regex NameVersionRx();
    [GeneratedRegex(@"`(.)")] private static partial Regex UnescapeRx();
    [GeneratedRegex(@"(?<!`)[*?\[]")] private static partial Regex WildcardRx();
}
