using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Edr.Core;

public static class Calm
{
    public const int LearningDays = 7;
    public const int AutoCloseDays = 7;
    public const int BroadAllowDays = 30;

    private const string PsFamily = @"Base64|Encoded|Obfuscat|FromBase64String";

    public static string SysmonRuleName(string? details)
    {
        foreach (var part in (details ?? "").Split('¦'))
        {
            var m = Ps.Rx(@"^\s*RuleName\s*:\s*(.+?)\s*$").Match(part.TrimEnd('Â'));
            if (m.Success && m.Groups[1].Value != "-") return m.Groups[1].Value.Trim();
        }
        return "";
    }

    public static bool IsLiveTwin(string title, string level, string details) =>
        !Ps.Match(level, "^crit") && !Ps.Match(title, Catalog.ConfirmPattern) &&
        SysmonRuleName(details) is { Length: > 0 } rule && Catalog.RuleSeverity.ContainsKey(rule) && !Catalog.NeverAllowedByWildcard.Contains(rule);

    public static string SigmaSeverity(string title, string level, SigmaProcess sp, Func<string, string?> signerOf)
    {
        if (Ps.Match(level, "^crit") || Ps.Match(title, "Severe")) return "Critical";
        if (Ps.Match(title, PsFamily) && Verdicts.TrustedMaker(sp.Image, sp.Parent, [], signerOf) is not null) return "Medium";
        return "High";
    }

    public static bool InLearningWeek(string time, string? installedAt) =>
        Ps.ToDate(time) is { } t && Ps.ToDate(installedAt) is { } inst && t >= inst && t - inst < TimeSpan.FromDays(LearningDays);

    public static bool IsStale(string lastTime, DateTime now) =>
        Ps.ToDate(lastTime) is { } t && now - t >= TimeSpan.FromDays(AutoCloseDays);

    public static bool BroadExpired(bool broad, string added, DateTime? lastUsed, DateTime trackedSince, DateTime now)
    {
        if (!broad || Ps.ToDate(added) is not { } a || now - a < TimeSpan.FromDays(BroadAllowDays) || now - trackedSince < TimeSpan.FromDays(BroadAllowDays)) return false;
        return lastUsed is not { } u || now - u >= TimeSpan.FromDays(BroadAllowDays);
    }
}

public sealed class StartupValues
{
    public const int Keep = 5000;
    private readonly ConcurrentDictionary<string, string> _map = new(StringComparer.OrdinalIgnoreCase);
    private int _dirty;

    private static string Hash(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s.Trim())))[..32];

    public static (string Key, string Value)? Split(string detail)
    {
        var i = detail.IndexOf(" = ", StringComparison.Ordinal);
        return i <= 0 ? null : (detail[..i].Trim(), detail[(i + 3)..].Trim());
    }

    public bool IsRepeat(int sysmonId, string rule, string detail)
    {
        if (sysmonId != 13 || !Ps.Eq(rule, "Startup entry added or changed (Run key)") || Split(detail) is not { } kv) return false;
        var key = Hash(kv.Key.ToLowerInvariant());
        var value = Hash(kv.Value);
        if (_map.TryGetValue(key, out var old) && old == value) return true;
        if (_map.Count >= Keep && !_map.ContainsKey(key)) _map.Clear();
        _map[key] = value;
        Interlocked.Exchange(ref _dirty, 1);
        return false;
    }

    public void Load(IEnumerable<string> saved)
    {
        foreach (var s in saved)
        {
            var i = s.IndexOf('|');
            if (i == 32 && s.Length == 65) _map.TryAdd(s[..32], s[33..]);
        }
    }

    public IEnumerable<string> ToSaved() => _map.Select(kv => $"{kv.Key}|{kv.Value}");

    public bool TakeDirty() => Interlocked.Exchange(ref _dirty, 0) == 1;
}

public static class KnownExploited
{
    public const string Url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    public const long MaxBytes = 32L * 1024 * 1024;
    public const int MinIds = 100;

    public static HashSet<string> ParseFeed(string json)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object ||
            !doc.RootElement.TryGetProperty("vulnerabilities", out var list) || list.ValueKind != System.Text.Json.JsonValueKind.Array) return ids;
        foreach (var v in list.EnumerateArray())
            if (v.ValueKind == System.Text.Json.JsonValueKind.Object && v.TryGetProperty("cveID", out var id) && id.ValueKind == System.Text.Json.JsonValueKind.String &&
                id.GetString() is { } s && Ps.Match(s, @"^CVE-\d{4}-\d{4,}$"))
                ids.Add(s);
        return ids;
    }

    public static HashSet<string> ReadIds(IEnumerable<string> lines) =>
        lines.Select(l => l.Trim()).Where(l => Ps.Match(l, @"^CVE-\d{4}-\d{4,}$")).ToHashSet(StringComparer.OrdinalIgnoreCase);

    public static int Mark(IEnumerable<JsonObject> vulns, IReadOnlySet<string> ids)
    {
        var n = 0;
        foreach (var v in vulns)
        {
            var names = new[] { v.Str("cve"), v.Str("id") }.Concat(v["aliases"] is JsonArray a ? a.Select(Ps.Str) : []);
            if (!names.Any(ids.Contains)) continue;
            v["exploited"] = true;
            n++;
        }
        return n;
    }
}
