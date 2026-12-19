using System.Text.RegularExpressions;

namespace Edr.Core;

public sealed record SshLine(bool Success, string User, string Ip, string Method);

public sealed record Spray(string User, string Speed, int Failures, IReadOnlyList<string> Ips);

public static partial class SignInRules
{
    public const int CrackedAfter = 3;
    public static readonly TimeSpan CrackedWindow = TimeSpan.FromHours(24);
    public const int FastFailures = 10, FastIps = 5;
    public static readonly TimeSpan FastWindow = TimeSpan.FromHours(1);
    public const int SlowFailures = 20, SlowIps = 10;
    public static readonly TimeSpan SlowWindow = TimeSpan.FromHours(24);
    public const int MaxTracked = 2000, MaxPerKey = 500;

    public static bool IsLocalCaller(string caller, string machine) =>
        caller.Length > 0 && machine.Length > 0 && string.Equals(caller.Trim().TrimStart('\\').Split('.')[0], machine, StringComparison.OrdinalIgnoreCase);

    public static string NetworkOf(string ip)
    {
        if (Ip.Normalize(ip) is not { } n) return ip;
        if (!n.Contains(':')) return string.Join('.', n.Split('.').Take(3)) + ".0/24";
        var parts = System.Net.IPAddress.Parse(n).GetAddressBytes();
        return new System.Net.IPAddress([.. parts.Take(6), .. new byte[10]]) + "/48";
    }

    public static string WideNetworkOf(string ip)
    {
        if (Ip.Normalize(ip) is not { } n) return ip;
        if (!n.Contains(':')) return string.Join('.', n.Split('.').Take(2)) + ".0.0/16";
        var parts = System.Net.IPAddress.Parse(n).GetAddressBytes();
        return new System.Net.IPAddress([.. parts.Take(4), .. new byte[12]]) + "/32";
    }

    public static SshLine? ParseSsh(string? payload)
    {
        var p = payload ?? "";
        if (SshFailRx().Match(p) is { Success: true } f && Ip.Normalize(f.Groups["ip"].Value) is { } fip)
            return new SshLine(false, f.Groups["user"].Value, fip, f.Groups["how"].Value.Length > 0 ? f.Groups["how"].Value : "password");
        if (SshOkRx().Match(p) is { Success: true } o && Ip.Normalize(o.Groups["ip"].Value) is { } oip)
            return new SshLine(true, o.Groups["user"].Value, oip, o.Groups["how"].Value);
        return null;
    }

    public static string? SqlClientIp(IEnumerable<string> values)
    {
        foreach (var v in values)
            if (SqlClientRx().Match(v) is { Success: true } m && Ip.Normalize(m.Groups[1].Value) is { } ip) return ip;
        return null;
    }

    public static string SqlUser(IEnumerable<string> values) =>
        values.Select(v => SqlUserRx().Match(v)).FirstOrDefault(m => m.Success)?.Groups[1].Value ?? values.FirstOrDefault(v => v.Length is > 0 and < 128 && !v.Contains(' ')) ?? "";

    [GeneratedRegex(@"(?:Failed (?<how>password|publickey|keyboard-interactive\S*) for (?:invalid user )?|Invalid user )(?<user>\S*) from (?<ip>[0-9a-fA-F:.]+)", RegexOptions.IgnoreCase)]
    private static partial Regex SshFailRx();

    [GeneratedRegex(@"Accepted (?<how>\S+) for (?<user>\S+) from (?<ip>[0-9a-fA-F:.]+)", RegexOptions.IgnoreCase)]
    private static partial Regex SshOkRx();

    [GeneratedRegex(@"\[CLIENT:\s*([^\]\s]+)\s*\]", RegexOptions.IgnoreCase)]
    private static partial Regex SqlClientRx();

    [GeneratedRegex(@"Login failed for user '([^']*)'", RegexOptions.IgnoreCase)]
    private static partial Regex SqlUserRx();
}

public sealed class SignInWatch
{
    private readonly Dictionary<string, List<DateTime>> _byIp = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<(DateTime Time, string Ip)>> _byUser = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _sprayReported = new(StringComparer.OrdinalIgnoreCase);

    public void Failure(string ip, string user, DateTime when)
    {
        Add(_byIp, ip, when);
        var u = NormUser(user);
        if (u.Length == 0) return;
        if (!_byUser.TryGetValue(u, out var list))
        {
            if (_byUser.Count >= SignInRules.MaxTracked) _byUser.Remove(_byUser.MinBy(kv => kv.Value.Count == 0 ? DateTime.MinValue : kv.Value[^1].Time).Key);
            _byUser[u] = list = [];
        }
        list.Add((when, ip));
        if (list.Count > SignInRules.MaxPerKey) list.RemoveRange(0, list.Count - SignInRules.MaxPerKey);
    }

    public int FailuresBeforeSuccess(string ip, DateTime success)
    {
        if (!_byIp.TryGetValue(ip, out var list)) return 0;
        var n = list.Count(t => t <= success && success - t <= SignInRules.CrackedWindow);
        if (n >= SignInRules.CrackedAfter) _byIp.Remove(ip);
        return n >= SignInRules.CrackedAfter ? n : 0;
    }

    public Spray? CheckSpray(string user, DateTime now)
    {
        var u = NormUser(user);
        if (u.Length == 0 || !_byUser.TryGetValue(u, out var list)) return null;
        if (_sprayReported.TryGetValue(u, out var last) && now - last < SignInRules.SlowWindow) return null;
        foreach (var (speed, window, failures, ips) in new[]
                 {
                     ("fast", SignInRules.FastWindow, SignInRules.FastFailures, SignInRules.FastIps),
                     ("slow", SignInRules.SlowWindow, SignInRules.SlowFailures, SignInRules.SlowIps),
                 })
        {
            var recent = list.Where(a => now - a.Time <= window).ToList();
            var distinct = recent.Select(a => a.Ip).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (recent.Count >= failures && distinct.Count >= ips)
            {
                _sprayReported[u] = now;
                return new Spray(u, speed, recent.Count, distinct);
            }
        }
        return null;
    }

    public void Prune(DateTime now)
    {
        foreach (var k in _byIp.Keys.ToList())
        {
            _byIp[k].RemoveAll(t => now - t > SignInRules.CrackedWindow);
            if (_byIp[k].Count == 0) _byIp.Remove(k);
        }
        foreach (var k in _byUser.Keys.ToList())
        {
            _byUser[k].RemoveAll(a => now - a.Time > SignInRules.SlowWindow);
            if (_byUser[k].Count == 0) _byUser.Remove(k);
        }
        foreach (var (k, t) in _sprayReported.ToList()) if (now - t >= SignInRules.SlowWindow) _sprayReported.Remove(k);
    }

    public int TrackedIps => _byIp.Count;

    private static void Add(Dictionary<string, List<DateTime>> d, string key, DateTime when)
    {
        if (!d.TryGetValue(key, out var list))
        {
            if (d.Count >= SignInRules.MaxTracked) d.Remove(d.MinBy(kv => kv.Value.Count == 0 ? DateTime.MinValue : kv.Value[^1]).Key);
            d[key] = list = [];
        }
        list.Add(when);
        if (list.Count > SignInRules.MaxPerKey) list.RemoveRange(0, list.Count - SignInRules.MaxPerKey);
    }

    private static string NormUser(string user)
    {
        var u = (user ?? "").Trim();
        if (u is "-" or "" ) return "";
        var slash = u.LastIndexOf('\\');
        return (slash >= 0 ? u[(slash + 1)..] : u).ToLowerInvariant();
    }
}
