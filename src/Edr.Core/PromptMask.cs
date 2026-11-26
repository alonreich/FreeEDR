using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static class PromptMask
{
    public const string Legend =
        "Privacy (FreeEDR hid personal details before sending): in public IP addresses X marks a hidden part, the visible parts are real, " +
        "and two different addresses always look different; private / LAN addresses are real. %USERPROFILE%, %APPDATA%, %LOCALAPPDATA% and %TEMP% " +
        "are this user's own folders; <user>, <this-PC>, <domain>, <account-N>, <user-N> (another account's profile folder) and <email> stand for names that were hidden. Every path is otherwise complete.";

    private static readonly int[][] V4Masks = [[0, 1], [0, 2], [1, 2], [0, 3], [0], [1], [2], [3], []];

    private static readonly Regex V4 = new(@"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.]*\d)", RegexOptions.CultureInvariant);
    private static readonly Regex V6 = new(@"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])", RegexOptions.CultureInvariant);

    public static string Ips(string text)
    {
        var used = new HashSet<string>(StringComparer.Ordinal);
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        string V4Mask(Match m)
        {
            var ip = m.Value;
            if (!Lookups.IsPublicIp(ip)) return ip;
            if (map.TryGetValue(ip, out var known)) return known;
            var parts = ip.Split('.');
            foreach (var hide in V4Masks)
            {
                var masked = string.Join(".", parts.Select((p, i) => hide.Contains(i) ? "X" : p));
                if (used.Add(masked)) return map[ip] = masked;
            }
            return map[ip] = ip;
        }
        var t = V4.Replace(text, V4Mask);
        return V6.Replace(t, m =>
        {
            if (!m.Value.Contains("::") && m.Value.Count(c => c == ':') < 7) return m.Value;
            if (!IPAddress.TryParse(m.Value, out var a) || a.AddressFamily != AddressFamily.InterNetworkV6 || a.IsIPv6LinkLocal || a.IsIPv6SiteLocal
                || a.IsIPv6UniqueLocal || IPAddress.IsLoopback(a) || !Lookups.IsPublicIp(m.Value)) return m.Value;
            if (map.TryGetValue(m.Value, out var known)) return known;
            var b = a.GetAddressBytes();
            var groups = Enumerable.Range(0, 8).Select(i => ((b[2 * i] << 8) | b[2 * i + 1]).ToString("x", System.Globalization.CultureInfo.InvariantCulture)).ToArray();
            for (var keep = 2; keep <= 8; keep++)
            {
                var masked = string.Join(":", groups.Select((g, i) => i < 8 - keep ? "X" : g));
                if (used.Add(masked)) return map[m.Value] = masked;
            }
            return map[m.Value] = m.Value;
        });
    }

    public static string Folders(string text, string? profile, string? userName)
    {
        var roots = new List<string>();
        if (profile is { Length: > 3 }) roots.Add(profile.TrimEnd('\\'));
        if (userName is { Length: > 1 }) roots.Add(@"C:\Users\" + userName);
        var t = text;
        foreach (var root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var r = Regex.Escape(root).Replace(@"C:\\", @"[A-Za-z]:\\");
            t = Regex.Replace(t, r + @"\\AppData\\Local\\Temp(?=[\\""'\s]|$)", "%TEMP%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            t = Regex.Replace(t, r + @"\\AppData\\Local(?=[\\""'\s]|$)", "%LOCALAPPDATA%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            t = Regex.Replace(t, r + @"\\AppData\\Roaming(?=[\\""'\s]|$)", "%APPDATA%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            t = Regex.Replace(t, r + @"(?=[\\""'\s]|$)", "%USERPROFILE%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }
        t = Regex.Replace(t, @"(\\OneDrive - )[^\\""'\r\n]+", "$1<organisation>", RegexOptions.CultureInvariant);
        var others = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        return Regex.Replace(t, @"(?<p>\b[A-Za-z]:\\Users\\)(?!Public\\|Default\\|Default User\\|All Users\\)(?<n>[^\\""'\s/%<:]+(?: [^\\""'\s/%<:]+){1,3}(?=\\)|[^\\""'\s/%<]+)", m =>
        {
            var n = m.Groups["n"].Value;
            if (!others.TryGetValue(n, out var label)) others[n] = label = $"<user-{others.Count + 2}>";
            return m.Groups["p"].Value + label;
        }, RegexOptions.CultureInvariant);
    }
}
