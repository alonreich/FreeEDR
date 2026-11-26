using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static partial class Lookups
{
    public sealed record Target(string Kind, string Value, string Sha256 = "")
    {
        public string Arg => $"{Kind}|{Sha256}|{Value}";
    }

    public static Target? ParseArg(string? arg)
    {
        var p = (arg ?? "").Split('|', 3);
        return p.Length == 3 && p[0] is "file" or "hash" or "url" or "domain" ? new Target(p[0], p[2], p[1]) : null;
    }

    public static Target? VirusTotalTarget(Rec e, Func<string, bool> fileExists)
    {
        var blade = e.S("blade");
        if (Ps.Eq(blade, "system") || Ps.Eq(blade, "exposure") || Ps.Eq(blade, "cve") || Ps.Eq(blade, "apps")) return null;
        var sha = Sha256Rx().IsMatch(e.S("sha256")) ? e.S("sha256").ToLowerInvariant() : "";

        var asrFile = Ps.Eq(blade, "defender") && e.S("kind").StartsWith("asr", StringComparison.OrdinalIgnoreCase) ? e.S("path") : "";
        if (IsLocalFile(asrFile) && fileExists(asrFile)) return new("file", asrFile);

        var image = Ps.Eq(blade, "sigma") ? SigmaProcess.Of(e).Image : e.T("process") ? e.S("process") : e.S("image");
        if (IsLocalFile(image) && fileExists(image)) return new("file", image, sha);
        if (sha.Length > 0) return new("hash", sha, sha);

        foreach (var f in new[] { "detail", "command", "raw", "details" })
            if (FirstUrl(e.S(f)) is { } url) return new("url", url);

        var host = e.S("destHost").Trim().TrimEnd('.');
        if (IsPublicHost(host)) return new("domain", host.ToLowerInvariant());
        return null;
    }

    public static string? ReputationIp(Row r)
    {
        if (r.Kind is "excl" or "builtin" or "sys" or "app" or "hidden" or "cve") return null;
        foreach (var raw in new[] { r.Ban?.S("ip"), r.Entry?.S("ip"), r.Ev?.S("ip"), r.Ev?.S("address"), r.Ev?.S("destIp") })
            if (Ip.Normalize(raw) is { } ip) return IsPublicIp(ip) ? ip : null;
        return null;
    }

    public static bool IsPublicIp(string? ip)
    {
        if (Ip.Normalize(ip) is not { } n || Ip.IsPrivate(n) || !IPAddress.TryParse(n, out var a)) return false;
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            return b[0] is not (0 or >= 224);
        }
        return !a.IsIPv6Multicast && !a.Equals(IPAddress.IPv6Any) && !a.IsIPv4MappedToIPv6;
    }

    public static string? FirstUrl(string? text)
    {
        foreach (Match m in UrlRx().Matches(text ?? ""))
        {
            var raw = m.Value.TrimEnd('.', ',', ';', ':', ')', ']', '}', '\'', '"', '`');
            if (!Uri.TryCreate(raw, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https")) continue;
            var host = u.IdnHost.TrimEnd('.');
            if (!(IsPublicHost(host) || IsPublicIp(host))) continue;
            var hidden = m.Value.Contains(SecretScrub.Mask, StringComparison.Ordinal) || m.Value.Contains("%5Bhidden%5D", StringComparison.OrdinalIgnoreCase);
            var path = hidden ? u.AbsolutePath : u.PathAndQuery;
            var port = u.IsDefaultPort ? "" : $":{u.Port}";
            var h = u.HostNameType == UriHostNameType.IPv6 ? $"[{host.Trim('[', ']')}]" : host;
            return $"{u.Scheme}://{h}{port}{path}";
        }
        return null;
    }

    public static bool IsPublicHost(string? host)
    {
        var h = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (h.Length is 0 or > 253 || !h.Contains('.') || IPAddress.TryParse(h.Trim('[', ']'), out _)) return false;
        if (h == "localhost" || LocalSuffixes.Any(s => h.EndsWith(s, StringComparison.Ordinal))) return false;
        return HostRx().IsMatch(h);
    }

    private static readonly string[] LocalSuffixes = [".localhost", ".local", ".lan", ".home", ".internal", ".intranet", ".corp", ".home.arpa", ".in-addr.arpa", ".ip6.arpa", ".localdomain"];

    private static bool IsLocalFile(string p) => p.Length > 3 && LocalPathRx().IsMatch(p);

    public static string VirusTotalUrl(Target t, string? sha256 = null) => t.Kind switch
    {
        "file" or "hash" => $"https://www.virustotal.com/gui/file/{(sha256 ?? t.Sha256).ToLowerInvariant()}",
        "url" => $"https://www.virustotal.com/gui/search/{Uri.EscapeDataString(t.Value)}",
        "domain" => $"https://www.virustotal.com/gui/domain/{Uri.EscapeDataString(t.Value)}",
        _ => "",
    };

    public static IReadOnlyList<(string Name, string Url)> IpReputationPages(string ip)
    {
        var v = Uri.EscapeDataString(ip);
        return
        [
            ("AbuseIPDB", $"https://www.abuseipdb.com/check/{v}"),
            ("VirusTotal", $"https://www.virustotal.com/gui/ip-address/{v}"),
        ];
    }

    public static string Describe(Target t) => t.Kind switch
    {
        "file" or "hash" => "VirusTotal opens with this file's SHA256 fingerprint: only the fingerprint leaves this PC, not the file. If VirusTotal has never seen the file, its page lets you upload it yourself.",
        "url" => $"VirusTotal opens with this web address ({ModelBuilder.Short(t.Value, 120)}): the address is shared with VirusTotal.",
        "domain" => $"VirusTotal opens with the web site {t.Value}: its reputation, owner and what security vendors say about it.",
        _ => "",
    };

    [GeneratedRegex(@"^[0-9a-fA-F]{64}$")]
    private static partial Regex Sha256Rx();

    [GeneratedRegex(@"\bhttps?://[^\s""'<>|^`{}\\]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlRx();

    [GeneratedRegex(@"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")]
    private static partial Regex HostRx();

    [GeneratedRegex(@"^[A-Za-z]:\\[^\\]")]
    private static partial Regex LocalPathRx();
}
