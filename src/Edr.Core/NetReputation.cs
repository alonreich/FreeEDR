using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Edr.Core;

public sealed record NetFeed(string Name, string Url, string Kind, string Format, string Severity, string License);

public static partial class NetFeeds
{
    public static readonly NetFeed[] All =
    [
        new("Spamhaus DROP (IPv4)", "https://www.spamhaus.org/drop/drop_v4.json", "ip", "spamhaus", "High",
            "Spamhaus DROP list, free for any use (https://www.spamhaus.org/drop/)"),
        new("Spamhaus DROP (IPv6)", "https://www.spamhaus.org/drop/drop_v6.json", "ip", "spamhaus", "High",
            "Spamhaus DROP list, free for any use (https://www.spamhaus.org/drop/)"),
        new("abuse.ch Feodo Tracker (botnet command servers)", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "ip", "plain", "Critical",
            "abuse.ch Feodo Tracker, CC0 1.0 (https://feodotracker.abuse.ch/blocklist/)"),
        new("Emerging Threats compromised hosts", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "ip", "plain", "Medium",
            "Proofpoint Emerging Threats Open, BSD licence (https://rules.emergingthreats.net/)"),
        new("HaGeZi Threat Intelligence Feeds (malware, phishing, scam)", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt", "domain", "plain", "High",
            "HaGeZi DNS Blocklists, GPL-3.0 (https://github.com/hagezi/dns-blocklists)"),
    ];

    public const long MaxFeedBytes = 32L * 1024 * 1024;
    public const int MaxEntries = 2_000_000;
    public const int MinIpEntries = 100;
    public const int MinDomainEntries = 1_000;
    public static readonly TimeSpan UpdateEvery = TimeSpan.FromHours(24);
    public static readonly TimeSpan RetryAfter = TimeSpan.FromHours(1);

    public const string IpFileName = "ip.txt";
    public const string DomainFileName = "domains.txt";
    public const string MetaFileName = "lists.json";

    public static NetFeed? Find(string name) => All.FirstOrDefault(f => f.Name == name);

    public static List<string> Parse(NetFeed feed, IEnumerable<string> lines)
    {
        var list = new List<string>();
        foreach (var raw in lines)
        {
            if (list.Count >= MaxEntries) break;
            var line = raw.Trim();
            if (line.Length == 0 || line[0] is '#' or ';' or '!') continue;
            string token;
            if (feed.Format == "spamhaus")
            {
                if (CidrField().Match(line) is not { Success: true } m) continue;
                token = m.Groups[1].Value;
            }
            else token = line.Split([' ', '\t', ',', '#', ';'], 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            var n = feed.Kind == "ip" ? NormalizeCidr(token) : NormalizeDomain(token);
            if (n is not null) list.Add(n);
        }
        return list;
    }

    public static string? NormalizeCidr(string? text)
    {
        var parts = (text ?? "").Trim().Split('/');
        if (parts.Length > 2 || Ip.Normalize(parts[0]) is not { } baseIp) return null;
        var v6 = baseIp.Contains(':');
        var bits = v6 ? 128 : 32;
        if (parts.Length == 2 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out bits) || bits > (v6 ? 128 : 32))) return null;
        if (bits < (v6 ? 16 : 8)) return null;
        if (!Lookups.IsPublicIp(baseIp)) return null;
        return Ip.Network(baseIp, bits);
    }

    public static string? NormalizeDomain(string? text)
    {
        var d = (text ?? "").Trim().ToLowerInvariant();
        if (d.StartsWith("||", StringComparison.Ordinal)) d = d[2..];
        if (d.StartsWith("*.", StringComparison.Ordinal)) d = d[2..];
        d = d.TrimEnd('^', '.');
        if (d.Length is 0 or > 253 || !Lookups.IsPublicHost(d)) return null;
        return NetReputation.IsNeverFlagged(d) ? null : d;
    }

    [GeneratedRegex("\"cidr\"\\s*:\\s*\"([^\"]+)\"")]
    private static partial Regex CidrField();

    public static async Task<JsonObject> UpdateAsync(HttpClient http, string dir, Func<Exception, string> failure, CancellationToken ct, Action<string>? log = null)
    {
        Directory.CreateDirectory(dir);
        var old = ReadMeta(dir);
        var previous = NetReputation.ReadEntries(dir);
        var meta = new JsonObject { ["updated"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture), ["source"] = "online", ["lists"] = new JsonArray() };
        var ips = new List<(string, string)>();
        var domains = new List<(string, string)>();
        var anyOk = false;
        foreach (var f in All)
        {
            ct.ThrowIfCancellationRequested();
            var tmp = Path.Combine(dir, $"download-{Guid.NewGuid():N}.tmp");
            var info = new JsonObject { ["name"] = f.Name };
            List<string>? got = null;
            try
            {
                await DownloadBounded(http, f.Url, tmp, MaxFeedBytes, ct);
                got = Parse(f, File.ReadLines(tmp));
                if (got.Count == 0) { info["error"] = "the downloaded list had no usable entries"; got = null; }
            }
            catch (Exception e) when (e is HttpRequestException or IOException or TaskCanceledException or UnauthorizedAccessException)
            {
                if (ct.IsCancellationRequested) throw new OperationCanceledException(ct);
                info["error"] = failure(e);
            }
            finally { JsonFile.TryDelete(tmp); }
            var target = f.Kind == "ip" ? ips : domains;
            if (got is not null)
            {
                anyOk = true;
                info["ok"] = true;
                info["entries"] = got.Count;
                info["updated"] = meta.Str("updated");
                target.AddRange(got.Select(g => (g, f.Name)));
            }
            else
            {
                var kept = previous.Where(p => p.Source == f.Name).Select(p => (p.Value, p.Source)).ToList();
                info["ok"] = false;
                info["entries"] = kept.Count;
                info["updated"] = (old?["lists"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault(o => o.Str("name") == f.Name)?.Str("updated") ?? "";
                target.AddRange(kept);
            }
            log?.Invoke($"{f.Name}: {(info.Truthy("ok") ? $"{info.Int("entries")} entries" : $"kept {info.Int("entries")} ({info.Str("error")})")}");
            meta.Arr("lists").Add((JsonNode)info);
        }
        if (!anyOk) { meta["error"] = "no list could be downloaded"; return meta; }
        if (ips.Count < MinIpEntries || domains.Count < MinDomainEntries)
        {
            meta["error"] = $"too few entries ({ips.Count} addresses, {domains.Count} domains): kept the previous lists";
            return meta;
        }
        WriteEntries(Path.Combine(dir, IpFileName), ips);
        WriteEntries(Path.Combine(dir, DomainFileName), domains);
        meta["ips"] = ips.Count;
        meta["domains"] = domains.Count;
        JsonFile.WriteAtomic(Path.Combine(dir, MetaFileName), meta);
        return meta;
    }

    public static JsonObject? ReadMeta(string dir) => JsonFile.ReadObject(Path.Combine(dir, MetaFileName));

    private static void WriteEntries(string file, List<(string Value, string Source)> entries)
    {
        var sb = new StringBuilder(entries.Count * 24);
        foreach (var (v, s) in entries.DistinctBy(e => e.Value, StringComparer.Ordinal)) sb.Append(v).Append('\t').Append(s).Append('\n');
        var tmp = file + ".tmp";
        File.WriteAllText(tmp, sb.ToString(), JsonFile.Utf8NoBom);
        File.Move(tmp, file, true);
    }

    internal static async Task DownloadBounded(HttpClient http, string url, string file, long maxBytes, CancellationToken ct)
    {
        using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();
        if (resp.Content.Headers.ContentLength > maxBytes) throw new IOException($"the list is larger than {maxBytes / 1048576} MB, FreeEDR's limit");
        await using var input = await resp.Content.ReadAsStreamAsync(ct);
        await using var output = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.None);
        var buffer = new byte[81920];
        long total = 0;
        int n;
        while ((n = await input.ReadAsync(buffer, ct)) > 0)
        {
            total += n;
            if (total > maxBytes) throw new IOException($"the list is larger than {maxBytes / 1048576} MB, FreeEDR's limit");
            await output.WriteAsync(buffer.AsMemory(0, n), ct);
        }
    }
}

public sealed class NetReputation
{
    private readonly string[] _sources;
    private readonly uint[] _v4Start, _v4End, _v4MaxEnd;
    private readonly ushort[] _v4Src;
    private readonly UInt128[] _v6Start, _v6End, _v6MaxEnd;
    private readonly ushort[] _v6Src;
    private readonly Dictionary<string, ushort> _domains;

    public static readonly NetReputation Empty = From([], []);

    public int IpCount => _v4Start.Length + _v6Start.Length;
    public int DomainCount => _domains.Count;

    private static readonly string[] NeverFlag =
    [
        "microsoft.com", "windows.com", "windowsupdate.com", "office.com", "office.net", "live.com", "msn.com", "bing.com", "azure.com", "azureedge.net",
        "trafficmanager.net", "sharepoint.com", "onedrive.com", "1drv.ms", "msftconnecttest.com", "google.com", "googleapis.com", "gstatic.com",
        "googleusercontent.com", "googlevideo.com", "youtube.com", "gmail.com", "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
        "cloudfront.net", "akamaiedge.net", "akamaihd.net", "akamai.net", "edgekey.net", "edgesuite.net", "cloudflare.com", "cloudflare.net",
        "github.com", "githubusercontent.com", "github.io", "gitlab.com", "mozilla.org", "mozilla.net", "firefox.com", "digicert.com",
        "letsencrypt.org", "sectigo.com", "verisign.com", "anthropic.com", "claude.ai", "openai.com", "facebook.com", "fbcdn.net", "whatsapp.net",
        "apple-dns.net", "fastly.net", "steampowered.com", "steamcontent.com", "epicgames.com", "nvidia.com", "intel.com", "amd.com", "dell.com",
        "hp.com", "lenovo.com", "zoom.us", "slack.com", "dropbox.com", "wikipedia.org", "duckduckgo.com",
    ];

    public static bool IsNeverFlagged(string host)
    {
        var h = host.Trim().TrimEnd('.').ToLowerInvariant();
        return NeverFlag.Any(n => h == n || h.EndsWith("." + n, StringComparison.Ordinal));
    }

    private NetReputation(string[] sources, uint[] s4, uint[] e4, ushort[] src4, UInt128[] s6, UInt128[] e6, ushort[] src6, Dictionary<string, ushort> domains)
    {
        _sources = sources;
        _v4Start = s4; _v4End = e4; _v4Src = src4; _v4MaxEnd = RunningMax(e4);
        _v6Start = s6; _v6End = e6; _v6Src = src6; _v6MaxEnd = RunningMax(e6);
        _domains = domains;
    }

    private static T[] RunningMax<T>(T[] ends) where T : IComparable<T>
    {
        var m = new T[ends.Length];
        for (var i = 0; i < ends.Length; i++) m[i] = i == 0 || ends[i].CompareTo(m[i - 1]) > 0 ? ends[i] : m[i - 1];
        return m;
    }

    public static NetReputation From(IEnumerable<(string Cidr, string Source)> ranges, IEnumerable<(string Domain, string Source)> domains)
    {
        var sources = new List<string>();
        var index = new Dictionary<string, ushort>(StringComparer.Ordinal);
        ushort Src(string s)
        {
            if (index.TryGetValue(s, out var i)) return i;
            if (sources.Count >= ushort.MaxValue) return 0;
            i = (ushort)sources.Count;
            sources.Add(s);
            index[s] = i;
            return i;
        }
        var v4 = new List<(uint S, uint E, ushort Src)>();
        var v6 = new List<(UInt128 S, UInt128 E, ushort Src)>();
        foreach (var (cidr, source) in ranges)
        {
            var parts = cidr.Split('/');
            if (!IPAddress.TryParse(parts[0], out var a)) continue;
            var b = a.GetAddressBytes();
            var max = b.Length * 8;
            var bits = parts.Length == 2 && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var x) ? x : max;
            if (bits < 0 || bits > max) continue;
            var s = Src(source);
            if (a.AddressFamily == AddressFamily.InterNetwork)
            {
                var start = V4(b) & (bits == 0 ? 0u : uint.MaxValue << (32 - bits));
                var end = start | (bits == 32 ? 0u : uint.MaxValue >> bits);
                v4.Add((start, end, s));
            }
            else
            {
                var hostMask = bits == 128 ? UInt128.Zero : UInt128.MaxValue >> bits;
                var start = V6(b) & ~hostMask;
                v6.Add((start, start | hostMask, s));
            }
        }
        v4.Sort((p, q) => p.S.CompareTo(q.S));
        v6.Sort((p, q) => p.S.CompareTo(q.S));
        var dict = new Dictionary<string, ushort>(StringComparer.Ordinal);
        foreach (var (d, source) in domains) dict.TryAdd(d, Src(source));
        return new NetReputation([.. sources], [.. v4.Select(r => r.S)], [.. v4.Select(r => r.E)], [.. v4.Select(r => r.Src)],
                                 [.. v6.Select(r => r.S)], [.. v6.Select(r => r.E)], [.. v6.Select(r => r.Src)], dict);
    }

    private static uint V4(byte[] b) => (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);

    private static UInt128 V6(byte[] b)
    {
        UInt128 v = 0;
        foreach (var x in b) v = (v << 8) | x;
        return v;
    }

    public static List<(string Value, string Source)> ReadEntries(string dir)
    {
        var list = new List<(string, string)>();
        foreach (var name in new[] { NetFeeds.IpFileName, NetFeeds.DomainFileName })
        {
            var f = Path.Combine(dir, name);
            try
            {
                if (!File.Exists(f)) continue;
                foreach (var l in File.ReadLines(f))
                {
                    var tab = l.IndexOf('\t');
                    if (tab > 0) list.Add((l[..tab], l[(tab + 1)..].Trim()));
                    if (list.Count >= 2 * NetFeeds.MaxEntries) break;
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return list;
    }

    public static NetReputation Load(string dir)
    {
        var ips = new List<(string, string)>();
        var domains = new List<(string, string)>();
        void Read(string file, List<(string, string)> into, bool ip)
        {
            try
            {
                if (!File.Exists(file)) return;
                foreach (var l in File.ReadLines(file))
                {
                    if (into.Count >= NetFeeds.MaxEntries) break;
                    var tab = l.IndexOf('\t');
                    var v = tab > 0 ? l[..tab] : l.Trim();
                    var src = tab > 0 ? l[(tab + 1)..].Trim() : "";
                    var n = ip ? NetFeeds.NormalizeCidr(v) : NetFeeds.NormalizeDomain(v);
                    if (n is not null) into.Add((n, src));
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        Read(Path.Combine(dir, NetFeeds.IpFileName), ips, true);
        Read(Path.Combine(dir, NetFeeds.DomainFileName), domains, false);
        return From(ips, domains);
    }

    public string? IpListed(string? ip)
    {
        if (Ip.Normalize(ip) is not { } n || !IPAddress.TryParse(n, out var a)) return null;
        var b = a.GetAddressBytes();
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var v = V4(b);
            var i = LastAtOrBelow(_v4Start, v);
            for (; i >= 0 && _v4MaxEnd[i] >= v; i--) if (_v4End[i] >= v) return _sources[_v4Src[i]];
            return null;
        }
        var w = V6(b);
        var j = LastAtOrBelow(_v6Start, w);
        for (; j >= 0 && _v6MaxEnd[j] >= w; j--) if (_v6End[j] >= w) return _sources[_v6Src[j]];
        return null;
    }

    private static int LastAtOrBelow<T>(T[] starts, T v) where T : IComparable<T>
    {
        int lo = 0, hi = starts.Length - 1, found = -1;
        while (lo <= hi)
        {
            var mid = (lo + hi) >>> 1;
            if (starts[mid].CompareTo(v) <= 0) { found = mid; lo = mid + 1; }
            else hi = mid - 1;
        }
        return found;
    }

    public (string Domain, string Source)? DomainListed(string? host)
    {
        var h = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (!Lookups.IsPublicHost(h) || IsNeverFlagged(h)) return null;
        while (true)
        {
            if (_domains.TryGetValue(h, out var s)) return (h, _sources[s]);
            var dot = h.IndexOf('.');
            if (dot < 0 || h.IndexOf('.', dot + 1) < 0) return null;
            h = h[(dot + 1)..];
        }
    }

    public static string SeverityOf(string source) => NetFeeds.Find(source)?.Severity ?? "High";
}
