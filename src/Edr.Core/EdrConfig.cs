using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Edr.Core;

public sealed record Wail2BanConfig
{
    public bool Block { get; init; } = true;
    public bool BlockRdpIpv6 { get; init; }
    public int WindowSeconds { get; init; } = 1800;
    public int FailCount { get; init; } = 5;
    public int MaxBanPublicSec { get; init; } = 7_776_000;
    public int MaxBanPrivateSec { get; init; } = 604_800;
    public int MaxTrackedIps { get; init; } = 50_000;
}

public sealed record NetworkConfig
{
    public bool Watch { get; init; } = true;
    public bool Update { get; init; } = true;
    public bool Lookup { get; init; } = true;
}

public sealed record ClipboardConfig
{
    public bool Watch { get; init; } = true;
}

public sealed record EnforceConfig
{
    public static readonly string[] Parts = ["realtime", "malware", "network"];

    public bool Realtime { get; init; }
    public bool Malware { get; init; }
    public bool Network { get; init; }

    public bool On(string part) => part switch { "realtime" => Realtime, "malware" => Malware, "network" => Network, _ => false };

    public static string PartOfBlade(string blade) => blade.ToLowerInvariant() switch
    {
        "realtime" => "realtime", "ioc" or "yara" or "sweep" or "malware" => "malware", "network" => "network", _ => "",
    };

    public static string PartName(string part) => part switch { "realtime" => "Running programs", "malware" => "Malware", "network" => "Network & sign-ins", _ => part };
}

public sealed partial record EdrConfig
{
    public const string DefaultFeed = "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt";

    public IReadOnlyList<string> ScanTimes { get; init; } = ["06:00", "18:00"];
    public IReadOnlyList<string> QuietProcesses { get; init; } = ["FortniteClient*", "FortniteLauncher*"];
    public string IocFeedUrl { get; init; } = DefaultFeed;
    public string SigmaLookback { get; init; } = "2d";
    public string DefenderMode { get; init; } = "audit";
    public bool AllowProfilesInitialized { get; init; }
    public IReadOnlyList<string> ProfilesOffered { get; init; } = [];
    public string InstalledAt { get; init; } = "";
    public Wail2BanConfig Wail2Ban { get; init; } = new();
    public NetworkConfig Network { get; init; } = new();
    public ClipboardConfig Clipboard { get; init; } = new();
    public EnforceConfig Enforce { get; init; } = new();

    public bool FeedKeyHidden { get; private init; }

    public const string Hidden = "(hidden)";
    public const string FeedKeyName = "ioc-feed.key";

    public override string ToString() => $"EdrConfig {{ IocFeedUrl = {RedactUrl(IocFeedUrl)}, DefenderMode = {DefenderMode}, Wail2Ban = {Wail2Ban} }}";

    public static string FeedKeyFile(string configFile) => Path.Combine(Path.GetDirectoryName(Path.GetFullPath(configFile))!, FeedKeyName);

    public static EdrConfig Load(string path, bool strict = false)
    {
        var node = strict ? JsonFile.ReadStrict(path) : JsonFile.Read(path);
        if (node is not JsonObject o) return new EdrConfig();
        var c = FromJson(o);
        if (o.Truthy("iocFeedKeyed"))
        {
            var full = ReadFeedKey(FeedKeyFile(path));
            if (full is not null && IsValidFeed(full) && RedactUrl(full) == o.Str("iocFeedUrl")) c = c with { IocFeedUrl = full };
            else if (o.Str("iocFeedUrl").Contains(Hidden, StringComparison.Ordinal)) c = c with { IocFeedUrl = o.Str("iocFeedUrl"), FeedKeyHidden = true };
        }
        return c;
    }

    public static bool SealFeedKey(string configFile, bool asSystem)
    {
        if (!asSystem) return false;
        var file = FeedKeyFile(configFile);
        try
        {
            if (!File.Exists(file)) return false;
            var blob = File.ReadAllBytes(file);
            if (!Native.Dpapi.IsMachineScope(blob)) return false;
            Native.AdminOnly.WriteAllBytes(file, Native.Dpapi.Protect(Native.Dpapi.Unprotect(blob), machineScope: false));
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException) { return false; }
    }

    private static string? ReadFeedKey(string file)
    {
        try { return File.Exists(file) ? Native.Dpapi.Unprotect(File.ReadAllBytes(file)) : null; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException) { return null; }
    }

    public static EdrConfig FromJson(JsonObject o)
    {
        var d = new EdrConfig();
        var w2b = d.Wail2Ban;
        if (o["wail2ban"] is JsonObject w)
        {
            w2b = new Wail2BanConfig
            {
                Block = w.ContainsKey("block") ? w.Truthy("block") : w2b.Block,
                BlockRdpIpv6 = w.Truthy("blockRdpIpv6"),
                WindowSeconds = Limits.WindowSeconds.Clamp(w.Int("windowSeconds"), w2b.WindowSeconds),
                FailCount = Limits.FailCount.Clamp(w.Int("failCount"), w2b.FailCount),
                MaxBanPublicSec = Limits.MaxBanSeconds.Clamp(w.Int("maxBanPublicSec"), w2b.MaxBanPublicSec),
                MaxBanPrivateSec = Limits.MaxBanSeconds.Clamp(w.Int("maxBanPrivateSec"), w2b.MaxBanPrivateSec),
                MaxTrackedIps = Positive(w.Int("maxTrackedIps"), w2b.MaxTrackedIps),
            };
        }
        var times = o["scanTimes"] is JsonArray st ? st.Select(Ps.Str).Where(IsTime).ToList() : [];
        var c = d with
        {
            ScanTimes = times.Count > 0 ? times : d.ScanTimes,
            QuietProcesses = o["quietProcesses"] is JsonArray qp ? qp.Select(Ps.Str).Where(s => s.Length > 0).ToList() : d.QuietProcesses,
            IocFeedUrl = IsValidFeed(o.Str("iocFeedUrl")) ? o.Str("iocFeedUrl") : d.IocFeedUrl,
            SigmaLookback = LookbackRx().IsMatch(o.Str("sigmaLookback")) ? o.Str("sigmaLookback") : d.SigmaLookback,
            DefenderMode = IsDefenderMode(o.Str("defenderMode")) ? o.Str("defenderMode") : d.DefenderMode,
            AllowProfilesInitialized = o.Truthy("allowProfilesInitialized"),
            ProfilesOffered = o["profilesOffered"] is JsonArray po ? po.Select(Ps.Str).Where(s => s.Length is > 0 and < 64).Distinct().ToList() : d.ProfilesOffered,
            InstalledAt = o.Str("installedAt"),
            Wail2Ban = w2b,
        };
        return WithSwitches(c, o);
    }

    public JsonObject ToJson() => new()
    {
        ["scanTimes"] = ScanTimes.ToJsonArray(),
        ["quietProcesses"] = QuietProcesses.ToJsonArray(),
        ["iocFeedUrl"] = IocFeedUrl,
        ["sigmaLookback"] = SigmaLookback,
        ["defenderMode"] = DefenderMode,
        ["allowProfilesInitialized"] = AllowProfilesInitialized,
        ["profilesOffered"] = ProfilesOffered.ToJsonArray(),
        ["installedAt"] = InstalledAt,
        ["wail2ban"] = new JsonObject
        {
            ["block"] = Wail2Ban.Block,
            ["blockRdpIpv6"] = Wail2Ban.BlockRdpIpv6,
            ["windowSeconds"] = Wail2Ban.WindowSeconds,
            ["failCount"] = Wail2Ban.FailCount,
            ["maxBanPublicSec"] = Wail2Ban.MaxBanPublicSec,
            ["maxBanPrivateSec"] = Wail2Ban.MaxBanPrivateSec,
            ["maxTrackedIps"] = Wail2Ban.MaxTrackedIps,
        },
        ["network"] = new JsonObject { ["watch"] = Network.Watch, ["update"] = Network.Update, ["lookup"] = Network.Lookup },
        ["clipboard"] = new JsonObject { ["watch"] = Clipboard.Watch },
        ["enforceMode"] = new JsonObject { ["realtime"] = Enforce.Realtime, ["malware"] = Enforce.Malware, ["network"] = Enforce.Network },
    };

    private static EdrConfig WithSwitches(EdrConfig c, JsonObject o)
    {
        if (o["network"] is JsonObject n)
            c = c with
            {
                Network = new NetworkConfig
                {
                    Watch = n.ContainsKey("watch") ? n.Truthy("watch") : c.Network.Watch,
                    Update = n.ContainsKey("update") ? n.Truthy("update") : c.Network.Update,
                    Lookup = n.ContainsKey("lookup") ? n.Truthy("lookup") : c.Network.Lookup,
                },
            };
        if (o["clipboard"] is JsonObject cb && cb.ContainsKey("watch")) c = c with { Clipboard = new ClipboardConfig { Watch = cb.Truthy("watch") } };
        if (o["enforceMode"] is JsonObject en)
            c = c with
            {
                Enforce = new EnforceConfig
                {
                    Realtime = en.ContainsKey("realtime") ? en.Truthy("realtime") : c.Enforce.Realtime,
                    Malware = en.ContainsKey("malware") ? en.Truthy("malware") : c.Enforce.Malware,
                    Network = en.ContainsKey("network") ? en.Truthy("network") : c.Enforce.Network,
                },
            };
        return c;
    }

    public void Save(string path)
    {
        var json = ToJson();
        var keyFile = FeedKeyFile(path);
        if (FeedKeyHidden) json["iocFeedKeyed"] = true;
        else if (FeedHasSecret(IocFeedUrl))
        {
            Native.AdminOnly.WriteAllBytes(keyFile, Native.Dpapi.Protect(IocFeedUrl, machineScope: !Native.Win32.IsSystem()));
            json["iocFeedUrl"] = RedactUrl(IocFeedUrl);
            json["iocFeedKeyed"] = true;
        }
        else JsonFile.TryDelete(keyFile);
        JsonFile.WriteAtomic(path, json);
        ScrubBackup(path + ".bak");
    }

    public static void ScrubBackup(string bak)
    {
        try
        {
            if (!File.Exists(bak) || JsonFile.Parse(File.ReadAllText(bak)) is not JsonObject o) return;
            var url = o.Str("iocFeedUrl");
            if (url.Contains(Hidden, StringComparison.Ordinal) || !FeedHasSecret(url)) return;
            o["iocFeedUrl"] = RedactUrl(url);
            o["iocFeedKeyed"] = true;
            File.WriteAllText(bak, JsonFile.ToText(o), JsonFile.Utf8NoBom);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { JsonFile.TryDelete(bak); }
    }

    public EdrConfig Applied(JsonObject req)
    {
        var c = this;
        if (req["scanTimes"] is JsonArray st) { var v = st.Select(Ps.Str).Where(IsTime).Distinct().ToList(); if (v.Count > 0) c = c with { ScanTimes = v }; }
        if (req["quietProcesses"] is JsonArray qp) c = c with { QuietProcesses = qp.Select(Ps.Str).Where(IsQuietName).Distinct(StringComparer.OrdinalIgnoreCase).ToList() };
        if (LookbackRx().IsMatch(req.Str("sigmaLookback"))) c = c with { SigmaLookback = req.Str("sigmaLookback") };
        var feed = req.Str("iocFeedUrl");
        if (feed.Length > 0 && feed != IocFeedUrl && feed != RedactUrl(IocFeedUrl) && !feed.Contains(Hidden, StringComparison.Ordinal) && IsValidFeed(feed))
            c = c with { IocFeedUrl = feed, FeedKeyHidden = false };
        if (IsDefenderMode(req.Str("defenderMode"))) c = c with { DefenderMode = req.Str("defenderMode") };
        if (req["wail2ban"] is JsonObject w)
        {
            var o = c.Wail2Ban;
            c = c with
            {
                Wail2Ban = o with
                {
                    Block = w.ContainsKey("block") ? w.Truthy("block") : o.Block,
                    BlockRdpIpv6 = w.ContainsKey("blockRdpIpv6") ? w.Truthy("blockRdpIpv6") : o.BlockRdpIpv6,
                    WindowSeconds = Limits.WindowSeconds.Clamp(w.Int("windowSeconds"), o.WindowSeconds),
                    FailCount = Limits.FailCount.Clamp(w.Int("failCount"), o.FailCount),
                    MaxBanPublicSec = Limits.MaxBanSeconds.Clamp(w.Int("maxBanPublicSec"), o.MaxBanPublicSec),
                    MaxBanPrivateSec = Limits.MaxBanSeconds.Clamp(w.Int("maxBanPrivateSec"), o.MaxBanPrivateSec),
                },
            };
        }
        return WithSwitches(c, req);
    }

    public static string FeedProblem(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return "Enter an address.";
        if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return "The address must start with https://";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Host.Length == 0 || url.Any(char.IsWhiteSpace)) return "This is not a valid web address.";
        if (u.Host.Contains("bazaar.abuse.ch", StringComparison.OrdinalIgnoreCase)) return "MalwareBazaar needs an account key; FreeEDR cannot use it.";
        return "";
    }

    public static bool IsValidFeed(string? url) => FeedProblem(url).Length == 0;

    public static string FeedEditProblem(string? requested, string? stored)
    {
        var r = (requested ?? "").Trim();
        if (!r.Contains(Hidden, StringComparison.Ordinal)) return "";
        var s = (stored ?? "").Trim();
        return r == s || r == RedactUrl(s)
            ? ""
            : "The saved key is hidden from the dashboard, so an address that still contains (hidden) cannot be changed: type the whole new address (with its key), or put the saved address back unchanged.";
    }

    public static bool FeedHasSecret(string? url)
    {
        if (string.IsNullOrEmpty(url) || !Uri.TryCreate(url, UriKind.Absolute, out var u)) return false;
        if (url.Contains(Hidden, StringComparison.Ordinal)) return true;
        if (u.Query.Length > 1 || u.UserInfo.Length > 0 || u.Fragment.Length > 1) return true;
        var p = u.AbsolutePath;
        return p.Contains("/token/", StringComparison.OrdinalIgnoreCase) ||
               p.Contains("/key/", StringComparison.OrdinalIgnoreCase) ||
               p.Contains("/auth/", StringComparison.OrdinalIgnoreCase) ||
               p.Split('/').Any(seg => seg.Length >= 24 && seg.All(c => char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-'));
    }

    public static string RedactUrl(string? url)
    {
        if (string.IsNullOrEmpty(url) || !Uri.TryCreate(url, UriKind.Absolute, out var u)) return url ?? "";
        if (!FeedHasSecret(url)) return url;
        var host = u.IsDefaultPort ? u.Host : $"{u.Host}:{u.Port}";
        var segments = u.AbsolutePath.Split('/');
        for (var i = 0; i < segments.Length; i++)
        {
            var seg = segments[i];
            if (seg.Length >= 24 && seg.All(c => char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-'))
                segments[i] = "(hidden)";
            else if (i > 0 && (segments[i - 1].Equals("token", StringComparison.OrdinalIgnoreCase) ||
                               segments[i - 1].Equals("key", StringComparison.OrdinalIgnoreCase) ||
                               segments[i - 1].Equals("auth", StringComparison.OrdinalIgnoreCase)))
                segments[i] = "(hidden)";
        }
        var safePath = string.Join('/', segments);
        return $"{u.Scheme}://{(u.UserInfo.Length > 0 ? "(hidden)@" : "")}{host}{safePath}{(u.Query.Length > 1 || u.Fragment.Length > 1 ? "?(hidden)" : "")}";
    }

    public static JsonObject Redacted(JsonObject req)
    {
        var c = (JsonObject)req.DeepClone();
        if (c.Str("iocFeedUrl") is { Length: > 0 } f) c["iocFeedUrl"] = RedactUrl(f);
        return c;
    }

    public JsonObject UserJson()
    {
        var o = ToJson();
        var user = UserDefaults();
        foreach (var k in o.Select(kv => kv.Key).ToList()) if (!user.ContainsKey(k)) o.Remove(k);
        if (o["wail2ban"] is JsonObject w) w.Remove("maxTrackedIps");
        return o;
    }

    public static JsonObject UserDefaults()
    {
        var d = new EdrConfig().ToJson();
        d.Remove("installedAt");
        d.Remove("allowProfilesInitialized");
        d.Remove("profilesOffered");
        d.Remove("quietProcesses");
        ((JsonObject)d["wail2ban"]!).Remove("maxTrackedIps");
        return d;
    }

    public static JsonObject Changes(JsonObject before, JsonObject now)
    {
        var d = new JsonObject();
        foreach (var (k, v) in now)
        {
            var old = before[k];
            if (v is JsonObject vo && old is JsonObject oo)
            {
                var inner = Changes(oo, vo);
                if (inner.Count > 0) d[k] = inner;
            }
            else if (JsonFile.ToText(v, false) != JsonFile.ToText(old, false)) d[k] = v?.DeepClone();
        }
        return d;
    }

    public static bool IsQuietName(string? s)
    {
        var clean = CleanQuietName(s);
        return clean.Length is > 0 and < 128 && clean != "*" && !clean.Contains('\\') && !clean.Contains('/');
    }

    public static string CleanQuietName(string? s)
    {
        var t = (s ?? "").Trim();
        if (t.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) t = t[..^4].Trim();
        return t;
    }

    public static bool IsDefenderMode(string s) => s is "audit" or "deep" or "untouched";

    public bool DefenderAudits => DefenderMode is "audit" or "deep";

    public static bool IsTime(string s) => TimeRx().IsMatch(s) && TimeSpan.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, out var t) && t < TimeSpan.FromDays(1);

    private static int Positive(int v, int fallback) => v > 0 ? v : fallback;

    public readonly record struct Range(int Min, int Max)
    {
        public int Clamp(int v, int fallback) => v <= 0 ? fallback : Math.Clamp(v, Min, Max);
    }

    public static class Limits
    {
        public static readonly Range FailCount = new(2, 1000);
        public static readonly Range WindowSeconds = new(60, 86_400);
        public static readonly Range MaxBanSeconds = new(300, 31_536_000);
    }

    public static (DateTime Prev, DateTime Next) ScanSlots(IEnumerable<string> times, DateTime now)
    {
        var spans = times.Select(t => TimeSpan.TryParse(t, System.Globalization.CultureInfo.InvariantCulture, out var s) ? s : (TimeSpan?)null)
                         .Where(s => s is not null).Select(s => s!.Value).ToList();
        if (spans.Count == 0) spans = [TimeSpan.FromHours(6), TimeSpan.FromHours(18)];
        var all = new[] { -1, 0, 1 }.SelectMany(d => spans.Select(t => now.Date.AddDays(d).Add(t))).Order().ToList();
        return (all.Last(x => x <= now), all.First(x => x > now));
    }

    [GeneratedRegex(@"^\d{1,2}:\d{2}$")]
    private static partial Regex TimeRx();

    [GeneratedRegex(@"^\d{1,3}[dh]$")]
    private static partial Regex LookbackRx();
}
