using System.Globalization;
using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed class ModelBuilder(EdrInputs inputs, ISignerLookup signers)
{
    private readonly EdrInputs _in = inputs;
    private readonly ISignerLookup _signers = new CachedSigners(signers, int.MaxValue, stamped: false);

    public static bool IsBuiltInBenign(Rec e) =>
        (Ps.Eq(e.S("blade"), "realtime") && Detection.BuiltInBenign(e.S("rule"), e.I("sysmonId"), e.S("process"), e.S("detail"), e.S("eventType")) is not null) ||
        (Ps.Eq(e.S("blade"), "sweep") && e.S("title").StartsWith("Unsigned program", StringComparison.Ordinal) && !Ps.Match(e.S("process"), @"\.(exe|dll|scr|com|cpl|sys)$"));

    public bool IsRetired(Rec e)
    {
        if (e.T("oldRule")) return true;
        var blade = e.S("blade");
        if (Ps.Eq(blade, "sigma") && Ps.Match(e.S("title"), @"\(Sysmon Alert\)$")) return true;
        return Ps.Eq(blade, "realtime") && e.T("rule") && _in.RuleNames.Count > 0 &&
               !Ps.Eq(e.S("rule"), "WMI persistence") && !_in.RuleNames.Contains(e.S("rule"));
    }

    public bool IsReviewed(Rec e) => e.T("legacy") || _in.Reviewed.Contains(e.S("id")) || IsKeptOpen(e) || IsRetired(e) || ConfirmedNetwork(e) is not null;

    public const string KeepPrefix = "keep:";

    public bool IsKeptOpen(Rec e) => Verdicts.IsSetupFinding(e) && e.S("key").Length > 0 && _in.Reviewed.Contains(KeepPrefix + e.S("key"));

    public const int ConfirmedNetworkDays = 30;

    private Dictionary<string, List<string>>? _confirmedLogins;

    public static string LoginNetworkKey(Rec e) => $"{e.S("user")}|{SignInRules.NetworkOf(e.S("ip"))}";

    public string LoginOwnerKey(Rec e) =>
        _in.OwnerOf(e.S("ip")) is { Length: > 0 } owner ? $"{e.S("user")}|{SignInRules.WideNetworkOf(e.S("ip"))}|{owner}" : "";

    public string? ConfirmedNetwork(Rec e)
    {
        if (!Ps.Eq(e.S("blade"), "wail2ban") || !Ps.Eq(e.S("kind"), "login") || e.S("ip").Length == 0 || _in.Reviewed.Contains(e.S("id"))) return null;
        if (_confirmedLogins is null)
        {
            _confirmedLogins = new(StringComparer.OrdinalIgnoreCase);
            foreach (var x in _in.Events.Where(x => Ps.Eq(x.S("blade"), "wail2ban") && Ps.Eq(x.S("kind"), "login") && _in.Reviewed.Contains(x.S("id"))))
                foreach (var k in new[] { LoginNetworkKey(x), LoginOwnerKey(x) }.Where(k => k.Length > 0))
                {
                    if (!_confirmedLogins.TryGetValue(k, out var list)) _confirmedLogins[k] = list = [];
                    list.Add(x.S("time"));
                }
        }
        if (!DateTime.TryParse(e.S("time"), CultureInfo.InvariantCulture, out var at)) return null;
        foreach (var (key, label) in new[] { (LoginNetworkKey(e), SignInRules.NetworkOf(e.S("ip"))), (LoginOwnerKey(e), $"{_in.OwnerOf(e.S("ip"))}, {SignInRules.WideNetworkOf(e.S("ip"))}") })
        {
            if (key.Length == 0 || !_confirmedLogins.TryGetValue(key, out var times)) continue;
            foreach (var t in times)
                if (DateTime.TryParse(t, CultureInfo.InvariantCulture, out var c) && Math.Abs((at - c).TotalDays) <= ConfirmedNetworkDays)
                    return label;
        }
        return null;
    }

    private bool AllReviewed(IEnumerable<Rec> members) => members.All(IsReviewed);

    public bool LaterBefore(IReadOnlyList<Rec> members)
    {
        var before = members.Where(IsReviewed).ToList();
        var now = members.Where(m => !IsReviewed(m)).ToList();
        if (before.Count == 0 || now.Count == 0) return false;
        static int Rank(Rec e) => Catalog.Rank(e.S("severity")) ?? 2;
        return now.Max(Rank) <= before.Max(Rank);
    }

    public bool ParentMatches(Rec r, IEnumerable<string> chain)
    {
        var n = Math.Max(1, r.I("ancestors"));
        foreach (var c in chain.Where(c => c.Length > 0).Take(n))
        {
            if (!Ps.Like(c, r.S("parent"))) continue;
            if (r.T("parentSigner") && !Ps.Eq(_signers.SignerOf(c), r.S("parentSigner"))) continue;
            return true;
        }
        return false;
    }

    public Rec? FindExclusion(Rec e)
    {
        var x = _in.Exclusions;
        switch (e.S("blade").ToLowerInvariant())
        {
            case "realtime":
            {
                string img = e.S("process"), par = e.S("parent"), rule = e.S("rule");
                foreach (var p in x["realtimePath"])
                    if (img.Length > 0 && p.T("prefix") && PatternRules.UnderFolder(img, p.S("prefix"))) return p;
                foreach (var r in x["realtime"])
                {
                    if (r.T("rule") && r.S("rule") != "*" && !Ps.Eq(r.S("rule"), rule)) continue;
                    if (r.T("image") && !Ps.Like(img, r.S("image"))) continue;
                    if (r.T("detail") && !Detection.DetailMatches(e.S("detail"), r.S("detail"), r.S("match").ToLowerInvariant())) continue;
                    if (r.T("parent") && !ParentMatches(r, [par, .. e.Strings("ancestors")])) continue;
                    if (r.T("chain") && !Detection.ChainMatches(r.S("chain"), e.Strings("ancestors"))) continue;
                    if (r.T("signer") && !Ps.Eq(_signers.SignerOf(img), r.S("signer"))) continue;
                    if (!r.T("image") && !r.T("parent") && !r.T("signer") && !r.T("detail")) continue;
                    return r;
                }
                break;
            }
            case "ioc":
                foreach (var r in x["ioc"]) if (e.T("sha256") && Ps.Eq(r.S("sha256"), e.S("sha256"))) return r;
                break;
            case "sweep":
                foreach (var r in x["ioc"]) if (e.T("sha256") && Ps.Eq(r.S("sha256"), e.S("sha256"))) return r;
                if (e.T("process"))
                    foreach (var r in x["realtime"])
                        if ((!r.T("rule") || r.S("rule") == "*") && r.T("image") && !r.T("parent") && !r.T("detail") && Ps.Like(e.S("process"), r.S("image"))) return r;
                break;
            case "yara":
                foreach (var r in x["yara"]) if (e.T("process") && Ps.Like(e.S("process"), r.S("image"))) return r;
                break;
            case "sigma":
            {
                var sp = SigmaProcess.Of(e);
                foreach (var r in x["sigma"])
                {
                    var anyRule = !r.T("title") || r.S("title") == "*";
                    if (!anyRule && !Ps.Eq(r.S("title"), e.S("title"))) continue;
                    if (r.T("parent") && !ParentMatches(r, [sp.Parent])) continue;
                    if (r.T("image") && (sp.Image.Length == 0 || !Ps.Like(sp.Image, r.S("image")))) continue;
                    if (r.T("detail") && (sp.CmdLine.Length == 0 || !Detection.DetailMatches(sp.CmdLine, r.S("detail"), r.S("match").ToLowerInvariant()))) continue;
                    if (anyRule && !r.T("parent") && !r.T("image") && !r.T("detail")) continue;
                    return r;
                }
                break;
            }
            case "wail2ban":
                if (e.T("ip")) foreach (var r in x["wail2ban"]) if (Ip.InCidr(e.S("ip"), r.S("cidr"))) return r;
                break;
            case "network":
                foreach (var r in x["network"])
                {
                    if (r.T("cidr") && e.T("destIp") && Ip.InCidr(e.S("destIp"), r.S("cidr"))) return r;
                    var host = e.T("destHost") ? e.S("destHost") : e.S("domain");
                    if (r.T("domain") && host.Length > 0 && (Ps.Eq(host, r.S("domain")) || host.EndsWith("." + r.S("domain"), StringComparison.OrdinalIgnoreCase))) return r;
                }
                break;
            case "clipboard":
                if (e.T("process") && e.T("rule"))
                    foreach (var r in x["realtime"])
                        if (r.S("rule") == e.S("rule") && r.T("image") && Ps.Like(e.S("process"), r.S("image"))) return r;
                break;
            case "defender":
                foreach (var r in x["defender"])
                {
                    if (Ps.Eq(r.S("kind"), "threat")) { if (ActionBuilder.ThreatIdOf(e) is { Length: > 0 } tid && Ps.Eq(r.S("path"), tid)) return r; }
                    else if (Ps.Eq(r.S("kind"), AuditKind(e.S("kind"))) && (Ps.Eq(r.S("path"), e.S("path")) || Ps.Eq(r.S("path"), e.S("process")))) return r;
                }
                break;
        }
        return null;
    }

    private static string AuditKind(string kind) => kind.EndsWith("-audit", StringComparison.OrdinalIgnoreCase) ? kind[..^6] : kind;

    public Rec? FindBlock(Rec e)
    {
        var b = e.S("blade");
        foreach (var k in _in.Blocks)
        {
            if (IsAny(b, "realtime", "ioc", "yara", "sweep"))
            {
                if (!IsAny(k.S("blade"), "realtime", "ioc", "yara")) continue;
                if ((e.T("process") && k.T("image") && Ps.Eq(k.S("image"), e.S("process"))) ||
                    (k.T("sha256") && e.T("sha256") && Ps.Eq(k.S("sha256"), e.S("sha256")))) return k;
            }
            else if (Ps.Eq(b, "sigma")) { if (Ps.Eq(k.S("blade"), "sigma") && Ps.Eq(k.S("title"), e.S("title"))) return k; }
            else if (Ps.Eq(b, "wail2ban")) { if (Ps.Eq(k.S("blade"), "wail2ban") && e.T("ip") && Ps.Eq(k.S("ip"), e.S("ip"))) return k; }
        }
        return null;
    }

    public Rec? FindCveExclusion(Rec v)
    {
        var ids = new[] { v.S("id"), v.S("cve") }.Concat(v.Strings("aliases")).Where(s => s.Length > 0).ToList();
        return _in.Exclusions["cve"].FirstOrDefault(x => ids.Any(i => Ps.Eq(i, x.S("cve"))));
    }

    private bool UpdatedSince(string sec, string key, DateTime since)
    {
        var latest = DateTime.Now.AddDays(1);
        return _in.History.Any(h => Ps.Eq(h.S("sec"), sec) && Ps.Eq(h.S("key"), key) && Ps.ToDate(h.S("time")) is { } t && t > since && t <= latest);
    }

    public static string ExclText(string list, Rec x)
    {
        switch (list)
        {
            case "realtimePath": return $"Any program under {x.S("prefix")}";
            case "realtime":
            {
                var what = new List<string>();
                if (x.T("image")) what.Add($"program {(x.T("raw") ? x.S("raw") : x.S("image"))}");
                if (x.T("parent"))
                    what.Add($"started by {x.S("parent")}{(x.I("ancestors") > 1 ? $" (up to {x.S("ancestors")} levels up)" : "")}{(x.T("parentSigner") ? $" signed by {x.S("parentSigner")}" : "")}");
                if (x.T("signer")) what.Add(x.T("image") ? $"signed by {x.S("signer")}" : $"every program signed by {x.S("signer")}");
                if (x.T("chain")) what.Add("which was started by " + string.Join(" ‹ ", Detection.ChainOf(x.S("chain")).Select(c => PatternRules.UnescapeWildcards(c))));
                if (x.T("detail")) what.Add(DetailText(x));
                var r = x.S("rule") == "*" || !x.T("rule") ? "all rules" : ClipboardRules.IsRule(x.S("rule")) ? $"clipboard check \"{x.S("rule")}\"" : $"rule \"{x.S("rule")}\"";
                return string.Join(", ", what) + "  -  " + r;
            }
            case "ioc": return $"{x.S("image")}  (SHA256 {x.S("sha256")})";
            case "yara": return x.T("raw") ? x.S("raw") : x.S("image");
            case "sigma":
            {
                var rule = !x.T("title") || x.S("title") == "*" ? "Any Sigma rule" : $"Rule \"{x.S("title")}\"";
                var parts = new List<string> { rule };
                if (x.T("image")) parts.Add($"program {x.S("image")}");
                if (x.T("parent")) parts.Add($"when started by {x.S("parent")}{(x.T("parentSigner") ? $" signed by {x.S("parentSigner")}" : "")}");
                if (x.T("detail")) parts.Add(DetailText(x));
                return string.Join(", ", parts);
            }
            case "wail2ban": return $"Never block {x.S("cidr")}{(x.T("note") ? $"  ({x.S("note")})" : "")}";
            case "network": return $"Not a threat: {(x.T("domain") ? $"{x.S("domain")} and its sub-domains" : x.S("cidr"))}{(x.T("note") ? $"  ({x.S("note")})" : "")}";
            case "cve": return $"{x.S("cve")}{(x.T("package") ? $" in {x.S("package")}" : "")}";
            case "defender":
                return Ps.Eq(x.S("kind"), "threat") ? $"Defender threat ID {x.S("path")}{(x.T("note") ? $" ({x.S("note")})" : "")}" : x.S("path");
        }
        return "";
    }

    private static string DetailText(Rec x) => x.S("match").ToLowerInvariant() switch
    {
        "exact" => $"command line is {Short(x.S("detail"), 160)}",
        "sha256" => $"exactly one known command line (fingerprint {x.S("detail")[..Math.Min(12, x.S("detail").Length)]}...)",
        "encoded-sha256" => $"exactly one known encoded script (fingerprint {x.S("detail")[..Math.Min(12, x.S("detail").Length)]}...)",
        _ => $"command line like {Short(x.S("detail"), 160)}",
    };

    public static string ExclType(string list, Rec x) => x.T("profile")
        ? $"Trusted app: {(Catalog.ProfileNames.TryGetValue(x.S("profile"), out var pn) ? pn : x.S("profile"))}"
        : list switch
    {
        "realtimePath" => "Folder",
        "realtime" => x.T("chain") || (x.T("image") && x.T("parent") && x.I("ancestors") <= 1) ? "This exact chain of programs"
                    : x.T("signer") && !x.T("image") ? "Publisher (digital signature)"
                    : x.T("parent") ? "Everything it starts (any version)"
                    : x.T("rule") && x.S("rule") != "*" ? "Program, one rule" : "Program, all rules",
        "ioc" => "File fingerprint (not malware)",
        "network" => x.T("domain") ? "Trusted domain" : "Trusted address",
        "yara" => "File skipped by YARA",
        "defender" => x.S("kind").ToLowerInvariant() switch
        {
            "cfa" => "Defender: Controlled folder access",
            "threat" => "Defender: threat trusted",
            _ => "Defender: ASR rules",
        },
        _ => "",
    };

    public static string Short(string? text, int max = 220)
    {
        var t = Ps.Rx(@"\s+").Replace(text ?? "", " ");
        return t.Length > max ? t[..(max - 3)] + "..." : t;
    }

    public static string FormatSev(string sev) => sev.Length > 0 ? "\u25CF " + sev : "";

    public static bool BeforeInstall(string? eventTime, string? installedAt) =>
        Ps.ToDate(eventTime) is { } t && Ps.ToDate(installedAt) is { } i && t < i;

    private bool IsHistory(Rec e) => e.T("beforeInstall") || (Ps.Eq(e.S("blade"), "sigma") && BeforeInstall(e.S("eventTime"), _in.Status?.S("installedAt")));

    public static string FormatWhen(string? value, string fmt = "ddd dd/MM HH:mm") =>
        string.IsNullOrEmpty(value) ? "never" : Ps.ToDate(value) is { } d ? d.ToString(fmt, CultureInfo.CurrentCulture) : value;

    private static string Minute(string s) => s.Length > 16 ? s[..16] : s;

    private static bool IsAny(string value, params string[] options) => options.Any(o => Ps.Eq(value, o));

    private static Row NewRow(string kind, string time, string sev, params string[] cols) =>
        new() { Kind = kind, Time = time, Sev = sev, Cols = cols };

    private sealed class Draft
    {
        public sealed class Section(SectionInfo info)
        {
            public SectionInfo Info { get; } = info;
            public List<Row>[] Rows { get; } = [[], [], []];
        }

        public Dictionary<string, Section> Sec { get; } = Catalog.Sections.ToDictionary(s => s.Key, s => new Section(s));
    }

    private static void Add(Draft m, string sec, int list, Row r) => m.Sec[sec].Rows[list].Add(r with { Sec = sec, List = list });

    private static List<List<T>> GroupBy<T>(IEnumerable<T> items, Func<T, string> key)
    {
        var map = new Dictionary<string, List<T>>(StringComparer.OrdinalIgnoreCase);
        var order = new List<List<T>>();
        foreach (var i in items)
        {
            var k = key(i);
            if (!map.TryGetValue(k, out var g)) { map[k] = g = []; order.Add(g); }
            g.Add(i);
        }
        return order;
    }

    private static List<Rec> ByTime(IEnumerable<Rec> items) => items.OrderBy(e => e.S("time"), Ps.Order).ToList();

    private Row EventRow(string sec, Rec rep, IReadOnlyList<Rec> members, int totalCount = 0)
    {
        var count = (totalCount > 0 ? totalCount : members.Count) + members.Sum(m => Math.Max(0, m.I("repeats")));
        var history = IsHistory(rep);
        var known = ConfirmedNetwork(rep);
        var pinned = Ps.Match(rep.S("title"), Catalog.ConfirmPattern) && !history && known is null;
        var title = (pinned ? "Was this you?   " : "") + rep.S("title");
        if (count > 1) title += $"   (x{count})";
        var detail = Short(rep.S("detail"));
        string[] cols = sec switch
        {
            "malware" => [FormatSev(rep.S("severity")), rep.S("time"), Catalog.BladeNames.GetValueOrDefault(rep.S("blade")) ?? "", title, Ps.Leaf(rep.S("process")), detail],
            "edr" => [FormatSev(rep.S("severity")), rep.S("time"), title, Ps.Leaf(rep.S("process")), Ps.Leaf(rep.S("parent")), detail],
            "wail2ban" => [rep.S("time"), rep.S("ip"), title, Ip.NetLabel(rep.S("ip"))],
            _ => SigmaCols(rep, title, detail),
        };
        var (verdict, why) = Verdicts.Of(rep, count, pinned, _signers.SignerOf, (ev, p, pa) => ProjectFolders.IsCalmEvent(ev, p, pa));
        if (verdict == Verdicts.NeedsYou && !pinned && !Verdicts.KeepsDanger(rep) && (Catalog.Rank(rep.S("severity")) ?? 2) < 4 && CommandOf(rep) is { Length: > 0 } cmd && CmdMakers().TryGetValue(NormCmd(cmd), out var maker))
            (verdict, why) = (Verdicts.ProbablyFine, $"The same command was also started by software with a valid digital signature ({maker}).");
        if (history)
            (verdict, why) = (Verdicts.Info, $"It happened {FormatWhen(rep.S("eventTime"), "dd MMM HH:mm")}, before FreeEDR was installed. Listed for reference: open it only if you do not recognise it.");
        if (known is not null)
            (verdict, why) = (Verdicts.Info, $"You already said a sign-in from this network ({known}) was you, within {ConfirmedNetworkDays} days.");
        var rank = Catalog.Rank(rep.S("severity")) ?? 2;
        var learned = !pinned && !history && rank < 4 && verdict == Verdicts.ProbablyFine && IsAny(rep.S("blade"), "realtime", "sigma") &&
                      members.Any(x => Calm.InLearningWeek(x.S("time"), _in.Status?.S("installedAt")));
        if (learned)
            (verdict, why) = (Verdicts.Info, $"Learned as normal in FreeEDR's first {Calm.LearningDays} days: done by software with a valid digital signature.");
        var autoClosed = !learned && !pinned && rank < 4 && Calm.IsStale(rep.S("time"), Now());
        if (verdict is Verdicts.NeedsYou or Verdicts.ProbablyFine && !pinned && IsWindowsTalkingToMicrosoft(rep, _in.OwnerOf(rep.S("destIp")), _signers.SignerOf))
            (verdict, why) = (Verdicts.Info, IsMicrosoftBuildTool(rep.S("process"))
                ? $"A Microsoft developer tool ({Ps.Leaf(rep.S("process"))}, signed by Microsoft) talked to a Microsoft server ({_in.OwnerOf(rep.S("destIp"))}), for example to download NuGet packages."
                : $"Windows' own rundll32 (signed by Microsoft) talked to a Microsoft server ({_in.OwnerOf(rep.S("destIp"))}).");
        return NewRow("event", rep.S("time"), rep.S("severity"), cols) with
        {
            Ev = rep, Group = members, Key = rep.S("id"), Pinned = pinned, Muted = learned || autoClosed || AllReviewed(members), PlainTitle = Plain.Title(rep),
            Verdict = verdict, VerdictWhy = autoClosed ? $"{why} No repeat for {Calm.AutoCloseDays} days, so it was moved to history by itself." : why,
            SeenBy = [Catalog.Module(rep.S("blade")).Name], Learned = learned, AutoClosed = autoClosed, LaterBefore = LaterBefore(members),
        };
    }

    private DateTime? _now;

    private DateTime Now() => _now ??= _in.Now ?? _in.Events.Select(e => Ps.ToDate(e.S("time"))).Where(d => d is not null).Max() ?? DateTime.Now;

    public static string MessageKey(string title) =>
        Ps.Rx(@"\b(check failed|works again|failed|is back|recovered|stopped|started again|restarted)\b").Replace(Ps.Rx(@"\d+").Replace(title, "#"), "~");

    private static readonly HashSet<string> SystemAccounts = new(StringComparer.OrdinalIgnoreCase) { @"NT AUTHORITY\SYSTEM", @"NT AUTHORITY\LOCAL SERVICE", @"NT AUTHORITY\NETWORK SERVICE" };

    public static bool IsWindowsTalkingToMicrosoft(Rec e, string owner, Func<string, string?> signerOf) =>
        Ps.Eq(e.S("blade"), "realtime") && e.I("sysmonId") == 3 && (IsWindowsRundll(e) || IsMicrosoftBuildTool(e.S("process"))) &&
        owner.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) && signerOf(e.S("process")) is { } s && s.StartsWith("Microsoft", StringComparison.Ordinal);

    private static bool IsWindowsRundll(Rec e) =>
        Ps.Eq(Ps.Leaf(e.S("process")), "rundll32.exe") && e.S("process").StartsWith(EdrPaths.SystemRoot + "\\", StringComparison.OrdinalIgnoreCase) && SystemAccounts.Contains(e.S("user"));

    public static bool IsMicrosoftBuildTool(string process) =>
        Ps.Match(Ps.Leaf(process), @"^(MSBuild|dotnet|VBCSCompiler|NuGet)\.exe$") &&
        (process.StartsWith(EdrPaths.ProgramFiles + "\\", StringComparison.OrdinalIgnoreCase) || process.StartsWith(EdrPaths.ProgramFilesX86 + "\\", StringComparison.OrdinalIgnoreCase));

    public static string WhenOf(Rec e)
    {
        var t = e.S("eventTime");
        if (t.Length >= 19 && Ps.ToDate(t[..19]) is { } d) return d.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        return e.S("time");
    }

    public static string NoticedLate(Rec e)
    {
        var happened = Ps.ToDate(WhenOf(e));
        var noticed = Ps.ToDate(e.S("time"));
        return happened is { } h && noticed is { } n && n - h > TimeSpan.FromMinutes(10)
            ? $"FreeEDR read it later, at {n:dd MMM HH:mm} (the engine was not running when it happened)"
            : "";
    }

    public static string ParentGuess(Rec e, IEnumerable<Rec> events)
    {
        var ppid = e.S("parentPid");
        if (ppid.Length == 0 || ActionBuilder.ParentOf(e).Length > 0) return "";
        var before = WhenOf(e);
        string best = "", bestTime = "";
        foreach (var x in events)
        {
            if (x.S("pid") != ppid || x.S("process").Length == 0 || x.I("sysmonId") != 1) continue;
            var t = WhenOf(x);
            if (string.CompareOrdinal(t, before) > 0 || string.CompareOrdinal(t, bestTime) < 0) continue;
            best = x.S("process"); bestTime = t;
        }
        return best;
    }

    public static string CommandOf(Rec e) =>
        Ps.Eq(e.S("blade"), "sigma") ? SigmaProcess.Of(e).CmdLine : Ps.Eq(e.S("blade"), "realtime") && e.I("sysmonId") == 1 ? e.S("detail") : "";

    private Dictionary<string, string>? _cmdMakers;

    private Dictionary<string, string> CmdMakers()
    {
        if (_cmdMakers is not null) return _cmdMakers;
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in _in.Events)
        {
            var cmd = CommandOf(e);
            if (cmd.Length < 12 || map.ContainsKey(NormCmd(cmd))) continue;
            var sigma = Ps.Eq(e.S("blade"), "sigma");
            var par = sigma ? SigmaProcess.Of(e).Parent : e.S("parent");
            if (par.Length == 0) continue;
            var proc = sigma ? SigmaProcess.Of(e).Image : e.S("process");
            if (Verdicts.TrustedMaker(proc, par, e.Strings("ancestors"), _signers.SignerOf) is { } maker) map[NormCmd(cmd)] = maker;
        }
        return _cmdMakers = map;
    }

    public static string NormCmd(string s) => Ps.Rx(@"\s+").Replace(s.Trim(), " ");

    private void Correlate(Draft m)
    {
        var edr = m.Sec["edr"].Rows[0];
        var byCmd = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < edr.Count; i++)
            if (edr[i].Ev is { } ev && ev.I("sysmonId") == 1) byCmd.TryAdd(NormCmd(ev.S("detail")), i);
        var wail = m.Sec["wail2ban"].Rows[0];
        var logins = Enumerable.Range(0, wail.Count).Where(i => wail[i].Kind == "event" && wail[i].Ev is { } ev && ev.T("ip")).ToList();
        var sigmaName = Catalog.Module("sigma").Name;
        var unmatched = new List<Row>();
        foreach (var s in m.Sec["sigma"].Rows[0])
        {
            if (s.Ev is null) { unmatched.Add(s); continue; }
            List<Row>? list = null;
            var at = -1;
            var cmd = SigmaProcess.Of(s.Ev).CmdLine;
            if (cmd.Length > 0 && byCmd.TryGetValue(NormCmd(cmd), out var hit)) { list = edr; at = hit; }
            else if (Ps.Match(s.Ev.S("title"), "Logon from Public IP|Remote .*Logon") && Ps.Rx(@"SrcIP:\s*([0-9a-fA-F\.:]+)").Match(s.Ev.S("detail")) is { Success: true } ipm)
            {
                at = logins.FirstOrDefault(i => Ps.Eq(wail[i].Ev!.S("ip"), ipm.Groups[1].Value), -1);
                if (at >= 0) list = wail;
            }
            else if (Calm.IsLiveTwin(s.Ev.S("title"), s.Ev.S("level"), s.Ev.S("detail")))
            {
                var rule = Calm.SysmonRuleName(s.Ev.S("detail"));
                var img = SigmaProcess.Of(s.Ev).Image;
                at = edr.FindIndex(r => r.Ev is { } ev && Ps.Eq(ev.S("rule"), rule) && Ps.Eq(ev.S("process"), img));
                if (at < 0) continue;
                list = edr;
            }
            if (list is null) { unmatched.Add(s); continue; }
            var into = list[at];
            var pinned = into.Pinned || (s.Pinned && !into.Muted);
            var muted = into.Muted && AllReviewed(s.Group);
            list[at] = into with
            {
                Related = [.. into.Related, .. s.Group],
                SeenBy = into.SeenBy.Contains(sigmaName) ? into.SeenBy : [.. into.SeenBy, sigmaName],
                Pinned = pinned,
                Muted = muted,
                Verdict = pinned && !muted ? Verdicts.NeedsYou : into.Verdict,
            };
        }
        var sigma = new List<Row>();
        var byStory = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in unmatched)
        {
            if (s.Ev is null || s.PlainTitle.Length == 0 || s.PlainTitle == s.Ev.S("title")) { sigma.Add(s); continue; }
            var t = s.Ev.T("eventTime") ? s.Ev.S("eventTime") : s.Ev.S("time");
            var key = $"{s.PlainTitle}|{t[..Math.Min(16, t.Length)]}|{s.Ev.S("computer")}";
            if (!byStory.TryGetValue(key, out var at)) { byStory[key] = sigma.Count; sigma.Add(s); continue; }
            var first = sigma[at];
            var muted = first.Muted && s.Muted;
            var pin = s.Pinned && !muted;
            sigma[at] = first with
            {
                Related = [.. first.Related, .. s.Group],
                Muted = muted,
                Pinned = first.Pinned || pin,
                Verdict = pin ? Verdicts.NeedsYou : first.Verdict,
            };
        }
        m.Sec["sigma"].Rows[0] = sigma;
    }

    private static string[] SigmaCols(Rec rep, string title, string detail)
    {
        var sp = SigmaProcess.Of(rep);
        return [FormatSev(rep.S("severity")), rep.S("time"), title, Ps.Leaf(sp.Image), Ps.Leaf(sp.Parent), detail];
    }

    public TrayModel Build()
    {
        var m = new Draft();
        var sys = new List<Rec>();
        var det = new Dictionary<string, List<Rec>> { ["malware"] = [], ["edr"] = [], ["sigma"] = [], ["wail2ban"] = [] };
        var defBlocked = new List<Rec>();
        var fails = new List<Rec>();
        var banHist = new List<Rec>();
        var logins = new List<Rec>();
        var blockEv = new Dictionary<string, List<Rec>>(StringComparer.OrdinalIgnoreCase);
        var exclEv = new Dictionary<string, List<Rec>>(StringComparer.OrdinalIgnoreCase);
        var avSeen = new HashSet<string>(StringComparer.Ordinal);
        string? claude = _in.Claude;

        foreach (var ev in _in.Events)
        {
            var e = ev;
            var b = e.S("blade");
            if (Ps.Eq(b, "system") || (Ps.Eq(b, "patch") && Ps.Eq(e.S("kind"), "tool"))) { sys.Add(e); continue; }
            if (Ps.Eq(b, "wail2ban"))
            {
                if (Ps.Eq(e.S("kind"), "fail")) fails.Add(e);
                else if (Ps.Eq(e.S("kind"), "login")) logins.Add(e);
                else if (e.T("ip") && e.T("expires")) banHist.Add(e);
                continue;
            }
            if (!IsAny(b, "realtime", "ioc", "yara", "sigma", "defender", "sweep", "exposure", "network", "clipboard")) continue;
            if (IsBuiltInBenign(e)) continue;
            if (claude is null)
            {
                var par = Ps.Eq(b, "sigma") ? SigmaProcess.Of(e).Parent : e.S("parent");
                claude = new[] { par }.Concat(e.Strings("ancestors")).FirstOrDefault(p => Ps.Match(p, @"\\claude\.exe$"));
                if (claude is not null) _in.Claude = claude;
            }
            if (Ps.Eq(b, "defender") && e.T("threat"))
                avSeen.Add($"{e.S("threat")}|{Minute(e.T("eventTime") ? e.S("eventTime") : e.S("time"))}");
            if (Ps.Eq(b, "sigma") && Ps.Match(e.S("title"), Catalog.DefenderSigmaTitles))
            {
                var tm = Ps.Rx(@"Threat: ([^\xA6]+)").Match(e.S("detail"));
                var threat = tm.Success ? tm.Groups[1].Value.Trim() : e.S("title");
                var t16 = Minute(e.T("eventTime") ? e.S("eventTime") : e.S("time"));
                if (!avSeen.Add($"{threat}|{t16}")) continue;
                e = new Rec(new JsonObject(Rec.NodeOptions)
                {
                    ["id"] = e.S("id"), ["time"] = e.S("time"), ["blade"] = "defender", ["kind"] = "malware", ["severity"] = e.S("severity"),
                    ["title"] = $"Defender detected malware: {threat}", ["threat"] = threat, ["process"] = SigmaProcess.Of(e).Image,
                    ["detail"] = e.S("detail"), ["eventTime"] = e.S("eventTime"),
                });
                b = "defender";
            }
            if (FindBlock(e) is { } bk) { AddTo(blockEv, bk.S("id"), e); continue; }
            if (FindExclusion(e) is { } x) { AddTo(exclEv, x.S("id"), e); continue; }
            if (Ps.Eq(b, "defender") && !IsAny(e.S("kind"), "asr-audit", "cfa-audit")) { defBlocked.Add(e); continue; }
            if (Ps.Eq(e.S("kind"), "blocked-start")) continue;
            det[Catalog.BladeSection[b]].Add(e);
        }

        foreach (var (pid, pe) in _in.EvictedPinned)
        {
            if (_in.Reviewed.Contains(pid)) continue;
            var b = pe.S("blade");
            if (!Catalog.BladeSection.TryGetValue(b, out var psec)) continue;
            var pkey = Ps.Eq(b, "sigma")
                ? $"sigma|{pe.S("title")}|{SigmaProcess.Of(pe).Image}|{SigmaProcess.Of(pe).Parent}"
                : $"{b}|{pe.S("title")}|{pe.S("process")}|{pe.S("parent")}";
            bool exists = det[psec].Any(e => {
                var k = Ps.Eq(e.S("blade"), "sigma")
                    ? $"sigma|{e.S("title")}|{SigmaProcess.Of(e).Image}|{SigmaProcess.Of(e).Parent}"
                    : $"{e.S("blade")}|{e.S("title")}|{e.S("process")}|{e.S("parent")}";
                return Ps.Eq(k, pkey);
            });
            if (!exists)
            {
                det[psec].Add(pe);
            }
        }

        foreach (var sec in new[] { "malware", "edr", "sigma", "wail2ban" })
        {
            var groups = GroupBy(det[sec], e => Ps.Eq(e.S("blade"), "sigma")
                ? $"sigma|{e.S("title")}|{SigmaProcess.Of(e).Image}|{SigmaProcess.Of(e).Parent}"
                : $"{e.S("blade")}|{e.S("title")}|{e.S("process")}|{e.S("parent")}");
            foreach (var g in groups)
            {
                var members = ByTime(g);
                var key = Ps.Eq(members[0].S("blade"), "sigma")
                    ? $"sigma|{members[0].S("title")}|{SigmaProcess.Of(members[0]).Image}|{SigmaProcess.Of(members[0]).Parent}"
                    : $"{members[0].S("blade")}|{members[0].S("title")}|{members[0].S("process")}|{members[0].S("parent")}";
                var total = members.Count + _in.EvictedCounts.GetValueOrDefault(key, 0);
                Add(m, sec, 0, EventRow(sec, members[^1], members, total));
            }
        }

        foreach (var bk in _in.Blocks)
        {
            var hits = blockEv.TryGetValue(bk.S("id"), out var h) ? ByTime(h) : [];
            var state = bk.S("note");
            if (bk.I("hits") != 0) state += $" Stopped {bk.S("hits")} time(s) since.";
            Row? r = null; var sec = "";
            switch (bk.S("blade").ToLowerInvariant())
            {
                case "realtime": r = NewRow("block", bk.S("added"), "", bk.S("added"), Ps.Leaf(bk.S("image")), bk.S("title"), state, bk.S("image")); sec = "edr"; break;
                case "ioc":
                case "yara": r = NewRow("block", bk.S("added"), "", bk.S("added"), bk.S("title"), Ps.Leaf(bk.S("image")), state, bk.S("image")); sec = "malware"; break;
                case "sigma": r = NewRow("block", bk.S("added"), "", bk.S("added"), bk.S("title"), hits.Count.ToString(CultureInfo.InvariantCulture), state); sec = "sigma"; break;
            }
            if (r is null) continue;
            Add(m, sec, 1, r with { Entry = bk, Key = bk.S("id"), Group = hits, Ev = hits.Count > 0 ? hits[^1] : null });
        }

        foreach (var g in GroupBy(defBlocked, e => $"{e.S("kind")}|{e.S("path")}|{e.S("process")}|{e.S("threat")}"))
        {
            var members = ByTime(g);
            var rep = members[^1];
            var key = $"defBlocked|{rep.S("kind")}|{rep.S("path")}|{rep.S("process")}|{rep.S("threat")}";
            var count = members.Count + _in.EvictedCounts.GetValueOrDefault(key, 0);
            var title = rep.S("title") + (count > 1 ? $"   (x{count})" : "");
            var r = NewRow("defender", rep.S("time"), rep.S("severity"), rep.S("time"), title, Ps.Leaf(rep.S("process")), "Blocked by Microsoft Defender",
                           rep.T("path") ? rep.S("path") : rep.S("detail"));
            Add(m, "malware", 1, r with { Ev = rep, Group = members, Key = rep.S("id") });
        }

        foreach (var (list, sec) in Catalog.ExclusionLists)
        {
            foreach (var x in _in.Exclusions[list])
            {
                var text = ExclText(list, x);
                string[] cols = sec switch
                {
                    "cve" => [x.S("added"), x.S("cve"), x.S("package")],
                    "wail2ban" => [x.S("added"), x.T("domain") ? x.S("domain") : x.S("cidr"), list == "network" ? $"Not a threat (network check){(x.T("note") ? $": {x.S("note")}" : "")}" : x.S("note")],
                    "sigma" => [x.S("added"), x.S("title")],
                    _ => [x.S("added"), text, ExclType(list, x)],
                };
                var r = NewRow("excl", x.S("added"), "", cols);
                Add(m, sec, 2, r with { Entry = x, ExclList = list, Key = x.S("id"), Note = text, Group = exclEv.TryGetValue(x.S("id"), out var ev) ? ev : [], Risk = AllowRisk.Of(list, x) ?? "" });
            }
        }
        foreach (var bi in _in.BuiltIn)
        {
            var r = NewRow("builtin", "", "", "built-in", $"Any program under {bi}", "Games / anti-cheat / EDR (Sysmon config)");
            Add(m, "edr", 2, r with { Key = $"builtin-{bi}", Note = $"Any program under {bi}" });
        }

        BuildWail2Ban(m, fails, logins, banHist);
        BuildCveAndApps(m);
        Correlate(m);

        var sections = new Dictionary<string, SectionModel>();
        var needsYou = new List<Row>();
        int attention = 0, pinnedTotal = 0;
        foreach (var (key, d) in m.Sec)
        {
            var rows = new IReadOnlyList<Row>[3];
            for (var i = 0; i < 3; i++)
            {
                rows[i] = d.Info.Key == "cve" && i == 0
                    ? d.Rows[i].OrderByDescending(r => Catalog.Rank(r.Sev) ?? -1).ThenBy(r => r.Entry?.S("package") ?? "", Ps.Order).ToList()
                    : d.Rows[i].OrderByDescending(r => r.Pinned && !r.Muted).ThenByDescending(r => r.Time, Ps.Order).ToList();
            }
            var open = rows[0].Where(r => !r.Muted).ToList();
            var serious = open.Count(r => d.Info.Key == "cve" || r.NeedsYou);
            var counted = d.Info.Key is "malware" or "edr" or "sigma" or "wail2ban";
            if (counted)
            {
                attention += serious;
                needsYou.AddRange(open.Where(r => r.NeedsYou));
            }
            pinnedTotal += open.Count(r => r.Pinned);
            sections[key] = new SectionModel(d.Info, rows, open.Count, d.Info.Security && serious > 0, counted ? serious : 0);
        }

        var messages = GroupBy(sys.OrderByDescending(e => e.S("time"), Ps.Order), e => MessageKey(e.S("title"))).Take(300)
            .Select(g =>
            {
                var e = g[0];
                var title = g.Count > 1 ? $"{e.S("title")}   (x{g.Count} since {Minute(g[^1].S("time"))})" : e.S("title");
                return NewRow("sys", e.S("time"), e.S("severity"), e.S("time"), title, Short(e.S("detail"), 200)) with { Ev = e, Key = e.S("id"), Sec = "overview", Group = g.Count > 1 ? g : [] };
            })
            .ToList();
        return new TrayModel(sections, messages, attention, pinnedTotal, claude,
            needsYou.OrderByDescending(r => r.Pinned).ThenByDescending(r => Catalog.Rank(r.Sev) ?? 0).ThenByDescending(r => r.Time, Ps.Order).ToList())
        {
            Learned = sections.Values.Sum(sm => sm.Rows[0].Count(r => r.Learned)),
        };
    }

    private void BuildWail2Ban(Draft m, List<Rec> fails, List<Rec> logins, List<Rec> banHist)
    {
        var bannedIp = new Dictionary<string, Rec>(StringComparer.OrdinalIgnoreCase);
        foreach (var b in _in.Status?.Child("wail2ban")?.Recs("banned") ?? []) bannedIp[b.S("ip")] = b;
        var perm = new Dictionary<string, Rec>(StringComparer.OrdinalIgnoreCase);
        foreach (var bk in _in.Blocks.Where(k => Ps.Eq(k.S("blade"), "wail2ban") && k.T("ip"))) perm[bk.S("ip")] = bk;
        var lastBan = new Dictionary<string, Rec>(StringComparer.OrdinalIgnoreCase);
        var lastBanOrder = new List<string>();
        foreach (var e in banHist)
        {
            var k = e.S("ip");
            if (!lastBan.TryGetValue(k, out var cur)) { lastBan[k] = e; lastBanOrder.Add(k); }
            else if (Ps.Order.Compare(e.S("time"), cur.S("time")) > 0) lastBan[k] = e;
        }
        foreach (var (k, ev) in _in.LastBans)
        {
            if (!lastBan.TryGetValue(k, out var cur)) { lastBan[k] = ev; lastBanOrder.Add(k); }
            else if (Ps.Order.Compare(ev.S("time"), cur.S("time")) > 0) lastBan[k] = ev;
        }

        foreach (var g in GroupBy(fails, e => e.S("ip")))
        {
            var ip = g[0].S("ip");
            if (bannedIp.ContainsKey(ip) || perm.ContainsKey(ip)) continue;
            if (FindExclusion(g[0]) is not null) continue;
            var since = lastBan.TryGetValue(ip, out var lb) ? lb.S("time") : "";
            var members = ByTime(g.Where(e => Ps.Order.Compare(e.S("time"), since) > 0));
            if (members.Count == 0) continue;
            var rep = members[^1];
            var failCount = members.Count + _in.EvictedCounts.GetValueOrDefault($"fail|{ip}", 0);
            var r = NewRow("fail", rep.S("time"), "Low", rep.S("time"), ip, $"{failCount} failed logon{(failCount != 1 ? "s" : "")}", Ip.NetLabel(ip));
            Add(m, "wail2ban", 0, r with
            {
                Ev = rep, Group = members, Key = $"fail-{ip}", Muted = AllReviewed(members),
                PlainTitle = $"{failCount} wrong password{(failCount != 1 ? "s" : "")} from {ip}",
                Verdict = Verdicts.Info,
                VerdictWhy = "Wrong passwords are counted; the password-guessing guard blocks the address after repeated failures.",
                SeenBy = [Catalog.Module("wail2ban").Name],
            });
        }
        foreach (var g in GroupBy(logins, e => $"{e.S("ip")}|{e.S("user")}"))
        {
            var members = ByTime(g);
            var rep = members[^1];
            if (perm.ContainsKey(rep.S("ip")) || FindExclusion(rep) is not null) continue;
            var key = $"login|{rep.S("ip")}|{rep.S("user")}";
            var total = members.Count + _in.EvictedCounts.GetValueOrDefault(key, 0);
            Add(m, "wail2ban", 0, EventRow("wail2ban", rep, members, total));
        }
        foreach (var ip in bannedIp.Keys.Concat(perm.Keys).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            bannedIp.TryGetValue(ip, out var b); perm.TryGetValue(ip, out var bk); lastBan.TryGetValue(ip, out var ev);
            var since = bk is not null ? bk.S("added") : ev is not null ? ev.S("time") : "";
            var until = bk is not null ? "Permanent" : b is not null ? b.S("expires") : "";
            var how = bk is not null ? "By you (permanent)" : "Automatic (failed logons)";
            var r = NewRow("ban", since, "", since, ip, until, b is not null ? b.S("strikes") : "", Ip.NetLabel(ip), how);
            Add(m, "wail2ban", 1, r with
            {
                Entry = bk, Ban = b, Key = $"ban-{ip}",
                Ev = ev ?? new Rec(new JsonObject(Rec.NodeOptions) { ["blade"] = "wail2ban", ["ip"] = ip, ["title"] = $"Blocked {ip}", ["time"] = since }),
            });
        }
        foreach (var ip in lastBanOrder)
        {
            if (bannedIp.ContainsKey(ip) || perm.ContainsKey(ip)) continue;
            var ev = lastBan[ip];
            if (FindExclusion(ev) is not null) continue;
            var r = NewRow("banhist", ev.S("time"), "", ev.S("time"), ip, $"Expired ({ev.S("expires")})", ev.S("strike"), Ip.NetLabel(ip), "Automatic - expired");
            Add(m, "wail2ban", 1, r with { Ev = ev, Muted = true, Key = $"hist-{ip}" });
        }
    }

    private void BuildCveAndApps(Draft m)
    {
        var scanned = Ps.ToDate(_in.Cve?.S("scanned")) ?? DateTime.MinValue;
        var open = (_in.Cve?.Recs("items") ?? []).Where(v => FindCveExclusion(v) is null && !UpdatedSince("cve", v.S("id"), scanned)).ToList();
        foreach (var g in GroupBy(open, v => $"{v.S("package")}|{v.S("version")}|{PipRoot(v.S("path"))}|{v.S("owner")}"))
        {
            var worst = g.OrderByDescending(v => Catalog.Rank(v.S("severity")) ?? 0).First();
            var fix = g.Select(v => v.S("fixed")).Where(f => f.Length > 0).Aggregate("", (a, b) => a.Length == 0 || PyVersion.Compare(b, a) > 0 ? b : a);
            var o = (JsonObject)worst.Obj.DeepClone();
            o["fixed"] = fix;
            o["holes"] = g.Count;
            if (g.Any(v => v.T("exploited"))) o["exploited"] = true;
            o["allIds"] = new JsonArray(g.Select(v => (JsonNode?)JsonValue.Create(v.S("cve"))).Distinct().ToArray());
            var v0 = new Rec(o);
            var r = NewRow("cve", FormatWhen(_in.Cve!.S("scanned"), "yyyy-MM-dd HH:mm:ss"), v0.S("severity"),
                           FormatSev(v0.S("severity")), v0.S("cve"), v0.S("package"), v0.S("version"), fix, Short(v0.S("summary"), 200));
            Add(m, "cve", 0, r with { Entry = v0, Key = $"cve-{v0.S("package")}-{v0.S("version")}-{PipRoot(v0.S("path"))}", Related = g });
        }

        var ignored = new HashSet<string>(_in.Ignored, StringComparer.OrdinalIgnoreCase);
        var checkedAt = _in.PatchChecked ?? DateTime.MinValue;
        foreach (var p in _in.PatchEvents)
        {
            if (ignored.Contains(p.S("appId"))) continue;
            if (UpdatedSince("apps", p.S("appId"), checkedAt)) continue;
            var r = NewRow("app", p.S("time"), "Info", p.S("process"), p.S("version"), p.S("latest"), p.S("appId"));
            Add(m, "apps", 0, r with { Entry = p, Ev = p, Key = $"app-{p.S("appId")}" });
        }
        foreach (var id in _in.Ignored)
        {
            var r = NewRow("hidden", "", "", id);
            Add(m, "apps", 2, r with { EntryId = id, Key = $"hidden-{id}" });
        }

        foreach (var hx in DistinctHistory(_in.History))
        {
            Row r;
            var sec = hx.S("sec");
            if (Ps.Eq(sec, "cve")) r = NewRow("hist", hx.S("time"), "", hx.S("time"), hx.S("cve"), hx.S("package"), hx.S("version"), hx.S("fixed"));
            else if (Ps.Eq(sec, "apps")) r = NewRow("hist", hx.S("time"), "", hx.S("time"), AppName(hx), hx.S("version"), hx.S("latest"));
            else continue;
            Add(m, sec.ToLowerInvariant(), 1, r with { Entry = hx, Key = hx.S("id") });
        }
    }

    public static string AppName(Rec app) =>
        app.S("name").Length > 0 ? app.S("name") : app.S("appId").Length > 0 ? app.S("appId") : app.S("process").Length > 0 ? Ps.Leaf(app.S("process")) : app.S("key");

    public static string HistoryKey(Rec h) => Ps.Eq(h.S("sec"), "cve")
        ? $"cve|{h.S("package")}|{h.S("version")}|{h.S("fixed")}"
        : $"{h.S("sec")}|{(h.S("appId").Length > 0 ? h.S("appId") : AppName(h))}|{h.S("latest")}";

    public static IEnumerable<Rec> DistinctHistory(IEnumerable<Rec> history) =>
        history.GroupBy(HistoryKey, StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            var newest = g.OrderByDescending(h => h.S("time"), Ps.Order).First();
            if (!Ps.Eq(newest.S("sec"), "cve")) return newest;
            var ids = g.Select(h => h.S("cve")).Where(c => c.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
            if (ids.Count < 2) return newest;
            var o = (System.Text.Json.Nodes.JsonObject)newest.Obj.DeepClone();
            o["cve"] = $"{ids.Count} security problems ({string.Join(", ", ids.Take(3))}{(ids.Count > 3 ? ", ..." : "")})";
            return new Rec(o);
        });

    public static string PipRoot(string path)
    {
        var p = path.Replace('/', '\\');
        var i = p.IndexOf(@"\site-packages\", StringComparison.OrdinalIgnoreCase);
        return i > 0 ? p[..i] : p;
    }

    private static void AddTo(Dictionary<string, List<Rec>> map, string key, Rec e)
    {
        if (!map.TryGetValue(key, out var l)) map[key] = l = [];
        l.Add(e);
    }

    public static bool EngineAlive(Rec? status, DateTime now) =>
        status is not null && status.T("heartbeat") && Ps.ToDate(status.S("heartbeat")) is { } hb && (now - hb).TotalSeconds < 90;

    public static Rec? PauseState(Rec? status, string blade) =>
        status is null ? null : blade == "edr" && !status.T("edr") ? status.Child("realtime") : status.Child(blade);

    public static string FormatUntil(Rec st)
    {
        var u = st.S("pausedUntil");
        if (Ps.Eq(u, Catalog.UntilResumed) || Ps.Eq(u, "until-resumed")) return "until you resume it";
        if (string.IsNullOrEmpty(u)) return "";
        return "until " + (Ps.ToDate(u) is { } d ? d.ToString("HH:mm", CultureInfo.CurrentCulture) : u);
    }

    public static IEnumerable<string> ModuleProblems(Rec st)
    {
        if (st.Child("modules") is not { } m) yield break;
        foreach (var (key, v) in m.Obj)
        {
            if (key == "heartbeat" || v is not JsonObject o) continue;
            var r = new Rec(o);
            if (r.T("ok")) continue;
            var list = r.Strings("problems");
            yield return $"{(r.S("name").Length > 0 ? r.S("name") : key)}: {(list.Count > 0 ? string.Join(" ", list) : "a check failed")}";
        }
    }

    public static Overall GetOverall(TrayModel? model, Rec? st, DateTime now)
    {
        if (!EngineAlive(st, now))
            return new("down", "Protection is OFF - FreeEDR engine is not running", "Open FreeEDR and click Restart engine, or restart the PC.");
        var edr = PauseState(st, "edr");
        var w2b = st!.Child("wail2ban");
        var problems = new List<string>();
        var sysmon = st.Child("sysmon");
        if (sysmon is null || !sysmon.T("ok")) problems.Add($"Sysmon sensor: {sysmon?.S("message")}");
        if (edr is not null && Ps.Eq(edr.S("state"), "error")) problems.Add($"EDR: {edr.S("error")}");
        if (w2b is not null && Ps.Eq(w2b.S("state"), "error")) problems.Add($"Password-guessing guard: {w2b.S("error")}");
        if (st.I("lagSeconds") >= 30) problems.Add($"Event processing lag: {st.I("lagSeconds")}s ({st.I("backlog")} queued)");
        problems.AddRange(ModuleProblems(st));
        if (problems.Count > 0) return new("down", "Protection has a problem", string.Join("  |  ", problems));

        var att = model?.Attention ?? 0;
        var act = (model?.NeedsYou.Count(r => Verdicts.Danger(r).Level == Verdicts.Act) ?? 0) + Verdicts.UrgentFixes(model).Count;
        var pausedNow = new List<string>();
        if (edr is not null && Ps.Eq(edr.S("state"), "paused")) pausedNow.Add($"All detection is paused {FormatUntil(edr)}");
        if (w2b is not null && Ps.Eq(w2b.S("state"), "paused")) pausedNow.Add($"Network & sign-ins is paused {FormatUntil(w2b)}");
        if (act > 0)
            return new("act", $"Act now: {act} thing{(act != 1 ? "s" : "")}",
                       (pausedNow.Count > 0 ? string.Join("; ", pausedNow) + ". " : "") + "Open FreeEDR: each card says in plain words what happened and what to do.");
        if (model is { Pinned: > 0 })
            return new("attention", $"Please confirm {model.Pinned} item{(model.Pinned != 1 ? "s" : "")}: was this you?",
                       "Logins from the internet, cleared logs or account changes. Answer \"Yes, it was me\" or \"No, it wasn't me\" for each one.");
        var cve = model?.Sec["cve"].Count ?? 0;
        var apps = model?.Sec["apps"].Count ?? 0;
        var paused = new List<string>();
        if (edr is not null && Ps.Eq(edr.S("state"), "paused")) paused.Add($"All detection is paused {FormatUntil(edr)}");
        else
            foreach (var (b, label) in Catalog.PauseLabels)
                if (st!.Child(b) is { } bs && Ps.Eq(bs.S("state"), "paused")) paused.Add($"{label} is paused {FormatUntil(bs)}");
        if (w2b is not null && Ps.Eq(w2b.S("state"), "paused")) paused.Add($"Network & sign-ins is paused {FormatUntil(w2b)}");
        if (paused.Count > 0) return new("paused", "Protection partly paused", string.Join("; ", paused) + ".");
        var scan = st.Child("scan");
        var check = model is { NeedsYou.Count: > 0 } ? model.NeedsYou.Count : att;
        var subOk = check > 0
            ? $"Nothing urgent. {check} alert{(check != 1 ? "s" : "")} to look at when you have time."
            : $"Nothing needs your attention. Last update: {FormatWhen(scan?.S("lastEnd"), "ddd HH:mm")}. Next: {FormatWhen(scan?.S("nextDue"), "ddd HH:mm")}.";
        if (scan?["ok"] is JsonValue ok && ok.TryGetValue(out bool okb) && !okb) subOk += $"  The last scan had problems: {scan.S("summary")}";
        var totalUpdates = cve + apps;
        if (totalUpdates > 0)
        {
            if (cve > 0 && apps > 0) subOk += $"  Python packages: {cve} update{(cve != 1 ? "s" : "")}, and {apps} app update{(apps != 1 ? "s" : "")} waiting in Updates.";
            else if (cve > 0) subOk += $"  Python packages: {cve} update{(cve != 1 ? "s" : "")} waiting in Updates.";
            else subOk += $"  {apps} app update{(apps != 1 ? "s" : "")} waiting in Updates.";
        }
        return new("ok", "You're protected", subOk);
    }
}
