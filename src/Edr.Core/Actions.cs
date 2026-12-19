using System.Text.Json.Nodes;

namespace Edr.Core;

public enum ActionKind
{
    Flag, ItWasMe, Allow, AllowRule, AllowParent, AllowSigner, AllowParentEverywhere, AllowSubnet, TrustApp, MarkReviewed, MarkUnreviewed,
    BackToDetected, MoveToAllowed, AllowInDefender, OpenWindowsSecurity, BanIp, RemoveAllow, UpdateCve, ReadAdvisory, IgnoreCve, UpdateApp,
    UpdateAllApps, HideApp, ShowApp, UpdateAgain, UpdateTool, OpenUrl, ScanWithDefender, VirusTotal, CheckIpReputation, OpenLocation, CopyDetails, ExplainForDummies,
    TrustFolder, OpenIncident, Uninstall, UpdateAppAdmin, InstallAppFresh, OpenAppDownload, AllowProgram, AllowRoot, OpenFolder, AboutApp,
    RemoveRiskyAllows, CloseDoor, OpenDoor, RestoreAndTrust, SkipAutoUpdate, AutoUpdateAgain, LimitRdp,
}

public sealed record TrayAction(ActionKind Kind, string Label, bool Primary = false, bool Enabled = true, string? Arg = null, string Style = "");

public static class ActionBuilder
{
    private static readonly HashSet<ActionKind> AdminKinds =
    [
        ActionKind.Flag, ActionKind.Allow, ActionKind.AllowRule, ActionKind.AllowParent, ActionKind.AllowSigner, ActionKind.AllowParentEverywhere,
        ActionKind.AllowSubnet, ActionKind.TrustApp, ActionKind.BackToDetected, ActionKind.MoveToAllowed, ActionKind.AllowInDefender, ActionKind.BanIp,
        ActionKind.RemoveAllow, ActionKind.IgnoreCve, ActionKind.TrustFolder, ActionKind.UpdateTool, ActionKind.AllowProgram, ActionKind.AllowRoot,
        ActionKind.RemoveRiskyAllows, ActionKind.CloseDoor, ActionKind.OpenDoor, ActionKind.RestoreAndTrust, ActionKind.LimitRdp,
    ];

    public static readonly HashSet<ActionKind> BroadAllows =
        [ActionKind.AllowProgram, ActionKind.AllowRoot, ActionKind.AllowParent, ActionKind.AllowSigner, ActionKind.AllowParentEverywhere, ActionKind.TrustFolder];

    public static bool IsBroad(TrayAction a, Rec? e) =>
        BroadAllows.Contains(a.Kind) ||
        (a.Kind == ActionKind.AllowRule && e is not null && Ps.Eq(e.S("blade"), "sigma")) ||
        (a.Kind == ActionKind.AllowRule && e is not null && AllowRisk.IsWindowsTool(e.S("process"))) ||
        (a.Kind == ActionKind.Allow && e is not null && Ps.Eq(e.S("blade"), "sigma") && SigmaProcess.Of(e).Image.Length == 0) ||
        (a.Kind == ActionKind.Allow && e is not null && Ps.Eq(e.S("blade"), "sigma") && SigmaProcess.Of(e).Parent.Length == 0 && AllowRisk.IsWindowsTool(SigmaProcess.Of(e).Image));

    public static IReadOnlyList<(string Path, string Pid)> Lineage(Rec e)
    {
        var sigma = Ps.Eq(e.S("blade"), "sigma");
        var proc = sigma ? SigmaProcess.Of(e).Image : e.S("process");
        var par = ParentOf(e);
        var list = new List<(string, string)>();
        if (!sigma)
        {
            var anc = e.Strings("ancestors");
            var pids = e["ancestorPids"] is JsonArray a ? a.Select(Ps.Str).ToList() : [];
            for (var i = anc.Count - 1; i >= 0; i--) if (anc[i].Length > 0) list.Add((anc[i], i < pids.Count ? pids[i] : ""));
        }
        if (par.Length > 0) list.Add((par, e.S("parentPid")));
        if (proc.Length > 0) list.Add((proc, e.S("pid")));
        return list;
    }

    public static string ChainText(Rec e) => string.Join(" › ", Lineage(e).Select(x => Ps.Leaf(x.Path)));

    public static string? RootOf(Rec e)
    {
        if (Ps.Eq(e.S("blade"), "sigma")) return null;
        var chain = new[] { e.S("parent") }.Concat(e.Strings("ancestors")).Where(c => c.Length > 0).Take(Catalog.MaxAncestors).ToList();
        for (var i = chain.Count - 1; i >= 1; i--)
            if (!AllowRisk.IsWindowsTool(chain[i]) && !PatternRules.UnderFolder(chain[i], EdrPaths.SystemRoot)) return chain[i];
        return null;
    }

    public static bool NeedsAdmin(ActionKind k) => AdminKinds.Contains(k);

    public static (List<TrayAction> Main, List<TrayAction> More) MainChoices(IReadOnlyList<TrayAction> all)
    {
        var acts = all.Where(a => a.Kind != ActionKind.OpenIncident).ToList();
        var main = new List<TrayAction>();
        TrayAction? First(params ActionKind[] kinds) => acts.FirstOrDefault(a => kinds.Contains(a.Kind) && !main.Contains(a));
        void Take(TrayAction? a) { if (a is not null && main.Count < 3 && !main.Contains(a)) main.Add(a); }
        Take(First(ActionKind.RestoreAndTrust));
        if (First(ActionKind.ItWasMe) is { } me) { Take(me); Take(First(ActionKind.Flag)); }
        else if (First(ActionKind.LimitRdp) is { } limit) { Take(limit); Take(First(ActionKind.MarkReviewed, ActionKind.MarkUnreviewed)); Take(First(ActionKind.CloseDoor)); }
        else if (First(ActionKind.CloseDoor) is { } close) { Take(First(ActionKind.MarkReviewed, ActionKind.MarkUnreviewed)); Take(close); }
        else if (First(ActionKind.Flag) is { } flag && First(ActionKind.MarkReviewed) is { } later && First(ActionKind.TrustApp, ActionKind.Allow) is { } fine) { Take(fine); Take(flag); Take(later); }
        else if (First(ActionKind.TrustApp) is { } app) { Take(app); Take(First(ActionKind.MarkReviewed, ActionKind.MarkUnreviewed)); }
        else if (First(ActionKind.MarkReviewed, ActionKind.MarkUnreviewed) is { } ignore) { Take(ignore); Take(First(ActionKind.Allow)); }
        foreach (var a in acts.Where(a => a.Primary && a.Enabled)) { if (main.Count >= 2) break; Take(a); }
        foreach (var a in acts.Where(a => a.Enabled && a.Kind != ActionKind.ExplainForDummies)) { if (main.Count >= 2) break; Take(a); }
        Take(First(ActionKind.ExplainForDummies));
        if (main.Count == 0 && acts.Count > 0) Take(acts[0]);
        return (main, acts.Where(a => !main.Contains(a)).ToList());
    }

    public static List<TrayAction> For(IReadOnlyList<Row> rows, Func<string, string?> signerOf, Func<Rec, AllowProfile?> profileFor,
                                       Func<string, bool> parentAllowed, Func<Row, bool> ownCve, Func<Rec, bool> isReviewed,
                                       Func<Row, WingetFailure?>? appFailure = null, Func<Row, ItemLocation?>? locationOf = null)
    {
        var acts = new List<TrayAction>();
        if (rows.Count == 0) return acts;
        var r = rows[0];
        var same = rows.Where(x => x.Kind == r.Kind).ToList();
        var n = same.Count;
        var sfx = n > 1 ? $" ({n})" : "";
        var info = Catalog.Section(r.Sec == "overview" ? "edr" : r.Sec);
        var e = r.Ev;
        switch (r.Kind)
        {
            case "event" when e is not null && Ps.Eq(e.S("blade"), "exposure"):
                if (n == 1 && e.I("port") == RdpScope.Port) acts.Add(new(ActionKind.LimitRdp, "Limit to my network/VPN...", Primary: true, Style: "ok"));
                acts.Add(r.Muted ? new(ActionKind.MarkUnreviewed, "Show again") : new(ActionKind.MarkReviewed, "Ignore for now", Primary: true, Style: "ok"));
                if (n == 1 && Doors.IsClosable(e.I("port")))
                    acts.Add(new(ActionKind.CloseDoor, $"Close port {e.I("port")}...", Primary: true, Arg: e.I("port").ToString(System.Globalization.CultureInfo.InvariantCulture), Style: "danger"));
                break;
            case "event" when e is not null && Ps.Eq(e.S("blade"), "network"):
            {
                var vpnOk = Ps.Eq(e.S("kind"), "vpn") && !e.T("list");
                if (!vpnOk && AllowOp(e, "", signerOf) is { } op)
                    acts.Add(new(ActionKind.Allow, (op.Str("domain").Length > 0 ? $"Trust {Short(op.Str("domain"), 40)}" : $"Trust {op.Str("cidr")}") + sfx));
                AddReviewed();
                break;
            }
            case "event" when e is not null && Ps.Eq(e.S("blade"), "clipboard"):
                if (AllowOp(e, "", signerOf) is not null) acts.Add(new(ActionKind.Allow, $"Trust this text from {Short(Ps.Leaf(e.S("process")), 30)}{sfx}"));
                AddReviewed();
                break;
            case "event" or "fail":
            {
                if (r.Pinned)
                {
                    acts.Add(new(ActionKind.ItWasMe, $"Yes, it was me{sfx}", Primary: true, Style: "ok"));
                    acts.Add(new(ActionKind.Flag, r.Sec == "wail2ban" ? $"No - block this IP{sfx}" : $"No, it wasn't me{sfx}", Primary: true, Style: "danger"));
                }
                else acts.Add(new(ActionKind.Flag, info.Block + sfx, Primary: true, Style: r.Sec == "wail2ban" ? "danger" : ""));
                var par = e is null ? "" : ParentOf(e);
                var isRealtime = e is not null && Ps.Eq(e.S("blade"), "realtime");
                var isSigma = e is not null && Ps.Eq(e.S("blade"), "sigma");
                var allowLabel = isRealtime ? par.Length > 0 ? "Trust this chain" : $"Trust {Short(Ps.Leaf(e!.S("process")), 30)} for this rule"
                    : isSigma ? SigmaProcess.Of(e!).Image.Length > 0 ? $"Trust {Short(Ps.Leaf(SigmaProcess.Of(e!).Image), 30)} for this rule" : "Trust this rule..."
                    : info.Allow;
                acts.Add(new(ActionKind.Allow, allowLabel + sfx));
                if (r.Sec == "edr" && n == 1 && e is not null && isRealtime)
                {
                    var leaf = Ps.Leaf(e.S("process"));
                    if (e.T("rule") && e.T("process") && par.Length > 0)
                        acts.Add(new(ActionKind.AllowRule, $"Trust {leaf} for this rule" + (AllowRisk.IsWindowsTool(e.S("process")) ? "..." : "")));
                    if (e.T("process")) acts.Add(new(ActionKind.AllowProgram, $"Trust {leaf}..."));
                    if (par.Length > 0) acts.Add(new(ActionKind.AllowParent, $"Trust all {Ps.Leaf(par)} starts..."));
                    if (RootOf(e) is { } root && !Ps.Eq(root, par)) acts.Add(new(ActionKind.AllowRoot, $"Trust whole app {Ps.Leaf(root)}...", Arg: root));
                    var sg = signerOf(e.S("process"));
                    if (sg is not null && !PatternRules.IsUnsafeSigner(sg)) acts.Add(new(ActionKind.AllowSigner, $"Trust signer {Short(sg, 28)}...", Arg: sg));
                }
                if (r.Sec == "sigma" && n == 1 && e is not null && SigmaProcess.Of(e).Image.Length > 0) acts.Add(new(ActionKind.AllowRule, "Trust this rule everywhere..."));
                if (r.Sec == "sigma" && n == 1 && par.Length > 0) acts.Add(new(ActionKind.AllowParent, $"Trust all {Ps.Leaf(par)} starts..."));
                if (r.Sec is "edr" or "sigma" && e is not null && profileFor(e) is { } prof)
                    acts.Insert(0, new(ActionKind.TrustApp, $"Trust app: {prof.Name}", Primary: true, Arg: prof.Id, Style: "ok"));
                if (r.Sec is "edr" or "sigma" && n == 1 && par.Length > 0 && !parentAllowed(par))
                    acts.Add(new(ActionKind.AllowParentEverywhere, $"Trust {Ps.Leaf(par)} everywhere...", Arg: par));
                if (r.Sec is "edr" or "sigma" && n == 1 && e is not null)
                {
                    var proc = Ps.Eq(e.S("blade"), "sigma") ? SigmaProcess.Of(e).Image : e.S("process");
                    if ((DevFolderOf(proc) ?? DevFolderOf(par)) is { } dev) acts.Add(new(ActionKind.TrustFolder, $"Trust folder {dev}...", Arg: dev));
                }
                if (r.Sec == "wail2ban" && n == 1 && e is not null && Ps.Rx(@"^(\d+\.\d+\.\d+)\.\d+$").Match(e.S("ip")) is { Success: true } m)
                    acts.Add(new(ActionKind.AllowSubnet, $"Trust network {m.Groups[1].Value}.0/24"));
                if (!(r.Pinned && !r.Muted)) AddReviewed();
                break;
            }
            case "block":
                acts.Add(new(ActionKind.BackToDetected, $"Unblock{sfx}", Primary: true));
                acts.Add(new(ActionKind.MoveToAllowed, $"Trust{sfx}"));
                break;
            case "defender":
                if (CanTrustInDefender(e)) acts.Add(new(ActionKind.AllowInDefender, $"Trust in Defender{sfx}", Primary: true));
                acts.Add(new(ActionKind.OpenWindowsSecurity, "Open Windows Security", Primary: !CanTrustInDefender(e)));
                break;
            case "ban" or "banhist":
                if (r.Entry is null) acts.Add(new(ActionKind.BanIp, $"Block permanently{sfx}", Primary: true, Style: "danger"));
                acts.Add(new(ActionKind.MoveToAllowed, $"Trust IP{sfx}"));
                acts.Add(new(ActionKind.BackToDetected, $"Unblock{sfx}"));
                break;
            case "excl":
                acts.Add(new(ActionKind.RemoveAllow, $"Untrust{sfx}", Primary: true));
                break;
            case "builtin":
                acts.Add(new(ActionKind.RemoveAllow, "Built-in (games, anti-cheat, FreeEDR)", Enabled: false));
                break;
            case "cve":
                acts.Add(same.All(ownCve) ? new(ActionKind.UpdateCve, $"Update now{sfx}", Primary: true) : new(ActionKind.UpdateCve, "Belongs to another account", Enabled: false));
                if (n == 1 && r.Entry is not null) acts.Add(new(ActionKind.ReadAdvisory, "Read the advisory", Arg: AdvisoryUrl(r.Entry)));
                acts.Add(new(ActionKind.IgnoreCve, $"Ignore for now{sfx}"));
                if (n == 1 && r.Entry is { } cv && cv.S("package").Length > 0)
                    acts.Add(Uninstaller.PipBlocked(cv.S("package")) is { } why
                        ? new(ActionKind.Uninstall, $"Uninstall {Short(cv.S("package"), 40)} ({why})", Enabled: false)
                        : !ownCve(r) ? new(ActionKind.Uninstall, "Uninstall (belongs to another account)", Enabled: false)
                        : new(ActionKind.Uninstall, $"Uninstall {Short(cv.S("package"), 40)} (pip)..."));
                break;
            case "hist":
                if (r.Sec == "cve") acts.Add(same.All(ownCve) ? new(ActionKind.UpdateAgain, $"Update again{sfx}") : new(ActionKind.UpdateAgain, "Belongs to another account", Enabled: false));
                else acts.Add(new(ActionKind.UpdateAgain, $"Update again{sfx}"));
                acts.Add(new(ActionKind.BackToDetected, $"Show again{sfx}"));
                acts.Add(new(ActionKind.MoveToAllowed, $"Ignore for now{sfx}"));
                break;
            case "app":
            {
                var fix = n == 1 ? appFailure?.Invoke(r)?.Outcome.Fix ?? WingetFix.None : WingetFix.None;
                if (fix == WingetFix.AsAdmin) acts.Add(new(ActionKind.UpdateAppAdmin, "Update as administrator", Primary: true));
                if (fix == WingetFix.Reinstall) acts.Add(new(ActionKind.InstallAppFresh, "Install the new version", Primary: true));
                if (fix == WingetFix.Manual) acts.Add(new(ActionKind.OpenAppDownload, "Get it from the publisher", Primary: true));
                var fixFirst = fix is WingetFix.AsAdmin or WingetFix.Reinstall or WingetFix.Manual;
                acts.Add(new(ActionKind.UpdateApp, fixFirst ? $"Try the normal update again{sfx}" : $"Update now{sfx}", Primary: !fixFirst));
                acts.Add(new(ActionKind.UpdateAllApps, "Update all apps"));
                acts.Add(new(ActionKind.HideApp, $"Ignore for now{sfx}"));
                if (n == 1 && r.Entry is { } app && app.S("process").Length > 0)
                    acts.Add(new(ActionKind.Uninstall, $"Uninstall {Short(app.S("process"), 40)}...", Primary: fix == WingetFix.Reinstall));
                break;
            }
            case "hidden":
                acts.Add(new(ActionKind.ShowApp, $"Show again{sfx}", Primary: true));
                acts.Add(new(ActionKind.UpdateApp, $"Update now{sfx}"));
                if (n == 1 && r.Entry is { } hid && hid.S("process").Length > 0) acts.Add(new(ActionKind.Uninstall, $"Uninstall {Short(hid.S("process"), 40)}..."));
                break;
            case "sys":
                if (e is not null && Ps.Eq(e.S("kind"), "tool"))
                {
                    if (e.T("tool")) acts.Add(new(ActionKind.UpdateTool, $"Update {e.S("tool")} now", Primary: true, Arg: e.S("tool")));
                    if (e.T("url")) acts.Add(new(ActionKind.OpenUrl, "Open the release page", Arg: e.S("url")));
                }
                break;
        }
        if (n == 1 && r.Kind is "cve" or "hist" && r.Entry is { } cvf && CveFolder(cvf) is { } folder)
            acts.Add(new(ActionKind.OpenFolder, "Open the package folder", Arg: folder));
        if (n == 1 && r.Kind is "app" or "hidden" or "cve" or "hist" && locationOf?.Invoke(r) is { } loc)
        {
            var python = r.Kind is "cve" or "hist";
            if (loc.Program.Length > 0) acts.Add(new(ActionKind.OpenLocation, python ? "Open file location (Python)" : "Open file location", Arg: loc.Program));
            else if (loc.Folder.Length > 0 && !python) acts.Add(new(ActionKind.OpenFolder, "Open its folder", Arg: loc.Folder));
        }
        if (n == 1 && r.Kind is "app" or "hidden")
            acts.Add(new(ActionKind.AboutApp, "About this app"));
        if (e is not null && n == 1 && e.T("process") && IsAny(e.S("blade"), "realtime", "ioc", "yara", "defender", "network") && File.Exists(e.S("process")))
        {
            acts.Add(new(ActionKind.ScanWithDefender, "Scan with Microsoft Defender", Arg: e.S("process")));
            acts.Add(new(ActionKind.OpenLocation, "Open file location", Arg: e.S("process")));
        }
        if (n == 1 && r.Kind is not ("excl" or "builtin" or "sys" or "app" or "hidden" or "cve" or "hist") && (e ?? r.Entry) is { } target &&
            Lookups.VirusTotalTarget(target, FileExists) is { } vt)
            acts.Add(new(ActionKind.VirusTotal, "Scan with VirusTotal", Arg: vt.Arg));
        if (n == 1 && Lookups.ReputationIp(r) is { } repIp)
            acts.Add(new(ActionKind.CheckIpReputation, "Check IP reputation", Arg: repIp));
        if (e is not null && n == 1 && r.Kind is "event" or "fail" or "defender" or "sys")
        {
            acts.Add(new(ActionKind.OpenIncident, "Full incident", Arg: e.S("id")));
            acts.Add(new(ActionKind.ExplainForDummies, "Help me decide", Arg: e.S("id")));
        }
        acts.Add(new(ActionKind.CopyDetails, "Copy details"));
        return acts;

        void AddReviewed()
        {
            var events = same.SelectMany(x => x.Group.Count > 0 ? x.Group : x.Ev is not null ? [x.Ev] : []).ToList();
            acts.Add(events.Any(x => !isReviewed(x)) ? new(ActionKind.MarkReviewed, $"Ignore for now{sfx}") : new(ActionKind.MarkUnreviewed, $"Show again{sfx}"));
        }
    }

    private static readonly string[] DevNames =
        ["source", "sources", "repo", "repos", "repositories", "project", "projects", "dev", "develop", "development", "code", "coding", "git", "github", "src", "workspace", "workspaces"];

    private static readonly System.Text.RegularExpressions.Regex WordSplit =
        new(@"[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public static bool IsDevFolderName(string name) => WordSplit.Split(name).Any(t => t.Length > 0 && DevNames.Any(d => Ps.Eq(d, t)));

    internal static Func<string, bool> IsLocalFixedDrive { get; set; } = drive =>
    {
        try { return new DriveInfo(drive).DriveType == DriveType.Fixed; }
        catch (Exception e) when (e is ArgumentException or IOException) { return false; }
    };

    internal static Func<string, bool> IsProjectFolder { get; set; } = dir =>
    {
        try
        {
            if (Directory.Exists(Path.Combine(dir, ".git"))) return true;
            return Directory.EnumerateFiles(dir, "*.sln*").Any() || Directory.EnumerateDirectories(dir).Take(200).Count(d => Directory.Exists(Path.Combine(d, ".git"))) >= 2;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { return false; }
    };

    public sealed record CodeFolder(string Folder, IReadOnlyList<string> Projects, IReadOnlyList<Row> Rows);

    public static IReadOnlyList<CodeFolder> CodeFolders(IEnumerable<Row> rows)
    {
        var map = new Dictionary<string, (HashSet<string> Projects, List<Row> Rows)>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in rows)
        {
            if (r.Ev is not { } e || r.Muted) continue;
            var paths = Lineage(e).Select(l => l.Path).Reverse();
            foreach (var p in paths)
            {
                if (DevFolderOf(p) is not { } dev) continue;
                if (!map.TryGetValue(dev, out var g)) map[dev] = g = (new(StringComparer.OrdinalIgnoreCase), []);
                g.Rows.Add(r);
                var rest = p[dev.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
                if (rest.Length > 1) g.Projects.Add(rest[0]);
                break;
            }
        }
        return map.Where(kv => kv.Value.Rows.Count >= 2).OrderByDescending(kv => kv.Value.Rows.Count)
            .Select(kv => new CodeFolder(kv.Key, kv.Value.Projects.Order(StringComparer.OrdinalIgnoreCase).ToList(), kv.Value.Rows)).ToList();
    }

    public static string? DevFolderOf(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Ps.Rx(@"^[A-Za-z]:\\[^\\]+\\").IsMatch(path)) return null;
        var segs = path.Split('\\');
        var drive = segs[0];
        string[] system = [EdrPaths.SystemRoot, EdrPaths.ProgramFiles, EdrPaths.ProgramFilesX86, $@"{drive}\ProgramData", $@"{drive}\$Recycle.Bin", $@"{drive}\Recovery"];
        var top = $@"{drive}\{segs[1]}";
        if (system.Any(s => s.Length > 0 && Ps.Eq(s, top))) return null;
        string folder;
        var pr = EdrPaths.ProfilesRoot;
        if (pr.Length > 0 && Ps.Eq(pr, top))
        {
            if (segs.Length < 5 || !(IsDevFolderName(segs[3]) || IsProjectFolder($@"{top}\{segs[2]}\{segs[3]}"))) return null;
            folder = $@"{top}\{segs[2]}\{segs[3]}\";
        }
        else
        {
            if (segs.Length < 3 || !(IsDevFolderName(segs[1]) || IsProjectFolder(top))) return null;
            folder = top + "\\";
        }
        if (!IsLocalFixedDrive(drive + "\\")) return null;
        return TrustFolderOps(folder).All(PatternRules.IsValidOp) ? folder : null;
    }

    public static JsonObject[] TrustFolderOps(string folder)
    {
        var pat = PatternRules.EscapeWildcards(folder.TrimEnd('\\')) + @"\*";
        return
        [
            new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = pat, ["raw"] = folder },
            new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = "", ["parent"] = pat },
            new() { ["action"] = "exclude", ["blade"] = "sigma", ["title"] = "*", ["image"] = pat },
            new() { ["action"] = "exclude", ["blade"] = "sigma", ["title"] = "*", ["parent"] = pat },
        ];
    }

    public static string? CveFolder(Rec v)
    {
        var path = v.S("path").Replace('/', '\\');
        if (path.Length == 0 || !Path.IsPathRooted(path)) return null;
        var dir = Path.GetDirectoryName(path) ?? "";
        var site = Path.GetDirectoryName(dir) ?? "";
        var pkg = v.S("package");
        if (pkg.Length > 0 && site.Length > 0)
            foreach (var name in new[] { pkg, pkg.Replace('-', '_'), pkg.ToLowerInvariant(), pkg.Replace('-', '_').ToLowerInvariant() })
                if (DirExists(Path.Combine(site, name))) return Path.Combine(site, name);
        return DirExists(dir) ? dir : DirExists(site) ? site : null;
    }

    internal static Func<string, bool> DirExists { get; set; } = Directory.Exists;

    public static string ParentOf(Rec e)
    {
        var p = Ps.Eq(e.S("blade"), "sigma") ? SigmaProcess.Of(e).Parent : e.S("parent");
        return p.Trim() == "-" ? "" : p;
    }

    public static string AdvisoryUrl(Rec v)
    {
        var cve = v.S("cve");
        if (Ps.Rx(@"^CVE-\d{4}-\d+$").IsMatch(cve)) return $"https://nvd.nist.gov/vuln/detail/{cve}";
        var id = Ps.Rx(@"[^A-Za-z0-9\-_.:]").Replace(v.T("id") ? v.S("id") : cve, "");
        return $"https://osv.dev/vulnerability/{id}";
    }

    private static string Short(string s, int max) => s.Length > max ? s[..(max - 3)] + "..." : s;
    internal static Func<string, bool> FileExists { get; set; } = File.Exists;

    private static bool IsAny(string v, params string[] o) => o.Any(x => Ps.Eq(v, x));

    public static JsonObject? FlagOp(Rec? e)
    {
        if (e is null) return null;
        var b = e.S("blade");
        if (IsAny(b, "realtime", "ioc", "yara", "sweep"))
            return e.T("process") && Path.IsPathRooted(e.S("process")) ? new() { ["action"] = "block", ["blade"] = Ps.Eq(b, "sweep") ? "realtime" : b, ["image"] = e.S("process"), ["sha256"] = e.S("sha256"), ["title"] = e.S("title") } : null;
        if (Ps.Eq(b, "sigma")) return new() { ["action"] = "block", ["blade"] = "sigma", ["title"] = e.S("title") };
        if (Ps.Eq(b, "wail2ban") && e.T("ip")) return new() { ["action"] = "block", ["blade"] = "wail2ban", ["ip"] = e.S("ip") };
        return null;
    }

    public static JsonObject? AllowOp(Rec? e, string variant, Func<string, string?> signerOf)
    {
        if (e is null) return null;
        var p = e.S("process");
        switch (e.S("blade").ToLowerInvariant())
        {
            case "sweep":
                return p.Length > 0 && Path.IsPathRooted(p) ? new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = PatternRules.EscapeWildcards(p), ["raw"] = p } : null;
            case "realtime":
                if (variant == "root" && RootOf(e) is { } root)
                {
                    var depth = new[] { e.S("parent") }.Concat(e.Strings("ancestors")).Take(Catalog.MaxAncestors).ToList().FindIndex(c => Ps.Eq(c, root)) + 1;
                    return new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = "", ["parent"] = PatternRules.VersionlessPattern(root), ["parentSigner"] = SafeSigner(signerOf(root)), ["ancestors"] = Math.Max(1, depth) };
                }
                if (variant == "default" && p.Length > 0)
                {
                    var op = new JsonObject { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = e.T("rule") ? e.S("rule") : "*", ["image"] = PatternRules.VersionlessPattern(p), ["raw"] = p };
                    var par = e.S("parent");
                    if (par.Length > 0 && par != "-")
                    {
                        op["parent"] = PatternRules.VersionlessPattern(par);
                        op["ancestors"] = 1;
                        var above = e.Strings("ancestors").TakeWhile(a => a.Length > 0).Take(PatternRules.MaxChain).Select(PatternRules.VersionlessPattern).ToList();
                        if (above.Count > 0) op["chain"] = string.Join('|', above);
                    }
                    return op;
                }
                if (variant == "parent" && e.T("parent"))
                    return new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = "", ["parent"] = PatternRules.VersionlessPattern(e.S("parent")), ["parentSigner"] = SafeSigner(signerOf(e.S("parent"))) };
                if (variant == "signer")
                {
                    var sg = signerOf(p);
                    return sg is not null && !PatternRules.IsUnsafeSigner(sg) ? new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = "", ["parent"] = "", ["signer"] = sg } : null;
                }
                if (p.Length == 0) return null;
                return new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = variant == "rule" && e.T("rule") ? e.S("rule") : "*", ["image"] = PatternRules.EscapeWildcards(p), ["raw"] = p };
            case "ioc": return e.T("sha256") ? new() { ["action"] = "exclude", ["blade"] = "ioc", ["sha256"] = e.S("sha256"), ["image"] = p } : null;
            case "network":
                if (e.T("domain") && NetFeeds.NormalizeDomain(e.S("domain")) is { } dom)
                    return new() { ["action"] = "exclude", ["blade"] = "network", ["domain"] = dom, ["note"] = "added from the dashboard" };
                return Ip.Normalize(e.S("destIp")) is { } dip ? new() { ["action"] = "exclude", ["blade"] = "network", ["cidr"] = dip, ["note"] = "added from the dashboard" } : null;
            case "clipboard":
                return p.Length > 0 && Path.IsPathRooted(p) && ClipboardRules.IsRule(e.S("rule"))
                    ? new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = e.S("rule"), ["image"] = PatternRules.EscapeWildcards(p), ["raw"] = p }
                    : null;
            case "yara": return p.Length > 0 ? new() { ["action"] = "exclude", ["blade"] = "yara", ["image"] = PatternRules.EscapeWildcards(p), ["raw"] = p } : null;
            case "sigma":
            {
                var par = SigmaProcess.Of(e).Parent;
                if (variant == "parent" && par.Length > 0)
                    return new() { ["action"] = "exclude", ["blade"] = "sigma", ["title"] = "*", ["parent"] = PatternRules.VersionlessPattern(par), ["parentSigner"] = SafeSigner(signerOf(par)) };
                var img = SigmaProcess.Of(e).Image;
                if (variant == "default" && img.Length > 0)
                {
                    var op = new JsonObject { ["action"] = "exclude", ["blade"] = "sigma", ["title"] = e.S("title"), ["image"] = PatternRules.VersionlessPattern(img) };
                    if (par.Length > 0) op["parent"] = PatternRules.VersionlessPattern(par);
                    return op;
                }
                return new() { ["action"] = "exclude", ["blade"] = "sigma", ["title"] = e.S("title") };
            }
            case "wail2ban":
            {
                if (!e.T("ip")) return null;
                var c = e.S("ip");
                if (variant == "net" && Ps.Rx(@"^(\d+\.\d+\.\d+)\.\d+$").Match(c) is { Success: true } m) c = m.Groups[1].Value + ".0/24";
                return new() { ["action"] = "exclude", ["blade"] = "wail2ban", ["cidr"] = c, ["note"] = "added from the dashboard" };
            }
            case "defender":
                switch (Ps.Rx("-audit$").Replace(e.S("kind"), ""))
                {
                    case "asr": return new() { ["action"] = "exclude", ["blade"] = "defender", ["kind"] = "asr", ["path"] = e.T("path") ? e.S("path") : p };
                    case "cfa": return p.Length > 0 ? new() { ["action"] = "exclude", ["blade"] = "defender", ["kind"] = "cfa", ["path"] = p } : null;
                    case "malware": return ThreatIdOf(e) is { Length: > 0 } tid ? new() { ["action"] = "exclude", ["blade"] = "defender", ["kind"] = "threat", ["path"] = tid, ["note"] = e.S("threat") } : null;
                }
                break;
        }
        return null;
    }

    public static JsonObject? AllowOpFromBlock(Rec b) => b.S("blade").ToLowerInvariant() switch
    {
        "realtime" => new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = PatternRules.EscapeWildcards(b.S("image")), ["raw"] = b.S("image") },
        "ioc" when b.T("sha256") => new() { ["action"] = "exclude", ["blade"] = "ioc", ["sha256"] = b.S("sha256"), ["image"] = b.S("image") },
        "ioc" or "yara" => new() { ["action"] = "exclude", ["blade"] = "yara", ["image"] = PatternRules.EscapeWildcards(b.S("image")), ["raw"] = b.S("image") },
        "sigma" => new() { ["action"] = "exclude", ["blade"] = "sigma", ["title"] = b.S("title") },
        "wail2ban" => new() { ["action"] = "exclude", ["blade"] = "wail2ban", ["cidr"] = b.S("ip"), ["note"] = "added from the dashboard" },
        _ => null,
    };

    public static JsonObject[] ParentEverywhereOps(string parent, Func<string, string?> signerOf)
    {
        var pat = PatternRules.VersionlessPattern(parent);
        var sg = SafeSigner(signerOf(parent));
        return
        [
            new() { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = "", ["parent"] = pat, ["parentSigner"] = sg },
            new() { ["action"] = "exclude", ["blade"] = "sigma", ["title"] = "*", ["parent"] = pat, ["parentSigner"] = sg },
        ];
    }

    private static string SafeSigner(string? s) => s is not null && !PatternRules.IsUnsafeSigner(s) ? s : "";

    public sealed record PipCommand(string FilePath, string[] Arguments, string Display);

    public static (string File, string[] Pre) PythonLauncher(string safePython)
    {
        var m = Ps.Rx(@"^python(\d+\.\d+)$").Match(safePython);
        return m.Success ? ("py", [$"-{m.Groups[1].Value}"]) : (safePython, []);
    }

    public static string Quote(string s) => s.Contains(' ') ? $"\"{s}\"" : s;

    public static string SafePython(string? py)
    {
        if (string.IsNullOrWhiteSpace(py)) return "py";
        var p = py.Trim();
        if (Ps.Eq(p, "py") || Ps.Rx(@"^python(\d+(\.\d+)?)?$").IsMatch(p)) return p;
        if (Ps.Rx(@"['"";`$\x00-\x1f\x7f-\x9f]").IsMatch(p)) return "py";
        try
        {
            if (!Path.IsPathRooted(p) || Path.GetFullPath(p) != p || !Ps.Eq(Path.GetFileName(p), "python.exe") || !File.Exists(p)) return "py";
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return "py"; }
        return p;
    }

    public static bool OwnsCve(Rec v, string currentSid, string userProfile)
    {
        var owner = v.S("owner");
        if (owner.Length > 0 && Ps.Eq(owner, currentSid)) return true;
        var p = v.S("path");
        if (p.Length == 0 || Ps.Rx(@"['"";`$\x00-\x1f\x7f-\x9f]").IsMatch(p)) return false;
        try
        {
            var full = Path.GetFullPath(p.Replace('/', '\\')).TrimEnd('\\');
            foreach (var root in new[] { EdrPaths.ProgramFiles, EdrPaths.ProgramFilesX86, EdrPaths.SystemRoot }.Where(x => x.Length > 0))
            {
                var r = Path.GetFullPath(root).TrimEnd('\\');
                if (full.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase) || Ps.Eq(full, r)) return true;
            }
            if (owner.Length == 0 && userProfile.Length > 0)
            {
                var up = Path.GetFullPath(userProfile).TrimEnd('\\');
                if (full.StartsWith(up + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { }
        return false;
    }

    public static List<PipCommand> CveCommands(IEnumerable<Rec> items, string currentSid, string userProfile)
    {
        var targets = new Dictionary<string, (string Py, string Pkg, string Min)>(StringComparer.OrdinalIgnoreCase);
        var order = new List<string>();
        foreach (var v in items)
        {
            if (!OwnsCve(v, currentSid, userProfile)) continue;
            var pkg = v.T("fixPackage") ? v.S("fixPackage") : v.S("package");
            var py = v.T("python") ? v.S("python") : "py";
            var min = Ps.Eq(pkg, v.S("package")) ? v.S("fixed") : "";
            var k = $"{py}|{pkg}";
            if (!targets.TryGetValue(k, out var t)) { targets[k] = (py, pkg, min); order.Add(k); }
            else if (min.Length > 0 && PyVersion.Compare(min, t.Min) > 0) targets[k] = t with { Min = min };
        }
        return order.Select(k =>
        {
            var t = targets[k];
            var pkg = Ps.Rx(@"[^a-zA-Z0-9_\-.]").Replace(t.Pkg, "");
            var min = Ps.Rx(@"[^a-zA-Z0-9_\-.]").Replace(t.Min, "");
            var py = SafePython(t.Py);
            var spec = min.Length > 0 ? $"{pkg}>={min}" : pkg;
            var (file, pre) = PythonLauncher(py);
            string[] args = [.. pre, "-m", "pip", "install", "--upgrade", "--disable-pip-version-check", "--no-input", spec];
            return new PipCommand(file, args, $"{Quote(file)} {string.Join(' ', args)}");
        }).ToList();
    }

    public static bool IsValidWingetId(string id) => id.Length is > 0 and <= 128 && Ps.Rx(@"^[a-zA-Z0-9_\-.+]+$").IsMatch(id) && !id.StartsWith('-');

    public static string ThreatIdOf(Rec? e) => e is null ? "" : e.T("threatId") ? e.S("threatId") : Defender.ThreatIdFrom(e.S("detail"));

    public static bool CanTrustInDefender(Rec? e) =>
        e is null || !Defender.IsOwnAlert(e) && (!Ps.Eq(Ps.Rx("-audit$").Replace(e.S("kind"), ""), "malware") && !Ps.Eq(e.S("kind"), "own") || Ps.Eq(e.S("kind"), "malware") && ThreatIdOf(e).Length > 0);
}
