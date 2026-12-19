using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using Avalonia.Input.Platform;
using Edr.Core;
using Edr.Core.Native;
using Edr.Tray.Services;
using Edr.Tray.Views;

namespace Edr.Tray;

public sealed class Controller
{
    public TrayState State { get; }
    public Commands Commands { get; }
    public Preferences Prefs { get; }
    public Insights Insights { get; }
    public WingetCheck Winget { get; }
    public AppUpdater Updater { get; }
    public Notifier? Notifier { get; set; }

    public Action<string, bool, string?, Action?>? Snack { get; set; }
    public Action? Changed { get; set; }

    public Action? RefreshRequested { get; set; }
    public Func<IClipboard?>? Clipboard { get; set; }

    private readonly CancellationTokenSource _closing = new();

    public CancellationToken Closing => _closing.Token;

    public void Close() => _closing.Cancel();

    public Controller(TrayState state)
    {
        State = state;
        Commands = new Commands(state);
        Prefs = new Preferences(state.Paths.PreferencesFile);
        Insights = new Insights(Path.Combine(state.Paths.LocalDir, "insights.json"));
        Winget = new WingetCheck(state);
        Updater = new AppUpdater(state.Paths, Prefs);
        Views.RowItem.AppFailure = AppFailureOf;
        Views.RowItem.CveFailure = CveFailureOf;
        Views.RowItem.LocationOf = Locations.Get;
        Views.RowItem.OwnerOf = ip => State.Inputs.OwnerOf(ip);
        Views.RowItem.UseOf = r => AllowHits.UseText(State.Inputs.Status, r, DateTime.Now);
        Commands.Slow = () => Say("Still waiting for the administrator step: its confirmation window may still be open, or a download is still running. " +
                                  "FreeEDR tells you the result when it finishes.");
    }

    public string UserProfile => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

    private void Refresh()
    {
        State.Dirty = true;
        if (RefreshRequested is { } r) r();
        else Changed?.Invoke();
    }

    public Action? ShowMessages { get; set; }
    public Action? ModeChanged { get; set; }
    public Action? ReviewRequested { get; set; }

    public void Say(string msg, bool error = false, string? actionLabel = null, Action? action = null)
    {
        if (actionLabel is null && ShowMessages is { } show && msg.Contains("All > Messages", StringComparison.Ordinal)) { actionLabel = "Show why"; action = show; }
        if (Snack is not null) Snack(msg, error, actionLabel, action);
        else Notifier?.Show(error ? "FreeEDR: not done" : "FreeEDR", msg, "page|home", []);
    }

    private async Task<bool> Send(IEnumerable<JsonObject?> ops, string title, string question, string yes, bool danger = false, bool undoable = true, string? doneText = null)
    {
        var list = ops.Where(o => o is not null).Select(o => o!).ToList();
        if (list.Count == 0) { Say($"{title}: there is nothing to change for this item.", true); return false; }
        var beforeX = State.Inputs.Exclusions.Values.SelectMany(v => v).Select(x => x.S("id")).ToHashSet(StringComparer.Ordinal);
        var beforeB = State.Inputs.Blocks.Select(b => b.S("id")).ToHashSet(StringComparer.Ordinal);
        var removed = list.Where(o => o.Str("action") == "unexclude")
                          .SelectMany(o => State.Inputs.Exclusions.SelectMany(kv => kv.Value.Where(x => x.S("id") == o.Str("id")).Select(x => ReAdd(kv.Key, x))))
                          .Where(o => o is not null).Select(o => o!).ToList();
        var banned = list.Where(o => o.Str("action") == "block" && o.Str("blade") == "wail2ban").Select(o => o.Str("ip")).ToList();
        var r = await Commands.Ops(list);
        if (r == CommandResult.Done && _acceptBroad)
            Insights.AcceptRisks(list.Where(o => o.Str("action") == "exclude").Select(o => AllowRisk.Key(o.Str("blade"), o)));
        _acceptBroad = false;
        if (r == CommandResult.Done && undoable)
            Say(doneText ?? $"{yes}: done.", false, "Undo", () => UndoLast(beforeX, beforeB, removed, banned).Observe());
        else Say(Commands.Explain(r), r != CommandResult.Done);
        if (r is CommandResult.Done or CommandResult.Incomplete or CommandResult.Unconfirmed) { await Task.Delay(1500); Refresh(); }
        return r == CommandResult.Done;
    }

    private static JsonObject? ReAdd(string list, Rec x)
    {
        var blade = list == "realtimePath" ? null : list;
        if (blade is null) return null;
        var op = new JsonObject { ["action"] = "exclude", ["blade"] = blade };
        foreach (var (k, v) in x.Obj) if (k is not ("id" or "added" or "hits") && v is not null) op[k] = v.DeepClone();
        return PatternRules.IsValidOp(op) ? op : null;
    }

    private async Task UndoLast(HashSet<string> beforeX, HashSet<string> beforeB, List<JsonObject> removed, List<string> banned)
    {
        var ops = new List<JsonObject?>();
        ops.AddRange(State.Inputs.Exclusions.Values.SelectMany(v => v).Where(x => !beforeX.Contains(x.S("id"))).Select(x => new JsonObject { ["action"] = "unexclude", ["id"] = x.S("id") }));
        ops.AddRange(State.Inputs.Blocks.Where(b => !beforeB.Contains(b.S("id"))).Select(b => new JsonObject { ["action"] = "unblock", ["id"] = b.S("id") }));
        ops.AddRange(banned.Where(ip => ip.Length > 0).Select(ip => new JsonObject { ["action"] = "unban", ["ip"] = ip }));
        ops.AddRange(removed);
        if (ops.Count == 0) { Say("Nothing to undo yet: the change has not shown up here. Wait a few seconds and try again from the item.", true); return; }
        await Send(ops, "Undo", "", "Undo", undoable: false);
    }

    public async Task<bool> ConfirmBroad(TrayAction a, Rec? e)
    {
        var what = a.Kind switch
        {
            ActionKind.AllowProgram => $"all of {Ps.Leaf(e?.S("process") ?? "this program")}",
            ActionKind.AllowRoot => $"the whole app {Ps.Leaf(a.Arg ?? "")} and everything it starts",
            ActionKind.AllowParent => $"everything {Ps.Leaf(e is null ? "" : ActionBuilder.ParentOf(e))} starts",
            ActionKind.AllowParentEverywhere => $"everything {Ps.Leaf(a.Arg ?? "")} starts, in every check",
            ActionKind.AllowSigner => $"every program signed by {a.Arg}",
            ActionKind.TrustFolder => $"everything in {a.Arg}",
            ActionKind.AllowRule when e is not null && Ps.Eq(e.S("blade"), "sigma") => "this rule for every program on this PC",
            ActionKind.Allow when e is not null && Ps.Eq(e.S("blade"), "sigma") && SigmaProcess.Of(e).Image.Length > 0 => $"{Ps.Leaf(SigmaProcess.Of(e).Image)} for this rule, whatever starts it",
            ActionKind.Allow when e is not null && Ps.Eq(e.S("blade"), "sigma") => "this rule for every program on this PC",
            _ => $"{Ps.Leaf(e?.S("process") ?? "this program")} for this rule, whatever starts it",
        };
        var exact = e is not null && Ps.Eq(e.S("blade"), "realtime") && ActionBuilder.ChainText(e) is { Length: > 0 } ct ? ct : null;
        var text = $"You are about to trust {what} - not only what you saw.\n\n" +
                   "Why this is risky:\n" +
                   "  •  Anything it does, now or later, is hidden from you.\n" +
                   "  •  If it is ever tricked, hijacked or replaced by malware, FreeEDR stays silent.\n" +
                   (a.Kind == ActionKind.TrustFolder ? "  •  This hides ALL activity in this folder, malware included.\n" : "") +
                   $"  •  If the Trusted page marks it risky, it ends by itself after {Calm.BroadAllowDays} days without use.\n" +
                   (exact is not null ? $"\nSafer: trust only this chain:\n  {exact}" : "");
        string[] choices = exact is not null ? ["Trust this chain", "Trust it all", "Cancel"] : ["Trust it all", "Cancel"];
        var pick = await Dialogs.Choose("This trusts a lot more than this alert", text, choices, danger: true, dangerIndex: Array.IndexOf(choices, "Trust it all"));
        if (pick < 0 || choices[pick] == "Cancel") return false;
        if (choices[pick] == "Trust this chain") { _exactInstead = true; return true; }
        return true;
    }

    private bool _exactInstead;
    private bool _acceptBroad;

    public Func<Rec, bool> IsOpenEvent()
    {
        var open = new HashSet<Rec>(ReferenceEqualityComparer.Instance);
        if (State.Model is { } m)
            foreach (var k in new[] { "malware", "edr", "sigma", "wail2ban" })
                if (m.Sec.TryGetValue(k, out var s))
                    foreach (var r in s.Rows[0].Where(r => r.NeedsYou))
                    {
                        if (r.Ev is not null) open.Add(r.Ev);
                        foreach (var g in r.Group) open.Add(g);
                    }
        return open.Contains;
    }

    public IEnumerable<Row> UnacceptedRisky() => AllowedRows().Where(r => r.Risk.Length > 0 && r.Entry is not null && !Insights.IsRiskAccepted(AllowRisk.Key(r.ExclList, r.Entry.Obj)));

    public void AcceptRisky(IEnumerable<Row> rows) => Insights.AcceptRisks(rows.Where(r => r.Entry is not null).Select(r => AllowRisk.Key(r.ExclList, r.Entry!.Obj)));

    public event Action? DoorsChanged;

    public async Task CloseDoor(int port, IReadOnlyList<Row> rows)
    {
        if (!Doors.IsClosable(port)) { Say("FreeEDR cannot close this port.", true); return; }
        var w = Doors.Warning(port);
        if (!await Dialogs.Confirm(w.Title, Doors.WarningText(port), $"Close port {port}", "Keep it open", danger: true,
                note: "Not sure? Keep it open and press Later. Nothing changes until you confirm.")) return;
        var r = await Commands.Admin(new() { ["action"] = "close-door", ["port"] = port });
        if (r == CommandResult.Done)
        {
            var evs = EventsOf(rows);
            State.SetReviewed(evs, true);
            Say($"Port {port} ({Doors.ServiceOf(port)}) is closed on every network.", false, "Open it again", () => OpenDoor(port).Observe());
        }
        else Say(Commands.Explain(r), true);
        DoorsChanged?.Invoke();
        Refresh();
    }

    public async Task OpenDoor(int port)
    {
        if (!Doors.IsClosable(port)) return;
        var r = await Commands.Admin(new() { ["action"] = "open-door", ["port"] = port });
        Say(r == CommandResult.Done ? $"Port {port} ({Doors.ServiceOf(port)}) is open again. FreeEDR reports it again if it is open to other networks." : Commands.Explain(r), r != CommandResult.Done);
        DoorsChanged?.Invoke();
        Refresh();
    }

    public List<string> RdpKeep()
    {
        var ev = State.Inputs.Events;
        var nets = ev.Where(e => Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "login") && State.Inputs.Reviewed.Contains(e.S("id"))).Select(e => SignInRules.NetworkOf(e.S("ip")));
        var gateways = ev.Where(e => Ps.Eq(e.S("blade"), "network") && Ps.Eq(e.S("kind"), "vpn") && e.S("destIp").Length > 0).Select(e => e.S("destIp") + "/32");
        return nets.Concat(gateways).Where(RdpScope.IsValidKeep).Distinct(StringComparer.OrdinalIgnoreCase).Take(RdpScope.MaxKeep).ToList();
    }

    public async Task LimitRdp(IReadOnlyList<Row> rows)
    {
        var keep = RdpKeep();
        if (!await Dialogs.Confirm("Limit Remote Desktop to your own network?", RdpScope.WarningText(keep), "Limit it", "Keep it as it is",
                note: "Not sure? Keep it and press Later. Nothing changes until you confirm.")) return;
        var r = await Commands.Admin(new() { ["action"] = "limit-rdp", ["keep"] = new System.Text.Json.Nodes.JsonArray(keep.Select(k => (System.Text.Json.Nodes.JsonNode?)k).ToArray()) });
        if (r == CommandResult.Done)
        {
            State.SetReviewed(EventsOf(rows), true);
            Say("Remote Desktop now only answers your own network.", false, "Undo", () => OpenDoor(RdpScope.Port).Observe());
        }
        else Say(Commands.Explain(r), true);
        DoorsChanged?.Invoke();
        Refresh();
    }

    public static List<Rec> EventsOf(IEnumerable<Row> rows) =>
        rows.SelectMany(r => (r.Group.Count > 0 ? r.Group : r.Ev is { } e && e.T("id") ? [e] : []).Concat(r.Related)).ToList();

    public Action<Row>? IncidentRequested { get; set; }

    public static string NameOf(Row r)
    {
        switch (r.Kind)
        {
            case "excl" or "builtin": return r.Note;
            case "block": return r.Entry!.T("image") ? r.Entry.S("image") : r.Entry.T("ip") ? r.Entry.S("ip") : r.Entry.S("title");
            case "cve": return $"{r.Entry!.S("cve")} in {r.Entry.S("package")} {r.Entry.S("version")}";
            case "hist": return r.Entry!.T("cve") ? $"{r.Entry.S("cve")} in {r.Entry.S("package")}" : r.Entry.S("name");
            case "hidden": return r.EntryId ?? "";
            case "app": return r.Entry!.S("process");
        }
        var e = r.Ev;
        if (e is null) return "";
        if (e.T("ip")) return e.S("ip");
        if (e.T("process") && !Ps.Eq(e.S("blade"), "sigma")) return $"{e.S("process")}  ({e.S("title")})";
        return e.S("title");
    }

    public IEnumerable<Row> AllowedRows() => State.Model is { } m ? m.Sec.Values.SelectMany(s => s.Rows[2]).Where(r => r.Kind == "excl") : [];

    public List<TrayAction> ActionsFor(IReadOnlyList<Row> rows)
    {
        var acts = ActionBuilder.For(rows, State.Signers.SignerOf,
            e => Profiles.FindFor(e, State.IsProfileOn, State.Signers), State.ParentAllowed,
            r => r.Entry is { } v && ActionBuilder.OwnsCve(v, State.CurrentSid, UserProfile), State.IsReviewed, AppFailureOf, Locations.Get);
        if (rows is [{ Ev: { } ev }] && EnforcedFor(ev.S("id")) is { } done && (done.T("quarantineId") || done.T("blockedIp")))
            acts.Insert(0, new TrayAction(ActionKind.RestoreAndTrust, "Restore and trust", Primary: true, Style: "ok"));
        if (rows is [{ Kind: "app" or "hidden", Entry: { } app }] && app.S("appId") is { Length: > 0 } appId && ActionBuilder.IsValidWingetId(appId))
            acts.Add(Prefs.IsAutoSkipped(appId) ? new TrayAction(ActionKind.AutoUpdateAgain, "Auto-update again", Arg: appId) : new TrayAction(ActionKind.SkipAutoUpdate, "Don't auto-update", Arg: appId));
        return acts;
    }

    public void SetAutoSkip(string id, bool skip)
    {
        var was = Prefs.IsAutoSkipped(id);
        if (was == skip) return;
        Prefs.AutoSkip = skip ? [.. Prefs.AutoSkip, id] : Prefs.AutoSkip.Where(x => !Ps.Eq(x, id)).ToList();
        AutoSkipChanged?.Invoke();
        Say(skip ? $"{id} is no longer updated by itself. You can still update it by hand." : $"{id} updates by itself again.", false, "Undo", () => SetAutoSkip(id, was));
        Refresh();
    }

    public event Action? AutoSkipChanged;

    public string ParentNameOf(Rec e) => ModelBuilder.ParentGuess(e, State.Inputs.Events);

    public Rec? EnforcedFor(string alertId)
    {
        if (alertId.Length == 0) return null;
        var events = State.Inputs.Events;
        Rec? hit = null;
        foreach (var e in events)
        {
            if (!Ps.Eq(e.S("blade"), "system")) continue;
            if (Ps.Eq(e.S("kind"), "enforced") && e.S("alertId") == alertId) hit = e;
            else if (hit is not null && Ps.Eq(e.S("action"), "restore") && e.S("quarantineId") == hit.S("quarantineId") && hit.T("quarantineId") && Ps.Eq(e.S("severity"), "Info")) hit = null;
        }
        return hit;
    }

    public async Task SetEnforce(string part, bool on)
    {
        var name = EnforceConfig.PartName(part);
        var r = await Commands.Admin(new() { ["action"] = "set-config", ["config"] = new JsonObject { ["enforceMode"] = new JsonObject { [part] = on } }, ["restart"] = false });
        Say(r == CommandResult.Done
            ? on ? $"{name} is now enforced: FreeEDR stops what it catches and keeps a copy you can restore." : $"{name} is back to monitor only: FreeEDR only detects and reports."
            : Commands.Explain(r), r != CommandResult.Done);
        await Task.Delay(800);
        Refresh();
    }

    public Locations Locations { get; } = new();

    public async Task Run(TrayAction a, IReadOnlyList<Row> rows)
    {
        if (rows.Count == 0 && a.Kind is not (ActionKind.UpdateTool or ActionKind.OpenUrl)) return;
        var same = rows.Where(x => x.Kind == rows[0].Kind).ToList();
        var sec = rows.Count > 0 ? rows[0].Sec : "";
        var names = Dialogs.Names(same.Select(NameOf));
        _acceptBroad = false;
        if (rows.Count > 0 && ActionBuilder.IsBroad(a, rows[0].Ev))
        {
            _exactInstead = false;
            if (!await ConfirmBroad(a, rows[0].Ev)) return;
            if (_exactInstead) a = new TrayAction(ActionKind.Allow, "Trust this chain");
            else _acceptBroad = true;
        }
        switch (a.Kind)
        {
            case ActionKind.ItWasMe:
            case ActionKind.MarkReviewed:
            {
                var evs = EventsOf(same);
                foreach (var e in evs) Insights.CountReview(e);
                State.SetReviewed(evs, true);
                Say(a.Kind == ActionKind.ItWasMe ? "Thanks - marked as yours." : "Moved to History. It comes back if it happens again.", false, "Undo", () =>
                {
                    foreach (var e in evs) Insights.UncountReview(e);
                    State.SetReviewed(evs, false);
                    Say("Undone.");
                    Refresh();
                });
                Refresh();
                break;
            }
            case ActionKind.KeepOpen:
            {
                var evs = EventsOf(same);
                State.SetKeptOpen(evs, true);
                Say("Kept open. FreeEDR warns again only if the setup changes.", false, "Undo", () =>
                {
                    State.SetKeptOpen(evs, false);
                    Say("Undone.");
                    Refresh();
                });
                Refresh();
                break;
            }
            case ActionKind.MarkUnreviewed:
            {
                var evs = EventsOf(same);
                State.SetReviewed(evs, false);
                Say(same.Count == 1 ? "Back in Open." : $"{same.Count} items are back in Open.", false, "Undo", () =>
                {
                    State.SetReviewed(evs, true);
                    Say("Undone.");
                    Refresh();
                });
                Refresh();
                break;
            }
            case ActionKind.Flag:
            case ActionKind.BanIp:
                await Flag(same, sec, names);
                break;
            case ActionKind.Allow: await Allow(same, sec, "default", names); break;
            case ActionKind.AllowRule: await Allow(same, sec, "rule", names); break;
            case ActionKind.AllowParent: await Allow(same, sec, "parent", names); break;
            case ActionKind.AllowSigner: await Allow(same, sec, "signer", names); break;
            case ActionKind.AllowSubnet: await Allow(same, sec, "net", names); break;
            case ActionKind.AllowProgram: await Allow(same, sec, "program", names); break;
            case ActionKind.AllowRoot: await Allow(same, sec, "root", names); break;
            case ActionKind.OpenFolder:
                if (!Shell.ShowInExplorer(a.Arg ?? "")) Say($"The folder no longer exists: {a.Arg}", true);
                break;
            case ActionKind.AboutApp: await AboutApp(rows[0]); break;
            case ActionKind.CloseDoor: await CloseDoor(int.TryParse(a.Arg, out var cp) ? cp : 0, same); break;
            case ActionKind.LimitRdp: await LimitRdp(same); break;
            case ActionKind.OpenDoor: await OpenDoor(int.TryParse(a.Arg, out var op) ? op : 0); break;
            case ActionKind.RemoveRiskyAllows:
            {
                var risky = AllowedRows().Where(r => r.Risk.Length > 0).ToList();
                if (risky.Count == 0) { Say("No risky trusts left."); break; }
                await Back(risky, "edr", Dialogs.Names(risky.Select(NameOf)));
                break;
            }
            case ActionKind.AllowInDefender: await Allow(same, sec, "default", names); break;
            case ActionKind.IgnoreCve: await Allow(same, sec, "default", names); break;
            case ActionKind.MoveToAllowed: await Allow(same, sec, "default", names); break;
            case ActionKind.AllowParentEverywhere:
            {
                var par = a.Arg!;
                await Send(ActionBuilder.ParentEverywhereOps(par, State.Signers.SignerOf), $"Trust {Ps.Leaf(par)} everywhere",
                    $"Trust everything {Ps.Leaf(par)} starts, in every check?\n\n{PatternRules.VersionlessPattern(par)}\n(* = any version)\n\nMalware checks and Defender still run.", "Trust");
                break;
            }
            case ActionKind.TrustApp: await SetProfiles(new() { [a.Arg!] = true }); break;
            case ActionKind.BackToDetected: await Back(same, sec, names); break;
            case ActionKind.RemoveAllow: await Back(same, sec, names); break;
            case ActionKind.RestoreAndTrust:
            {
                if (rows.FirstOrDefault()?.Ev is not { } ev || EnforcedFor(ev.S("id")) is not { } done) break;
                var restore = done.T("blockedIp") ? new JsonObject { ["action"] = "restore", ["ip"] = done.S("blockedIp") } : new JsonObject { ["action"] = "restore", ["id"] = done.S("quarantineId") };
                var ops = new List<JsonObject?> { restore, ActionBuilder.AllowOp(ev, "default", State.Signers.SignerOf) };
                await Send(ops, "Restore and trust", "", "Restore and trust", undoable: false);
                break;
            }
            case ActionKind.OpenWindowsSecurity:
                try { Process.Start(new ProcessStartInfo("windowsdefender://threat") { UseShellExecute = true }); }
                catch (System.ComponentModel.Win32Exception) { Say("Windows Security could not be opened. Open it from the Start menu: Windows Security > Virus & threat protection.", true); }
                break;
            case ActionKind.UpdateCve:
            case ActionKind.UpdateAgain when sec == "cve":
                await UpdateCve(same);
                break;
            case ActionKind.UpdateAgain:
            case ActionKind.UpdateApp:
                await UpdateApps(same);
                break;
            case ActionKind.UpdateAllApps: await UpdateApps(State.Model?.Sec["apps"].Rows[0] ?? [], all: true); break;
            case ActionKind.UpdateAppAdmin: await UpdateApps(same, AppUpdateMode.Admin); break;
            case ActionKind.InstallAppFresh: await UpdateApps(same, AppUpdateMode.Fresh); break;
            case ActionKind.OpenAppDownload: await OpenAppDownloads(same); break;
            case ActionKind.SkipAutoUpdate or ActionKind.AutoUpdateAgain when a.Arg is { Length: > 0 } skipId:
                SetAutoSkip(skipId, a.Kind == ActionKind.SkipAutoUpdate);
                break;
            case ActionKind.HideApp:
            {
                var hidden = new List<string>();
                foreach (var r in same)
                {
                    var id = r.Kind == "hist" ? r.Entry!.S("key") : r.Entry!.S("appId");
                    if (r.Kind == "hist") State.RemoveHistory(r.Entry!.S("id"));
                    State.SetAppHidden(id, true);
                    hidden.Add(id);
                }
                Say(hidden.Count == 1 ? "Hidden." : $"{hidden.Count} apps hidden.", false, "Undo", () =>
                {
                    foreach (var id in hidden) State.SetAppHidden(id, false);
                    Refresh();
                });
                Refresh();
                break;
            }
            case ActionKind.ShowApp:
                foreach (var r in same.Where(r => r.EntryId is not null)) State.SetAppHidden(r.EntryId!, false);
                Refresh();
                break;
            case ActionKind.ReadAdvisory: case ActionKind.OpenUrl:
                if (!Shell.OpenUrl(a.Arg ?? "")) Say("The web page could not be opened (no browser, or not an https:// address).", true);
                break;
            case ActionKind.UpdateTool: await UpdateTool(a.Arg ?? ""); break;
            case ActionKind.ScanWithDefender:
            {
                var file = a.Arg!;
                Say($"Microsoft Defender is scanning {Path.GetFileName(file)}. You are told the result when it finishes; if it finds something, Defender removes it.");
                var scan = await DefenderFileScan.Run(file);
                Say(DefenderFileScan.Describe(scan, file), !scan.Started || scan.TimedOut || scan.Exit is not (0 or 2));
                break;
            }
            case ActionKind.VirusTotal: await VirusTotal(a.Arg); break;
            case ActionKind.CheckIpReputation: CheckIpReputation(a.Arg ?? ""); break;
            case ActionKind.OpenLocation:
                if (!Shell.ShowInExplorer(a.Arg!)) Say($"The file no longer exists: {a.Arg}", true);
                break;
            case ActionKind.CopyDetails: await CopyDetails(rows[0]); break;
            case ActionKind.ExplainForDummies: await ExplainForDummies(rows[0]); break;
            case ActionKind.OpenIncident: IncidentRequested?.Invoke(rows[0]); break;
            case ActionKind.Uninstall: await Uninstall(rows[0]); break;
            case ActionKind.TrustFolder:
            {
                var dir = a.Arg ?? "";
                if (dir.Length == 0) break;
                _acceptBroad = true;
                await Send(ActionBuilder.TrustFolderOps(dir), "Trust folder",
                    $"Trust everything in:\n{dir}\n\nOnly for your own projects (code you build and test). Any program in this folder is trusted, also one an attacker drops there; FreeEDR will not warn about this trust again. Malware checks and Defender still run.", "Trust");
                break;
            }
        }
    }

    public bool CanRun(TrayAction a) => a.Enabled && !(Commands.Busy && ActionBuilder.NeedsAdmin(a.Kind));

    private bool _resolvingUninstall;

    private async Task Uninstall(Row r)
    {
        if (_resolvingUninstall) return;
        UninstallPlan? plan;
        if (r.Kind == "cve")
        {
            if (r.Entry is not { } v || !ActionBuilder.OwnsCve(v, State.CurrentSid, UserProfile)) { Say("This Python package belongs to another account, so FreeEDR does not uninstall it from here.", true); return; }
            plan = Uninstaller.ForPip(v);
            if (plan is null) { Say($"{v.S("package")} is not uninstalled from FreeEDR: {Uninstaller.PipBlocked(v.S("package"))}.", true); return; }
        }
        else
        {
            var name = r.Entry?.S("process") ?? "";
            var id = r.Kind == "hidden" ? r.EntryId ?? "" : r.Entry?.S("appId") ?? "";
            var version = r.Entry?.S("version") ?? "";
            if (name.Length == 0) { Say("This app has no name FreeEDR could look up. Open Settings > Apps > Installed apps to uninstall it.", true); return; }
            _resolvingUninstall = true;
            try { plan = await Task.Run(() => Uninstaller.Resolve(name, id, version, Uninstaller.ReadArp(), Uninstaller.ReadMsix, File.Exists)); }
            finally { _resolvingUninstall = false; }
        }
        var runs = plan.Where is UninstallWhere.Program or UninstallWhere.Pip ? $"\n\nIt runs:\n{plan.Display}" : "";
        string[] choices = plan.Where switch
        {
            UninstallWhere.Program => ["Run its uninstaller", "Open Programs and Features", "Cancel"],
            UninstallWhere.Pip => ["Uninstall with pip", "Cancel"],
            UninstallWhere.WindowsFeature => ["Open Windows features", "Cancel"],
            _ => ["Open Settings", "Cancel"],
        };
        var pick = await Dialogs.Choose($"Uninstall {plan.Name}", $"Where it is installed: {plan.Place}{runs}\n\n{plan.Note}", choices);
        if (pick < 0 || pick == choices.Length - 1) return;
        var opened = pick == 1 && plan.Where == UninstallWhere.Program ? Shell.ProgramsAndFeatures() : Shell.Uninstall(plan);
        if (opened != Shell.LaunchResult.Started)
        {
            Say(opened == Shell.LaunchResult.Cancelled ? "Nothing was uninstalled: the administrator approval was declined."
                : $"The uninstall could not be started. Open Settings > Apps > Installed apps and search for {plan.Name}.", opened != Shell.LaunchResult.Cancelled);
            return;
        }
        if (r.Kind != "cve") Winget.CheckSoon(TimeSpan.FromMinutes(5));
        Say(plan.Where switch
        {
            UninstallWhere.Program when pick == 1 => $"Programs and Features is open: select {plan.Name} and choose Uninstall. The update list is checked again in 5 minutes.",
            UninstallWhere.Program => $"{plan.Name}'s uninstaller started. Follow its steps; the update list is checked again in 5 minutes.",
            UninstallWhere.Pip => $"pip asks in its window before it removes {plan.Name}. The security list refreshes after the next scan.",
            UninstallWhere.WindowsFeature => $"Windows features is open: clear \"{plan.Name}\" and select OK.",
            UninstallWhere.OptionalFeature => $"Optional features is open: remove \"{plan.Name}\" there.",
            UninstallWhere.StoreApp => $"{plan.Name}'s page in Settings is open: select Uninstall.",
            _ => $"Installed apps is open: search for {plan.Name} and select Uninstall.",
        });
    }

    private async Task Flag(List<Row> rows, string sec, string names)
    {
        var ops = new List<JsonObject?>();
        foreach (var r in rows)
        {
            if (r.Kind == "ban" && r.Entry is not null) continue;
            ops.Add(ActionBuilder.FlagOp(r.Ev));
        }
        var blocks = State.Config.Wail2Ban.Block;
        var q = sec switch
        {
            "sigma" => $"Block:\n{names}\n\nIt moves to Blocked. This happened in the past, so there is nothing to stop.",
            "wail2ban" => blocks ? $"Ban:\n{names}\n\nBlocked in Windows Firewall until you unban it."
                                 : $"Ban:\n{names}\n\nReport-only mode is on: recorded now, blocked once you turn blocking on.",
            _ => $"Block:\n{names}\n\nIt moves to Blocked. FreeEDR does not stop it; use \"Scan with Microsoft Defender\" to remove it.",
        };
        var verb = sec == "wail2ban" ? "Block IP" : "Block";
        if (await Send(ops, verb, q, verb, danger: sec == "wail2ban", doneText: NotYouText(rows, sec, blocks)))
            State.SetReviewed(EventsOf(rows), true);
    }

    public static string? NotYouText(IReadOnlyList<Row> rows, string sec, bool blocks)
    {
        if (rows.Count != 1 || !rows[0].Pinned) return null;
        var answer = sec == "wail2ban" ? (blocks ? "Marked as not you and banned." : "Marked as not you. The ban starts once blocking is on.") : "Marked as not you.";
        var todo = Hints.For(rows[0].Ev).Do;
        return todo.Length > 0 ? $"{answer} Next: {ModelBuilder.Short(todo, 220)}" : $"{answer} Open the full incident to see what to do next.";
    }

    private async Task Allow(List<Row> rows, string sec, string variant, string names)
    {
        if (sec == "apps") return;
        var ops = new List<JsonObject?>();
        var hist = new List<Rec>();
        foreach (var r in rows)
        {
            JsonObject? op = null;
            switch (r.Kind)
            {
                case "block":
                    ops.Add(new() { ["action"] = "unblock", ["id"] = r.Entry!.S("id") });
                    op = ActionBuilder.AllowOpFromBlock(r.Entry);
                    break;
                case "ban" or "banhist":
                {
                    if (r.Entry is not null) ops.Add(new() { ["action"] = "unblock", ["id"] = r.Entry.S("id") });
                    var ip = r.Ban?.S("ip") is { Length: > 0 } b ? b : r.Entry?.S("ip") is { Length: > 0 } en ? en : r.Ev?.S("ip") ?? "";
                    if (ip.Length > 0) ops.Add(new() { ["action"] = "unban", ["ip"] = ip });
                    op = ActionBuilder.AllowOp(r.Ev, variant, State.Signers.SignerOf);
                    break;
                }
                case "cve":
                    foreach (var v in r.Related.Count > 0 ? r.Related : [r.Entry!])
                        ops.Add(new() { ["action"] = "exclude", ["blade"] = "cve", ["cve"] = v.S("id"), ["package"] = v.S("package") });
                    break;
                case "hist": op = new() { ["action"] = "exclude", ["blade"] = "cve", ["cve"] = r.Entry!.S("key"), ["package"] = r.Entry.S("package") }; hist.Add(r.Entry); break;
                default: op = ActionBuilder.AllowOp(r.Ev, variant, State.Signers.SignerOf); break;
            }
            if (op is not null) ops.Add(op);
        }
        if (!ops.Any(o => o?.Str("action") == "exclude")) { await Dialogs.Info("Trust", "This item cannot be trusted from here. For a Defender detection, use Windows Security."); return; }
        var signer = rows[0].Ev is { } ev ? State.Signers.SignerOf(ev.S("process")) : null;
        var q = sec switch
        {
            "malware" => $"Trust:\n{names}\n\nIt is no longer reported.",
            "edr" => $"Trust:\n{names}\n\n" + variant switch
            {
                "rule" => "Only for this rule.",
                "parent" => "Everything this program starts (any version).",
                "signer" => $"Every program signed by {signer}.",
                _ => "It is no longer reported.",
            },
            "sigma" => variant == "parent" ? $"Trust everything started by:\n{names}\n\nFor every Windows log rule." : $"Trust:\n{names}\n\nThis rule no longer reports it.",
            "cve" => $"Later:\n{names}\n\nNo longer listed as needing an update.",
            "wail2ban" => $"Trust:\n{names}\n\nNever banned; any ban is lifted.",
            _ => $"Trust:\n{names}",
        };
        var blade = rows[0].Ev?.S("blade") ?? "";
        if (Ps.Eq(blade, "network")) q = $"Trust:\n{names}\n\nConnections to it (and its sub-domains) are no longer reported.";
        if (Ps.Eq(blade, "clipboard")) q = $"Trust:\n{names}\n\nThis kind of copied text from this program is no longer reported.";
        var yes = sec == "cve" ? "Later" : "Trust";
        if (await Send(ops, yes, q, yes)) foreach (var h in hist) State.RemoveHistory(h.S("id"));
    }

    private async Task Back(List<Row> rows, string sec, string names)
    {
        var ops = new List<JsonObject?>();
        var local = new List<Row>();
        var networks = new List<string>();
        foreach (var r in rows)
        {
            switch (r.Kind)
            {
                case "block": ops.Add(new() { ["action"] = "unblock", ["id"] = r.Entry!.S("id") }); break;
                case "ban" or "banhist":
                {
                    var ip = r.Ban?.S("ip") is { Length: > 0 } b ? b : r.Entry?.S("ip") is { Length: > 0 } en ? en : r.Ev?.S("ip") ?? "";
                    if (r.Entry is not null) ops.Add(new() { ["action"] = "unblock", ["id"] = r.Entry.S("id") });
                    if (ip.Length > 0)
                    {
                        ops.Add(new() { ["action"] = "unban", ["ip"] = ip });
                        foreach (var x in State.Inputs.Exclusions["wail2ban"].Where(x => x.S("cidr") == ip || Ip.InCidr(ip, x.S("cidr"))))
                        {
                            ops.Add(new() { ["action"] = "unexclude", ["id"] = x.S("id") });
                            if (x.S("cidr") != ip && !networks.Contains(x.S("cidr"))) networks.Add(x.S("cidr"));
                        }
                    }
                    break;
                }
                case "excl":
                    ops.Add(new() { ["action"] = "unexclude", ["id"] = r.Entry!.S("id") });
                    break;
                case "hist" or "hidden": local.Add(r); break;
            }
        }
        if (ops.Count > 0)
        {
            var what = rows[0].Kind == "excl" ? "Untrust" : rows[0].Kind is "ban" or "banhist" ? "Unblock" : rows[0].Kind == "block" ? "Unblock" : "Show again";
            var yes = what;
            var also = networks.Count > 0
                ? $"\n\nThis also untrusts the network{(networks.Count > 1 ? "s" : "")} {string.Join(", ", networks)}."
                : "";
            if (!await Send(ops, what, $"{what}:\n{names}\n\nIt is reported again.{also}", yes)) return;
        }
        foreach (var r in local) { if (r.Kind == "hist") State.RemoveHistory(r.Entry!.S("id")); else if (r.EntryId is not null) State.SetAppHidden(r.EntryId, false); }
        State.SetReviewed(EventsOf(rows), false);
        Refresh();
    }

    public async Task<bool> SetProfiles(Dictionary<string, bool> want)
    {
        var ops = new List<JsonObject?>();
        var on = new List<string>();
        var off = new List<string>();
        foreach (var (id, enable) in want)
        {
            if (Profiles.Get(id) is not { } p) continue;
            var isOn = State.IsProfileOn(id);
            if (enable && !isOn) { ops.AddRange(Profiles.Ops(p)); on.Add(p.Name); }
            else if (!enable && isOn)
            {
                foreach (var l in new[] { "realtime", "sigma" })
                    foreach (var x in State.Inputs.Exclusions[l].Where(x => x.S("profile") == id)) ops.Add(new() { ["action"] = "unexclude", ["id"] = x.S("id") });
                off.Add(p.Name);
            }
        }
        if (ops.Count == 0) return true;
        var q = new StringBuilder();
        if (on.Count > 0) q.Append($"Trust (no more alerts from their normal work):\n{Dialogs.Names(on)}\n\n");
        if (off.Count > 0) q.Append($"Stop trusting (alerts are shown again):\n{Dialogs.Names(off)}\n\n");
        q.Append("You can change this again at any time under Trusted.");
        return await Send(ops, "Trusted apps", q.ToString(), on.Count > 0 && off.Count > 0 ? "Apply changes" : on.Count > 0 ? "Trust" : "Stop trusting");
    }

    public UpdateJobs Jobs { get; } = new();

    private readonly Dictionary<string, string> _cveFailures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _autoTried = new(StringComparer.OrdinalIgnoreCase);

    public static string CveKey(Rec v) => $"{v.S("python")}|{(v.T("fixPackage") ? v.S("fixPackage") : v.S("package"))}";

    public string? CveFailureOf(Row r) => r.Kind == "cve" && r.Entry is { } v && _cveFailures.TryGetValue(CveKey(v), out var why) ? why : null;

    private async Task UpdateCve(List<Row> rows, bool ask = true)
    {
        var own = rows.Where(r => r.Entry is not null && ActionBuilder.OwnsCve(r.Entry, State.CurrentSid, UserProfile)).ToList();
        var cmds = ActionBuilder.CveCommands(own.SelectMany(r => r.Kind == "cve" && r.Related.Count > 0 ? r.Related : [r.Entry!]), State.CurrentSid, UserProfile);
        if (cmds.Count == 0)
        {
            if (ask) Say("Nothing to update here: these packages belong to another account or have no fixed version.", true);
            return;
        }
        if (ask)
        {
            var pip = rows.Any(r => r.Entry is { } v && v.T("fixPackage") && !Ps.Eq(v.S("fixPackage"), v.S("package"))) ? "\n\nSome libraries are bundled inside pip, so pip itself is updated." : "";
            if (!await Dialogs.Confirm(cmds.Count == 1 ? "Install the fixed version" : $"Install {cmds.Count} fixed versions",
                    $"{string.Join("\n", cmds.Select(c => c.Display))}{pip}\n\nThey run one after the other in the background. Follow each one under Updates: FreeEDR checks the installed version afterwards and tells you what worked.",
                    "Update now")) return;
        }
        var queued = 0;
        foreach (var c in cmds)
        {
            if (Jobs.IsQueued(c.Display)) continue;
            var entries = own.SelectMany(r => r.Kind == "cve" && r.Related.Count > 0 ? r.Related : [r.Entry!])
                             .Where(v => ActionBuilder.CveCommands([v], State.CurrentSid, UserProfile).Any(x => x.FilePath == c.FilePath && x.Arguments[^1].Split(">=")[0] == c.Arguments[^1].Split(">=")[0]))
                             .ToList();
            Jobs.Enqueue(new UpdateJob { Name = c.Display, Kind = "pip", File = c.FilePath, Args = c.Arguments, After = j => AfterPip(j, c, entries, ask) });
            queued++;
        }
        Say(queued == 0 ? "These updates are already running." : $"{Ui.Plural(queued, "update")} started. You can follow {(queued == 1 ? "it" : "them")} at the top of Updates.");
        Refresh();
    }

    private async Task AfterPip(UpdateJob job, ActionBuilder.PipCommand c, List<Rec> entries, bool manual)
    {
        var spec = c.Arguments[^1];
        var parts = spec.Split(">=");
        var pkg = parts[0];
        var min = parts.Length > 1 ? parts[1] : "";
        var key = entries.Count > 0 ? CveKey(entries[0]) : pkg;
        if (job.State == JobState.Done)
        {
            var pre = c.Arguments.TakeWhile(a => a != "-m").ToArray();
            var show = await RunCapture(c.FilePath, [.. pre, "-m", "pip", "show", pkg], TimeSpan.FromSeconds(60));
            var ver = Ps.Rx(@"(?m)^Version:\s*(\S+)").Match(show ?? "") is { Success: true } m ? m.Groups[1].Value : "";
            if (ver.Length > 0 && (min.Length == 0 || PyVersion.Compare(ver, min) >= 0))
            {
                foreach (var v in entries) State.AddHistory("cve", v.S("id"), v);
                _cveFailures.Remove(key);
                job.Result = $"{pkg} is now {ver}. Fixed.";
                Say($"{pkg} updated to {ver}: its security problems are fixed.");
                Refresh();
                return;
            }
            job.State = JobState.Failed;
            job.Result = ver.Length > 0 ? $"pip finished, but {pkg} is still {ver} (needs {min} or newer). Another program may pin the old version." : $"pip finished, but {pkg} could not be found afterwards.";
        }
        _cveFailures[key] = job.Result;
        Say($"{pkg} was not updated: {job.Result}", true);
        if (!manual) _autoTried[key] = DateTime.Now;
        Refresh();
    }

    private static Task<string?> RunCapture(string file, string[] args, TimeSpan timeout) => Task.Run(() =>
    {
        try
        {
            var psi = new ProcessStartInfo(file) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8 };
            psi.Environment["PYTHONIOENCODING"] = "utf-8";
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) return null;
            var o = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit((int)timeout.TotalMilliseconds)) { ProcessKill.Tree(p); return null; }
            return o.Wait(TimeSpan.FromSeconds(5)) ? o.Result : null;
        }
        catch (System.ComponentModel.Win32Exception) { return null; }
    });

    public void AutoUpdates()
    {
        if (State.Model is not { } m || Jobs.Busy) return;
        var now = DateTime.Now;
        bool Due(string key) => !_autoTried.TryGetValue(key, out var t) || now - t > TimeSpan.FromHours(20);
        if (Prefs.AutoCve)
        {
            var rows = m.Sec["cve"].Rows[0].Where(r => !r.Muted && r.Entry is { } v && ActionBuilder.OwnsCve(v, State.CurrentSid, UserProfile) && Due(CveKey(v))).ToList();
            if (rows.Count > 0)
            {
                foreach (var r in rows) _autoTried[CveKey(r.Entry!)] = now;
                UpdateCve(rows, ask: false).Observe();
                return;
            }
        }
        if (Prefs.AutoApps && !Winget.Running)
        {
            var apps = m.Sec["apps"].Rows[0].Where(r => r.Entry is { } e && !Prefs.IsAutoSkipped(e.S("appId")) && AppFailureOf(r) is not { Outcome.Permanent: true } &&
                                                       Due($"app|{e.S("appId")}|{e.S("latest")}")).ToList();
            if (apps.Count > 0)
            {
                foreach (var r in apps) _autoTried[$"app|{r.Entry!.S("appId")}|{r.Entry.S("latest")}"] = now;
                UpdateApps(apps, ask: false).Observe();
            }
        }
    }

    public enum AppUpdateMode { Upgrade, Admin, Fresh }

    private static string AppIdOf(Row r) => r.Kind == "hidden" ? r.EntryId ?? "" : r.Kind == "hist" ? r.Entry!.S("key") : r.Entry?.S("appId") ?? "";

    public WingetFailure? AppFailureOf(Row r) => r.Kind == "app" && r.Entry is { } e ? Prefs.AppFailure(e.S("appId"), e.S("latest")) : null;

    private async Task UpdateApps(IEnumerable<Row> rows, AppUpdateMode mode = AppUpdateMode.Upgrade, bool all = false, bool ask = true)
    {
        var list = rows.ToList();
        var skipped = all ? list.Where(r => AppFailureOf(r) is { Outcome.Permanent: true }).ToList() : [];
        list = list.Except(skipped).ToList();
        var targets = list.Select(r => (Row: r, Id: AppIdOf(r), Latest: r.Entry?.S("latest") ?? ""))
                          .Where(t => ActionBuilder.IsValidWingetId(t.Id)).DistinctBy(t => t.Id.ToLowerInvariant()).ToList();
        var skipNote = skipped.Count > 0
            ? $"\n\nLeft out because winget cannot update them this way (see their line for what to do):\n{Dialogs.Names(skipped.Select(NameOf))}" : "";
        if (targets.Count == 0)
        {
            if (ask) Say(skipped.Count > 0 ? $"Nothing to update the normal way: {string.Join(", ", skipped.Select(NameOf))} need another fix - select one to see what to do." : "There is no app with a winget ID to update.", true);
            return;
        }
        var names = Dialogs.Names(targets.Select(t => NameOf(t.Row)).Where(n => n.Length > 0).DefaultIfEmpty(string.Join(", ", targets.Select(t => t.Id))));
        if (ask)
        {
            var (title, text, yes, note) = mode switch
            {
                AppUpdateMode.Admin => ("Update as administrator", $"Update with winget, with administrator rights:\n{names}\n\nThe normal update failed because it needs administrator rights.", "Update as administrator", "Windows asks for administrator approval."),
                AppUpdateMode.Fresh => ("Install the new version", $"Install the newest version with winget:\n{names}\n\nwinget cannot update the installed copy in place, so it installs the new version as a fresh install (winget install --force). " +
                                        "Recommended first: uninstall the current version (right-click > Uninstall), so you do not end up with two copies.", "Install", (string?)null),
                _ => (targets.Count == 1 ? "Update app" : $"Update {targets.Count} apps", $"Update with winget:\n{names}\n\nThey run one after the other in the background; follow each one at the top of Updates. Some installers ask for administrator approval or close the app while it updates. " +
                      $"An update that fails is marked on its line with the reason and what to do.{skipNote}", "Update now", (string?)null),
            };
            if (!await Dialogs.Confirm(title, text, yes, note: note)) return;
        }
        var verb = mode == AppUpdateMode.Fresh ? "install" : "upgrade";
        var queued = 0;
        foreach (var t in targets)
        {
            string[] args = mode == AppUpdateMode.Fresh
                ? [verb, "--id", t.Id, "-e", "--force", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"]
                : [verb, "--id", t.Id, "-e", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"];
            var name = NameOf(t.Row) is { Length: > 0 } n ? n : t.Id;
            if (Jobs.IsQueued(name)) continue;
            if (t.Row.Kind == "hidden") State.SetAppHidden(t.Id, false);
            var row = t.Row;
            var id = t.Id;
            var latest = t.Latest;
            Jobs.Enqueue(new UpdateJob { Name = name, Kind = "winget", File = "winget.exe", Args = args, Elevated = mode == AppUpdateMode.Admin, After = j => AfterWinget(j, row, id, latest, name) });
            queued++;
        }
        Say(queued == 0 ? "These updates are already running." : $"{Ui.Plural(queued, "app update")} started. Follow {(queued == 1 ? "it" : "them")} at the top of Updates.");
        Refresh();
    }

    private async Task AfterWinget(UpdateJob job, Row r, string id, string latest, string name)
    {
        var code = job.ExitCode;
        if (job.ExitCode == -1 && job.State == JobState.Failed) { Say($"{name} was not updated: {job.Result}", true); return; }
        Prefs.SetAppFailure(id, latest, code);
        var o = WingetResult.Explain(code);
        if (o.Ok)
        {
            if (r.Kind is "app" or "hist") State.AddHistory("apps", id, r.Entry!);
            job.State = JobState.Done;
            job.Result = o.Fix == WingetFix.Restart ? $"Updated ({o.Why.ToLowerInvariant()})." : "Updated.";
            Say(o.Fix == WingetFix.Restart ? $"{name} updated ({o.Why.ToLowerInvariant()})." : $"{name} updated.");
        }
        else
        {
            job.State = JobState.Failed;
            job.Result = $"{o.Why} ({WingetResult.Hex(code)}). {WingetResult.Advice(o.Fix, name)}".Trim();
            Say($"{name} was not updated: {job.Result}", true);
        }
        Winget.CheckSoon(o.Ok ? TimeSpan.FromSeconds(20) : TimeSpan.FromMinutes(2));
        Refresh();
        if (o.Fix == WingetFix.Manual &&
            await Dialogs.Confirm("Get it from the publisher",
                $"winget cannot update {name} automatically: the new version is published only as a different kind of installer than the one on this PC. " +
                "FreeEDR can open the publisher's download page in your browser: download the new version there and run its installer.", "Open the download page", "Not now"))
            await OpenAppDownloads([r]);
    }

    public async Task AboutApp(Row r)
    {
        var name = r.Entry?.S("process") ?? r.EntryId ?? "";
        var id = AppIdOf(r);
        var version = r.Entry?.S("version") ?? "";
        Say($"Looking up {(name.Length > 0 ? name : id)}...");
        var arp = await Task.Run(() => Uninstaller.FindArp(name, version, Uninstaller.ReadArp()));
        var folder = arp is null ? null : await Task.Run(() => Uninstaller.FolderOf(arp, Directory.Exists));
        var show = ActionBuilder.IsValidWingetId(id) ? await Task.Run(() => WingetCheck.Show(id)) : null;
        var info = WingetPage.Fields(show?.Split('\n') ?? []);
        var lines = new List<string>();
        void Add(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) lines.Add($"{k}: {v.Trim()}"); }
        Add("Name", info.GetValueOrDefault("Found") ?? name);
        Add("Publisher", info.GetValueOrDefault("Publisher") ?? arp?.Publisher);
        Add("Installed version", version.Length > 0 ? version : arp?.DisplayVersion);
        Add("Available", r.Entry?.S("latest"));
        Add("winget ID", id);
        Add("What it is", info.GetValueOrDefault("Description") ?? info.GetValueOrDefault("Short Description"));
        Add("Installed in", folder ?? (arp is null ? "not found in Installed apps (it may be a part of another app, or a Store app)" : "the installer did not record a folder"));
        if (arp is not null) Add("Listed in Installed apps as", arp.DisplayName + (arp.PerUser ? " (this account only)" : ""));
        var page = WingetPage.Pick(show?.Split('\n') ?? [], name);
        var choices = new List<string>();
        if (folder is not null) choices.Add("Open its folder");
        if (page.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) choices.Add("Open its web page");
        choices.Add("Close");
        var pick = await Dialogs.Choose(name.Length > 0 ? name : id, string.Join("\n", lines), [.. choices]);
        if (pick < 0 || choices[pick] == "Close") return;
        if (choices[pick] == "Open its folder" && !Shell.ShowInExplorer(folder!)) Say("The folder could not be opened.", true);
        if (choices[pick] == "Open its web page" && !Shell.OpenUrl(page)) Say("The web page could not be opened (no web browser is set up).", true);
    }

    private async Task OpenAppDownloads(IReadOnlyList<Row> rows)
    {
        var targets = rows.Select(r => (Row: r, Id: AppIdOf(r))).Where(t => ActionBuilder.IsValidWingetId(t.Id)).DistinctBy(t => t.Id.ToLowerInvariant()).ToList();
        if (targets.Count == 0) { Say("There is no app with a winget ID to look up.", true); return; }
        Say(targets.Count == 1 ? $"Looking up {NameOf(targets[0].Row)}'s download page..." : $"Looking up {targets.Count} download pages...");
        var opened = new List<string>();
        var failed = new List<string>();
        foreach (var (r, id) in targets)
        {
            var name = NameOf(r) is { Length: > 0 } n ? n : id;
            var show = await Task.Run(() => WingetCheck.Show(id));
            var url = WingetPage.Pick(show?.Split('\n') ?? [], name);
            (Shell.OpenUrl(url) ? opened : failed).Add(name);
        }
        if (failed.Count > 0) Say($"The download page could not be opened (no web browser is set up on this PC): {string.Join(", ", failed)}.", true);
        else Say($"{string.Join(", ", opened)}: the download page is open in your browser. Install the new version from there; FreeEDR checks the app list again afterwards.");
        Winget.CheckSoon(TimeSpan.FromMinutes(10));
    }

    public async Task InstallUpdate()
    {
        if (Updater.Info is not { } info || Updater.Busy) return;
        var notes = info.Notes.Length > 0 ? info.Notes : "The release page lists the changes.";
        var ready = Updater.Phase == UpdatePhase.Ready;
        if (!await Dialogs.Confirm($"Install FreeEDR {info.Latest}",
                $"What's new:\n{notes}\n\n" +
                (ready ? "The update is downloaded and checked. " : $"Download: {AppRelease.Describe(info.Size)} from FreeEDR's GitHub releases. It is installed only if it matches the SHA256 fingerprint GitHub publishes and is signed like your FreeEDR. ") +
                "Setup keeps all your settings, trusts and history. Detection pauses for about a minute while the programs are replaced; if the new version does not pass its checks, the previous one comes back by itself. Nothing restarts the PC.",
                ready ? "Install now" : "Download and install", "Later", note: "Windows asks for administrator approval when Setup starts.")) return;
        await Updater.DownloadAndInstall();
    }

    public async Task ShowWhatsNew(AppUpdateInfo? info = null)
    {
        if (info is not null)
        {
            if (await Dialogs.Choose(Changelog.IsCombined(info.Notes) ? $"What's new since your version (up to {info.Latest})" : $"What's new in FreeEDR {info.Latest}", info.Notes.Length > 0 ? info.Notes : "This release has no notes.", ["Install", "Close"]) == 0) await InstallUpdate();
            return;
        }
        var notes = Updater.InstalledNotes();
        await Dialogs.Info($"What's new in FreeEDR {Updater.Installed}", string.IsNullOrWhiteSpace(notes) ? "This version has no release notes (a developer build, or an older release)." : notes);
    }

    public async Task UpdateTool(string name)
    {
        if (Tools.Spec(name) is not { } spec) return;
        if (!spec.Updatable) { await Dialogs.Info($"Update {name}", $"{name}'s releases are not digitally signed by their publisher, so FreeEDR does not install them from GitHub. A checked version comes with the next FreeEDR update."); return; }
        Say($"Updating {name}... this can take a minute.");
        var r = await Commands.Admin(new() { ["action"] = "update-tool", ["name"] = name });
        Say(r == CommandResult.Done ? $"{name} updated." : r == CommandResult.Failed ? $"{name} was not updated - the reason is in All > Messages." : Commands.Explain(r), r != CommandResult.Done);
        Refresh();
    }

    public async Task<bool> CopyToClipboard(string text)
    {
        OwnClipboard.Remember(text);
        try
        {
            if (Clipboard?.Invoke() is { } cb)
            {
                await cb.SetTextAsync(text);
                return true;
            }
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.ExternalException or InvalidOperationException or TimeoutException)
        {
            State.Log.Write($"Clipboard (Avalonia) failed, trying Win32: {e.GetType().Name}: {e.Message}");
        }
        return Win32.SetClipboardText(text);
    }

    private async Task VirusTotal(string? arg)
    {
        if (Lookups.ParseArg(arg) is not { } t) return;
        var sha = t.Sha256;
        if (t.Kind == "file" && sha.Length != 64)
        {
            Say($"Computing the SHA256 fingerprint of {Path.GetFileName(t.Value)}...");
            sha = await Task.Run(() =>
            {
                try { return File.Exists(t.Value) ? Tools.Sha256Of(t.Value) : ""; }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; }
            });
            if (sha.Length != 64)
            {
                Say($"VirusTotal was not opened: {Path.GetFileName(t.Value)} no longer exists or cannot be read, and the alert has no SHA256 fingerprint.", true);
                return;
            }
        }
        if (Shell.OpenUrl(Lookups.VirusTotalUrl(t, sha))) Say(Lookups.Describe(t));
        else Say("VirusTotal could not be opened: no web browser is set up on this PC.", true);
    }

    private void CheckIpReputation(string ip)
    {
        if (!Lookups.IsPublicIp(ip))
        {
            Say($"{ip} is a private or local address: no internet reputation service knows it.", true);
            return;
        }
        var pages = Lookups.IpReputationPages(ip);
        var opened = pages.Count(p => Shell.OpenUrl(p.Url));
        if (opened == 0) Say("The reputation pages could not be opened: no web browser is set up on this PC.", true);
        else Say($"{string.Join(" and ", pages.Select(p => p.Name))} open in your browser for {ip}: abuse reports from other victims, the network owner (ISP), the country and what security vendors say about it. Only the address leaves this PC.");
    }

    private async Task CopyDetails(Row r)
    {
        var o = r.Ev is not null && r.Kind is not ("block" or "excl" or "cve" or "hist") ? r.Ev.Obj : r.Entry?.Obj ?? r.Ev?.Obj;
        if (o is null) return;
        var text = SecretScrub.Text(string.Join("\r\n", o.Where(kv => Ps.Truthy(kv.Value) && !kv.Key.StartsWith('_')).Select(kv => $"{kv.Key}: {Ps.Str(kv.Value)}")));
        if (await CopyToClipboard(text)) Say("Details copied.");
        else Say("Could not copy to the clipboard (another program holds it). Try again.", true);
    }

    public async Task ExplainForDummies(Row r)
    {
        var e = r.Ev ?? r.Entry;
        if (e is null) return;
        var eProc = e.S("process");
        var eBlade = e.S("blade");
        var eIp = e.S("ip");
        var eId = e.S("id");

        bool IsRelated(Rec x)
        {
            if (eId.Length > 0 && x.S("id") == eId) return false;
            if (x == e) return false;
            if (eProc.Length > 0 && (Ps.Eq(x.S("process"), eProc) || Ps.Eq(ActionBuilder.ParentOf(x), eProc))) return true;
            if (eIp.Length > 0 && Ps.Eq(x.S("ip"), eIp)) return true;
            if (eBlade.Length > 0 && Ps.Eq(x.S("blade"), eBlade)) return true;
            return false;
        }

        var related = r.Related.Concat(State.Inputs.Events.Where(IsRelated).TakeLast(25)).DistinctBy(x => x.S("id")).TakeLast(30).ToList();
        var ai = ExplainPrompt.ProviderOf(Prefs.AiProvider);
        if (_askingAi)
        {
            Say($"FreeEDR is still handing the last question to {ai.Name}. Wait a moment, then try again.");
            return;
        }
        var prompt = ExplainPrompt.Build(e, DateTimeOffset.Now, related);
        var copied = await CopyToClipboard(prompt);
        AiAutoPaste.AllowBrowserForeground();
        if (!Shell.OpenUrl(ai.Url))
        {
            Say(copied ? $"{ai.Name} could not be opened: no web browser is set up on this PC. The question is on the clipboard." : $"{ai.Name} could not be opened: no web browser is set up on this PC.", true);
            return;
        }
        Say($"Opening {ai.Name} and sending the whole story of this alert. Leave the browser in front for a moment - FreeEDR waits for the page and types the question itself.");
        _askingAi = true;
        AiAutoPaste.Outcome outcome;
        try { outcome = await AiAutoPaste.RunAsync(prompt, ai.Markers, TimeSpan.FromSeconds(60), ai.InputHints); }
        finally { _askingAi = false; }
        var fallback = copied ? " The question is on the clipboard: click in its message box, press Ctrl+V, then Enter." : " Try again.";
        switch (outcome)
        {
            case AiAutoPaste.Outcome.Sent:
                Say($"The question was sent to {ai.Name}. Its answer and picture appear in your browser.");
                break;
            case AiAutoPaste.Outcome.SentUnverified:
                Say($"FreeEDR pasted the question into {ai.Name} (as an attached text) and pressed Enter. If you do not see it there, click its message box and press Ctrl+V, then Enter.");
                break;
            case AiAutoPaste.Outcome.PastedNotSent:
                Say($"The question is in {ai.Name}'s message box but was not sent (the window or the text in the box changed). Check it and press Enter.");
                break;
            case AiAutoPaste.Outcome.SignedOut:
                Say($"{ai.Name} asks you to sign in first, so nothing was typed. Sign in, then press Help me decide again.{(copied ? " The question is also on the clipboard." : "")}", true);
                break;
            case AiAutoPaste.Outcome.PageNotLoaded:
                Say($"{ai.Name} did not open or load in the browser within a minute (no internet, the site is down, or another window was in front).{fallback}", true);
                break;
            case AiAutoPaste.Outcome.Busy:
                Say($"FreeEDR is still handing the last question to {ai.Name}. Wait a moment, then try again.");
                break;
            default:
                Say($"{ai.Name} loaded, but its message box was not ready in time (another window or field was in front).{fallback}", true);
                break;
        }
    }

    private bool _askingAi;

    public async Task Pause(string blade, int minutes)
    {
        var name = Catalog.PauseNames.GetValueOrDefault(blade, blade);
        var how = minutes > 0 ? $"for {(minutes >= 60 ? Ui.Plural(minutes / 60, "hour") : $"{minutes} minutes")}" : "until you resume it";
        var r = await Commands.Admin(new() { ["action"] = "pause", ["blade"] = blade, ["minutes"] = minutes });
        Say(r == CommandResult.Done ? $"{name} paused {how}." : Commands.Explain(r), r != CommandResult.Done);
        await Task.Delay(1200);
        Refresh();
    }

    public async Task Resume(string blade)
    {
        var st = State.Status;
        if (blade is "realtime" or "malware" or "sigma" or "cve" && State.PauseState("edr") == "paused" && st?.Child(blade)?.S("pausedUntil") is { } own &&
            (own.Length == 0 || own == st.Child("edr")?.S("pausedUntil")))
        {
            if (!await Dialogs.Confirm("Resume all detection", $"{Catalog.PauseNames[blade]} is paused by the master switch (all detection).\n\nResume all detection now?", "Resume all")) return;
            blade = "edr";
        }
        var r = await Commands.User(new() { ["action"] = "resume", ["blade"] = blade });
        Say(r == CommandResult.Done ? $"{Catalog.PauseNames.GetValueOrDefault(blade, blade)} is active again within a few seconds." : UserReply(r), r != CommandResult.Done);
        await Task.Delay(2500);
        Refresh();
    }

    public async Task ScanNow()
    {
        if (State.Status?.Child("scan")?.T("running") == true) { Say("A scan is already running. You will be told when it finishes."); return; }
        if (State.PauseState("edr") == "paused") { Say("Detection is paused - resume it first.", true); return; }
        var r = await Commands.User(new() { ["action"] = "scan-now" });
        Say(r == CommandResult.Done
                ? Commands.LastMessage.Length > 0 ? Commands.LastMessage : "Scan started: malware hashes, event logs and the vulnerability check run in the background."
                : UserReply(r), r != CommandResult.Done);
    }

    private string UserReply(CommandResult r) =>
        r is CommandResult.Incomplete or CommandResult.Refused && Commands.LastMessage.Length > 0 ? $"Not done: {Commands.LastMessage}" : Commands.Explain(r);

    public async Task RestartEngine()
    {
        var r = await Commands.Admin(new() { ["action"] = "restart-engine" });
        Say(r == CommandResult.Done ? "Engine restarted." : Commands.Explain(r), r != CommandResult.Done);
    }

    public async Task<bool> SaveSettings(JsonObject config)
    {
        if (config.Count == 0) return true;
        var r = await Commands.Admin(new() { ["action"] = "set-config", ["config"] = config, ["restart"] = false });
        var defender = config.ContainsKey("defenderMode") ? " Microsoft Defender was changed right away." : "";
        Say(r == CommandResult.Done ? $"Settings saved. The engine uses them within a few seconds.{defender}" : Commands.Explain(r), r != CommandResult.Done);
        if (r == CommandResult.Done) { await Task.Delay(800); Refresh(); }
        return r == CommandResult.Done;
    }

    public async Task FactoryReset()
    {
        if (!await Dialogs.Confirm("Reset FreeEDR", "Put FreeEDR's PC settings back to the defaults?\n\nRemoves: every trust (also in Defender), flag and ban, the alert history and every account's ignored alerts. The recommended trusted apps come back on.\n\nKept: the Defender choice, each account's \"Just for you\" choices, logs and scan results.", "Reset FreeEDR", danger: true, note: "Windows asks for administrator approval. This cannot be undone.")) return;
        var r = await Commands.Admin(new() { ["action"] = "restore-defaults" });
        Say(r == CommandResult.Done ? "FreeEDR was reset to its defaults." : r == CommandResult.Failed
            ? "The reset did not finish (the engine was started again). The engine log has the details (Settings > Open logs); try the reset again." : Commands.Explain(r), r != CommandResult.Done);
        Refresh();
    }

    public void TestDetection()
    {
        if (!State.EngineAlive) { Say("The FreeEDR engine is not running, so no test alert can arrive. Restart the engine first.", true); return; }
        var cmd = Path.Combine(EdrPaths.System32, "cmd.exe");
        Shell.Run(cmd, ["/c", "start", "", "/min", "powershell.exe", "-NoProfile", "-Command", "Invoke-Expression 'Write-Output EDR-test-detection'"]);
        Say("A harmless test alert was triggered. It appears in Running programs within a few seconds.");
    }

    public const string ForensicsUrl = Forensics.Url;

    public const string ForensicsWarning =
        "Velociraptor runs as administrator and opens a web console on this PC (127.0.0.1:8889). FreeEDR gives it a new " +
        "random password every time it starts; the password is shown only in the administrator window that follows, so " +
        "other programs and accounts on this PC cannot sign in.\n\nStart it only when you need it, and close its window as soon as you are done.";

    public async Task OpenForensics()
    {
        var v = State.Paths.VelociraptorExe;
        if (!File.Exists(v)) { Say("Velociraptor is not installed.", true); return; }
        if (await Task.Run(() => Forensics.Running(State.Paths)))
        {
            Shell.OpenUrl(ForensicsUrl);
            Say("Velociraptor is already running: its page was opened again. Sign in with the password shown when it started; for a new one, close the Velociraptor window and start it again.");
            return;
        }
        if (!await Dialogs.Confirm("Start Velociraptor", ForensicsWarning, "Start Velociraptor", note: "Windows asks for administrator approval.")) return;
        var r = await Commands.Admin(new() { ["action"] = "forensics" });
        if (r != CommandResult.Done) { Say(r == CommandResult.Failed ? "Velociraptor was not started. The reason was shown in the administrator window and is in the engine log." : Commands.Explain(r), true); return; }
        await WaitForPortAsync(Forensics.GuiPort, TimeSpan.FromSeconds(30), Closing);
        if (Closing.IsCancellationRequested) return;
        Shell.OpenUrl(ForensicsUrl);
        Say("Velociraptor is running in a minimized window: sign in with the password from the administrator window. Close that window to stop it.");
    }

    private static async Task<bool> WaitForPortAsync(int port, TimeSpan max, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(max);
        try
        {
            while (true)
            {
                using (var attempt = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token))
                using (var c = new System.Net.Sockets.TcpClient())
                {
                    attempt.CancelAfter(TimeSpan.FromSeconds(1));
                    try
                    {
                        await c.ConnectAsync(System.Net.IPAddress.Loopback, port, attempt.Token);
                        return true;
                    }
                    catch (System.Net.Sockets.SocketException) { }
                    catch (OperationCanceledException) when (!deadline.IsCancellationRequested) { }
                }
                await Task.Delay(500, deadline.Token);
            }
        }
        catch (OperationCanceledException) { return false; }
    }

    public static async Task<(bool Ok, string Text)> TestFeed(string url)
    {
        if (url.Contains(EdrConfig.Hidden, StringComparison.Ordinal))
            return (false, "The saved key is hidden from the dashboard (only FreeEDR's service can read it), so it cannot be tested here. The next scan uses it and reports the result; to test a new address, type it in full.");
        if (EdrConfig.FeedProblem(url) is { Length: > 0 } bad) return (false, bad);
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            using var resp = await Tools.Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            if (!resp.IsSuccessStatusCode) return (false, $"The address answered HTTP {(int)resp.StatusCode}.");
            await using var stream = await resp.Content.ReadAsStreamAsync(cts.Token);
            using var reader = new StreamReader(new Tools.LimitedStream(stream, Tools.MaxFeedBytes));
            var rx = Ps.Rx(@"^\s*[0-9a-fA-F]{64}\s*(;|$)");
            long read = 0;
            var count = 0;
            while (await reader.ReadLineAsync(cts.Token) is { } line)
            {
                read += line.Length + 1;
                if (read > 64L * 1024 * 1024) break;
                if (rx.IsMatch(line.TrimEnd('\r'))) count++;
            }
            return count >= 100 ? (true, $"Works: {count:N0} malware hashes.") : (false, $"Only {count} SHA256 hash lines found - FreeEDR needs at least 100 (signature-base format: one hash per line).");
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException) { return (false, $"Could not download it: {EdrConfig.RedactUrl(e.Message)}"); }
    }

    public Task<JsonObject> CreateBackup() => Task.Run(() =>
    {
        var prefs = new JsonObject
        {
            ["notifyLevel"] = Prefs.NotifyLevel,
            ["theme"] = Prefs.Theme,
            ["updateCheck"] = Prefs.UpdateCheck,
        };
        return SettingsBackup.Create(EdrConfig.Load(State.Paths.ConfigFile), JsonFile.ReadObject(State.Paths.ExclusionsFile), prefs);
    });

    public async Task<bool> ImportBackup(JsonObject? backup)
    {
        var paths = State.Paths;
        var plan = await Task.Run(() => SettingsBackup.PlanImport(backup, EdrConfig.Load(paths.ConfigFile), JsonFile.ReadObject(paths.ExclusionsFile)));
        if (plan.Problem.Length > 0) { await Dialogs.Info("Import settings", plan.Problem, true); return false; }
        var notes = new List<string>();
        if (plan.AlreadyThere > 0) notes.Add($"{plan.AlreadyThere} trusts are already here.");
        if (plan.Refused > 0) notes.Add($"{plan.Refused} trusts in the file are too broad and are skipped.");
        var quiet = SettingsBackup.QuietOf(backup) is { } q && !q.SequenceEqual(QuietList, StringComparer.Ordinal) ? q : null;
        var userPrefs = SettingsBackup.PrefsOf(backup);
        var prefChanges = new List<string>();
        if (userPrefs is not null)
        {
            var nl = userPrefs.Str("notifyLevel");
            if (nl is "critical" or "important" or "all" && !Ps.Eq(nl, Prefs.NotifyLevel))
                prefChanges.Add($"notifications ({nl})");

            var th = userPrefs.Str("theme");
            if (th is "dark" or "light" or "system" && !Ps.Eq(th, Prefs.Theme))
                prefChanges.Add($"theme ({th})");

            if (userPrefs["updateCheck"] is JsonValue uv && uv.TryGetValue<bool>(out var uc) && uc != Prefs.UpdateCheck)
                prefChanges.Add($"update checks ({(uc ? "on" : "off")})");
        }
        var hasPrefChanges = prefChanges.Count > 0;
        if (plan.Empty && quiet is null && !hasPrefChanges) { await Dialogs.Info("Import settings", "Nothing to change: this PC already has these settings and trusts. " + string.Join(" ", notes)); return false; }
        var batches = SettingsBackup.Batches(plan.Ops);
        var approvals = batches.Count + (plan.ConfigChanges.Count > 0 ? 1 : 0);
        var what = new List<string>();
        if (plan.ConfigChanges.Count > 0) what.Add($"{CountLeaves(plan.ConfigChanges)} PC settings");
        if (plan.Ops.Count > 0) what.Add($"{plan.Ops.Count} trusts");
        if (quiet is not null) what.Add("your quiet-mode list");
        if (hasPrefChanges) what.Add($"your preferences ({string.Join(", ", prefChanges)})");
        if (!await Dialogs.Confirm("Import settings", $"This backup changes {string.Join(" and ", what)}. {string.Join(" ", notes)}\n\nEach step shows exactly what it changes before you approve it.",
                                   "Import", note: approvals == 0 ? null : approvals == 1 ? "Windows asks for administrator approval." : $"Windows asks for administrator approval {approvals} times (at most {RequestSummary.MaxLines} changes each).")) return false;
        if (quiet is not null) Prefs.QuietProcesses = quiet;
        if (userPrefs is not null)
        {
            if (userPrefs.Str("notifyLevel") is "critical" or "important" or "all" && userPrefs.Str("notifyLevel") is { Length: > 0 } nl)
                Prefs.NotifyLevel = nl;
            if (userPrefs.Str("theme") is "dark" or "light" or "system" && userPrefs.Str("theme") is { Length: > 0 } th)
            {
                Prefs.Theme = th;
                App.Instance?.ApplyTheme(th);
            }
            if (userPrefs["updateCheck"] is JsonValue uv && uv.TryGetValue<bool>(out var uc))
                Prefs.UpdateCheck = uc;
        }
        if (plan.ConfigChanges.Count > 0 && !await SaveSettings(plan.ConfigChanges)) return false;
        var done = 0;
        foreach (var b in batches)
        {
            var r = await Commands.Admin(b);
            if (r != CommandResult.Done) { Say($"Import stopped after {done} of {batches.Count} trust steps: {Commands.Explain(r)}", true); Refresh(); return false; }
            done++;
        }
        Say($"Imported: {string.Join(" and ", what)}.");
        Refresh();
        return true;
    }

    public IReadOnlyList<string> QuietList => Prefs.QuietProcesses ?? State.Config.QuietProcesses;

    private static int CountLeaves(JsonObject o) => o.Sum(kv => kv.Value is JsonObject inner ? CountLeaves(inner) : 1);

    public void ShowLogsFolder()
    {
        var log = State.Paths.EngineLog;
        var target = File.Exists(log) ? log : (Path.GetDirectoryName(log) is { } d && Directory.Exists(d) ? d : State.Paths.DataDir);
        if (!Shell.ShowInExplorer(target)) Say("The logs folder does not exist yet.", true);
    }

    public void OpenProtectionHistory()
    {
        try { Process.Start(new ProcessStartInfo("windowsdefender://threathistory") { UseShellExecute = true }); }
        catch (System.ComponentModel.Win32Exception) { Say("Windows Security could not be opened. Open it from the Start menu: Windows Security > Virus & threat protection > Protection history.", true); }
    }

    public void OpenReleasePage() => Shell.OpenUrl($"https://github.com/{AppRelease.Repo}/releases/latest");

    public void OpenEngineLog()
    {
        if (!Shell.Notepad(State.Paths.EngineLog))
            Say(File.Exists(State.Paths.EngineLog) ? "Notepad could not be started." : "The engine log does not exist yet: the engine writes it once it has started.", true);
    }

    public void OpenScanLog()
    {
        if (!Shell.Notepad(State.Paths.ScanLog))
            Say(File.Exists(State.Paths.ScanLog) ? "Notepad could not be started." : "The scan log does not exist yet: it is written by the first scan (Home > Check this PC).", true);
    }

    public void OpenUserGuide()
    {
        var guide = Path.Combine(State.Paths.DocsDir, "user", "USER_GUIDE.md");
        if (!Shell.OpenDocument(guide)) Say($"The user guide was not found: {guide}", true);
    }

    public string SiemExport() => Attack.SiemLines(State.Inputs.Events.Where(e => e.S("blade") is not ("system" or "")).OrderBy(e => e.S("time"), Ps.Order));

    public string AuditCsv()
    {
        var sb = new StringBuilder("\"Time\",\"Severity\",\"Kind\",\"Title\",\"Detail\",\"User\"\r\n");
        static string Q(string s) => "\"" + s.Replace("\"", "\"\"") + "\"";
        foreach (var e in State.Inputs.Events.Where(e => Ps.Eq(e.S("blade"), "system") && e.S("kind") is "audit" or "verdict" or "tool-update"))
            sb.Append(string.Join(",", Q(e.S("time")), Q(e.S("severity")), Q(e.S("kind")), Q(e.S("title")), Q(e.S("detail")), Q(e.S("user")))).Append("\r\n");
        foreach (var b in State.Inputs.Blocks)
            sb.Append(string.Join(",", Q(b.S("added")), Q("High"), Q("verdict"), Q(b.T("image") ? b.S("image") : b.T("ip") ? b.S("ip") : b.S("title")), Q(b.S("note")), Q(""))).Append("\r\n");
        return sb.ToString();
    }

    public Row? RowOfEvent(string id) =>
        id.Length == 0 || State.Model is not { } m ? null
            : m.Sec.Values.SelectMany(sm => sm.Rows.SelectMany(l => l)).FirstOrDefault(r => r.Key == id || r.Group.Any(g => g.S("id") == id) || r.Ev?.S("id") == id);

    public async Task Activated(string args, Action<string, string?> navigate)
    {
        var parts = args.Split('|', 2);
        var verb = parts[0];
        var arg = parts.Length > 1 ? parts[1] : "";
        var ev = State.Inputs.Events.LastOrDefault(e => e.S("id") == arg);
        switch (verb)
        {
            case "explain":
                if (ev is not null) await ExplainForDummies(new Row { Kind = "event", Cols = [], Ev = ev });
                else Say("The alert could not be found to explain (it may have expired).", true);
                break;
            case "review" when ev is not null:
                Insights.CountReview(ev);
                State.SetReviewed([ev], true);
                Refresh();
                break;
            case "me" when ev is not null:
                State.SetReviewed([ev], true);
                Refresh();
                navigate("home", null);
                break;
            case "later" when ev is not null:
                State.SetReviewed([ev], true);
                Refresh();
                break;
            case "trust" when ev is not null:
                navigate(Ps.Eq(ev.S("blade"), "wail2ban") ? "network" : "activity", arg);
                if (RowOfEvent(arg) is { } trustRow) await Run(new TrayAction(ActionKind.Allow, Clear.TrustWord), [trustRow]);
                break;
            case "block" when ev is not null:
                navigate(Ps.Eq(ev.S("blade"), "wail2ban") ? "network" : "activity", arg);
                if (RowOfEvent(arg) is { } blockRow) await Run(new TrayAction(ActionKind.Flag, Clear.BlockWord), [blockRow]);
                break;
            case "no" when ev is not null:
                navigate("activity", arg);
                if (RowOfEvent(arg) is { } noRow) await Run(new TrayAction(ActionKind.Flag, ""), [noRow]);
                break;
            case "open":
                navigate(ev is not null && Ps.Eq(ev.S("blade"), "wail2ban") ? "network" : "activity", arg);
                if (RowOfEvent(arg) is { } row) IncidentRequested?.Invoke(row);
                break;
            case "page":
                navigate(arg, null);
                break;
            case "whatsnew":
                await ShowWhatsNew();
                return;
            case "update":
                navigate("settings", null);
                if (Updater.Info is { } info) await ShowWhatsNew(info);
                return;
            case "quiet" when arg.Length > 0:
                var qList = (Prefs.QuietProcesses ?? State.Config.QuietProcesses).ToList();
                if (!qList.Any(q => q.Equals(arg, StringComparison.OrdinalIgnoreCase)))
                {
                    qList.Add(arg);
                    Prefs.QuietProcesses = qList;
                    Say($"Quiet mode enabled: FreeEDR will not show pop-ups while {arg} is running.");
                    Refresh();
                }
                return;
        }
        await Task.CompletedTask;
    }
}
