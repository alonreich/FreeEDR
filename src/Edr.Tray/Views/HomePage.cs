using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls.Primitives;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Edr.Core;
using Edr.Tray.Services;

namespace Edr.Tray.Views;

public sealed class HomePage : UserControl
{
    private readonly Controller _c;
    private readonly Action<string, string?> _navigate;
    private readonly StackPanel _root = new() { Spacing = 10, Margin = new Thickness(20, 12, 20, 16), MaxWidth = 1500 };
    private string _shown = "";
    public const int MaxCards = 5;

    public HomePage(Controller c, Action<string, string?> navigate)
    {
        _c = c;
        _navigate = navigate;
        Content = new ScrollViewer { Content = _root };
    }

    public void Refresh()
    {
        var items = new List<Control>();
        var s = _c.State;
        var m = s.Model;
        var ov = s.Overall;
        items.Add(Hero(ov, m));
        if (!s.EngineAlive && _c.Notifier?.JustResumed != true)
        {
            var problem = s.EngineProblem ?? EngineDiagnosis.Explain(true, true, null);
            var hb = s.Status?.S("heartbeat");
            var since = Ps.ToDate(hb) is not null ? $"Its last sign of life was {Ui.When(hb!)}. " : "";
            var heroRestarts = HeroRestarts(s.EngineAlive, ov.Key);
            var log = Ui.Btn("Open engine log", "small", _c.OpenEngineLog);
            Control fix = problem.CanRestart
                ? heroRestarts ? log : Ui.Row(6, Ui.Btn("Restart engine", "primary small", () => _c.RestartEngine().Observe()), log)
                : Ui.Row(6, Ui.Btn("Open Windows Security", "primary small", _c.OpenProtectionHistory), Ui.Btn("Get FreeEDR Setup", "small", _c.OpenReleasePage));
            items.Add(Banner("", Palette.Danger, problem.Title, since + problem.Text, fix));
        }
        if (Risky() is { } risky) items.Add(risky);
        if (UrgentFixesBanner() is { } fixes) items.Add(fixes);
        if (m is not null && m.NeedsYou.Count > 0)
        {
            items.Add(Ui.T($"Needs you now ({m.NeedsYou.Count})", "h2"));
            items.Add(NeedsYou(m));
        }
        if (_c.Notifier?.InLearningWeek == true && Ps.ToDate(s.Config.InstalledAt) is { } inst)
        {
            var left = Math.Max(1, 7 - (int)(DateTime.Now - inst).TotalDays);
            items.Add(Banner("", Palette.Info, $"Learning week - {Ui.Plural(left, "day")} left",
                "FreeEDR is learning what is normal on this PC. Until then it only pops up for critical alerts. Everything is still detected and listed."));
        }
        var suggestions = Suggestions();
        if (suggestions is not null) items.Add(suggestions);
        items.Add(More());
        var fp = string.Join("\n", items.Select(Ui.Fingerprint));
        if (fp == _shown && _root.Children.Count > 0) return;
        _shown = fp;
        _root.Children.Clear();
        foreach (var i in items) _root.Children.Add(i);
    }

    private Control? Risky()
    {
        var risky = _c.UnacceptedRisky().ToList();
        if (risky.Count == 0) return null;
        var names = string.Join(", ", risky.Take(3).Select(r => ModelBuilder.Short(new RowItem(r).Title, 60)));
        var act = Ui.Row(6,
            Ui.Btn("Show", "small", () => _navigate("allowed", null)),
            Ui.Btn(risky.Count == 1 ? "Keep it" : "Keep them", "small", () => { _c.AcceptRisky(risky); Refresh(); },
                tip: "I made these on purpose. Stop warning on Home; they stay marked Risky under Trusted."),
            Ui.Btn(risky.Count == 1 ? "Untrust" : $"Untrust all {risky.Count}", "danger small", () => _c.Run(new TrayAction(ActionKind.RemoveRiskyAllows, ""), risky).Observe()));
        return Banner("", Palette.Danger, $"{Ui.Plural(risky.Count, "trust")} {(risky.Count == 1 ? "is" : "are")} too broad",
            $"{names}{(risky.Count > 3 ? ", ..." : "")}. An attacker using it would be hidden too. Made on purpose? Keep them. Otherwise untrust, then choose \"Trust this chain\" next time.", act);
    }

    private Control? UrgentFixesBanner()
    {
        var rows = Verdicts.UrgentFixes(_c.State.Model);
        if (rows.Count == 0) return null;
        var names = string.Join(", ", rows.Take(3).Select(r => ModelBuilder.Short(new RowItem(r).Title, 60)));
        var install = Ui.Btn(rows.Count == 1 ? "Install fix" : "Install fixes", "primary small", () => _c.Run(new TrayAction(ActionKind.UpdateCve, ""), rows).Observe());
        install.IsEnabled = !_c.Jobs.Busy;
        var act = Ui.Row(6, install, Ui.Btn("Open Updates", "small", () => _navigate("updates", null)));
        return Banner("", Palette.Danger, rows.Count == 1 ? "1 update fixes a flaw used in real attacks" : $"{rows.Count} updates fix flaws used in real attacks",
            $"{names}{(rows.Count > 3 ? ", ..." : "")}. Criminals already use these flaws (US CISA list). Update now.", act);
    }

    public static bool HeroRestarts(bool engineAlive, string overallKey) => !engineAlive && overallKey == "down";

    public static (string Level, string Title, string Sentence) Light(TrayModel? m, bool engineAlive, string overallKey)
    {
        var needs = m?.NeedsYou ?? [];
        var actEvents = needs.Count(r => Verdicts.Danger(r).Level == Verdicts.Act);
        var act = actEvents + Verdicts.UrgentFixes(m).Count;
        var asks = needs.Count(r => r.Pinned);
        var check = needs.Count - actEvents - asks;
        if (!engineAlive && overallKey == "down") return (Verdicts.Act, "Act now: FreeEDR is not running", "Nothing is being watched until it runs again.");
        var also = new[] { asks > 0 ? Ui.Plural(asks, "question") : "", check > 0 ? Ui.Plural(check, "alert") : "" }.Where(x => x.Length > 0).ToList();
        var rest = also.Count > 0 ? $" Also {string.Join(" and ", also)}." : "";
        if (act > 0) return (Verdicts.Act, act == 1 ? "Act now: 1 thing" : $"Act now: {act} things", $"Something on this PC needs you today.{rest}");
        if (asks > 0) return (Verdicts.Check, asks == 1 ? "Was this you? 1 question" : $"Was this you? {asks} questions",
            $"Only you can tell.{(check > 0 ? $" Also {Ui.Plural(check, "alert")}." : "")}");
        if (check > 0) return (Verdicts.Fyi, "All good", $"Nothing urgent. {Ui.Plural(check, "alert")} to look at when you have time.");
        return (Verdicts.Fyi, "All good", "Nothing needs you. FreeEDR keeps watching this PC.");
    }

    public static Row? ShowMeTarget(TrayModel? m)
    {
        var needs = m?.NeedsYou ?? [];
        return needs.FirstOrDefault(r => Verdicts.Danger(r).Level == Verdicts.Act) ?? needs.FirstOrDefault(r => r.Pinned) ?? needs.FirstOrDefault();
    }

    private Control Hero(Overall ov, TrayModel? m)
    {
        var (level, title, sentence) = Light(m, _c.State.EngineAlive, ov.Key);
        var color = level == Verdicts.Fyi ? Palette.Ok : Palette.ForDanger(level);
        var state = level == Verdicts.Fyi ? ShieldState.Protected : ShieldIcon.From(ov.Key);
        var img = new Image { Source = ShieldIcon.Bitmap(state, 96), Width = 44, Height = 44, VerticalAlignment = VerticalAlignment.Center };
        Button action;
        var firstRow = ShowMeTarget(m);
        var fixesFirst = Verdicts.UrgentFixes(m).Count > 0 && (firstRow is null || Verdicts.Danger(firstRow).Level != Verdicts.Act);
        if (level == Verdicts.Act && HeroRestarts(_c.State.EngineAlive, ov.Key))
            action = _c.State.EngineProblem is { CanRestart: false }
                ? Ui.Btn("Get FreeEDR Setup", "danger", _c.OpenReleasePage, tip: "FreeEDR's engine is gone. Setup puts it back.")
                : Ui.Btn("Restart engine", "danger", () => _c.RestartEngine().Observe());
        else if (fixesFirst)
            action = Ui.Btn("Show me", "primary", () => _navigate("updates", null), tip: "Opens the urgent security fixes.");
        else if (firstRow is { } first)
        {
            action = Ui.Btn("Show me", level == Verdicts.Fyi ? "small" : "primary", () => _c.IncidentRequested?.Invoke(first), tip: "Opens the most important alert.");
        }
        else
        {
            var scanning = _c.State.Status?.Child("scan")?.T("running") == true;
            action = Ui.Btn(scanning ? "Checking..." : "Check this PC", "primary", () => _c.ScanNow().Observe(), icon: "",
                tip: "Runs every check now.");
            action.IsEnabled = !scanning && _c.State.EngineAlive;
        }
        action.VerticalAlignment = VerticalAlignment.Center;
        var text = Ui.Stack(2, Ui.T(title, "h1", null, color), Ui.T(sentence, "sub").Also(t => t.TextWrapping = TextWrapping.Wrap));
        text.VerticalAlignment = VerticalAlignment.Center;
        text.Margin = new Thickness(14, 0, 14, 0);
        var d = new DockPanel();
        DockPanel.SetDock(img, Dock.Left);
        DockPanel.SetDock(action, Dock.Right);
        d.Children.Add(img);
        d.Children.Add(action);
        d.Children.Add(text);
        AutomationProperties.SetName(d, $"{title}. {sentence}");
        return new Border { Classes = { "banner" }, Background = Palette.Tint(color, 0x1C), BorderBrush = Palette.Tint(color, 0x70), BorderThickness = new Thickness(2), Padding = new Thickness(18, 14), Child = d };
    }

    private static Control Banner(string icon, IBrush color, string title, string text, Control? action = null)
    {
        var body = Ui.Stack(2, Ui.T(title, "h3"), Ui.T(text, "muted").Also(t => t.TextWrapping = TextWrapping.Wrap));
        var d = new DockPanel();
        var ic = Ui.Icon(icon, 18, color);
        ic.Margin = new Thickness(0, 1, 12, 0); ic.VerticalAlignment = VerticalAlignment.Top;
        DockPanel.SetDock(ic, Dock.Left);
        d.Children.Add(ic);
        if (action is not null) { DockPanel.SetDock(action, Dock.Right); action.VerticalAlignment = VerticalAlignment.Center; action.Margin = new Thickness(12, 0, 0, 0); d.Children.Add(action); }
        d.Children.Add(body);
        return new Border { Classes = { "banner" }, Background = Palette.Tint(color, 0x1E), BorderBrush = Palette.Tint(color, 0x60), Padding = new Thickness(14, 8), Child = d };
    }

    private Control NeedsYou(TrayModel m)
    {
        var shown = CardsToShow(m.NeedsYou);
        var list = new StackPanel { Spacing = 0 };
        Grid.SetIsSharedSizeScope(list, true);
        for (var i = 0; i < shown.Count; i++) list.Children.Add(Card(shown[i], i == 0));
        var hidden = m.NeedsYou.Count - shown.Count;
        if (hidden > 0)
            list.Children.Add(Ui.Btn($"Show {hidden} more", "link", () => _navigate("all:open", null)).Also(b => b.Margin = new Thickness(14, 4)));
        return Ui.Card(list, "card").Also(c => c.Padding = new Thickness(0));
    }

    public const int MaxActCards = 3;

    public static List<Row> CardsToShow(IReadOnlyList<Row> needs)
    {
        var ordered = needs.OrderBy(r => Verdicts.Danger(r).Level == Verdicts.Act ? 0 : r.Pinned ? 1 : 2).ToList();
        var asks = ordered.Where(r => r.Pinned).ToList();
        var must = ordered.Where(r => Verdicts.Danger(r).Level == Verdicts.Act).Take(asks.Count > 0 ? MaxActCards : MaxCards).Concat(asks).ToList();
        var pick = must.Concat(ordered.Where(r => !must.Contains(r))).Take(Math.Max(MaxCards, must.Count)).ToHashSet();
        return ordered.Where(pick.Contains).ToList();
    }

    private Control Card(Row r, bool first)
    {
        var e = r.Ev!;
        var item = new RowItem(r);
        var rows = new List<Row> { r };
        var btns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
        if (r.Pinned)
        {
            var w2b = Ps.Eq(e.S("blade"), "wail2ban");
            btns.Children.Add(Ui.Btn("Yes, it was me", "ok small", () => _c.Run(new TrayAction(ActionKind.ItWasMe, ""), rows).Observe()).Also(b => AutomationProperties.SetName(b, $"Yes, it was me: {item.Title}")));
            btns.Children.Add(Ui.Btn(w2b ? "No - block this IP" : "No, it wasn't me", "danger small", () => _c.Run(new TrayAction(ActionKind.Flag, ""), rows).Observe())
                .Also(b => AutomationProperties.SetName(b, $"{(w2b ? "No, block this IP" : "No, it wasn't me")}: {item.Title}")));
        }
        else btns.Children.Add(Ui.Btn("Ignore for now", "small", () => _c.Run(new TrayAction(ActionKind.MarkReviewed, ""), rows).Observe(), tip: "Hide it. It comes back if it happens again.")
            .Also(b => AutomationProperties.SetName(b, $"Ignore for now: {item.Title}")));
        if (!r.Pinned) btns.Children.Add(Ui.Btn("Help me decide", "small", () => _c.Run(new TrayAction(ActionKind.ExplainForDummies, ""), rows).Observe(), icon: "",
            tip: ExplainPrompt.ButtonTip(ExplainPrompt.ProviderOf(_c.Prefs.AiProvider).Name)).Also(b => AutomationProperties.SetName(b, $"Help me decide: {item.Title}")));
        btns.Children.Add(Ui.Btn("Full incident", "small", () => _c.IncidentRequested?.Invoke(r), icon: "").Also(b => AutomationProperties.SetName(b, $"Full incident: {item.Title}")));
        var tag = Ui.ModuleTag(e.S("blade"));
        var title = Ui.T(item.Title, "", 12.5, null, FontWeight.SemiBold);
        title.TextTrimming = TextTrimming.CharacterEllipsis;

        var head = new DockPanel();
        var when = Ui.T(Ui.When(ModelBuilder.WhenOf(e)), "muted");
        when.Margin = new Thickness(8, 0, 0, 0);
        DockPanel.SetDock(tag, Dock.Left);
        tag.Margin = new Thickness(0, 0, 8, 0);
        DockPanel.SetDock(when, Dock.Right);
        head.Children.Add(tag);
        head.Children.Add(when);
        head.Children.Add(title);
        var what = Hints.For(e).What;
        var why = r.VerdictWhy.Length > 0 ? r.VerdictWhy : ModelBuilder.Short(what.Length > 0 ? what : e.S("detail"), 160);
        var sub = Ui.T(string.Join("  ·  ", new[] { item.Subtitle, why }.Where(x => x.Length > 0)), "muted");
        sub.TextTrimming = TextTrimming.CharacterEllipsis;
        var chainText = ChainLines(e, _c.ParentNameOf(e));
        ToolTip.SetTip(sub, (chainText.Length > 0 ? chainText + "\n\n" : "") + ModelBuilder.Short(what.Length > 0 ? what : e.S("detail"), 400));
        ToolTip.SetTip(title, chainText.Length > 0 ? item.Title + "\n\n" + chainText : item.Title);
        var body = Ui.Stack(1, head, sub);
        var line = new Grid { Margin = new Thickness(12, 6), ColumnDefinitions = { new ColumnDefinition(GridLength.Star), new ColumnDefinition(GridLength.Auto) { SharedSizeGroup = "needsButtons" } } };
        btns.HorizontalAlignment = HorizontalAlignment.Right;
        btns.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(btns, 1);
        line.Children.Add(btns);
        body.Margin = new Thickness(0, 0, 12, 0);
        body.VerticalAlignment = VerticalAlignment.Center;
        line.Children.Add(body);
        var bar = new Border { Width = 3, Background = r.Pinned ? Palette.Warn : Palette.Danger };
        var d = new DockPanel();
        DockPanel.SetDock(bar, Dock.Left);
        d.Children.Add(bar);
        d.Children.Add(line);
        return new Border { BorderBrush = Palette.Line, BorderThickness = new Thickness(0, first ? 0 : 1, 0, 0), Child = d };
    }

    public static string ChainLines(Rec e, string parentGuess)
    {
        var lineage = ActionBuilder.Lineage(e).ToList();
        if (lineage.Count == 0) return "";
        var lines = new List<string> { "Who started it:" };
        if (ActionBuilder.ParentOf(e).Length == 0 && e.S("parentPid").Length > 0)
            lines.Add(parentGuess.Length > 0 ? $"{parentGuess}  (PID {e.S("parentPid")}, already closed)" : $"process {e.S("parentPid")}  (already closed, name not recorded)");
        foreach (var (path, pid) in lineage) lines.Add($"{new string(' ', (lines.Count - 1) * 2)}\u2514 {path}{(pid.Length > 0 ? $"  (PID {pid})" : "")}");
        return string.Join("\n", lines);
    }

    private Control Modules()
    {
        var grid = new UniformGrid { Columns = 5, Margin = new Thickness(0, 2, 0, 0) };
        foreach (var t in Catalog.Modules)
        {
            var (color, status) = ModuleStatus.Of(_c, t);
            var st = _c.State.PauseState(t.PauseBlade);
            var action = st == "paused" ? Ui.Btn("Resume", "ok small", () => _c.Resume(t.PauseBlade).Observe()) : PauseButton(_c, t.PauseBlade, "Pause");
            action.IsEnabled = _c.State.EngineAlive;
            action.HorizontalAlignment = HorizontalAlignment.Left;
            AutomationProperties.SetName(action, $"{(st == "paused" ? "Resume" : "Pause")} {t.Name}");
            var nameRow = Ui.Row(6, Ui.T(t.Name, "h3"));
            if (MainWindow.EnforcePart(t.Key) is { Length: > 0 } part && _c.State.Config.Enforce.On(part)) nameRow.Children.Add(Ui.Pill("Enforce", Palette.Danger));
            var body = Ui.Stack(4, nameRow, Ui.Row(6, Ui.Dot(color, 8), Ui.T(status, "", 11.5, color).Also(x => x.TextWrapping = TextWrapping.Wrap)), action);
            var tile = new LinkTile(body, () => _navigate(t.Key, null));
            AutomationProperties.SetName(tile, $"{t.Name}: {status}. Press Enter to open.");
            ToolTip.SetTip(tile, $"Open {t.Name}: {t.What}");
            tile.Margin = new Thickness(0, 0, 10, 10);
            grid.Children.Add(tile);
        }
        return grid;
    }

    private Control? Updates(TrayModel m)
    {
        int cve = m.Sec["cve"].Count, apps = m.Sec["apps"].Count;
        if (cve + apps == 0) return null;
        var parts = new List<string>();
        if (cve > 0) parts.Add($"{cve} security fix{(cve == 1 ? "" : "es")}");
        if (apps > 0) parts.Add(Ui.Plural(apps, "app update"));
        var act = Ui.Row(6,
            Ui.Btn("Update all apps", "primary small", () => _c.Run(new TrayAction(ActionKind.UpdateAllApps, ""), m.Sec["apps"].Rows[0]).Observe(), icon: "").Also(b => b.IsVisible = apps > 0),
            Ui.Btn("Open Updates", "small", () => _navigate("updates", null)));
        return Banner("", cve > 0 ? Palette.Warn : Palette.Info, "Updates", string.Join(", ", parts) + ".", act);
    }

    public static Button PauseButton(Controller c, string blade, string label)
    {
        var b = Ui.Btn(label, "ghost small", () => { }, icon: "");
        var menu = new ContextMenu();
        var items = new List<MenuItem>();
        foreach (var (text, minutes) in new[] { ("For 15 minutes", 15), ("For 1 hour", 60), ("Until I resume it", 0) })
        {
            var mi = new MenuItem { Header = text };
            mi.Click += (_, _) => c.Pause(blade, minutes).Observe();
            items.Add(mi);
        }
        menu.ItemsSource = items;
        b.ContextMenu = menu;
        b.Click += (_, _) => menu.Open(b);
        return b;
    }

    private Control More()
    {
        var body = Ui.Stack(12, Modules());
        if (_c.State.Model is { } mm && Updates(mm) is { } upd) body.Children.Add(upd);
        body.Children.Add(SensorTile());
        body.Children.Add(Weekly());
        var allPause = PauseButton(_c, "edr", "Pause all detection");
        allPause.IsEnabled = _c.State.EngineAlive;
        body.Children.Add(Ui.Row(10, allPause, Ui.T("Network & sign-ins and Defender keep running.", "muted")
            .Also(t => { t.VerticalAlignment = VerticalAlignment.Center; t.TextWrapping = TextWrapping.Wrap; t.MaxWidth = 640; })));
        var exp = new Expander { Header = Ui.T("More", "h3"), IsExpanded = _c.Prefs.HomeMoreOpen, HorizontalAlignment = HorizontalAlignment.Stretch, Content = body };
        exp.PropertyChanged += (_, ev) => { if (ev.Property == Expander.IsExpandedProperty && _c.Prefs.HomeMoreOpen != exp.IsExpanded) _c.Prefs.HomeMoreOpen = exp.IsExpanded; };
        return exp;
    }

    private Control SensorTile()
    {
        var st = _c.State.Status;
        var sysmon = st?.Child("sysmon");
        var def = st?.Child("defender");
        var ok = _c.State.EngineAlive && sysmon?.T("ok") == true;
        var color = ok ? Palette.Ok : Palette.Danger;
        var lines = Ui.Stack(4,
            Ui.T($"Engine: {(_c.State.EngineAlive ? "running" : "not running")}{(st?.I("lagSeconds") >= 5 ? $" (lag {st.I("lagSeconds")}s)" : "")}", "muted"),
            Ui.T($"Sysmon: {sysmon?.S("message") ?? "unknown"}", "muted"),
            Ui.T(def is null ? "Defender: status unknown" : $"Defender: real-time {(def.T("realtime") ? "on" : "OFF")}, ASR {def.S("asrAuditRules")} audit / {def.S("asrBlockRules")} block", "muted"),
            Ui.T($"Last full check: {ModelBuilder.FormatWhen(st?.Child("scan")?.S("lastEnd"), "ddd HH:mm")}  -  next {ModelBuilder.FormatWhen(st?.Child("scan")?.S("nextDue"), "ddd HH:mm")}", "muted"));
        var head = Ui.Row(12, new Border { Width = 30, Height = 30, CornerRadius = new CornerRadius(8), Background = Palette.Tint(color, 0x26), Child = Ui.Icon("", 18, color).Also(i => i.HorizontalAlignment = HorizontalAlignment.Center) },
            Ui.Stack(1, Ui.T("Sensors & checks", "h3"), Ui.Row(6, Ui.Dot(color, 8), Ui.T(ok ? "Healthy" : "Needs attention", "", 12.5, color))));
        return Ui.Card(Ui.Stack(10, head, lines), "tile");
    }

    private Control? Suggestions()
    {
        var m = _c.State.Model;
        if (m is null) return null;
        var rows = new[] { "malware", "edr", "sigma" }.SelectMany(k => m.Sec[k].Rows[0])
            .Where(r => r.Kind == "event" && r.Ev is not null && (_c.Insights.ShouldSuggest(r.Ev) || (!r.Muted && !r.Pinned && r.Group.Count >= Insights.NoisyAfter && !_c.Insights.IsDismissed(r.Ev))))
            .OrderByDescending(r => r.Group.Count).Take(3).ToList();
        var folders = ActionBuilder.CodeFolders(new[] { "edr", "sigma" }.SelectMany(k => m.Sec[k].Rows[0]).Where(r => r.Kind == "event" && !r.Pinned))
            .Where(f => !_c.Insights.IsDismissed(CodeFolderKey(f.Folder))).Take(1).ToList();
        if (rows.Count == 0 && folders.Count == 0) return null;
        var list = Ui.Stack(10, Ui.Row(10, Ui.Icon("", 18, Palette.Accent), Ui.T("Suggestions", "h3")),
            Ui.T("These keep coming back. Normal on this PC? Trust them so they stop.", "sub"));
        foreach (var f in folders)
        {
            var trust = Ui.Btn("Trust this folder", "primary small", () => _c.Run(new TrayAction(ActionKind.TrustFolder, "", Arg: f.Folder), [f.Rows[0]]).Observe());
            var keep = Ui.Btn("Don't suggest again", "ghost small", () => { _c.Insights.Dismiss(CodeFolderKey(f.Folder)); Refresh(); });
            var line = new DockPanel();
            var btns = Ui.Row(6, trust, keep);
            DockPanel.SetDock(btns, Dock.Right);
            line.Children.Add(btns);
            line.Children.Add(Ui.Stack(1, Ui.T($"Your code folder: {f.Folder}", "h3"), Ui.T(CodeFolderText(f), "muted")));
            list.Children.Add(line);
        }
        foreach (var r in rows)
        {
            var allow = Ui.Btn("Trust", "primary small", () => _c.Run(new TrayAction(ActionKind.Allow, ""), [r]).Observe());
            var later = Ui.Btn("Ignore for now", "small", () => _c.Run(new TrayAction(ActionKind.MarkReviewed, ""), [r]).Observe(), tip: "Hide it. It comes back if it happens again.");
            var keep = Ui.Btn("Don't suggest again", "ghost small", () => { _c.Insights.Dismiss(r.Ev!); Refresh(); }, tip: "Stop suggesting to trust this. The alert itself still shows.");
            var line = new DockPanel();
            var btns = Ui.Row(6, allow, later, keep);
            DockPanel.SetDock(btns, Dock.Right);
            line.Children.Add(btns);
            line.Children.Add(Ui.Stack(1, Ui.T(new RowItem(r).Title, "h3"), Ui.T(new RowItem(r).Subtitle, "muted")));
            list.Children.Add(line);
        }
        return Ui.Card(list);
    }

    public static string CodeFolderKey(string folder) => $"codefolder|{folder}";

    public static string CodeFolderText(ActionBuilder.CodeFolder f) =>
        $"{f.Rows.Count} alerts come from programs you build here" + (f.Projects.Count > 0 ? $" ({string.Join(", ", f.Projects.Take(4))}{(f.Projects.Count > 4 ? ", ..." : "")})" : "") + ". Malware checks and Defender still run.";

    private Control Weekly()
    {
        var now = DateTime.Now;
        var sum = PeriodSummary.Compute(_c.State.Inputs.Events, now.AddDays(-7), now, _c.IsOpenEvent());
        var stats = new UniformGrid { Columns = 4 };
        void Stat(string value, string label, IBrush color) => stats.Children.Add(Ui.Stack(1, Ui.T(value, "", 20, color, FontWeight.SemiBold), Ui.T(label, "muted")));
        Stat(Math.Max(sum.Open, 0).ToString(), $"left for you, of {sum.Alerts} recorded", sum.OpenUrgent > 0 ? Palette.Danger : Palette.Text);
        Stat(sum.Bans.ToString(), "addresses banned", Palette.Text);
        Stat(sum.SignInFailures.ToString(), "wrong passwords", Palette.Text);
        Stat($"{sum.ScansOk}/{sum.ScansOk + sum.ScansFailed}", "checks OK", sum.ScansFailed > 0 ? Palette.Warn : Palette.Text);
        var body = Ui.Stack(14, Ui.Row(10, Ui.Icon("", 18, Palette.Accent), Ui.T("Your week", "h3"), Ui.T(sum.OneLine, "muted")), stats);
        if (sum.Noisiest.Count > 0)
            body.Children.Add(Ui.Stack(4, Ui.T("MOST FREQUENT", "label"), Ui.Stack(2, sum.Noisiest.Select(n => (Control)Ui.T($"{n.Count}×  {n.Title}", "sub")).ToArray())));
        return Ui.Card(body);
    }
}

internal sealed class LinkTile : Border
{
    private readonly Action _open;

    protected override Type StyleKeyOverride => typeof(Border);

    public LinkTile(Control child, Action open)
    {
        _open = open;
        Child = child;
        Classes.Add("tile");
        Focusable = true;
        Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand);
    }

    protected override void OnPointerPressed(Avalonia.Input.PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (e.Source is not Button && e.Source is Visual v && v.FindAncestorOfType<Button>() is null) _open();
    }

    protected override void OnKeyDown(Avalonia.Input.KeyEventArgs e)
    {
        if (ReferenceEquals(e.Source, this) && e.Key is Avalonia.Input.Key.Enter or Avalonia.Input.Key.Space) { _open(); e.Handled = true; }
        base.OnKeyDown(e);
    }

    protected override Avalonia.Automation.Peers.AutomationPeer OnCreateAutomationPeer() => new Peer(this);

    private sealed class Peer(LinkTile owner) : Avalonia.Automation.Peers.ControlAutomationPeer(owner), Avalonia.Automation.Provider.IInvokeProvider
    {
        protected override Avalonia.Automation.Peers.AutomationControlType GetAutomationControlTypeCore() => Avalonia.Automation.Peers.AutomationControlType.Button;
        protected override bool IsControlElementCore() => true;
        protected override bool IsContentElementCore() => true;
        public void Invoke() => owner._open();
    }
}

internal static class VisualExtensions
{
    public static T? FindAncestorOfType<T>(this Visual v) where T : class
    {
        for (var p = v.GetVisualParent(); p is not null; p = p.GetVisualParent()) if (p is T t) return t;
        return null;
    }

    private static Visual? GetVisualParent(this Visual v) => Avalonia.VisualTree.VisualExtensions.GetVisualParent(v);
}
