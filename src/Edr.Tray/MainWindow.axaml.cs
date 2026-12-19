using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Edr.Core;
using Edr.Tray.Services;
using Edr.Tray.Views;

namespace Edr.Tray;

public partial class MainWindow : Window
{
    private readonly Controller _c;
    private readonly Dictionary<string, Button> _nav = [];
    private readonly Dictionary<string, TextBlock> _badges = [];
    private readonly ContentControl _host = new();
    private readonly Border _snack;
    private readonly TextBlock _snackText = new() { Foreground = Palette.OnColorText, VerticalAlignment = VerticalAlignment.Center, MaxWidth = 640 };
    private readonly Button _snackAction = new() { Classes = { "small" }, IsVisible = false, VerticalAlignment = VerticalAlignment.Center };
    private readonly Button _snackClose = new() { Content = "✕", Classes = { "ghost", "small" }, VerticalAlignment = VerticalAlignment.Center, Foreground = Palette.OnColorText };
    private Action? _snackDo;
    private readonly Image _logo = new() { Width = 26, Height = 26 };
    private readonly TextBlock _engine = new() { FontSize = 12, Foreground = Palette.Muted, VerticalAlignment = VerticalAlignment.Center };
    private readonly DispatcherTimer _snackTimer = new() { Interval = TimeSpan.FromSeconds(5) };

    public static readonly (string Key, string Label)[] Pages =
    [
        ("home", "Home"), ("all", "Alerts"), ("live", "Running programs"), ("malware", "Malware"), ("sigma", "Windows log check"), ("intrusion", "Network & sign-ins"),
        ("updates", "Updates"), ("allowed", "Trusted"), ("settings", "Settings"),
    ];

    private readonly List<(DateTime When, string Text, bool Error)> _history = [];
    private readonly Button _bell;
    private readonly HashSet<UpdateJob> _jobOpen = [];
    private int _unseenErrors;

    private readonly HomePage _home;
    private readonly Dictionary<string, ListPage> _lists = [];
    private readonly ListPage _activity;
    private readonly AllowedPage _allowed;
    private readonly SettingsPage _settings;
    private string _page = "home";
    private PixelPoint? _normalPos;
    private Size? _normalSize;

    private bool OnAScreen(PixelPoint p)
    {
        try { return Screens.All.Any(sc => sc.WorkingArea.Intersects(new PixelRect(p.X, p.Y, 40, 40))); }
        catch (Exception e) when (e is InvalidOperationException or NullReferenceException) { return false; }
    }

    public bool SettingsUnsaved => _settings.HasUnsaved;

    public bool TrustsPending => _allowed.HasPending;

    public Task<bool> ApplyTrustsNow() => _allowed.ApplyNow();

    public string CurrentPage => _page;

    public void RenderSettings(string file) => _settings.RenderFull(file);

    public Task<bool> SaveSettingsNow() => _settings.SaveFromOutside();

    public MainWindow() : this(null!) { }

    private IEnumerable<Row> Rows(string sec, int list) => _c.State.Model is { } m ? m.Sec[sec].Rows[list] : [];

    private static IEnumerable<Row> OpenFirst(IEnumerable<Row> rows) =>
        rows.Where(r => !r.Muted).OrderByDescending(r => r.Pinned).ThenByDescending(r => r.NeedsYou).ThenBy(r => r.Verdict == Verdicts.Info);

    public const string ReviewedEmpty = "Nothing closed yet. Closed alerts wait here, each with its reason.";

    public static readonly string[] SimplePages = ["home", "all", "updates", "settings"];

    public static bool ShowsPage(string key, bool expert) => expert || SimplePages.Contains(key);

    public static string NavKeyFor(string page, bool expert) =>
        page == "activity" ? "all" : ShowsPage(page, expert) ? page : page == "allowed" ? "settings" : "all";

    private void ApplyMode()
    {
        foreach (var (k, b) in _nav) b.IsVisible = ShowsPage(k, _c.Prefs.Expert);
        RefreshPage();
    }

    private ListPage ModulePage(Catalog.ModuleTab t)
    {
        var sec = t.Sections[0];
        return new ListPage(_c, t.Name, t.What,
        [
            new("Open", () => OpenFirst(Rows(sec, 0)), $"Nothing open. {t.Name} keeps watching.", CountIf: r => r.NeedsYou),
            new(Clear.LaterWord, () => Rows(sec, 0).Where(r => r.Muted), ReviewedEmpty),
            new("Trusted", () => Rows(sec, 2), "Nothing trusted."),
            new("Blocked", () => Rows(sec, 1), "Nothing blocked."),
        ]);
    }

    public IEnumerable<Row> VpnRows()
    {
        var seen = new Dictionary<string, Rec>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in _c.State.Inputs.Events)
            if (Ps.Eq(e.S("blade"), "network") && Ps.Eq(e.S("kind"), "vpn") && !e.T("list") && e.T("destIp")) seen[e.S("destIp")] = e;
        return seen.Values.OrderByDescending(e => e.S("time"), Ps.Order)
            .Select(e => new Row { Kind = "vpn", Sec = "wail2ban", List = 2, Time = e.S("time"), Cols = [], Ev = e, Key = $"vpn-{e.S("destIp")}", Note = $"VPN gateway {e.S("destIp")}" })
            .ToList();
    }

    private readonly Border _modePill = Ui.Pill(Clear.ModeWord([]), Palette.Accent);

    private void RefreshModePill()
    {
        var on = EnforceConfig.Parts.Where(_c.State.Config.Enforce.On).Select(EnforceConfig.PartName).ToList();
        var text = Clear.ModeWord(on, EnforceConfig.Parts.Length);
        var color = on.Count == 0 ? Palette.Accent : Palette.Danger;
        if (_modePill.Child is TextBlock t && t.Text != text) { t.Text = text; t.Foreground = color; _modePill.BorderBrush = Palette.Tint(color, 0x80); _modePill.Background = Palette.Tint(color, 0x2E); }
        ToolTip.SetTip(_modePill, on.Count == 0 ? "FreeEDR detects and reports; it stops nothing. Turn on \"Stop what it catches\" (Running programs), \"Lock away malware\" (Malware) or \"Block bad servers\" (Network & sign-ins) at the top of that page." : "These parts end what they catch and lock the file away (restorable).");
    }

    private readonly LayoutTransformControl _zoom = new();
    public const double LargeScale = 1.12;
    public const double CompactScale = 0.9;

    public static double ScaleOf(string size) => size switch { "large" => LargeScale, "compact" => CompactScale, _ => 1.0 };

    private string _size = "normal";

    public void ApplySize(string size)
    {
        _size = size;
        var (minW, minH, scale) = FitMinSize(ScaleOf(size), WorkArea());
        _zoom.LayoutTransform = Math.Abs(scale - 1.0) > 0.001 ? new ScaleTransform(scale, scale) : null;
        MinWidth = minW;
        MinHeight = minH;
        if (Width < MinWidth) Width = MinWidth;
        if (Height < MinHeight) Height = MinHeight;
    }

    public static (double MinW, double MinH, double Scale) FitMinSize(double scale, Size? workArea)
    {
        double w = Math.Round(980 * scale), h = Math.Round(620 * scale);
        if (workArea is not { } wa || wa.Width <= 0 || wa.Height <= 0) return (w, h, scale);
        if (scale > 1.0 && (w > wa.Width || h > wa.Height)) { scale = 1.0; w = 980; h = 620; }
        return (Math.Min(w, Math.Floor(wa.Width)), Math.Min(h, Math.Floor(wa.Height)), scale);
    }

    private Size? WorkArea()
    {
        try
        {
            var sc = Screens.ScreenFromWindow(this) ?? Screens.Primary;
            return sc is null ? null : new Size(sc.WorkingArea.Width / sc.Scaling, sc.WorkingArea.Height / sc.Scaling);
        }
        catch (Exception e) when (e is InvalidOperationException or NullReferenceException) { return null; }
    }

    public MainWindow(Controller c)
    {
        InitializeComponent();
        _c = c;
        Icon = ShieldIcon.Create(ShieldState.Protected);
        _home = new HomePage(c, Navigate);
        foreach (var t in Catalog.Modules.Where(t => t.Key is "live" or "malware" or "sigma")) _lists[t.Key] = ModulePage(t);
        var intrusion = Catalog.Modules.First(t => t.Key == "intrusion");
        _lists["intrusion"] = new ListPage(c, intrusion.Name, intrusion.What,
        [
            new("Open", () => OpenFirst(Rows("wail2ban", 0)), $"Nothing open. {intrusion.Name} keeps watching.", CountIf: r => r.NeedsYou),
            new(Clear.LaterWord, () => Rows("wail2ban", 0).Where(r => r.Muted), ReviewedEmpty),
            new("Trusted", () => Rows("wail2ban", 2).Concat(VpnRows()), "Nothing trusted."),
            new("Blocked", () => Rows("wail2ban", 1), "Nothing blocked."),
        ], Directions, viewOf: DirectionOf);
        _lists["intrusion"].ViewChanged += () => { if (_page == "intrusion") RefreshPage(); };
        var upd = Catalog.Modules.First(t => t.Key == "updates");
        _lists["updates"] = new ListPage(c, upd.Name, "Security fixes and app updates.",
        [
            new("Security fixes", () => Rows("cve", 0), "No security fixes needed.", Counted: true),
            new("App updates", () => Rows("apps", 0), "All apps are up to date (checked with winget). Use \"Check apps\" to look again.", Counted: true,
                EmptyNow: () => AppsEmptyText(c.Winget)),
            new("Updated", () => Rows("cve", 1).Concat(Rows("apps", 1)), "Nothing updated yet."),
            new("Later", () => Rows("cve", 2).Concat(Rows("apps", 2)), "Nothing set aside for later."),
            new("Tools", () => [], "", () => ToolPanel.Build(c)),
        ]);
        _activity = new ListPage(c, "Alerts", "Every alert in one place. Pick a part at the top to filter.",
        [
            new("Open", () => OpenFirst(Merge(0, "malware", "edr", "sigma", "wail2ban")), "Nothing open. FreeEDR keeps watching.", CountIf: r => r.NeedsYou),
            new(Clear.LaterWord, () => Merge(0, "malware", "edr", "sigma", "wail2ban").Where(r => r.Muted), ReviewedEmpty),
            new("Trusted", () => Merge(2, "malware", "edr", "sigma", "wail2ban").Concat(VpnRows()), "Nothing trusted."),
            new("Blocked", () => Merge(1, "malware", "edr", "sigma", "wail2ban"), "Nothing blocked."),
            new("Messages", () => c.State.Model?.Messages ?? [], "No messages."),
        ], [("malware", "Malware"), ("edr", "Running programs"), ("sigma", "Windows log check"), ("wail2ban", "Network & sign-ins"), ("cve", "Updates")], showTags: true);
        _allowed = new AllowedPage(c);
        _settings = new SettingsPage(c, Navigate);
        c.IncidentRequested = r => IncidentWindow.Open(c, r, this);
        c.ReviewRequested = () => ReviewWindow.Open(c, this);
        c.ModeChanged = ApplyMode;
        c.ShowMessages = ShowMessages;
        c.Locations.Changed += () => Avalonia.Threading.Dispatcher.UIThread.Post(() => { if (IsVisible) RefreshPage(); });
        _snackTimer.Tick += (_, _) => { if (SnackHeld) _snackTimer.Stop(); else HideSnack(); };
        _snack = new Border
        {
            CornerRadius = new CornerRadius(12), Padding = new Thickness(18, 12), Margin = new Thickness(0, 0, 0, 24), IsVisible = false,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Bottom, BoxShadow = BoxShadows.Parse("0 8 24 0 #66000000"),
            Child = Ui.Row(12, Ui.Icon("", 16, Palette.OnColorText), _snackText),
        };
        ((StackPanel)_snack.Child!).Children.Add(_snackAction);
        ((StackPanel)_snack.Child!).Children.Add(_snackClose);
        AutomationProperties.SetLiveSetting(_snack, AutomationLiveSetting.Assertive);
        AutomationProperties.SetName(_snackClose, "Close message");
        ToolTip.SetTip(_snackClose, "Close");
        _snackClose.Click += (_, _) => HideSnack();
        _snack.PointerEntered += (_, _) => _snackTimer.Stop();
        _snack.PointerExited += (_, _) => RestartSnackTimer();
        _snack.GotFocus += (_, _) => _snackTimer.Stop();
        _snack.LostFocus += (_, _) => Dispatcher.UIThread.Post(RestartSnackTimer);
        _snackAction.Click += (_, _) => { var a = _snackDo; HideSnack(); a?.Invoke(); };
        _settings.UnsavedChanged += RefreshSettingsBadge;
        _allowed.PendingChanged += RefreshSettingsBadge;
        _bell = new Button { Classes = { "ghost", "small" } };
        ToolTip.SetTip(_bell, "Recent messages from FreeEDR");
        AutomationProperties.SetName(_bell, "Recent messages");
        _bell.Click += (_, _) => ShowHistory();
        RefreshBell();
        _zoom.Child = BuildLayout();
        Content = _zoom;
        foreach (var (k, b) in _nav) b.IsVisible = ShowsPage(k, c.Prefs.Expert);
        ApplySize(c.Prefs.Size);
        c.Clipboard = () => Clipboard;
        if (c.Prefs.Window is { } w)
        {
            Width = Math.Max(MinWidth, w.W); Height = Math.Max(MinHeight, w.H);
            _normalSize = new Size(Width, Height);
            if (w.X > -10000 && OnAScreen(new PixelPoint(w.X, w.Y)))
            {
                Position = new PixelPoint(w.X, w.Y);
                _normalPos = Position;
                WindowStartupLocation = WindowStartupLocation.Manual;
            }
            if (w.Max) WindowState = WindowState.Maximized;
        }
        Opened += (_, _) => ApplySize(_size);
        ScalingChanged += (_, _) => ApplySize(_size);
        PositionChanged += (_, e) => { if (WindowState == WindowState.Normal) _normalPos = e.Point; };
        SizeChanged += (_, e) => { if (WindowState == WindowState.Normal) _normalSize = e.NewSize; };
        Closing += (_, _) =>
        {
            var size = WindowState == WindowState.Normal ? Bounds.Size : _normalSize ?? Bounds.Size;
            var pos = WindowState == WindowState.Normal ? Position : _normalPos ?? Position;
            c.Prefs.Window = (size.Width, size.Height, pos.X, pos.Y, WindowState == WindowState.Maximized);
            if (_page == "settings") _settings.RememberScroll();
        };
        Navigate(c.Prefs.LastPage is { Length: > 0 } lp ? lp : "home", null);
    }

    public static readonly (string Key, string Label)[] Directions = [("in", "Incoming network traffic"), ("out", "Outgoing network traffic")];

    public static string DirectionOf(Row r) =>
        r.Kind == "vpn" || r.ExclList == "network" || Ps.Eq(r.Ev?.S("blade"), "network") ? "out" : "in";

    public static string AppsEmptyText(Services.WingetCheck w) =>
        w.Running ? "Checking for app updates with winget..."
        : w.LastProblem.Length > 0 ? $"App updates are not known: {w.LastProblem}. Use \"Check apps\" to try again."
        : w.LastChecked is null ? "Apps were not checked yet. Use \"Check apps\" to look for app updates with winget."
        : "All apps are up to date (checked with winget). Use \"Check apps\" to look again.";

    private IEnumerable<Row> Merge(int list, params string[] keys) =>
        _c.State.Model is { } m
            ? keys.SelectMany(k => m.Sec[k].Rows[list]).OrderByDescending(r => r.Pinned && !r.Muted).ThenByDescending(r => r.Time, Ps.Order)
            : [];

    private Control BuildLayout()
    {
        var brand = Ui.Row(10, _logo, Ui.T("FreeEDR", "", 15, null, FontWeight.Bold), _modePill);
        brand.VerticalAlignment = VerticalAlignment.Center;
        var top = new DockPanel { Margin = new Thickness(18, 8, 14, 0) };
        ToolTip.SetTip(_engine, "The last time the FreeEDR engine (the Windows service) reported that it is working. It checks in every few seconds.");
        var right = Ui.Row(10, _engine, _bell);
        right.VerticalAlignment = VerticalAlignment.Center;
        DockPanel.SetDock(right, Dock.Right);
        top.Children.Add(right);
        top.Children.Add(brand);

        var tabs = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(10, 2, 10, 0) };
        foreach (var (key, label) in Pages)
        {
            var badge = new TextBlock { FontSize = 10.5, FontWeight = FontWeight.Bold, Foreground = Palette.OnColorText, VerticalAlignment = VerticalAlignment.Center };
            var badgeBox = new Border { CornerRadius = new CornerRadius(999), Padding = new Thickness(6, 0), Background = Palette.Danger, Child = badge, IsVisible = false, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 0, 0) };
            _badges[key] = badge;
            var content = Ui.Row(0, Ui.T(label, "", 13).Also(t => t.TextWrapping = TextWrapping.NoWrap), badgeBox);
            var b = new Button { Content = content, Classes = { "tab" } };
            AutomationProperties.SetName(b, label);
            b.Click += (_, _) => Navigate(key, null);
            _nav[key] = b;
            tabs.Children.Add(b);
        }
        var bar = new Border { Background = Palette.Sidebar, BorderBrush = Palette.Line, BorderThickness = new Thickness(0, 0, 0, 1), Child = Ui.Stack(2, top, tabs) };
        var root = new DockPanel();
        DockPanel.SetDock(bar, Dock.Top);
        root.Children.Add(bar);
        root.Children.Add(new Panel { Children = { _host, _snack } });
        return root;
    }

    private static string MapLegacy(string page) => page switch
    {
        "network" => "intrusion", "activity:edr" => "live", "activity:malware" => "malware", "activity:sigma" => "sigma", "activity:wail2ban" => "intrusion",
        "all" => "activity",
        _ => page,
    };

    private string? PageOfEvent(string id)
    {
        if (_c.State.Model is not { } m) return null;
        foreach (var (sec, s) in m.Sec)
            for (var l = 0; l < 3; l++)
                if (s.Rows[l].Any(r => r.Key == id || r.Group.Any(g => g.S("id") == id) || r.Related.Any(g => g.S("id") == id)))
                    return Catalog.ModuleOfSection(sec)?.Key;
        return null;
    }

    public void Navigate(string page, string? selectId)
    {
        var openTab = page == "all:open";
        if (openTab) page = "all";
        page = MapLegacy(page);
        if (page.StartsWith("activity", StringComparison.Ordinal) && selectId is not null && PageOfEvent(selectId) is { } owner) page = owner;
        if (page.IndexOf(':') is var colon and > 0) page = page[..colon];
        if (page != "activity" && !_nav.ContainsKey(page)) page = "home";
        var navKey = NavKeyFor(page, _c.Prefs.Expert);
        if (_page == "settings" && page != "settings") _settings.RememberScroll();
        if (_page == "settings" && page != "settings" && _settings.HasUnsaved)
            Snack("Your settings changes are not saved yet. They wait in Settings until you save or discard them.", false, "Back to Settings", () => Navigate("settings", null));
        if (_page == "allowed" && page != "allowed" && _allowed.HasPending)
            Snack("Your trusted-app switches are not applied yet. They wait in Trusted until you apply them.", false, "Back to Trusted", () => Navigate("allowed", null));
        _page = page;
        _c.Prefs.LastPage = page;
        foreach (var (k, b) in _nav) { if (k == navKey) b.Classes.Add("active"); else b.Classes.Remove("active"); }
        RefreshNavNames();
        Control view = page switch
        {
            "activity" => _activity, "allowed" => _allowed, "settings" => _settings, "home" => _home,
            _ => _lists.TryGetValue(page, out var lp) ? lp : _home,
        };
        if (selectId is null && page == "updates" && _host.Content != view && view is ListPage up) up.PreferTabWithRows();
        _host.Content = view;
        MakeRoomForSnack();
        RefreshPage();
        if (selectId is not null && view is ListPage list) list.SelectAnywhere(selectId);
        else if (openTab && view is ListPage all) all.Select(null, 0);
    }

    public void ShowMessages()
    {
        Navigate("all", null);
        _activity.Select(null, 4);
    }

    public void ExerciseAllViews()
    {
        foreach (var page in _nav.Keys.ToList())
        {
            for (var pass = 0; pass < 2; pass++)
            {
                Navigate(page, null);
                if ((Control?)_host.Content is ListPage lp)
                    for (var t = 0; t < lp.TabCount; t++) { lp.Select(null, t); RefreshPage(); lp.Select(null, t); }
                RefreshPage();
            }
        }
        Navigate("home", null);
    }

    public void RefreshAll()
    {
        var m = _c.State.Model;
        var ov = _c.State.Overall;
        _logo.Source = ShieldIcon.Bitmap(ShieldIcon.From(ov.Key), 64);
        Icon = ShieldIcon.Create(ShieldIcon.From(ov.Key));
        Title = $"FreeEDR - {ov.Text}";
        void Badge(string k, int n, IBrush color, string what)
        {
            _badges[k].Text = n > 99 ? "99+" : n.ToString();
            ((Border)_badges[k].Parent!).IsVisible = n > 0;
            ((Border)_badges[k].Parent!).Background = color;
            _navCounts[k] = n > 0 ? $"{n} {what}" : "";
        }
        if (m is not null)
        {
            Badge("home", m.NeedsYou.Count, Verdicts.Worst(m.NeedsYou) == Verdicts.Act ? Palette.Danger : Palette.Warn, "need you");
            _navCounts["all"] = m.NeedsYou.Count > 0 ? $"{m.NeedsYou.Count} need you" : "";
            foreach (var t in Catalog.Modules)
            {
                if (t.Key == "updates") { Badge("updates", m.Sec["cve"].Count + m.Sec["apps"].Count, Verdicts.UrgentFixes(m).Count > 0 ? Palette.Danger : Palette.BadgeNeutral, "waiting"); continue; }
                var s = m.Sec[t.Sections[0]];
                Badge(t.Key, s.Attention > 0 ? s.Attention : 0, ModuleStatus.AttentionColor(s, badge: true), "need you");
            }
        }
        RefreshNavNames();
        RefreshModePill();
        var beat = ModelBuilder.FormatWhen(_c.State.Status?.S("heartbeat"), "HH:mm:ss");
        _engine.Text = Clear.HeaderLine(_c.State.EngineAlive, _c.Prefs.Expert, beat);
        ToolTip.SetTip(_engine, _c.State.EngineAlive ? $"FreeEDR's engine is running, last check-in {beat}." : "FreeEDR's engine is not running. Home has a Restart button.");
        _engine.Foreground = _c.State.EngineAlive ? Palette.Muted : Palette.Danger;
        RefreshPage();
        RefreshSettingsBadge();
    }

    private static string NavLabel(string k) => Pages.FirstOrDefault(p => p.Key == k).Label ?? k;

    private readonly Dictionary<string, string> _navCounts = [];

    private void RefreshNavNames()
    {
        var current = NavKeyFor(_page, _c.Prefs.Expert);
        foreach (var k in _nav.Keys)
        {
            var parts = new List<string> { NavLabel(k) };
            if (k == "settings" && _settings.HasUnsaved) parts.Add("unsaved changes");
            else if (k == "allowed" && _allowed.HasPending) parts.Add("changes not applied");
            else if (_navCounts.GetValueOrDefault(k) is { Length: > 0 } count) parts.Add(count);
            if (k == current) parts.Add("current page");
            AutomationProperties.SetName(_nav[k], string.Join(", ", parts));
        }
    }

    private void RefreshSettingsBadge()
    {
        var unsaved = _settings.HasUnsaved;
        _badges["settings"].Text = unsaved ? "Unsaved" : "";
        var box = (Border)_badges["settings"].Parent!;
        box.IsVisible = unsaved;
        box.Background = Palette.BadgeWarn;
        var pending = _allowed.HasPending;
        _badges["allowed"].Text = pending ? "Not applied" : "";
        var abox = (Border)_badges["allowed"].Parent!;
        abox.IsVisible = pending;
        abox.Background = Palette.BadgeWarn;
        RefreshNavNames();
    }

    private void RefreshPage()
    {
        switch (_page)
        {
            case "activity": _activity.Refresh(); break;
            case "allowed": _allowed.Refresh(); break;
            case "settings": _settings.Refresh(); break;
            case "home": _home.Refresh(); break;
            default:
                if (_lists.TryGetValue(_page, out var lp))
                {
                    var t = Catalog.Modules.First(x => x.Key == _page);
                    lp.SetBanner(ModuleBanner(t));
                    if (_page == "intrusion") lp.SetHeaderExtra(DirectionSwitch(lp.View));
                    if (EnforceHeader(_page) is { } enforce) lp.SetHeaderExtra(enforce);
                    if (_page == "updates") { lp.SetHeaderExtra(UpdatesHeader()); lp.SetBanner(UpdatesBanner(t)); }
                    lp.Refresh();
                }
                break;
        }
    }

    private Control ModuleBanner(Catalog.ModuleTab t)
    {
        var (color, status) = ModuleStatus.Of(_c, t);
        var st = _c.State.PauseState(t.PauseBlade);
        Control action = st == "paused"
            ? Ui.Btn("Resume", "ok small", () => _c.Resume(t.PauseBlade).Observe(), icon: "")
            : HomePage.PauseButton(_c, t.PauseBlade, "Pause");
        action.IsEnabled = _c.State.EngineAlive;
        AutomationProperties.SetName(action, $"{(st == "paused" ? "Resume" : "Pause")} {t.Name}");
        var head = Ui.Row(8, Ui.Dot(color, 9), Ui.T(status, "h3", null, color));
        if (st == "error") head.Children.Add(Ui.Btn("Show why", "link", ShowMessages));
        var left = Ui.Stack(3, head);
        ToolTip.SetTip(left, $"Includes: {t.Includes}");
        var d = new DockPanel();
        DockPanel.SetDock(action, Dock.Right);
        action.VerticalAlignment = VerticalAlignment.Center;
        d.Children.Add(action);
        d.Children.Add(left);
        return new Border { Classes = { "banner" }, Background = Palette.Tint(color, 0x16), BorderBrush = Palette.Tint(color, 0x50), Child = d };
    }

    public static string EnforcePart(string moduleKey) => moduleKey switch { "live" => "realtime", "malware" => "malware", "intrusion" => "network", _ => "" };

    private Control? EnforceHeader(string moduleKey)
    {
        var part = EnforcePart(moduleKey);
        if (part.Length == 0 || part == "network") return null;
        var on = _c.State.Config.Enforce.On(part);
        var what = part == "malware" ? "Lock away malware" : "Stop what it catches";
        var tip = on ? "FreeEDR ends what it catches here and locks the file away (you can restore it). Core Windows parts are never stopped."
                     : "FreeEDR only detects and reports here; nothing is stopped.";
        return PartSwitch(what, on, false, tip, () => _c.SetEnforce(part, !on).Observe());
    }

    private static Control PartSwitch(string what, bool on, bool paused, string tip, Action flip)
    {
        var label = Ui.T(what, "h3").Also(t => t.VerticalAlignment = VerticalAlignment.Center);
        var pill = paused ? Ui.Pill("Paused", Palette.Paused) : on ? Ui.Pill("On", Palette.Ok) : Ui.Pill("Off", Palette.Muted);
        var btn = Ui.Btn(on ? "Turn off" : "Turn on", on ? "small" : "primary small", flip, tip: tip + " Windows asks for administrator approval.");
        AutomationProperties.SetName(btn, $"{(on ? "Turn off" : "Turn on")}: {what}");
        ToolTip.SetTip(label, tip);
        var row = Ui.Row(10, label, pill, btn);
        row.VerticalAlignment = VerticalAlignment.Center;
        return row;
    }

    private Control UpdatesHeader()
    {
        var w = _c.Winget;
        var when = w.Running ? "Checking for app updates..." : w.LastChecked is { } t ? $"Apps checked {Ui.When(t.ToString("s"))}" : "Apps not checked yet";
        var check = Ui.Btn(w.Running ? "Checking apps..." : "Check apps", "small", () => { w.CheckNow(); _c.Say("Checking for app updates with winget. This takes up to a minute."); RefreshPage(); }, icon: "");
        check.IsEnabled = !w.Running;
        var hasCve = Rows("cve", 0).Any();
        var all = Ui.Btn("Update all apps", hasCve ? "small" : "primary small", () => _c.Run(new TrayAction(ActionKind.UpdateAllApps, ""), Rows("apps", 0).ToList()).Observe(), icon: "");
        all.IsEnabled = Rows("apps", 0).Any();
        ToolTip.SetShowOnDisabled(all, true);
        ToolTip.SetTip(all, all.IsEnabled ? "Updates every app in the App updates tab with winget, one at a time"
            : w.Running ? "Wait: FreeEDR is still checking for app updates"
            : w.LastChecked is null ? "No app updates found yet: press Check apps first"
            : "Nothing to update: every app winget knows is up to date");
        var fixAll = Ui.Btn("Install all fixes", hasCve ? "primary small" : "small", () => _c.Run(new TrayAction(ActionKind.UpdateCve, ""), Rows("cve", 0).ToList()).Observe());
        fixAll.IsEnabled = Rows("cve", 0).Any() && !_c.Jobs.Busy;
        ToolTip.SetShowOnDisabled(fixAll, true);
        ToolTip.SetTip(fixAll, fixAll.IsEnabled ? "Updates every Python package with a known security problem to its fixed version"
            : _c.Jobs.Busy ? "Wait: an update is already running (see the list at the top of this page)"
            : "Nothing to fix: no known security problem with a fix was found");
        var autoCve = new ToggleSwitch { OnContent = "On: install fixes by themselves", OffContent = "Off: ask me", IsChecked = _c.Prefs.AutoCve, VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(autoCve, "Auto-install security fixes");
        ToolTip.SetTip(autoCve, "Installs every fixed Python package as soon as the scan finds a security problem with a fix, without asking. You are told what was updated. The same switch is in Settings.");
        autoCve.IsCheckedChanged += (_, _) =>
        {
            if (_c.Prefs.AutoCve == (autoCve.IsChecked == true)) return;
            _c.Prefs.AutoCve = autoCve.IsChecked == true;
            _c.Say(_c.Prefs.AutoCve ? "Security fixes now install by themselves." : "Security fixes wait for you again.");
        };
        var autoApps = new ToggleSwitch { OnContent = "On: update apps by themselves", OffContent = "Off: ask me", IsChecked = _c.Prefs.AutoApps, VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(autoApps, "Auto-update apps");
        ToolTip.SetTip(autoApps, "Updates every app winget finds an update for, without asking. Apps you hide, or list under Settings > Automatic updates, are left alone. The same switch is in Settings.");
        autoApps.IsCheckedChanged += (_, _) =>
        {
            if (_c.Prefs.AutoApps == (autoApps.IsChecked == true)) return;
            _c.Prefs.AutoApps = autoApps.IsChecked == true;
            _c.Say(_c.Prefs.AutoApps ? "Apps now update by themselves." : "App updates wait for you again.");
        };
        fixAll.IsVisible = hasCve;
        var line1 = Ui.Row(10, Ui.T(w.LastProblem.Length > 0 ? w.LastProblem : when, "muted").Also(x => x.VerticalAlignment = VerticalAlignment.Center), check, fixAll, all);
        line1.HorizontalAlignment = HorizontalAlignment.Right;
        var line2 = Ui.Row(14, Ui.T("Auto-install security fixes", "h3").Also(t => t.VerticalAlignment = VerticalAlignment.Center), autoCve, Ui.T("Auto-update apps", "h3").Also(t => t.VerticalAlignment = VerticalAlignment.Center), autoApps);
        line2.HorizontalAlignment = HorizontalAlignment.Right;
        return Ui.Stack(6, line1, line2);
    }

    private Control UpdatesBanner(Catalog.ModuleTab t) => JobsPanel() is { } jobs ? Ui.Stack(10, ModuleBanner(t), jobs) : ModuleBanner(t);

    public void RefreshJobs()
    {
        if (_page == "updates" && _lists.TryGetValue("updates", out var lp))
        {
            lp.SetBanner(UpdatesBanner(Catalog.Modules.First(x => x.Key == "updates")));
            lp.SetHeaderExtra(UpdatesHeader());
        }
    }

    private Control? JobsPanel()
    {
        var jobs = _c.Jobs.All.OrderByDescending(j => j.Queued).Take(12).ToList();
        if (jobs.Count == 0) return null;
        var running = jobs.Count(j => j.State is JobState.Queued or JobState.Running);
        var head = new DockPanel();
        var clear = Ui.Btn("Clear finished", "ghost small", () => { _c.Jobs.ClearFinished(); RefreshJobs(); });
        clear.IsEnabled = jobs.Any(j => j.State is JobState.Done or JobState.Failed or JobState.Cancelled);
        DockPanel.SetDock(clear, Dock.Right);
        head.Children.Add(clear);
        var ok = jobs.Count(j => j.State == JobState.Done);
        var bad = jobs.Count(j => j.State == JobState.Failed);
        head.Children.Add(Ui.T(running > 0 ? $"Updating - {running} to go" : $"Updates finished: {ok} worked{(bad > 0 ? $", {bad} did not" : "")}", "h3"));
        var list = Ui.Stack(8, head);
        foreach (var j in jobs)
        {
            var (glyph, color) = j.State switch
            {
                JobState.Queued => ("⏳", (IBrush)Palette.Muted),
                JobState.Running => ("⟳", Palette.Accent),
                JobState.Done => ("✔", Palette.Ok),
                JobState.Failed => ("✖", Palette.Danger),
                _ => ("–", Palette.Muted),
            };
            var line = new DockPanel();
            var icon = Ui.T(glyph, "", 14, color);
            icon.Width = 22;
            icon.VerticalAlignment = VerticalAlignment.Top;
            DockPanel.SetDock(icon, Dock.Left);
            line.Children.Add(icon);
            var job = j;
            if (j.State == JobState.Queued)
            {
                var cancel = Ui.Btn("Cancel", "ghost small", () => { _c.Jobs.Cancel(job); RefreshJobs(); });
                DockPanel.SetDock(cancel, Dock.Right);
                line.Children.Add(cancel);
            }
            var status = Ui.T(j.StatusText, "muted");
            status.TextWrapping = TextWrapping.Wrap;
            if (j.State == JobState.Failed) status.Foreground = Palette.ErrorText;
            var name = Ui.T(j.Name, "", 12.5, null, FontWeight.SemiBold);
            name.TextWrapping = TextWrapping.Wrap;
            var text = Ui.Stack(2, name, status);
            var lines = j.Lines;
            if (lines.Count > 0)
            {
                var exp = new Expander
                {
                    Header = Ui.T($"Show what is happening ({lines.Count} lines)", "muted"), IsExpanded = _jobOpen.Contains(j), HorizontalAlignment = HorizontalAlignment.Stretch,
                    Content = new ScrollViewer
                    {
                        MaxHeight = 220,
                        Content = new SelectableTextBlock
                        {
                            Text = string.Join("\n", lines.TakeLast(80)), FontFamily = new FontFamily("Cascadia Mono, Consolas, monospace"), FontSize = 11,
                            TextWrapping = TextWrapping.Wrap, Foreground = Palette.Text2,
                        },
                    },
                };
                exp.PropertyChanged += (_, ev) =>
                {
                    if (ev.Property != Expander.IsExpandedProperty) return;
                    if (exp.IsExpanded) _jobOpen.Add(job); else _jobOpen.Remove(job);
                };
                text.Children.Add(exp);
            }
            line.Children.Add(text);
            list.Children.Add(line);
        }
        return new Border { Classes = { "card" }, Padding = new Thickness(14, 10), Child = new ScrollViewer { MaxHeight = 260, Content = list } };
    }

    private void ShowHistory()
    {
        var list = Ui.Stack(6);
        if (_history.Count == 0) list.Children.Add(Ui.T("No messages yet.", "muted"));
        foreach (var (when, text, error) in _history.AsEnumerable().Reverse())
            list.Children.Add(Ui.Stack(1, Ui.T(when.ToString("HH:mm:ss"), "muted"),
                new SelectableTextBlock { Text = text, TextWrapping = TextWrapping.Wrap, MaxWidth = 460, FontSize = 12, Foreground = error ? Palette.ErrorText : Palette.Text }));
        Flyout? fly = null;
        var clear = Ui.Btn("Clear", "ghost small", () => { _history.Clear(); _unseenErrors = 0; RefreshBell(); fly?.Hide(); });
        clear.IsVisible = _history.Count > 0;
        fly = new Flyout { Content = Ui.Stack(8, Ui.T("Recent messages", "h3"), new ScrollViewer { MaxHeight = 420, Content = list }, clear), Placement = PlacementMode.BottomEdgeAlignedRight };
        fly.ShowAt(_bell);
        _unseenErrors = 0;
        RefreshBell();
    }

    private void RefreshBell()
    {
        var icon = Ui.Icon("", 14, _unseenErrors > 0 ? Palette.Danger : Palette.Muted);
        _bell.Content = _unseenErrors > 0 ? Ui.Row(4, icon, Ui.T(_unseenErrors.ToString(), "", 11, Palette.Danger, FontWeight.Bold)) : icon;
        AutomationProperties.SetName(_bell, _unseenErrors > 0 ? $"Recent messages, {_unseenErrors} problems" : "Recent messages");
    }

    private Control DirectionSwitch(string view)
    {
        if (view == "out")
        {
            var on = _c.State.Config.Enforce.On("network");
            return PartSwitch("Block bad servers", on, false,
                on ? "Connections from this PC to servers on a malware or phishing list are blocked in Windows Firewall."
                   : "Connections to servers on a malware or phishing list are only reported.",
                () => _c.SetEnforce("network", !on).Observe());
        }
        var block = _c.State.Config.Wail2Ban.Block;
        return PartSwitch("Block password guessers", block, _c.State.PauseState("wail2ban") == "paused",
            block ? "Computers that keep guessing passwords (Remote Desktop, file sharing, SSH, SQL Server) are blocked in Windows Firewall, longer each time. Turn off: guessing is still reported, existing bans stay until they expire."
                  : "Password guessing is only reported; nobody is blocked. Turn on: computers that keep failing to sign in are blocked for 5 minutes at first, longer for repeat offenders.",
            () => _c.SaveSettings(new System.Text.Json.Nodes.JsonObject { ["wail2ban"] = new System.Text.Json.Nodes.JsonObject { ["block"] = !block } }).Observe());
    }

    public void Snack(string text, bool error, string? actionLabel = null, Action? action = null)
    {
        Dispatcher.UIThread.Post(() =>
        {
            _snackText.Text = text;
            AutomationProperties.SetName(_snack, text);
            AutomationProperties.SetLiveSetting(_snack, error ? AutomationLiveSetting.Assertive : AutomationLiveSetting.Polite);
            _snack.Background = error ? Palette.SnackError : Palette.SnackInfo;
            _snackDo = action;
            _snackAction.Content = actionLabel;
            _snackAction.IsVisible = actionLabel is not null && action is not null;
            _snack.IsVisible = true;
            Dispatcher.UIThread.Post(MakeRoomForSnack, DispatcherPriority.Background);
            _snackTimer.Stop();
            _snackTimed = true;
            _snackTimer.Interval = TimeSpan.FromSeconds(error ? 15 : _snackAction.IsVisible ? 10 : 6);
            if (!SnackHeld) _snackTimer.Start();
            _history.Add((DateTime.Now, text, error));
            if (_history.Count > 40) _history.RemoveAt(0);
            if (error) _unseenErrors++;
            RefreshBell();
        });
    }

    private bool _snackTimed;

    private bool SnackHeld => _snack.IsPointerOver || _snack.IsKeyboardFocusWithin;

    private void RestartSnackTimer()
    {
        if (!_snack.IsVisible || !_snackTimed || SnackHeld) return;
        _snackTimer.Stop();
        _snackTimer.Start();
    }

    private void HideSnack()
    {
        _snackTimer.Stop();
        _snackTimed = false;
        _snack.IsVisible = false;
        _snackDo = null;
        _host.Padding = default;
    }

    private void MakeRoomForSnack()
    {
        if (!_snack.IsVisible) { _host.Padding = default; return; }
        var h = _snack.Bounds.Height > 0 ? _snack.Bounds.Height : 48;
        _host.Padding = new Thickness(0, 0, 0, h + _snack.Margin.Bottom + 8);
    }
}

public static class ModuleStatus
{
    public static IBrush AttentionColor(SectionModel s, bool badge = false) =>
        Verdicts.Worst(s.Rows[0].Where(r => r.NeedsYou)) == Verdicts.Act ? Palette.Danger : badge ? Palette.BadgeWarn : Palette.Warn;

    public static (IBrush Color, string Status) Of(Controller c, Catalog.ModuleTab t)
    {
        var m = c.State.Model;
        var st = c.State.PauseState(t.PauseBlade);
        if (!c.State.EngineAlive) return (Palette.Danger, "Engine stopped - nothing is being checked");
        if (st == "error") return (Palette.Danger, "Not working");
        if (st == "paused")
        {
            var ps = ModelBuilder.PauseState(c.State.Status, t.PauseBlade);
            return (Palette.Paused, "Paused " + (ps is null ? "" : ModelBuilder.FormatUntil(ps)));
        }
        if (m is null) return (Palette.Muted, "Loading...");
        if (t.Key == "updates")
        {
            int cve = m.Sec["cve"].Count, apps = m.Sec["apps"].Count;
            if (cve > 0) return (Verdicts.UrgentFixes(m).Count > 0 ? Palette.Danger : Palette.Info, $"Python packages: {Ui.Plural(cve, "update")} waiting" + (apps > 0 ? $", {Ui.Plural(apps, "app update")}" : ""));
            if (apps > 0) return (Palette.Info, $"{Ui.Plural(apps, "app update")} available (optional)");
            return (Palette.Ok, "On - all up to date");
        }
        var s = m.Sec[t.Sections[0]];
        if (s.Attention > 0) return (AttentionColor(s), $"On - {s.Attention} need{(s.Attention == 1 ? "s" : "")} you");
        if (s.Count > 0) return (Palette.Ok, $"On - nothing needs you ({s.Count} for your information)");
        return (Palette.Ok, "On - all clear");
    }
}
