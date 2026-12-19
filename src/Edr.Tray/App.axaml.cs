using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using Edr.Core;
using Edr.Tray.Services;
using Edr.Tray.Views;

namespace Edr.Tray;

public partial class App : Application
{
    private readonly TrayContext? _context;
    private TrayIcon? _tray;
    private MainWindow? _window;
    private Controller? _c;
    private DispatcherTimer? _timer;
    private bool _exiting;
    private bool _inTick;
    private bool _tickAgain;
    private readonly CancellationTokenSource _pipeStop = new();
    private ClipboardWatch? _clipboard;
    private string _menuKey = "";

    public static App? Instance { get; private set; }

    public App() : this(null) { }

    internal App(TrayContext? context)
    {
        _context = context;
        Instance = this;
    }

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop && _context is not null)
        {
            desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var state = new TrayState(_context.Paths);
            _c = new Controller(state);
            TaskObserver.ShowFailuresWith(msg => Dispatcher.UIThread.Post(() => _c?.Say(msg, true)));
            ApplyTheme(_c.Prefs.Theme);
            ActualThemeVariantChanged += (_, _) => { Palette.Apply(ActualThemeVariant == Avalonia.Styling.ThemeVariant.Light); ApplyContrast(); _window?.RefreshAll(); };
            if (PlatformSettings is { } ps) ps.ColorValuesChanged += (_, _) => Dispatcher.UIThread.Post(() => ApplyTheme(_c?.Prefs.Theme ?? "system"));
            var icon = Path.Combine(_context.Paths.LocalDir, "freeedr.png");
            ShieldIcon.SavePng(ShieldState.Protected, 128, icon);
            _c.Notifier = new Notifier(state, _c.Prefs);
            _c.Notifier.Register(icon, Environment.ProcessPath ?? _context.Paths.TrayPath, _context.Options.Dev);
            _c.Changed = () => _window?.RefreshAll();
            _c.Updater.Changed += () => { _menuKey = ""; UpdateTray(); };
            _c.Updater.Found = info => _c.Notifier?.Show($"FreeEDR {info.Latest} is available",
                FirstLine(Changelog.IsCombined(info.Notes) ? string.Join("\n", info.Notes.Split('\n').Skip(1)) : info.Notes, "A new version of FreeEDR is ready to download."), "update|", [("What's new", "update|")]);
            _c.RefreshRequested = () => Dispatcher.UIThread.Post(Tick);
            _c.Jobs.Changed += () => Dispatcher.UIThread.Post(() => _window?.RefreshJobs());
            _tray = new TrayIcon { Icon = ShieldIcon.Create(ShieldState.Protected), ToolTipText = "FreeEDR", IsVisible = true };
            _tray.Clicked += (_, _) => ShowDashboard("home", null);
            TrayIcon.SetIcons(this, [_tray]);
            _context.Instance.Listen(onShow: () =>
            {
                var clicks = ToastInbox.Take(_context.Paths, _context.Log.Write);
                Dispatcher.UIThread.Post(() => ToastClicked(clicks));
            }, onExit: () => Dispatcher.UIThread.Post(Exit));
            if (_context.Options.Activate is { Length: > 0 })
            {
                var paths = _context.Paths;
                var log = _context.Log;
                Task.Run(() => ToastInbox.Take(paths, log.Write)).ContinueWith(t => Dispatcher.UIThread.Post(() => ToastClicked(t.Result)), TaskScheduler.Default).Observe();
            }
            Tick();
            EnginePipe.SubscribeAsync(() => Dispatcher.UIThread.Post(Tick), null, _pipeStop.Token).Observe();
            _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
            _timer.Tick += (_, _) => Tick();
            _timer.Start();
            if (_context.Options.ToastTitle is { Length: > 0 } tt)
                _c.Notifier.Show(tt, _context.Options.ToastText ?? "", "page|home", [("Open FreeEDR", "page|home")],
                    _context.Options.ToastLevel is "Error" or "Warning" ? "reminder" : "");
            if (_context.Options.Screenshot is { } shots) { Dispatcher.UIThread.Post(() => Screenshots(shots).Observe(), DispatcherPriority.Background); }
            else if (!_c.Prefs.WelcomeDone) Dispatcher.UIThread.Post(ShowWelcome, DispatcherPriority.Background);
            if (_context.Options.Screenshot is null)
            {
                AnnounceUpgrade();
                var log = _context.Log;
                var c = _c;
                _clipboard = new ClipboardWatch(() => c.State.Config.Clipboard.Watch && c.State.EngineAlive, s => log.Write(s), () => c.Prefs.ClearSecrets,
                    kind => Dispatcher.UIThread.Post(() => c.Say($"FreeEDR cleared a copied {kind} from the clipboard after {ClipboardWatch.SecretLifetime.TotalSeconds:0} seconds, so other programs cannot read it later. Turn this off in Settings > Just for you.")));
                _clipboard.Start();
            }
            else if (_context.Options.Show) ShowDashboard("home", null);
        }
        base.OnFrameworkInitializationCompleted();
    }

    private void Tick() => TickAsync().Observe();

    private async Task TickAsync()
    {
        if (_c is null) return;
        if (_inTick) { _tickAgain = true; return; }
        _inTick = true;
        _tickAgain = false;
        try
        {
            var rebuilt = await _c.State.RefreshAsync();
            if (_exiting) return;
            foreach (var e in _c.State.NewEvents) if (!IsQuiet(e)) _c.Notifier?.Consider(e);
            _c.Notifier?.Tick();
            _c.Winget.Tick();
            _c.Updater.Tick();
            _c.AutoUpdates();
            if (_deferredShow is { } d && !Edr.Core.Native.Win32.IsSessionLocked()) { _deferredShow = null; ShowDashboard(d.Page, d.Select); }
            WeeklyAndLearning();
            UpdateTray();
            if (rebuilt && _window is { IsVisible: true }) _window.RefreshAll();
        }
        catch (Exception e) { _context?.Log.Write($"Tick failed: {e.GetType().Name}: {e.Message}"); }
        finally
        {
            _inTick = false;
            if (_tickAgain && !_exiting) Dispatcher.UIThread.Post(Tick);
        }
    }

    private void AnnounceUpgrade()
    {
        if (_c is null) return;
        if (_c.Updater.Interrupted is { } stuck)
        {
            _c.Notifier?.Show("FreeEDR update did not finish", stuck, "update|", [("Open", "update|")]);
            return;
        }
        if (AppVersion.Parse(_c.Updater.Installed) is not { } now) return;
        var seen = _c.Prefs.LastSeenVersion;
        _c.Prefs.LastSeenVersion = now.ToString();
        if (seen.Length == 0 || AppVersion.Parse(seen) is not { } before || now <= before) return;
        var notes = _c.Updater.NotesSince(before);
        _c.Notifier?.Show($"FreeEDR was updated to {_c.Updater.Installed}", FirstLine(notes, "Everything is set up and running."), "whatsnew|",
            string.IsNullOrWhiteSpace(notes) ? [] : [("What's new", "whatsnew|")]);
    }

    private static string FirstLine(string? text, string fallback)
    {
        var line = (text ?? "").Split('\n').Select(l => l.Trim().TrimStart('-', '*').Trim()).FirstOrDefault(l => l.Length > 0);
        return line is null ? fallback : line.Length > 180 ? line[..177] + "..." : line;
    }

    private void WeeklyAndLearning()
    {
        if (_c?.Notifier is null || !_c.State.EngineAlive) return;
        var now = DateTime.Now;
        if (Ps.ToDate(_c.State.Config.InstalledAt) is { } inst && now - inst >= TimeSpan.FromDays(7) && !_c.Prefs.LearningSummaryShown)
        {
            _c.Prefs.LearningSummaryShown = true;
            var s = PeriodSummary.Compute(_c.State.Inputs.Events, inst, now, _c.IsOpenEvent());
            var learned = _c.State.Model?.Learned ?? 0;
            _c.Notifier.Show("Learning week finished",
                (learned > 0 ? $"FreeEDR learned {learned} normal thing{(learned == 1 ? "" : "s")} done by signed programs and keeps them quiet. " : "") + $"{s.OneLine} Review them under Everything.",
                "page|all", [("Review", "page|all"), ("Open FreeEDR", "page|home")]);
            _c.Prefs.LastWeeklySummary = now.ToString("s");
            return;
        }
        var last = Ps.ToDate(_c.Prefs.LastWeeklySummary);
        if (last is null) { _c.Prefs.LastWeeklySummary = now.ToString("s"); return; }
        if (now - last.Value < TimeSpan.FromDays(7)) return;
        _c.Prefs.LastWeeklySummary = now.ToString("s");
        var sum = PeriodSummary.Compute(_c.State.Inputs.Events, now.AddDays(-7), now, _c.IsOpenEvent());
        _c.Notifier.Show("Your FreeEDR week", sum.OneLine, "page|home", [("See the summary", "page|home")]);
    }

    private void UpdateTray()
    {
        if (_tray is null || _c is null) return;
        var ov = _c.State.Overall;
        var st = _c.State;
        var paused = st.PauseState("edr") == "paused";
        var scanning = st.Status?.Child("scan")?.T("running") == true;
        var up = _c.Updater;
        var offer = up.Info is { } ui && up.Phase is UpdatePhase.Available or UpdatePhase.Ready && !up.Skipped ? ui : null;
        var key = $"{ov.Key}|{ov.Text}|{paused}|{scanning}|{st.EngineAlive}|{offer?.Latest}|{_c.Notifier?.Paused}";
        if (key == _menuKey) return;
        _menuKey = key;
        _tray.Icon = ShieldIcon.Create(ShieldIcon.From(ov.Key));
        _tray.ToolTipText = ov.Text.Length > 60 ? "FreeEDR - " + ov.Text[..57] + "..." : "FreeEDR - " + ov.Text;
        var menu = new NativeMenu();
        menu.Items.Add(new NativeMenuItem(ov.Text.Length > 60 ? ov.Text[..57] + "..." : ov.Text) { IsEnabled = false });
        menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(Item("Open FreeEDR", () => ShowDashboard("home", null)));
        menu.Items.Add(Item(scanning ? "Checking..." : "Check this PC", () => _c.ScanNow().Observe(), enabled: !scanning && st.EngineAlive));
        if (_c.Notifier?.Paused == true)
            menu.Items.Add(Item($"Pop-ups paused until {_c.Notifier.PausedUntil:HH:mm} - show them again", () => { _c.Notifier.PausedUntil = DateTime.MinValue; _menuKey = ""; UpdateTray(); }));
        else
            menu.Items.Add(Item("Pause pop-ups for 1 hour", () => { if (_c.Notifier is { } n) n.PausedUntil = DateTime.Now.AddHours(1); _menuKey = ""; UpdateTray(); }));
        if (offer is not null) menu.Items.Add(Item($"Update available: FreeEDR {offer.Latest}...", () => { ShowDashboard("settings", null); _c.ShowWhatsNew(offer).Observe(); }));
        menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(Item("Quit FreeEDR tray...", () => ExitAsked().Observe()));
        _tray.Menu = menu;
    }

    private bool IsQuiet(Edr.Core.Rec e)
    {
        if (_c is null || e.S("blade") is "system") return false;
        if (e.S("blade") is "wail2ban" && e.S("kind") is not "login") return false;
        return _c.RowOfEvent(e.S("id")) is { } r && !r.Pinned && (r.Muted || r.List == 2 || r.Verdict is Edr.Core.Verdicts.ProbablyFine or Edr.Core.Verdicts.Info);
    }

    private static NativeMenuItem Item(string text, Action a, bool enabled = true)
    {
        var mi = new NativeMenuItem(text) { IsEnabled = enabled };
        mi.Click += (_, _) => a();
        return mi;
    }

    private void ToastClicked(List<string> clicks)
    {
        if (_c is null) return;
        var handled = false;
        foreach (var link in clicks)
            if (ToastLink.Parse(link, _c.Notifier?.Token ?? "") is { } args)
            {
                handled = true;
                _c.Activated(args, ShowDashboard).Observe();
            }
        if (!handled) ShowDashboard(null, null);
    }

    private (string? Page, string? Select)? _deferredShow;

    public void ShowDashboard(string? page, string? select)
    {
        if (_exiting || _c is null) return;
        if (Edr.Core.Native.Win32.IsSessionLocked()) { _deferredShow = (page, select); return; }
        if (_window is null)
        {
            _window = new MainWindow(_c);
            Dialogs.Owner = _window;
            _window.Closing += (_, e) =>
            {
                if (_exiting) return;
                e.Cancel = true;
                _window.Hide();
            };
            _c.Snack = (text, error, label, action) => Dispatcher.UIThread.Post(() =>
            {
                if (_window is { IsVisible: true }) _window.Snack(text, error, label, action);
                else _c.Notifier?.Show(error ? "FreeEDR: not done" : "FreeEDR", text, "page|home", []);
            });
        }
        _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
        _window.RefreshAll();
        if (page is not null || select is not null) _window.Navigate(page ?? "home", select);
    }

    public void ApplySize(string size) => _window?.ApplySize(size);

    public void ApplyTheme(string theme)
    {
        RequestedThemeVariant = theme switch
        {
            "light" => Avalonia.Styling.ThemeVariant.Light,
            "system" => Avalonia.Styling.ThemeVariant.Default,
            _ => Avalonia.Styling.ThemeVariant.Dark,
        };
        Palette.Apply(ActualThemeVariant == Avalonia.Styling.ThemeVariant.Light);
        ApplyContrast();
        _window?.RefreshAll();
    }

    private static readonly string[] HcWindow =
    [
        "BgColor", "BgBrush", "SidebarColor", "SidebarBrush", "SurfaceColor", "SurfaceBrush", "SurfaceHiColor", "SurfaceHiBrush", "SurfaceLoColor", "SurfaceLoBrush",
        "ExpanderContentBackground", "ExpanderHeaderBackground", "MenuFlyoutPresenterBackground", "TextControlBackground", "TextControlBackgroundFocused",
        "DangerZoneBg", "OkBtnBg", "DangerBtnBg", "BtnDisabledBg", "HeroGradient",
    ];

    private static readonly string[] HcText =
    [
        "LineColor", "LineBrush", "TextColor", "TextBrush", "Text2Color", "Text2Brush", "MutedColor", "MutedBrush", "ErrorTextBrush", "FocusRing",
        "ExpanderContentBorderBrush", "ExpanderHeaderBorderBrush", "ExpanderHeaderBorderBrushPointerOver", "ExpanderHeaderBorderBrushPressed", "MenuFlyoutPresenterBorderBrush",
        "TextControlBorderBrush", "TextControlBorderBrushPointerOver", "TextControlBorderBrushFocused", "BtnHoverLine", "DangerZoneLine", "OkBtnLine", "DangerBtnLine",
        "PrimaryLine", "ChipOnLine", "OkBtnFg", "DangerBtnFg", "OkBtnHoverLine", "DangerBtnHoverLine", "PrimaryHoverLine",
    ];

    private static readonly string[] HcHighlight =
    [
        "BtnHoverBg", "GhostHoverBg", "NavHoverBg", "NavActiveHoverBg", "NavActiveBg", "ExpanderHeaderBackgroundPointerOver", "ExpanderHeaderBackgroundPressed",
        "TextControlBackgroundPointerOver", "OkBtnHoverBg", "DangerBtnHoverBg", "PrimaryHoverBg", "PrimaryBg", "RowSelBg", "ChipOnBg", "ToggleSwitchFillOn", "ToggleSwitchFillOnPointerOver",
    ];

    private static readonly string[] HcHighlightText = ["PrimaryFg", "ChipOnFg", "NavActiveFg", "OkBtnHoverFg", "DangerBtnHoverFg"];

    private static readonly string[] HcLink =
    [
        "AccentColor", "AccentBrush", "AccentHiColor", "AccentLoColor", "LinkHoverFg", "SystemAccentColor", "SystemAccentColorLight1", "SystemAccentColorLight2",
        "SystemAccentColorDark1", "OkColor", "OkBrush", "WarnColor", "WarnBrush", "DangerColor", "DangerBrush", "PausedColor", "PausedBrush", "InfoColor",
    ];

    private static readonly string[] HcGray = ["BtnDisabledFg", "BtnDisabledLine"];

    public static bool HighContrastOn() =>
        Current?.PlatformSettings?.GetColorValues().ContrastPreference == Avalonia.Platform.ColorContrastPreference.High;

    private void ApplyContrast()
    {
        foreach (var k in HcWindow.Concat(HcText).Concat(HcHighlight).Concat(HcHighlightText).Concat(HcLink).Concat(HcGray)) Resources.Remove(k);
        if (!HighContrastOn()) return;
        static Avalonia.Media.Color C(int i) { var (r, g, b) = Edr.Core.Native.Win32.SysColor(i); return Avalonia.Media.Color.FromRgb(r, g, b); }
        var window = C(Edr.Core.Native.Win32.ColorWindow);
        var text = C(Edr.Core.Native.Win32.ColorWindowText);
        var hi = C(Edr.Core.Native.Win32.ColorHighlight);
        var hiText = C(Edr.Core.Native.Win32.ColorHighlightText);
        var link = C(Edr.Core.Native.Win32.ColorHotLight);
        var gray = C(Edr.Core.Native.Win32.ColorGrayText);
        void Set(IEnumerable<string> keys, Avalonia.Media.Color color)
        {
            foreach (var k in keys)
                Resources[k] = this.TryGetResource(k, ActualThemeVariant, out var cur) && cur is Avalonia.Media.Color ? color : new Avalonia.Media.SolidColorBrush(color);
        }
        Set(HcWindow, window); Set(HcText, text); Set(HcHighlight, hi); Set(HcHighlightText, hiText); Set(HcLink, link); Set(HcGray, gray);
        Palette.ApplyHighContrast(window, text, hi, hiText, link);
    }

    private WelcomeWindow? _welcome;

    public void ShowWelcome() => ShowWelcomeAsync().Observe();

    private async Task ShowWelcomeAsync()
    {
        if (_c is null) return;
        if (_welcome is { } open) { open.Activate(); return; }
        var w = _welcome = new WelcomeWindow(_c.State.IsProfileOn, _c.Prefs.NotifyLevel);
        var back = _window is { IsVisible: true } dash ? dash.CurrentPage : null;
        try
        {
            if (_window is { IsVisible: true } owner) await w.ShowDialog(owner);
            else
            {
                var tcs = new TaskCompletionSource();
                w.Closed += (_, _) => tcs.TrySetResult();
                w.Show();
                w.Activate();
                await tcs.Task;
            }
        }
        finally { _welcome = null; }
        if (w.Skipped) { _c.Prefs.WelcomeDone = true; return; }
        if (!w.Finished) return;
        _c.Prefs.NotifyLevel = w.NotifyLevel;
        _c.Prefs.WelcomeDone = true;
        if (w.ProfileChoice.Any(kv => kv.Value != _c.State.IsProfileOn(kv.Key))) await _c.SetProfiles(w.ProfileChoice);
        ShowDashboard(back ?? "home", null);
    }

    private async Task Screenshots(string dir)
    {
        Directory.CreateDirectory(dir);
        ShowDashboard("home", null);
        _window!.Width = 1360; _window.Height = 880;
        string? First(string sec) => _c!.State.Model?.Sec[sec].Rows[0].FirstOrDefault(r => r.Ev is not null)?.Ev?.S("id");
        foreach (var page in MainWindow.Pages.Select(p => p.Key).Append("activity"))
        {
            var pick = page switch
            {
                "live" => First("edr"), "malware" => First("malware"), "sigma" => First("sigma"), "intrusion" => First("wail2ban"), "activity" => First("edr"),
                _ => null,
            };
            _window.Navigate(page, pick);
            await Task.Delay(700);
            Render(_window, Path.Combine(dir, page + ".png"));
            if (page == "settings") _window.RenderSettings(Path.Combine(dir, "settings-full.png"));
        }
        if ((_c!.State.Model?.NeedsYou.FirstOrDefault() ?? _c.State.Model?.Sec["edr"].Rows[0].FirstOrDefault(r => r.Ev is not null)) is { } inc)
        {
            IncidentWindow.Open(_c, inc, _window);
            if (IncidentWindow.Current is { } iw)
            {
                for (var t = 0; t < IncidentWindow.TabNames.Length; t++)
                {
                    iw.SelectTab(t);
                    await Task.Delay(500);
                    Render(iw, Path.Combine(dir, $"incident-{t}.png"));
                }
                iw.Close();
            }
        }
        _window.Width = _window.MinWidth; _window.Height = _window.MinHeight;
        foreach (var page in new[] { "home", "live", "intrusion" })
        {
            _window.Navigate(page, page == "live" ? First("edr") : null);
            await Task.Delay(700);
            Render(_window, Path.Combine(dir, page + "-min.png"));
        }
        _window.Width = 1360; _window.Height = 880;
        _window.ExerciseAllViews();
        await Task.Delay(300);
        var w = new WelcomeWindow(_c!.State.IsProfileOn, "important");
        w.Show();
        await Task.Delay(700);
        Render(w, Path.Combine(dir, "welcome.png"));
        w.Close();
        Exit();
    }

    private static void Render(Window w, string file)
    {
        var size = new PixelSize((int)w.Bounds.Width, (int)w.Bounds.Height);
        using var bmp = new Avalonia.Media.Imaging.RenderTargetBitmap(size, new Vector(96, 96));
        bmp.Render(w);
        bmp.Save(file, Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
    }

    public const string QuitText = "Pop-ups, \"Was this you?\" questions and the clipboard check stop until you open FreeEDR from the Start menu or sign in again.\n\nThe engine keeps detecting and logging in the background.";

    private async Task ExitAsked()
    {
        if (!await Dialogs.Confirm("Quit FreeEDR tray", QuitText, "Quit", "Keep running")) return;
        if (_window is { SettingsUnsaved: true } w)
        {
            ShowDashboard("settings", null);
            var choice = await Dialogs.Choose("Unsaved settings", "Your changes on the Settings page are not saved yet. Save them before FreeEDR's dashboard closes?",
                                              ["Save and close", "Close without saving", "Cancel"]);
            if (choice is 2 or -1) return;
            if (choice == 0 && !await w.SaveSettingsNow()) return;
        }
        if (_window is { TrustsPending: true } tw)
        {
            ShowDashboard("allowed", null);
            var choice = await Dialogs.Choose("Trusted apps not applied", "You changed trusted-app switches but did not apply them. Apply them before FreeEDR's dashboard closes?",
                                              ["Apply and close", "Close without applying", "Cancel"]);
            if (choice is 2 or -1) return;
            if (choice == 0 && !await tw.ApplyTrustsNow()) return;
        }
        Exit();
    }

    private void Exit()
    {
        if (_exiting) return;
        _exiting = true;
        _timer?.Stop();
        _pipeStop.Cancel();
        _c?.Close();
        _clipboard?.Dispose();
        if (_tray is not null) _tray.IsVisible = false;
        _window?.Close();
        _c?.State.FlushWrites(TimeSpan.FromSeconds(2));
        (ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.Shutdown();
    }
}
