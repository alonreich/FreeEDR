using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;
using Edr.Tray.Services;

namespace Edr.Tray.Views;

public sealed class SettingsPage : UserControl
{
    private readonly Controller _c;
    private readonly Action<string, string?>? _navigate;
    private readonly StackPanel _root = new() { Spacing = 12, Margin = new Thickness(20, 16, 20, 20), HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly Masonry _dynamic = new();
    private readonly Masonry _advanced = new();
    private readonly Expander _advancedBox = new() { HorizontalAlignment = HorizontalAlignment.Stretch, Margin = new Thickness(0, 4, 0, 0) };
    private Control? _you, _auto, _upd;
    private readonly ScrollViewer _scroll = new() { HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
    private readonly ContentControl _barHost = new();
    private readonly TextBox _search = new()
    {
        PlaceholderText = "Search settings (e.g. quiet, ipv6, defender, theme, scan)...",
        Width = 460,
        HorizontalAlignment = HorizontalAlignment.Left,
        Margin = new Thickness(0, 4, 0, 4),
    };
    private readonly Button _clearSearch;
    private Form? _form;
    private string _shown = "";
    private bool _wasUnsaved;
    private bool _restoreScroll = true;
    private DateTime _savedAt = DateTime.MinValue;
    private string _notice = "";

    private readonly WrapPanel _quietChips = new() { Orientation = Orientation.Horizontal };
    private readonly StackPanel _gameSuggestions = new() { Spacing = 6, IsVisible = false };
    private readonly ComboBox _runningAppsCombo = new() { Width = 240, PlaceholderText = "Pick a running app..." };
    private readonly TextBox _quietCustom = new() { PlaceholderText = "Program name, like obs64*", Width = 200 };
    private readonly TextBlock _quietErrorText = new() { Foreground = Palette.ErrorText, FontSize = 11.5, IsVisible = false, TextWrapping = Avalonia.Media.TextWrapping.Wrap, MaxWidth = 560 };
    private readonly TextBlock _learning = Ui.T("", "muted").Also(t => { t.TextWrapping = Avalonia.Media.TextWrapping.Wrap; t.MaxWidth = 560; });
    private readonly Field _quietField;

    private readonly ChoiceChip _sizeNormal = new("Normal");
    private readonly ChoiceChip _sizeSmall = new("Compact");
    private readonly ChoiceChip _sizeLarge = new("Large");
    private readonly ChoiceChip _themeSystem = new("Same as Windows");
    private readonly ChoiceChip _modeSimple = new("Simple");
    private readonly ChoiceChip _modeExpert = new("Expert");
    private readonly ChoiceChip _themeDark = new("Dark");
    private readonly ChoiceChip _themeLight = new("Light");
    private readonly ComboBox _aiCombo = new() { MinWidth = 220, ItemsSource = ExplainPrompt.Providers.Select(p => p.Name).ToList() };

    private readonly ChoiceChip _notifyCrit = new("Critical only");
    private readonly ChoiceChip _notifyImp = new("Important (recommended)");
    private readonly ChoiceChip _notifyAll = new("All alerts");

    public bool HasUnsaved => _form?.Changes().Count > 0;

    public event Action? UnsavedChanged;

    public SettingsPage(Controller c, Action<string, string?>? navigate = null)
    {
        _c = c;
        _navigate = navigate;
        Grid.SetIsSharedSizeScope(_root, true);
        _scroll.Content = _root;
        var dock = new DockPanel();
        DockPanel.SetDock(_barHost, Dock.Bottom);
        dock.Children.Add(_barHost);
        dock.Children.Add(_scroll);
        Content = dock;

        _clearSearch = Ui.Btn("✕", "ghost small", () => _search.Text = "", tip: "Clear search");
        _clearSearch.IsVisible = false;
        AutomationProperties.SetName(_search, "Search all settings");
        _search.TextChanged += (_, _) =>
        {
            _clearSearch.IsVisible = !string.IsNullOrWhiteSpace(_search.Text);
            FilterSettings(_search.Text);
        };

        _quietField = new Field
        {
            IsDefault = () => _c.QuietList.SequenceEqual(new EdrConfig().QuietProcesses, StringComparer.OrdinalIgnoreCase),
            Reset = () =>
            {
                _c.Prefs.QuietProcesses = new EdrConfig().QuietProcesses;
                BuildQuietChips();
            },
            Error = () => "",
        };
        _quietField.DefaultLink.Click += (_, _) => _quietField.Reset();

        var searchRow = Ui.Row(8, Ui.Icon("", 16, Palette.Muted), _search, _clearSearch);

        _root.Children.Add(Ui.Stack(4, Ui.T("Settings", "h1"),
            Ui.T("PC settings need Save.", "sub"),
            searchRow));
        _you = YouSection();
        _auto = AutoSection();
        _upd = new UpdatePanel(c);
        c.DoorsChanged += () => LoadDoors().Observe();
        LoadDoors().Observe();
        _root.Children.Add(_dynamic);
        _advancedBox.Header = Ui.Stack(2, Ui.T("Advanced settings", "h2"),
            Ui.T("Password-guessing guard, Microsoft Defender, scans, network checks, FreeEDR updates, backup, troubleshooting and reset. Most people never need these.", "muted").Also(t => t.TextWrapping = Avalonia.Media.TextWrapping.Wrap));
        _advancedBox.Content = _advanced;
        _advancedBox.IsExpanded = _c.Prefs.AdvancedOpen("settingsPage");
        _advancedBox.PropertyChanged += (_, ev) =>
        {
            if (ev.Property == Expander.IsExpandedProperty && string.IsNullOrWhiteSpace(_search.Text) && _c.Prefs.AdvancedOpen("settingsPage") != _advancedBox.IsExpanded)
                _c.Prefs.SetAdvancedOpen("settingsPage", _advancedBox.IsExpanded);
        };
        _root.Children.Add(_advancedBox);
        AddHandler(KeyDownEvent, OnKey, RoutingStrategies.Tunnel);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _restoreScroll = true;
    }

    public void RememberScroll()
    {
        if (_root.Children.Count > 0 && _scroll.Extent.Height > 0) _c.Prefs.SettingsScroll = _scroll.Offset.Y;
    }

    private void OnKey(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.S && e.KeyModifiers == KeyModifiers.Control)
        {
            e.Handled = true;
            SaveShortcut().Observe();
        }
        else if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None)
        {
            foreach (var box in new[] { _search, _quietCustom })
                if (box.IsKeyboardFocusWithin && !string.IsNullOrEmpty(box.Text))
                {
                    box.Text = "";
                    e.Handled = true;
                    return;
                }
            if (!HasUnsaved) return;
            e.Handled = true;
            EscapeKey().Observe();
        }
    }

    private async Task SaveShortcut()
    {
        if (_form is null) return;
        if (_form.CanSave) await Save();
        else if (_form.HasChanges) _c.Say($"Not saved. Fix: {_form.ErrorLabels()}.", true);
        else _c.Say("No changes to save.", false);
    }

    private async Task EscapeKey()
    {
        if (!HasUnsaved) return;
        if (await Dialogs.Confirm("Discard changes", "Throw away your unsaved changes on this page?", "Discard", "Keep editing")) Discard();
    }

    private static Control Section(string icon, string title, string sub, params Control[] body)
    {
        var s = Ui.Stack(14, Ui.Header(icon, Ui.T(title, "h2"), Ui.T(sub, "muted")));
        foreach (var b in body) s.Children.Add(b);
        var card = Ui.Card(s);
        card.Tag = $"{title} {sub}";
        return card;
    }

    private static Button InfoButton(string label, string tip)
    {
        var info = new Button { Classes = { "info" }, Content = Ui.Icon("", 13, Palette.Muted), VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(4, 0, 0, 0) };
        info.Flyout = new Flyout { Content = new TextBlock { Text = tip, MaxWidth = 380, TextWrapping = Avalonia.Media.TextWrapping.Wrap } };
        ToolTip.SetTip(info, new TextBlock { Text = tip, MaxWidth = 380, TextWrapping = Avalonia.Media.TextWrapping.Wrap });
        ToolTip.SetShowDelay(info, 150);
        AutomationProperties.SetName(info, $"About {label}");
        AutomationProperties.SetHelpText(info, tip);
        return info;
    }

    private static Control Row(string label, Control input, string tip, Control? extra = null, Field? f = null, bool fill = false, params Control[] below)
    {
        AutomationProperties.SetName(input, label);
        AutomationProperties.SetHelpText(input, tip);
        var text = Ui.T(label, "h3").Also(t => { t.MaxWidth = 170; t.TextWrapping = Avalonia.Media.TextWrapping.Wrap; t.VerticalAlignment = VerticalAlignment.Top; });
        var head = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 4, 16, 0), Children = { text, InfoButton(label, tip) } };
        var g = new Grid { ColumnDefinitions = { new ColumnDefinition(GridLength.Auto) { SharedSizeGroup = "label", MinWidth = 150 }, new ColumnDefinition(GridLength.Star) } };
        g.Children.Add(head);
        var right = Ui.Stack(4);
        var line = Ui.Row(10);
        input.VerticalAlignment = VerticalAlignment.Center;
        if (fill) right.Children.Add(input);
        else line.Children.Add(input);
        if (extra is not null) line.Children.Add(extra);
        if (f is not null) line.Children.Add(f.DefaultLink);
        if (line.Children.Count > 0) right.Children.Add(line);
        foreach (var b in below) { b.HorizontalAlignment = HorizontalAlignment.Left; right.Children.Add(b); }
        if (f is not null) { f.Input = input; f.Label = label; f.Tip = tip; right.Children.Add(f.ErrorText); }
        Grid.SetColumn(right, 1);
        g.Children.Add(right);
        g.Tag = $"{label} {tip}";
        return g;
    }

    private sealed class Field
    {
        public required Func<bool> IsDefault { get; init; }
        public required Action Reset { get; init; }
        public Func<string> Error { get; init; } = () => "";
        public string Group { get; init; } = "";
        public Button DefaultLink { get; } = new() { Content = "Default", Classes = { "link" }, VerticalAlignment = VerticalAlignment.Center };
        public TextBlock ErrorText { get; } = new() { Foreground = Palette.ErrorText, FontSize = 11.5, IsVisible = false, TextWrapping = Avalonia.Media.TextWrapping.Wrap, MaxWidth = 560 };

        public Control? Input { get; set; }
        public string Label { get; set; } = "";
        public string Tip { get; set; } = "";

        public Field()
        {
            ToolTip.SetTip(DefaultLink, "Put back the out-of-the-box value");
            AutomationProperties.SetLiveSetting(ErrorText, AutomationLiveSetting.Polite);
        }

        public void Update()
        {
            DefaultLink.IsVisible = !IsDefault();
            if (Label.Length > 0) AutomationProperties.SetName(DefaultLink, $"Default: {Label}");
            var e = Error();
            ErrorText.Text = e;
            ErrorText.IsVisible = e.Length > 0;
            if (Input is not null) AutomationProperties.SetHelpText(Input, e.Length > 0 ? $"{e} {Tip}" : Tip);
        }
    }

    public void Refresh() => Refresh(false);

    private void Refresh(bool force)
    {
        SyncYou();
        var cfg = _c.State.Config;
        var now = cfg.UserJson();
        JsonObject? keep = null;
        if (!force && _form is not null && HasUnsaved)
        {
            if (JsonNode.DeepEquals(now, _form.FileBaseline)) { FinishRefresh(); return; }
            if (JsonNode.DeepEquals(now, _form.Loaded)) { _form.FileBaseline = now; FinishRefresh(); return; }
            keep = _form.Changes();
            _notice = "Changed elsewhere: new values shown, your edits kept.";
        }
        if (force) _notice = "";
        var form = new Form(this, cfg, _c.Prefs);
        var items = new List<Control>();
        var simple = new List<Control>();
        if (_doors.Count > 0) simple.Add(ClosedDoorsSection());
        items.AddRange(form.Sections);
        items.Add(BackupSection());
        items.Add(TroubleshootSection());
        items.Add(Section("", "Records & forensics", "Proof of what was changed, and deep investigation.",
            Ui.Wrap(
                Ui.Btn("Export audit log (CSV)", "", () => ExportAudit().Observe(), icon: "", tip: "Every pause, trust, setting change and reset: who and when."),
                Ui.Btn("Forensics (Velociraptor)", "", () => _c.OpenForensics().Observe(), icon: "", tip: "Starts Velociraptor (administrator approval) and opens it in your browser."))));
        items.Add(Section("", "Help", "How FreeEDR works.",
            Ui.Wrap(
                Ui.Btn("User guide", "", _c.OpenUserGuide, icon: "", tip: "Open the user guide"),
                Ui.Btn("Show the welcome tour", "", () => App.Instance?.ShowWelcome(), icon: "", tip: "The welcome screen again."))));
        items.Add(DangerZone());
        var st = _c.State.Status;
        items.Add(Ui.T($"FreeEDR {ReadVersion()}  -  engine {st?.S("version")}  -  detect-only, password-guessing guard {(cfg.Wail2Ban.Block ? "blocking" : "report only")}  -  {_c.State.Paths.Root}", "muted"));

        var fp = string.Join("\n", simple.Concat(items).Select(Ui.Fingerprint));
        if (keep is null && !force && fp == _shown && _dynamic.Children.Count > 0) { FinishRefresh(); return; }
        var offset = _scroll.Offset;
        _shown = fp;
        _dynamic.Children.Clear();
        _advanced.Children.Clear();
        foreach (var fixedCard in new[] { _you, _auto }) if (fixedCard is not null) _dynamic.Children.Add(fixedCard);
        foreach (var i in simple) _dynamic.Children.Add(i);
        if (_upd is not null) _advanced.Children.Add(_upd);
        foreach (var i in items) _advanced.Children.Add(i);
        if (form.HasChanges || keep is not null) _advancedBox.IsExpanded = true;
        _form = form;
        _barHost.Content = form.Bar;
        if (keep is not null) form.Load(keep);
        if (!_restoreScroll) Dispatcher.UIThread.Post(() => _scroll.Offset = offset, DispatcherPriority.Background);
        FinishRefresh();
        OnEdited();
        if (!string.IsNullOrWhiteSpace(_search.Text)) FilterSettings(_search.Text);
    }

    private void FinishRefresh()
    {
        if (_form is { } f && !f.HasChanges) _notice = "";
        _form?.Update();
        if (!_restoreScroll || _dynamic.Children.Count == 0) return;
        _restoreScroll = false;
        var y = _c.Prefs.SettingsScroll;
        if (y > 0) Dispatcher.UIThread.Post(() => _scroll.Offset = new Vector(0, Math.Min(y, Math.Max(0, _scroll.Extent.Height - _scroll.Viewport.Height))), DispatcherPriority.Background);
    }

    private string SaveState()
    {
        var since = DateTime.Now - _savedAt;
        if (since > TimeSpan.FromMinutes(2)) return "";
        if (_c.State.Status?.S("settingsLoaded") is not { Length: > 0 }) return since < TimeSpan.FromSeconds(10) ? "Saved." : "";
        if (!_c.State.SettingsActive) return "Saved - waiting for the engine to pick it up...";
        return since < TimeSpan.FromSeconds(15) ? "Saved and active." : "";
    }

    private readonly ToggleSwitch _clearSecrets = new() { OnContent = "On", OffContent = "Off" };

    private readonly ToggleSwitch _autoCve = new() { OnContent = "On: install fixes by themselves", OffContent = "Off: ask me" };
    private readonly ToggleSwitch _autoApps = new() { OnContent = "On: update apps by themselves", OffContent = "Off: ask me" };

    private Control AutoSection()
    {
        var cve = _autoCve;
        var apps = _autoApps;
        cve.IsChecked = _c.Prefs.AutoCve;
        apps.IsChecked = _c.Prefs.AutoApps;
        cve.IsCheckedChanged += (_, _) => { if (_c.Prefs.AutoCve != (cve.IsChecked == true)) { _c.Prefs.AutoCve = cve.IsChecked == true; _c.Say(_c.Prefs.AutoCve ? "Security fixes now install by themselves." : "Security fixes wait for you again."); } };
        apps.IsCheckedChanged += (_, _) => { if (_c.Prefs.AutoApps != (apps.IsChecked == true)) { _c.Prefs.AutoApps = apps.IsChecked == true; _c.Say(_c.Prefs.AutoApps ? "Apps now update by themselves." : "App updates wait for you again."); } };
        var chips = new WrapPanel { Orientation = Orientation.Horizontal };
        var box = new TextBox { PlaceholderText = "winget ID, e.g. Mozilla.Firefox", Width = 220 };
        AutomationProperties.SetName(box, "Never auto-update: winget ID");
        var skipError = new TextBlock { Foreground = Palette.ErrorText, FontSize = 11.5, IsVisible = false, TextWrapping = Avalonia.Media.TextWrapping.Wrap, MaxWidth = 560 };
        AutomationProperties.SetLiveSetting(skipError, Avalonia.Automation.AutomationLiveSetting.Polite);
        void SkipError(string text)
        {
            skipError.Text = text;
            skipError.IsVisible = text.Length > 0;
            AutomationProperties.SetHelpText(box, text);
        }
        void Chips()
        {
            chips.Children.Clear();
            foreach (var id in _c.Prefs.AutoSkip)
            {
                var keep = id;
                chips.Children.Add(Ui.Btn($"{id}  \u2715", "small", () =>
                {
                    _c.Prefs.AutoSkip = _c.Prefs.AutoSkip.Where(x => !Ps.Eq(x, keep)).ToList();
                    Chips();
                    _c.Say($"Removed {keep}: it updates by itself again.", false, "Undo", () => { if (!_c.Prefs.AutoSkip.Any(x => Ps.Eq(x, keep))) _c.Prefs.AutoSkip = [.. _c.Prefs.AutoSkip, keep]; Chips(); });
                }, tip: $"Remove {keep}").Also(b => { b.Margin = new Thickness(0, 0, 6, 6); AutomationProperties.SetName(b, $"Remove {keep}"); }));
            }
            if (chips.Children.Count == 0) chips.Children.Add(Ui.T("None: every app is updated.", "muted"));
        }
        void AddSkip()
        {
            var id = (box.Text ?? "").Trim();
            if (!ActionBuilder.IsValidWingetId(id)) { SkipError("Type the app's winget ID, for example Mozilla.Firefox. Easier: Updates > the app > More options > Don't auto-update."); return; }
            SkipError("");
            box.Text = "";
            _c.SetAutoSkip(id, true);
        }
        box.KeyDown += (_, e) => { if (e.Key == Key.Enter) { AddSkip(); e.Handled = true; } };
        _c.AutoSkipChanged += Chips;
        Chips();
        return Section("\uE895", "Automatic updates", "Only you. Applies at once.",
            Row("Auto-install security fixes", cve, "On: Python security fixes install by themselves and you are told. A failed fix is retried the next day. The same switch is on the Updates page."),
            Row("Auto-update apps", apps, "On: app updates install by themselves. Hidden apps and the apps below are left alone. The same switch is on the Updates page."),
            Row("Never auto-update", Ui.Stack(6, chips, Ui.Row(8, box, Ui.Btn("Add", "small", AddSkip).Also(b => AutomationProperties.SetName(b, "Add to never auto-update"))), skipError), "Apps (by winget ID) that FreeEDR never updates by itself, for example a program whose new version you do not want yet. You can still update them by hand."));
    }

    private Control YouSection()
    {
        _clearSecrets.IsChecked = _c.Prefs.ClearSecrets;
        _clearSecrets.IsCheckedChanged += (_, _) =>
        {
            if (_c.Prefs.ClearSecrets == (_clearSecrets.IsChecked == true)) return;
            _c.Prefs.ClearSecrets = _clearSecrets.IsChecked == true;
            _c.Say(_c.Prefs.ClearSecrets ? "Copied secrets are cleared from the clipboard after 60 seconds." : "Copied secrets stay on the clipboard.");
        };
        void BindTheme(ChoiceChip b, string t)
        {
            b.IsCheckedChanged += (_, _) =>
            {
                if (b.IsChecked != true) return;
                if (_c.Prefs.Theme == t) return;
                _c.Prefs.Theme = t;
                _themeSystem.IsChecked = t == "system";
                _themeDark.IsChecked = t == "dark";
                _themeLight.IsChecked = t == "light";
                App.Instance?.ApplyTheme(t);
            };
        }
        void BindSize(ChoiceChip b, string size)
        {
            b.IsCheckedChanged += (_, _) =>
            {
                if (b.IsChecked != true) return;
                if (_c.Prefs.Size == size) return;
                _c.Prefs.Size = size;
                SyncSize();
                App.Instance?.ApplySize(size);
            };
        }
        BindSize(_sizeNormal, "normal");
        BindSize(_sizeSmall, "compact");
        BindSize(_sizeLarge, "large");
        BindTheme(_themeSystem, "system");
        BindTheme(_themeDark, "dark");
        BindTheme(_themeLight, "light");

        void BindNotify(ChoiceChip b, string lvl)
        {
            b.IsCheckedChanged += (_, _) =>
            {
                if (b.IsChecked != true) return;
                if (_c.Prefs.NotifyLevel == lvl) return;
                _c.Prefs.NotifyLevel = lvl;
                _notifyCrit.IsChecked = lvl == "critical";
                _notifyImp.IsChecked = lvl == "important";
                _notifyAll.IsChecked = lvl == "all";
                _c.Say(_c.Prefs.SaveError.Length > 0 ? $"Not saved: {_c.Prefs.SaveError}" : "Notifications: saved for your account.", _c.Prefs.SaveError.Length > 0);
            };
        }
        void BindMode(ChoiceChip b, bool expert)
        {
            b.IsCheckedChanged += (_, _) =>
            {
                if (b.IsChecked != true || _c.Prefs.Expert == expert) return;
                _c.Prefs.Expert = expert;
                _modeSimple.IsChecked = !expert;
                _modeExpert.IsChecked = expert;
                _c.ModeChanged?.Invoke();
            };
        }
        BindMode(_modeSimple, false);
        BindMode(_modeExpert, true);
        ToolTip.SetTip(_modeSimple, "4 pages, plain words, technical details hidden");
        ToolTip.SetTip(_modeExpert, "Every page, every trust option and all technical details");
        BindNotify(_notifyCrit, "critical");
        BindNotify(_notifyImp, "important");
        BindNotify(_notifyAll, "all");

        ToolTip.SetTip(_themeSystem, "Follows Windows");
        ToolTip.SetTip(_themeDark, "Always dark");
        ToolTip.SetTip(_themeLight, "Always light");

        ToolTip.SetTip(_notifyCrit, "Only critical \"Act now\" alerts and \"Was this you?\" questions");
        ToolTip.SetTip(_notifyImp, "Recommended: only \"Act now\" alerts and \"Was this you?\" questions");
        ToolTip.SetTip(_notifyAll, "Also medium alerts, bans and every scan result");

        var themePills = new ChoiceGroup(_themeSystem, _themeDark, _themeLight);
        var notifyPills = new ChoiceGroup(_notifyCrit, _notifyImp, _notifyAll);
        _aiCombo.SelectedIndex = Array.FindIndex(ExplainPrompt.Providers, p => p.Id == ExplainPrompt.ProviderOf(_c.Prefs.AiProvider).Id);
        _aiCombo.SelectionChanged += (_, _) =>
        {
            if (_aiCombo.SelectedIndex < 0) return;
            var id = ExplainPrompt.Providers[_aiCombo.SelectedIndex].Id;
            if (_c.Prefs.AiProvider == id) return;
            _c.Prefs.AiProvider = id;
            _c.Say(_c.Prefs.SaveError.Length > 0 ? $"Not saved: {_c.Prefs.SaveError}" : $"Help me decide now uses {ExplainPrompt.Providers[_aiCombo.SelectedIndex].Name}.", _c.Prefs.SaveError.Length > 0);
        };
        Avalonia.Automation.AutomationProperties.SetName(_aiCombo, "AI provider for Help me decide");

        var quietBox = BuildQuietControls();

        var resetPrefs = Ui.Btn("Reset my preferences...", "ghost small", () => RestorePersonalDefaults().Observe(), icon: "", tip: "Puts every \"Just for you\" choice above back to its default, for your account only.");

        SyncYou();
        return Section("", "Just for you", "Only you. Applies at once.",
            Row("Show", new ChoiceGroup(_modeSimple, _modeExpert), "Simple: 4 pages and plain words. Expert: every page and all technical details.",
                below: Ui.Btn("Open the Trusted list", "ghost small", () => _navigate?.Invoke("allowed", null)).Also(b => b.HorizontalAlignment = HorizontalAlignment.Left)),
            Row("Notify me about", notifyPills, "Pop-ups only for \"Act now\" and \"Was this you?\". Everything else waits in the app.",
                below: _learning),
            Row("Quiet while these run", quietBox, "While one of these runs (a game, a video call), pop-ups wait and you get one summary afterwards. Detection keeps running.",
                f: _quietField, fill: true),
            Row("Clear copied secrets", _clearSecrets, "A copied key or token is cleared from the clipboard after 60 seconds, so other programs cannot read it later."),
            Row("Size", new ChoiceGroup(_sizeNormal, _sizeSmall, _sizeLarge), "How big text and buttons are in this dashboard. \"Compact\" fits more on the screen; \"Large\" is easier to read. Your account only."),
            Row("Theme", themePills, "Dark or light colors for this dashboard. \"Same as Windows\" follows Settings > Personalization > Colors > app mode, and changes with it."),
            Row("AI provider", _aiCombo, "The AI that \"Help me decide\" opens in your browser (Gemini is free). Your names, e-mail addresses and secrets are hidden first. If the page does not load, the question stays on the clipboard."),
            Ui.Row(10, resetPrefs));
    }

    private Control BuildQuietControls()
    {
        BuildQuietChips();
        AutomationProperties.SetName(_quietCustom, "Program name to quiet");
        AutomationProperties.SetName(_runningAppsCombo, "Running app to quiet");

        void AddChosenApp()
        {
            if (_runningAppsCombo.SelectedItem is not ProcessChoice choice) return;
            AddQuiet(choice.Name);
            Dispatcher.UIThread.Post(() => _runningAppsCombo.SelectedIndex = -1);
        }
        _runningAppsCombo.DropDownOpened += (_, _) => RefreshRunningApps();
        _runningAppsCombo.DropDownClosed += (_, _) => AddChosenApp();
        _runningAppsCombo.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter && !_runningAppsCombo.IsDropDownOpen && _runningAppsCombo.SelectedItem is ProcessChoice)
            {
                e.Handled = true;
                AddChosenApp();
            }
        };

        void AddTyped()
        {
            var clean = EdrConfig.CleanQuietName(_quietCustom.Text);
            if (string.IsNullOrWhiteSpace(clean))
            {
                if (_runningAppsCombo.SelectedItem is ProcessChoice) AddChosenApp();
                return;
            }
            if (clean == "*")
            {
                ShowQuietError("Type a program name, like obs64*.");
                return;
            }
            if (!EdrConfig.IsQuietName(clean))
            {
                ShowQuietError("Use a program name without slashes.");
                return;
            }
            if (AddQuiet(clean)) _quietCustom.Text = "";
        }

        var addBtn = Ui.Btn("Add", "small", AddTyped, icon: "", tip: "Add to the quiet list");

        _quietCustom.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                AddTyped();
            }
        };

        var addRow = Ui.Wrap(_quietCustom, addBtn, _runningAppsCombo);
        RefreshRunningApps();

        return Ui.Stack(8, _quietChips, _gameSuggestions, addRow, _quietErrorText);
    }

    private void ShowQuietError(string text)
    {
        AutomationProperties.SetLiveSetting(_quietErrorText, AutomationLiveSetting.Polite);
        _quietErrorText.Text = text;
        _quietErrorText.IsVisible = true;
        AutomationProperties.SetHelpText(_quietCustom, text);
    }

    private readonly record struct ProcessChoice(int Pid, string Name, string Title, bool IsGame)
    {
        public override string ToString() => $"{(IsGame ? "🎮 " : "")}{Name} (PID {Pid}){(Title.Length > 0 ? " - " + Short(Title, 35) : "")}";
        private static string Short(string s, int max) => s.Length > max ? s[..(max - 3)] + "..." : s;
    }

    private int _appsScan;

    private void RefreshRunningApps() => RefreshRunningAppsAsync().Observe();

    private async Task RefreshRunningAppsAsync()
    {
        var ticket = ++_appsScan;
        List<Win32.AppProcess> apps;
        try { apps = await Task.Run(Win32.RunningApplications); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or UnauthorizedAccessException)
        {
            _c.State.Log.Write($"Running apps could not be listed: {e.GetType().Name}: {e.Message}");
            return;
        }
        if (ticket != _appsScan) return;
        ShowRunningApps(apps);
    }

    private void ShowRunningApps(List<Win32.AppProcess> apps)
    {
        var choices = apps.Select(a => new ProcessChoice(a.Pid, a.Name, a.Title, a.IsGame)).ToList();
        if (!_runningAppsCombo.IsDropDownOpen || _runningAppsCombo.ItemsSource is null)
            _runningAppsCombo.ItemsSource = choices;
        else if (_runningAppsCombo.ItemsSource is List<ProcessChoice> cur && !cur.Select(c => c.Pid).SequenceEqual(choices.Select(c => c.Pid)))
            _runningAppsCombo.ItemsSource = choices;

        var runningGames = apps.Where(a => a.IsGame && !_c.QuietList.Any(q => q.Equals(a.Name, StringComparison.OrdinalIgnoreCase))).Take(3).ToList();
        _gameSuggestions.Children.Clear();
        if (runningGames.Count > 0)
        {
            var row = Ui.Wrap(Ui.T("🎮 Running games:", "muted").Also(t => t.VerticalAlignment = VerticalAlignment.Center));
            foreach (var g in runningGames)
            {
                var game = g;
                row.Children.Add(Ui.Btn($"+ Add {game.Name}", "small ok", () => AddQuiet(game.Name), tip: $"Add {game.Name} to the quiet list")
                    .Also(b => { b.Margin = new Thickness(0, 0, 8, 8); b.MaxWidth = 320; }));
            }
            _gameSuggestions.Children.Add(row);
            _gameSuggestions.IsVisible = true;
        }
        else
        {
            _gameSuggestions.IsVisible = false;
        }
    }

    private void BuildQuietChips()
    {
        _quietChips.Children.Clear();
        var list = _c.QuietList;
        if (list.Count == 0)
        {
            _quietChips.Children.Add(Ui.T("No apps yet. All pop-ups show.", "muted"));
            return;
        }

        foreach (var item in list)
        {
            var p = item;
            var isGame = Win32.IsGameHeuristic(p, "");
            var chip = Ui.Btn($"{(isGame ? "🎮 " : "")}{p}  ✕", "small", () => RemoveQuiet(p), tip: $"Remove {p}");
            AutomationProperties.SetName(chip, $"Remove {p}");
            chip.Margin = new Thickness(0, 0, 6, 6);
            _quietChips.Children.Add(chip);
        }
    }

    private bool AddQuiet(string name)
    {
        var clean = EdrConfig.CleanQuietName(name);
        if (clean.Length == 0) return false;
        var list = _c.QuietList.ToList();
        if (list.Any(x => x.Equals(clean, StringComparison.OrdinalIgnoreCase)))
        {
            ShowQuietError($"{clean} is already in the list.");
            return false;
        }
        list.Add(clean);
        _c.Prefs.QuietProcesses = list;
        _quietErrorText.IsVisible = false;
        AutomationProperties.SetHelpText(_quietCustom, null);
        BuildQuietChips();
        RefreshRunningApps();
        _quietField.Update();
        return true;
    }

    private void RemoveQuiet(string name)
    {
        var list = _c.QuietList.Where(x => !x.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
        _c.Prefs.QuietProcesses = list;
        BuildQuietChips();
        RefreshRunningApps();
        _quietField.Update();
        _c.Say($"Removed {name} from the quiet list.", false, "Undo", () => AddQuiet(name));
    }

    private async Task RestorePersonalDefaults()
    {
        if (!await Dialogs.Confirm("Reset my preferences", "Put your account's \"Just for you\" choices back to their defaults?\n\nNotify me about: Important. Quiet while these run: the default list. Clear copied secrets: on. Size: Normal. Theme: Same as Windows. AI provider: " + ExplainPrompt.Providers[0].Name + ".\n\nPC settings, trusts and other accounts are not changed.", "Reset")) return;
        _c.Prefs.NotifyLevel = "important";
        _c.Prefs.Theme = "system";
        _c.Prefs.QuietProcesses = new EdrConfig().QuietProcesses;
        _c.Prefs.ClearSecrets = true;
        _c.Prefs.AiProvider = ExplainPrompt.Providers[0].Id;
        var wasSize = _c.Prefs.Size;
        _c.Prefs.Size = "normal";
        App.Instance?.ApplyTheme("system");
        if (wasSize != "normal") App.Instance?.ApplySize("normal");
        _clearSecrets.IsChecked = true;
        _aiCombo.SelectedIndex = 0;
        SyncYou();
        BuildQuietChips();
        RefreshRunningApps();
        _c.Say(_c.Prefs.SaveError.Length > 0 ? $"Not saved: {_c.Prefs.SaveError}" : "Your preferences were reset to their defaults.", _c.Prefs.SaveError.Length > 0);
    }

    private void SyncSize()
    {
        var size = _c.Prefs.Size;
        _sizeNormal.IsChecked = size == "normal";
        _sizeSmall.IsChecked = size == "compact";
        _sizeLarge.IsChecked = size == "large";
    }

    private void SyncYou()
    {
        _modeSimple.IsChecked = !_c.Prefs.Expert;
        _modeExpert.IsChecked = _c.Prefs.Expert;
        var lvl = _c.Prefs.NotifyLevel;
        _notifyCrit.IsChecked = lvl == "critical";
        _notifyImp.IsChecked = lvl != "critical" && lvl != "all";
        _notifyAll.IsChecked = lvl == "all";

        SyncSize();
        var t = _c.Prefs.Theme;
        _themeSystem.IsChecked = t != "dark" && t != "light";
        _themeDark.IsChecked = t == "dark";
        _themeLight.IsChecked = t == "light";

        if (_autoCve.IsChecked != _c.Prefs.AutoCve) _autoCve.IsChecked = _c.Prefs.AutoCve;
        if (_autoApps.IsChecked != _c.Prefs.AutoApps) _autoApps.IsChecked = _c.Prefs.AutoApps;
        if (_clearSecrets.IsChecked != _c.Prefs.ClearSecrets) _clearSecrets.IsChecked = _c.Prefs.ClearSecrets;
        BuildQuietChips();
        _quietField.Update();
        var learning = _c.Notifier?.InLearningWeek == true;
        _learning.Text = learning ? "Learning week: for the first 7 days only critical alerts notify, while FreeEDR learns what is normal on this PC." : "";
        _learning.IsVisible = learning;
    }

    private void FilterSettings(string? query)
    {
        var q = (query ?? "").Trim().ToLowerInvariant();
        var empty = q.Length == 0;

        if (!empty) _advancedBox.IsExpanded = true;
        foreach (var c in _dynamic.Children.Concat(_advanced.Children))
        {
            if (c == _barHost) continue;

            if (empty)
            {
                c.IsVisible = true;
                continue;
            }

            var sb = new System.Text.StringBuilder();
            CollectSearchableText(c, sb);
            var text = sb.ToString().ToLowerInvariant();
            var match = text.Contains(q);

            if (match)
            {
                foreach (var ex in FindExpanders(c))
                {
                    var exSb = new System.Text.StringBuilder();
                    CollectSearchableText(ex, exSb);
                    if (exSb.ToString().ToLowerInvariant().Contains(q)) ex.IsExpanded = true;
                }
            }

            c.IsVisible = match;
        }
    }

    private static void CollectSearchableText(Control c, System.Text.StringBuilder sb)
    {
        if (c.Tag is string s && s.Length > 0) sb.Append(' ').Append(s);
        if (c is TextBlock tb && !string.IsNullOrWhiteSpace(tb.Text)) sb.Append(' ').Append(tb.Text);
        else if (c is ContentControl cc && cc.Content is string cs) sb.Append(' ').Append(cs);
        else if (c is TextBox txt && !string.IsNullOrWhiteSpace(txt.PlaceholderText)) sb.Append(' ').Append(txt.PlaceholderText);

        var name = AutomationProperties.GetName(c);
        if (!string.IsNullOrWhiteSpace(name)) sb.Append(' ').Append(name);
        var help = AutomationProperties.GetHelpText(c);
        if (!string.IsNullOrWhiteSpace(help)) sb.Append(' ').Append(help);

        if (c is Panel p)
        {
            foreach (var child in p.Children) CollectSearchableText(child, sb);
        }
        else if (c is ContentControl cc2 && cc2.Content is Control childControl)
        {
            CollectSearchableText(childControl, sb);
        }
        else if (c is Border b && b.Child is Control bc)
        {
            CollectSearchableText(bc, sb);
        }
        else if (c is UserControl uc && uc.Content is Control ucc)
        {
            CollectSearchableText(ucc, sb);
        }
    }

    private static IEnumerable<Expander> FindExpanders(Control parent)
    {
        if (parent is Expander e) yield return e;
        if (parent is Panel p)
            foreach (var child in p.Children)
                foreach (var ex in FindExpanders(child)) yield return ex;
        if (parent is ContentControl cc && cc.Content is Control c)
            foreach (var ex in FindExpanders(c)) yield return ex;
        if (parent is Border b && b.Child is Control bc)
            foreach (var ex in FindExpanders(bc)) yield return ex;
        if (parent is UserControl uc && uc.Content is Control ucc)
            foreach (var ex in FindExpanders(ucc)) yield return ex;
    }

    private sealed class Form
    {
        private static readonly int[] BanPresets = [3600, 86_400, 604_800, 2_592_000, 7_776_000, 31_536_000];

        private readonly SettingsPage _page;
        private readonly Preferences _prefs;
        private readonly List<Field> _fields = [];
        private readonly JsonObject _defaults = EdrConfig.UserDefaults();
        public List<Control> Sections { get; } = [];

        public JsonObject Loaded { get; private set; }
        public JsonObject FileBaseline { get; set; }

        public Border Bar { get; }
        private readonly Button _save;
        private readonly Button _discard;
        private readonly TextBlock _status = Ui.T("", "", 12.5).Also(t => { t.VerticalAlignment = VerticalAlignment.Center; t.TextWrapping = Avalonia.Media.TextWrapping.Wrap; });
        private readonly List<(string Key, TextBlock Count)> _groups = [];

        private readonly ToggleSwitch _block, _ipv6;
        private readonly NumericUpDown _fails, _window;
        private readonly ToggleSwitch _defender, _defenderDeep;
        private readonly ToggleSwitch _clipWatch, _netWatch, _netUpdate, _netLookup;
        private readonly ComboBox _lookback, _maxPub, _maxPriv;
        private readonly List<int> _pubValues, _privValues;
        private readonly List<string> _lookbackValues = ["1d", "2d", "3d", "7d"];
        private readonly List<string> _times;
        private readonly WrapPanel _timeChips = new() { Orientation = Orientation.Horizontal };
        private readonly TimePicker _timePick = new() { ClockIdentifier = "24HourClock", MinuteIncrement = 5, SelectedTime = new TimeSpan(12, 0, 0) };
        private readonly TextBox _feed;
        private readonly ToggleButton _feedEye = new() { Classes = { "small" }, Content = Ui.Icon("", 14), VerticalAlignment = VerticalAlignment.Center };
        private readonly TextBlock _feedResult = Ui.T("", "muted").Also(t => { t.TextWrapping = Avalonia.Media.TextWrapping.Wrap; t.IsVisible = false; });
        private readonly TextBlock _ipv6Note = Ui.T("", "muted");
        private readonly TextBlock _windowNote = Ui.T("", "muted").Also(t => t.TextWrapping = Avalonia.Media.TextWrapping.Wrap);
        private readonly int _windowExact, _windowShown;

        private readonly Field _fPub, _fPriv, _fIpv6;

        public Form(SettingsPage page, EdrConfig cfg, Preferences prefs)
        {
            _page = page;
            _prefs = prefs;
            Loaded = cfg.UserJson();
            FileBaseline = cfg.UserJson();
            var w = cfg.Wail2Ban;
            var d = EdrConfig.FromJson(_defaults);

            _block = new ToggleSwitch { IsChecked = w.Block, OnContent = "On", OffContent = "Off" };
            _fails = Number(w.FailCount, EdrConfig.Limits.FailCount.Min, EdrConfig.Limits.FailCount.Max);
            _windowExact = w.WindowSeconds;
            _windowShown = Math.Max(1, w.WindowSeconds / 60);
            _window = Number(_windowShown, EdrConfig.Limits.WindowSeconds.Min / 60, EdrConfig.Limits.WindowSeconds.Max / 60);
            if (w.WindowSeconds % 60 != 0) _windowNote.Text = $"The settings file says {w.WindowSeconds} seconds; shown rounded to whole minutes. It stays {w.WindowSeconds} seconds until you change it here.";
            _windowNote.IsVisible = _windowNote.Text?.Length > 0;
            (_maxPub, _pubValues) = BanChoice(w.MaxBanPublicSec);
            (_maxPriv, _privValues) = BanChoice(w.MaxBanPrivateSec);
            _ipv6 = new ToggleSwitch { IsChecked = w.BlockRdpIpv6, OnContent = "Blocked", OffContent = "Open" };
            var fBlock = Add("", () => _block.IsChecked == d.Wail2Ban.Block, () => _block.IsChecked = d.Wail2Ban.Block);
            var fFails = Add("w2b", () => _fails.Value == d.Wail2Ban.FailCount, () => _fails.Value = d.Wail2Ban.FailCount, () => NumberError(_fails));
            var fWindow = Add("w2b", () => WindowSeconds() == d.Wail2Ban.WindowSeconds, () => _window.Value = d.Wail2Ban.WindowSeconds / 60, () => NumberError(_window));
            _fPub = Add("w2b", () => Ban(_maxPub, _pubValues) == d.Wail2Ban.MaxBanPublicSec, () => SelectBan(_maxPub, _pubValues, d.Wail2Ban.MaxBanPublicSec));
            _fPriv = Add("w2b", () => Ban(_maxPriv, _privValues) == d.Wail2Ban.MaxBanPrivateSec, () => SelectBan(_maxPriv, _privValues, d.Wail2Ban.MaxBanPrivateSec));
            _fIpv6 = Add("w2b", () => _ipv6.IsChecked == d.Wail2Ban.BlockRdpIpv6, () => _ipv6.IsChecked = d.Wail2Ban.BlockRdpIpv6);
            Sections.Add(Section("", "Password-guessing guard", "The only part of FreeEDR that blocks by itself: computers that keep guessing passwords over the network.",
                Row("Blocking", _block, "On: a computer that keeps guessing passwords is blocked in Windows Firewall, longer each time. Off: only reported.", f: fBlock),
                Advanced("w2b", "attack threshold, block lengths, IPv6",
                    Row("Failed password threshold", _fails, "How many wrong passwords from one computer are tolerated before FreeEDR treats it as an attack. Lower catches attackers sooner; higher is kinder to people who often mistype.", f: fFails),
                    Row("Attempt window (minutes)", _window, "The time window in which wrong passwords are counted. Example: 5 wrong passwords within 30 minutes. Someone guessing more slowly than that is not counted as an attack.", f: fWindow, below: _windowNote),
                    Row("Maximum ban, internet", _maxPub, "Each time the same internet computer comes back to guess again, its block gets longer - but never longer than this maximum duration.", f: _fPub),
                    Row("Maximum ban, home network", _maxPriv, "Maximum block length for computers inside your own local network. Kept shorter so someone at home who mistyped is not locked out for long.", f: _fPriv),
                    Row("Remote Desktop over IPv6", _ipv6, "The password-guessing guard cannot count wrong passwords arriving over IPv6. \"Blocked\" closes Remote Desktop to IPv6 addresses. Leave it open if you connect to this PC over IPv6.", f: _fIpv6, extra: _ipv6Note))));

            _defender = new ToggleSwitch { IsChecked = cfg.DefenderMode != "untouched", OnContent = "On (watch & report in audit mode)", OffContent = "Off (leave Defender alone)" };
            _defenderDeep = new ToggleSwitch { IsChecked = cfg.DefenderMode == "deep", OnContent = "On (may slow program starts and saving)", OffContent = "Off (faster)" };
            var fDef = Add("", () => (_defender.IsChecked == true) == (d.DefenderMode != "untouched"), () => _defender.IsChecked = d.DefenderMode != "untouched");
            var fDeep = Add("def", () => (_defenderDeep.IsChecked == true) == (d.DefenderMode == "deep"), () => _defenderDeep.IsChecked = d.DefenderMode == "deep");
            Sections.Add(Section("", "Microsoft Defender", "FreeEDR never makes Defender block more than you had before.",
                Row("Ransomware & attack rules", _defender, "Defender's ransomware and attack rules. \"On\": they watch and FreeEDR lists what they would block. \"Off\": Defender goes back to how it was.", f: fDef),
                Advanced("def", "deep audit",
                    Row("Deep audit", _defenderDeep, "Adds two Defender checks that slow the PC: a cloud check of every less-common program before it starts, and Controlled folder access, which checks every save into Documents, Pictures and similar folders. Both only report.", f: fDeep))));

            _clipWatch = new ToggleSwitch { IsChecked = cfg.Clipboard.Watch, OnContent = "On", OffContent = "Off" };
            _netWatch = new ToggleSwitch { IsChecked = cfg.Network.Watch, OnContent = "On", OffContent = "Off" };
            _netUpdate = new ToggleSwitch { IsChecked = cfg.Network.Update, OnContent = "Daily", OffContent = "Never (offline / air-gapped)" };
            _netLookup = new ToggleSwitch { IsChecked = cfg.Network.Lookup, OnContent = "On", OffContent = "Off" };
            var fClip = Add("", () => _clipWatch.IsChecked == d.Clipboard.Watch, () => _clipWatch.IsChecked = d.Clipboard.Watch);
            var fNet = Add("", () => _netWatch.IsChecked == d.Network.Watch, () => _netWatch.IsChecked = d.Network.Watch);
            var fNetUpd = Add("net", () => _netUpdate.IsChecked == d.Network.Update, () => _netUpdate.IsChecked = d.Network.Update);
            var fNetLook = Add("net", () => _netLookup.IsChecked == d.Network.Lookup, () => _netLookup.IsChecked = d.Network.Lookup);
            Sections.Add(Section("", "Clipboard & network checks", "Detect-only: nothing is blocked, cleared or changed.",
                Row("Clipboard check", _clipWatch, "Warns about copied commands from fake \"I am not a robot\" pages and swapped crypto-wallet addresses. Copied text never leaves this PC.", f: fClip),
                Row("Network threat lists", _netWatch, "Checks connections and web names against public lists of malware and phishing servers, and shows your VPN gateway.", f: fNet),
                Advanced("net", "list updates, owner look-ups",
                    Row("Update the lists", _netUpdate, "\"Daily\" downloads fresh lists once a day. \"Never\" keeps the built-in copy (for offline PCs).", f: fNetUpd),
                    Row("Look up who owns a VPN gateway", _netLookup, "Asks rdap.org who owns a VPN gateway or flagged address. Only that address is sent.", f: fNetLook))));

            _times = [.. cfg.ScanTimes];
            var addTime = Ui.Btn("Add", "small", () =>
            {
                if (_timePick.SelectedTime is not { } t) return;
                var s = $"{(int)t.TotalHours:00}:{t.Minutes:00}";
                if (_times.Contains(s))
                {
                    _page._c.Say($"Scan time {s} is already in your schedule.", false);
                    return;
                }
                _times.Add(s);
                _times.Sort(StringComparer.Ordinal);
                Chips();
                Edited();
            }, icon: "", tip: "Add the selected time to your daily scan schedule");

            AutomationProperties.SetName(_timePick, "New scan time");
            ToolTip.SetTip(_timePick, "Pick the hour and minute for the daily scheduled scan (24-hour format)");
            Chips();
            var fTimes = Add("", () => _times.SequenceEqual(d.ScanTimes), () => { _times.Clear(); _times.AddRange(d.ScanTimes); Chips(); }, () => _times.Count == 0 ? "Add at least one scan time." : "");
            var lb = cfg.SigmaLookback;
            if (!_lookbackValues.Contains(lb)) _lookbackValues.Add(lb);
            _lookback = new ComboBox { ItemsSource = _lookbackValues.Select(LookbackLabel).ToArray(), SelectedIndex = _lookbackValues.IndexOf(lb), Width = 200 };
            var fLook = Add("scan", () => Lookback() == d.SigmaLookback, () => _lookback.SelectedIndex = _lookbackValues.IndexOf(d.SigmaLookback));
            _feed = new TextBox { Text = cfg.IocFeedUrl, MinWidth = 220, MaxWidth = 520 };
            AutomationProperties.SetName(_feedEye, "Show the whole address");
            ToolTip.SetTip(_feedEye, "Show or hide the private part of the address");
            _feedEye.IsCheckedChanged += (_, _) => _feed.RevealPassword = _feedEye.IsChecked == true;
            _feed.TextChanged += (_, _) => { Mask(); _feedResult.Text = ""; _feedResult.IsVisible = false; Edited(); };
            _feed.LostFocus += (_, _) => Mask();
            Mask();
            var test = Ui.Btn("Test", "small", () => TestFeed().Observe(), icon: "", tip: "Downloads the list now and counts the malware fingerprints in it.");
            var fFeed = Add("scan", () => (_feed.Text ?? "").Trim() == d.IocFeedUrl, () => _feed.Text = d.IocFeedUrl, () => EdrConfig.FeedProblem((_feed.Text ?? "").Trim()) is { Length: > 0 } bad ? bad : EdrConfig.FeedEditProblem(_feed.Text, Loaded.Str("iocFeedUrl")));
            var timesBox = Ui.Stack(6, _timeChips, Ui.Row(8, _timePick, addTime));
            Sections.Add(Section("", "Scans", "Malware list update, Windows log check, security fix check and tool versions.",
                Row("Scan at", timesBox, "When the full scan runs each day (24-hour clock). Remove a time with its ×, add one with the clock and Add. A scan missed while the PC was off runs 5 minutes after it starts.", f: fTimes),
                Advanced("scan", "how far back, malware list address",
                    Row("Log lookback window", _lookback, "How far back each scan reads the Windows event logs for signs of an attack. Longer finds older traces but makes each scan take more time.", f: fLook),
                    Row("Malware list address", _feed, "Where the malware fingerprint list comes from (one SHA256 per line). Leave the default unless you have your own.", f: fFeed, extra: Ui.Row(8, _feedEye, test), below: _feedResult))));

            var restore = Ui.Btn("Reset PC settings...", "ghost", () => RestoreDefaults().Observe(), icon: "",
                tip: "Nothing changes until you Save. Trusts, flags and history are kept.");
            Sections.Add(Ui.Card(Ui.Beside(restore, Ui.T("Check, then Save.", "muted"))));

            _block.IsCheckedChanged += (_, _) => Edited();
            _ipv6.IsCheckedChanged += (_, _) => Edited();
            _defender.IsCheckedChanged += (_, _) => Edited();
            _defenderDeep.IsCheckedChanged += (_, _) => Edited();
            foreach (var t in new[] { _clipWatch, _netWatch, _netUpdate, _netLookup }) t.IsCheckedChanged += (_, _) => Edited();
            foreach (var n in new[] { _fails, _window }) n.ValueChanged += (_, _) => Edited();
            foreach (var cb in new[] { _lookback, _maxPub, _maxPriv }) cb.SelectionChanged += (_, _) => Edited();
            foreach (var f in _fields) { var ff = f; f.DefaultLink.Click += (_, _) => { ff.Reset(); Edited(); }; }

            _save = Ui.Btn("Save settings", "primary big", () => _page.Save().Observe(), icon: "", tip: "Save PC settings (Ctrl+S)");
            _discard = Ui.Btn("Discard changes", "ghost", () => _page.Discard(), tip: "Discard changes (Esc)");
            var bar = new DockPanel();
            var buttons = Ui.Row(10, _discard, _save);
            buttons.Margin = new Thickness(16, 0, 0, 0);
            DockPanel.SetDock(buttons, Dock.Right);
            bar.Children.Add(buttons);
            bar.Children.Add(_status);
            Bar = new Border { Classes = { "savebar" }, Child = bar, IsVisible = false };
            AutomationProperties.SetLiveSetting(_status, AutomationLiveSetting.Polite);
        }

        public bool HasChanges => Changes().Count > 0;

        public bool CanSave => HasChanges && _fields.All(f => f.Error().Length == 0);

        public JsonObject Changes() => EdrConfig.Changes(Loaded, Pending());

        public JsonObject Pending() => new()
        {
            ["scanTimes"] = _times.ToJsonArray(),
            ["iocFeedUrl"] = (_feed.Text ?? "").Trim(),
            ["sigmaLookback"] = Lookback(),
            ["defenderMode"] = _defender.IsChecked != true ? "untouched" : _defenderDeep.IsChecked == true ? "deep" : "audit",
            ["wail2ban"] = new JsonObject
            {
                ["block"] = _block.IsChecked == true, ["blockRdpIpv6"] = _ipv6.IsChecked == true,
                ["failCount"] = (int)(_fails.Value ?? 0), ["windowSeconds"] = WindowSeconds(),
                ["maxBanPublicSec"] = Ban(_maxPub, _pubValues), ["maxBanPrivateSec"] = Ban(_maxPriv, _privValues),
            },
            ["network"] = new JsonObject { ["watch"] = _netWatch.IsChecked == true, ["update"] = _netUpdate.IsChecked == true, ["lookup"] = _netLookup.IsChecked == true },
            ["clipboard"] = new JsonObject { ["watch"] = _clipWatch.IsChecked == true },
        };

        public void Load(JsonObject edits)
        {
            if (edits["scanTimes"] is JsonArray st) { _times.Clear(); _times.AddRange(st.Select(Ps.Str).Where(EdrConfig.IsTime)); Chips(); }
            if (edits.ContainsKey("iocFeedUrl")) { _feed.Text = edits.Str("iocFeedUrl"); Mask(); }
            if (edits.Str("sigmaLookback") is { Length: > 0 } lb)
            {
                if (!_lookbackValues.Contains(lb)) { _lookbackValues.Add(lb); _lookback.ItemsSource = _lookbackValues.Select(LookbackLabel).ToArray(); }
                _lookback.SelectedIndex = _lookbackValues.IndexOf(lb);
            }
            if (EdrConfig.IsDefenderMode(edits.Str("defenderMode"))) { _defender.IsChecked = edits.Str("defenderMode") != "untouched"; _defenderDeep.IsChecked = edits.Str("defenderMode") == "deep"; }
            if (edits["wail2ban"] is JsonObject w)
            {
                if (w.ContainsKey("block")) _block.IsChecked = w.Truthy("block");
                if (w.ContainsKey("blockRdpIpv6")) _ipv6.IsChecked = w.Truthy("blockRdpIpv6");
                if (w.ContainsKey("failCount")) _fails.Value = w.Int("failCount") is > 0 and var n ? n : null;
                if (w.ContainsKey("windowSeconds")) _window.Value = w.Int("windowSeconds") is > 0 and var s ? Math.Max(1, s / 60) : null;
                if (w.ContainsKey("maxBanPublicSec")) SelectBan(_maxPub, _pubValues, w.Int("maxBanPublicSec"));
                if (w.ContainsKey("maxBanPrivateSec")) SelectBan(_maxPriv, _privValues, w.Int("maxBanPrivateSec"));
            }
            if (edits["network"] is JsonObject nw)
            {
                if (nw.ContainsKey("watch")) _netWatch.IsChecked = nw.Truthy("watch");
                if (nw.ContainsKey("update")) _netUpdate.IsChecked = nw.Truthy("update");
                if (nw.ContainsKey("lookup")) _netLookup.IsChecked = nw.Truthy("lookup");
            }
            if (edits["clipboard"] is JsonObject cb && cb.ContainsKey("watch")) _clipWatch.IsChecked = cb.Truthy("watch");
            Update();
        }

        public void Saved()
        {
            Loaded = Pending();
            Update();
        }

        public void Update()
        {
            foreach (var f in _fields) f.Update();
            var blocking = _block.IsChecked == true;
            _maxPub.IsEnabled = _maxPriv.IsEnabled = _ipv6.IsEnabled = blocking;
            _fPub.DefaultLink.IsEnabled = _fPriv.DefaultLink.IsEnabled = _fIpv6.DefaultLink.IsEnabled = blocking;
            _ipv6Note.Text = blocking ? "" : "Needs \"Blocking\" on.";
            _netUpdate.IsEnabled = _netLookup.IsEnabled = _netWatch.IsChecked == true;
            _defenderDeep.IsEnabled = _defender.IsChecked == true;
            _windowNote.IsVisible = _windowNote.Text?.Length > 0 && (int?)_window.Value == _windowShown;
            foreach (var (key, count) in _groups)
            {
                var changed = _fields.Where(f => f.Group == key).Count(f => !f.IsDefault());
                count.Text = changed > 0 ? $"·  {changed} not at default" : "";
            }
            var dirty = HasChanges;
            var errors = _fields.Count(f => f.Error().Length > 0);
            var state = _page.SaveState();
            var parts = new List<string>();
            if (_page._notice.Length > 0 && dirty) parts.Add(_page._notice);
            if (dirty) parts.Add(errors > 0 ? $"Fix to save: {ErrorLabels()}." : $"Unsaved changes: {Ui.Plural(CountLeaves(Changes()), "setting")}.");
            else if (state.Length > 0) parts.Add(state);
            _status.Text = string.Join("  ", parts);
            _status.Foreground = dirty ? (errors > 0 ? Palette.ErrorText : Palette.Warn) : Palette.Muted;
            _save.IsEnabled = dirty && errors == 0;
            _save.IsVisible = _discard.IsVisible = dirty;
            Bar.IsVisible = dirty || state.Length > 0;
        }

        public string ErrorLabels() => string.Join(", ", _fields.Where(f => f.Error().Length > 0).Select(f => f.Label.Length > 0 ? f.Label : "a field"));

        private static int CountLeaves(JsonObject o) => o.Sum(kv => kv.Value is JsonObject inner ? CountLeaves(inner) : 1);

        private void Edited()
        {
            Update();
            _page.OnEdited();
        }

        private Field Add(string group, Func<bool> isDefault, Action reset, Func<string>? error = null)
        {
            var f = new Field { IsDefault = isDefault, Reset = reset, Error = error ?? (() => ""), Group = group };
            _fields.Add(f);
            return f;
        }

        private Control Advanced(string key, string summary, params Control[] rows)
        {
            var count = Ui.T("", "muted", null, Palette.Warn);
            var head = Ui.Row(8, Ui.T("MORE", "label").Also(t => t.VerticalAlignment = VerticalAlignment.Center), Ui.T(summary, "muted"), count);
            head.Tag = summary;
            var box = Ui.Stack(14, [head, .. rows]);
            box.Margin = new Thickness(0, 4, 0, 2);
            _groups.Add((key, count));
            return box;
        }

        private async Task RestoreDefaults()
        {
            if (!await Dialogs.Confirm("Reset PC settings", "Put every PC setting on this page back to its default? Nothing changes until you Save. Trusts, flags, bans and history are kept.", "Reset")) return;
            foreach (var f in _fields) f.Reset();
            Edited();
        }

        private async Task TestFeed()
        {
            _feedResult.IsVisible = true;
            _feedResult.Text = "Testing...";
            _feedResult.Foreground = Palette.Muted;
            var (ok, text) = await Controller.TestFeed((_feed.Text ?? "").Trim());
            _feedResult.Text = text;
            _feedResult.Foreground = ok ? Palette.Ok : Palette.ErrorText;
        }

        private void Mask()
        {
            var secret = EdrConfig.FeedHasSecret((_feed.Text ?? "").Trim());
            _feed.PasswordChar = secret ? '•' : default;
            _feedEye.IsVisible = secret;
            if (!secret) _feedEye.IsChecked = false;
        }

        private void Chips()
        {
            _timeChips.Children.Clear();
            foreach (var t in _times.ToList())
            {
                var chip = Ui.Btn($"{t}  ×", "small", () => { _times.Remove(t); Chips(); Edited(); }, tip: $"Remove {t}");
                AutomationProperties.SetName(chip, $"Remove scan time {t}");
                AutomationProperties.SetName(chip, $"Remove scan time {t}");
                chip.Margin = new Thickness(0, 0, 6, 0);
                _timeChips.Children.Add(chip);
            }
        }

        private string Lookback() => _lookback.SelectedIndex >= 0 && _lookback.SelectedIndex < _lookbackValues.Count ? _lookbackValues[_lookback.SelectedIndex] : "2d";

        private static string LookbackLabel(string v) => v switch
        {
            "1d" => "24 hours", "2d" => "2 days", "3d" => "3 days", "7d" => "7 days",
            _ when v.EndsWith('h') => $"{v[..^1]} hours", _ => $"{v.TrimEnd('d')} days",
        };

        private int WindowSeconds() => _window.Value is not { } v ? 0 : (int)v == _windowShown ? _windowExact : (int)v * 60;

        private static (ComboBox, List<int>) BanChoice(int seconds)
        {
            var values = BanPresets.ToList();
            if (!values.Contains(seconds)) { values.Add(seconds); values.Sort(); }
            return (new ComboBox { ItemsSource = values.Select(Duration).ToArray(), SelectedIndex = values.IndexOf(seconds), Width = 200 }, values);
        }

        private static int Ban(ComboBox cb, List<int> values) => cb.SelectedIndex >= 0 && cb.SelectedIndex < values.Count ? values[cb.SelectedIndex] : 0;

        private static void SelectBan(ComboBox cb, List<int> values, int seconds)
        {
            if (seconds <= 0) return;
            if (!values.Contains(seconds))
            {
                values.Add(seconds);
                values.Sort();
                cb.ItemsSource = values.Select(Duration).ToArray();
            }
            cb.SelectedIndex = values.IndexOf(seconds);
        }

        private static string Duration(int s) => s switch
        {
            _ when s % 31_536_000 == 0 => Ui.Plural(s / 31_536_000, "year"),
            _ when s % 86_400 == 0 => Ui.Plural(s / 86_400, "day"),
            _ when s % 3600 == 0 => Ui.Plural(s / 3600, "hour"),
            _ when s % 60 == 0 => Ui.Plural(s / 60, "minute"),
            _ => Ui.Plural(s, "second"),
        };

        private static NumericUpDown Number(int value, int min, int max) =>
            new() { Value = Math.Clamp(value, min, max), Minimum = min, Maximum = max, Width = 140, FormatString = "0", Increment = 1 };

        private static string NumberError(NumericUpDown n) =>
            n.Value is null ? $"Enter a number from {n.Minimum:0} to {n.Maximum:0}." : "";
    }

    private Control BackupSection() => Section("", "Backup & import", "Settings and trusts in one file.",
        Ui.Wrap(
            Ui.Btn("Back up settings...", "", () => Backup().Observe(), icon: "", tip: "Saves settings, preferences and trusts to a file. No passwords or alerts."),
            Ui.Btn("Import settings...", "", () => Import().Observe(), icon: "", tip: "Shows what changes, then applies it (administrator approval).")));

    private Button TestAlertButton(Button b)
    {
        b.IsEnabled = _c.State.EngineAlive;
        ToolTip.SetShowOnDisabled(b, true);
        if (!b.IsEnabled) ToolTip.SetTip(b, "The FreeEDR engine is not running, so no alert can arrive. Restart the engine first.");
        return b;
    }

    private Control TroubleshootSection()
    {
        var logs = Ui.Btn("Open logs", "", () => { }, icon: "", tip: "Engine log, scan log or log folder");
        var menu = new MenuFlyout();
        void Item(string text, Action a, string tip)
        {
            var mi = new MenuItem { Header = text };
            ToolTip.SetTip(mi, tip);
            mi.Click += (_, _) => a();
            menu.Items.Add(mi);
        }
        Item("Engine log", _c.OpenEngineLog, "Opens the main FreeEDR service log in Notepad.");
        Item("Scan log", _c.OpenScanLog, "Opens the scheduled scanner output log in Notepad.");
        Item("Show the logs folder", _c.ShowLogsFolder, "Opens the directory containing FreeEDR log files in File Explorer.");
        logs.Flyout = menu;
        return Section("", "Troubleshoot", "Check that FreeEDR works.",
            Ui.Wrap(
                TestAlertButton(Ui.Btn("Send a harmless test alert", "", _c.TestDetection, icon: "", tip: "Starts a harmless command that looks suspicious, so you can see an alert arrive in Running programs within seconds.")),
                logs,
                Ui.Btn("Export alerts for a SIEM...", "", () => ExportSiem().Observe(), icon: "", tip: "Saves every alert as JSON lines (one per line) with the program, what it did, its target and its MITRE ATT&CK technique, for Splunk, Elastic, Sentinel or Wazuh."),
                Ui.Btn("Restart engine", "", () => _c.RestartEngine().Observe(), icon: "", tip: "Stops and starts the FreeEDR service (administrator approval). Detection pauses for a few seconds.")));
    }

    private SortedSet<int> _doors = [];
    private int _doorsLoading;

    private async Task LoadDoors()
    {
        if (Interlocked.Exchange(ref _doorsLoading, 1) == 1) return;
        try
        {
            SortedSet<int> now;
            try { now = await Task.Run(Edr.Core.Native.Firewall.ClosedDoors); }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { now = []; }
            if (now.SetEquals(_doors)) return;
            _doors = now;
            Refresh();
        }
        finally { Volatile.Write(ref _doorsLoading, 0); }
    }

    private Control ClosedDoorsSection()
    {
        var rows = Ui.Stack(8);
        foreach (var port in _doors)
        {
            var open = Ui.Btn("Open it again", "small", () => _c.OpenDoor(port).Observe(), icon: "",
                tip: $"Removes FreeEDR's Windows Firewall rule for port {port} (administrator approval). Other computers can reach {Doors.ServiceOf(port)} again if Windows allows it.");
            AutomationProperties.SetName(open, $"Open port {port} again");
            var line = new DockPanel();
            DockPanel.SetDock(open, Dock.Right);
            line.Children.Add(open);
            line.Children.Add(Ui.T($"Port {port}  ·  {Doors.ServiceOf(port)}", "h3").Also(t => { t.VerticalAlignment = VerticalAlignment.Center; t.TextWrapping = Avalonia.Media.TextWrapping.Wrap; }));
            rows.Children.Add(line);
        }
        return Section("", "Closed ports", "Ports you closed from an alert. Windows Firewall blocks them on every network.", rows);
    }

    private Control DangerZone()
    {
        var body = Ui.Stack(12,
            Ui.Header(Ui.Icon("", 18, Palette.Danger), Ui.T("Danger zone", "h2"), Ui.T("Cannot be undone.", "muted")),
            Ui.Beside(Ui.Btn("Reset FreeEDR...", "danger", () => _c.FactoryReset().Observe(), icon: "", tip: "Asks first."),
                Ui.T("Deletes every trust, flag, ban and the alert history. Keeps logs and \"Just for you\".", "muted")));
        return Ui.Card(body, "dangerzone");
    }

    public void RenderFull(string file)
    {
        var size = new PixelSize((int)Math.Ceiling(_root.Bounds.Width + 40), (int)Math.Ceiling(_root.Bounds.Height + 40));
        if (size.Width <= 40 || size.Height <= 40) return;
        using var bmp = new Avalonia.Media.Imaging.RenderTargetBitmap(size, new Vector(96, 96));
        using (var ctx = bmp.CreateDrawingContext())
            ctx.FillRectangle(Palette.Bg, new Rect(0, 0, size.Width, size.Height));
        bmp.Render(_root);
        bmp.Save(file, Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
    }

    internal void OnEdited()
    {
        if (_wasUnsaved != HasUnsaved) { _wasUnsaved = HasUnsaved; UnsavedChanged?.Invoke(); }
    }

    private void Discard()
    {
        _notice = "";
        Refresh(true);
        OnEdited();
    }

    public async Task<bool> SaveFromOutside() => _form?.CanSave == true ? await Save() : !HasUnsaved;

    private string ReadVersion() => _c.Updater.Installed.Length > 0 ? _c.Updater.Installed : "(development)";

    private async Task<bool> Save()
    {
        if (_form is not { CanSave: true } form) return false;
        var changes = form.Changes();
        if (changes.Str("defenderMode") is { Length: > 0 } dm && !await Dialogs.Confirm("Microsoft Defender", dm switch
            {
                "audit" => "Turn on Defender's ransomware and attack rules in audit mode? Nothing is blocked; FreeEDR lists what they would have blocked. The two slow checks stay off.",
                "deep" => "Turn on deep audit? Defender also checks every less-common program in the cloud before it starts, and every save into Documents and Pictures. Programs may start a second later. Nothing is blocked.",
                _ => "Put Defender's settings back as they were before FreeEDR? FreeEDR then only reads Defender's own detections.",
            }, "Apply")) return false;
        if (!await _c.SaveSettings(changes)) return false;
        _savedAt = DateTime.Now;
        _notice = "";
        form.Saved();
        OnEdited();
        return true;
    }

    private async Task Backup()
    {
        var top = TopLevel.GetTopLevel(this);
        if (top is null) return;
        JsonObject backup;
        try { backup = await _c.CreateBackup(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { _c.State.Log.Write($"Backup failed: {e.GetType().Name}: {e.Message}"); _c.Say("The backup was not made: FreeEDR could not read its settings. Try again in a minute.", true); return; }
        var keepSecretFeed = true;
        if (SettingsBackup.FeedOf(backup) == SettingsBackup.FeedInBackup.Secret)
        {
            var choice = await Dialogs.Choose("Back up settings",
                "Your malware list address contains a private key or password. Anyone who gets the backup file could read it.",
                ["Leave the address out", "Include it", "Cancel"]);
            if (choice is < 0 or 2) return;
            keepSecretFeed = choice == 1;
        }
        backup = SettingsBackup.ForFile(backup, _c.QuietList, keepSecretFeed);
        var file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Back up FreeEDR settings", SuggestedFileName = $"FreeEDR-settings-{DateTime.Now:yyyyMMdd}.json", DefaultExtension = "json",
            FileTypeChoices = [new FilePickerFileType("FreeEDR settings") { Patterns = ["*.json"] }],
        });
        if (file is null) return;
        try
        {
            await using var s = await file.OpenWriteAsync();
            await SettingsBackup.WriteAsync(s, backup, _c.Closing);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _c.State.Log.Write($"Backup not written: {e.GetType().Name}: {e.Message}");
            _c.Say($"The backup was not saved: {file.Name} could not be written. Pick another folder and try again.", true);
            return;
        }
        var local = file.TryGetLocalPath();
        _c.Say($"Settings backed up: {local ?? file.Name}", false, local is not null ? "Show in folder" : null, local is not null ? () => { Shell.ShowInExplorer(local); } : null);
    }

    private async Task Import()
    {
        var top = TopLevel.GetTopLevel(this);
        if (top is null) return;
        var files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Import FreeEDR settings", AllowMultiple = false, FileTypeFilter = [new FilePickerFileType("FreeEDR settings") { Patterns = ["*.json"] }],
        });
        if (files.Count == 0) return;
        JsonObject? backup;
        try
        {
            await using var s = await files[0].OpenReadAsync();
            var read = await SettingsBackup.ReadAsync(s, _c.Closing);
            if (read.TooLarge) { await Dialogs.Info("Import settings", "This file is too large to be a FreeEDR settings backup.", true); return; }
            backup = read.Backup;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _c.State.Log.Write($"Import failed: {e.GetType().Name}: {e.Message}");
            await Dialogs.Info("Import settings", "The file could not be read. Close any program that has it open, or copy it to Documents, then try again.", true);
            return;
        }
        if (HasUnsaved && !await Dialogs.Confirm("Import settings", "You have unsaved changes on this page. Importing reloads the page and throws them away.", "Import anyway")) return;
        if (await _c.ImportBackup(backup))
        {
            Discard();
        }
    }

    private async Task ExportSiem()
    {
        var top = TopLevel.GetTopLevel(this);
        if (top is null) return;
        var file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Export alerts for a SIEM", SuggestedFileName = $"FreeEDR-alerts-{DateTime.Now:yyyyMMdd-HHmm}.jsonl", DefaultExtension = "jsonl",
            FileTypeChoices = [new FilePickerFileType("JSON lines") { Patterns = ["*.jsonl", "*.json"] }],
        });
        if (file is null) return;
        try
        {
            await using var s = await file.OpenWriteAsync();
            await ExportFile.WriteAsync(s, _c.SiemExport(), new System.Text.UTF8Encoding(false), _c.Closing);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _c.Say($"The alerts were not saved: {file.Name} could not be written (is it open in another program, or is the folder read-only?). Close it or pick another place, then export again.", true);
            return;
        }
        var local = file.TryGetLocalPath();
        _c.Say(local is not null ? $"Alerts saved: {local}" : $"Alerts saved: {file.Name}", false,
            local is not null ? "Show in folder" : null, local is not null ? () => { Shell.ShowInExplorer(local); } : null);
    }

    private async Task ExportAudit()
    {
        var top = TopLevel.GetTopLevel(this);
        if (top is null) return;
        var file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Export audit log", SuggestedFileName = $"FreeEDR-audit-{DateTime.Now:yyyyMMdd-HHmm}.csv", DefaultExtension = "csv",
            FileTypeChoices = [new FilePickerFileType("CSV") { Patterns = ["*.csv"] }],
        });
        if (file is null) return;
        try
        {
            await using var s = await file.OpenWriteAsync();
            await ExportFile.WriteAsync(s, _c.AuditCsv(), ExportFile.Utf8Bom, _c.Closing);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _c.Say($"The audit log was not saved: {file.Name} could not be written (is it open in another program, or is the folder read-only?). Close it or pick another place, then export again.", true);
            return;
        }
        var local = file.TryGetLocalPath();
        _c.Say(local is not null ? $"Audit log saved: {local}" : $"Audit log saved: {file.Name}", false,
            local is not null ? "Show in folder" : null, local is not null ? () => { Shell.ShowInExplorer(local); } : null);
    }
}