using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Edr.Core;
using Edr.Tray.Services;

namespace Edr.Tray.Views;

public sealed record ListTab(string Label, Func<IEnumerable<Row>> Rows, string Empty, Func<Control>? Custom = null, bool Counted = false, Func<string>? EmptyNow = null, Func<Row, bool>? CountIf = null);

public sealed class ListPage : UserControl
{
    private readonly Controller _c;
    private readonly ListTab[] _tabs;
    private readonly (string Key, string Label)[] _filters;
    private readonly HashSet<string> _activeFilters = [];
    private readonly ListBox _list = new() { SelectionMode = SelectionMode.Multiple };
    private readonly DetailView _detail;
    private readonly TextBox _search = new() { PlaceholderText = "Search", Width = 230 };
    private readonly StackPanel _tabBar = new() { Orientation = Orientation.Horizontal, Spacing = 8 };
    private readonly StackPanel _filterBar = new() { Orientation = Orientation.Horizontal, Spacing = 8 };
    private readonly List<ToggleButton> _tabChips = [];
    private readonly List<ToggleButton> _filterChips = [];
    private readonly TextBlock _empty = new() { Classes = { "muted" }, HorizontalAlignment = HorizontalAlignment.Center, TextAlignment = TextAlignment.Center, TextWrapping = TextWrapping.Wrap, MaxWidth = 460 };
    private readonly Button _clearSearch;
    private readonly Button _clearEmpty;
    private StackPanel _emptyBox = new();
    private readonly ContentControl _customHost = new();
    private readonly Grid _split;
    private readonly ContentControl _headerExtra = new();
    private int _tab;
    private int _customTab = -1;
    private string? _rowsSig;
    private string? _selectKey;
    private bool _updating;
    private bool _syncing;

    private readonly Func<Row, string>? _viewOf;

    public bool HasViews => _viewOf is not null;

    public string View => _viewOf is not null && _activeFilters.Count > 0 ? _activeFilters.First() : "";

    public event Action? ViewChanged;

    public ListPage(Controller c, string title, string subtitle, ListTab[] tabs, (string Key, string Label)[]? filters = null, bool showTags = false, Func<Row, string>? viewOf = null)
    {
        _c = c;
        _tabs = tabs;
        _filters = filters ?? [];
        _viewOf = viewOf;
        if (_viewOf is not null && _filters.Length > 0) _activeFilters.Add(_filters[0].Key);
        _detail = new DetailView(c);
        _list.ItemTemplate = new FuncDataTemplate<RowItem>((_, _) => new RowView(showTags));
        _list.ContainerPrepared += (_, e) =>
        {
            if (_list.ItemFromContainer(e.Container) is RowItem it) Avalonia.Automation.AutomationProperties.SetName(e.Container, it.SpokenName);
        };
        _list.SelectionChanged += (_, _) => { if (!_updating) _detail.Show(Selected()); };
        _search.KeyDown += (_, e) => { if (e.Key == Avalonia.Input.Key.Escape && !string.IsNullOrEmpty(_search.Text)) { _search.Text = ""; e.Handled = true; } };
        _clearSearch = Ui.Btn("✕", "ghost small", ClearSearch, tip: "Show every row of this tab again (Esc in the search box)");
        _clearSearch.IsVisible = false;
        _clearEmpty = Ui.Btn("Clear search and filters", "small", ClearSearch);
        _clearEmpty.IsVisible = false;
        _search.TextChanged += (_, _) => { _clearSearch.IsVisible = !string.IsNullOrEmpty(_search.Text); Fill(); };
        Avalonia.Automation.AutomationProperties.SetName(_search, $"Search {title}");
        var ctx = new ContextMenu();
        ctx.Opening += (_, e) => { if (!BuildMenu(ctx)) e.Cancel = true; };
        _list.ContextMenu = ctx;

        var header = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto") };
        header.Children.Add(Ui.Stack(4, Ui.T(title, "h1"), Ui.T(subtitle, "sub")));
        Grid.SetColumn(_headerExtra, 1);
        header.Children.Add(_headerExtra);

        var toolbar = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), Margin = new Thickness(0, 4, 0, 0) };
        toolbar.Children.Add(_viewOf is not null ? Ui.Stack(10, _filterBar, _tabBar) : Ui.Stack(10, _tabBar, _filterBar));
        var searchBox = Ui.Row(6, _search, _clearSearch);
        Avalonia.Automation.AutomationProperties.SetName(_clearSearch, "Clear search");
        searchBox.VerticalAlignment = VerticalAlignment.Top;
        Grid.SetColumn(searchBox, 1); toolbar.Children.Add(searchBox);
        _search.VerticalAlignment = VerticalAlignment.Top;

        var emptyBox = new StackPanel { Spacing = 10, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 60, 0, 0), Children = { _empty, _clearEmpty } };
        _clearEmpty.HorizontalAlignment = HorizontalAlignment.Center;
        _emptyBox = emptyBox;
        var listHost = new Panel { Children = { _list, emptyBox } };
        _split = new Grid { ColumnDefinitions = new ColumnDefinitions("*,12,400") };
        _split.SizeChanged += (_, e) =>
        {
            var w = Math.Clamp(Math.Round(e.NewSize.Width * 0.42), 300, 400);
            if (_split.ColumnDefinitions[2].Width.Value != w) _split.ColumnDefinitions[2].Width = new GridLength(w);
        };
        _split.Children.Add(listHost);
        Grid.SetColumn(_detail, 2);
        _split.Children.Add(_detail);

        var body = new Panel { Children = { _split, _customHost } };
        _list.DoubleTapped += (_, _) => { if (Selected() is { Count: 1 } sel && sel[0].Ev is not null) _c.IncidentRequested?.Invoke(sel[0]); };
        var root = new DockPanel { Margin = new Thickness(20, 16, 20, 14) };
        var top = Ui.Stack(10, header, _banner, toolbar);
        top.Margin = new Thickness(0, 0, 0, 10);
        DockPanel.SetDock(top, Dock.Top);
        root.Children.Add(top);
        root.Children.Add(body);
        Content = root;
        CreateChips();
        SyncBars();
        ToolTip.SetTip(_search, "Ctrl+F. In the list: Enter opens the full incident, Delete ignores the selected alert.");
        AddHandler(KeyDownEvent, OnKey, Avalonia.Interactivity.RoutingStrategies.Tunnel);
    }

    private void OnKey(object? sender, Avalonia.Input.KeyEventArgs e)
    {
        if (e.Key == Avalonia.Input.Key.F && e.KeyModifiers == Avalonia.Input.KeyModifiers.Control && _search.IsVisible)
        {
            _search.Focus();
            _search.SelectAll();
            e.Handled = true;
            return;
        }
        if (e.KeyModifiers != Avalonia.Input.KeyModifiers.None || !_list.IsKeyboardFocusWithin) return;
        var sel = Selected();
        if (e.Key == Avalonia.Input.Key.Enter && sel is { Count: 1 } && sel[0].Ev is not null)
        {
            _c.IncidentRequested?.Invoke(sel[0]);
            e.Handled = true;
        }
        else if (e.Key == Avalonia.Input.Key.Delete && sel.Count > 0 && _c.ActionsFor(sel).FirstOrDefault(a => a.Kind == ActionKind.MarkReviewed) is { } ignore)
        {
            _c.Run(ignore, sel).Observe();
            e.Handled = true;
        }
    }

    private readonly ContentControl _banner = new();

    public void SetBanner(Control? c)
    {
        if (c is not null && _banner.Content is Control cur && Ui.Fingerprint(cur) == Ui.Fingerprint(c)) return;
        _banner.Content = c;
        _banner.IsVisible = c is not null;
    }

    public void SetHeaderExtra(Control? c)
    {
        if (c is not null && _headerExtra.Content is Control cur && Ui.Fingerprint(cur) == Ui.Fingerprint(c)) return;
        _headerExtra.Content = c;
    }

    private void CreateChips()
    {
        for (var i = 0; i < _tabs.Length; i++)
        {
            var idx = i;
            var chip = Ui.Chip(_tabs[i].Label, false, on =>
            {
                if (_syncing) return;
                if (on) { _tab = idx; SyncBars(); Fill(); }
                else SyncBars();
            });
            _tabChips.Add(chip);
            _tabBar.Children.Add(chip);
        }
        if (_filters.Length == 0) return;
        if (_viewOf is not null)
        {
            foreach (var (k, label) in _filters)
            {
                var key = k;
                var chip = new ChoiceChip(label);
                chip.Classes.Add("view");
                chip.IsCheckedChanged += (_, _) =>
                {
                    if (_syncing || chip.IsChecked != true || View == key) return;
                    SetView(key);
                };
                _filterChips.Add(chip);
                _filterBar.Children.Add(chip);
            }
            Avalonia.Automation.AutomationProperties.SetName(_filterBar, "Direction");
            return;
        }
        var all = Ui.Chip("All parts", true, on =>
        {
            if (_syncing) return;
            if (on) _activeFilters.Clear();
            SyncBars();
            Fill();
        });
        _filterChips.Add(all);
        _filterBar.Children.Add(all);
        foreach (var (k, label) in _filters)
        {
            var key = k;
            var chip = Ui.Chip(label, false, on =>
            {
                if (_syncing) return;
                if (on) _activeFilters.Add(key); else _activeFilters.Remove(key);
                SyncBars();
                Fill();
            });
            _filterChips.Add(chip);
            _filterBar.Children.Add(chip);
        }
    }

    private void SyncBars()
    {
        _syncing = true;
        try
        {
            for (var i = 0; i < _tabs.Length; i++)
            {
                var counted = _tabs[i].Custom is null && (i == 0 || _tabs[i].Counted);
                var open = counted ? _tabs[i].Rows().Where(r => !r.Muted && InView(r)).ToList() : [];
                var count = _tabs[i].CountIf is { } want ? open.Count(want) : open.Count;
                var label = count > 0 ? $"{_tabs[i].Label}  {count}" : _tabs[i].Label;
                if (!Equals(_tabChips[i].Content, label)) _tabChips[i].Content = label;
                var tip = counted && _tabs[i].CountIf is not null && open.Count > 0 ? $"{count} need{(count == 1 ? "s" : "")} you, {open.Count} in this list" : null;
                if (!Equals(ToolTip.GetTip(_tabChips[i]), tip)) ToolTip.SetTip(_tabChips[i], tip);
                if (_tabChips[i].IsChecked != (i == _tab)) _tabChips[i].IsChecked = i == _tab;
            }
            _filterBar.IsVisible = _filters.Length > 0 && (_viewOf is not null || _tabs[_tab].Custom is null);
            if (_viewOf is not null)
                for (var i = 0; i < _filters.Length; i++) _filterChips[i].IsChecked = _activeFilters.Contains(_filters[i].Key);
            else if (_filterChips.Count > 0)
            {
                _filterChips[0].IsChecked = _activeFilters.Count == 0;
                for (var i = 0; i < _filters.Length; i++) _filterChips[i + 1].IsChecked = _activeFilters.Contains(_filters[i].Key);
            }
        }
        finally { _syncing = false; }
    }

    private bool InView(Row r) => _viewOf is null || _activeFilters.Count == 0 || _activeFilters.Contains(_viewOf(r));

    public void SetView(string key)
    {
        if (_viewOf is null || !_filters.Any(f => f.Key == key)) return;
        _activeFilters.Clear();
        _activeFilters.Add(key);
        SyncBars();
        Fill();
        ViewChanged?.Invoke();
    }

    private IReadOnlyList<Row> Selected() => _list.SelectedItems?.OfType<RowItem>().Select(i => i.Row).ToList() ?? [];

    public int TabCount => _tabs.Length;

    public void Select(string? key, int tab = -1)
    {
        if (tab >= 0 && tab < _tabs.Length) _tab = tab;
        _selectKey = key;
        SyncBars();
        Fill();
    }

    public void SelectAnywhere(string key)
    {
        for (var i = 0; i < _tabs.Length; i++)
            if (_tabs[i].Custom is null && _tabs[i].Rows().FirstOrDefault(r => r.Key == key || r.Group.Any(g => g.S("id") == key) || r.Related.Any(g => g.S("id") == key)) is { } hit)
            {
                if (_viewOf is not null && !InView(hit)) { _activeFilters.Clear(); _activeFilters.Add(_viewOf(hit)); ViewChanged?.Invoke(); }
                Select(key, i);
                return;
            }
        Select(key, 0);
    }

    public void PreferTabWithRows()
    {
        bool Has(int i) => _tabs[i].Custom is null && _tabs[i].Rows().Any(r => !r.Muted);
        if (Has(_tab)) return;
        for (var i = 0; i < _tabs.Length; i++)
            if ((i == 0 || _tabs[i].Counted) && Has(i)) { _tab = i; SyncBars(); return; }
    }

    private ScrollViewer? ListScroller => _list.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault();

    public void Fill()
    {
        var t = _tabs[_tab];
        _customHost.IsVisible = t.Custom is not null;
        _split.IsVisible = t.Custom is null;
        _search.IsVisible = t.Custom is null;
        if (t.Custom is not null)
        {
            _rowsSig = null;
            var next = t.Custom();
            var cur = _customHost.Content as Control;
            if (_customTab == _tab && cur is not null && Ui.Fingerprint(cur) == Ui.Fingerprint(next)) return;
            var keepOffset = _customTab == _tab && cur is ScrollViewer csv ? csv.Offset : (Vector?)null;
            _customHost.Content = next;
            _customTab = _tab;
            if (keepOffset is { } ko && next is ScrollViewer nsv) Dispatcher.UIThread.Post(() => nsv.Offset = ko, DispatcherPriority.Background);
            return;
        }
        _customTab = -1;
        var q = _search.Text?.Trim() ?? "";
        var rows = t.Rows().Where(r => (_activeFilters.Count == 0 || _activeFilters.Contains(_viewOf is null ? r.Sec : _viewOf(r))) &&
                                       (q.Length == 0 || Matches(r, q))).Select(r => new RowItem(r)).ToList();
        var narrowed = q.Length > 0 || (_viewOf is null && _activeFilters.Count > 0);
        _empty.Text = narrowed
            ? q.Length > 0 ? $"No row in this tab matches \"{q}\"." + (_viewOf is null && _activeFilters.Count > 0 ? " Part filters are on too." : "") : "No row in this tab matches the part filters."
            : t.EmptyNow?.Invoke() ?? t.Empty;
        _clearEmpty.IsVisible = narrowed;
        _emptyBox.IsVisible = rows.Count == 0;
        var tabKey = _tab + View + (Palette.IsLight ? "L" : "D") + "\n";
        var sig = tabKey + string.Join("\n", rows.Select(Signature));
        if (sig == _rowsSig && _selectKey is null)
        {
            _detail.Show(Selected());
            return;
        }
        var sameTab = _rowsSig is not null && _rowsSig.StartsWith(tabKey, StringComparison.Ordinal);
        _rowsSig = sig;
        var offset = sameTab && _selectKey is null ? ListScroller?.Offset : null;
        var keep = _selectKey is not null ? [_selectKey] : Selected().Select(r => r.Key).ToHashSet();
        _updating = true;
        _list.ItemsSource = rows;
        _list.SelectedItems?.Clear();
        foreach (var it in rows.Where(it => keep.Contains(it.Row.Key) || (_selectKey is not null && it.Row.Group.Any(g => g.S("id") == _selectKey)))) _list.SelectedItems?.Add(it);
        _updating = false;
        if (_selectKey is not null && _list.SelectedItems?.Count > 0) _list.ScrollIntoView(_list.SelectedItems[0]!);
        else if (offset is { } o) Dispatcher.UIThread.Post(() => { if (ListScroller is { } sv) sv.Offset = o; }, DispatcherPriority.Background);
        _selectKey = null;
        _detail.Show(Selected());
    }

    private static string Signature(RowItem it)
    {
        var r = it.Row;
        return $"{r.Key}|{r.Kind}|{r.Muted}|{r.Pinned}|{r.Group.Count}|{it.Time}|{it.Severity}|{it.Title}|{it.Subtitle}|{it.Location}|{r.Entry?.T("profile")}";
    }

    private static bool Matches(Row r, string q)
    {
        var it = new RowItem(r);
        bool Has(string? s) => s?.Contains(q, StringComparison.OrdinalIgnoreCase) == true;
        return Has(it.Title) || Has(it.Subtitle) || Has(it.Location) || Has(r.Ev?.S("detail")) || Has(r.Ev?.S("process")) || r.Cols.Any(Has);
    }

    private bool BuildMenu(ContextMenu menu)
    {
        var rows = Selected();
        var items = new List<MenuItem>();
        if (rows.Count == 0) { menu.ItemsSource = items; return false; }
        var acts = _c.ActionsFor(rows);
        var main = ActionBuilder.MainChoices(acts).Main;
        foreach (var a in acts)
        {
            var mi = new MenuItem { Header = main.Contains(a) ? Clear.Simple(a) : a.Label, IsEnabled = _c.CanRun(a), FontWeight = a.Primary ? FontWeight.SemiBold : FontWeight.Normal };
            mi.Click += (_, _) => _c.Run(a, rows).Observe();
            items.Add(mi);
        }
        menu.ItemsSource = items;
        return items.Count > 0;
    }

    private void ClearSearch()
    {
        _search.Text = "";
        if (_viewOf is null && _activeFilters.Count > 0) { _activeFilters.Clear(); SyncBars(); }
        Fill();
        _search.Focus();
    }

    public void Refresh()
    {
        SyncBars();
        Fill();
    }
}
