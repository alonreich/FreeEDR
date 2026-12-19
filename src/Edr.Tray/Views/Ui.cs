using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Edr.Core;

namespace Edr.Tray.Views;

public static class Palette
{
    public static bool IsLight { get; private set; }

    private static readonly List<(SolidColorBrush Brush, Color Dark, Color Light)> All = [];

    private static SolidColorBrush Themed(string dark, string light)
    {
        var b = new SolidColorBrush(Color.Parse(dark));
        All.Add((b, Color.Parse(dark), Color.Parse(light)));
        return b;
    }

    public static readonly SolidColorBrush Bg = Themed("#172238", "#EEF2F8");
    public static readonly SolidColorBrush Sidebar = Themed("#121B2E", "#E3E9F3");
    public static readonly SolidColorBrush Surface = Themed("#1E2C47", "#FFFFFF");
    public static readonly SolidColorBrush Line = Themed("#2D3F66", "#D0D9E8");
    public static readonly SolidColorBrush Text = Themed("#EAF0FB", "#142033");
    public static readonly SolidColorBrush Text2 = Themed("#AEBBD3", "#384867");
    public static readonly SolidColorBrush Muted = Themed("#95A3BD", "#56647E");
    public static readonly SolidColorBrush Accent = Themed("#4F8EFF", "#2563D9");
    public static readonly SolidColorBrush Ok = Themed("#2FBF71", "#1B8048");
    public static readonly SolidColorBrush Warn = Themed("#F5A524", "#9A5B00");
    public static readonly SolidColorBrush Danger = Themed("#F0505F", "#C42F3D");
    public static readonly SolidColorBrush ErrorText = Themed("#FF8A95", "#B42634");
    public static readonly SolidColorBrush Paused = Themed("#8C99B1", "#66728A");
    public static readonly SolidColorBrush Info = Themed("#3AB8E8", "#1874A3");
    public static readonly SolidColorBrush BadgeNeutral = Themed("#3B5487", "#4A5F8C");
    public static readonly SolidColorBrush BadgeWarn = Themed("#8A5A12", "#8A5000");
    public static readonly SolidColorBrush OkButtonText = Themed("#7FD6AA", "#146B3A");
    public static readonly SolidColorBrush DangerButtonText = Themed("#F09AA4", "#A3202E");
    public static readonly SolidColorBrush PrimaryButtonText = Themed("#FFFFFF", "#FFFFFF");
    public static readonly SolidColorBrush SevHigh = Themed("#FFB596", "#963409");
    public static readonly SolidColorBrush ModLive = Themed("#B0CAF8", "#244C9E");
    public static readonly SolidColorBrush ModMalware = Themed("#D6C2F8", "#5B3299");
    public static readonly SolidColorBrush ModDefender = Themed("#A2D6F2", "#14587F");
    public static readonly SolidColorBrush ModSigma = Themed("#93DCCD", "#0B5E4F");
    public static readonly SolidColorBrush ModIntrusion = Themed("#ECC07A", "#734700");
    public static readonly SolidColorBrush ModUpdates = Themed("#C3CCDC", "#404C64");
    public static readonly SolidColorBrush SnackInfo = Themed("#2B467A", "#2B467A");
    public static readonly SolidColorBrush SnackError = Themed("#B8323F", "#B42634");
    public static readonly SolidColorBrush OnColorText = Themed("#FFFFFF", "#FFFFFF");

    public static bool IsHighContrast { get; private set; }

    public static void Apply(bool light)
    {
        IsLight = light;
        IsHighContrast = false;
        foreach (var (b, dark, lt) in All) b.Color = light ? lt : dark;
    }

    public static void ApplyHighContrast(Color window, Color text, Color highlight, Color highlightText, Color link)
    {
        IsHighContrast = true;
        IsLight = (window.R + window.G + window.B) / 3 > 128;
        foreach (var b in new[] { Bg, Sidebar, Surface }) b.Color = window;
        foreach (var b in new[] { Line, Text, Text2, Muted, OkButtonText, DangerButtonText, ErrorText }) b.Color = text;
        foreach (var b in new[] { Accent, Ok, Warn, Danger, Paused, Info, SevHigh, ModLive, ModMalware, ModDefender, ModSigma, ModIntrusion, ModUpdates }) b.Color = link;
        foreach (var b in new[] { BadgeNeutral, BadgeWarn }) b.Color = highlight;
        PrimaryButtonText.Color = highlightText;
        SnackInfo.Color = highlight;
        SnackError.Color = highlight;
        OnColorText.Color = highlightText;
    }

    public static IBrush Brush(string hex) => new SolidColorBrush(Color.Parse(hex));

    public static IBrush Tint(IBrush b, byte alpha) => b is SolidColorBrush s ? new SolidColorBrush(Color.FromArgb(alpha, s.Color.R, s.Color.G, s.Color.B)) : b;

    public static IBrush ForSeverity(string sev) => sev.ToLowerInvariant() switch
    {
        "critical" => Danger, "high" => SevHigh, "medium" => Warn, "low" => Info, _ => Muted,
    };

    public static IBrush ForDanger(string level) => level switch { Verdicts.Act => Danger, Verdicts.Check => Warn, Verdicts.Fyi => Info, _ => Line };

    public static IBrush ForClear(string colour) => colour switch { Clear.Red => Danger, Clear.Yellow => Warn, Clear.Blue => Info, Clear.Grey => Muted, _ => Line };

    public static IBrush PillOf(Row r) => Clear.Colour(r) is { Length: > 0 } c ? ForClear(c) : Muted;

    public static IBrush ForModule(string? blade) => (blade ?? "").ToLowerInvariant() switch
    {
        "realtime" or "clipboard" => ModLive, "ioc" or "yara" or "sweep" => ModMalware, "defender" => ModDefender,
        "sigma" => ModSigma, "wail2ban" or "exposure" or "network" => ModIntrusion, "cve" or "patch" => ModUpdates, _ => Muted,
    };
}

public static class Ui
{
    public const string IconFont = "Segoe Fluent Icons, Segoe MDL2 Assets";

    public static TextBlock T(string text, string classes = "", double? size = null, IBrush? fg = null, FontWeight? weight = null)
    {
        var t = new TextBlock { Text = text };
        foreach (var c in classes.Split(' ', StringSplitOptions.RemoveEmptyEntries)) t.Classes.Add(c);
        if (size is { } s) t.FontSize = s;
        if (fg is not null) t.Foreground = fg;
        if (weight is { } w) t.FontWeight = w;
        return t;
    }

    public static TextBlock Icon(string glyph, double size = 16, IBrush? fg = null) =>
        new() { Text = glyph, FontFamily = new FontFamily(IconFont), FontSize = size, Foreground = fg ?? Palette.Text2, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.NoWrap };

    public static Button Btn(string label, string classes, Action onClick, string? icon = null, string? tip = null)
    {
        object content = label;
        if (icon is not null)
            content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { Icon(icon, 14, null), new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.NoWrap } } };
        var b = new Button { Content = content };
        foreach (var c in classes.Split(' ', StringSplitOptions.RemoveEmptyEntries)) b.Classes.Add(c);
        if (icon is not null && content is StackPanel sp && sp.Children[0] is TextBlock ic) ic.Foreground = classes.Contains("primary") ? Palette.PrimaryButtonText : classes.Contains("ok") ? Palette.OkButtonText : classes.Contains("danger") ? Palette.DangerButtonText : Palette.Text2;
        b.Click += (_, _) => onClick();
        Avalonia.Automation.AutomationProperties.SetName(b, label);
        if (tip is not null) ToolTip.SetTip(b, tip);
        return b;
    }

    public static Border Card(Control child, string classes = "card", Thickness? margin = null)
    {
        var b = new Border { Child = child };
        foreach (var c in classes.Split(' ', StringSplitOptions.RemoveEmptyEntries)) b.Classes.Add(c);
        if (margin is { } m) b.Margin = m;
        return b;
    }

    public static Border Pill(string text, IBrush color, bool solid = false) => new()
    {
        Classes = { "pill" },
        Background = solid ? color : Palette.Tint(color, 0x2E),
        BorderBrush = Palette.Tint(color, 0x80),
        BorderThickness = new Thickness(1),
        Child = new TextBlock { Text = text, FontSize = 10.5, FontWeight = FontWeight.SemiBold, Foreground = solid ? Palette.OnColorText : color, TextWrapping = TextWrapping.NoWrap },
        VerticalAlignment = VerticalAlignment.Center,
    };

    public static Border ModuleTag(string? blade)
    {
        var color = Palette.ForModule(blade);
        return new Border
        {
            CornerRadius = new CornerRadius(4), Padding = new Thickness(6, 1), Background = Palette.Tint(color, 0x24), VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock { Text = Catalog.Module(blade).Name.ToUpperInvariant(), FontSize = 10, FontWeight = FontWeight.SemiBold, LetterSpacing = 0.4, Foreground = color, TextWrapping = TextWrapping.NoWrap },
        };
    }

    public static Grid DotLine(IBrush? dot, TextBlock text, Control? lead = null)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*") };
        Control? first = lead ?? (dot is null ? null : Dot(dot, 8));
        if (first is not null)
        {
            first.Margin = new Thickness(0, 0, lead is null ? 6 : 10, 0);
            first.VerticalAlignment = lead is null ? VerticalAlignment.Top : VerticalAlignment.Center;
            if (lead is null) first.Margin = new Thickness(0, 5, 6, 0);
            g.Children.Add(first);
        }
        text.TextWrapping = TextWrapping.Wrap;
        text.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(text, 1);
        g.Children.Add(text);
        return g;
    }

    public static Border Dot(IBrush color, double size = 10) => new() { Width = size, Height = size, CornerRadius = new CornerRadius(size / 2), Background = color, VerticalAlignment = VerticalAlignment.Center };

    public static Control ThreeLines(Row r, bool big = false)
    {
        var (what, danger, todo) = Clear.ThreeLines(r);
        var color = danger == Clear.Dangerous ? Palette.Danger : danger == Clear.Unsure ? Palette.Warn : Palette.Ok;
        var size = big ? 15.0 : 13.0;
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), RowDefinitions = new RowDefinitions("Auto,Auto") };
        void Line(int row, string label, string value, IBrush? fg, FontWeight weight)
        {
            var l = T(label, "muted", size - 1);
            l.Margin = new Thickness(0, 3, 14, 3);
            var v = T(value, "", size, fg ?? Palette.Text, weight);
            v.TextWrapping = TextWrapping.Wrap;
            v.Margin = new Thickness(0, 3);
            Grid.SetRow(l, row); Grid.SetRow(v, row); Grid.SetColumn(v, 1);
            grid.Children.Add(l); grid.Children.Add(v);
        }
        Line(0, "What happened", what, null, FontWeight.SemiBold);
        Line(1, "Do", todo, null, FontWeight.SemiBold);
        var pill = Pill(danger, color).Also(p => p.HorizontalAlignment = HorizontalAlignment.Left);
        var body = Stack(6, pill, grid);
        if (r.VerdictWhy.Length > 0 && !r.Muted) body.Children.Add(T(r.VerdictWhy, "muted").Also(t => t.TextWrapping = TextWrapping.Wrap));
        Avalonia.Automation.AutomationProperties.SetName(body, $"What happened: {what} Is it dangerous: {danger}. What to do: {todo}");
        return new Border { Classes = { "banner" }, Background = Palette.Tint(color, 0x16), BorderBrush = Palette.Tint(color, 0x60), BorderThickness = new Thickness(1), Padding = new Thickness(14, 10), Child = body };
    }

    public static StackPanel Stack(double spacing = 10, params Control[] children)
    {
        var s = new StackPanel { Spacing = spacing };
        foreach (var c in children) s.Children.Add(c);
        return s;
    }

    public static StackPanel Row(double spacing = 10, params Control[] children)
    {
        var s = new StackPanel { Orientation = Orientation.Horizontal, Spacing = spacing };
        foreach (var c in children) s.Children.Add(c);
        return s;
    }

    public static Button InfoTip(string label, string text)
    {
        var b = new Button { Classes = { "info" }, Content = Icon("", 11, Palette.Muted), VerticalAlignment = VerticalAlignment.Top, Padding = new Thickness(2, 0) };
        b.Flyout = new Flyout { Content = new TextBlock { Text = text, MaxWidth = 340, TextWrapping = TextWrapping.Wrap } };
        ToolTip.SetTip(b, new TextBlock { Text = text, MaxWidth = 340, TextWrapping = TextWrapping.Wrap });
        ToolTip.SetShowDelay(b, 150);
        Avalonia.Automation.AutomationProperties.SetName(b, $"What is {label}?");
        Avalonia.Automation.AutomationProperties.SetHelpText(b, text);
        return b;
    }

    public static DockPanel Header(string icon, params Control[] lines) => Header(Icon(icon, 18, Palette.Accent), lines);

    public static DockPanel Header(Control icon, params Control[] lines)
    {
        var d = new DockPanel();
        icon.VerticalAlignment = VerticalAlignment.Top;
        icon.Margin = new Thickness(0, 2, 10, 0);
        DockPanel.SetDock(icon, Dock.Left);
        d.Children.Add(icon);
        foreach (var t in lines.OfType<TextBlock>()) t.TextWrapping = TextWrapping.Wrap;
        d.Children.Add(Stack(2, lines));
        return d;
    }

    public static DockPanel Beside(Control action, TextBlock text, double gap = 12)
    {
        var d = new DockPanel();
        action.VerticalAlignment = VerticalAlignment.Center;
        action.Margin = new Thickness(0, 0, gap, 0);
        DockPanel.SetDock(action, Dock.Left);
        d.Children.Add(action);
        text.TextWrapping = TextWrapping.Wrap;
        text.VerticalAlignment = VerticalAlignment.Center;
        d.Children.Add(text);
        return d;
    }

    public static WrapPanel Wrap(params Control[] children)
    {
        var w = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var c in children) { c.Margin = new Thickness(0, 0, 8, 8); w.Children.Add(c); }
        return w;
    }

    public static ToggleButton Chip(string label, bool on, Action<bool> changed)
    {
        var t = new ToggleButton { Content = label, IsChecked = on };
        t.Classes.Add("chip");
        t.IsCheckedChanged += (_, _) => changed(t.IsChecked == true);
        return t;
    }

    public static string When(string time)
    {
        if (Ps.ToDate(time) is not { } d) return time;
        var days = (DateTime.Today - d.Date).Days;
        return days switch { 0 => $"Today {d:HH:mm}", 1 => $"Yesterday {d:HH:mm}", < 7 and > 1 => $"{d:ddd HH:mm}", _ => $"{d:dd MMM yyyy}" };
    }

    public static string Plural(int n, string word) => $"{n} {word}{(n == 1 ? "" : "s")}";

    public static string Fingerprint(object? root)
    {
        var sb = new System.Text.StringBuilder();
        Walk(root, sb);
        return sb.ToString();
    }

    private static void Walk(object? o, System.Text.StringBuilder sb)
    {
        if (o is null) return;
        if (o is not Control c) { sb.Append('"').Append(o).Append('"'); return; }
        sb.Append('<').Append(c.GetType().Name);
        if (!c.IsVisible) sb.Append(" hidden");
        if (!c.IsEnabled) sb.Append(" disabled");
        foreach (var cl in c.Classes) sb.Append(" .").Append(cl);
        if (c is TextBlock t) sb.Append(" \"").Append(t.Text).Append('"').Append(t.Foreground is SolidColorBrush f ? f.Color.ToString() : "");
        if (c is TextBox tb) sb.Append(" \"").Append(tb.Text).Append('"');
        if (c is ToggleButton tg) sb.Append(tg.IsChecked == true ? " on" : " off");
        if (c is NumericUpDown n) sb.Append(' ').Append(n.Value);
        if (c is SelectingItemsControl si) sb.Append(" #").Append(si.SelectedIndex);
        if (c is Border { Background: SolidColorBrush bg }) sb.Append(' ').Append(bg.Color.ToString());
        if (c is Expander ex) { sb.Append(ex.IsExpanded ? " open" : " closed"); Walk(ex.Header, sb); }
        sb.Append('>');
        switch (c)
        {
            case Panel p: foreach (var ch in p.Children) Walk(ch, sb); break;
            case Decorator d: Walk(d.Child, sb); break;
            case ContentControl cc: Walk(cc.Content, sb); break;
        }
        sb.Append("</>");
    }
}

public sealed class RowItem(Row row)
{
    public Row Row { get; } = row;

    public string Title => Row.Kind switch
    {
        "excl" or "builtin" => Row.Note,
        "block" => Row.Entry is { } b ? (b.T("image") ? Ps.Leaf(b.S("image")) : b.T("ip") ? b.S("ip") : b.S("title")) : Row.Cols.ElementAtOrDefault(1) ?? "",
        "defender" => Row.Cols.ElementAtOrDefault(1) ?? "",
        "fail" => Row.PlainTitle.Length > 0 ? Row.PlainTitle : $"{Row.Cols.ElementAtOrDefault(1)}  -  {Row.Cols.ElementAtOrDefault(2)}",
        "ban" or "banhist" => Row.Cols.ElementAtOrDefault(1) ?? "",
        "cve" => Row.Entry?.I("holes") > 1
            ? $"{Row.Entry.S("package")} {Row.Entry.S("version")}: {Row.Entry.I("holes")} security problems"
            : $"{Row.Entry?.S("package")} {Row.Entry?.S("version")}: security problem {Row.Entry?.S("cve")}",
        "hist" => Row.Entry?.T("cve") == true ? $"{Row.Entry.S("cve")} in {Row.Entry.S("package")}" : Row.Entry is { } he ? ModelBuilder.AppName(he) : "",
        "app" => Row.Entry?.S("process") ?? "",
        "hidden" => Row.EntryId ?? "",
        "vpn" => $"{(Row.Ev?.S("vpnKind") is { Length: > 0 } vk ? vk : "VPN")} gateway {Row.Ev?.S("destIp")}" + (Row.Ev?.S("owner") is { Length: > 0 } ow ? $"  ({ow})" : ""),
        "sys" => Row.Cols.ElementAtOrDefault(1) ?? "",
        _ => (Row.PlainTitle.Length > 0 ? Row.PlainTitle : Row.Ev?.S("title") ?? "") + (Count > 1 ? $"   ×{Count}" : ""),
    };

    public static Func<Row, WingetFailure?>? AppFailure { get; set; }
    public static Func<Row, string?>? CveFailure { get; set; }
    public static Func<Row, ItemLocation?>? LocationOf { get; set; }
    public static Func<string, string>? OwnerOf { get; set; }
    public static Func<Row, string>? UseOf { get; set; }

    public string Location => LocationOf?.Invoke(Row)?.Text ?? "";

    public int Count => Row.Group.Count + Row.Related.Count;

    public string SeenBy => Row.SeenBy.Count > 1 ? "seen by " + string.Join(" + ", Row.SeenBy) : "";

    public string Subtitle
    {
        get
        {
            var e = Row.Ev;
            switch (Row.Kind)
            {
                case "excl":
                {
                    var type = Row.Risk.Length > 0 ? $"⚠ Risky: {AllowRisk.Short(Row.Risk)}  ·  {ModelBuilder.ExclType(Row.ExclList, Row.Entry!)}" : ModelBuilder.ExclType(Row.ExclList, Row.Entry!);
                    return string.Join("  ·  ", new[] { AllowHits.GroupOf(Row), type, UseOf?.Invoke(Row) ?? "" }.Where(x => x.Length > 0).Distinct());
                }
                case "vpn": return string.Join("  ·  ", new[] { e?.T("localIp") == true ? $"this PC's tunnel address {e.S("localIp")}" : "", NetIdentity.CleanAdapter(e?.S("adapter") ?? "") is { Length: > 0 } ad ? $"adapter {ad}" : "", "trusted" }.Where(x => x.Length > 0));
                case "builtin": return "Built into the Sysmon configuration";
                case "block": return Row.Entry?.S("note") ?? "";
                case "defender": return "Handled by Microsoft Defender  -  " + (Row.Cols.ElementAtOrDefault(2) ?? "");
                case "fail": return Row.Cols.ElementAtOrDefault(3) ?? "";
                case "ban": return $"{Row.Cols.ElementAtOrDefault(5)}  -  until {Row.Cols.ElementAtOrDefault(2)}  -  {Row.Cols.ElementAtOrDefault(4)}";
                case "banhist": return $"{Row.Cols.ElementAtOrDefault(2)}  -  {Row.Cols.ElementAtOrDefault(4)}";
                case "cve":
                    return CveFailure?.Invoke(Row) is { } why
                        ? $"Last update failed: {why}"
                        : $"Update to {Row.Entry?.S("fixed")} to close {(Row.Entry?.I("holes") > 1 ? "all of them" : "it")}  -  {Row.Entry?.S("summary")}";
                case "hist": return "Updating - the next check confirms it";
                case "app":
                {
                    var line = $"{Row.Entry?.S("version")}  ->  {Row.Entry?.S("latest")}   ({Row.Entry?.S("appId")})";
                    return AppFailure?.Invoke(Row) is { } f ? $"{line}  ·  Last update failed {Ui.When(f.When)}: {f.Outcome.Why}" : line;
                }
                case "hidden": return Clear.LaterWord;
                case "sys": return Row.Cols.ElementAtOrDefault(2) ?? "";
            }
            if (e is null) return "";
            string s;
            if (Ps.Eq(e.S("blade"), "wail2ban")) s = $"{e.S("user")}  ·  {Ip.NetLabel(e.S("ip"))}".Trim(' ', '·');
            else if (Ps.Eq(e.S("blade"), "exposure")) s = $"Port {e.S("port")}  ·  {Clear.Reach(e.S("profiles"))}";
            else if (Ps.Eq(e.S("blade"), "network"))
                s = string.Join("  ·  ", new[] { e.T("destHost") ? e.S("destHost") : e.S("destIp"), e.S("owner"), e.T("process") ? Ps.Leaf(e.S("process")) : "", e.S("list") }.Where(x => x.Length > 0));
            else if (Ps.Eq(e.S("blade"), "clipboard")) s = $"{(e.T("process") ? Ps.Leaf(e.S("process")) : "unknown program")}  ·  {ModelBuilder.Short(e.S("excerpt"), 90)}";
            else s = Story.Of(e)?.Line ?? Chain;
            return string.Join("  ·  ", new[] { s, SeenBy }.Where(x => x.Length > 0));
        }
    }

    public string Chain
    {
        get
        {
            if (Row.Ev is not { } e) return "";
            var chain = ActionBuilder.Lineage(e).Select(x => Ps.Leaf(x.Path)).ToList();
            if (chain.Count > 5) chain = [chain[0], "…", .. chain[^3..]];
            return string.Join("  ›  ", chain);
        }
    }

    public string SpokenName =>
        string.Join(", ", new[] { Verdicts.Danger(Row).Label, Row.Muted && Row.Kind is "event" or "fail" ? Clear.HistoryReason(Row) : "", Title, Subtitle, Ui.When(Time) }
            .Where(x => !string.IsNullOrWhiteSpace(x)));

    public string Verdict => Row.Muted ? "" : Row.Verdict;

    public string Time => Row.Kind is "excl" ? Row.Entry?.S("added") ?? "" : Row.Ev is { } ev && Row.Kind is "event" or "defender" or "fail" ? ModelBuilder.WhenOf(ev) : Row.Time;
    public string Severity => Row.Kind is "cve" or "event" or "defender" or "sys" ? (Row.Ev?.S("severity") is { Length: > 0 } s ? s : Row.Sev) : Row.Sev;
}

public sealed class RowView : Border
{
    private readonly Border _bar = new() { Width = 3, CornerRadius = new CornerRadius(8, 0, 0, 8) };
    private readonly ContentControl _tag = new() { VerticalAlignment = VerticalAlignment.Center };
    private readonly TextBlock _title = new() { FontWeight = FontWeight.SemiBold, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
    private readonly TextBlock _sub = new() { FontSize = 11.5, Foreground = Palette.Text2, TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _path = new() { FontSize = 11, Foreground = Palette.Muted, TextWrapping = TextWrapping.Wrap, IsVisible = false };
    private readonly TextBlock _time = new() { FontSize = 11, Foreground = Palette.Muted, TextWrapping = TextWrapping.NoWrap, HorizontalAlignment = HorizontalAlignment.Right };
    private readonly StackPanel _badges = new() { Orientation = Orientation.Horizontal, Spacing = 4, HorizontalAlignment = HorizontalAlignment.Right };

    protected override Type StyleKeyOverride => typeof(Border);

    private readonly bool _showTag;

    public RowView(bool showTag = true)
    {
        _showTag = showTag;
        Classes.Add("row");
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("3,*,Auto"), MinHeight = 44 };
        grid.Children.Add(_bar);
        var line1 = new DockPanel();
        _tag.Margin = new Thickness(0, 0, 8, 0);
        DockPanel.SetDock(_tag, Dock.Left);
        line1.Children.Add(_tag);
        line1.Children.Add(_title);
        var mid = new StackPanel { Spacing = 2, Margin = new Thickness(10, 6, 8, 6), VerticalAlignment = VerticalAlignment.Center, Children = { line1, _sub, _path } };
        Grid.SetColumn(mid, 1);
        grid.Children.Add(mid);
        var right = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 6, 10, 6), VerticalAlignment = VerticalAlignment.Center, Children = { _badges, _time } };
        _time.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(right, 2);
        grid.Children.Add(right);
        Child = grid;
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (DataContext is not RowItem it) return;
        _title.Text = ModelBuilder.Short(it.Title, 200);
        _sub.Text = ModelBuilder.Short(it.Subtitle, 260);
        _sub.IsVisible = it.Subtitle.Length > 0;
        var lineage = it.Row.Ev is { } ev && it.Row.Kind is "event" or "defender" or "fail" ? ActionBuilder.Lineage(ev) : [];
        ToolTip.SetTip(_sub, lineage.Count > 0
            ? "Who started it:\n" + string.Join("\n", lineage.Select((x, i) => $"{new string(' ', i * 2)}{(i == 0 ? "" : "└ ")}{x.Path}{(x.Pid.Length > 0 ? $"  (PID {x.Pid})" : "")}"))
            : it.Subtitle.Length > 60 ? it.Subtitle : null);
        var where = it.Location;
        _path.Text = where.Length > 0 ? "📁 " + where : "";
        _path.IsVisible = where.Length > 0;
        ToolTip.SetTip(_path, where.Length > 0 ? where : null);
        _time.Text = Ui.When(it.Time);
        var blade = it.Row.Ev?.S("blade");
        _tag.Content = _showTag && blade is { Length: > 0 } && it.Row.Kind is "event" or "fail" or "defender" or "cve" or "sys" ? Ui.ModuleTag(blade) : null;
        _tag.IsVisible = _tag.Content is not null;
        var danger = Verdicts.Danger(it.Row);
        _bar.Background = Palette.ForClear(Clear.Colour(it.Row));
        _badges.Children.Clear();
        if (danger.Label.Length > 0) _badges.Children.Add(Ui.Pill(danger.Label, Palette.PillOf(it.Row)));
        if (it.Row.Muted && it.Row.Kind is "event" or "fail") _badges.Children.Add(Ui.Pill(Clear.HistoryReason(it.Row), Palette.Muted));
        if (it.Row.Kind == "excl" && it.Row.Entry?.T("profile") == true) _badges.Children.Add(Ui.Pill("Trusted app", Palette.Ok));
        if (it.Row.Kind == "excl" && it.Row.Risk.Length > 0) _badges.Children.Add(Ui.Pill("Risky", Palette.Danger));
        if (it.Row.Kind == "vpn") _badges.Children.Add(Ui.Pill("VPN", Palette.Ok));
        if (it.Row.Kind == "cve" && RowItem.CveFailure?.Invoke(it.Row) is not null) _badges.Children.Add(Ui.Pill("Update failed", Palette.Danger));
        if (it.Row.Kind == "ban") _badges.Children.Add(Ui.Pill(it.Row.Entry is not null ? "Permanent" : "Blocked", Palette.Danger));
        if (it.Row.Muted) Classes.Add("muted"); else Classes.Remove("muted");
        _title.FontWeight = it.Row.Muted ? FontWeight.Normal : FontWeight.SemiBold;
        _title.Foreground = it.Row.Muted ? Palette.Text2 : Palette.Text;
        _time.IsVisible = _time.Text?.Length > 0;
    }
}

public sealed class Masonry : Panel
{
    public double ColumnWidth { get; set; } = 540;
    public double Gap { get; set; } = 12;

    private int Columns(double width) => double.IsInfinity(width) || width <= 0 ? 1 : Math.Max(1, (int)((width + Gap) / (ColumnWidth + Gap)));

    private double ColWidth(double width, int cols) => double.IsInfinity(width) || width <= 0 ? ColumnWidth : (width - Gap * (cols - 1)) / cols;

    protected override Size MeasureOverride(Size availableSize)
    {
        var cols = Columns(availableSize.Width);
        var w = ColWidth(availableSize.Width, cols);
        var heights = new double[cols];
        foreach (var c in Children)
        {
            if (!c.IsVisible) continue;
            c.Measure(new Size(w, double.PositiveInfinity));
            var i = Array.IndexOf(heights, heights.Min());
            heights[i] += c.DesiredSize.Height + Gap;
        }
        var width = double.IsInfinity(availableSize.Width) ? w * cols + Gap * (cols - 1) : availableSize.Width;
        return new Size(width, Math.Max(0, heights.Max() - Gap));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        var cols = Columns(finalSize.Width);
        var w = ColWidth(finalSize.Width, cols);
        var heights = new double[cols];
        foreach (var c in Children)
        {
            if (!c.IsVisible) continue;
            var i = Array.IndexOf(heights, heights.Min());
            c.Arrange(new Rect(i * (w + Gap), heights[i], w, c.DesiredSize.Height));
            heights[i] += c.DesiredSize.Height + Gap;
        }
        return finalSize;
    }
}

public sealed class ChoiceChip : RadioButton
{
    protected override Type StyleKeyOverride => typeof(ToggleButton);

    public ChoiceChip(string label)
    {
        Content = label;
        Classes.Add("chip");
        Avalonia.Automation.AutomationProperties.SetName(this, label);
    }

    protected override void OnKeyDown(Avalonia.Input.KeyEventArgs e)
    {
        var step = e.Key switch { Avalonia.Input.Key.Left or Avalonia.Input.Key.Up => -1, Avalonia.Input.Key.Right or Avalonia.Input.Key.Down => 1, _ => 0 };
        if (step != 0 && Parent is Panel p)
        {
            var chips = p.Children.OfType<ChoiceChip>().Where(c => c.IsVisible && c.IsEnabled).ToList();
            var i = chips.IndexOf(this);
            if (i >= 0 && chips.Count > 1)
            {
                var next = chips[(i + step + chips.Count) % chips.Count];
                next.IsChecked = true;
                next.Focus(Avalonia.Input.NavigationMethod.Directional);
                e.Handled = true;
                return;
            }
        }
        base.OnKeyDown(e);
    }
}

public sealed class ChoiceGroup : StackPanel
{
    public ChoiceGroup(params ChoiceChip[] chips)
    {
        Orientation = Orientation.Horizontal;
        Spacing = 6;
        foreach (var c in chips) Children.Add(c);
    }

    protected override Avalonia.Automation.Peers.AutomationPeer OnCreateAutomationPeer() => new Peer(this);

    private sealed class Peer(ChoiceGroup owner) : Avalonia.Automation.Peers.ControlAutomationPeer(owner)
    {
        protected override Avalonia.Automation.Peers.AutomationControlType GetAutomationControlTypeCore() => Avalonia.Automation.Peers.AutomationControlType.Group;
        protected override bool IsControlElementCore() => true;
        protected override bool IsContentElementCore() => true;
    }
}
