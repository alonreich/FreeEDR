using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Edr.Core;
using Edr.Tray.Services;

namespace Edr.Tray.Views;

public sealed class IncidentWindow : Window
{
    private readonly Controller _c;
    private readonly Row _row;
    private readonly TabControl _tabs;
    private static IncidentWindow? _current;

    public static IncidentWindow? Current => _current;

    public static readonly string[] TabNames = ["Summary", "Chain of events", "Technical", "Timeline", "Raw data"];

    public void SelectTab(int i) => _tabs.SelectedIndex = i;

    public static void Open(Controller c, Row row, Window? owner)
    {
        if (row.Ev is null) return;
        _current?.Close();
        var w = new IncidentWindow(c, row);
        _current = w;
        w.Closed += (_, _) => { if (ReferenceEquals(_current, w)) _current = null; };
        if (owner is { IsVisible: true }) { w.WindowStartupLocation = WindowStartupLocation.CenterOwner; w.Show(owner); }
        else { w.WindowStartupLocation = WindowStartupLocation.CenterScreen; w.Show(); }
        w.Activate();
    }

    private IncidentWindow(Controller c, Row row)
    {
        _c = c;
        _row = row;
        var e = row.Ev!;
        Title = $"FreeEDR - {(row.PlainTitle.Length > 0 ? row.PlainTitle : e.S("title"))}";
        Width = 920; Height = 700; MinWidth = 720; MinHeight = 520;
        Icon = ShieldIcon.Create(ShieldState.Protected);
        Background = Palette.Bg;
        var tabs = _tabs = new TabControl { Margin = new Thickness(16, 4, 16, 8) };
        Control[] bodies = [Summary(e), Chain(e), Technical(e), Timeline(e), Raw(e)];
        for (var i = 0; i < TabNames.Length; i++) tabs.Items.Add(Tab(TabNames[i], bodies[i]));
        var root = new DockPanel();
        var head = Header(e);
        DockPanel.SetDock(head, Dock.Top);
        root.Children.Add(head);
        var choices = Choices();
        DockPanel.SetDock(choices, Dock.Bottom);
        root.Children.Add(choices);
        root.Children.Add(tabs);
        Content = root;
        KeyDown += (_, k) => { if (k.Key == Avalonia.Input.Key.Escape) Close(); };
    }

    private static TabItem Tab(string header, Control body) => new()
    {
        Header = new TextBlock { Text = header, FontSize = 13, FontWeight = FontWeight.SemiBold },
        Content = new ScrollViewer { Content = body, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled, Padding = new Thickness(0, 10, 8, 0) },
    };

    private Control Header(Rec e)
    {
        var pills = new WrapPanel();
        void Pill(Border p) { p.Margin = new Thickness(0, 0, 6, 4); pills.Children.Add(p); }
        var danger = Verdicts.Danger(_row);
        if (danger.Label.Length > 0) Pill(Ui.Pill(danger.Label, Palette.ForDanger(danger.Level)));
        if (_row.Muted) Pill(Ui.Pill("Ignored", Palette.Muted));
        foreach (var by in _row.SeenBy.DefaultIfEmpty(Catalog.Module(e.S("blade")).Name)) Pill(Ui.Pill(by, Palette.Accent));
        var count = _row.Group.Count + _row.Related.Count;
        var when = Ui.When(ModelBuilder.WhenOf(e)) + (count > 1 ? $"  ·  seen {count} times" : "") +
                   (ModelBuilder.NoticedLate(e) is { Length: > 0 } late ? $"  ·  {late}" : "");
        var title = _row.PlainTitle.Length > 0 ? _row.PlainTitle : e.S("title");
        var body = Ui.Stack(4, pills, Ui.T(title, "h1"), Ui.T(when, "muted"));
        if (_row.VerdictWhy.Length > 0) body.Children.Add(Ui.T(_row.VerdictWhy, "sub"));
        return new Border { Padding = new Thickness(20, 16, 20, 4), Child = body };
    }

    private static Control Block(string icon, string title, string text, IBrush? color = null) =>
        Ui.Card(Ui.Stack(6, Ui.Row(8, Ui.Icon(icon, 15, color ?? Palette.Accent), Ui.T(title, "h3")), Ui.T(text, "sub").Also(t => t.TextWrapping = TextWrapping.Wrap)));

    private Control Summary(Rec e)
    {
        var (what, todo) = Hints.For(e);
        var (now, future) = _c.EnforcedFor(e.S("id")) is { } done ? (done.S("detail"), "") : Plain.Outcome(e);
        var s = new StackPanel { Spacing = 10 };
        s.Children.Add(Block("", "What happened", what.Length > 0 ? what : ModelBuilder.Short(e.S("detail"), 300)));
        if (ActionBuilder.Lineage(e) is { Count: > 0 } lineage)
            s.Children.Add(Ui.Card(Ui.Stack(8, Ui.Row(8, Ui.Icon("\uE8B7", 15, Palette.Accent), Ui.T("Who started it", "h3")),
                DetailView.ChainView(lineage, e, _c.ParentNameOf(e)))));
        else if (new RowItem(_row).Subtitle is { Length: > 0 } who) s.Children.Add(Block("", "Who started it", who));
        s.Children.Add(Block("", "What it tried to do", Plain.Goal(e)));
        s.Children.Add(Block("", "Did it work?", future.Length > 0 ? $"{now}\n{future}" : now, Palette.Warn));
        if (todo.Length > 0) s.Children.Add(Block("", "What to do", todo, Palette.Ok));

        return s;
    }

    private Control Choices()
    {
        var wrap = ActionBar.Build(_c, _c.ActionsFor([_row]), [_row], after: _ => CloseIfHandled().Observe());
        var card = Ui.Card(Ui.Stack(8, Ui.T("YOUR CHOICES", "label"), wrap,
            Ui.T($"\"Help me decide\" sends the whole story of this alert to {ExplainPrompt.ProviderOf(_c.Prefs.AiProvider).Name} (your names and secrets hidden).", "muted").Also(t => t.TextWrapping = TextWrapping.Wrap)));
        card.Margin = new Thickness(16, 0, 16, 12);
        return card;
    }

    private async Task CloseIfHandled()
    {
        var id = _row.Ev?.S("id") ?? "";
        for (var i = 0; i < 4 && IsVisible; i++)
        {
            await Task.Delay(i == 0 ? 300 : 1500);
            await _c.State.RefreshAsync();
            var now = _c.RowOfEvent(id);
            if (now is null || now.Muted != _row.Muted || now.List != _row.List || now.Sec != _row.Sec) { Close(); return; }
        }
    }

    private static IBrush ColorOf(string kind) => kind switch
    {
        "process" => Palette.Accent, "command" => Palette.ModMalware, "network" => Palette.Warn, "file" or "registry" or "target" => Palette.ModSigma,
        "goal" => Palette.Danger, "outcome" => Palette.Ok, "action" => Palette.Warn, _ => Palette.Muted,
    };

    private static string IconOf(string kind) => kind switch
    {
        "process" => "", "command" => "", "network" => "", "file" => "", "registry" => "", "target" => "",
        "goal" => "", "outcome" => "", "action" => "", _ => "",
    };

    private Control Chain(Rec e)
    {
        var nodes = IncidentChain.Build(e, _c.ParentNameOf(e));
        var s = new StackPanel { Spacing = 0, HorizontalAlignment = HorizontalAlignment.Left, MaxWidth = 760 };
        s.Children.Add(Ui.T("Read from top to bottom: each box led to the next one.", "muted").Also(t => t.Margin = new Thickness(0, 0, 0, 10)));
        var did = nodes.FindLastIndex(n => n.Kind == "process");
        for (var i = 0; i < nodes.Count; i++)
        {
            var n = nodes[i];
            var color = i == did ? Palette.Danger : ColorOf(n.Kind);
            var text = Ui.Stack(3, i == did ? Ui.Row(8, Ui.T(n.Title, "h3", null, Palette.Danger), Ui.Pill("did this", Palette.Danger)) : Ui.T(n.Title, "h3"));
            if (n.Detail.Length > 0) text.Children.Add(new SelectableTextBlock { Text = n.Detail, FontSize = 12, TextWrapping = TextWrapping.Wrap, Foreground = Palette.Text2 });
            if (n.Note.Length > 0) text.Children.Add(new SelectableTextBlock { Text = n.Note, FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Foreground = Palette.Muted });
            var icon = new Border { Width = 34, Height = 34, CornerRadius = new CornerRadius(17), Background = Palette.Tint(color, 0x30), VerticalAlignment = VerticalAlignment.Top, Child = Ui.Icon(IconOf(n.Kind), 15, color).Also(x => x.HorizontalAlignment = HorizontalAlignment.Center) };
            var row = new DockPanel();
            DockPanel.SetDock(icon, Dock.Left);
            row.Children.Add(icon);
            text.Margin = new Thickness(12, 0, 0, 0);
            row.Children.Add(text);
            s.Children.Add(new Border { BorderBrush = Palette.Tint(color, 0x90), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(12, 10), Background = Palette.Surface, Child = row });
            if (i < nodes.Count - 1)
                s.Children.Add(new TextBlock { Text = "", FontFamily = new FontFamily(Ui.IconFont), FontSize = 16, Foreground = Palette.Muted, Margin = new Thickness(14, 4, 0, 4) });
        }
        return s;
    }

    private Control Technical(Rec e)
    {
        var s = new StackPanel { Spacing = 10 };
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("150,*") };
        var i = 0;
        void Add(string k, string v)
        {
            if (string.IsNullOrWhiteSpace(v)) return;
            g.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            var kt = Ui.T(k, "label"); kt.Margin = new Thickness(0, 3, 8, 3);
            var vt = new SelectableTextBlock { Text = ModelBuilder.Short(v, 4000), FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2), Foreground = Palette.Text };
            Grid.SetRow(kt, i); Grid.SetRow(vt, i); Grid.SetColumn(vt, 1);
            g.Children.Add(kt); g.Children.Add(vt);
            i++;
        }
        Add("Rule / title", e.S("title"));
        if (e.T("rule") && e.S("rule") != e.S("title")) Add("Rule", e.S("rule"));
        Add("Severity", e.S("severity"));
        Add("Module", Catalog.BladeNames.GetValueOrDefault(e.S("blade"), e.S("blade")));
        foreach (var (k, v) in e.Obj.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            if (k is "title" or "rule" or "severity" or "blade" or "id") continue;
            Add(k, v is System.Text.Json.Nodes.JsonArray a ? string.Join("  ›  ", a.Select(Ps.Str)) : Ps.Str(v));
        }
        var cmd = Ps.Eq(e.S("blade"), "sigma") ? SigmaProcess.Of(e).CmdLine : e.S("detail");
        if (IncidentChain.Decode(cmd) is { Length: > 0 } dec) Add("Decoded command", dec);
        s.Children.Add(Ui.Card(g));
        if (_row.Related.Count > 0)
        {
            var rel = Ui.Stack(4, Ui.T($"ALSO SEEN BY ANOTHER PART ({_row.Related.Count})", "label"));
            foreach (var r in _row.Related.Take(20)) rel.Children.Add(Ui.T($"{Ui.When(r.S("time"))}  ·  {Catalog.Module(r.S("blade")).Name}  ·  {r.S("title")}", "sub"));
            s.Children.Add(Ui.Card(rel));
        }
        return s;
    }

    private Control Timeline(Rec e)
    {
        var s = new StackPanel { Spacing = 4 };
        var at = Ps.ToDate(e.T("eventTime") ? e.S("eventTime")[..Math.Min(19, e.S("eventTime").Length)] : e.S("time")) ?? Ps.ToDate(e.S("time"));
        if (at is not { } t) { s.Children.Add(Ui.T("This item has no time stamp.", "muted")); return s; }
        s.Children.Add(Ui.T($"Everything FreeEDR recorded from 10 minutes before to 10 minutes after {t:HH:mm:ss}.", "muted"));
        var near = _c.State.Inputs.Events.Where(x => Ps.ToDate(x.S("time")) is { } xt && Math.Abs((xt - t).TotalMinutes) <= 10).OrderBy(x => x.S("time"), Ps.Order).Take(200).ToList();
        if (near.Count == 0) s.Children.Add(Ui.T("Nothing else was recorded around that time.", "sub"));
        foreach (var x in near)
        {
            var self = x.S("id") == e.S("id");
            var lead = Ui.Row(8, Ui.T(Ps.ToDate(x.S("time"))?.ToString("HH:mm:ss") ?? x.S("time"), "muted"), Ui.ModuleTag(x.S("blade")));
            lead.VerticalAlignment = VerticalAlignment.Top;
            lead.Margin = new Thickness(0, 0, 8, 0);
            var what = Ui.T(Plain.Title(x) + (x.T("process") ? "   ·   " + Ps.Leaf(x.S("process")) : ""), self ? "h3" : "sub");
            what.TextWrapping = TextWrapping.Wrap;
            var line = new DockPanel();
            DockPanel.SetDock(lead, Dock.Left);
            line.Children.Add(lead);
            line.Children.Add(what);
            s.Children.Add(new Border { Padding = new Thickness(6, 3), CornerRadius = new CornerRadius(6), Background = self ? Palette.Tint(Palette.Accent, 0x30) : null, Child = line });
        }
        return s;
    }

    private static Control Raw(Rec e) =>
        new SelectableTextBlock { Text = JsonFile.ToText(e.Obj, true), FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11.5, TextWrapping = TextWrapping.Wrap, Foreground = Palette.Text };
}
