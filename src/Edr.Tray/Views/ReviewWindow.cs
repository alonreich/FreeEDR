using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Edr.Core;
using Edr.Tray.Services;

namespace Edr.Tray.Views;

public sealed class ReviewWindow : Window
{
    private static ReviewWindow? _current;
    private readonly Controller _c;
    private readonly HashSet<string> _done = [];
    private readonly ContentControl _host = new();
    private bool _busy;

    public static void Open(Controller c, Window? owner)
    {
        _current?.Close();
        var w = new ReviewWindow(c);
        _current = w;
        w.Closed += (_, _) => { if (ReferenceEquals(_current, w)) _current = null; };
        if (owner is { IsVisible: true }) { w.WindowStartupLocation = WindowStartupLocation.CenterOwner; w.Show(owner); }
        else { w.WindowStartupLocation = WindowStartupLocation.CenterScreen; w.Show(); }
        w.Activate();
    }

    private ReviewWindow(Controller c)
    {
        _c = c;
        Title = "FreeEDR - Review";
        Width = 640; Height = 460; MinWidth = 520; MinHeight = 380;
        Icon = ShieldIcon.Create(ShieldState.Protected);
        Background = Palette.Bg;
        Content = new ScrollViewer { Content = _host, Padding = new Thickness(24, 20) };
        Step();
    }

    public static List<Row> Queue(TrayModel? m, IReadOnlySet<string> done) =>
        m is null ? [] : HomePage.CardsToShow(m.NeedsYou).Where(r => !done.Contains(r.Key)).ToList();

    private void Step()
    {
        var left = Queue(_c.State.Model, _done);
        if (left.Count == 0) { AllClear(); return; }
        var r = left[0];
        var at = _done.Count + 1;
        var total = _done.Count + left.Count;
        var count = Ui.T($"{at} of {total}", "muted");
        var title = Ui.T(new RowItem(r).Title, "h2").Also(t => t.TextWrapping = TextWrapping.Wrap);
        var main = ActionBuilder.MainChoices(_c.ActionsFor([r])).Main;
        var buttons = new WrapPanel();
        foreach (var a in main)
        {
            var label = Clear.Simple(a);
            var cls = a.Style.Length > 0 ? a.Style : a.Primary ? "primary" : "";
            var b = Ui.Btn(label, cls, () => Do(a, r).Observe(), tip: label != a.Label ? $"{a.Label}: {Clear.SimpleTip(a)}" : Clear.SimpleTip(a));
            b.IsEnabled = _c.CanRun(a) && !_busy;
            b.MinHeight = 40;
            b.Padding = new Thickness(18, 8);
            b.Margin = new Thickness(0, 0, 10, 10);
            AutomationProperties.SetName(b, $"{label}: {new RowItem(r).Title}");
            buttons.Children.Add(b);
        }
        var skip = Ui.Btn("Skip", "ghost", () => { _done.Add(r.Key); Step(); });
        var details = Ui.Btn("Full details", "ghost", () => _c.IncidentRequested?.Invoke(r));
        details.IsVisible = r.Ev is not null;
        var body = Ui.Stack(14, count, title, Ui.ThreeLines(r, big: true));
        if (Clear.RepeatHint(r, r.Ev is { } ev && _c.Insights.ShouldSuggest(ev)) is { } hint) body.Children.Add(Ui.T(hint, "sub").Also(t => t.TextWrapping = TextWrapping.Wrap));
        body.Children.Add(buttons);
        body.Children.Add(Ui.Row(8, skip, details));
        _host.Content = body;
    }

    private async Task Do(TrayAction a, Row r)
    {
        if (_busy) return;
        _busy = true;
        try { await _c.Run(a, [r]); }
        finally { _busy = false; }
        _done.Add(r.Key);
        Step();
    }

    private void AllClear()
    {
        var icon = Ui.T("\u2714", "", 48, Palette.Ok);
        icon.HorizontalAlignment = HorizontalAlignment.Center;
        var head = Ui.T("All clear", "h1", null, Palette.Ok);
        head.HorizontalAlignment = HorizontalAlignment.Center;
        var sub = Ui.T(_done.Count == 0 ? "Nothing needs you right now." : $"You went through {Ui.Plural(_done.Count, "item")}. FreeEDR keeps watching.", "sub");
        sub.HorizontalAlignment = HorizontalAlignment.Center;
        var close = Ui.Btn("Close", "primary", Close);
        close.HorizontalAlignment = HorizontalAlignment.Center;
        _host.Content = Ui.Stack(12, icon, head, sub, close).Also(s => { s.VerticalAlignment = VerticalAlignment.Center; s.Margin = new Thickness(0, 60, 0, 0); });
    }
}
