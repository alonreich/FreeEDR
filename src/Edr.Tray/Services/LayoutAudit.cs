using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.VisualTree;

namespace Edr.Tray.Services;

public static class LayoutAudit
{
    public const double Slack = 1.5;
    public const string FileName = "layout-problems.txt";

    public static void ExpandAll(Visual root)
    {
        for (var pass = 0; pass < 3; pass++)
            foreach (var ex in root.GetVisualDescendants().OfType<Expander>().Where(x => !x.IsExpanded && x.IsEffectivelyVisible).ToList())
                ex.IsExpanded = true;
    }

    public static List<string> Check(Visual root, string where)
    {
        var problems = new List<string>();
        foreach (var tb in root.GetVisualDescendants().OfType<TextBlock>())
        {
            if (!tb.IsEffectivelyVisible || string.IsNullOrWhiteSpace(tb.Text) || tb.Bounds.Width <= 0 || tb.Bounds.Height <= 0) continue;
            if (tb.GetVisualAncestors().Any(a => a is ScrollViewer { HorizontalScrollBarVisibility: not Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled } sv && sv.Extent.Width > sv.Viewport.Width + Slack)) continue;
            var text = Show(tb.Text);
            var layout = tb.TextLayout;
            if (layout.TextLines.Any(l => l.HasCollapsed)) { problems.Add($"{where}: cut off: \"{text}\""); continue; }
            var inner = tb.Bounds.Width - tb.Padding.Left - tb.Padding.Right;
            if (layout.Width > inner + Slack) { problems.Add($"{where}: runs past its own box ({layout.Width:0} > {inner:0} px): \"{text}\""); continue; }
            var innerH = tb.Bounds.Height - tb.Padding.Top - tb.Padding.Bottom;
            if (layout.Height > innerH + Slack) { problems.Add($"{where}: cut off at the bottom ({layout.Height:0} > {innerH:0} px): \"{text}\""); continue; }
            foreach (var anc in tb.GetVisualAncestors())
            {
                if (anc is ScrollViewer or ScrollContentPresenter) break;
                if (!IsFrame(anc) || anc is not Visual frame || frame.Bounds.Width <= 0) continue;
                if (tb.TranslatePoint(new Point(0, 0), frame) is not { } p) continue;
                var right = p.X + Math.Min(tb.Bounds.Width, layout.Width + tb.Padding.Left + tb.Padding.Right);
                if (p.X < -Slack || right > frame.Bounds.Width + Slack || p.Y < -Slack || p.Y + tb.Bounds.Height > frame.Bounds.Height + Slack)
                {
                    problems.Add($"{where}: sticks out of its frame ({anc.GetType().Name}): \"{text}\"");
                    break;
                }
            }
        }
        return problems;
    }

    private static bool IsFrame(Visual v) => v switch
    {
        TopLevel => true,
        Border b => b.Background is not null || b.BorderBrush is not null && b.BorderThickness != default,
        ContentPresenter cp => cp.Background is not null || cp.BorderBrush is not null && cp.BorderThickness != default,
        _ => false,
    };

    private static string Show(string? s)
    {
        var t = (s ?? "").ReplaceLineEndings(" ");
        return t.Length > 80 ? t[..80] + " [+" + (t.Length - 80) + " chars]" : t;
    }
}
