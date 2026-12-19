using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Media;
using Edr.Core;
using Edr.Tray.Services;

namespace Edr.Tray.Views;

public static class ActionBar
{
    public static WrapPanel Build(Controller c, IReadOnlyList<TrayAction> acts, IReadOnlyList<Row> rows, Func<ActionKind, string?>? icon = null, bool aiPrimary = false, Action<TrayAction>? after = null)
    {
        var wrap = new WrapPanel();
        async Task Go(TrayAction a)
        {
            wrap.IsEnabled = false;
            try { await c.Run(a, rows); }
            finally { wrap.IsEnabled = true; }
            after?.Invoke(a);
        }
        var (main, more) = ActionBuilder.MainChoices(acts);
        foreach (var a in main)
        {
            var cls = aiPrimary && a.Kind == ActionKind.ExplainForDummies ? "primary" : a.Style.Length > 0 ? a.Style : a.Primary ? "primary" : "";
            var tip = a.Kind switch
            {
                ActionKind.ExplainForDummies => ExplainPrompt.ButtonTip(ExplainPrompt.ProviderOf(c.Prefs.AiProvider).Name),
                ActionKind.VirusTotal => "Opens VirusTotal in your browser for this file (by its SHA256 fingerprint, the file is not uploaded), web address or web site",
                ActionKind.CheckIpReputation => $"Opens AbuseIPDB and VirusTotal for {a.Arg}: abuse reports, network owner (ISP), country and vendor verdicts",
                _ => null,
            };
            var label = Clear.Simple(a);
            var b = Ui.Btn(label, cls + " small", () => Go(a).Observe(), icon: icon?.Invoke(a.Kind), tip: tip ?? (label != a.Label ? $"{a.Label}: {Clear.SimpleTip(a)}" : Clear.SimpleTip(a)));
            AutomationProperties.SetName(b, label != a.Label ? $"{label}: {a.Label}" : label);
            b.IsEnabled = c.CanRun(a);
            b.Margin = new Thickness(0, 0, 6, 6);
            wrap.Children.Add(b);
        }
        if (more.Count > 0)
        {
            var btn = Ui.Btn("More options", "ghost small", () => { }, icon: "", tip: "Other choices: more ways to trust, flag, scan, copy details");
            var menu = new ContextMenu();
            var items = new List<MenuItem>();
            foreach (var a in more)
            {
                var mi = new MenuItem { Header = a.Label, IsEnabled = c.CanRun(a) };
                mi.Click += (_, _) => Go(a).Observe();
                items.Add(mi);
            }
            menu.ItemsSource = items;
            btn.ContextMenu = menu;
            btn.Click += (_, _) => menu.Open(btn);
            btn.Margin = new Thickness(0, 0, 6, 6);
            wrap.Children.Add(btn);
        }
        return wrap;
    }
}
