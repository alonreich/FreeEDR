using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Edr.Core;
using Edr.Tray.Services;

namespace Edr.Tray.Views;

public sealed class DetailView : Border
{
    private readonly Controller _c;
    private readonly ScrollViewer _scroll = new() { HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled };
    private IReadOnlyList<Row> _rows = [];
    private string _shownKey = "";
    private string _shownFp = "";
    private bool _techOpen;

    protected override Type StyleKeyOverride => typeof(Border);

    public DetailView(Controller c)
    {
        _c = c;
        Classes.Add("card");
        Padding = new Thickness(0);
        Child = _scroll;
        _scroll.Content = EmptyView();
        _shownKey = "";
    }

    private void ShowEmpty()
    {
        if (_shownKey == "") return;
        _shownKey = "";
        _shownFp = "";
        _scroll.Content = EmptyView();
    }

    private static StackPanel EmptyView() => new()
    {
        Margin = new Thickness(28), VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center, Spacing = 10,
        Children = { Ui.Icon("", 40, Palette.Line).Also(i => i.HorizontalAlignment = HorizontalAlignment.Center), Ui.T("Select an item to see what it means and what you can do.", "muted").Also(t => t.TextAlignment = TextAlignment.Center) },
    };

    public void Show(IReadOnlyList<Row> rows)
    {
        _rows = rows;
        if (rows.Count == 0) { ShowEmpty(); return; }
        var r = rows[0];
        var e = r.Ev;
        var item = new RowItem(r);
        var root = new StackPanel { Spacing = 12, Margin = new Thickness(16, 14) };

        var pills = new WrapPanel();
        var sev = item.Severity;
        var danger = Verdicts.Danger(r);
        var plain = rows.Count == 1 ? Plain(r) : null;
        if (plain is null)
        {
            if (danger.Label.Length > 0) pills.Children.Add(Ui.Pill(danger.Label, Palette.ForDanger(danger.Level)).Also(p => p.Margin = new Thickness(0, 0, 6, 4)));
            else if (sev.Length > 0 && !r.Muted && r.Kind is not ("event" or "fail")) pills.Children.Add(Ui.Pill(sev, Palette.ForSeverity(sev)).Also(p => p.Margin = new Thickness(0, 0, 6, 4)));
            if (r.Muted && r.Kind is "event" or "fail") pills.Children.Add(Ui.Pill("Ignored", Palette.Muted).Also(p => p.Margin = new Thickness(0, 0, 6, 4)));
        }
        var title = rows.Count > 1 ? $"{rows.Count} items selected" : r.PlainTitle.Length > 0 ? r.PlainTitle : item.Title;
        if (plain is not null) root.Children.Add(plain);
        var header = Ui.Stack(4, pills, Ui.T(title, "h2"),
            Ui.T(rows.Count > 1 ? "Actions apply to every selected item." : Ui.When(item.Time) + (item.Count > 1 ? $"  ·  seen {item.Count} times" : ""), "muted"));
        if (rows.Count == 1 && e is not null && ModelBuilder.NoticedLate(e) is { Length: > 0 } late) header.Children.Add(Ui.T(late, "muted").Also(t => t.TextWrapping = TextWrapping.Wrap));
        if (plain is null && rows.Count == 1 && r.VerdictWhy.Length > 0 && !r.Muted) header.Children.Add(Ui.T(r.VerdictWhy, "sub"));
        if (rows.Count == 1 && e is not null && _c.EnforcedFor(e.S("id")) is { } enforced)
            header.Children.Add(Ui.Row(6, Ui.Pill("Stopped by Enforce", Palette.Danger), Ui.T(enforced.S("detail"), "muted").Also(t => t.TextWrapping = TextWrapping.Wrap)));
        if (e is not null)
        {
            var tags = Ui.Row(6, Ui.T("Caught by", "muted"), Ui.ModuleTag(e.S("blade")));
            foreach (var rel in r.Related.Select(x => x.S("blade")).Distinct()) tags.Children.Add(Ui.ModuleTag(rel));
            header.Children.Add(tags.Also(x => x.Margin = new Thickness(0, 2, 0, 0)));
        }
        root.Children.Add(header);
        if (rows.Count == 1 && e is not null && Story.Of(e) is { } story)
            root.Children.Add(Section("\uE946", "What happened", StoryView(story)));
        if (rows.Count == 1 && e is not null && r.Kind is "event" or "defender" or "fail" && ActionBuilder.Lineage(e) is { Count: > 0 } lineage)
            root.Children.Add(Section("\uE8B7", "Who started it", ChainView(lineage, e, _c.ParentNameOf(e))));

        if (rows.Count == 1 && e is not null && r.Kind == "event" && _c.Insights.ShouldSuggest(e))
        {
            var allow = Ui.Btn("Trust", "primary small", () => _c.Run(new TrayAction(ActionKind.Allow, "Trust"), _rows).Observe());
            var dismiss = Ui.Btn("Don't suggest again", "ghost small", () => { _c.Insights.Dismiss(e); Show(_rows); });
            root.Children.Add(new Border
            {
                Classes = { "banner" }, Background = Palette.Tint(Palette.Accent, 0x22), BorderBrush = Palette.Tint(Palette.Accent, 0x70),
                Child = Ui.Stack(10, Ui.Row(10, Ui.Icon("", 18, Palette.Accent), Ui.T($"You ignored this {_c.Insights.ReviewCount(e)} times.", "h3")),
                    Ui.T("Normal on this PC? Trust it so it stops coming back.", "sub"), Ui.Row(8, allow, dismiss)),
            });
        }

        if (rows.Count == 1 && r.Kind == "excl" && r.Risk.Length > 0)
            root.Children.Add(new Border
            {
                Classes = { "banner" }, Background = Palette.Tint(Palette.Danger, 0x1E), BorderBrush = Palette.Tint(Palette.Danger, 0x70),
                Child = Ui.Stack(8, Ui.T("This trust is risky", "h3", null, Palette.Danger), Ui.T(r.Risk, "sub").Also(t => t.TextWrapping = TextWrapping.Wrap),
                    Ui.T("Safer: untrust it, then choose \"Trust this chain\" next time.", "muted").Also(t => t.TextWrapping = TextWrapping.Wrap),
                    Ui.Btn("Untrust", "danger small", () => _c.Run(new TrayAction(ActionKind.RemoveAllow, ""), _rows).Observe())),
            });

        var wrap = ActionBar.Build(_c, _c.ActionsFor(rows), _rows, IconFor);
        root.Children.Add(wrap);
        if (rows.Count == 1 && e is not null && r.Kind is "event" or "fail" or "defender" or "sys")
            root.Children.Add(Ui.Btn("Full incident", "small", () => _c.IncidentRequested?.Invoke(r), icon: "")
                .Also(b => { b.HorizontalAlignment = HorizontalAlignment.Left; b.Margin = new Thickness(0, -6, 0, 0); }));


        if (rows.Count == 1 && e is not null)
        {
            var (what, todo) = Hints.For(e);
            if (what.Length > 0) root.Children.Add(Section("", "What happened", Ui.T(what, "sub")));
            if (todo.Length > 0) root.Children.Add(Section("", "What to do", Ui.T(todo, "sub")));
        }

        var facts = Facts(r);
        var key = facts.Where(f => !f.Technical).ToList();
        var tech = facts.Where(f => f.Technical).ToList();
        if (key.Count > 0) root.Children.Add(Section("\uE946", "Details", FactGrid(key)));
        if (tech.Count > 0)
        {
            var exp = new Expander
            {
                Header = Ui.T("TECHNICAL DETAILS", "label"), IsExpanded = _techOpen, HorizontalAlignment = HorizontalAlignment.Stretch,
                Padding = new Thickness(10, 6), Content = FactGrid(tech),
            };
            exp.PropertyChanged += (_, ev) => { if (ev.Property == Expander.IsExpandedProperty) _techOpen = exp.IsExpanded; };
            root.Children.Add(exp);
        }
        var selKey = string.Join("\n", rows.Select(x => x.Key));
        var fp = Ui.Fingerprint(root);
        if (selKey == _shownKey && fp == _shownFp) return;
        var sameSelection = selKey == _shownKey;
        var offset = _scroll.Offset;
        _shownKey = selKey;
        _shownFp = fp;
        _scroll.Content = root;
        if (sameSelection) Dispatcher.UIThread.Post(() => _scroll.Offset = offset, DispatcherPriority.Background);
    }

    private static Control? Plain(Row r)
    {
        if (r.Kind is not ("event" or "fail" or "defender")) return null;
        var danger = Verdicts.Danger(r);
        var (glyph, label, color) = r.Muted ? ("\u2714", "Ignored", (IBrush)Palette.Muted)
            : danger.Level == Verdicts.Act ? ("\u26D4", danger.Label, Palette.Danger)
            : danger.Level == Verdicts.Check ? ("\u26A0", danger.Label, Palette.Warn)
            : ("\u2139", danger.Label.Length > 0 ? danger.Label : "FYI", Palette.Info);
        var why = r.VerdictWhy.Length > 0 && !r.Muted ? r.VerdictWhy : r.Muted ? "It comes back if it happens again." : "";
        var body = Ui.Stack(2, Ui.Row(8, Ui.T(glyph, "", 16, color), Ui.T(label, "h3", null, color)));
        if (why.Length > 0) body.Children.Add(Ui.T(why, "muted").Also(t => t.TextWrapping = TextWrapping.Wrap));
        return new Border { Classes = { "banner" }, Background = Palette.Tint(color, 0x1C), BorderBrush = Palette.Tint(color, 0x60), Padding = new Thickness(12, 8), Child = body };
    }

    public static Control ChainView(IReadOnlyList<(string Path, string Pid)> lineage, Rec? e = null, string parentGuess = "")
    {
        var list = Ui.Stack(0);
        if (e is not null && ActionBuilder.ParentOf(e).Length == 0 && e.S("parentPid").Length > 0)
        {
            var known = parentGuess.Length > 0;
            list.Children.Add(new Border
            {
                BorderBrush = Palette.Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), Padding = new Thickness(10, 6),
                Child = Ui.Stack(1,
                    Ui.Row(8, Ui.T(known ? Ps.Leaf(parentGuess) : $"Process {e.S("parentPid")}", "", 13, Palette.Text, FontWeight.SemiBold),
                        Ui.T($"PID {e.S("parentPid")}", "muted").Also(t => t.VerticalAlignment = VerticalAlignment.Center)),
                    new SelectableTextBlock
                    {
                        Text = known ? parentGuess + "  (already closed; name taken from an earlier alert)" : "Already closed: Windows did not record its name, and FreeEDR was not running to see it.",
                        FontSize = 11, Foreground = Palette.Muted, TextWrapping = TextWrapping.Wrap,
                    }),
            });
            list.Children.Add(Ui.T("\u2193 started", "muted").Also(t => t.Margin = new Thickness(14, 2, 0, 2)));
        }
        for (var i = 0; i < lineage.Count; i++)
        {
            var (path, pid) = lineage[i];
            var last = i == lineage.Count - 1;
            var name = Ui.Row(8, Ui.T(Ps.Leaf(path), "", 13, last ? Palette.Danger : Palette.Text, FontWeight.SemiBold));
            if (pid.Length > 0) name.Children.Add(Ui.T($"PID {pid}", "muted").Also(t => t.VerticalAlignment = VerticalAlignment.Center));
            if (last) name.Children.Add(Ui.Pill("did this", Palette.Danger));
            var full = new SelectableTextBlock { Text = path, FontSize = 11, Foreground = Palette.Muted, TextWrapping = TextWrapping.Wrap };
            list.Children.Add(new Border
            {
                BorderBrush = last ? Palette.Danger : Palette.Line, BorderThickness = new Thickness(last ? 2 : 1), CornerRadius = new CornerRadius(8), Padding = new Thickness(10, 6),
                Background = last ? Palette.Tint(Palette.Danger, 0x18) : null, Child = Ui.Stack(1, name, full),
            });
            if (!last) list.Children.Add(Ui.T("\u2193 started", "muted").Also(t => t.Margin = new Thickness(14, 2, 0, 2)));
        }
        if (e is not null && IncidentChain.Build(e).FirstOrDefault(n => n.Kind is "file" or "registry" or "network" or "target") is { } touched)
        {
            list.Children.Add(Ui.T("\u2193 touched", "muted").Also(t => t.Margin = new Thickness(14, 2, 0, 2)));
            list.Children.Add(new Border
            {
                BorderBrush = Palette.Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), Padding = new Thickness(10, 6),
                Child = Ui.Stack(1, Ui.T(touched.Title, "", 12.5, Palette.Text, FontWeight.SemiBold),
                    new SelectableTextBlock { Text = touched.Detail, FontSize = 11, Foreground = Palette.Muted, TextWrapping = TextWrapping.Wrap }),
            });
        }
        return list;
    }

    public static Control StoryView(Story story)
    {
        Control Line(string key, string value) => Ui.Stack(1, Ui.T(key, "muted"),
            new SelectableTextBlock { Text = value, FontSize = 12.5, Foreground = Palette.Text, TextWrapping = TextWrapping.Wrap });
        var s = Ui.Stack(6, Line("Program", story.Actor), Line("Did", story.Action));
        if (story.Target.Length > 0) s.Children.Add(Line("On", story.Target));
        return s;
    }

    private static Control Section(string icon, string title, Control body) =>
        Ui.Stack(6, Ui.Row(6, Ui.Icon(icon, 12, Palette.Muted), Ui.T(title.ToUpperInvariant(), "label")), body);

    private static Grid FactGrid(List<(string Key, string Value, bool Technical)> facts)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("130,*") };
        var i = 0;
        foreach (var (k, v, _) in facts)
        {
            g.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            Control kt = Ui.T(k, "label");
            if (Glossary.ForFact(k) is { } meaning) kt = Ui.Row(2, kt, Ui.InfoTip(k, meaning));
            kt.Margin = new Thickness(0, 3, 8, 3);
            var vt = new SelectableTextBlock { Text = v, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 2), Foreground = Palette.Text };
            Grid.SetRow(kt, i); Grid.SetRow(vt, i); Grid.SetColumn(vt, 1);
            g.Children.Add(kt); g.Children.Add(vt);
            i++;
        }
        return g;
    }

    private static string? IconFor(ActionKind k) => k switch
    {
        ActionKind.ItWasMe => "", ActionKind.Flag => "", ActionKind.BanIp => "", ActionKind.Allow or ActionKind.AllowRule or ActionKind.AllowParent or ActionKind.AllowSigner or ActionKind.AllowSubnet or ActionKind.AllowParentEverywhere or ActionKind.MoveToAllowed => "",
        ActionKind.TrustApp => "", ActionKind.MarkReviewed => "", ActionKind.MarkUnreviewed => "", ActionKind.ScanWithDefender => "",
        ActionKind.VirusTotal => "", ActionKind.CheckIpReputation => "", ActionKind.OpenLocation => "", ActionKind.UpdateCve or ActionKind.UpdateApp or ActionKind.UpdateAllApps or ActionKind.UpdateAgain or ActionKind.UpdateTool => "",
        ActionKind.ReadAdvisory or ActionKind.OpenUrl or ActionKind.OpenWindowsSecurity => "", ActionKind.RemoveAllow or ActionKind.BackToDetected => "",
        ActionKind.IgnoreCve or ActionKind.HideApp => "", ActionKind.ShowApp => "", ActionKind.AllowInDefender => "", ActionKind.ExplainForDummies => "\uE897", ActionKind.TrustFolder => "\uE8B7", _ => null,
    };

    private static List<(string Key, string Value, bool Technical)> Facts(Row r)
    {
        var l = new List<(string, string, bool)>();
        void Add(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) l.Add((k, v, false)); }
        void Tech(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) l.Add((k, v, true)); }
        var e = r.Ev;
        switch (r.Kind)
        {
            case "excl":
                Add("Trust", r.Note); Add("Type", ModelBuilder.ExclType(r.ExclList, r.Entry!)); Add("Added", r.Entry!.S("added"));
                Add("Matches", r.Group.Count > 0 ? $"{r.Group.Count} alert(s)" : null);
                return l;
            case "block":
                Add("Note", r.Entry!.S("note")); Add("Program", r.Entry.S("image")); Add("Address", r.Entry.S("ip")); Add("Rule", r.Entry.S("title")); Add("Added", r.Entry.S("added"));
                return l;
            case "cve" or "hist":
            {
                var v = r.Entry!;
                Add("Package", $"{v.S("package")} {v.S("version")}"); Add("Update to", v.S("fixed")); Add("Worst severity", v.S("severity"));
                if (v.I("holes") > 1) Add("Known problems", $"{v.I("holes")}: {string.Join(", ", v.Strings("allIds").Take(12))}{(v.Strings("allIds").Count > 12 ? ", ..." : "")}");
                else Add("Vulnerability", v.S("cve"));
                Add("Score", v.S("score")); Add("Summary", v.S("summary"));
                var cl = RowItem.LocationOf?.Invoke(r);
                Add("Python program", cl?.Program is { Length: > 0 } py ? py : v.S("python"));
                Add("Package folder", cl?.Folder);
                Add("Running now", cl is { Pids.Count: > 0 } ? $"PID {string.Join(", ", cl.Pids)}" : null);
                Add("Found in file", v.S("path"));
                if (RowItem.CveFailure?.Invoke(r) is { } failed) Add("Last update", $"failed: {failed}");
                if (v.T("fixPackage") && !Ps.Eq(v.S("fixPackage"), v.S("package"))) Add("Fix by updating", v.S("fixPackage"));
                return l;
            }
            case "app" or "hidden":
            {
                Add("App", r.Kind == "app" ? r.Entry?.S("process") : r.EntryId); Add("Installed", r.Entry?.S("version")); Add("Available", r.Entry?.S("latest")); Add("winget id", r.Entry?.S("appId"));
                var al = RowItem.LocationOf?.Invoke(r);
                Add("Program", al?.Program);
                Add("Folder", al?.Folder);
                Add("Running now", al is { Pids.Count: > 0 } ? $"PID {string.Join(", ", al.Pids)}" : al is null ? null : "not running");
                Add("Where", al is null ? "Looking it up..." : null);
                return l;
            }
            case "vpn":
                Add("Gateway", r.Ev?.S("destIp")); Add("Owner", r.Ev?.S("owner")); Add("VPN", r.Ev?.S("vpnKind")); Add("Tunnel address", r.Ev?.S("localIp"));
                Add("Adapter", NetIdentity.CleanAdapter(r.Ev?.S("adapter") ?? "")); Add("Last seen", r.Ev?.S("time"));
                Add("Trusted", "Yes: your VPN gateway (on no threat list).");
                return l;
            case "ban" or "banhist":
                Add("Address", r.Cols.ElementAtOrDefault(1)); Add("Network", r.Cols.ElementAtOrDefault(4)); Add("Blocked until", r.Cols.ElementAtOrDefault(2));
                Add("Strikes", r.Cols.ElementAtOrDefault(3)); Add("How", r.Cols.ElementAtOrDefault(5));
                return l;
        }
        if (e is null) return l;
        var sigma = Ps.Eq(e.S("blade"), "sigma");
        var prog = sigma ? SigmaProcess.Of(e).Image : e.S("process");
        Add("Program", prog.Length > 0 ? Ps.Leaf(prog) : null);
        Add("Started by", ActionBuilder.ParentOf(e) is { Length: > 0 } par ? Ps.Leaf(par) : null);
        Add("Address", e.S("ip"));
        if (e.T("destIp"))
        {
            Add("Connected to", $"{e.S("destIp")}{(e.T("destPort") ? ":" + e.S("destPort") : "")}{(e.T("destHost") && e.S("destHost") != "-" ? $" ({e.S("destHost")})" : "")}");
            Add("Owner", e.S("owner").Length > 0 ? e.S("owner") : RowItem.OwnerOf?.Invoke(e.S("destIp")) is { Length: > 0 } o ? o : Lookups.IsPublicIp(e.S("destIp")) ? "Looking it up (internet registry)..." : "Private or local address");
        }
        if (e.T("ip")) Add("Network", Ip.NetLabel(e.S("ip")));
        Add("User", e.S("user"));
        Add("Threat", e.S("threat"));
        Tech("Program path", prog);
        Tech("Parent path", ActionBuilder.ParentOf(e));
        var anc = e.Strings("ancestors");
        if (anc.Count > 0) Tech("And above", string.Join("  ›  ", anc));
        Tech(Ps.Eq(e.S("blade"), "realtime") ? "Command / detail" : "Detail", ModelBuilder.Short(e.S("detail"), 1200));
        Tech("SHA256", e.S("sha256"));
        Tech("Rule name", e.T("rule") ? e.S("rule") : e.S("title"));
        Tech("MITRE ATT&CK", Attack.Of(e)?.Text);
        Tech("Event time", e.S("eventTime"));
        Tech("Sigma rule ID", e.S("ruleId"));
        return l;
    }
}
