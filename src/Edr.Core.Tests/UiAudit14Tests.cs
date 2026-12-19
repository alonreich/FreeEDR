using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit14Tests
{
    private static Rec R(string json) => Rec.Parse(json)!;

    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static string? AllSigned(string path) => Path.IsPathRooted(path) ? "Microsoft Corporation" : null;

    private static Rec Ev(string rule, string sev, string process, string parent, string detail = "") =>
        new(new JsonObject { ["id"] = "e1", ["blade"] = "realtime", ["rule"] = rule, ["title"] = rule, ["severity"] = sev, ["process"] = process, ["parent"] = parent, ["detail"] = detail });

    private static Row RowOf(Rec e, string verdict, bool pinned = false, bool laterBefore = false) =>
        new() { Kind = "event", Sec = "edr", Cols = [], Ev = e, Group = [e], Verdict = verdict, Pinned = pinned, LaterBefore = laterBefore };

    [Fact]
    public void A_signed_office_or_explorer_parent_does_not_hide_a_shell_attack()
    {
        var office = Ev("Office app started a shell", "High", @"C:\Windows\System32\cmd.exe", @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE");
        var (verdict, _) = Verdicts.Of(office, 1, false, AllSigned);
        Assert.Equal(Verdicts.NeedsYou, verdict);
        var row = RowOf(office, verdict);
        Assert.Equal(Verdicts.Act, Verdicts.Danger(row).Level);
        Assert.Equal(Clear.Dangerous, Clear.ThreeLines(row).Danger);
        Assert.True(Clear.Pops(office, row, "important"));

        var runBox = Ev("PowerShell download or in-memory execution", "High", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", @"C:\Windows\explorer.exe");
        Assert.Equal(Verdicts.NeedsYou, Verdicts.Of(runBox, 1, false, AllSigned).Verdict);
        var fromBrowser = Ev("Encoded PowerShell command", "High", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe");
        Assert.Equal(Verdicts.NeedsYou, Verdicts.Of(fromBrowser, 1, false, AllSigned).Verdict);
        var tamper = Ev("FreeEDR or Sysmon tampering", "High", @"C:\Windows\System32\sc.exe", @"C:\Windows\explorer.exe");
        Assert.Equal(Verdicts.NeedsYou, Verdicts.Of(tamper, 30, false, AllSigned).Verdict);
        Assert.Equal(Verdicts.NeedsYou, Verdicts.Of(office, 40, false, AllSigned).Verdict);
    }

    [Fact]
    public void A_signed_program_started_from_explorer_stays_quiet()
    {
        var app = Ev("Startup entry added or changed (Run key)", "Medium", @"C:\Program Files\Vendor\App\app.exe", @"C:\Windows\explorer.exe");
        Assert.Equal(Verdicts.ProbablyFine, Verdicts.Of(app, 1, false, p => p.Contains("Vendor") ? "Vendor Inc" : "Microsoft Corporation").Verdict);
        var build = Ev("Encoded PowerShell command", "High", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", @"C:\Program Files\Vendor\Tool\tool.exe");
        Assert.Equal(Verdicts.ProbablyFine, Verdicts.Of(build, 1, false, AllSigned).Verdict);
    }

    private static JsonObject Corpus() => (JsonObject)JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Repo", "process-corpus.json")))!;

    public static TheoryData<int> Attacks() { var d = new TheoryData<int>(); for (var i = 0; i < Corpus().Objects("malicious").Count(); i++) d.Add(i); return d; }

    [Theory]
    [MemberData(nameof(Attacks))]
    public void Attack_sample_reaches_the_user_even_when_every_program_is_signed(int i)
    {
        var s = Corpus().Objects("malicious").ElementAt(i);
        var rule = s.Str("expect");
        var sev = Catalog.RuleSeverity.GetValueOrDefault(rule) ?? "Medium";
        var rank = Catalog.Rank(sev) ?? 2;
        if (rank < 2) return;
        var cmd = Encoding.UTF8.GetString(Convert.FromBase64String(s.Str("cmd")));
        var e = Ev(rule, sev, s.Str("image"), s.Str("parent"), cmd);
        var pinned = Ps.Match(rule, Catalog.ConfirmPattern);
        var (verdict, why) = Verdicts.Of(e, 1, pinned, AllSigned);
        Assert.True(verdict == Verdicts.NeedsYou, $"'{rule}' from {Ps.Leaf(s.Str("parent"))} was downgraded: {why}");
        var row = RowOf(e, verdict, pinned);
        if (rank >= 3 && !pinned)
        {
            Assert.Equal(Verdicts.Act, Verdicts.Danger(row).Level);
            Assert.Equal(Clear.Red, Clear.Colour(row));
            Assert.True(Clear.Pops(e, row, "important"), $"'{rule}' would not pop up");
        }
        if (pinned) Assert.True(Clear.Pops(e, row, "important"));
    }

    [Fact]
    public void Home_lists_what_needs_you_in_every_mode_with_the_same_three_buttons()
    {
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("if (m is not null && m.NeedsYou.Count > 0)", home);
        Assert.DoesNotContain("m.NeedsYou.Count > 0 && _c.Prefs.Expert", home);
        Assert.Contains("foreach (var a in ActionBuilder.MainChoices(_c.ActionsFor(rows)).Main)", home);
        Assert.DoesNotContain("\"Ignore for now\"", home);
        Assert.DoesNotContain("\"Yes, it was me\"", home);
    }

    [Fact]
    public void A_red_pop_up_carries_trust_block_later()
    {
        Assert.Equal(["Trust", "Block", "Later"], PopGate.Buttons("e1", false, true).Select(b => b.Label));
        Assert.Equal(["trust|e1", "block|e1", "later|e1"], PopGate.Buttons("e1", false, true).Select(b => b.Args));
        Assert.Equal(["Trust", "Block", "Later"], PopGate.Buttons("e1", true, false).Select(b => b.Label));
        Assert.Equal(["me|e1", "no|e1", "later|e1"], PopGate.Buttons("e1", true, false).Select(b => b.Args));
        Assert.Equal(["Open"], PopGate.Buttons("e1", false, false).Select(b => b.Label));
        var token = ToastLink.NewToken();
        Assert.Equal("trust|e1", ToastLink.Parse(ToastLink.Make("trust|e1", token), token));
        Assert.Equal("open|e1", ToastLink.Parse(ToastLink.Make("block|e1", "00000000000000000000000000000000"), token));
        var n = Src(@"src\Edr.Tray\Services\Notifier.cs");
        Assert.Contains("PopGate.Buttons(id, pinned, act)", n);
        var c = Src(@"src\Edr.Tray\Controller.cs");
        Assert.Contains("case \"trust\" when ev is not null:", c);
        Assert.Contains("case \"block\" when ev is not null:", c);
        Assert.Contains("case \"later\" when ev is not null:", c);
    }

    [Fact]
    public void The_same_alert_pops_up_once_and_at_most_five_pop_ups_a_day()
    {
        var gate = new PopGate();
        var t = new DateTime(2026, 12, 19, 10, 0, 0);
        var e = Ev("Encoded PowerShell command", "High", @"C:\x\a.exe", @"C:\x\b.exe");
        var key = PopGate.KeyOf(e);
        Assert.Equal((PopGate.Outcome.Show, 1), gate.Next(key, t));
        for (var i = 2; i <= 6; i++) Assert.Equal((PopGate.Outcome.Update, i), gate.Next(key, t.AddMinutes(i)));
        for (var i = 0; i < 4; i++) Assert.Equal(PopGate.Outcome.Show, gate.Next($"other{i}", t.AddMinutes(10 + i)).What);
        Assert.Equal(PopGate.Outcome.Digest, gate.Next("one-more", t.AddMinutes(20)).What);
        Assert.Equal(PopGate.Outcome.Show, gate.Next(key, t.AddHours(25)).What);
        Assert.Equal(16, PopGate.TagOf(key).Length);
        Assert.Contains("SuppressPopup = silent", Src(@"src\Edr.Tray\Services\Notifier.cs"));
    }

    [Fact]
    public void Later_brings_a_repeat_back_in_yellow_unless_it_gets_worse()
    {
        var high = RowOf(Ev("Encoded PowerShell command", "High", @"C:\x\a.exe", ""), Verdicts.NeedsYou, laterBefore: true);
        Assert.Equal(Verdicts.Check, Verdicts.Danger(high).Level);
        Assert.Equal(Clear.Yellow, Clear.Colour(high));
        Assert.False(Clear.Pops(high.Ev!, high, "important"));
        var critical = RowOf(Ev("LSASS memory dump", "Critical", @"C:\x\a.exe", ""), Verdicts.NeedsYou, laterBefore: true);
        Assert.Equal(Verdicts.Act, Verdicts.Danger(critical).Level);

        var x = new EdrInputs();
        x.Reviewed.Add("old");
        var mb = new ModelBuilder(x, NoSigners.Instance);
        Rec M(string id, string sev) => R($$"""{"id":"{{id}}","blade":"realtime","title":"T","severity":"{{sev}}"}""");
        Assert.True(mb.LaterBefore([M("old", "High"), M("new", "High")]));
        Assert.False(mb.LaterBefore([M("old", "Medium"), M("new", "High")]));
        Assert.False(mb.LaterBefore([M("new", "High")]));
        Assert.False(mb.LaterBefore([M("old", "High")]));
    }

    [Fact]
    public void Every_alert_uses_trust_block_later()
    {
        Assert.Equal("Trust", Clear.Simple(new TrayAction(ActionKind.Allow, "Trust this chain")));
        Assert.Equal("Trust", Clear.Simple(new TrayAction(ActionKind.TrustApp, "Trust app: X")));
        Assert.Equal("Trust", Clear.Simple(new TrayAction(ActionKind.ItWasMe, "Yes, it was me")));
        Assert.Equal("Block", Clear.Simple(new TrayAction(ActionKind.Flag, "No, it wasn't me")));
        Assert.Equal("Later", Clear.Simple(new TrayAction(ActionKind.MarkReviewed, "Later")));
        Assert.NotNull(Clear.SimpleTip(new TrayAction(ActionKind.ItWasMe, "")));
        var ui = string.Join("\n", new[] { @"Views\ActionBar.cs", @"Views\HomePage.cs", @"Views\ReviewWindow.cs", @"Views\DetailView.cs", @"Views\ListPage.cs", @"Services\Notifier.cs", "MainWindow.axaml.cs" }
            .Select(f => Src($@"src\Edr.Tray\{f}"))) + Src(@"src\Edr.Core\Clear.cs") + Src(@"src\Edr.Core\Actions.cs") + Src(@"src\Edr.Core\Catalog.cs");
        foreach (var old in new[] { "It's fine", "\"Block it", "Ask me later", "Ignore for now", "Ignored for now", "You ignored" })
            Assert.DoesNotContain(old, ui);
        Assert.Contains("var label = Clear.Simple(a);", Src(@"src\Edr.Tray\Views\ActionBar.cs"));
        Assert.Contains("main.Contains(a) ? Clear.Simple(a) : a.Label", Src(@"src\Edr.Tray\Views\ListPage.cs"));
    }

    [Fact]
    public void The_later_list_has_one_name()
    {
        Assert.Equal("You chose Later", Clear.HistoryReason(new Row { Kind = "event", Cols = [], Muted = true }));
        foreach (var s in Catalog.Sections.Where(s => s.Key is "cve" or "apps")) Assert.Equal("Later", s.Subs[2]);
        var main = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.DoesNotContain("new(\"History\"", main);
        Assert.Contains("new(Clear.LaterWord, () => Merge(0,", main);
        Assert.Contains("new(\"Later\", () => Sections(2, \"cve\")", Src(@"src\Edr.Tray\Views\AllowedPage.cs"));
        Assert.Contains("Ui.Pill(Clear.LaterWord, Palette.Muted)", Src(@"src\Edr.Tray\Views\DetailView.cs"));
    }

    [Fact]
    public void Questions_offer_trust_block_later()
    {
        var login = R("""{"id":"2","blade":"wail2ban","kind":"login","ip":"203.0.113.9","title":"Successful login as a from 203.0.113.9 (public internet)","severity":"High"}""");
        var pinned = new Row { Kind = "event", Sec = "wail2ban", Cols = [], Ev = login, Group = [login], Pinned = true };
        var main = ActionBuilder.MainChoices(ActionBuilder.For([pinned], _ => null, _ => null, _ => false, _ => true, _ => false)).Main;
        Assert.Equal(["Trust", "Block", "Later"], main.Select(Clear.Simple));
    }

    [Fact]
    public void Code_folders_are_calm_for_build_noise_but_not_for_real_danger()
    {
        var oldMarker = ProjectFolders.HasMarker;
        try
        {
            ProjectFolders.ClearCache();
            ProjectFolders.HasMarker = d => Ps.Eq(d, @"D:\Work\demo-app");
            Assert.Equal(@"D:\Work\demo-app", ProjectFolders.RootOf(@"D:\Work\demo-app\build\bin\Release\tool.exe"));
            Assert.Null(ProjectFolders.RootOf(@"D:\Work\other\tool.exe"));
            Assert.False(ProjectFolders.MayBeCalm(@"C:\Users\user1\AppData\Local\x\.git\a.exe"));
            Assert.False(ProjectFolders.MayBeCalm(@"C:\Users\user1\Downloads\a.exe"));

            var pwsh = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
            var parent = @"D:\Work\demo-app\build\bin\Release\tool.exe";
            var build = Ev("Encoded PowerShell command", "High", pwsh, parent);
            bool Calm(Rec ev, string p, string pa) => ProjectFolders.IsCalmEvent(ev, p, pa);
            Assert.Equal(Verdicts.ProbablyFine, Verdicts.Of(build, 1, false, _ => null, Calm).Verdict);
            Assert.Equal(Verdicts.NeedsYou, Verdicts.Of(build, 1, false, _ => null).Verdict);
            var dump = Ev("LSASS memory dump", "Critical", @"C:\Windows\System32\rundll32.exe", parent);
            Assert.Equal(Verdicts.NeedsYou, Verdicts.Of(dump, 1, false, _ => null, Calm).Verdict);
            var office = Ev("Office app started a shell", "High", pwsh, parent);
            Assert.Equal(Verdicts.NeedsYou, Verdicts.Of(office, 1, false, _ => null, Calm).Verdict);
            var outside = Ev("Encoded PowerShell command", "High", pwsh, @"D:\Work\other\tool.exe");
            Assert.Equal(Verdicts.NeedsYou, Verdicts.Of(outside, 1, false, _ => null, Calm).Verdict);
        }
        finally { ProjectFolders.HasMarker = oldMarker; ProjectFolders.ClearCache(); }
        Assert.Contains("ProjectFolders.IsCalmEvent(ev, p, pa)", Src(@"src\Edr.Core\ModelBuilder.cs"));
        Assert.Contains("ProjectFolders.IsCalmEvent(ev, p, pa)", Src(@"src\Edr.Engine\Enforce.cs"));
    }

    [Fact]
    public void The_alert_summary_is_two_lines_and_the_rest_waits_behind_a_click()
    {
        var ui = Src(@"src\Edr.Tray\Views\Ui.cs");
        Assert.Contains("Line(1, \"Do\", todo", ui);
        Assert.DoesNotContain("Line(2,", ui);
        Assert.Contains("Pill(danger, color)", ui);
        var detail = Src(@"src\Edr.Tray\Views\DetailView.cs");
        Assert.Contains("\"More about this\"", detail);
        Assert.Contains("var hintsTo = plain is null ? root : moreAbout;", detail);
    }

    [Fact]
    public void Setup_says_what_freeedr_does_in_plain_words()
    {
        var s = Src(@"src\Edr.Setup\SetupWindow.cs");
        Assert.DoesNotContain("never stops or removes anything", s);
        Assert.DoesNotContain("allow lists, verdicts", s);
        Assert.Contains("\"Watches this PC and warns you. You choose what to block.\"", s);
    }

    [Fact]
    public void Basic_settings_are_short()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        var you = s[s.IndexOf("\"Just for you\", \"Only you. Applies at once.\"", StringComparison.Ordinal)..];
        you = you[..you.IndexOf("));", StringComparison.Ordinal)];
        Assert.Equal(6, System.Text.RegularExpressions.Regex.Matches(you, @"\bRow\(""").Count);
        Assert.DoesNotContain("winget", you);
        Assert.DoesNotContain("Row(\"Size\"", you);
        Assert.Contains("\"More for you\"", s);
        Assert.Contains("if (_auto is not null) _advanced.Children.Add(_auto);", s);
        Assert.Contains("_quietCustom.IsVisible = addBtn.IsVisible = _c.Prefs.Expert;", s);
        Assert.Contains("saveNote.IsVisible = _advancedBox.IsExpanded;", s);
    }

    [Fact]
    public void The_header_speaks_plain_words()
    {
        Assert.Equal("Protection on", Clear.HeaderLine(true, false, "10:00:00"));
        Assert.Equal("Protection on  ·  last check-in 10:00:00", Clear.HeaderLine(true, true, "10:00:00"));
        Assert.Equal("Protection off", Clear.HeaderLine(false, true, ""));
        Assert.Equal("Warn only", Clear.ModeWord([]));
        Assert.Equal("Blocking on", Clear.ModeWord(["a", "b", "c"], 3));
        Assert.Equal("Blocking: Malware", Clear.ModeWord(["Malware"], 3));
        var main = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.DoesNotContain("\"Monitor only\"", main);
        Assert.DoesNotContain("$\"Engine running", main);
    }

    [Fact]
    public void The_welcome_is_short()
    {
        Assert.Equal("15 apps you use are trusted. See them under Trusted.", Clear.WelcomeTrustLine(15));
        Assert.Equal("1 app you use is trusted. See it under Trusted.", Clear.WelcomeTrustLine(1));
        Assert.Empty(Clear.TooLong(Clear.WelcomeTrustLine(15)));
        Assert.Empty(Clear.TooLong(Clear.WelcomePopLine));
        var d = Src(@"src\Edr.Tray\Views\Dialogs.cs");
        Assert.Contains("Clear.WelcomeTrustLine(trusted.Count)", d);
        Assert.DoesNotContain("string.Join(\", \", trusted.Select(p => p.Name))", d);
    }

    [Fact]
    public void The_trusted_page_keeps_settings_highlighted_in_simple_mode()
    {
        var main = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("page == \"activity\" ? \"all\" : ShowsPage(page, expert) ? page : page == \"allowed\" ? \"settings\" : \"all\"", main);
        Assert.Contains("var navKey = NavKeyFor(page, _c.Prefs.Expert);", main);
        Assert.Contains("var current = NavKeyFor(_page, _c.Prefs.Expert);", main);
        Assert.Contains("Row(\"Trusted\", Ui.Btn(\"Open the Trusted list\"", Src(@"src\Edr.Tray\Views\SettingsPage.cs"));
    }
}
