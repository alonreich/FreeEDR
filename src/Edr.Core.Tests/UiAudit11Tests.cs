using System.Globalization;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit11Tests
{
    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static Row Cve(string sev, bool muted = false, bool exploited = false) =>
        new() { Kind = "cve", Sec = "cve", Cols = [], Sev = sev, Muted = muted, Entry = exploited ? Rec.Parse("{\"exploited\":true}") : null };

    private static TrayModel WithCves(params Row[] rows)
    {
        var empty = TrayModel.Empty();
        var sec = empty.Sec.ToDictionary(kv => kv.Key, kv => kv.Value);
        sec["cve"] = sec["cve"] with { Rows = [rows, [], []], Count = rows.Length };
        return empty with { Sec = sec };
    }

    [Fact]
    public void Urgent_security_fixes_count_as_act_now()
    {
        var m = WithCves(Cve("critical", exploited: true), Cve("medium", exploited: true), Cve("critical"), Cve("high"), Cve("critical", muted: true, exploited: true));
        Assert.Equal(2, Verdicts.UrgentFixes(m).Count);
        Assert.Empty(Verdicts.UrgentFixes(null));
        var now = DateTime.Now;
        var st = Rec.Parse("{\"heartbeat\":\"" + now.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture) + "\",\"sysmon\":{\"ok\":true}}");
        var o = ModelBuilder.GetOverall(m, st, now);
        Assert.Equal("act", o.Key);
        Assert.Contains("Act now: 2 things", o.Text);
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("Verdicts.UrgentFixes(m).Count", home);
        Assert.Contains("UrgentFixesBanner()", home);
        Assert.Contains("Verdicts.UrgentFixes(m).Count > 0 ? Palette.Danger : Palette.BadgeNeutral", Src(@"src\Edr.Tray\MainWindow.axaml.cs"));
    }

    [Fact]
    public void Worst_level_picks_red_only_for_act_now()
    {
        var pinned = new Row { Kind = "event", Cols = [], Pinned = true, Verdict = Verdicts.NeedsYou };
        var high = new Row { Kind = "event", Cols = [], Sev = "high", Verdict = Verdicts.NeedsYou };
        Assert.Equal(Verdicts.Check, Verdicts.Worst([pinned]));
        Assert.Equal(Verdicts.Act, Verdicts.Worst([pinned, high]));
        Assert.Equal("", Verdicts.Worst([]));
        var w = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("ModuleStatus.AttentionColor(s, badge: true)", w);
        Assert.Contains("return s.Attention > 0 ? (AttentionColor(s), Clear.PartLine(s.Attention))", w);
    }

    [Fact]
    public void Quit_asks_first_and_says_what_stops()
    {
        var a = Src(@"src\Edr.Tray\App.axaml.cs");
        Assert.Contains("\"Quit FreeEDR tray...\"", a);
        Assert.Contains("if (!await Dialogs.Confirm(\"Quit FreeEDR tray\", QuitText, \"Quit\", \"Keep running\")) return;", a);
        Assert.Contains("clipboard check stop", a);
    }

    [Fact]
    public void Incident_choices_are_docked_outside_the_tabs()
    {
        var i = Src(@"src\Edr.Tray\Views\IncidentWindow.cs");
        Assert.Contains("DockPanel.SetDock(choices, Dock.Bottom);", i);
        Assert.Contains("private Control Choices()", i);
    }

    [Fact]
    public void Home_always_shows_the_questions()
    {
        var h = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("public static List<Row> CardsToShow(", h);
        Assert.Contains("Take(asks.Count > 0 ? MaxActCards : MaxCards).Concat(asks)", h);
        Assert.Contains("$\"Show {hidden} more\"", h);
        Assert.Contains("_navigate(\"all:open\", null)", h);
        Assert.DoesNotContain("Press \\\"Show me\\\"", h);
        Assert.Contains("var openTab = page == \"all:open\";", Src(@"src\Edr.Tray\MainWindow.axaml.cs"));
    }

    [Fact]
    public void Every_part_switch_looks_the_same_and_asks_only_through_uac()
    {
        var w = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.DoesNotContain("ToggleWail2Ban", w);
        Assert.DoesNotContain("\"Switch to Enforce\"", w);
        Assert.Contains("private static Control PartSwitch(", w);
        Assert.Contains("\"Stop what it catches\"", w);
        Assert.Contains("\"Lock away malware\"", w);
        Assert.Contains("new ToggleSwitch { OnContent = \"On: install fixes by themselves\"", w);
        Assert.DoesNotContain("new CheckBox { Content = \"Auto-", w);
        Assert.Contains("\"Check apps\"", w);
    }

    [Fact]
    public void No_raw_exception_text_reaches_the_user()
    {
        Assert.DoesNotContain("That did not work: {first.Message}", Src(@"src\Edr.Tray\Services\TaskObserver.cs"));
        Assert.DoesNotContain("{e.Message} Nothing was changed", Src(@"src\Edr.Tray\Services\AppUpdater.cs"));
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.DoesNotContain("The file could not be read: {e.Message}", s);
        Assert.DoesNotContain("could not be written ({e.Message})", s);
        Assert.DoesNotContain("could not be read ({e.Message})", s);
    }

    [Fact]
    public void One_name_for_the_process_chain()
    {
        foreach (var f in new[] { @"src\Edr.Tray\Views\IncidentWindow.cs", @"src\Edr.Tray\Views\DetailView.cs", @"src\Edr.Tray\Views\HomePage.cs", @"src\Edr.Tray\Views\Ui.cs" })
        {
            var s = Src(f);
            Assert.DoesNotContain("Who did it", s);
            Assert.DoesNotContain("top to bottom)", s);
        }
    }

    [Fact]
    public void Skip_auto_update_from_the_app_row()
    {
        var c = Src(@"src\Edr.Tray\Controller.cs");
        Assert.Contains("new TrayAction(ActionKind.SkipAutoUpdate, \"Don't auto-update\", Arg: appId)", c);
        Assert.Contains("public void SetAutoSkip(string id, bool skip)", c);
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("AutomationProperties.SetName(box, \"Never auto-update: winget ID\");", s);
        Assert.Contains("SkipError(\"Type the app's winget ID", s);
    }

    [Fact]
    public void Theme_colors_reach_the_message_bar_and_switches()
    {
        var w = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.DoesNotContain("Brushes.White", w);
        Assert.DoesNotContain("Palette.Brush(\"#B8323F\")", w);
        Assert.Contains("SnackError.Color = highlight;", Src(@"src\Edr.Tray\Views\Ui.cs"));
        Assert.Contains("OnContent = \"On\", OffContent = \"Off\"", Src(@"src\Edr.Tray\Views\AllowedPage.cs"));
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("Ui.T(\"PC settings need Save.\", \"sub\")", s);
        Assert.DoesNotContain("\"Your account only. Changes apply at once", s);
        Assert.DoesNotContain("\"Your account only. Applies at once.", s);
    }
}
