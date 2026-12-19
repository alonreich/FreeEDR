using System.Text.Json.Nodes;
using Edr.Core;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit7Tests
{
    private static Rec R(string json) => new((JsonObject)JsonNode.Parse(json)!);

    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static List<TrayAction> Acts(Row r) => ActionBuilder.For([r], _ => null, _ => null, _ => false, _ => true, _ => false);

    [Fact]
    public void Every_alert_shows_at_most_three_main_choices()
    {
        var ev = R("""{"id":"1","blade":"realtime","title":"Encoded PowerShell command","severity":"High","process":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","parent":"C:\\Windows\\explorer.exe"}""");
        var row = new Row { Kind = "event", Sec = "edr", Cols = [], Ev = ev, Group = [ev] };
        var (main, more) = ActionBuilder.MainChoices(Acts(row));
        Assert.True(main.Count <= 3);
        Assert.Equal([ActionKind.Allow, ActionKind.Flag, ActionKind.MarkReviewed], main.Select(a => a.Kind));
        Assert.Equal(["Trust", "Block", "Later"], main.Select(Clear.Simple));
        Assert.Contains(more, a => a.Kind == ActionKind.ExplainForDummies);

        var login = R("""{"id":"2","blade":"wail2ban","kind":"login","ip":"203.0.113.9","title":"Successful login as a from 203.0.113.9 (public internet)","severity":"High"}""");
        var pinned = new Row { Kind = "event", Sec = "wail2ban", Cols = [], Ev = login, Group = [login], Pinned = true };
        var p = ActionBuilder.MainChoices(Acts(pinned)).Main;
        Assert.Equal([ActionKind.ItWasMe, ActionKind.Flag, ActionKind.MarkReviewed], p.Select(a => a.Kind));
        Assert.Contains("More options", Src(@"src\Edr.Tray\Views\ActionBar.cs"));
    }

    [Fact]
    public void One_danger_badge_replaces_verdict_and_severity()
    {
        Row Of(string sev, string verdict, bool pinned = false, bool muted = false) =>
            new() { Kind = "event", Cols = [], Ev = R($$"""{"severity":"{{sev}}"}"""), Verdict = verdict, Pinned = pinned, Muted = muted };
        Assert.Equal(("Act now", Verdicts.Act), Verdicts.Danger(Of("High", Verdicts.NeedsYou)));
        Assert.Equal(("Check", Verdicts.Check), Verdicts.Danger(Of("Medium", Verdicts.NeedsYou)));
        Assert.Equal(("FYI", Verdicts.Fyi), Verdicts.Danger(Of("High", Verdicts.ProbablyFine)));
        Assert.Equal(("Was this you?", Verdicts.Check), Verdicts.Danger(Of("High", Verdicts.NeedsYou, pinned: true)));
        Assert.Equal(("", ""), Verdicts.Danger(Of("High", Verdicts.NeedsYou, muted: true)));
        Assert.DoesNotContain("Verdicts.Label(verdict)", Src(@"src\Edr.Tray\Views\Ui.cs"));
    }

    [Fact]
    public void Plain_names_and_ignore_instead_of_reviewed()
    {
        Assert.Equal("Running programs", Catalog.Module("realtime").Name);
        Assert.Equal("Windows log check", Catalog.Module("sigma").Name);
        Assert.Equal("Network & sign-ins", Catalog.Module("wail2ban").Name);
        Assert.Contains(Catalog.Modules, m => m.Name == "Updates");
        var mw = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.DoesNotContain("new(\"Reviewed\"", mw);
        Assert.Contains("new(\"Later\"", mw);
        Assert.Contains("\"Password-guessing guard\"", Src(@"src\Edr.Tray\Views\SettingsPage.cs"));
    }

    [Fact]
    public void Notifications_have_one_sentence_and_few_buttons_and_open_the_incident()
    {
        var n = Src(@"src\Edr.Tray\Services\Notifier.cs");
        Assert.DoesNotContain("Explain for Dummies", n);
        Assert.DoesNotContain("Mark reviewed", n);
        Assert.Contains("PopGate.Buttons(id, pinned, act)", n);
        Assert.Equal(["Open"], PopGate.Buttons("e1", false, false).Select(b => b.Label));
        var c = Src(@"src\Edr.Tray\Controller.cs");
        Assert.Contains("if (RowOfEvent(arg) is { } row) IncidentRequested?.Invoke(row);", c);
        Assert.Contains("case \"no\" when ev is not null:", c);
    }

    [Fact]
    public void Home_is_a_traffic_light_with_one_button()
    {
        var t = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("\"Show me\"", t);
        Assert.Contains("Ui.T(\"More\", \"h3\")", t);
        Assert.Contains("\"All good\"", t);
        Assert.Contains("\"Act now: 1 thing\"", t);
    }

    [Fact]
    public void Welcome_trusts_only_tested_default_apps_that_are_installed()
    {
        var d = Src(@"src\Edr.Tray\Views\Dialogs.cs");
        Assert.Contains("Profiles.All.Where(p => p.Default && installed(p))", d);
        Assert.Contains("You're protected", d);
        Assert.DoesNotContain("Which apps do you trust?", d);
    }

    [Fact]
    public void Settings_show_six_everyday_options_and_hide_the_rest()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("\"Advanced settings\"", s);
        Assert.Contains("if (_you is not null) _dynamic.Children.Add(_you);", s);
        Assert.Contains("if (_auto is not null) _advanced.Children.Add(_auto);", s);
        Assert.Contains("_advanced.Children.Add(_upd)", s);
        Assert.Contains("Row(\"Size\"", s);
        Assert.Contains("public static double ScaleOf(string size)", Src(@"src\Edr.Tray\MainWindow.axaml.cs"));
    }

    [Fact]
    public void Technical_words_have_a_one_line_explanation()
    {
        Assert.StartsWith("PID:", Glossary.ForFact("Running now"));
        Assert.StartsWith("Hash:", Glossary.ForFact("SHA256"));
        Assert.StartsWith("CVE:", Glossary.ForFact("Vulnerability"));
        Assert.Null(Glossary.ForFact("Installed"));
        Assert.Contains("Glossary.ForFact(k)", Src(@"src\Edr.Tray\Views\DetailView.cs"));
    }

    [Fact]
    public void Free_signing_by_SignPath_is_wired_into_the_release()
    {
        Assert.StartsWith("GNU GENERAL PUBLIC LICENSE", Src("LICENSE").TrimStart());
        var wf = Src(@".github\workflows\release.yml");
        foreach (var stage in new[] { "--stage programs", "--stage package", "--stage finish" }) Assert.Contains(stage, wf);
        Assert.Contains("signpath/github-action-submit-signing-request@a2c5b60d9c75f073142b653c354b632eedce097b", wf);
        Assert.Contains("EDR_SIGN_EXPECT: SignPath Foundation", wf);
        Assert.Contains("actions: read", wf);
        var programs = Src(@"build\signpath\programs.xml");
        foreach (var exe in new[] { "FreeEDR-Engine.exe", "FreeEDR-Control.exe", "FreeEDR-Installer.exe", "tray/FreeEDR-Tray.exe" }) Assert.Contains($"path=\"{exe}\"", programs);
        Assert.Contains("FreeEDR-Setup.exe", Src(@"build\signpath\installers.xml"));
        var readme = Src("README.md");
        Assert.Contains("Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org)", readme);
        Assert.Contains("## 🔒 Privacy", readme);
        var b = Src(@"build\EdrBuild\Program.cs");
        Assert.Contains("Gates.ImportSigned(", b);
        Assert.Contains("LICENSE.txt", b);
    }

    [Fact]
    public void The_tray_menu_is_short()
    {
        var a = Src(@"src\Edr.Tray\App.axaml.cs");
        Assert.Contains("\"Check this PC\"", a);
        Assert.Contains("\"Pause pop-ups for 1 hour\"", a);
        Assert.Contains("\"Quit FreeEDR tray...\"", a);
        Assert.DoesNotContain("new NativeMenuItem(\"Pause detection\")", a);
    }
}
