using System.Text.Json.Nodes;
using Edr.Core;
using Xunit;

namespace Edr.Core.Tests;

public class ClearUiTests
{
    private static Rec R(string json) => new((JsonObject)JsonNode.Parse(json)!);

    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static Row Alert(string sev, string verdict, bool pinned = false, bool muted = false, bool learned = false, bool autoClosed = false, int list = 0, string title = "Encoded PowerShell command")
    {
        var e = R($$"""{"id":"1","blade":"realtime","title":"{{title}}","severity":"{{sev}}","process":"C:\\Tools\\a.exe"}""");
        return new Row { Kind = "event", Sec = "edr", Cols = [], Ev = e, Group = [e], Verdict = verdict, Pinned = pinned, Muted = muted, Learned = learned, AutoClosed = autoClosed, List = list };
    }

    private static Row Cve(bool exploited) =>
        new() { Kind = "cve", Sec = "cve", Cols = [], Sev = "High", Entry = R($$"""{"package":"examplepkg","severity":"High","exploited":{{(exploited ? "true" : "false")}}}""") };

    [Fact]
    public void Colour_means_one_thing_red_act_yellow_question_blue_update_grey_history()
    {
        Assert.Equal(Clear.Red, Clear.Colour(Alert("Critical", Verdicts.NeedsYou)));
        Assert.Equal(Clear.Yellow, Clear.Colour(Alert("High", Verdicts.NeedsYou, pinned: true)));
        Assert.Equal(Clear.Blue, Clear.Colour(Cve(false)));
        Assert.Equal(Clear.Red, Clear.Colour(Cve(true)));
        Assert.Equal(Clear.Grey, Clear.Colour(Alert("Critical", Verdicts.NeedsYou, muted: true)));
        Assert.Equal("", Clear.Colour(Alert("Medium", Verdicts.NeedsYou)));
        Assert.Equal("", Clear.Colour(Alert("High", Verdicts.ProbablyFine)));
        var ui = Src(@"src\Edr.Tray\Views\Ui.cs");
        Assert.Contains("_bar.Background = Palette.ForClear(Clear.Colour(it.Row));", ui);
        Assert.DoesNotContain("Palette.ForSeverity(sev)", ui);
    }

    [Fact]
    public void History_tab_gives_a_reason_per_row()
    {
        Assert.Equal("Learned", Clear.HistoryReason(Alert("High", Verdicts.Info, muted: true, learned: true)));
        Assert.Equal("Closed by itself", Clear.HistoryReason(Alert("High", Verdicts.NeedsYou, muted: true, autoClosed: true)));
        Assert.Equal("You ignored", Clear.HistoryReason(Alert("High", Verdicts.NeedsYou, muted: true)));
        Assert.Equal("", Clear.HistoryReason(Alert("High", Verdicts.NeedsYou)));
        var main = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("new(\"History\", () => Merge(0,", main);
        Assert.DoesNotContain("new(\"Ignored for now\", () => Merge(0,", main);
        Assert.DoesNotContain("new(\"Ignored for now\", () => Rows(sec, 0)", main);
    }

    [Fact]
    public void Every_alert_answers_what_happened_is_it_dangerous_what_to_do()
    {
        var act = Clear.ThreeLines(Alert("Critical", Verdicts.NeedsYou));
        Assert.Equal(Clear.Dangerous, act.Danger);
        Assert.Contains("Block it", act.Todo);
        Assert.NotEqual("", act.What);
        Assert.Equal(Clear.Unsure, Clear.ThreeLines(Alert("High", Verdicts.NeedsYou, pinned: true)).Danger);
        Assert.Contains("was this you", Clear.ThreeLines(Alert("High", Verdicts.NeedsYou, pinned: true)).Todo);
        Assert.Equal(Clear.Unsure, Clear.ThreeLines(Alert("Medium", Verdicts.NeedsYou)).Danger);
        Assert.Equal(Clear.Safe, Clear.ThreeLines(Alert("High", Verdicts.ProbablyFine)).Danger);
        Assert.Equal(Clear.Safe, Clear.ThreeLines(Alert("Critical", Verdicts.NeedsYou, muted: true)).Danger);
        Assert.Equal("examplepkg has a security flaw.", Clear.ThreeLines(Cve(true)).What);
        Assert.Contains("Update now", Clear.ThreeLines(Cve(true)).Todo);
        Assert.Equal("Update when you have time.", Clear.ThreeLines(Cve(false)).Todo);
        Assert.Contains("Ui.ThreeLines(r)", Src(@"src\Edr.Tray\Views\DetailView.cs"));
        Assert.Contains("Ui.ThreeLines(_row)", Src(@"src\Edr.Tray\Views\IncidentWindow.cs"));
    }

    [Fact]
    public void Only_act_now_and_was_this_you_pop_up()
    {
        var e = R("""{"id":"1","blade":"realtime","title":"Encoded PowerShell command","severity":"High"}""");
        Assert.True(Clear.Pops(e, Alert("Critical", Verdicts.NeedsYou), "important"));
        Assert.True(Clear.Pops(e, Alert("High", Verdicts.NeedsYou, pinned: true), "important"));
        Assert.False(Clear.Pops(e, Alert("Medium", Verdicts.NeedsYou), "important"));
        Assert.False(Clear.Pops(e, Alert("Critical", Verdicts.NeedsYou, muted: true), "important"));
        Assert.False(Clear.Pops(e, Alert("Critical", Verdicts.NeedsYou, list: 2), "important"));
        Assert.False(Clear.Pops(e, Alert("High", Verdicts.ProbablyFine), "critical"));
        Assert.True(Clear.Pops(e, Alert("Medium", Verdicts.NeedsYou), "all"));
        Assert.True(Clear.Pops(R("""{"blade":"system","kind":"health","severity":"High"}"""), null, "important"));
        Assert.False(Clear.Pops(R("""{"blade":"system","kind":"scan","severity":"Medium","trigger":"manual"}"""), null, "important"));
        Assert.False(Clear.Pops(R("""{"blade":"wail2ban","kind":"ban","severity":"High"}"""), null, "important"));
        var app = Src(@"src\Edr.Tray\App.axaml.cs");
        Assert.Contains("Clear.Pops(e, _c.RowOfEvent(e.S(\"id\")), _c.Prefs.NotifyLevel)", app);
        Assert.DoesNotContain("Your FreeEDR week", app);
    }

    [Fact]
    public void Weekly_summary_is_one_home_line()
    {
        Assert.Equal("This week: 0 threats, 12 normal things kept quiet, 2 updates installed.", Clear.WeekLine(0, 12, 2));
        Assert.Equal("This week: 1 threat, 1 normal thing kept quiet, 1 update installed.", Clear.WeekLine(1, 1, 1));
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("items.Add(WeekCard(m));", home);
        Assert.Contains("Clear.WeekLine(threats, quiet, updates)", home);
    }

    [Fact]
    public void Home_is_one_light_one_sentence_one_button_and_no_code_folder_trust()
    {
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.DoesNotContain("Suggestions()", home);
        Assert.DoesNotContain("Trust this folder", home);
        Assert.Contains("_c.ReviewRequested?.Invoke()", home);
        Assert.Contains("m.NeedsYou.Count > 0 && _c.Prefs.Expert", home);
        Assert.Equal("Fix it", Edr.Core.Clear.Words("Fix it") == 2 ? "Fix it" : "");
        Assert.Contains("needs == 1 ? \"Fix it\" : $\"Review {needs}\"", home);
    }

    [Fact]
    public void Simple_mode_shows_four_pages_and_hides_technical_details()
    {
        var main = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("SimplePages = [\"home\", \"all\", \"updates\", \"settings\"]", main);
        Assert.Contains("(\"all\", \"Alerts\")", main);
        Assert.Contains("b.IsVisible = ShowsPage(k, _c.Prefs.Expert)", main);
        var detail = Src(@"src\Edr.Tray\Views\DetailView.cs");
        Assert.Contains("_c.Prefs.Expert && r.Kind is \"event\" or \"defender\" or \"fail\" && ActionBuilder.Lineage(e)", detail);
        Assert.Contains("tech.Count > 0 && _c.Prefs.Expert", detail);
        var settings = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("new(\"Expert\")", settings);
        Assert.Contains("Open the Trusted list", settings);
        Assert.Contains("c.Prefs.Expert ? a.Label : Clear.Simple(a, main)", Src(@"src\Edr.Tray\Views\ActionBar.cs"));
    }

    [Fact]
    public void Review_mode_goes_one_at_a_time_and_ends_all_clear()
    {
        var src = Src(@"src\Edr.Tray\Views\ReviewWindow.cs");
        Assert.Contains("$\"{at} of {total}\"", src);
        Assert.Contains("\"All clear\"", src);
        Assert.Contains("Ui.ThreeLines(r, big: true)", src);
        var twice = Alert("High", Verdicts.NeedsYou);
        Assert.Null(Clear.RepeatHint(twice, false));
        var e = twice.Ev!;
        var many = new Row { Kind = "event", Sec = "edr", Cols = [], Ev = e, Group = [e, e, e], Verdict = Verdicts.NeedsYou };
        Assert.Equal("This came back 3 times. Normal for you? Press It's fine.", Clear.RepeatHint(many, false));
        Assert.NotNull(Clear.RepeatHint(twice, true));
        Assert.Null(Clear.RepeatHint(Alert("High", Verdicts.NeedsYou, pinned: true), true));
    }

    [Fact]
    public void Every_hint_and_plain_line_keeps_sentences_to_twelve_words()
    {
        var texts = new List<(string Where, string Text)>();
        foreach (var (k, v) in Hints.Rules) { texts.Add(($"Rules[{k}].What", v.What)); texts.Add(($"Rules[{k}].Do", v.Do)); }
        foreach (var (k, v) in Hints.Blades) { texts.Add(($"Blades[{k}].What", v.What)); texts.Add(($"Blades[{k}].Do", v.Do)); }
        foreach (var (k, v) in Hints.DefenderKinds) { texts.Add(($"Defender[{k}].What", v.What)); texts.Add(($"Defender[{k}].Do", v.Do)); }
        foreach (var (k, v) in ClipboardRules.Hints) { texts.Add(($"Clipboard[{k}].What", v.What)); texts.Add(($"Clipboard[{k}].Do", v.Do)); }
        foreach (var kind in new[] { "cracked", "spray", "lockout", "login" })
        {
            var h = Hints.For(R($$"""{"blade":"wail2ban","kind":"{{kind}}"}"""));
            texts.Add(($"wail2ban {kind}", h.What)); texts.Add(($"wail2ban {kind} do", h.Do));
        }
        foreach (var listed in new[] { "true", "false" })
        {
            var h = Hints.For(R($$"""{"blade":"network","kind":"vpn","list":{{listed}}}"""));
            texts.Add(($"vpn {listed}", h.What)); texts.Add(($"vpn {listed} do", h.Do));
        }
        foreach (var r in new[] { Alert("Critical", Verdicts.NeedsYou), Alert("High", Verdicts.NeedsYou, pinned: true), Alert("Medium", Verdicts.NeedsYou), Alert("High", Verdicts.Info), Alert("High", Verdicts.NeedsYou, muted: true), Cve(true), Cve(false) })
        {
            var (_, danger, todo) = Clear.ThreeLines(r);
            texts.Add(("three lines", danger + ". " + todo));
        }
        texts.Add(("week", Clear.WeekLine(10, 120, 20)));
        var bad = texts.SelectMany(t => Clear.TooLong(t.Text).Select(s => $"{t.Where}: {s}")).ToList();
        Assert.True(bad.Count == 0, "Sentences over 12 words:\n" + string.Join("\n", bad));
    }
}
