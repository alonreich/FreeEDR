using Xunit;

namespace Edr.Core.Tests;

public class UiAudit9Tests
{
    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    [Fact]
    public void List_rows_have_a_spoken_name_and_a_focus_ring()
    {
        var list = Src(@"src\Edr.Tray\Views\ListPage.cs");
        Assert.Contains("ContainerPrepared", list);
        Assert.Contains("it.SpokenName", list);
        Assert.Contains("public string SpokenName", Src(@"src\Edr.Tray\Views\Ui.cs"));
        Assert.Contains("ListBoxItem:focus-visible Border.row", Src(@"src\Edr.Tray\Theme.axaml"));
    }

    [Fact]
    public void Escape_in_settings_never_leaves_the_page()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.DoesNotContain("_navigate?.Invoke(\"home\"", s);
        Assert.Contains("if (!HasUnsaved) return;", s);
        Assert.Contains("new[] { _search, _quietCustom }", s);
    }

    [Fact]
    public void Home_has_one_restart_button_named_restart_engine()
    {
        var h = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.DoesNotContain("\"Restart FreeEDR\"", h);
        Assert.Contains("public static bool HeroRestarts(bool engineAlive, string overallKey) => !engineAlive && overallKey == \"down\";", h);
        Assert.DoesNotContain("Scan now", Src(@"src\Edr.Tray\Controller.cs"));
        Assert.Contains("\"Check this PC\"", h);
    }

    [Fact]
    public void Details_pane_uses_the_badge_words_once()
    {
        var d = Src(@"src\Edr.Tray\Views\DetailView.cs");
        foreach (var old in new[] { "\"Check this now\"", "\"Just for your information\"", "Answer below", "\"Full incident\", \"primary\"" })
            Assert.DoesNotContain(old, d);
        Assert.Contains("if (plain is null && rows.Count == 1 && r.VerdictWhy.Length > 0", d);
    }

    [Fact]
    public void One_name_per_meaning_round_9()
    {
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.DoesNotContain("Ui.Btn(\"Details\"", home);
        Assert.Contains("Ui.Btn(\"Full incident\"", home);
        foreach (var f in new[] { @"src\Edr.Tray\MainWindow.axaml.cs", @"src\Edr.Tray\Views\SettingsPage.cs", @"src\Edr.Tray\Views\HomePage.cs" })
        {
            var s = Src(f);
            Assert.DoesNotContain("Turn Wail2Ban", s);
            Assert.DoesNotContain("detect-only, Wail2Ban", s);
            Assert.DoesNotContain("\"Wail2Ban cannot", s);
            Assert.DoesNotContain("Ask AI now", s);
            Assert.DoesNotContain("Restore default PC settings", s);
            Assert.DoesNotContain("Reset preferences to defaults", s);
        }
        Assert.DoesNotContain("press Ask AI", Src(@"src\Edr.Tray\Controller.cs"));
        Assert.DoesNotContain("Wail2Ban", Catalog.BladeNames["wail2ban"]);
    }

    [Fact]
    public void Preference_reset_does_only_what_it_says()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        var start = s.IndexOf("private async Task RestorePersonalDefaults()", StringComparison.Ordinal);
        var body = s[start..s.IndexOf("private void SyncYou()", start, StringComparison.Ordinal)];
        Assert.DoesNotContain("UpdateCheck", body);
        foreach (var want in new[] { "NotifyLevel", "Theme", "QuietProcesses", "ClearSecrets", "AiProvider", "Compact" }) Assert.Contains($"_c.Prefs.{want} =", body);
    }

    [Fact]
    public void Test_alert_and_nav_and_chain_colors()
    {
        Assert.Contains("TestAlertButton(", Src(@"src\Edr.Tray\Views\SettingsPage.cs"));
        Assert.Contains("if (!State.EngineAlive) { Say(\"The FreeEDR engine is not running, so no test alert", Src(@"src\Edr.Tray\Controller.cs"));
        Assert.Contains("\"current page\"", Src(@"src\Edr.Tray\MainWindow.axaml.cs"));
        var inc = Src(@"src\Edr.Tray\Views\IncidentWindow.cs");
        Assert.DoesNotContain("#B48CF0", inc);
        Assert.DoesNotContain("#4DBFA8", inc);
    }

    [Fact]
    public void Empty_selection_opens_no_context_menu()
    {
        var l = Src(@"src\Edr.Tray\Views\ListPage.cs");
        Assert.Contains("if (!BuildMenu(ctx)) e.Cancel = true;", l);
    }
}
