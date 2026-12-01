using Xunit;

namespace Edr.Core.Tests;

public class UiAudit10Tests
{
    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    [Fact]
    public void The_window_minimum_size_follows_the_screen()
    {
        var w = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("FitMinSize(ScaleOf(size), WorkArea())", w);
        Assert.Contains("ScalingChanged += (_, _) => ApplySize(_size);", w);
    }

    [Fact]
    public void A_broad_trust_choice_defaults_to_cancel()
    {
        var d = Src(@"src\Edr.Tray\Views\Dialogs.cs");
        Assert.Contains("bool danger = false, int dangerIndex = -1", d);
        Assert.Contains("if (danger ? i == last : i == 0) b.IsDefault = true;", d);
        Assert.Contains("danger: true, dangerIndex: Array.IndexOf(choices, \"Trust it all\")", Src(@"src\Edr.Tray\Controller.cs"));
    }

    [Fact]
    public void Answering_no_echoes_the_answer_and_the_next_step()
    {
        var c = Src(@"src\Edr.Tray\Controller.cs");
        Assert.Contains("doneText: NotYouText(rows, sec, blocks)", c);
        Assert.Contains("Marked as not you.", c);
        Assert.Contains("Hints.For(rows[0].Ev).Do", c);
    }

    [Fact]
    public void Settings_errors_are_announced_and_named()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("AutomationProperties.SetLiveSetting(ErrorText, AutomationLiveSetting.Polite);", s);
        Assert.Contains("AutomationProperties.SetHelpText(Input, e.Length > 0 ? $\"{e} {Tip}\" : Tip);", s);
        Assert.DoesNotContain("marked in red", s);
        Assert.Contains("Fix to save: {ErrorLabels()}", s);
    }

    [Fact]
    public void Info_and_link_buttons_are_at_least_24_pixels()
    {
        var t = Src(@"src\Edr.Tray\Theme.axaml");
        var link = t[t.IndexOf("<Style Selector=\"Button.link\">", StringComparison.Ordinal)..];
        Assert.Contains("<Setter Property=\"MinHeight\" Value=\"24\" />", link[..link.IndexOf("</Style>", StringComparison.Ordinal)]);
        var info = t[t.IndexOf("<Style Selector=\"Button.info\">", StringComparison.Ordinal)..];
        Assert.Contains("<Setter Property=\"MinWidth\" Value=\"24\" />", info[..info.IndexOf("</Style>", StringComparison.Ordinal)]);
    }

    [Fact]
    public void One_of_many_settings_are_radio_chips_in_a_named_group()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("new ChoiceGroup(_themeSystem, _themeDark, _themeLight)", s);
        Assert.Contains("new ChoiceGroup(_notifyCrit, _notifyImp, _notifyAll)", s);
        Assert.DoesNotContain("new() { Content = \"Dark\"", s);
        Assert.Contains("public sealed class ChoiceChip : RadioButton", Src(@"src\Edr.Tray\Views\Ui.cs"));
    }

    [Fact]
    public void Unapplied_trusted_app_switches_are_not_lost_silently()
    {
        Assert.Contains("public bool HasPending", Src(@"src\Edr.Tray\Views\AllowedPage.cs"));
        Assert.Contains("\"Apply and close\", \"Close without applying\", \"Cancel\"", Src(@"src\Edr.Tray\App.axaml.cs"));
        Assert.Contains("Not applied", Src(@"src\Edr.Tray\MainWindow.axaml.cs"));
    }

    [Fact]
    public void Remove_chips_say_remove_and_offer_undo()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("AutomationProperties.SetName(chip, $\"Remove {p}\");", s);
        Assert.Contains("_c.Say($\"Removed {name} from the quiet list.\", false, \"Undo\"", s);
        Assert.DoesNotContain("\"chip on\"", s);
        Assert.DoesNotContain("Click ✕", s);
    }

    [Fact]
    public void Each_part_has_one_name()
    {
        Assert.Equal("All detection", Catalog.BladeNames["edr"]);
        Assert.DoesNotContain(Catalog.BladeNames.Values, v => v.Contains("Anti-Malware") || v.Contains("EDR (") || v.Contains("Event-log scan"));
        Assert.Equal("Updates", Catalog.Module("cve").Name);
        Assert.DoesNotContain(Catalog.PauseLabels, p => p.Label.Contains("Sigma"));
        Assert.DoesNotContain("EDR is paused", Src(@"src\Edr.Core\ModelBuilder.cs"));
        Assert.DoesNotContain("security update", Src(@"src\Edr.Core\ModelBuilder.cs"));
    }

    [Fact]
    public void Settings_has_one_level_of_advanced()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.DoesNotContain("Ui.T(\"Advanced\", \"h3\")", s);
        Assert.Contains("private Control Advanced(string key, string summary, params Control[] rows)", s);
    }

    [Fact]
    public void Updates_header_has_one_primary_button()
    {
        var w = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("Ui.Btn(\"Update all apps\", hasCve ? \"small\" : \"primary small\"", w);
        Assert.Contains("Ui.Btn(\"Install all fixes\", hasCve ? \"primary small\" : \"small\"", w);
    }

    [Fact]
    public void Settings_wording_is_plain()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        foreach (var bad in new[] { "Enforces dark", "Enforces light", "Please type", "Popups will", "uncommitted", "user documentation guide" })
            Assert.DoesNotContain(bad, s);
    }

    [Fact]
    public void The_message_bar_reserves_room_under_the_page()
    {
        var w = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("private void MakeRoomForSnack()", w);
        Assert.Contains("_host.Padding = new Thickness(0, 0, 0, h + _snack.Margin.Bottom + 8);", w);
    }
}
