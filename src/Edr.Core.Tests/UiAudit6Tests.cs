using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit6Tests
{
    private static Rec R(string json) => new((JsonObject)JsonNode.Parse(json)!);

    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static Row Exposure(int port) =>
        new() { Kind = "event", Sec = "wail2ban", Cols = [], Ev = R($$"""{"id":"e{{port}}","blade":"exposure","severity":"High","title":"x is open to other networks (port {{port}})","port":{{port}}}"""), Group = [] };

    [Theory]
    [InlineData(3389)]
    [InlineData(445)]
    [InlineData(139)]
    public void Open_port_alerts_offer_to_close_the_port(int port)
    {
        var acts = ActionBuilder.For([Exposure(port)], _ => null, _ => null, _ => false, _ => true, _ => false);
        var close = Assert.Single(acts, a => a.Kind == ActionKind.CloseDoor);
        Assert.Equal(port.ToString(System.Globalization.CultureInfo.InvariantCulture), close.Arg);
        Assert.True(ActionBuilder.NeedsAdmin(ActionKind.CloseDoor));
        Assert.True(ActionBuilder.NeedsAdmin(ActionKind.OpenDoor));
    }

    [Fact]
    public void Close_and_open_requests_are_validated_by_port()
    {
        Assert.True(PatternRules.IsValidCommand(new JsonObject { ["action"] = "close-door", ["port"] = 445 }, out _));
        Assert.True(PatternRules.IsValidCommand(new JsonObject { ["action"] = "open-door", ["port"] = 3389 }, out _));
        Assert.False(PatternRules.IsValidCommand(new JsonObject { ["action"] = "close-door", ["port"] = 80 }, out _));
        Assert.False(PatternRules.IsValidCommand(new JsonObject { ["action"] = "close-door", ["port"] = 445, ["extra"] = "x" }, out _));
        Assert.DoesNotContain("close-door", PatternRules.InboxActions);
        Assert.False(RequestSummary.Weakens(new JsonObject { ["action"] = "close-door", ["port"] = 445 }));
        Assert.True(RequestSummary.Weakens(new JsonObject { ["action"] = "open-door", ["port"] = 445 }));
        Assert.Contains("Close port 445", RequestSummary.Build(new JsonObject { ["action"] = "close-door", ["port"] = 445 }).Text);
    }

    [Theory]
    [InlineData(3389, "Remote Desktop")]
    [InlineData(445, "shared folders")]
    [InlineData(139, "old")]
    public void The_close_warning_says_what_stops_working_with_examples(int port, string word)
    {
        var w = Doors.Warning(port);
        Assert.Contains(word, w.Loses, StringComparison.OrdinalIgnoreCase);
        Assert.True(w.Examples.Length >= 2);
        var text = Doors.WarningText(port);
        Assert.Contains("every network", text);
        Assert.Contains("open it again", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Closed_port_rules_are_named_and_parsed_back()
    {
        Assert.Equal(445, Doors.PortOfRule(Doors.RuleName(445, "TCP")));
        Assert.Equal(3389, Doors.PortOfRule(Doors.RuleName(3389, "UDP")));
        Assert.Null(Doors.PortOfRule("FreeEDR closed door: TCP 80"));
        Assert.Null(Doors.PortOfRule(EdrPaths.FwRulePrefix + " 1.2.3.4"));
        Assert.Equal(["TCP", "UDP"], Doors.Protocols(3389));
    }

    [Fact]
    public void A_closed_port_is_no_longer_reported_and_app_container_rules_do_not_open_ports()
    {
        var smb = Sweep.ParseRule("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=445|Name=SMB|");
        var closed = Sweep.ParseRule($"v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=445|Name={Doors.RuleName(445, "TCP")}|");
        var store = Sweep.ParseRule("v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Name=Armoury Crate|PFN=B9ECED6F.ArmouryCrate_x|");
        var ban = Sweep.ParseRule($"v2.33|Action=Block|Active=TRUE|Dir=In|RA4=203.0.113.9|Name={EdrPaths.FwRulePrefix} 203.0.113.9|");
        Assert.Single(Sweep.Exposure([445], [smb]));
        Assert.Single(Sweep.Exposure([445], [smb, ban]));
        Assert.Empty(Sweep.Exposure([445], [smb, closed]));
        Assert.Empty(Sweep.Exposure([445], [store]));
        var detail = Sweep.Exposure([445], [smb, store]).Single()["detail"]!.GetValue<string>();
        Assert.DoesNotContain("Armoury", detail);
    }

    [Fact]
    public void Ask_AI_sends_by_itself_and_asks_for_a_full_story_picture()
    {
        Assert.Equal("gemini", ExplainPrompt.ProviderOf(null).Id);
        Assert.Contains(ExplainPrompt.Providers, p => p.Id == "claude");
        Assert.Contains(ExplainPrompt.Providers, p => p.Id == "chatgpt");
        Assert.All(ExplainPrompt.Providers, p => Assert.NotEmpty(p.InputHints));
        var prompt = ExplainPrompt.Build(R("""{"blade":"realtime","title":"x","severity":"High","pid":"42"}"""), DateTimeOffset.Now);
        Assert.Contains("6. PICTURE", prompt);
        Assert.Contains("PID", prompt);
        Assert.Contains("FULL file path", prompt);
        Assert.Contains("port", prompt);
        foreach (var f in new[] { @"src\Edr.Tray\Views\IncidentWindow.cs", @"src\Edr.Tray\Views\ActionBar.cs", @"src\Edr.Tray\Views\SettingsPage.cs", @"src\Edr.Tray\Views\HomePage.cs" })
            Assert.DoesNotContain("Paste it with Ctrl+V", Src(f), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("your user name and this PC's name", Src(@"src\Edr.Tray\Views\SettingsPage.cs"));
        Assert.Contains("Row(\"AI provider\"", Src(@"src\Edr.Tray\Views\SettingsPage.cs"));
        Assert.DoesNotContain("aiPrimary: true", Src(@"src\Edr.Tray\Views\IncidentWindow.cs"));
    }

    [Theory]
    [InlineData("", "", AiAutoPaste.AfterPaste.SendUnverified)]
    [InlineData("", "=== SYSTEM & FREEEDR CONTEXT === and more", AiAutoPaste.AfterPaste.Send)]
    [InlineData("my own text", "my own text", AiAutoPaste.AfterPaste.Stop)]
    [InlineData("", "something else", AiAutoPaste.AfterPaste.Stop)]
    public void A_long_paste_that_became_an_attachment_is_still_sent(string before, string after, AiAutoPaste.AfterPaste want) =>
        Assert.Equal(want, AiAutoPaste.Judge(before, after, "=== SYSTEM & FREEEDR CONTEXT ==="));

    [Fact]
    public void The_chat_box_is_picked_by_its_name_else_the_last_box()
    {
        Assert.Equal(1, AiAutoPaste.PickInput([("Search", "search"), ("Enter a prompt here", "")], ["Enter a prompt"]));
        Assert.Equal(1, AiAutoPaste.PickInput([("Search", ""), ("", "prompt-textarea"), ("Other", "")], ["prompt-textarea"]));
        Assert.Equal(2, AiAutoPaste.PickInput([("a", ""), ("b", ""), ("c", "")], ["nothing"]));
    }

    [Fact]
    public void The_welcome_tour_no_longer_asks_how_much_to_tell()
    {
        var d = Src(@"src\Edr.Tray\Views\Dialogs.cs");
        Assert.DoesNotContain("How much should FreeEDR tell you?", d);
        Assert.Contains("public string NotifyLevel => \"important\";", d);
    }

    [Fact]
    public void Labels_use_one_word_per_idea()
    {
        var mw = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("(\"all\", \"Alerts\")", mw);
        Assert.DoesNotContain("All Blades", mw);
        Assert.DoesNotContain("\"Whitelist\"", mw);
        Assert.DoesNotContain("\"Your allows\"", Src(@"src\Edr.Tray\Views\AllowedPage.cs"));
        Assert.Equal("Trust IP", Catalog.Section("wail2ban").Allow);
        Assert.DoesNotContain("high/critical", Src(@"src\Edr.Tray\Views\SettingsPage.cs"));
    }

    [Fact]
    public void Disabled_update_buttons_say_why_and_home_buttons_share_a_column()
    {
        var mw = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("ToolTip.SetShowOnDisabled(all, true);", mw);
        Assert.Contains("ToolTip.SetShowOnDisabled(fixAll, true);", mw);
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("SharedSizeGroup = \"needsButtons\"", home);
        Assert.Contains("Grid.SetIsSharedSizeScope(list, true);", home);
    }

    [Fact]
    public void Settings_text_wraps_inside_its_card()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("var addRow = Ui.Wrap(_quietCustom, addBtn, _runningAppsCombo);", s);
        Assert.Contains("Ui.Header(icon, Ui.T(title, \"h2\"), Ui.T(sub, \"muted\"))", s);
        Assert.Contains("Ui.Beside(restore,", s);
        Assert.Contains("Ui.Header(", Src(@"src\Edr.Tray\Views\UpdatePanel.cs"));
    }

    [Fact]
    public void Update_rows_find_the_apps_program_and_its_processes()
    {
        var vlc = new ArpEntry("k", "VLC media player", "3.0.24", "\"C:\\P\\VLC\\uninstall.exe\"", false, false, false, "VideoLAN", @"C:\P\VLC", @"C:\P\VLC\vlc.exe,0");
        Assert.Equal(@"C:\P\VLC\vlc.exe", ItemLocation.MainProgram(vlc, @"C:\P\VLC", _ => true, _ => []));
        var noIcon = vlc with { DisplayIcon = "" };
        (string, long)[] exes = [(@"C:\P\VLC\uninstall.exe", 900_000), (@"C:\P\VLC\vlc-cache-gen.exe", 10_000), (@"C:\P\VLC\vlc.exe", 200_000)];
        Assert.Equal(@"C:\P\VLC\vlc.exe", ItemLocation.MainProgram(noIcon, @"C:\P\VLC", _ => true, _ => exes));
        var helperIcon = vlc with { DisplayIcon = @"C:\P\VLC\uninstall.exe" };
        Assert.Equal(@"C:\P\VLC\vlc.exe", ItemLocation.MainProgram(helperIcon, @"C:\P\VLC", _ => true, _ => exes));
        Assert.Equal([12, 40], ItemLocation.PidsOf(@"C:\P\VLC\vlc.exe", [(40, @"c:\p\vlc\VLC.exe"), (12, @"C:\P\VLC\vlc.exe"), (7, @"C:\x.exe")]));
        Assert.Contains("running now: PID 12", new ItemLocation(@"C:\P\VLC\vlc.exe", @"C:\P\VLC", [12]).Text);
        Assert.Equal(@"C:\Py312\python.exe", ItemLocation.PythonOf(R("""{"path":"C:\\Py312\\Lib\\site-packages\\x-1.0.dist-info\\METADATA"}""")));
    }

    [Fact]
    public void Public_addresses_are_partly_hidden_but_always_told_apart()
    {
        var t = PromptMask.Ips("a 203.0.113.77 b 198.18.113.77 c 203.0.113.77 d 192.168.1.5 e 10.0.0.1 f 3.0.24 g 2001:db8:abcd:12::1:77 h 127.0.0.1");
        Assert.Contains("X.X.113.77", t);
        Assert.DoesNotContain("203.0.113.77", t);
        Assert.DoesNotContain("198.18.113.77", t);
        Assert.Contains("X.18.X.77", t);
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Matches(t, @"X\.X\.113\.77").Count);
        Assert.Contains("192.168.1.5", t);
        Assert.Contains("10.0.0.1", t);
        Assert.Contains("127.0.0.1", t);
        Assert.Contains("3.0.24", t);
        Assert.Contains("X:X:X:X:X:X:1:77", t);
    }

    [Fact]
    public void Paths_keep_every_folder_but_hide_the_person()
    {
        var t = PromptMask.Folders(@"C:\Users\user1\Desktop\Test.exe; C:\Users\user1\AppData\Roaming\x\y.dll; C:\Users\user1\AppData\Local\Temp\a.ps1; C:\Users\user5\Downloads\z.exe; C:\Users\Public\p.txt; D:\Users\user1\OneDrive - Contoso Ltd\doc.exe", null, "user1");
        Assert.Contains(@"%USERPROFILE%\Desktop\Test.exe", t);
        Assert.Contains(@"%APPDATA%\x\y.dll", t);
        Assert.Contains(@"%TEMP%\a.ps1", t);
        Assert.Contains(@"C:\Users\<user-2>\Downloads\z.exe", t);
        Assert.Contains(@"C:\Users\Public\p.txt", t);
        Assert.Contains(@"%USERPROFILE%\OneDrive - <organisation>\doc.exe", t);
        Assert.DoesNotContain("user1", t);
        Assert.DoesNotContain("Mia", t);
        var prompt = ExplainPrompt.Build(R("""{"blade":"realtime","title":"x","severity":"High","process":"C:\\Users\\user1\\Desktop\\Test.exe","pid":"4242","parent":"C:\\Windows\\explorer.exe","parentPid":"77"}"""), DateTimeOffset.Now, null, "user1", "PC1");
        Assert.Contains(@"%USERPROFILE%\Desktop\Test.exe  (PID 4242)", prompt);
        Assert.Contains(@"C:\Windows\explorer.exe  (PID 77)", prompt);
        Assert.Contains(PromptMask.Legend, prompt);
    }

    [Fact]
    public void Update_rows_offer_open_file_location()
    {
        var app = new Row { Kind = "app", Sec = "apps", Cols = [], Entry = R("""{"process":"VLC media player","appId":"VideoLAN.VLC","version":"3.0.20","latest":"3.0.24"}"""), Group = [] };
        var loc = new ItemLocation(@"C:\P\VLC\vlc.exe", @"C:\P\VLC", []);
        var acts = ActionBuilder.For([app], _ => null, _ => null, _ => false, _ => true, _ => false, null, _ => loc);
        Assert.Contains(acts, a => a.Kind == ActionKind.OpenLocation && a.Label == "Open file location" && a.Arg == loc.Program);
        var cve = new Row { Kind = "cve", Sec = "cve", Cols = [], Entry = R("""{"package":"x","version":"1","cve":"CVE-1"}"""), Group = [] };
        Assert.Contains(ActionBuilder.For([cve], _ => null, _ => null, _ => false, _ => true, _ => false, null, _ => new ItemLocation(@"C:\Py\python.exe", "", [])),
            a => a.Kind == ActionKind.OpenLocation && a.Arg == @"C:\Py\python.exe");
        Assert.Contains("_path", Src(@"src\Edr.Tray\Views\Ui.cs"));
    }

    [Fact]
    public void Scanners_run_at_low_priority_so_they_do_not_slow_other_programs()
    {
        var s = Src(@"src\Edr.Core\Native\Sandbox.cs");
        Assert.Contains("BelowNormalPriorityClass | (block is null", s);
        Assert.Contains("Background(pi.Process);", s);
        Assert.Contains("using var quiet = Sandbox.BackgroundThread();", Src(@"src\Edr.Engine\Scanner.cs"));
        Assert.Contains("Firewall.RemoveAllClosedDoors()", Src(@"src\Edr.Setup\Uninstaller.cs"));
    }
}
