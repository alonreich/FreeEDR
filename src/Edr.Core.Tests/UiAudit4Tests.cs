using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit4Tests
{
    private static Rec R(string json) => new((JsonObject)JsonNode.Parse(json)!);

    private static string Repo(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return Path.Combine(d!.FullName, rel);
    }

    [Theory]
    [InlineData("GameInputRedistService", "", true, false)]
    [InlineData("GameManagerService3", "", true, false)]
    [InlineData("gamingservices", @"C:\Program Files\WindowsApps\Microsoft.GamingServices\GamingServices.exe", true, false)]
    [InlineData("GameBar", "", true, false)]
    [InlineData("SteamGame", @"D:\Steam\steamapps\common\X\x.exe", false, false)]
    [InlineData("FortniteClient-Win64-Shipping", @"C:\Program Files\Epic Games\Fortnite\x.exe", true, true)]
    [InlineData("hl2", @"D:\Steam\steamapps\common\Half-Life 2\hl2.exe", true, true)]
    [InlineData("MyGame", "", true, true)]
    [InlineData("colleague", "", true, false)]
    public void Games_are_told_apart_from_background_services(string name, string path, bool window, bool game) =>
        Assert.Equal(game, Win32.IsGameHeuristic(name, path, window));

    [Fact]
    public void Ask_AI_sends_the_whole_story_with_accounts_and_secrets_hidden()
    {
        var e = R("""{"id":"a1","blade":"wail2ban","title":"Someone signed in from the internet","severity":"High","ip":"203.0.113.77","user":"PC1\\user2","logonType":"10","time":"2026-11-16 10:00:00","detail":"net user bob Secr3t! /add\nsecond line"}""");
        var related = new[]
        {
            R("""{"id":"a2","blade":"wail2ban","title":"Failed sign-in","severity":"Low","ip":"203.0.113.77","time":"2026-11-16 09:58:00"}"""),
            R("""{"id":"a3","blade":"wail2ban","title":"Failed sign-in","severity":"Low","ip":"203.0.113.77","time":"2026-11-16 09:59:00"}"""),
        };
        var prompt = ExplainPrompt.Build(e, DateTimeOffset.Now, related);
        Assert.Contains("=== EVERY RECORDED FIELD OF THIS ALERT ===", prompt);
        Assert.Contains("logonType: 10", prompt);
        Assert.DoesNotContain("user2", prompt);
        Assert.DoesNotContain("PC1", prompt);
        Assert.DoesNotContain("Secr3t!", prompt);
        Assert.Contains("<account-1>", prompt);
        Assert.Contains("second line", prompt);
        Assert.Contains("=== ACTIVITY FROM X.X.113.77 ===", prompt);
        Assert.Contains("2 x Failed sign-in (first 2026-11-16 09:58:00, last 2026-11-16 09:59:00)", prompt);
    }

    [Fact]
    public void Ask_AI_no_longer_stops_for_a_review_and_hands_the_question_over()
    {
        var c = File.ReadAllText(Repo(@"src\Edr.Tray\Controller.cs"));
        Assert.DoesNotContain("Dialogs.Review", c);
        Assert.Contains("AiAutoPaste.RunAsync(prompt, ai.Markers", c);
        Assert.DoesNotContain("Review(", File.ReadAllText(Repo(@"src\Edr.Tray\Views\Dialogs.cs")));
        Assert.All(ExplainPrompt.Providers, p => Assert.NotEmpty(p.Markers));
    }

    [Theory]
    [InlineData("chrome.exe", true)]
    [InlineData("msedge.exe", true)]
    [InlineData("firefox.exe", true)]
    [InlineData("notepad.exe", false)]
    [InlineData("WINWORD.EXE", false)]
    [InlineData("FreeEDR-Tray.exe", false)]
    public void Only_browsers_receive_the_keystrokes(string exe, bool ok) => Assert.Equal(ok, AiAutoPaste.IsBrowser(exe));

    [Fact]
    public void The_default_browser_counts_as_a_browser() => Assert.True(AiAutoPaste.IsBrowser("superbrowser.exe", @"C:\x\SuperBrowser.exe"));

    [Theory]
    [InlineData("ChatGPT - Google Chrome", true)]
    [InlineData("Google Gemini - Microsoft Edge", false)]
    [InlineData("New Tab - Google Chrome", false)]
    [InlineData("Log in - ChatGPT - Google Chrome", false)]
    [InlineData("", false)]
    public void Only_the_chat_page_title_counts(string title, bool ok) => Assert.Equal(ok, AiAutoPaste.IsChatTitle(title, ["ChatGPT"]));

    [Theory]
    [InlineData("Message ChatGPT", "prompt-textarea", false, true)]
    [InlineData("Email address", "email", false, false)]
    [InlineData("Enter a prompt here", "", false, true)]
    [InlineData("Password", "", true, false)]
    [InlineData("Phone number", "phone", false, false)]
    public void Sign_in_fields_are_never_typed_into(string name, string id, bool password, bool ok) =>
        Assert.Equal(ok, AiAutoPaste.IsSafeField(name, id, password));

    [Fact]
    public void The_paste_check_looks_for_a_real_line_of_the_question()
    {
        var prompt = ExplainPrompt.Build(R("""{"blade":"realtime","title":"x","severity":"Low"}"""), DateTimeOffset.Now);
        var s = AiAutoPaste.Snippet(prompt);
        Assert.True(s.Length >= 12);
        Assert.Contains(s, prompt);
    }

    [Fact]
    public void Setup_problem_notifications_use_the_level_Setup_sends()
    {
        Assert.Contains("--toast-level {2}", File.ReadAllText(Repo(@"src\Edr.Setup\Installer.cs")));
        Assert.Contains("Value(\"--toast-level\")", File.ReadAllText(Repo(@"src\Edr.Tray\Program.cs")));
        Assert.Contains("ToastLevel is \"Error\" or \"Warning\" ? \"reminder\"", File.ReadAllText(Repo(@"src\Edr.Tray\App.axaml.cs")));
    }

    [Fact]
    public void Tray_fixes_stay_in_place()
    {
        var list = File.ReadAllText(Repo(@"src\Edr.Tray\Views\ListPage.cs"));
        Assert.Contains("No row in this tab matches", list);
        Assert.Contains("Clear search and filters", list);
        Assert.Contains("Key.Escape", list);
        Assert.Contains("CountIf", list);
        var main = File.ReadAllText(Repo(@"src\Edr.Tray\MainWindow.axaml.cs"));
        Assert.Contains("last check-in", main);
        Assert.Contains("CountIf: r => r.NeedsYou", main);
        var settings = File.ReadAllText(Repo(@"src\Edr.Tray\Views\SettingsPage.cs"));
        Assert.Contains("DropDownOpened += (_, _) => RefreshRunningApps()", settings);
        Assert.Contains("DropDownClosed += (_, _) => AddChosenApp()", settings);
        Assert.DoesNotContain("addBtn.Focus()", settings);
        Assert.Contains("SetName(_quietCustom", settings);
        Assert.Contains("SetName(_runningAppsCombo", settings);
        Assert.Contains("is already in the list", settings);
        Assert.Contains("await Task.Run(Win32.RunningApplications)", settings);
    }
}
