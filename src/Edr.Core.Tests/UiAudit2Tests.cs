using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Edr.Core;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit2Tests
{
    private static Rec R(string json) => new((JsonObject)JsonNode.Parse(json)!);

    private static List<TrayAction> Acts(Row r, bool own = true) => ActionBuilder.For([r], _ => null, _ => null, _ => false, _ => own, _ => false);

    private static Row App(string name, string id = "Vendor.App") =>
        new() { Kind = "app", Sec = "apps", Cols = [], Entry = R($$"""{"process":"{{name}}","appId":"{{id}}","version":"1.0","latest":"2.0"}""") };

    private static Row Cve(string pkg) =>
        new() { Kind = "cve", Sec = "cve", Cols = [], Entry = R($$"""{"package":"{{pkg}}","version":"1.0","fixed":"1.1","cve":"CVE-2026-1","python":"py"}""") };

    [Fact]
    public void App_and_cve_rows_offer_uninstall_and_pip_itself_is_kept()
    {
        Assert.Contains(Acts(App("7-Zip 26.05 (x64)")), a => a.Kind == ActionKind.Uninstall && a.Enabled && a.Label.StartsWith("Uninstall 7-Zip", StringComparison.Ordinal));
        Assert.Contains(Acts(Cve("requests")), a => a.Kind == ActionKind.Uninstall && a.Enabled && a.Label == "Uninstall requests (pip)...");
        Assert.Contains(Acts(Cve("pip")), a => a.Kind == ActionKind.Uninstall && !a.Enabled);
        Assert.Contains(Acts(Cve("requests"), own: false), a => a.Kind == ActionKind.Uninstall && !a.Enabled);
        var two = ActionBuilder.For([App("A app"), App("B app", "B.B")], _ => null, _ => null, _ => false, _ => true, _ => false);
        Assert.DoesNotContain(two, a => a.Kind == ActionKind.Uninstall);
    }

    [Theory]
    [InlineData(0x8A15008E, WingetFix.Manual, true)]
    [InlineData(0x8A150014, WingetFix.Manual, true)]
    [InlineData(0x8A15010D, WingetFix.Reinstall, true)]
    [InlineData(0x80073D28, WingetFix.AsAdmin, true)]
    [InlineData(0x8A150101, WingetFix.CloseApp, false)]
    [InlineData(0x8A15010C, WingetFix.None, false)]
    [InlineData(0x8A150011, WingetFix.TryAgain, false)]
    public void Winget_results_seen_on_this_pc_get_a_reason_and_a_fix(uint code, WingetFix fix, bool permanent)
    {
        var o = WingetResult.Explain(unchecked((int)code));
        Assert.False(o.Ok);
        Assert.Equal(fix, o.Fix);
        Assert.Equal(permanent, o.Permanent);
        Assert.True(WingetResult.Explain(0).Ok);
        Assert.Contains("0x12345678", WingetResult.Explain(0x12345678).Why, StringComparison.Ordinal);
    }

    [Fact]
    public void A_failed_app_update_offers_the_fix_instead_of_the_same_update_again()
    {
        var row = App("Windows Subsystem for Linux", "Microsoft.WSL");
        WingetFailure? Fail(uint code) => new("2.0", code, "2026-11-15 18:09");
        var admin = ActionBuilder.For([row], _ => null, _ => null, _ => false, _ => true, _ => false, _ => Fail(0x80073D28));
        Assert.Equal(ActionKind.UpdateAppAdmin, admin.First(a => a.Primary).Kind);
        Assert.Contains(admin, a => a.Kind == ActionKind.UpdateApp && !a.Primary);
        var fresh = ActionBuilder.For([row], _ => null, _ => null, _ => false, _ => true, _ => false, _ => Fail(0x8A15010D));
        Assert.Contains(fresh, a => a.Kind == ActionKind.InstallAppFresh && a.Primary);
        Assert.Contains(fresh, a => a.Kind == ActionKind.Uninstall && a.Primary);
        foreach (var code in new uint[] { 0x8A15008E, 0x8A150014 })
        {
            var manual = ActionBuilder.For([row], _ => null, _ => null, _ => false, _ => true, _ => false, _ => Fail(code));
            Assert.Equal(ActionKind.OpenAppDownload, manual.First(a => a.Primary).Kind);
            Assert.DoesNotContain(manual, a => a.Kind == ActionKind.InstallAppFresh);
            Assert.Contains(manual, a => a.Kind == ActionKind.UpdateApp && !a.Primary);
        }
        var none = ActionBuilder.For([row], _ => null, _ => null, _ => false, _ => true, _ => false, _ => null);
        Assert.Equal(ActionKind.UpdateApp, none.First(a => a.Primary).Kind);
    }

    [Fact]
    public void An_app_winget_cannot_update_opens_the_publishers_download_page()
    {
        string[] pwsh = ["Found PowerShell [Microsoft.PowerShell]", "Version: 7.7.0.0", "Publisher Url: https://github.com/PowerShell/PowerShell/",
                         "Homepage: https://microsoft.com/PowerShell", "  Installer Url: https://github.com/PowerShell/PowerShell/releases/download/v7.7.0/PowerShell-7.7.0.msixbundle"];
        Assert.Equal("https://github.com/PowerShell/PowerShell/releases/latest", WingetPage.Pick(pwsh, "PowerShell"));
        string[] epic = ["Found Epic Online Services [EpicGames.EpicOnlineServices]", "Homepage: https://onlineservices.epicgames.com/sdk",
                         "  Installer Url: https://onlineservices.epicgames.com/api/cosmos/sdk/download?archive_id=870"];
        Assert.Equal("https://onlineservices.epicgames.com/sdk", WingetPage.Pick(epic, "Epic Online Services"));
        string[] unsafeOnly = ["Homepage: http://example.com/", "Publisher Url: https://user:pw@example.com/", "Package Url: javascript:alert(1)", "Release Notes Url: https://exa mple.com/"];
        Assert.StartsWith("https://www.bing.com/search?q=My%20App%20official%20download", WingetPage.Pick(unsafeOnly, "My App"), StringComparison.Ordinal);
        Assert.StartsWith("https://www.bing.com/search?q=", WingetPage.Pick([], "A&B"), StringComparison.Ordinal);
        Assert.DoesNotContain("&B", WingetPage.Pick([], "A&B"), StringComparison.Ordinal);
        Assert.Null(WingetPage.GitHubReleases("https://github.com/only"));
        Assert.Null(WingetPage.GitHubReleases("https://gitlab.com/a/b"));
    }

    [Fact]
    public void Only_elevated_actions_wait_while_an_administrator_request_runs()
    {
        foreach (var k in new[] { ActionKind.Flag, ActionKind.Allow, ActionKind.BanIp, ActionKind.RemoveAllow, ActionKind.TrustApp, ActionKind.IgnoreCve, ActionKind.UpdateTool })
            Assert.True(ActionBuilder.NeedsAdmin(k), k.ToString());
        foreach (var k in new[] { ActionKind.MarkReviewed, ActionKind.ItWasMe, ActionKind.CopyDetails, ActionKind.ExplainForDummies, ActionKind.Uninstall, ActionKind.UpdateApp })
            Assert.False(ActionBuilder.NeedsAdmin(k), k.ToString());
    }

    private static readonly Func<IReadOnlyList<MsixEntry>> NoMsix = () => [];

    [Fact]
    public void A_classic_program_runs_its_own_uninstaller_and_msi_is_always_uninstall()
    {
        var exists = (string p) => p is @"C:\Program Files\7-Zip\Uninstall.exe" or @"C:\Program Files\My App\uninst.exe";
        var arp = new List<ArpEntry>
        {
            new("7-Zip", "7-Zip 26.05 (x64)", "26.05", "\"C:\\Program Files\\7-Zip\\Uninstall.exe\"", false, false, false),
            new("{11111111-2222-3333-4444-555555555555}", "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40", "14.40", "MsiExec.exe /I{11111111-2222-3333-4444-555555555555}", false, false, true),
            new("MyApp", "My App", "3.0", @"C:\Program Files\My App\uninst.exe /S --remove", true, false, false),
            new("Locked", "Locked Tool", "1", "\"C:\\x\\u.exe\"", false, true, false),
        };
        var p = Uninstaller.Resolve("7-Zip 26.05 (x64)", "7zip.7zip", "26.05", arp, NoMsix, exists);
        Assert.Equal(UninstallWhere.Program, p.Where);
        Assert.Equal(@"C:\Program Files\7-Zip\Uninstall.exe", p.File);
        Assert.Equal("", p.Arguments);

        var msi = Uninstaller.Resolve("Microsoft Visual C++ 2015-2022 Redistributable (x…", "Microsoft.VCRedist.2015+.x64", "14.40", arp, NoMsix, exists);
        Assert.Equal(UninstallWhere.Program, msi.Where);
        Assert.EndsWith(@"\msiexec.exe", msi.File, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("/x {11111111-2222-3333-4444-555555555555}", msi.Arguments);

        var unquoted = Uninstaller.Resolve("my app", "", "", arp, NoMsix, exists);
        Assert.Equal(@"C:\Program Files\My App\uninst.exe", unquoted.File);
        Assert.Equal("/S --remove", unquoted.Arguments);

        var locked = Uninstaller.Resolve("Locked Tool", "", "", arp, NoMsix, exists);
        Assert.Equal(UninstallWhere.InstalledApps, locked.Where);
        Assert.Equal(Uninstaller.InstalledAppsUri, locked.File);
    }

    [Fact]
    public void Store_apps_features_and_unknown_apps_open_the_right_windows_page()
    {
        var msix = () => (IReadOnlyList<MsixEntry>)[new MsixEntry("Microsoft.WindowsTerminal_1.23.0.0_x64__8wekyb3d8bbwe", "Windows Terminal"),
                                                    new MsixEntry("SpotifyAB.SpotifyMusic_1.2.3.0_x86__zpdnekdrzrea0", "Spotify Music")];
        var term = Uninstaller.Resolve("Windows Terminal", "Microsoft.WindowsTerminal", "1.22", [], msix, _ => false);
        Assert.Equal(UninstallWhere.StoreApp, term.Where);
        Assert.Equal("ms-settings:appsfeatures-app?Microsoft.WindowsTerminal_8wekyb3d8bbwe", term.File);
        Assert.Equal(UninstallWhere.StoreApp, Uninstaller.Resolve("Spotify Music", "9NCBCSZSJRSB", "", [], msix, _ => false).Where);

        var feature = Uninstaller.Resolve("Windows PowerShell 2.0", "", "", [], NoMsix, _ => false);
        Assert.Equal(UninstallWhere.WindowsFeature, feature.Where);
        Assert.EndsWith(@"\OptionalFeatures.exe", feature.File, StringComparison.OrdinalIgnoreCase);
        var wslApp = Uninstaller.Resolve("Windows Subsystem for Linux", "Microsoft.WSL", "2.6.1.0",
            [new("{AAAAAAAA-2222-3333-4444-555555555555}", "Windows Subsystem for Linux", "2.6.1.0", "MsiExec.exe /X{AAAAAAAA-2222-3333-4444-555555555555}", false, false, true)], NoMsix, _ => false);
        Assert.Equal(UninstallWhere.Program, wslApp.Where);
        var cap = Uninstaller.Resolve("OpenSSH Client", "", "", [], NoMsix, _ => false);
        Assert.Equal((UninstallWhere.OptionalFeature, Uninstaller.OptionalFeaturesUri), (cap.Where, cap.File));

        var unknown = Uninstaller.Resolve("Mystery App", "Mystery.App", "", [], NoMsix, _ => false);
        Assert.Equal((UninstallWhere.InstalledApps, Uninstaller.InstalledAppsUri), (unknown.Where, unknown.File));
        Assert.False(Uninstaller.NameMatches("Short…", "Shortcut Manager"));
        Assert.True(Uninstaller.NameMatches("  7-Zip   26.05 (x64) ", "7-zip 26.05 (X64)"));
    }

    [Fact]
    public void Pip_uninstall_uses_a_safe_interpreter_and_lets_pip_ask_first()
    {
        var p = Uninstaller.ForPip(R("""{"package":"requests","python":"C:\\bad\";calc.exe"}"""))!;
        Assert.Equal(UninstallWhere.Pip, p.Where);
        Assert.Equal("py", p.File);
        Assert.Equal("-m pip uninstall requests", p.Arguments);
        Assert.DoesNotContain(" -y", p.Arguments, StringComparison.Ordinal);
        Assert.Null(Uninstaller.ForPip(R("""{"package":"setuptools"}""")));
        Assert.Null(Uninstaller.ForPip(R("""{"package":"evil & calc"}""")));
    }

    [Fact]
    public void Uninstall_strings_are_split_without_a_shell()
    {
        Assert.Equal((@"C:\a b\u.exe", "/x"), Uninstaller.SplitCommand("\"C:\\a b\\u.exe\" /x", _ => false));
        Assert.Null(Uninstaller.ProgramCommand(new("k", "n", "", "\"C:\\gone\\u.exe\"", false, false, false), _ => false));
        Assert.Null(Uninstaller.ProgramCommand(new("k", "n", "", "", false, false, false), _ => true));
        Assert.Equal("@{Microsoft.WindowsCalculator_11.2607.0.0_x64__8wekyb3d8bbwe?ms-resource://Microsoft.WindowsCalculator/resources/AppStoreName}",
            Uninstaller.IndirectSource("Microsoft.WindowsCalculator_11.2607.0.0_x64__8wekyb3d8bbwe", "ms-resource:AppStoreName"));
        Assert.Equal("Plain", Uninstaller.IndirectSource("X_1_x64__p", "Plain"));
    }

    [Fact]
    public void This_pc_installed_programs_can_be_read_without_administrator_rights()
    {
        var arp = Uninstaller.ReadArp();
        Assert.NotEmpty(arp);
        Assert.All(arp, e => Assert.False(string.IsNullOrWhiteSpace(e.DisplayName)));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var msix = Uninstaller.ReadMsix();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"reading Store apps took {sw.Elapsed}");
        TestContext.Current.SendDiagnosticMessage($"ARP entries: {arp.Count}, MSIX packages: {msix.Count} (named: {msix.Count(m => m.DisplayName.Length > 0)}) in {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void Event_log_state_is_read_from_wevtutil_and_the_task_scheduler_log_exists_here()
    {
        Assert.False(WinEventLogs.ParseEnabled("name: Microsoft-Windows-TaskScheduler/Operational\r\nenabled: false\r\ntype: Operational\r\n"));
        Assert.True(WinEventLogs.ParseEnabled("name: x\nenabled: true\n"));
        Assert.Null(WinEventLogs.ParseEnabled("Failed to read configuration for log x."));
        Assert.Contains("Microsoft-Windows-TaskScheduler/Operational", WinEventLogs.TurnOn);
        Assert.NotNull(WinEventLogs.IsEnabled("Microsoft-Windows-TaskScheduler/Operational"));
    }

    [Fact]
    public void Archive_queries_stay_within_the_event_log_xpath_limit()
    {
        Assert.Equal("*[System[(EventID=1 or (EventID>=3 and EventID<=5) or EventID=9)]]", Edr.Engine.EventArchive.Ids(9, 3, 4, 5, 1, 4));
        foreach (var s in Edr.Engine.EventArchive.Sources)
            Assert.True(Edr.Engine.EventArchive.Operators(s.XPath) <= 22, $"{s.Key}: {Edr.Engine.EventArchive.Operators(s.XPath)} operators in {s.XPath}");
        var sec = Edr.Engine.EventArchive.Sources.First(s => s.Key == "security").XPath;
        var r = Tools.RunCapture(Path.Combine(EdrPaths.System32, "wevtutil.exe"), ["qe", "System", "/q:" + sec, "/c:1"], EdrPaths.System32, 30, TestContext.Current.CancellationToken);
        Assert.True(r.Exit == 0, $"wevtutil rejected the security query: {r.Exit} {r.Output}");
    }

    [Fact]
    public void Incidents_no_longer_promise_an_unshipped_blocking_mode()
    {
        foreach (var e in new[] { R("""{"blade":"realtime","rule":"LSASS memory dump","severity":"Critical"}"""), R("""{"blade":"yara"}"""), R("""{"blade":"wail2ban","kind":"login"}""") })
        {
            var (now, future) = Plain.Outcome(e);
            Assert.DoesNotContain("planned", now + future, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Blocking mode", now + future, StringComparison.Ordinal);
        }
    }

    private static string Repo()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return d.FullName;
        throw new DirectoryNotFoundException("repository root");
    }

    [Fact]
    public void Module_tags_and_severity_pills_are_readable_in_both_themes()
    {
        var ui = File.ReadAllText(Path.Combine(Repo(), "src", "Edr.Tray", "Views", "Ui.cs"));
        var found = 0;
        foreach (Match m in Regex.Matches(ui, @"SolidColorBrush (Mod\w+|SevHigh) = Themed\(""(#\w{6})"", ""(#\w{6})""\)"))
        {
            found++;
            foreach (var (color, backs) in new[] { (m.Groups[2].Value, new[] { "#1E2C47", "#1A2740", "#23395F", "#172238", "#263859" }),
                                                   (m.Groups[3].Value, new[] { "#FFFFFF", "#F6F8FC", "#DCE7FA", "#EEF2F8", "#F0F4FA" }) })
                foreach (var bg in backs)
                {
                    var tinted = Blend(color, bg, 0x2E / 255.0);
                    Assert.True(Contrast(color, tinted) >= 4.5, $"{m.Groups[1].Value} {color} on {bg}: {Contrast(color, tinted):0.00}:1");
                }
        }
        Assert.Equal(7, found);
        Assert.DoesNotContain("Brush(\"#6E9BF0\")", ui, StringComparison.Ordinal);
        Assert.DoesNotContain("Brush(\"#FF7A45\")", ui, StringComparison.Ordinal);
    }

    private static int[] Rgb(string h) => [int.Parse(h[1..3], NumberStyles.HexNumber), int.Parse(h[3..5], NumberStyles.HexNumber), int.Parse(h[5..7], NumberStyles.HexNumber)];

    private static string Blend(string fg, string bg, double a)
    {
        var f = Rgb(fg);
        var b = Rgb(bg);
        return "#" + string.Concat(Enumerable.Range(0, 3).Select(i => ((int)Math.Round(a * f[i] + (1 - a) * b[i])).ToString("X2", CultureInfo.InvariantCulture)));
    }

    private static double Contrast(string a, string b)
    {
        static double L(string hex)
        {
            var c = Rgb(hex).Select(v => v / 255.0).Select(v => v <= 0.03928 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4)).ToArray();
            return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
        }
        var (x, y) = (L(a), L(b));
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }
}
