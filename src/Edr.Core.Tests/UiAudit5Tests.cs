using System.Text.Json.Nodes;
using Edr.Core;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit5Tests
{
    private static Rec R(string json) => new((JsonObject)JsonNode.Parse(json)!);

    private static readonly string Sys32 = EdrPaths.System32;

    [Fact]
    public void Broad_allows_of_windows_tools_and_unsigned_user_files_are_flagged_as_risky()
    {
        Assert.NotNull(AllowRisk.Of("realtime", R($$"""{"rule":"*","image":"{{J(Sys32)}}\\rundll32.exe"}""")));
        Assert.NotNull(AllowRisk.Of("realtime", R($$"""{"rule":"*","image":"{{J(Sys32)}}\\WindowsPowerShell\\v1.0\\powershell.exe"}""")));
        Assert.NotNull(AllowRisk.Of("realtime", R("""{"rule":"*","image":"C:\\Users\\me\\Downloads\\Tool.exe"}""")));
        Assert.NotNull(AllowRisk.Of("sigma", R("""{"title":"Suspicious Encoded PowerShell Command Line"}""")));
        Assert.Null(AllowRisk.Of("realtime", R($$"""{"rule":"*","image":"{{J(Sys32)}}\\rundll32.exe","parent":"C:\\Windows\\System32\\svchost.exe","chain":"C:\\Windows\\System32\\services.exe"}""")));
        Assert.Null(AllowRisk.Of("realtime", R("""{"rule":"*","image":"C:\\Users\\me\\AppData\\Local\\App\\app.exe","signer":"Contoso Ltd"}""")));
        Assert.Null(AllowRisk.Of("realtime", R("""{"rule":"*","image":"C:\\Program Files\\Razer\\*","profile":"razer"}""")));
        Assert.Null(AllowRisk.Of("sigma", R("""{"title":"X","image":"C:\\Tools\\x.exe","parent":"C:\\Tools\\y.exe"}""")));
    }

    [Fact]
    public void The_default_allow_is_the_exact_chain_and_matches_only_that_chain()
    {
        var e = R("""{"blade":"realtime","rule":"Encoded PowerShell command","process":"C:\\Windows\\System32\\calc.exe","parent":"C:\\Program Files\\PowerShell\\7\\pwsh.exe","ancestors":["C:\\Users\\me\\AppData\\Local\\AnthropicClaude\\app-1.2.3\\claude.exe","C:\\Windows\\explorer.exe"]}""");
        var op = ActionBuilder.AllowOp(e, "default", _ => null)!;
        Assert.Equal("Encoded PowerShell command", op.Str("rule"));
        Assert.Equal(1, op.Int("ancestors"));
        Assert.Equal(@"C:\Users\me\AppData\Local\AnthropicClaude\*\claude.exe|C:\Windows\explorer.exe", op.Str("chain"));
        Assert.True(PatternRules.IsValidOp(op), op.ToJsonString());
        op.Remove("action");
        op.Remove("blade");
        var allow = new[] { op };
        IReadOnlyList<string> Same(int n) => new[] { @"C:\Program Files\PowerShell\7\pwsh.exe", @"C:\Users\me\AppData\Local\AnthropicClaude\app-1.3.0\claude.exe", @"C:\Windows\explorer.exe" }.Take(n).ToList();
        IReadOnlyList<string> Other(int n) => new[] { @"C:\Program Files\PowerShell\7\pwsh.exe", @"C:\Users\me\Downloads\evil.exe", @"C:\Windows\explorer.exe" }.Take(n).ToList();
        Assert.NotNull(Detection.RealtimeExcluded([], allow, "Encoded PowerShell command", @"C:\Windows\System32\calc.exe", @"C:\Program Files\PowerShell\7\pwsh.exe", "", Same, NoSigners.Instance));
        Assert.Null(Detection.RealtimeExcluded([], allow, "Encoded PowerShell command", @"C:\Windows\System32\calc.exe", @"C:\Program Files\PowerShell\7\pwsh.exe", "", Other, NoSigners.Instance));
        Assert.Null(Detection.RealtimeExcluded([], allow, "Another rule", @"C:\Windows\System32\calc.exe", @"C:\Program Files\PowerShell\7\pwsh.exe", "", Same, NoSigners.Instance));
        Assert.Null(Detection.RealtimeExcluded([], allow, "Encoded PowerShell command", @"C:\Windows\System32\notepad.exe", @"C:\Program Files\PowerShell\7\pwsh.exe", "", Same, NoSigners.Instance));
    }

    [Fact]
    public void A_chain_needs_a_parent_and_specific_steps()
    {
        Assert.True(PatternRules.IsValidChain(@"C:\Tools\a.exe|C:\Windows\explorer.exe", @"C:\Tools\b.exe"));
        Assert.False(PatternRules.IsValidChain(@"C:\Tools\a.exe", ""));
        Assert.False(PatternRules.IsValidChain(@"*|C:\Tools\a.exe", @"C:\Tools\b.exe"));
        Assert.False(PatternRules.IsValidChain(string.Join('|', Enumerable.Repeat(@"C:\Tools\a.exe", PatternRules.MaxChain + 1)), @"C:\Tools\b.exe"));
        Assert.True(Detection.ChainMatches("", []));
        Assert.False(Detection.ChainMatches(@"C:\a.exe|C:\b.exe", [@"C:\a.exe"]));
    }

    [Fact]
    public void Broad_allow_actions_are_marked_for_the_risk_dialog_and_the_exact_chain_is_not()
    {
        var e = R("""{"blade":"realtime","rule":"Encoded PowerShell command","process":"C:\\Windows\\System32\\rundll32.exe","parent":"C:\\Tools\\b.exe"}""");
        Assert.True(ActionBuilder.IsBroad(new TrayAction(ActionKind.AllowProgram, ""), e));
        Assert.True(ActionBuilder.IsBroad(new TrayAction(ActionKind.AllowParent, ""), e));
        Assert.True(ActionBuilder.IsBroad(new TrayAction(ActionKind.AllowRule, ""), e));
        Assert.False(ActionBuilder.IsBroad(new TrayAction(ActionKind.Allow, ""), e));
        Assert.Equal("b.exe \u203A rundll32.exe", ActionBuilder.ChainText(e));
    }

    [Fact]
    public void A_versioned_python_runs_through_the_py_launcher()
    {
        Assert.Equal("py", ActionBuilder.PythonLauncher("python3.12").File);
        Assert.Equal(["-3.12"], ActionBuilder.PythonLauncher("python3.12").Pre);
        Assert.Equal("py", ActionBuilder.PythonLauncher("py").File);
        Assert.Empty(ActionBuilder.PythonLauncher(@"C:\Python313\python.exe").Pre);
        var plan = Uninstaller.ForPip(R("""{"package":"aiohttp","python":"python3.12"}"""))!;
        Assert.Equal("py", plan.File);
        Assert.StartsWith("-3.12 -m pip uninstall aiohttp", plan.Arguments);
    }

    [Fact]
    public void A_swapped_bank_account_is_caught_and_a_reformatted_one_is_not()
    {
        const string a = "DE89 3704 0044 0532 0130 00";
        const string b = "GB82WEST12345698765432";
        Assert.NotNull(ClipboardRules.Iban(a));
        Assert.Null(ClipboardRules.Iban("DE89 3704 0044 0532 0130 01"));
        var now = DateTime.Now;
        Assert.NotNull(ClipboardRules.Swap(a, now, b, now.AddSeconds(1), ownerIsForeground: false));
        Assert.Null(ClipboardRules.Swap(a, now, "DE89370400440532013000", now.AddSeconds(1), ownerIsForeground: false));
    }

    [Fact]
    public void Vpn_adapter_names_drop_filter_drivers()
    {
        const string raw = "Ethernet 2, NIC - 1-Fortinet NDIS 6.0 LightWeight Filter-0000, Local Area Connection* 6-WFP Native MAC Layer LightWeight Filter-0000, Local Area Connection* 6, Ethernet 2-QoS Packet Scheduler-0000";
        Assert.Equal("Ethernet 2", NetIdentity.CleanAdapter(raw));
        Assert.False(NetIdentity.IsVpnAdapter("Fortinet SSL VPN Virtual Ethernet Adapter-WFP Native MAC Layer LightWeight Filter-0000", "Ethernet 2-WFP Native MAC Layer LightWeight Filter-0000", System.Net.NetworkInformation.NetworkInterfaceType.Ethernet));
    }

    [Fact]
    public void Winget_show_fields_are_read()
    {
        var f = WingetPage.Fields(["Found Epic Online Services [EpicGames.EpicOnlineServices]", "Version: 4.3.1", "Publisher: Epic Games", "Description: The online service backend used by certain videogames.", "Homepage: https://onlineservices.epicgames.com/sdk", "Tags:", "  epic"]);
        Assert.Equal("Epic Online Services", f["Found"]);
        Assert.Equal("Epic Games", f["Publisher"]);
        Assert.StartsWith("The online service backend", f["Description"]);
    }

    [Fact]
    public void An_app_folder_comes_from_install_location_or_its_icon()
    {
        var a = new ArpEntry("k", "App", "1", "", false, false, false, "Pub", @"C:\Program Files\App");
        Assert.Equal(@"C:\Program Files\App", Uninstaller.FolderOf(a, d => d == @"C:\Program Files\App"));
        var b = new ArpEntry("k", "App", "1", "MsiExec.exe /X{1}", false, false, true, "Pub", "", "\"C:\\Tools\\App\\app.exe\",0");
        Assert.Equal(@"C:\Tools\App", Uninstaller.FolderOf(b, d => d == @"C:\Tools\App"));
    }

    [Fact]
    public void Repeating_freeedr_messages_share_one_key()
    {
        Assert.Equal(ModelBuilder.MessageKey("Network threat lists check failed: network check loop"), ModelBuilder.MessageKey("Network threat lists works again: network check loop"));
        Assert.NotEqual(ModelBuilder.MessageKey("Trusted: a.exe"), ModelBuilder.MessageKey("Trusted: b.exe"));
    }

    [Fact]
    public void The_full_chain_is_listed_top_down_with_pids()
    {
        var e = R("""{"blade":"realtime","process":"C:\\c.exe","pid":"30","parent":"C:\\b.exe","parentPid":"20","ancestors":["C:\\a.exe","C:\\root.exe"],"ancestorPids":[10,5]}""");
        var l = ActionBuilder.Lineage(e);
        Assert.Equal([@"C:\root.exe", @"C:\a.exe", @"C:\b.exe", @"C:\c.exe"], l.Select(x => x.Path));
        Assert.Equal(["5", "10", "20", "30"], l.Select(x => x.Pid));
    }

    [Fact]
    public void A_cve_row_can_open_its_package_folder()
    {
        var old = ActionBuilder.DirExists;
        try
        {
            ActionBuilder.DirExists = d => d == @"C:\Py\Lib\site-packages\aiohttp";
            Assert.Equal(@"C:\Py\Lib\site-packages\aiohttp", ActionBuilder.CveFolder(R("""{"package":"aiohttp","path":"C:/Py/Lib/site-packages/aiohttp-3.13.3.dist-info/METADATA"}""")));
        }
        finally { ActionBuilder.DirExists = old; }
    }

    private static string J(string s) => s.Replace("\\", "\\\\");
}
