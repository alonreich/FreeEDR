using System.Text.Json.Nodes;
using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit12Tests
{
    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static Rec R(string json) => Rec.Parse(json)!;

    private static string J(string s) => JsonValue.Create(s).ToJsonString();

    [Fact]
    public void Dev_tools_profile_trusts_only_Microsoft_signed_MSBuild_and_SDK_installers()
    {
        var p = Profiles.Get("dotnet-sdk");
        Assert.NotNull(p);
        Assert.Equal("dev", p!.Category);
        Assert.All(Profiles.Ops(p), op => Assert.True(PatternRules.IsValidOp(op), op.ToJsonString()));
        Assert.All(p.Entries.Where(e => e.List == "realtime"), e => Assert.Equal("Microsoft Corporation", e.Signer));
        Assert.Contains(p.Entries, e => e.List == "sigma" && e.Title == "Silenttrinity Stager Msbuild Activity");
        Assert.DoesNotContain(p.Entries, e => e.Rule == "*" || e.Title == "*");
    }

    [Fact]
    public void Claude_Code_profile_covers_the_new_launcher_command_exactly()
    {
        var p = Profiles.Get("claude-code")!;
        const string launcher = "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\"  -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = $null; try { if ($PSVersionTable.PSVersion.Major -ge 7) { $ErrorView = 0 } } catch {}; Invoke-Expression -Command $__claudeCodeScript\" ";
        Assert.Contains(p.Entries, e => e.Match == "exact" && Detection.DetailMatches(launcher, e.Detail, e.Match));
        Assert.DoesNotContain(p.Entries, e => e.Match == "exact" && Detection.DetailMatches(launcher + "; Invoke-WebRequest x", e.Detail, e.Match));
    }

    [Fact]
    public void Code_folder_is_the_common_folder_above_several_projects()
    {
        var old = ActionBuilder.IsProjectFolder;
        try
        {
            ActionBuilder.IsProjectFolder = d => Ps.Eq(d, @"C:\Studio");
            Assert.Equal(@"C:\Studio\", ActionBuilder.DevFolderOf(@"C:\Studio\tests\bin\testhost.exe"));
            Assert.Null(ActionBuilder.DevFolderOf(@"C:\Games\x\a.exe"));
            Row Ev(string parent) => new() { Kind = "event", Cols = [], Ev = R($"{{\"blade\":\"realtime\",\"process\":\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\",\"parent\":{J(parent)}}}") };
            var folders = ActionBuilder.CodeFolders([Ev(@"C:\Source_Code\KeyTool\build\bin\Build.exe"), Ev(@"C:\Source_Code\Cleaner\bin\clean.exe"), Ev(@"C:\Studio\tests\bin\testhost.exe")]);
            var f = Assert.Single(folders);
            Assert.Equal(@"C:\Source_Code\", f.Folder);
            Assert.Equal(["Cleaner", "KeyTool"], f.Projects);
            Assert.Equal(2, f.Rows.Count);
        }
        finally { ActionBuilder.IsProjectFolder = old; }
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("ActionBuilder.CodeFolders(", home);
        Assert.Contains("\"Trust this folder\"", home);
        Assert.Contains("Your code folder: {f.Folder}", home);
    }

    [Fact]
    public void Noise_budget_folds_repeats_after_twenty_a_day_into_one_summary_an_hour()
    {
        var b = new NoiseBudget();
        var t = new DateTime(2026, 12, 1, 8, 0, 0);
        for (var i = 0; i < NoiseBudget.Free; i++) Assert.Equal(0, b.Admit("k", t.AddSeconds(i)));
        Assert.Null(b.Admit("k", t.AddMinutes(1)));
        Assert.Null(b.Admit("k", t.AddMinutes(2)));
        Assert.Equal(2, b.Admit("k", t.AddMinutes(70)));
        Assert.Equal(0, b.Admit("other", t.AddMinutes(70)));
        Assert.Equal(0, b.Admit("k", t.AddHours(25)));
        Assert.True(NoiseBudget.Applies("realtime", "High", "Encoded PowerShell command", "Encoded PowerShell command"));
        Assert.False(NoiseBudget.Applies("realtime", "Critical", "x", "x"));
        Assert.False(NoiseBudget.Applies("ioc", "High", "x", ""));
        Assert.False(NoiseBudget.Applies("wail2ban", "High", "Successful login as a from 203.0.113.5", ""));
        Assert.False(NoiseBudget.Applies("realtime", "High", "LSASS memory dump", "LSASS memory dump"));
        Assert.Contains("Noise.Admit(", Src(@"src\Edr.Engine\Context.cs"));
    }

    [Fact]
    public void Folded_repeats_count_in_the_alert_total()
    {
        var x = new EdrInputs();
        x.Events.Add(R("{\"id\":\"a\",\"time\":\"2026-12-01 08:00:00\",\"blade\":\"realtime\",\"severity\":\"Medium\",\"title\":\"Windows script/LOLBin made a network connection\",\"rule\":\"Windows script/LOLBin made a network connection\",\"process\":\"C:\\\\Tools\\\\a.exe\",\"detail\":\"Connected to 198.51.100.7:443\"}"));
        x.Events.Add(R("{\"id\":\"b\",\"time\":\"2026-12-01 09:10:00\",\"blade\":\"realtime\",\"severity\":\"Medium\",\"title\":\"Windows script/LOLBin made a network connection\",\"rule\":\"Windows script/LOLBin made a network connection\",\"process\":\"C:\\\\Tools\\\\a.exe\",\"detail\":\"Connected to 198.51.100.7:443\",\"repeats\":40}"));
        var m = new ModelBuilder(x, NoSigners.Instance).Build();
        var row = Assert.Single(m.Sec["edr"].Rows[0]);
        Assert.Contains("(x42)", string.Join(" ", row.Cols));
    }

    [Fact]
    public void One_yes_covers_sign_ins_from_the_same_network_for_thirty_days()
    {
        Assert.Equal("203.0.113.0/24", SignInRules.NetworkOf("203.0.113.77"));
        Assert.True(SignInRules.IsLocalCaller("PC-ONE", "pc-one"));
        Assert.True(SignInRules.IsLocalCaller(@"\\PC-ONE", "PC-ONE"));
        Assert.False(SignInRules.IsLocalCaller("unknown", "PC-ONE"));
        var x = new EdrInputs();
        string Login(string id, string ip, string time) =>
            $"{{\"id\":\"{id}\",\"time\":\"{time}\",\"blade\":\"wail2ban\",\"severity\":\"High\",\"kind\":\"login\",\"user\":\"PC\\\\me\",\"ip\":\"{ip}\",\"title\":\"Successful login as PC\\\\me from {ip} (public internet)\"}}";
        x.Events.Add(R(Login("a", "203.0.113.10", "2026-12-01 08:00:00")));
        x.Events.Add(R(Login("b", "203.0.113.99", "2026-12-05 08:00:00")));
        x.Events.Add(R(Login("c", "198.51.100.4", "2026-12-05 09:00:00")));
        x.Events.Add(R(Login("d", "203.0.113.50", "2027-02-20 08:00:00")));
        x.Reviewed.Add("a");
        var mb = new ModelBuilder(x, NoSigners.Instance);
        Assert.Equal("203.0.113.0/24", mb.ConfirmedNetwork(x.Events[1]));
        Assert.Null(mb.ConfirmedNetwork(x.Events[2]));
        Assert.Null(mb.ConfirmedNetwork(x.Events[3]));
        var rows = mb.Build().Sec["wail2ban"].Rows[0];
        Assert.True(rows.Single(r => r.Key == "b").Muted);
        Assert.False(rows.Single(r => r.Key == "b").Pinned);
        Assert.True(rows.Single(r => r.Key == "c").Pinned);
    }

    [Fact]
    public void Engine_writes_vpn_logins_and_lockouts_typed_at_this_PC_as_low()
    {
        var w = Src(@"src\Edr.Engine\Wail2Ban.cs");
        Assert.Contains("SignInRules.IsLocalCaller(from, Environment.MachineName)", w);
        Assert.Contains("wrong passwords typed at this PC", w);
        Assert.Contains("through your VPN", w);
    }

    [Fact]
    public void Good_and_bad_lists_use_Trusted_Blocked_and_Dismiss_only()
    {
        foreach (var s in Catalog.Sections.Where(s => s.Key is "malware" or "edr" or "sigma" or "wail2ban"))
        {
            Assert.Equal("Blocked", s.Subs[1]);
            Assert.Equal("Trusted", s.Subs[2]);
            Assert.StartsWith("Block", s.Block);
        }
        foreach (var s in Catalog.Sections.Where(s => s.Key is "cve" or "apps")) Assert.Equal("Ignored for now", s.Subs[2]);
        var ui = string.Join("\n", new[] { @"src\Edr.Core\Actions.cs", @"src\Edr.Tray\MainWindow.axaml.cs", @"src\Edr.Tray\Views\AllowedPage.cs", @"src\Edr.Tray\Views\HomePage.cs",
            @"src\Edr.Tray\Views\DetailView.cs", @"src\Edr.Tray\Views\Ui.cs", @"src\Edr.Tray\Controller.cs", @"src\Edr.Tray\Services\Notifier.cs" }.Select(Src));
        foreach (var bad in new[] { "\"Flagged\"", "\"Banned\"", "\"Dismiss\"", "\"Dismissed\"", "Keep showing", "Unflag", "Unban", "Ban permanently", "ban this IP", "Flag as threat", "$\"Hide{sfx}\"", "\"Hidden\"" })
            Assert.DoesNotContain(bad, ui);
    }

    [Fact]
    public void Every_alert_says_program_did_what_on_what()
    {
        var net = Story.Of(R("{\"blade\":\"realtime\",\"sysmonId\":\"3\",\"process\":\"C:\\\\Tools\\\\app.exe\",\"destIp\":\"198.51.100.7\",\"destPort\":\"443\"}"))!;
        Assert.Equal(@"C:\Tools\app.exe", net.Actor);
        Assert.Equal("connected to", net.Action);
        Assert.Equal("198.51.100.7:443", net.Target);
        var reg = Story.Of(R("{\"blade\":\"realtime\",\"sysmonId\":\"13\",\"process\":\"C:\\\\Tools\\\\app.exe\",\"target\":\"HKU\\\\S-1-5-21-0\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\App\"}"))!;
        Assert.Equal("changed the registry value", reg.Action);
        Assert.EndsWith(@"\Run\App", reg.Target);
        var sig = Story.Of(R("{\"blade\":\"sigma\",\"title\":\"Suspicious Run Key from Download\",\"process\":\"PC-ONE\",\"detail\":\"EventType: SetValue ¦ RegKey: HKU\\\\X\\\\Run\\\\App ¦ Details: C:\\\\App\\\\app.exe ¦ Proc: C:\\\\Users\\\\Public\\\\Downloads\\\\app.exe ¦ PID: 1\"}"))!;
        Assert.Equal(@"C:\Users\Public\Downloads\app.exe", sig.Actor);
        Assert.Equal(@"HKU\X\Run\App = C:\App\app.exe", sig.Target);
        var block = Story.Of(R("{\"blade\":\"sigma\",\"title\":\"Potential WinAPI Calls Via PowerShell Scripts\",\"process\":\"PC-ONE\",\"detail\":\"ScriptBlock: Add-Type x ¦ Path: C:\\\\Scripts\\\\probe.ps1\"}"))!;
        Assert.Equal(@"C:\Scripts\probe.ps1", block.Actor);
        Assert.Equal("ran PowerShell code", block.Action);
        var none = Story.Of(R("{\"blade\":\"realtime\",\"rule\":\"Event log cleared\",\"process\":\"\",\"detail\":\"Security log\"}"))!;
        Assert.Equal(Story.NoActor, none.Actor);
        Assert.Contains("Windows Firewall", Story.Of(R("{\"blade\":\"exposure\",\"port\":3389,\"service\":\"Remote Desktop\"}"))!.Line);
        Assert.Contains("Story.Of(e)?.Line", Src(@"src\Edr.Tray\Views\Ui.cs"));
        Assert.Contains("\"What happened\"", Src(@"src\Edr.Tray\Views\DetailView.cs"));
    }

    [Fact]
    public void Sigma_alerts_never_show_the_raw_rule_name_as_title()
    {
        Rec S(string title, string eventId = "1") => R($"{{\"blade\":\"sigma\",\"title\":{J(title)},\"eventId\":\"{eventId}\",\"channel\":\"Sysmon\"}}");
        Assert.Equal("A build tool (MSBuild) went online or ran project code", Plain.Title(S("Silenttrinity Stager Msbuild Activity")));
        Assert.Equal("Code typical of an attack tool was seen", Plain.Title(S("HackTool - CrackMapExec PowerShell Obfuscation")));
        Assert.Equal("A file was restored from Defender's quarantine", Plain.Title(S("Win Defender Restored Quarantine File")));
        Assert.Equal("A program went online in an unusual way", Plain.Title(S("Some Brand New Rule", "3")));
        Assert.Equal("Windows recorded unusual activity", Plain.Title(R("{\"blade\":\"sigma\",\"title\":\"Odd Thing\"}")));
    }

    [Fact]
    public void Update_history_has_one_row_per_package_and_version_with_a_name()
    {
        var x = new EdrInputs();
        x.History.Add(R("{\"id\":\"1\",\"sec\":\"cve\",\"time\":\"2026-12-01 08:00:00\",\"cve\":\"CVE-2026-0001\",\"package\":\"pkg\",\"fixed\":\"2.0\"}"));
        x.History.Add(R("{\"id\":\"2\",\"sec\":\"cve\",\"time\":\"2026-12-02 08:00:00\",\"cve\":\"CVE-2026-0001\",\"package\":\"pkg\",\"fixed\":\"2.0\"}"));
        x.History.Add(R("{\"id\":\"5\",\"sec\":\"cve\",\"time\":\"2026-12-01 08:00:00\",\"cve\":\"CVE-2026-0002\",\"package\":\"lib\",\"version\":\"1.0\",\"fixed\":\"3.0\"}"));
        x.History.Add(R("{\"id\":\"6\",\"sec\":\"cve\",\"time\":\"2026-12-01 08:00:00\",\"cve\":\"CVE-2026-0003\",\"package\":\"lib\",\"version\":\"1.0\",\"fixed\":\"3.0\"}"));
        x.History.Add(R("{\"id\":\"3\",\"sec\":\"apps\",\"time\":\"2026-12-02 08:00:00\",\"name\":\"\",\"appId\":\"Vendor.Tool\",\"latest\":\"5.0\"}"));
        x.History.Add(R("{\"id\":\"4\",\"sec\":\"apps\",\"time\":\"2026-12-03 08:00:00\",\"name\":\"Tool\",\"appId\":\"Vendor.Tool\",\"latest\":\"5.0\"}"));
        var m = new ModelBuilder(x, NoSigners.Instance).Build();
        Assert.Equal(2, m.Sec["cve"].Rows[1].Count);
        Assert.Contains(m.Sec["cve"].Rows[1], r => r.Key == "2");
        Assert.Contains(m.Sec["cve"].Rows[1], r => r.Cols.Contains("2 security problems (CVE-2026-0002, CVE-2026-0003)"));
        var app = Assert.Single(m.Sec["apps"].Rows[1]);
        Assert.Equal("4", app.Key);
        Assert.Equal("Vendor.Tool", ModelBuilder.AppName(R("{\"appId\":\"Vendor.Tool\"}")));
    }

    [Fact]
    public void Trusts_show_their_app_and_when_they_were_last_used()
    {
        var hits = new AllowHits();
        hits.Hit(new JsonObject { ["id"] = "t1" }, new DateTime(2026, 12, 10));
        Assert.True(hits.TakeDirty());
        var copy = new AllowHits();
        copy.Load(hits.ToJson());
        var status = new Rec(new JsonObject { ["allowHits"] = copy.ToJson() });
        status.Obj["allowHits"]!["since"] = "2026-10-01T00:00:00";
        var now = new DateTime(2026, 12, 14);
        Row Excl(string id, string json) => new() { Kind = "excl", Cols = [], Key = id, Entry = R(json), ExclList = "realtime" };
        var used = Excl("t1", "{\"id\":\"t1\",\"rule\":\"*\",\"image\":\"C:\\\\Tools\\\\app.exe\"}");
        var idle = Excl("t2", "{\"id\":\"t2\",\"rule\":\"*\",\"image\":\"C:\\\\Tools\\\\old.exe\"}");
        var prof = Excl("t3", "{\"id\":\"t3\",\"rule\":\"*\",\"image\":\"C:\\\\Tools\\\\x.exe\",\"profile\":\"git\"}");
        Assert.Equal("Last used 4 days ago", AllowHits.UseText(status, used, now));
        Assert.True(AllowHits.IsUnused(status, idle, now));
        Assert.False(AllowHits.IsUnused(status, used, now));
        Assert.False(AllowHits.IsUnused(status, prof, now));
        Assert.Equal("app.exe", AllowHits.GroupOf(used));
        Assert.Equal("Git for Windows", AllowHits.GroupOf(prof));
        Assert.False(AllowHits.IsUnused(new Rec(new JsonObject { ["allowHits"] = new JsonObject { ["since"] = "2026-12-10T00:00:00" } }), idle, now));
        Assert.Contains("_ctx.AllowHits.Hit(allow)", Src(@"src\Edr.Engine\Realtime.cs"));
        Assert.Contains("ctx.AllowHits.Hit(sigmaAllow)", Src(@"src\Edr.Engine\Scanner.cs"));
    }

    [Fact]
    public void Sigma_scan_reports_the_same_activity_once_a_week()
    {
        var sp = new SigmaProcess(@"C:\Program Files\dotnet\sdk\10.0.100\MSBuild.exe", "");
        var a = NoiseBudget.SigmaActivityKey("Silenttrinity Stager Msbuild Activity", sp, "2026-12-01 08:00:00");
        Assert.NotNull(a);
        Assert.Equal(a, NoiseBudget.SigmaActivityKey("Silenttrinity Stager Msbuild Activity", sp, "2026-12-03 20:00:00"));
        Assert.NotEqual(a, NoiseBudget.SigmaActivityKey("Silenttrinity Stager Msbuild Activity", sp, "2026-12-09 08:00:00"));
        Assert.Null(NoiseBudget.SigmaActivityKey("Potential WinAPI Calls Via PowerShell Scripts", new SigmaProcess("", ""), "2026-12-01 08:00:00"));
        Assert.Contains("sameActivity.Add(activity)", Src(@"src\Edr.Engine\Scanner.cs"));
    }

    [Fact]
    public void Remote_Desktop_can_be_limited_to_your_own_network_and_undone()
    {
        Assert.True(RdpScope.IsValidKeep("203.0.113.0/24"));
        Assert.False(RdpScope.IsValidKeep("192.168.1.0/24"));
        Assert.False(RdpScope.IsValidKeep("203.0.113.0/8"));
        Assert.False(RdpScope.IsValidKeep("2001:db8::/48"));
        var ranges = RdpScope.BlockedV4(["203.0.113.0/24"]);
        static uint N(string ip) => System.Net.IPAddress.Parse(ip).GetAddressBytes().Aggregate(0u, (acc, x) => acc << 8 | x);
        bool Covered(string ip) => ranges.Any(r => N(r.Split('-')[0]) <= N(ip) && N(ip) <= N(r.Split('-')[1]));
        Assert.False(Covered("203.0.113.5"));
        Assert.True(Covered("198.51.100.7"));
        Assert.True(Covered("192.0.2.1"));
        Assert.False(Covered("192.168.1.5"));
        Assert.False(Covered("10.1.2.3"));
        Assert.False(Covered("127.0.0.1"));
        Assert.True(PatternRules.IsValidCommand(new JsonObject { ["action"] = "limit-rdp", ["keep"] = new JsonArray("203.0.113.0/24") }, out _));
        Assert.False(PatternRules.IsValidCommand(new JsonObject { ["action"] = "limit-rdp", ["keep"] = new JsonArray("10.0.0.0/8") }, out _));
        Assert.False(PatternRules.IsValidCommand(new JsonObject { ["action"] = "limit-rdp", ["port"] = 445 }, out _));
        Assert.Contains("Limit Remote Desktop", RequestSummary.Build(new JsonObject { ["action"] = "limit-rdp", ["keep"] = new JsonArray("203.0.113.0/24") }).Text);
        var calls = new List<string>();
        Firewall.LimitRdp(["203.0.113.0/24"], a => { calls.Add(a); return 0; });
        Assert.Equal(4, calls.Count(c => c.Contains("add rule", StringComparison.Ordinal)));
        Assert.All(calls.Where(c => c.Contains("add rule", StringComparison.Ordinal)), c => Assert.Contains("action=block", c));
        Assert.Contains(calls, c => c.Contains("remoteip=2000::/3", StringComparison.Ordinal));
        var rdp = new Sweep.FwRule("Remote Desktop - User Mode (TCP-In)", true, "In", "Allow", ["3389"], ["Public"], [], 6);
        var limit = new Sweep.FwRule(RdpScope.RuleName("TCP"), true, "In", "Block", ["3389"], [], [ranges[0]], 6);
        Assert.Single(Sweep.Exposure([3389], [rdp]));
        Assert.Empty(Sweep.Exposure([3389], [rdp, limit]));
        var row = new Row { Kind = "event", Sec = "wail2ban", Cols = [], Ev = R("{\"blade\":\"exposure\",\"port\":3389,\"id\":\"x\"}") };
        Assert.Contains(ActionBuilder.For([row], _ => null, _ => null, _ => false, _ => false, _ => false), a => a.Kind == ActionKind.LimitRdp);
    }

    [Fact]
    public void Alerts_carry_MITRE_ATTACK_techniques_and_export_as_JSON_lines()
    {
        Assert.Equal("T1027", Attack.Of(R("{\"blade\":\"realtime\",\"rule\":\"Encoded PowerShell command\",\"title\":\"Encoded PowerShell command\"}"))!.Id);
        Assert.Equal("T1547.001", Attack.Of(R("{\"blade\":\"sigma\",\"title\":\"Suspicious Run Key from Download\"}"))!.Id);
        Assert.Equal("T1127.001", Attack.Of(R("{\"blade\":\"sigma\",\"title\":\"Silenttrinity Stager Msbuild Activity\"}"))!.Id);
        Assert.Equal("T1110", Attack.Of(R("{\"blade\":\"wail2ban\",\"kind\":\"lockout\"}"))!.Id);
        var lines = Attack.SiemLines([R("{\"blade\":\"realtime\",\"sysmonId\":\"3\",\"rule\":\"Windows script/LOLBin made a network connection\",\"title\":\"Windows script/LOLBin made a network connection\",\"process\":\"C:\\\\Windows\\\\System32\\\\rundll32.exe\",\"destIp\":\"198.51.100.7\",\"destPort\":\"443\"}")]);
        var o = JsonNode.Parse(lines.TrimEnd('\n'))!.AsObject();
        Assert.Equal("T1218.011", o["attackId"]!.GetValue<string>());
        Assert.Equal("connected to", o["action"]!.GetValue<string>());
        Assert.Contains("ExportSiem()", Src(@"src\Edr.Tray\Views\SettingsPage.cs"));
        Assert.Contains("\"MITRE ATT&CK\"", Src(@"src\Edr.Tray\Views\DetailView.cs"));
    }
}
