using System.Text.Json.Nodes;
using Xunit;

namespace Edr.Core.Tests;

public class QuietOutOfTheBoxTests
{
    private sealed class Signers(Func<string, string?> f) : ISignerLookup { public string? SignerOf(string path) => f(path); }

    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static Rec Ev(params (string K, JsonNode? V)[] f)
    {
        var o = new JsonObject();
        foreach (var (k, v) in f) o[k] = v;
        return new Rec(o);
    }

    private static string Pf => EdrPaths.ProgramFiles;
    private static string Pf86 => EdrPaths.ProgramFilesX86;

    private static Row CveRow(string sev, bool exploited)
    {
        var o = new JsonObject { ["package"] = "examplelib", ["version"] = "1.0", ["severity"] = sev };
        if (exploited) o["exploited"] = true;
        return new Row { Kind = "cve", Sev = sev, Cols = [], Entry = new Rec(o) };
    }

    [Fact]
    public void A_library_flaw_is_red_only_when_it_is_used_in_real_attacks()
    {
        Assert.Equal(Verdicts.Check, Verdicts.Danger(CveRow("Critical", false)).Level);
        Assert.Equal(Verdicts.Check, Verdicts.Danger(CveRow("High", false)).Level);
        Assert.Equal(Verdicts.Fyi, Verdicts.Danger(CveRow("Medium", false)).Level);
        Assert.Equal(Verdicts.Act, Verdicts.Danger(CveRow("Medium", true)).Level);
    }

    [Fact]
    public void Home_stays_green_with_critical_library_updates_that_are_not_exploited()
    {
        var x = new EdrInputs
        {
            Status = Rec.Parse($"{{\"heartbeat\":\"{DateTime.Now:s}\",\"sysmon\":{{\"ok\":true}}}}"),
            Cve = Rec.Parse("{\"scanned\":\"2026-12-01T08:00:00\",\"items\":[{\"id\":\"PYSEC-1\",\"cve\":\"CVE-2026-0001\",\"package\":\"examplelib\",\"version\":\"1.0\",\"fixed\":\"1.1\",\"severity\":\"Critical\",\"path\":\"C:/x/site-packages/examplelib-1.0.dist-info/METADATA\"}]}"),
        };
        var m = new ModelBuilder(x, NoSigners.Instance).Build();
        Assert.Empty(Verdicts.UrgentFixes(m));
        var ov = ModelBuilder.GetOverall(m, x.Status, DateTime.Now);
        Assert.Equal("ok", ov.Key);
        Assert.Contains("Python packages: 1 update", ov.Sub);

        x.Cve = Rec.Parse("{\"scanned\":\"2026-12-01T08:00:00\",\"items\":[{\"id\":\"PYSEC-1\",\"cve\":\"CVE-2026-0001\",\"package\":\"examplelib\",\"version\":\"1.0\",\"fixed\":\"1.1\",\"severity\":\"Medium\",\"exploited\":true,\"path\":\"C:/x/site-packages/examplelib-1.0.dist-info/METADATA\"}]}");
        m = new ModelBuilder(x, NoSigners.Instance).Build();
        Assert.Single(Verdicts.UrgentFixes(m));
        Assert.Equal("act", ModelBuilder.GetOverall(m, x.Status, DateTime.Now).Key);
    }

    [Fact]
    public void The_CISA_list_marks_exploited_vulnerabilities_by_CVE_or_alias()
    {
        var ids = KnownExploited.ParseFeed("{\"vulnerabilities\":[{\"cveID\":\"CVE-2026-1111\"},{\"cveID\":\"not-a-cve\"},{\"cveID\":\"CVE-2025-22222\"}]}");
        Assert.Equal(2, ids.Count);
        Assert.Empty(KnownExploited.ParseFeed("[]"));
        var vulns = new[]
        {
            new JsonObject { ["id"] = "PYSEC-1", ["cve"] = "CVE-2026-1111" },
            new JsonObject { ["id"] = "GHSA-x", ["cve"] = "GHSA-x", ["aliases"] = new JsonArray("CVE-2025-22222") },
            new JsonObject { ["id"] = "PYSEC-3", ["cve"] = "CVE-2026-3333" },
        };
        Assert.Equal(2, KnownExploited.Mark(vulns, ids));
        Assert.True(vulns[1].Truthy("exploited"));
        Assert.False(vulns[2].Truthy("exploited"));
        Assert.Equal(2, KnownExploited.ReadIds(["CVE-2026-1111", " CVE-2025-22222 ", "junk"]).Count);
        Assert.StartsWith("https://", KnownExploited.Url, StringComparison.Ordinal);
        Assert.Contains("KnownExploitedAsync(result, Step, ct)", Src(@"src\Edr.Engine\Scanner.cs"));
    }

    private const string Lolbin = "Windows script/LOLBin made a network connection";

    private static string TwinDetail(string rule, string proc) =>
        $"Initiated: true ¦ Proto: tcp ¦ TgtIP: 198.51.100.7 ¦ TgtPort: 443 ¦ Proc: {proc} ¦ RuleName: {rule} ¦ SourceIsIpv6: false";

    [Fact]
    public void A_Sigma_hit_on_an_event_the_live_check_already_judged_is_not_a_second_alert()
    {
        var msbuild = $@"{Pf}\dotnet\sdk\9.0.100\MSBuild.exe";
        Assert.Equal(Lolbin, Calm.SysmonRuleName(TwinDetail(Lolbin, msbuild)));
        Assert.True(Calm.IsLiveTwin("Silenttrinity Stager Msbuild Activity", "high", TwinDetail(Lolbin, msbuild)));
        Assert.False(Calm.IsLiveTwin("Silenttrinity Stager Msbuild Activity", "critical", TwinDetail(Lolbin, msbuild)));
        Assert.False(Calm.IsLiveTwin("Some rule", "high", "Proc: x.exe ¦ RuleName: -"));
        Assert.False(Calm.IsLiveTwin("Some rule", "high", "Proc: x.exe ¦ RuleName: technique_id=T1059"));
        Assert.False(Calm.IsLiveTwin("Some rule", "high", TwinDetail("LSASS memory dump", msbuild)));

        var x = new EdrInputs();
        x.Events.Add(Ev(("id", "r1"), ("time", "2026-12-01 08:00:00"), ("blade", "realtime"), ("severity", "Medium"), ("title", Lolbin), ("rule", Lolbin), ("process", msbuild), ("sysmonId", 3), ("detail", "Connected to 198.51.100.7:443")));
        x.Events.Add(Ev(("id", "s1"), ("time", "2026-12-01 08:05:00"), ("blade", "sigma"), ("severity", "High"), ("title", "Silenttrinity Stager Msbuild Activity"), ("level", "high"), ("process", msbuild), ("detail", TwinDetail(Lolbin, msbuild))));
        x.Events.Add(Ev(("id", "s2"), ("time", "2026-12-01 08:06:00"), ("blade", "sigma"), ("severity", "High"), ("title", "Silenttrinity Stager Msbuild Activity"), ("level", "high"), ("process", @"C:\Tools\other.exe"), ("detail", TwinDetail(Lolbin, @"C:\Tools\other.exe"))));
        var m = new ModelBuilder(x, NoSigners.Instance).Build();
        Assert.Empty(m.Sec["sigma"].Rows[0]);
        var live = Assert.Single(m.Sec["edr"].Rows[0]);
        Assert.Contains(live.Related, r => r.S("id") == "s1");
        Assert.Contains("!ctx.State.IsPaused(\"realtime\") && Calm.IsLiveTwin(", Src(@"src\Edr.Engine\Scanner.cs"));
    }

    [Fact]
    public void Encoded_PowerShell_Sigma_hits_under_a_signed_app_are_medium_not_high()
    {
        var signed = new Func<string, string?>(p => p.EndsWith("Code.exe", StringComparison.Ordinal) ? "Example Signer Inc" : null);
        var pwsh = $@"{Pf}\PowerShell\7\pwsh.exe";
        Assert.Equal("Medium", Calm.SigmaSeverity("PowerShell Base64 Encoded Invoke Keyword", "high", new SigmaProcess(pwsh, @"C:\Apps\Code.exe"), signed));
        Assert.Equal("High", Calm.SigmaSeverity("PowerShell Base64 Encoded Invoke Keyword", "high", new SigmaProcess(pwsh, @"C:\Tools\dropper.exe"), signed));
        Assert.Equal("High", Calm.SigmaSeverity("Suspicious Service Installed", "high", new SigmaProcess(pwsh, @"C:\Apps\Code.exe"), signed));
        Assert.Equal("Critical", Calm.SigmaSeverity("PowerShell Base64 Encoded Invoke Keyword", "critical", new SigmaProcess(pwsh, @"C:\Apps\Code.exe"), signed));
    }

    [Fact]
    public void Microsoft_build_tools_talking_to_Microsoft_are_FYI()
    {
        var msbuild = $@"{Pf}\dotnet\sdk\9.0.100\MSBuild.exe";
        Assert.True(ModelBuilder.IsMicrosoftBuildTool(msbuild));
        Assert.False(ModelBuilder.IsMicrosoftBuildTool(@"C:\Users\Public\MSBuild.exe"));
        var x = new EdrInputs { Owners = Rec.Parse("{\"198.51.100.7\":{\"name\":\"Microsoft Corporation\",\"country\":\"US\"},\"203.0.113.9\":{\"name\":\"Example Hosting\"}}") };
        x.Events.Add(Ev(("id", "a"), ("time", "2026-12-01 08:00:00"), ("blade", "realtime"), ("severity", "Medium"), ("title", Lolbin), ("rule", Lolbin), ("process", msbuild), ("sysmonId", 3), ("destIp", "198.51.100.7"), ("detail", "Connected to 198.51.100.7:443")));
        var ms = new Signers(p => p == msbuild ? "Microsoft Corporation" : null);
        var row = Assert.Single(new ModelBuilder(x, ms).Build().Sec["edr"].Rows[0]);
        Assert.Equal(Verdicts.Info, row.Verdict);
        Assert.Contains("Microsoft developer tool", row.VerdictWhy);

        x.Events.Clear();
        x.Events.Add(Ev(("id", "b"), ("time", "2026-12-01 08:00:00"), ("blade", "realtime"), ("severity", "Medium"), ("title", Lolbin), ("rule", Lolbin), ("process", msbuild), ("sysmonId", 3), ("destIp", "203.0.113.9"), ("detail", "Connected to 203.0.113.9:443")));
        Assert.NotEqual(Verdicts.Info, Assert.Single(new ModelBuilder(x, NoSigners.Instance).Build().Sec["edr"].Rows[0]).Verdict);
    }

    [Fact]
    public void A_startup_entry_rewritten_with_the_same_value_alerts_only_once()
    {
        const string rule = "Startup entry added or changed (Run key)";
        var s = new StartupValues();
        var a = @"HKU\S-1-5-21-0-0-0-1001\Software\Microsoft\Windows\CurrentVersion\Run\Example = ""C:\Apps\example.exe"" --hidden";
        var b = @"HKU\S-1-5-21-0-0-0-1001\Software\Microsoft\Windows\CurrentVersion\Run\Example = ""C:\Users\Public\evil.exe""";
        Assert.False(s.IsRepeat(13, rule, a));
        Assert.True(s.IsRepeat(13, rule, a));
        Assert.False(s.IsRepeat(13, rule, b));
        Assert.False(s.IsRepeat(13, rule, a));
        Assert.False(s.IsRepeat(12, rule, a));
        Assert.False(s.IsRepeat(13, "Encoded PowerShell command", a));
        Assert.True(s.TakeDirty());
        var t = new StartupValues();
        t.Load(s.ToSaved());
        Assert.True(t.IsRepeat(13, rule, a));
        Assert.Contains("_ctx.Startup.IsRepeat(r.Id, rule, detail)", Src(@"src\Edr.Engine\Realtime.cs"));
        Assert.Contains("\"startupValues\"", Src(@"src\Edr.Engine\Engine.cs"));
    }

    [Fact]
    public void Edge_Office_and_Google_updaters_are_trusted_out_of_the_box()
    {
        var ms = new Signers(p => p.Contains(@"\Microsoft\Edge\", StringComparison.OrdinalIgnoreCase) ? "Microsoft Corporation" : null);
        foreach (var id in new[] { "edge", "office", "google-drive" })
        {
            var p = Profiles.Get(id)!;
            Assert.True(p.Default);
            Assert.All(Profiles.Ops(p), op => Assert.True(PatternRules.IsValidOp(op), op.ToJsonString()));
            Assert.Contains(id, Profiles.RefreshedOnUpgrade);
        }
        var edge = $@"{Pf86}\Microsoft\Edge\Application\msedge.exe";
        var autoLaunch = Ev(("blade", "realtime"), ("rule", "Startup entry added or changed (Run key)"), ("process", edge),
            ("detail", $@"HKU\S-1-5-21-0-0-0-1001\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_ABC = ""{edge}"" --no-startup-window --win-session-start"));
        Assert.Contains(Profiles.Get("edge")!.Entries, e => Profiles.EntryMatches(e, autoLaunch, ms));
        var other = Ev(("blade", "realtime"), ("rule", "Startup entry added or changed (Run key)"), ("process", edge),
            ("detail", @"HKU\S-1-5-21-0-0-0-1001\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_ABC = ""C:\Users\Public\evil.exe"""));
        Assert.DoesNotContain(Profiles.Get("edge")!.Entries, e => Profiles.EntryMatches(e, other, ms));

        var office = Ev(("blade", "realtime"), ("rule", "Scheduled task created from command line"), ("process", $@"{EdrPaths.System32}\schtasks.exe"),
            ("parent", $@"{Pf}\Microsoft Office\root\Integration\Integrator.exe"),
            ("detail", @"schtasks.exe /Create /tn ""Microsoft\Office\Office Feature Updates"" /XML ""C:\ProgramData\Microsoft\ClickToRun\x.xml"""));
        Assert.Contains(Profiles.Get("office")!.Entries, e => Profiles.EntryMatches(e, office, NoSigners.Instance));

        var drive = Ev(("blade", "realtime"), ("rule", "Startup entry added or changed (Run key)"), ("process", $@"{EdrPaths.SystemRoot}\SystemTemp\GoogleUpdater_chrome_Unpacker_1\setup.exe"),
            ("detail", $@"HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run\GoogleDriveFS = ""{Pf}\Google\Drive File Stream\135.0.1.0\GoogleDriveFS.exe"" --startup_mode"));
        Assert.Contains(Profiles.Get("google-drive")!.Entries, e => Profiles.EntryMatches(e, drive, NoSigners.Instance));
        var fake = Ev(("blade", "realtime"), ("rule", "Startup entry added or changed (Run key)"), ("process", $@"{EdrPaths.SystemRoot}\SystemTemp\GoogleUpdater_x\setup.exe"),
            ("detail", @"HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run\GoogleDriveFS = ""C:\Users\Public\evil.exe"""));
        Assert.DoesNotContain(Profiles.Get("google-drive")!.Entries, e => Profiles.EntryMatches(e, fake, NoSigners.Instance));
    }

    private static Rec Login(string id, string ip, string time) =>
        Ev(("id", id), ("time", time), ("blade", "wail2ban"), ("severity", "High"), ("kind", "login"), ("user", @"PC\me"), ("ip", ip), ("title", $@"Successful login as PC\me from {ip} (public internet)"));

    [Fact]
    public void One_yes_covers_the_same_internet_provider_nearby_addresses()
    {
        Assert.Equal("203.0.0.0/16", SignInRules.WideNetworkOf("203.0.113.77"));
        Assert.Equal("2001:db8::/32", SignInRules.WideNetworkOf("2001:db8:1::10"));
        var x = new EdrInputs { Owners = Rec.Parse("{\"2001:db8:1::10\":{\"name\":\"Example ISP\"},\"2001:db8:2::20\":{\"name\":\"Example ISP\"},\"2001:db8:3::30\":{\"name\":\"Other Net\"}}") };
        x.Events.Add(Login("a", "2001:db8:1::10", "2026-12-01 08:00:00"));
        x.Events.Add(Login("b", "2001:db8:2::20", "2026-12-03 08:00:00"));
        x.Events.Add(Login("c", "2001:db8:3::30", "2026-12-03 09:00:00"));
        x.Reviewed.Add("a");
        var mb = new ModelBuilder(x, NoSigners.Instance);
        Assert.Contains("Example ISP", mb.ConfirmedNetwork(x.Events[1]));
        Assert.Null(mb.ConfirmedNetwork(x.Events[2]));
        Assert.Contains("Clear.Pops(e, _c.RowOfEvent(e.S(\"id\")), _c.Prefs.NotifyLevel)", Src(@"src\Edr.Tray\App.axaml.cs"));
        Assert.Contains("ctx.Event(\"wail2ban\", \"Info\", $\"Account {user} was locked after wrong passwords typed at this PC\"", Src(@"src\Edr.Engine\Wail2Ban.cs"));
        Assert.Contains("Ps.Eq(alert.Str(\"kind\"), \"login\")) ip = alert.Str(\"ip\")", Src(@"src\Edr.Engine\NetWatch.cs"));
    }

    private static Rec Signed(string id, string time, string sev = "High") =>
        Ev(("id", id), ("time", time), ("blade", "realtime"), ("severity", sev), ("title", "Encoded PowerShell command"), ("rule", "Encoded PowerShell command"),
           ("process", $@"{Pf}\PowerShell\7\pwsh.exe"), ("parent", @"C:\Apps\Tool.exe"), ("sysmonId", 1), ("detail", "pwsh -EncodedCommand AAAA"));

    [Fact]
    public void The_first_week_learns_what_signed_programs_do_and_keeps_it_quiet()
    {
        var signer = new Signers(p => p == @"C:\Apps\Tool.exe" ? "Example Signer Inc" : null);
        var x = new EdrInputs { Status = Rec.Parse("{\"installedAt\":\"2026-12-01T10:00:00\"}"), Now = new DateTime(2026, 12, 4) };
        x.Events.Add(Signed("a", "2026-12-02 08:00:00"));
        var m = new ModelBuilder(x, signer).Build();
        var row = Assert.Single(m.Sec["edr"].Rows[0]);
        Assert.True(row.Learned);
        Assert.True(row.Muted);
        Assert.Equal(1, m.Learned);

        x.Status = Rec.Parse("{\"installedAt\":\"2026-11-01T10:00:00\"}");
        row = Assert.Single(new ModelBuilder(x, signer).Build().Sec["edr"].Rows[0]);
        Assert.False(row.Learned);
        Assert.Equal(Verdicts.ProbablyFine, row.Verdict);

        x.Status = Rec.Parse("{\"installedAt\":\"2026-12-01T10:00:00\"}");
        Assert.False(Assert.Single(new ModelBuilder(x, NoSigners.Instance).Build().Sec["edr"].Rows[0]).Learned);
        Assert.Contains("Clear.WeekLine(threats, quiet, updates)", Src(@"src\Edr.Tray\Views\HomePage.cs"));
    }

    [Fact]
    public void Alerts_without_a_repeat_for_a_week_move_to_history_by_themselves()
    {
        var x = new EdrInputs { Now = new DateTime(2026, 12, 20) };
        x.Events.Add(Signed("old", "2026-12-10 08:00:00"));
        x.Events.Add(Ev(("id", "crit"), ("time", "2026-12-10 08:00:00"), ("blade", "realtime"), ("severity", "Critical"), ("title", "LSASS memory dump"), ("rule", "LSASS memory dump"), ("process", @"C:\Tools\x.exe"), ("sysmonId", 10), ("detail", "Opened lsass.exe")));
        x.Events.Add(Ev(("id", "new"), ("time", "2026-12-18 08:00:00"), ("blade", "realtime"), ("severity", "High"), ("title", "PowerShell download or in-memory execution"), ("rule", "PowerShell download or in-memory execution"), ("process", @"C:\Tools\y.exe"), ("sysmonId", 1), ("detail", "iex x")));
        var rows = new ModelBuilder(x, NoSigners.Instance).Build().Sec["edr"].Rows[0];
        Assert.True(rows.Single(r => r.Key == "old").AutoClosed);
        Assert.True(rows.Single(r => r.Key == "old").Muted);
        Assert.False(rows.Single(r => r.Key == "crit").Muted);
        Assert.False(rows.Single(r => r.Key == "new").Muted);
        Assert.Contains("snapshot.Now = DateTime.Now;", Src(@"src\Edr.Core\TrayState.cs"));
    }

    [Fact]
    public void Folder_wide_and_every_program_trusts_are_flagged_and_end_after_thirty_unused_days()
    {
        Rec X(string json) => Rec.Parse(json)!;
        Assert.NotNull(AllowRisk.Of("realtime", X("{\"rule\":\"*\",\"image\":\"C:\\\\Work\\\\*\"}")));
        Assert.NotNull(AllowRisk.Of("realtime", X("{\"rule\":\"*\",\"parent\":\"C:\\\\Work\\\\*\",\"ancestors\":1}")));
        Assert.NotNull(AllowRisk.Of("realtime", X("{\"rule\":\"Startup entry added or changed (Run key)\",\"detail\":\"*\\\\CurrentVersion\\\\RunOnce\\\\*\"}")));
        Assert.NotNull(AllowRisk.Of("sigma", X("{\"title\":\"*\",\"image\":\"C:\\\\Work\\\\*\"}")));
        Assert.NotNull(AllowRisk.Of("sigma", X("{\"title\":\"External Remote SMB Logon from Public IP\"}")));
        Assert.Null(AllowRisk.Of("realtime", X("{\"rule\":\"*\",\"image\":\"C:\\\\Program Files\\\\Example\\\\*\",\"signer\":\"Example Inc\"}")));
        Assert.Null(AllowRisk.Of("realtime", X("{\"rule\":\"*\",\"image\":\"C:\\\\Work\\\\*\",\"profile\":\"x\"}")));

        var now = new DateTime(2026, 12, 31);
        var since = new DateTime(2026, 11, 1);
        Assert.True(Calm.BroadExpired(true, "2026-11-20 10:00", null, since, now));
        Assert.True(Calm.BroadExpired(true, "2026-11-20 10:00", new DateTime(2026, 11, 25), since, now));
        Assert.False(Calm.BroadExpired(true, "2026-11-20 10:00", new DateTime(2026, 12, 20), since, now));
        Assert.False(Calm.BroadExpired(true, "2026-12-20 10:00", null, since, now));
        Assert.False(Calm.BroadExpired(true, "2026-11-20 10:00", null, new DateTime(2026, 12, 15), now));
        Assert.False(Calm.BroadExpired(false, "2026-11-20 10:00", null, since, now));
        Assert.Contains("Safely(\"Broad trusts\", ExpireBroadTrusts)", Src(@"src\Edr.Engine\Engine.cs"));
        Assert.Contains("malware included", Src(@"src\Edr.Tray\Controller.cs"));
    }
}
