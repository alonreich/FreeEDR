using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using System.Xml;
using Edr.Core.Native;
using Xunit;

namespace Edr.Core.Tests;

public class AppSecAudit7Tests
{
    private static string RepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return d.FullName;
        throw new FileNotFoundException("project_structure.txt");
    }

    private static string Src(string rel) => File.ReadAllText(Path.Combine(RepoRoot(), rel));

    private static XmlDocument Template()
    {
        var d = new XmlDocument();
        d.LoadXml(Src(@"config\sysmonconfig.template.xml"));
        return d;
    }

    [Fact]
    public void Sysmon_never_skips_a_folder_an_account_can_write()
    {
        var t = Template();
        foreach (XmlElement e in t.SelectNodes("//*[@onmatch='exclude']/*")!)
        {
            var v = e.InnerText;
            Assert.False(v == @"{ROOT}\", $"{e.ParentNode!.LocalName} excludes the whole install folder");
            if (v.StartsWith("{ROOT}", StringComparison.Ordinal)) Assert.Equal(@"{ROOT}\bin\", v);
            Assert.False(e.GetAttribute("condition") == "contains" && v.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase), $"user-writable 'contains' exclusion: {v}");
            if (v.StartsWith(@"C:\ProgramData\", StringComparison.OrdinalIgnoreCase)) Assert.StartsWith(@"C:\ProgramData\Microsoft\", v, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Sysmon_has_the_heartbeat_tamper_and_user_folder_rules_and_every_rule_is_described()
    {
        var t = Template();
        var names = t.SelectNodes("//EventFiltering//*[@name]")!.OfType<XmlElement>().Where(e => e.LocalName != "RuleGroup").Select(e => e.GetAttribute("name")).ToHashSet();
        foreach (var n in new[] { "FreeEDR sensor heartbeat", "FreeEDR or Sysmon tampering", "Program started from FreeEDR's user folders" }) Assert.Contains(n, names);
        foreach (var n in new[] { "FreeEDR or Sysmon tampering", "Program started from FreeEDR's user folders" })
        {
            Assert.Equal("High", Catalog.RuleSeverity[n]);
            Assert.True(Hints.Rules.ContainsKey(n));
            Assert.Contains(n, Catalog.NeverAllowedByWildcard);
        }
        var heartbeat = t.SelectSingleNode("//FileCreate[@onmatch='include']/TargetFilename[@name='FreeEDR sensor heartbeat']")!;
        Assert.Equal(@"{ROOT}\data\heartbeat\", heartbeat.InnerText);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\sc.exe", @"sc.exe stop FreeEDR")]
    [InlineData(@"C:\Windows\System32\sc.exe", @"sc config Sysmon64 start= disabled")]
    [InlineData(@"C:\Windows\Sysmon64.exe", @"Sysmon64.exe -u force")]
    [InlineData(@"C:\Windows\System32\fltMC.exe", @"fltmc unload SysmonDrv")]
    [InlineData(@"C:\Windows\System32\auditpol.exe", @"auditpol /set /subcategory:Logon /failure:disable")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", @"powershell -c Stop-Service FreeEDR -Force")]
    public void Tamper_commands_are_caught(string image, string cmd) =>
        Assert.Contains("FreeEDR or Sysmon tampering", SysmonRuleTests.Hits(new Dictionary<string, string> { ["Image"] = image, ["CommandLine"] = cmd, ["ParentImage"] = @"C:\Windows\explorer.exe" }));

    [Theory]
    [InlineData(@"C:\Program Files\FreeEDR\user\S-1-5-21-1-2-3-1001\x.exe", true)]
    [InlineData(@"C:\Program Files\FreeEDR\inbox\x.exe", true)]
    [InlineData(@"C:\Program Files\FreeEDR\data\download\x.exe", true)]
    [InlineData(@"C:\Program Files\FreeEDR\bin\FreeEDR-Engine.exe", false)]
    public void Programs_in_FreeEDRs_writable_folders_are_seen(string image, bool seen)
    {
        var hits = SysmonRuleTests.Hits(new Dictionary<string, string> { ["Image"] = image, ["CommandLine"] = image, ["ParentImage"] = @"C:\Windows\explorer.exe" });
        if (seen) Assert.Contains("Program started from FreeEDR's user folders", hits);
        else Assert.Equal(new List<string> { "EXCLUDED" }, hits);
    }

    [Fact]
    public void Benign_service_queries_are_not_tampering() =>
        Assert.DoesNotContain("FreeEDR or Sysmon tampering", SysmonRuleTests.Hits(new Dictionary<string, string> { ["Image"] = @"C:\Windows\System32\sc.exe", ["CommandLine"] = "sc query FreeEDR", ["ParentImage"] = "" }));

    [Fact]
    public void Inbox_and_dashboard_folders_give_no_execute_right_to_accounts()
    {
        var me = WindowsIdentity.GetCurrent().User!.Value;
        foreach (var sec in new[] { SafeAcl.InboxRules(), SafeAcl.UserStateRules(me) })
            foreach (FileSystemAccessRule r in sec.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                var sid = ((SecurityIdentifier)r.IdentityReference).Value;
                if (sid is EdrPaths.SystemSid or EdrPaths.AdminsSid) continue;
                Assert.True((r.FileSystemRights & FileSystemRights.ExecuteFile) == 0, $"{sid} may run programs from the folder ({r.FileSystemRights})");
            }
    }

    [Fact]
    public void No_trusted_app_trusts_a_program_by_its_name_alone()
    {
        Assert.Null(Profiles.Get("freeedr-build"));
        foreach (var p in Profiles.All)
            foreach (var e in p.Entries)
            {
                var nameOnlyImage = e.Image.StartsWith('*') && e.Signer.Length == 0 && e.Detail.Length == 0 && e.Parent.Length == 0;
                var nameOnlyParent = e.Parent.StartsWith('*') && e.ParentSigner.Length == 0 && e.Image.Length == 0 && e.Detail.Length == 0;
                Assert.False(nameOnlyImage || nameOnlyParent, $"{p.Id}: {e} trusts a program by name alone");
                if (e.Rule == "*" && e.Image.Contains(@"\AppData\", StringComparison.Ordinal) && Catalog.UnsafeSigners.Contains(e.Signer))
                    Assert.EndsWith(".exe", e.Image, StringComparison.OrdinalIgnoreCase);
            }
        Assert.All(Profiles.All.Where(p => p.Id == "git").SelectMany(p => p.Entries).Where(e => e.Signer.Length > 0), e => Assert.Equal(Profiles.GitSigner, e.Signer));
    }

    private sealed class Signers(string? s) : ISignerLookup { public string? SignerOf(string path) => s; }

    [Fact]
    public void Critical_rules_are_never_hidden_by_a_wildcard_or_folder_allow()
    {
        var any = new JsonObject { ["rule"] = "*", ["image"] = @"C:\Users\*\AppData\Local\Microsoft\OneDrive\OneDrive.exe", ["signer"] = "Microsoft Corporation" };
        var path = new JsonObject { ["prefix"] = @"C:\Users\me\AppData\Local\Microsoft\OneDrive\" };
        const string img = @"C:\Users\me\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
        var ms = new Signers("Microsoft Corporation");
        Assert.Null(Detection.RealtimeExcluded([path], [any], "LSASS memory read (credential theft)", img, "", "", null, ms));
        Assert.NotNull(Detection.RealtimeExcluded([path], [any], "Startup entry added or changed (Run key)", img, "", "", null, ms));
        var named = new JsonObject { ["rule"] = "LSASS memory read (credential theft)", ["image"] = img };
        Assert.NotNull(Detection.RealtimeExcluded([], [named], "LSASS memory read (credential theft)", img, "", "", null, ms));
        Assert.Null(Detection.RealtimeExcluded([new JsonObject { ["prefix"] = @"C:\" }], [], "Startup entry added or changed (Run key)", img, "", "", null, ms));
    }

    [Fact]
    public void Retired_and_too_broad_allows_are_not_accepted()
    {
        Assert.NotNull(SettingsSeal.InvalidAllow("realtime", new JsonObject { ["rule"] = "*", ["image"] = @"*\FreeEDR-Tray*.exe", ["profile"] = "freeedr-build" }));
        Assert.NotNull(SettingsSeal.InvalidAllow("realtimePath", new JsonObject { ["prefix"] = @"C:\" }));
        Assert.NotNull(SettingsSeal.InvalidAllow("realtime", new JsonObject { ["rule"] = "*" }));
        Assert.Null(SettingsSeal.InvalidAllow("realtime", new JsonObject { ["rule"] = "*", ["image"] = @"C:\Program Files\Slack\slack.exe" }));
        Assert.Null(SettingsSeal.InvalidAllow("realtimePath", new JsonObject { ["prefix"] = @"C:\Program Files\Vendor\" }));
        foreach (var p in Profiles.All)
            foreach (var op in Profiles.Ops(p))
                Assert.Null(SettingsSeal.InvalidAllow(op.Str("blade"), op));
    }

    [Fact]
    public void Settings_tags_change_with_content_and_name()
    {
        var key = SettingsSeal.NewKey();
        var a = SettingsSeal.Tag(key, "exclusions.json", "{}"u8.ToArray());
        Assert.Equal(a, SettingsSeal.Tag(key, "EXCLUSIONS.json", "{}"u8.ToArray()));
        Assert.NotEqual(a, SettingsSeal.Tag(key, "exclusions.json", "{ }"u8.ToArray()));
        Assert.NotEqual(a, SettingsSeal.Tag(key, "blocklist.json", "{}"u8.ToArray()));
        Assert.NotEqual(a, SettingsSeal.Tag(SettingsSeal.NewKey(), "exclusions.json", "{}"u8.ToArray()));
        Assert.Equal(new List<string> { "network.watch", "wail2ban.block" },
            SettingsSeal.ChangedKeys(JsonNode.Parse("""{"wail2ban":{"block":true},"network":{"watch":true},"x":1}""") as JsonObject,
                                     JsonNode.Parse("""{"wail2ban":{"block":false},"network":{"watch":false},"x":1}""") as JsonObject));
        var added = SettingsSeal.AddedAllows(JsonNode.Parse("""{"realtime":[]}""") as JsonObject, JsonNode.Parse("""{"realtime":[{"id":"1","rule":"*","image":"C:\\x\\y.exe"}]}""") as JsonObject);
        Assert.Single(added);
        Assert.Contains(@"image=C:\x\y.exe", added[0]);
    }

    [Fact]
    public void Module_checks_alert_once_and_report_recovery()
    {
        var h = new ModuleHealth();
        var t0 = new DateTime(2026, 11, 20, 10, 0, 0);
        Assert.Empty(h.Update([new ModuleProbe("a", "wail2ban", "audit", true)], t0));
        var fail = h.Update([new ModuleProbe("a", "wail2ban", "audit", false, "off")], t0.AddMinutes(1));
        Assert.Single(fail);
        Assert.False(fail[0].Recovered);
        Assert.Empty(h.Update([new ModuleProbe("a", "wail2ban", "audit", false, "off")], t0.AddMinutes(2)));
        Assert.False((bool)h.Status()["wail2ban"]!["ok"]!);
        var saved = new ModuleHealth(h.ToJson());
        Assert.Empty(saved.Update([new ModuleProbe("a", "wail2ban", "audit", false, "off")], t0.AddMinutes(3)));
        var back = saved.Update([new ModuleProbe("a", "wail2ban", "audit", true)], t0.AddMinutes(4));
        Assert.True(Assert.Single(back).Recovered);
        Assert.Single(new ModuleHealth().Update([new ModuleProbe("b", "defender", "rt", false, "off")], t0));
    }

    [Fact]
    public void Dashboard_shows_failed_module_checks()
    {
        var st = Rec.Parse("""{"modules":{"wail2ban":{"name":"Intrusion Detection (Wail2Ban)","ok":false,"problems":["auditing is off"]},"malware":{"ok":true},"heartbeat":{"written":"x"}}}""")!;
        Assert.Equal(new List<string> { "Intrusion Detection (Wail2Ban): auditing is off" }, ModelBuilder.ModuleProblems(st).ToList());
    }

    [Fact]
    public void Engine_downtime_is_judged_by_how_it_stopped()
    {
        var now = new DateTime(2026, 11, 20, 12, 0, 0);
        var bootLongAgo = now.AddDays(-1);
        Assert.Null(EngineGap.Assess(null, "", bootLongAgo, now, null));
        Assert.Null(EngineGap.Assess(now.AddMinutes(-2), "", bootLongAgo, now, null));
        Assert.Equal("High", EngineGap.Assess(now.AddMinutes(-30), "stop", bootLongAgo, now, null)!.Severity);
        Assert.Equal("Medium", EngineGap.Assess(now.AddMinutes(-30), "", bootLongAgo, now, null)!.Severity);
        var planned = new JsonObject { ["at"] = now.AddMinutes(-29).ToString("s"), ["by"] = "someone" };
        Assert.Null(EngineGap.Assess(now.AddMinutes(-30), "stop", bootLongAgo, now, planned));
        Assert.Null(EngineGap.Assess(now.AddHours(-10), "shutdown", now.AddMinutes(-5), now, null));
        Assert.Equal("High", EngineGap.Assess(now.AddHours(-10), "stop", now.AddMinutes(-5), now, null)!.Severity);
        Assert.Null(EngineGap.Assess(now.AddMinutes(-8), "", now.AddMinutes(-5), now, null));
        Assert.Equal("Medium", EngineGap.Assess(now.AddHours(-2), "", now.AddMinutes(-5), now, null)!.Severity);
    }

    [Fact]
    public void Update_requests_name_only_a_dashboard_download()
    {
        var paths = new EdrPaths(@"C:\Program Files\FreeEDR");
        var ok = new JsonObject
        {
            ["action"] = UpdateStage.Action, ["file"] = @"C:\Program Files\FreeEDR\user\S-1-5-21-1-2-3-1001\update\FreeEDR-Setup-2026.12.1.exe",
            ["tag"] = "v2026.12.1", ["asset"] = "FreeEDR-Setup.exe", ["sha256"] = new string('A', 64), ["user"] = "someone",
        };
        Assert.True(PatternRules.IsValidCommand(ok, out _));
        Assert.Equal("", UpdateStage.SourceProblem(paths, ok.Str("file")));
        Assert.True(RequestSummary.Build(ok).Complete);
        Assert.NotEqual("", UpdateStage.SourceProblem(paths, @"C:\Users\me\Downloads\FreeEDR-Setup-2026.12.1.exe"));
        Assert.NotEqual("", UpdateStage.SourceProblem(paths, @"C:\Program Files\FreeEDR\user\S-1-5-21-1-2-3-1001\FreeEDR-Setup-2026.12.1.exe"));
        Assert.NotEqual("", UpdateStage.SourceProblem(paths, @"C:\Program Files\FreeEDR\user\S-1-5-21-1-2-3-1001\update\evil.exe"));
        foreach (var (k, v) in new (string, JsonNode)[] { ("asset", "x.exe"), ("tag", "latest"), ("sha256", "00"), ("extra", "1"), ("file", "FreeEDR-Setup-1.2.exe") })
        {
            var bad = (JsonObject)ok.DeepClone();
            bad[k] = v.DeepClone();
            Assert.False(PatternRules.IsValidCommand(bad, out _), $"{k}={v}");
        }
    }

    [Fact]
    public void An_older_or_same_version_is_never_staged()
    {
        var root = Path.Combine(Path.GetTempPath(), "freeedr-appsec7", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllText(Path.Combine(root, "version.txt"), "2026.12.1");
            var paths = new EdrPaths(root);
            var cmd = new JsonObject
            {
                ["action"] = UpdateStage.Action, ["file"] = Path.Combine(root, "user", "S-1-5-21-1-2-3-1001", "update", "FreeEDR-Setup-2026.12.1.exe"),
                ["tag"] = "v2026.12.1", ["asset"] = "FreeEDR-Setup.exe", ["sha256"] = new string('A', 64),
            };
            var r = UpdateStage.Stage(paths, cmd, _ => null, []);
            Assert.False(r.Ok);
            Assert.Contains("not newer", r.Message);
            Assert.False(Directory.Exists(Path.Combine(paths.DataDir, UpdateStage.StageFolder)));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void The_dashboard_starts_Setup_only_through_the_helper()
    {
        var updater = Src(@"src\Edr.Tray\Services\AppUpdater.cs");
        Assert.DoesNotContain("new ProcessStartInfo(setup)", updater);
        Assert.Contains("UpdateStage.Action", updater);
        Assert.Contains("WorkingDirectory = EdrPaths.System32", Src(@"src\Edr.Control\Program.cs"));
    }

    [Theory]
    [InlineData("C=US, CN=Microsoft Corporation, L=Redmond, O=Microsoft Corporation, S=Washington", true)]
    [InlineData("CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", true)]
    [InlineData("CN=Microsoft Corporation", false)]
    [InlineData("CN=Microsofty Ltd, O=Microsofty Ltd, C=GB", false)]
    [InlineData(null, false)]
    public void Sysmon_must_carry_the_exact_Microsoft_subject(string? subject, bool ok) => Assert.Equal(ok, AuthenticodeSigners.IsMicrosoftSubject(subject));

    [Fact]
    public void Rule_and_hash_updates_may_not_shrink_sharply()
    {
        Assert.True(Edr.Engine.Scanner.Shrank(1000, 5000));
        Assert.False(Edr.Engine.Scanner.Shrank(4500, 5000));
        Assert.False(Edr.Engine.Scanner.Shrank(100, 500));
    }

    [Fact]
    public void Engine_watches_sensor_state_and_rule_changes_and_stays_sealed()
    {
        var engine = Src(@"src\Edr.Engine\Engine.cs");
        Assert.Contains("EventID=4 or", engine);
        Assert.Contains("EventID=16)", engine);
        Assert.Contains("ServiceHost.ShutdownRequested", engine);
        Assert.Contains("ctx.Guard.Sealed(ctx.Paths.ExclusionsFile)", Src(@"src\Edr.Engine\Stores.cs"));
        Assert.Contains("ctx.Guard.Sealed(ctx.Paths.BlocklistFile)", Src(@"src\Edr.Engine\Stores.cs"));
        Assert.Contains("RestoreLockedMode", Src(@"src\Directory.Build.props"));
        Assert.Contains("/PDBALTPATH:%_PDB%", Src(@"src\Directory.Build.props"));
    }
}
