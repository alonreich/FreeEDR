using System.Text.Json.Nodes;
using Edr.Core;
using Xunit;

namespace Edr.Core.Tests;

public class EnforceAndNoiseTests
{
    private static Rec R(string json) => new((JsonObject)JsonNode.Parse(json)!);

    private static string J(string s) => JsonValue.Create(s).ToJsonString();

    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private sealed class Signers(Func<string, string?> f) : ISignerLookup { public string? SignerOf(string path) => f(path); }

    private static string TempDir()
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        return d;
    }

    [Fact]
    public void Light_Defender_audit_leaves_out_the_two_slow_checks()
    {
        var light = Defender.RulesFor(false).ToList();
        Assert.Equal(Defender.AsrRules.Length - 2, light.Count);
        foreach (var slow in Defender.SlowRules) Assert.DoesNotContain(slow, light);
        Assert.Equal(Defender.AsrRules.Length, Defender.RulesFor(true).Count());
        Assert.Contains("01443614-cd74-433a-b99e-2ecdc07bfc25", Defender.SlowRules);
    }

    [Fact]
    public void Defender_mode_deep_is_a_valid_setting_and_audit_stays_the_default()
    {
        Assert.Equal("audit", new EdrConfig().DefenderMode);
        Assert.True(EdrConfig.IsDefenderMode("deep"));
        Assert.False(EdrConfig.IsDefenderMode("block"));
        var c = new EdrConfig().Applied(new JsonObject { ["defenderMode"] = "deep" });
        Assert.Equal("deep", c.DefenderMode);
        Assert.True(c.DefenderAudits);
        Assert.False(new EdrConfig().Applied(new JsonObject { ["defenderMode"] = "untouched" }).DefenderAudits);
    }

    [Fact]
    public void Every_part_starts_in_monitor_only_and_switches_one_at_a_time()
    {
        var d = new EdrConfig();
        Assert.False(d.Enforce.Realtime || d.Enforce.Malware || d.Enforce.Network);
        var c = d.Applied(new JsonObject { ["enforceMode"] = new JsonObject { ["malware"] = true } });
        Assert.True(c.Enforce.Malware);
        Assert.False(c.Enforce.Realtime);
        var back = EdrConfig.FromJson(c.ToJson());
        Assert.True(back.Enforce.Malware);
        Assert.Equal("malware", EnforceConfig.PartOfBlade("yara"));
        Assert.Equal("malware", EnforceConfig.PartOfBlade("ioc"));
        Assert.Equal("", EnforceConfig.PartOfBlade("sigma"));
    }

    [Fact]
    public void Helper_confirmation_says_ENFORCE_in_plain_words()
    {
        var cmd = new JsonObject { ["action"] = "set-config", ["config"] = new JsonObject { ["enforceMode"] = new JsonObject { ["realtime"] = true } } };
        var s = RequestSummary.Build(cmd, new RequestSummary.Lookup(new EdrConfig(), null, null));
        Assert.Contains("ENFORCE Running programs", s.Text);
        Assert.True(RequestSummary.Weakens(new JsonObject { ["action"] = "restore", ["id"] = new string('a', 32) }));
    }

    [Fact]
    public void Restore_request_takes_either_a_quarantine_id_or_an_address_and_nothing_else()
    {
        Assert.True(PatternRules.IsValidOp(new JsonObject { ["action"] = "restore", ["id"] = new string('a', 32) }));
        Assert.True(PatternRules.IsValidOp(new JsonObject { ["action"] = "restore", ["ip"] = "203.0.113.9" }));
        Assert.False(PatternRules.IsValidOp(new JsonObject { ["action"] = "restore", ["id"] = "..\\x" }));
        Assert.False(PatternRules.IsValidOp(new JsonObject { ["action"] = "restore", ["id"] = new string('a', 32), ["ip"] = "203.0.113.9" }));
        Assert.False(PatternRules.IsValidOp(new JsonObject { ["action"] = "restore", ["id"] = new string('a', 32), ["path"] = "C:\\x.exe" }));
        Assert.Contains("restore", PatternRules.AdminActions);
        Assert.DoesNotContain("restore", PatternRules.InboxActions);
    }

    private static EdrConfig On(string part) => new EdrConfig().Applied(new JsonObject { ["enforceMode"] = new JsonObject { [part] = true } });

    [Fact]
    public void Monitor_only_never_plans_anything()
    {
        var e = R($$"""{"id":"1","blade":"ioc","severity":"Critical","title":"Known malware: X","process":{{J(@"C:\Users\u\Downloads\x.exe")}},"pid":"1234"}""");
        Assert.Null(Enforcement.Plan(e, new EdrConfig(), @"C:\Program Files\FreeEDR", _ => null));
    }

    [Fact]
    public void Enforce_ends_and_locks_away_an_unsigned_malware_file()
    {
        var dir = TempDir();
        try
        {
            var exe = Path.Combine(dir, "x.exe");
            File.WriteAllText(exe, "MZ test");
            var e = R($$"""{"id":"1","blade":"ioc","severity":"Critical","title":"Known malware: X","process":{{J(exe)}},"pid":"1234"}""");
            var plan = Enforcement.Plan(e, On("malware"), @"C:\Program Files\FreeEDR", _ => null);
            Assert.NotNull(plan);
            Assert.True(plan!.Kill);
            Assert.True(plan.Quarantine);
            Assert.Equal(1234, plan.Pid);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Core_Windows_and_FreeEDR_are_never_stopped()
    {
        var sys32 = EdrPaths.System32;
        foreach (var img in new[] { $@"{sys32}\svchost.exe", $@"{sys32}\lsass.exe", @"C:\Windows\explorer.exe", @"C:\Program Files\FreeEDR\bin\FreeEDR-Engine.exe" })
        {
            var e = R($$"""{"id":"1","blade":"realtime","severity":"High","title":"t","rule":"Credential dumping tool","process":{{J(img)}},"pid":"999"}""");
            Assert.Null(Enforcement.Plan(e, On("realtime"), @"C:\Program Files\FreeEDR", _ => null));
        }
    }

    [Fact]
    public void A_misused_Windows_tool_is_ended_but_its_file_is_never_moved()
    {
        var ps = $@"{EdrPaths.System32}\WindowsPowerShell\v1.0\powershell.exe";
        var e = R($$"""{"id":"1","blade":"realtime","severity":"High","title":"Encoded PowerShell command","rule":"Encoded PowerShell command","process":{{J(ps)}},"parent":{{J(@"C:\Users\u\AppData\Local\Temp\a.exe")}},"pid":"4321"}""");
        var plan = Enforcement.Plan(e, On("realtime"), @"C:\Program Files\FreeEDR", p => p.EndsWith("powershell.exe", StringComparison.OrdinalIgnoreCase) ? "Microsoft Windows" : null);
        Assert.NotNull(plan);
        Assert.True(plan!.Kill);
        Assert.False(plan.Quarantine);
    }

    [Fact]
    public void Probably_fine_and_was_this_you_alerts_are_not_enforced()
    {
        var signed = R($$"""{"id":"1","blade":"realtime","severity":"High","title":"x","rule":"x","process":{{J(@"C:\Program Files\App\app.exe")}},"pid":"77"}""");
        Assert.Null(Enforcement.Plan(signed, On("realtime"), "", _ => "Some Maker Ltd"));
        var pinned = R($$"""{"id":"2","blade":"realtime","severity":"High","title":"New user or admin group change","rule":"New user or admin group change","process":{{J(@"C:\Users\u\x.exe")}},"pid":"78"}""");
        if (Ps.Match(pinned.S("title"), Catalog.ConfirmPattern)) Assert.Null(Enforcement.Plan(pinned, On("realtime"), "", _ => null));
    }

    [Fact]
    public void Network_enforce_blocks_only_public_threat_list_addresses()
    {
        var bad = R("""{"id":"1","blade":"network","severity":"High","title":"Connection to a blocklisted address","kind":"bad-ip","destIp":"203.0.113.50","list":"test"}""");
        Assert.Equal("203.0.113.50", Enforcement.Plan(bad, On("network"), "", _ => null)?.BlockIp);
        var lan = R("""{"id":"2","blade":"network","severity":"High","title":"Connection to a blocklisted address","kind":"bad-ip","destIp":"169.254.10.5","list":"test"}""");
        Assert.Null(Enforcement.Plan(lan, On("network"), "", _ => null));
    }

    [Fact]
    public void Quarantine_and_restore_put_the_file_back()
    {
        var dir = TempDir();
        try
        {
            var exe = Path.Combine(dir, "app", "x.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(exe)!);
            File.WriteAllText(exe, "MZ test");
            var q = Path.Combine(dir, "q");
            var meta = Enforcement.Quarantine(q, exe, R("""{"id":"a1","blade":"ioc","title":"t"}"""), lockDown: false);
            Assert.False(File.Exists(exe));
            Assert.Single(Enforcement.List(q));
            var (ok, _, _) = Enforcement.Restore(q, meta.Str("id"));
            Assert.True(ok);
            Assert.True(File.Exists(exe));
            Assert.Empty(Enforcement.List(q));
            Assert.False(Enforcement.Restore(q, "..\\..\\evil").Ok);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Enforce_stops_itself_after_five_actions_in_a_minute()
    {
        var g = new Enforcement.RateGuard();
        var t = new DateTime(2026, 1, 1, 12, 0, 0);
        for (var i = 0; i < Enforcement.MaxPerMinute; i++) Assert.True(g.Allow(t.AddSeconds(i)));
        Assert.False(g.Allow(t.AddSeconds(10)));
        Assert.True(g.Allow(t.AddMinutes(2)));
    }

    [Fact]
    public void A_short_health_hiccup_such_as_waking_from_sleep_raises_no_alert()
    {
        var h = new ModuleHealth();
        var t = new DateTime(2026, 1, 1, 12, 0, 0);
        ModuleProbe P(bool ok) => new("network-loop", "network", "network check loop", ok, "late", "Medium", Tamper: false, Grace: TimeSpan.FromMinutes(10));
        Assert.Empty(h.Update([P(true)], t));
        Assert.Empty(h.Update([P(false)], t.AddMinutes(1)));
        Assert.Empty(h.Update([P(true)], t.AddMinutes(2)));
        Assert.Empty(h.Update([P(false)], t.AddMinutes(3)));
        Assert.Empty(h.Update([P(false)], t.AddMinutes(8)));
        Assert.Single(h.Update([P(false)], t.AddMinutes(14)));
    }

    [Fact]
    public void A_text_search_for_FreeEDR_words_is_not_tampering()
    {
        Assert.NotNull(Detection.BuiltInBenign("FreeEDR or Sysmon tampering", 1, @"C:\Program Files\Git\usr\bin\grep.exe", "grep -rn \"stop FreeEDR\" .", ""));
        Assert.Null(Detection.BuiltInBenign("FreeEDR or Sysmon tampering", 1, $@"{EdrPaths.System32}\sc.exe", "sc stop FreeEDR", ""));
    }

    [Fact]
    public void A_signed_test_runner_writing_a_start_up_entry_into_a_temp_test_folder_is_FYI()
    {
        var th = @"C:\Program Files\dotnet\sdk\10.0.100\testhost.exe";
        var e = R($$"""{"id":"1","blade":"sigma","severity":"High","title":"New RUN Key Pointing to Suspicious Folder","process":{{J(th)}},"detail":{{J(@"Proc: " + th + @" ¦ Details: ""C:\Users\u\AppData\Local\Temp\SampleTests_1a2b\app.exe"" ¦ RegKey: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\X")}}}""");
        Assert.True(Verdicts.IsTestRunStartupEntry(e, th, _ => "Microsoft Corporation"));
        Assert.False(Verdicts.IsTestRunStartupEntry(e, th, _ => null));
        Assert.False(Verdicts.IsTestRunStartupEntry(e, @"C:\Users\u\testhost.exe", _ => null));
    }

    [Fact]
    public void The_same_command_line_seen_from_a_signed_parent_is_probably_fine_without_a_parent_too()
    {
        var pwsh = @"C:\Program Files\PowerShell\7\pwsh.exe";
        var ai = @"C:\Users\u\AppData\Local\Tool\tool.exe";
        var cmd = "\"" + pwsh + "\" -NoProfile -EncodedCommand AAAABBBBCCCCDDDD";
        string Sig(string id, string parent) =>
            $$"""{"id":"{{id}}","time":"2026-11-0{{id}} 10:00:00","blade":"sigma","severity":"Medium","title":"Rule {{id}}","process":{{J(pwsh)}},"detail":{{J("Cmdline: " + cmd + (parent.Length > 0 ? " ¦ ParentImage: " + parent : ""))}}}""";
        var x = new EdrInputs();
        x.Events.Add(Rec.Parse(Sig("1", ai))!);
        x.Events.Add(Rec.Parse(Sig("2", ""))!);
        var m = new ModelBuilder(x, new Signers(p => Ps.Eq(p, ai) ? "Tool Maker Inc" : null)).Build();
        var lone = m.Sec["sigma"].Rows[0].First(r => r.Ev?.S("id") == "2");
        Assert.Equal(Verdicts.ProbablyFine, lone.Verdict);
    }

    [Fact]
    public void Tray_icon_is_red_only_for_act_now_and_check_items_stay_green()
    {
        Assert.Contains("\"act\" => ShieldState.Alert", Src(@"src\Edr.Tray\ShieldIcon.cs"));
        var mb = Src(@"src\Edr.Core\ModelBuilder.cs");
        Assert.Contains("return new(\"act\",", mb);
        Assert.Contains("Nothing urgent.", mb);
    }

    [Fact]
    public void Missing_engine_is_explained_instead_of_offering_a_restart_that_cannot_work()
    {
        var q = EngineDiagnosis.Explain(false, false, "Trojan:Win32/Example");
        Assert.Equal(EngineDiagnosis.Quarantined, q.Kind);
        Assert.False(q.CanRestart);
        Assert.Contains("Defender", q.Title);
        Assert.Equal(EngineDiagnosis.ServiceMissing, EngineDiagnosis.Explain(true, false, null).Kind);
        Assert.Equal(EngineDiagnosis.FileMissing, EngineDiagnosis.Explain(false, true, null).Kind);
        Assert.True(EngineDiagnosis.Explain(true, true, null).CanRestart);
    }

    [Fact]
    public void Ui_audit_fixes_stay_in_place()
    {
        Assert.Contains("CloseIfHandled", Src(@"src\Edr.Tray\Views\IncidentWindow.cs"));
        Assert.Contains("ApplyContrast", Src(@"src\Edr.Tray\App.axaml.cs"));
        Assert.DoesNotContain("#6CA2FF\" /></Style>", Src(@"src\Edr.Tray\Theme.axaml"));
        Assert.Contains("ShowMeTarget", Src(@"src\Edr.Tray\Views\HomePage.cs"));
        Assert.Contains("_autoApps.IsChecked = _c.Prefs.AutoApps", Src(@"src\Edr.Tray\Views\SettingsPage.cs"));
        Assert.Contains("\"Show why\"", Src(@"src\Edr.Tray\Controller.cs"));
        Assert.Contains("AutomationLiveSetting.Polite", Src(@"src\Edr.Tray\MainWindow.axaml.cs"));
        Assert.Contains("Back in Open.", Src(@"src\Edr.Tray\Controller.cs"));
        Assert.Contains("Key.Delete", Src(@"src\Edr.Tray\Views\ListPage.cs"));
        foreach (var f in new[] { @"src\Edr.Core\Catalog.cs", @"src\Edr.Core\Hints.cs", @"src\Edr.Core\Glossary.cs" })
            Assert.DoesNotContain(" door", Src(f));
        Assert.DoesNotContain("Fix all security holes", Src(@"src\Edr.Tray\MainWindow.axaml.cs"));
        Assert.DoesNotContain("worst: {", Src(@"src\Edr.Tray\Views\Ui.cs"));
        Assert.DoesNotContain("\"Help me decide\", \"ghost small\"", Src(@"src\Edr.Tray\Views\HomePage.cs"));
        Assert.DoesNotContain("Badge(\"all\"", Src(@"src\Edr.Tray\MainWindow.axaml.cs"));
        Assert.Contains("ToolTip.SetTip(title, ", Src(@"src\Edr.Tray\Views\HomePage.cs"));
        Assert.Contains("what.TextWrapping = TextWrapping.Wrap", Src(@"src\Edr.Tray\Views\IncidentWindow.cs"));
    }
}
