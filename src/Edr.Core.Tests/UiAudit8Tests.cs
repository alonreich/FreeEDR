using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit8Tests
{
    private static Rec R(string json) => new((JsonObject)JsonNode.Parse(json)!);

    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static List<TrayAction> Acts(Row r, Func<string, string?>? signer = null) =>
        ActionBuilder.For([r], signer ?? (_ => null), _ => null, _ => false, _ => true, _ => false);

    private static string J(string s) => "\"" + s.Replace("\\", "\\\\") + "\"";

    private sealed class Signers(Func<string, string?> f) : ISignerLookup { public string? SignerOf(string path) => f(path); }

    private static readonly string[] TraySources =
    [
        @"src\Edr.Tray\MainWindow.axaml.cs", @"src\Edr.Tray\Controller.cs", @"src\Edr.Tray\Views\DetailView.cs", @"src\Edr.Tray\Views\HomePage.cs",
        @"src\Edr.Tray\Views\AllowedPage.cs", @"src\Edr.Tray\Views\ListPage.cs", @"src\Edr.Tray\Views\SettingsPage.cs", @"src\Edr.Tray\Services\Notifier.cs",
        @"src\Edr.Core\Actions.cs", @"src\Edr.Core\Catalog.cs", @"src\Edr.Core\Hints.cs", @"src\Edr.Core\RequestSummary.cs",
    ];

    [Fact]
    public void One_word_per_meaning_everywhere()
    {
        foreach (var f in TraySources)
        {
            var s = Src(f);
            foreach (var bad in new[] { "\"Show reviewed\"", "Remove the allow", "Ignore this rule", "new(\"Allowed\"", "Confirm as threat", "I use it on purpose",
                                        "Move back to {", "Move to {", "\"Review all\"", "reviewed marks", "Allow this exact chain", "\"Remove the verdict" })
                Assert.False(s.Contains(bad, StringComparison.Ordinal), $"{f} still says {bad}");
        }
        Assert.Equal("Trust IP", Catalog.Section("wail2ban").Allow);
        Assert.Equal("Trust this rule", Catalog.Section("sigma").Allow);
        Assert.Equal("Block", Catalog.Section("sigma").Block);
        Assert.Equal("Later", Catalog.Section("cve").Allow);
        Assert.All(Catalog.Sections, s => Assert.Equal("Open", s.Subs[0]));
    }

    [Fact]
    public void Actions_use_ignore_trust_hide_flag_and_ban()
    {
        var rt = R("""{"id":"1","blade":"realtime","rule":"Encoded PowerShell command","title":"Encoded PowerShell command","severity":"High","process":"C:\\Tools\\a.exe","parent":"C:\\Tools\\b.exe"}""");
        var acts = Acts(new Row { Kind = "event", Sec = "edr", Cols = [], Ev = rt, Group = [rt] });
        Assert.Contains(acts, a => a.Kind == ActionKind.MarkReviewed && a.Label == "Later");
        Assert.Contains(acts, a => a.Kind == ActionKind.Allow && a.Label == "Trust this chain");
        Assert.Contains(acts, a => a.Kind == ActionKind.OpenIncident && a.Label == "Full incident");

        var sg = R("""{"id":"2","blade":"sigma","title":"Some Rule","severity":"High","process":"C:\\Tools\\c.exe","detail":"Cmdline: c.exe -x ¦ Proc: C:\\Tools\\c.exe"}""");
        Assert.Contains(Acts(new Row { Kind = "event", Sec = "sigma", Cols = [], Ev = sg, Group = [sg] }), a => a.Kind == ActionKind.Allow && a.Label == "Trust c.exe for this rule");

        var cve = R("""{"id":"3","cve":"CVE-1","package":"p","version":"1"}""");
        Assert.Contains(Acts(new Row { Kind = "cve", Sec = "cve", Cols = [], Entry = cve }), a => a.Kind == ActionKind.IgnoreCve && a.Label == "Later");
        var excl = R("""{"id":"4","image":"C:\\Tools\\a.exe"}""");
        Assert.Contains(Acts(new Row { Kind = "excl", Sec = "edr", Cols = [], Entry = excl }), a => a.Kind == ActionKind.RemoveAllow && a.Label == "Untrust");
        Assert.Contains(Acts(new Row { Kind = "excl", Sec = "wail2ban", Cols = [], Entry = excl }), a => a.Kind == ActionKind.RemoveAllow && a.Label == "Untrust");
        Assert.Contains(Acts(new Row { Kind = "block", Sec = "edr", Cols = [], Entry = excl }), a => a.Kind == ActionKind.BackToDetected && a.Label == "Unblock");
        var ban = Acts(new Row { Kind = "ban", Sec = "wail2ban", Cols = [], Entry = R("""{"id":"5","ip":"203.0.113.5"}""") });
        Assert.Contains(ban, a => a.Kind == ActionKind.MoveToAllowed && a.Label == "Trust IP");
        Assert.Contains(ban, a => a.Kind == ActionKind.BackToDetected && a.Label == "Unblock");
        var exposure = R("""{"id":"6","blade":"exposure","title":"Remote Desktop is open","severity":"High","port":3389}""");
        var exposureActs = Acts(new Row { Kind = "event", Sec = "wail2ban", Cols = [], Ev = exposure, Group = [exposure] });
        Assert.Equal("Keep port 3389 open", exposureActs[0].Label);
        Assert.Equal("Limit to my network/VPN...", exposureActs[1].Label);
        Assert.Contains(exposureActs, a => a.Kind == ActionKind.MarkReviewed && a.Label == "Later");
    }

    [Fact]
    public void Main_action_labels_are_short()
    {
        var rt = R("""{"id":"1","blade":"realtime","rule":"Encoded PowerShell command","title":"Encoded PowerShell command","severity":"High","process":"C:\\Tools\\a.exe","parent":"C:\\Tools\\b.exe","ancestors":["C:\\Tools\\root.exe"]}""");
        foreach (var a in Acts(new Row { Kind = "event", Sec = "edr", Cols = [], Ev = rt, Group = [rt] }, _ => "Example Signer"))
        {
            Assert.DoesNotContain("(", a.Label, StringComparison.Ordinal);
            Assert.True(a.Label.Split(' ').Length <= 5, a.Label);
        }
        Assert.DoesNotContain("What is this app?", Src(@"src\Edr.Core\Actions.cs"), StringComparison.Ordinal);
        Assert.DoesNotContain("(story, chain, technical)", Src(@"src\Edr.Tray\Views\DetailView.cs"), StringComparison.Ordinal);
    }

    [Fact]
    public void Network_watchdog_waits_after_sleep_and_is_not_tamper()
    {
        var t0 = new DateTime(2026, 11, 26, 7, 54, 0);
        var wake = t0.AddMinutes(63);
        var awake = Watchdog.AwakeSince(t0, wake, DateTime.MinValue);
        Assert.Equal(wake, awake);
        Assert.True(Watchdog.NetworkLoopOk(wake.AddMinutes(1), t0, awake));
        Assert.True(Watchdog.NetworkLoopOk(wake.AddMinutes(14), t0, awake));
        Assert.False(Watchdog.NetworkLoopOk(wake.AddMinutes(16), t0, awake));
        Assert.Equal(DateTime.MinValue, Watchdog.AwakeSince(t0, t0.AddSeconds(30), DateTime.MinValue));
        Assert.True(Watchdog.NetworkLoopOk(t0.AddMinutes(10), t0, DateTime.MinValue));
        Assert.False(Watchdog.NetworkLoopOk(t0.AddMinutes(20), t0, DateTime.MinValue));
        var w = Src(@"src\Edr.Engine\Watchdog.cs");
        Assert.Contains("\"Medium\", Tamper: false, Grace: NetworkGrace)", w, StringComparison.Ordinal);
        Assert.Contains("c.Probe.Tamper ? \"tamper\" : \"health\"", w, StringComparison.Ordinal);
    }

    [Fact]
    public void FreeEDRs_own_clipboard_text_is_never_reported()
    {
        var prompt = ExplainPrompt.Header + "\nCmdline: pwsh -enc AAAABBBBCCCCDDDDEEEE";
        Assert.True(OwnClipboard.IsOwn(prompt));
        var mine = "powershell -NoP -W Hidden -c Start-Process calc " + Guid.NewGuid();
        var now = new DateTime(2026, 11, 26, 9, 0, 0);
        Assert.False(OwnClipboard.IsOwn(mine, now));
        OwnClipboard.Remember(mine, now);
        Assert.True(OwnClipboard.IsOwn(mine, now.AddMinutes(5)));
        Assert.False(OwnClipboard.IsOwn(mine, now.AddHours(2)));
        Assert.False(OwnClipboard.IsOwn("powershell -W Hidden -c something else", now));
        Assert.Contains("OwnClipboard.IsOwn(text)", Src(@"src\Edr.Tray\Services\ClipboardWatch.cs"), StringComparison.Ordinal);
        Assert.Contains("OwnClipboard.Remember(text)", Src(@"src\Edr.Core\Native\Win32.cs"), StringComparison.Ordinal);
    }

    [Fact]
    public void Claude_profile_covers_the_npm_install_and_the_parser_script()
    {
        var p = Profiles.Get("claude-code")!;
        var npm = @"C:\Users\someone\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe";
        var signers = new Signers(path => Ps.Eq(path, npm) ? Catalog.ClaudeSigner : null);
        foreach (var title in new[] { "Suspicious Encoded PowerShell Command Line", "Suspicious PowerShell Encoded Command Patterns", "PowerShell Base64 Encoded Invoke Keyword", "PowerShell Base64 Encoded WMI Classes" })
        {
            var e = R($$"""{"blade":"sigma","title":"{{title}}","process":"C:\\Program Files\\PowerShell\\7\\pwsh.exe","parent":{{J(npm)}},"detail":"Cmdline: pwsh -enc X"}""");
            Assert.Contains(p.Entries, x => Profiles.EntryMatches(x, e, signers));
            var unsigned = new Signers(_ => null);
            Assert.DoesNotContain(p.Entries, x => x.List == "sigma" && x.Parent.Length > 0 && Profiles.EntryMatches(x, e, unsigned));
        }
        Assert.Contains(p.Detect, d => d.Contains(@"npm\node_modules\@anthropic-ai\claude-code", StringComparison.OrdinalIgnoreCase));

        var script = "\nfunction Write-Result($Json) {\n}\n";
        var blob = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
        var hash = Detection.Sha256Of(blob);
        Assert.True(Detection.DetailMatches($"\"C:\\Program Files\\WindowsApps\\Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe\\pwsh.exe\" -NoProfile -NonInteractive -NoLogo -EncodedCommand {blob}", hash, "encoded-sha256"));
        Assert.True(Detection.DetailMatches($"pwsh.exe -enc {blob}", hash, "encoded-sha256"));
        Assert.False(Detection.DetailMatches($"pwsh.exe -enc {blob}AAAA", hash, "encoded-sha256"));
        Assert.False(Detection.DetailMatches($"pwsh.exe -Command {blob}", hash, "encoded-sha256"));
        Assert.Contains(p.Entries, x => x.List == "sigma" && x.Match == "encoded-sha256" && x.Detail == Profiles.ClaudeParserScriptSha256);
        foreach (var op in Profiles.Ops(p)) Assert.True(PatternRules.IsValidOp(op), op.ToJsonString());
        Assert.False(PatternRules.IsValidOp(new JsonObject { ["action"] = "exclude", ["blade"] = "sigma", ["title"] = "X", ["image"] = @"*\pwsh.exe", ["detail"] = "not-a-hash", ["match"] = "encoded-sha256" }));
    }

    [Fact]
    public void Broad_powershell_sigma_trusts_are_flagged_as_risky()
    {
        var broad = R("""{"id":"1","title":"PowerShell Base64 Encoded Invoke Keyword","image":"C:\\Program Files\\PowerShell\\7\\pwsh.exe"}""");
        Assert.NotNull(AllowRisk.Of("sigma", broad));
        var withParent = R("""{"id":"2","title":"PowerShell Base64 Encoded Invoke Keyword","image":"C:\\Program Files\\PowerShell\\7\\pwsh.exe","parent":"C:\\Tools\\x.exe"}""");
        Assert.Null(AllowRisk.Of("sigma", withParent));
        var fromProfile = R("""{"id":"3","title":"X","image":"*\\pwsh.exe","profile":"claude-code"}""");
        Assert.Null(AllowRisk.Of("sigma", fromProfile));
        var ev = R("""{"id":"4","blade":"sigma","title":"PowerShell Base64 Encoded Invoke Keyword","process":"C:\\Program Files\\PowerShell\\7\\pwsh.exe","detail":"Cmdline: pwsh -enc X ¦ Proc: C:\\Program Files\\PowerShell\\7\\pwsh.exe"}""");
        Assert.True(ActionBuilder.IsBroad(new TrayAction(ActionKind.Allow, "Trust"), ev));
    }

    [Fact]
    public void Sigma_signer_falls_back_to_the_current_version_when_the_old_one_is_gone()
    {
        var old = @"C:\Users\someone\AppData\Local\Claude-Data\anthropicpbc.claude_x\claude-code\2.1.325\806e0a45e6f5\claude.exe";
        var cur = @"C:\Users\someone\AppData\Local\Claude-Data\anthropicpbc.claude_x\claude-code\2.1.330\9424831ad51c\claude.exe";
        var inner = new Signers(p => Ps.Eq(p, cur) ? "Anthropic, PBC" : null);
        var s = new SiblingVersionSigners(inner, p => Ps.Eq(p, cur), pattern => Ps.Like(cur, pattern) ? [cur] : []);
        Assert.Equal("Anthropic, PBC", s.SignerOf(old));
        Assert.Equal("Anthropic, PBC", s.SignerOf(cur));
        var mixed = new SiblingVersionSigners(new Signers(p => p.Contains("2.1.330") ? "Anthropic, PBC" : "Someone Else"), _ => false,
            _ => [cur, cur.Replace("2.1.330", "2.1.331")]);
        Assert.Null(mixed.SignerOf(old));
        Assert.Null(new SiblingVersionSigners(inner, _ => false, _ => []).SignerOf(old));
        Assert.Null(new SiblingVersionSigners(inner, _ => false, _ => [cur]).SignerOf(@"C:\Tools\fixed\claude.exe"));
        Assert.Contains("new SiblingVersionSigners(new SignerCache())", Src(@"src\Edr.Engine\Scanner.cs"), StringComparison.Ordinal);
    }

    [Fact]
    public void Store_app_trusts_survive_app_updates()
    {
        Assert.Equal(@"C:\Program Files\WindowsApps\Microsoft.PowerShell_*_x64__8wekyb3d8bbwe\pwsh.exe",
            PatternRules.VersionlessPattern(@"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe\pwsh.exe"));
        var codex = @"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1119-907-0_26.1119.907.0_x64__3k8sg7r9htsxt\dependencies\native\powershell\pwsh.exe";
        var pat = PatternRules.VersionlessPattern(codex);
        Assert.Equal(@"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.*_*_x64__3k8sg7r9htsxt\dependencies\native\powershell\pwsh.exe", pat);
        Assert.True(Ps.Like(codex.Replace("26-1119-907-0_26.1119.907.0", "27-0101-100-0_27.101.100.0"), pat));
        Assert.Equal(@"C:\Tools\App\app.exe", PatternRules.VersionlessPattern(@"C:\Tools\App\app.exe"));
    }

    [Fact]
    public void Codex_bundled_powershell_is_covered_by_the_codex_profile()
    {
        var codex = $@"{EdrPaths.ProgramFiles}\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1119-907-0_26.1119.907.0_x64__3k8sg7r9htsxt\dependencies\native\powershell\pwsh.exe";
        var e = R($$"""{"blade":"sigma","title":"System File Execution Location Anomaly","process":{{J(codex)}},"detail":"Cmdline: pwsh -Command x"}""");
        Assert.Contains(Profiles.Get("openai-codex")!.Entries, x => Profiles.EntryMatches(x, e, new Signers(_ => null)));
        var fake = e.S("process").Replace("3k8sg7r9htsxt", "aaaaaaaaaaaaa");
        var e2 = R($$"""{"blade":"sigma","title":"System File Execution Location Anomaly","process":{{J(fake)}},"detail":"Cmdline: pwsh -Command x"}""");
        Assert.DoesNotContain(Profiles.Get("openai-codex")!.Entries, x => Profiles.EntryMatches(x, e2, new Signers(_ => null)));
        Assert.Contains("openai-codex", Profiles.RefreshedOnUpgrade);
        Assert.Contains("powershell-store", Profiles.RefreshedOnUpgrade);
    }

    [Fact]
    public void Sign_ins_from_your_own_vpn_gateway_are_recognised()
    {
        Assert.Equal("203.0.113.162", SigmaProcess.SourceIp("Type: 3 - NETWORK ¦ TgtUser: a ¦ SrcComp: DC2 ¦ SrcIP: 203.0.113.162 ¦ LID: 0x1"));
        Assert.Equal("", SigmaProcess.SourceIp("Type: 3 - NETWORK ¦ SrcIP: - ¦ LID: 0x1"));
        Assert.Equal("", SigmaProcess.SourceIp("Cmdline: x"));
        var s = Src(@"src\Edr.Engine\Scanner.cs");
        Assert.Contains("vpnGateways.Contains(src)", s, StringComparison.Ordinal);
        Assert.Contains("RememberGateway(p)", Src(@"src\Edr.Engine\NetWatch.cs"), StringComparison.Ordinal);
    }

    [Fact]
    public void Trust_audit_messages_keep_their_own_title()
    {
        var extra = ExclusionStore.AuditExtra(new JsonObject { ["kind"] = "audit", ["id"] = "e1" },
            new JsonObject { ["title"] = "*", ["image"] = @"C:\Tools\*", ["id"] = "x", ["detail"] = "d" });
        Assert.False(extra.ContainsKey("title"));
        Assert.Equal("*", extra.Str("entryTitle"));
        Assert.Equal("e1", extra.Str("id"));
        Assert.Equal("d", extra.Str("entryDetail"));
        Assert.Equal(@"C:\Tools\*", extra.Str("image"));
        Assert.StartsWith("Trusted: ", ExclusionStore.AuditTitle("Trusted", "sigma", "image=C:\\Tools\\*, title=*"), StringComparison.Ordinal);
    }
}
