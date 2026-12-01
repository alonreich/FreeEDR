using System.Text.Json.Nodes;
using Xunit;

namespace Edr.Core.Tests;

public class DefenderAlertTests
{
    private const string Root = @"C:\Program Files\FreeEDR";

    [Theory]
    [InlineData("Category ID: 6 ¦ FWLink: https://go.microsoft.com/fwlink/?linkid=37020&name=Backdoor:ASP/Example&threatid=2147000001&enterprise=0 ¦ Severity ID: 5", "2147000001")]
    [InlineData("Threat Name: Trojan:Win32/Example ¦ Threat ID: 2147000002 ¦ Severity Name: Severe", "2147000002")]
    [InlineData("Threat: Trojan:Win32/Example.A!ml ¦ Detection ID: {00000000-0000-0000-0000-000000000000}", "")]
    public void Threat_id_is_read_from_the_details(string details, string want) => Assert.Equal(want, Defender.ThreatIdFrom(details));

    [Fact]
    public void Path_is_read_without_the_defender_prefix()
    {
        Assert.Equal(@"C:\Program Files\FreeEDR\bin\FreeEDR-Engine.exe", Defender.PathFrom(@"Threat: X ¦ Path: file:_C:\Program Files\FreeEDR\bin\FreeEDR-Engine.exe ¦ Proc: System"));
        Assert.Equal(@"C:\Users\Example\Downloads\a.zip", Defender.PathFrom(@"Path: containerfile:_C:\Users\Example\Downloads\a.zip; file:_C:\Users\Example\Downloads\a.zip->b.exe"));
        Assert.Equal("", Defender.PathFrom("Threat: X"));
    }

    [Fact]
    public void Own_program_means_one_of_freeedrs_four_programs_in_the_install_folder()
    {
        Assert.True(Defender.IsOwnProgram(@"C:\Program Files\FreeEDR\bin\FreeEDR-Engine.exe", Root));
        Assert.True(Defender.IsOwnProgram(@"c:\program files\freeedr\bin\tray\FreeEDR-Tray.exe", Root));
        Assert.True(Defender.IsOwnProgram(@"C:\Program Files\FreeEDR\setup-src\bin\FreeEDR-Installer.exe", Root));
        Assert.False(Defender.IsOwnProgram(@"C:\Program Files\FreeEDR\bin\other.exe", Root));
        Assert.False(Defender.IsOwnProgram(@"C:\Program Files\FreeEDR\bin-evil\FreeEDR-Engine.exe", Root));
        Assert.False(Defender.IsOwnProgram(@"C:\Users\Example\FreeEDR-Engine.exe", Root));
        Assert.False(Defender.IsOwnProgram("", Root));
    }

    [Fact]
    public void An_older_alert_about_freeedrs_installer_is_treated_as_own()
    {
        var e = Ev(new JsonObject { ["blade"] = "defender", ["kind"] = "malware", ["threat"] = "Trojan:Win32/Example.A!ml", ["threatId"] = "2147000005",
                                    ["severity"] = "Critical", ["process"] = @"C:\Program Files\FreeEDR\setup-src\bin\FreeEDR-Installer.exe",
                                    ["detail"] = @"file:_C:\Program Files\FreeEDR\setup-src\bin\FreeEDR-Installer.exe" });
        Assert.True(Defender.IsOwnAlert(e, Root));
        Assert.StartsWith("Nothing: it is FreeEDR's own program", Plain.Goal(e));
        Assert.DoesNotContain("Weaken antivirus", Plain.Goal(e));
    }

    [Fact]
    public void Own_exclusions_recorded_by_defender_are_not_alerts()
    {
        var root = EdrPaths.DefaultRoot;
        Assert.True(Detection.IsOwnEngineExclusion($@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\{root}\bin\tray\FreeEDR-Tray.exe = 0"));
        Assert.True(Detection.IsOwnEngineExclusion($@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\{root}\setup-src = 0"));
        Assert.False(Detection.IsOwnEngineExclusion($@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\{root} = 0"));
        Assert.False(Detection.IsOwnEngineExclusion(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\Example\x.exe = 0"));
    }

    [Fact]
    public void Defender_trusts_have_a_readable_audit_title()
    {
        var entry = new JsonObject { ["kind"] = "threat", ["path"] = "2147000006", ["note"] = "Trojan:Win32/Example" };
        Assert.Equal("Trusted in Defender: threat Trojan:Win32/Example (ID 2147000006)", Edr.Engine.ExclusionStore.AuditTitle("Trusted", "defender", Edr.Engine.ExclusionStore.DefenderSummary(entry)));
    }

    [Fact]
    public void Restore_and_delete_events_are_not_detections()
    {
        Assert.Contains("1009", Defender.NotDetectionEvents);
        Assert.DoesNotContain("1116", Defender.NotDetectionEvents);
    }

    private static Rec Ev(JsonObject o) => new(o);

    [Fact]
    public void Trust_in_defender_is_offered_only_when_it_can_work()
    {
        var withId = Ev(new JsonObject { ["blade"] = "defender", ["kind"] = "malware", ["threat"] = "Backdoor:ASP/Example", ["detail"] = "Threat ID: 2147000003" });
        var noId = Ev(new JsonObject { ["blade"] = "defender", ["kind"] = "malware", ["threat"] = "Trojan:Win32/Example.A!ml", ["detail"] = "Threat: Trojan:Win32/Example.A!ml" });
        var own = Ev(new JsonObject { ["blade"] = "defender", ["kind"] = "own", ["threat"] = "Trojan:Win32/Example.A!ml", ["threatId"] = "2147000004" });
        var asr = Ev(new JsonObject { ["blade"] = "defender", ["kind"] = "asr-audit", ["path"] = @"C:\Tools\x.exe" });
        Assert.True(ActionBuilder.CanTrustInDefender(withId));
        Assert.Equal("2147000003", ActionBuilder.ThreatIdOf(withId));
        Assert.False(ActionBuilder.CanTrustInDefender(noId));
        Assert.False(ActionBuilder.CanTrustInDefender(own));
        Assert.True(ActionBuilder.CanTrustInDefender(asr));
    }

    [Fact]
    public void Own_program_alerts_have_their_own_explanation()
    {
        var (what, todo) = Hints.For(Ev(new JsonObject { ["blade"] = "defender", ["kind"] = "own" }));
        Assert.Contains("FreeEDR's own programs", what);
        Assert.Contains("Do not trust the threat name", todo);
    }

    [Fact]
    public void Rule_update_failures_are_found_in_hayabusa_output()
    {
        var output = "\u001b[0mStart time: \u001b[0m2026/01/01 00:00\n\n\u001b[0m[ERROR] Failed git fetch to rules folder. failed to send request: example failure\n; class=Os (2)\n\u001b[0m[ERROR] Failed to update rules.\n";
        Assert.DoesNotContain('\u001b', ToolOutput.Clean(output));
        Assert.Equal("Failed git fetch to rules folder. failed to send request: example failure", ToolOutput.RuleUpdateFailure(output));
        Assert.Equal("", ToolOutput.RuleUpdateFailure("Rules updated: 5000 files."));
    }
}
