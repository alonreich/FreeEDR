using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class QaRound12Tests
{
    private static string RepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return d.FullName;
        throw new FileNotFoundException("project_structure.txt");
    }

    [Theory]
    [InlineData("""net user bob "hunter 2" /add""", "hunter 2")]
    [InlineData("""net user bob "P@ss!w0rd" /add""", "P@ss!w0rd")]
    [InlineData("""net.exe use Z: \\fileserver\share "S3cret Pw" /user:CORP\bob""", "S3cret Pw")]
    public void A_quoted_password_given_to_net_user_or_net_use_is_hidden(string line, string secret)
    {
        var hidden = SecretScrub.Text(line);
        Assert.DoesNotContain(secret, hidden);
        Assert.Contains(SecretScrub.Mask, hidden);
        Assert.Equal(hidden, SecretScrub.Text(hidden));
    }

    [Theory]
    [InlineData("mysql.exe -u root -pS3cretPw! shop", "S3cretPw!")]
    [InlineData("mysqldump -h db01 -u backup -pS3cretPw! --all-databases", "S3cretPw!")]
    public void A_password_glued_to_the_mysql_p_switch_is_hidden(string line, string secret)
    {
        var hidden = SecretScrub.Text(line);
        Assert.DoesNotContain(secret, hidden);
        Assert.Contains(SecretScrub.Mask, hidden);
    }

    [Fact]
    public void Ask_AI_hides_the_whole_name_of_another_account_whose_profile_folder_has_a_space()
    {
        var t = PromptMask.Folders(@"C:\Users\Jane Doe\Downloads\z.exe and C:\Users\Jane Doe\AppData\Roaming\x.dll", null, "user1");
        Assert.DoesNotContain("Doe", t);
        Assert.DoesNotContain("Jane", t);
        Assert.Contains(@"\Downloads\z.exe", t);
    }

    [Fact]
    public void Ask_AI_hides_a_known_account_with_a_space_in_its_name_inside_its_profile_path()
    {
        var t = ExplainPrompt.Private(@"user: OFFICE\Jane Doe ran C:\Users\Jane Doe\Downloads\z.exe", "user1", "OFFICE-PC", [@"OFFICE\Jane Doe"], @"C:\Users\user1");
        Assert.DoesNotContain("Doe", t);
        Assert.DoesNotContain("Jane", t);
    }

    [Fact]
    public void Ask_AI_masking_keeps_this_users_own_profile_with_a_space_as_USERPROFILE()
    {
        var t = PromptMask.Folders(@"C:\Users\Jane Doe\Downloads\z.exe", @"C:\Users\Jane Doe", "Jane Doe");
        Assert.Equal(@"%USERPROFILE%\Downloads\z.exe", t);
    }

    [Fact]
    public void The_firewall_rule_for_a_closed_port_names_the_real_Settings_location()
    {
        Assert.Contains("Settings > Closed ports", Firewall.DoorRuleDescription);
        Assert.DoesNotContain("Wail2Ban", Firewall.DoorRuleDescription);
        var src = File.ReadAllText(Path.Combine(RepoRoot(), @"src\Edr.Core\Native\Firewall.cs"));
        Assert.DoesNotContain("Settings > Wail2Ban > Closed ports", src);
        var added = new List<string>();
        Firewall.CloseDoor(445, () => [], a => { added.Add(a); return 0; });
        Assert.Contains($"description=\"{Firewall.DoorRuleDescription}\"", Assert.Single(added));
    }

    private static Dictionary<string, string> FwReg(string name, bool active = true, string action = "Block") =>
        new(StringComparer.OrdinalIgnoreCase) { ["Name"] = name, ["Active"] = active ? "TRUE" : "FALSE", ["Action"] = action, ["Dir"] = "In" };

    [Fact]
    public void A_closed_port_rule_switched_off_in_Windows_Firewall_is_not_listed_as_closed()
    {
        Assert.Equal([445], Firewall.ClosedDoors([FwReg(Doors.RuleName(445, "TCP")), FwReg(Doors.RuleName(3389, "TCP"), active: false)]));
        Assert.Empty(Firewall.ClosedDoors([FwReg(Doors.RuleName(445, "TCP"), action: "Allow")]));
    }

    [Fact]
    public void Closing_a_port_again_replaces_a_switched_off_rule()
    {
        var name = Doors.RuleName(445, "TCP");
        var calls = new List<string>();
        Firewall.CloseDoor(445, () => [FwReg(name, active: false)], a => { calls.Add(a); return 0; });
        Assert.Equal(2, calls.Count);
        Assert.StartsWith($"advfirewall firewall delete rule name=\"{name}\"", calls[0]);
        Assert.StartsWith($"advfirewall firewall add rule name=\"{name}\"", calls[1]);

        calls.Clear();
        Firewall.CloseDoor(445, () => [FwReg(name)], a => { calls.Add(a); return 0; });
        Assert.Empty(calls);
    }

    [Fact]
    public void Closing_Remote_Desktop_is_undone_when_the_second_rule_fails()
    {
        var calls = new List<string>();
        var ex = Assert.Throws<IOException>(() => Firewall.CloseDoor(3389, () => [], a =>
        {
            calls.Add(a);
            return a.Contains("add rule", StringComparison.Ordinal) && a.Contains("protocol=UDP", StringComparison.Ordinal) ? 1 : 0;
        }));
        Assert.Contains("UDP", ex.Message);
        Assert.Equal($"advfirewall firewall delete rule name=\"{Doors.RuleName(3389, "TCP")}\"", calls[^1]);
    }

    private static Sweep.FwRule Rdp() => Sweep.ParseRule("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|Profile=Private|LPort=3389|Name=Remote Desktop - User Mode (TCP-In)|");

    private static Sweep.FwRule ClosedDoor(bool active) =>
        Sweep.ParseRule($"v2.33|Action=Block|Active={(active ? "TRUE" : "FALSE")}|Dir=In|Protocol=6|LPort=3389|Name={Doors.RuleName(3389, "TCP")}|Desc=Closed from the FreeEDR dashboard.|");

    [Fact]
    public void A_port_closed_by_FreeEDR_clears_its_open_port_alert()
    {
        Assert.Single(Sweep.Exposure([3389], [Rdp()]));
        Assert.Empty(Sweep.Exposure([3389], [Rdp(), ClosedDoor(true)]));
    }

    [Fact]
    public void A_closed_port_rule_switched_off_in_Windows_Firewall_brings_the_open_port_alert_back()
    {
        var alert = Assert.Single(Sweep.Exposure([3389], [Rdp(), ClosedDoor(false)]));
        Assert.Equal(3389, alert["port"]!.GetValue<int>());
    }

    [Fact]
    public void Closed_port_rule_names_round_trip_for_every_closable_port_and_protocol()
    {
        foreach (var (port, _) in Doors.Watched)
            foreach (var proto in Doors.Protocols(port))
                Assert.Equal(port, Doors.PortOfRule(Doors.RuleName(port, proto)));
        Assert.Equal(["TCP", "UDP"], Doors.Protocols(3389));
        Assert.Null(Doors.PortOfRule(Doors.RuleName(3389, "ICMP")));
        Assert.Null(Doors.PortOfRule(Doors.RulePrefix + " TCP 3389 extra"));
    }
}
