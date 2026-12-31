using Edr.Core.Native;
using Xunit;

namespace Edr.Core.Tests;

public class SignInRulesTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 12, 0, 0);

    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    [Theory]
    [InlineData("sshd: Failed password for admin from 203.0.113.7 port 50123 ssh2", false, "admin", "203.0.113.7")]
    [InlineData("sshd: Failed password for invalid user oracle from 198.51.100.9 port 4242 ssh2", false, "oracle", "198.51.100.9")]
    [InlineData("sshd: Invalid user test from 203.0.113.8 port 1", false, "test", "203.0.113.8")]
    [InlineData("sshd: Accepted publickey for alice from 192.0.2.10 port 5555 ssh2: ED25519 SHA256:x", true, "alice", "192.0.2.10")]
    public void Ssh_lines_are_parsed(string payload, bool ok, string user, string ip)
    {
        var line = SignInRules.ParseSsh(payload);
        Assert.NotNull(line);
        Assert.Equal(ok, line!.Success);
        Assert.Equal(user, line.User);
        Assert.Equal(ip, line.Ip);
    }

    [Fact]
    public void Other_ssh_lines_are_ignored() => Assert.Null(SignInRules.ParseSsh("sshd: Server listening on 0.0.0.0 port 22."));

    [Fact]
    public void Sql_server_failures_give_address_and_user()
    {
        string[] values = ["sa", " Reason: Password did not match that for the login provided.", " [CLIENT: 203.0.113.5]"];
        Assert.Equal("203.0.113.5", SignInRules.SqlClientIp(values));
        Assert.Equal("203.0.113.5", SignInRules.SqlClientIp(["Login failed for user 'sa'. Reason: x [CLIENT: 203.0.113.5]"]));
        Assert.Equal("sa", SignInRules.SqlUser(["Login failed for user 'sa'. Reason: x [CLIENT: 203.0.113.5]"]));
        Assert.Null(SignInRules.SqlClientIp(["Login failed for user 'sa'. [CLIENT: <local machine>]"]));
    }

    [Fact]
    public void One_or_two_wrong_passwords_before_success_do_not_alert()
    {
        var w = new SignInWatch();
        w.Failure("203.0.113.1", "alice", T0);
        w.Failure("203.0.113.1", "alice", T0.AddMinutes(1));
        Assert.Equal(0, w.FailuresBeforeSuccess("203.0.113.1", T0.AddMinutes(2)));
    }

    [Fact]
    public void Three_failures_in_24_hours_then_success_alerts_once()
    {
        var w = new SignInWatch();
        w.Failure("203.0.113.2", "alice", T0);
        w.Failure("203.0.113.2", "alice", T0.AddHours(5));
        w.Failure("203.0.113.2", "alice", T0.AddHours(20));
        Assert.Equal(3, w.FailuresBeforeSuccess("203.0.113.2", T0.AddHours(21)));
        Assert.Equal(0, w.FailuresBeforeSuccess("203.0.113.2", T0.AddHours(21)));
    }

    [Fact]
    public void Failures_older_than_24_hours_do_not_count()
    {
        var w = new SignInWatch();
        for (var i = 0; i < 3; i++) w.Failure("203.0.113.3", "alice", T0.AddMinutes(i));
        Assert.Equal(0, w.FailuresBeforeSuccess("203.0.113.3", T0.AddHours(25)));
    }

    [Fact]
    public void Fast_spread_out_guessing_is_found()
    {
        var w = new SignInWatch();
        for (var i = 0; i < 10; i++) w.Failure($"203.0.113.{10 + i % 5}", @"PC\Alice", T0.AddMinutes(i * 5));
        var s = w.CheckSpray("alice", T0.AddMinutes(50));
        Assert.NotNull(s);
        Assert.Equal("fast", s!.Speed);
        Assert.Equal(5, s.Ips.Count);
        Assert.Null(w.CheckSpray("alice", T0.AddMinutes(51)));
    }

    [Fact]
    public void Slow_spread_out_guessing_is_found()
    {
        var w = new SignInWatch();
        for (var i = 0; i < 20; i++) w.Failure($"198.51.100.{i % 10 + 1}", "bob", T0.AddHours(i));
        Assert.Equal("slow", w.CheckSpray("bob", T0.AddHours(20))?.Speed);
    }

    [Fact]
    public void Many_failures_from_one_address_are_not_spread_out()
    {
        var w = new SignInWatch();
        for (var i = 0; i < 30; i++) w.Failure("203.0.113.50", "carol", T0.AddMinutes(i));
        Assert.Null(w.CheckSpray("carol", T0.AddMinutes(30)));
    }

    [Fact]
    public void Unnamed_event_data_is_kept()
    {
        var xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>18456</EventID><TimeCreated SystemTime='2026-01-01T10:00:00.000Z'/><Channel>Application</Channel></System>" +
                  "<EventData><Data>sa</Data><Data> [CLIENT: 203.0.113.5]</Data></EventData></Event>";
        var r = EventRecord.FromXml(xml)!;
        Assert.Equal("sa", r["Data0"]);
        Assert.Equal("203.0.113.5", SignInRules.SqlClientIp(r.Data.Values));
    }

    [Fact]
    public void Engine_watches_ssh_sql_and_lockouts()
    {
        var e = Src(@"src\Edr.Engine\Engine.cs");
        Assert.Contains("new(\"w2b-ssh\", \"OpenSSH/Operational\", \"*[System[(EventID=4)]]\", Optional: true)", e);
        Assert.Contains("new(\"w2b-sql\", \"Application\", \"*[System[(EventID=18456)]]\")", e);
        Assert.Contains("new(\"w2b-lockout\", \"Security\", \"*[System[(EventID=4740)]]\")", e);
        Assert.Contains("catch (IOException e) when (w.Optional)", e);
        var w = Src(@"src\Edr.Engine\Wail2Ban.cs");
        Assert.Contains("if (Cracked(ip, user, how, r.Time)) return;", w);
        Assert.Contains("_signIns.CheckSpray(user, DateTime.Now)", w);
    }

    [Fact]
    public void Remote_control_tools_are_open_ports()
    {
        Assert.Contains(Doors.Watched, d => d.Port == 7070 && d.Service.Contains("AnyDesk"));
        Assert.Contains(Doors.Watched, d => d.Port == 5938 && d.Service.Contains("TeamViewer"));
    }

    [Fact]
    public void Log_hits_from_before_the_install_are_history()
    {
        static string Event(string localTime) =>
            new DateTimeOffset(DateTime.Parse(localTime, System.Globalization.CultureInfo.InvariantCulture)).ToString("yyyy-MM-dd HH:mm:ss.fff zzz", System.Globalization.CultureInfo.InvariantCulture);
        Assert.True(ModelBuilder.BeforeInstall(Event("2026-11-28 15:57:26.799"), "2026-12-01T17:39:37"));
        Assert.True(ModelBuilder.BeforeInstall(Event("2026-12-01 17:39:36"), "2026-12-01T17:39:37"));
        Assert.False(ModelBuilder.BeforeInstall(Event("2026-12-01 18:00:00"), "2026-12-01T17:39:37"));
        Assert.False(ModelBuilder.BeforeInstall("2026-11-28 15:57:26", ""));
    }

    [Fact]
    public void Network_page_has_incoming_and_outgoing_views()
    {
        var w = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.Contains("(\"in\", \"Incoming network traffic\"), (\"out\", \"Outgoing network traffic\")", w);
        Assert.Contains("\"Block password guessers\"", w);
        Assert.Contains("\"Block bad servers\"", w);
        Assert.DoesNotContain("Wail2BanMode()", w);
    }

    [Fact]
    public void Size_is_normal_by_default_with_compact_and_large()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("new ChoiceGroup(_sizeNormal, _sizeSmall, _sizeLarge)", s);
        Assert.DoesNotContain("Comfortable", s);
        Assert.Contains("_ => \"normal\"", Src(@"src\Edr.Tray\Services\Preferences.cs"));
    }

    [Fact]
    public void Running_games_wrap_inside_the_card()
    {
        var s = Src(@"src\Edr.Tray\Views\SettingsPage.cs");
        Assert.Contains("var row = Ui.Wrap(Ui.T(\"🎮 Running games:\"", s);
    }
}
