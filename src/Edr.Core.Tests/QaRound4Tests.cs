using System.Text.Json.Nodes;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class QaRound4Tests
{
    private static string Folder(string name)
    {
        var d = Path.Combine(AppContext.BaseDirectory, "qa4", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
    }

    private static Context NewContext(string root, string exclusions = "{}")
    {
        var ctx = new Context(new EdrPaths(root, Path.Combine(root, "user", "x")));
        Directory.CreateDirectory(ctx.Paths.ConfigDir);
        File.WriteAllText(ctx.Paths.ExclusionsFile, exclusions);
        ctx.Excl.Load();
        return ctx;
    }

    private static List<JsonObject> Events(Context ctx) =>
        File.Exists(ctx.Paths.EventsFile)
            ? File.ReadAllLines(ctx.Paths.EventsFile).Select(l => JsonFile.Parse(l) as JsonObject).OfType<JsonObject>().ToList()
            : [];

    [Fact]
    public void Defender_scan_starts_MpCmdRun_directly_with_the_file_name_as_one_argument()
    {
        var file = @"C:\with space\a&calc.exe";
        var psi = DefenderFileScan.StartInfo(DefenderFileScan.Exe, file);
        Assert.Equal("MpCmdRun.exe", Path.GetFileName(psi.FileName), ignoreCase: true);
        Assert.False(psi.UseShellExecute);
        Assert.Equal(new[] { "-Scan", "-ScanType", "3", "-File", file }, psi.ArgumentList.ToArray());

        Assert.Contains("found no threats", DefenderFileScan.Describe(new(true, false, 0, "Scan finished."), file));
        Assert.Contains("found a threat", DefenderFileScan.Describe(new(true, false, 2, "Threat found"), file));
        Assert.Contains("could not scan", DefenderFileScan.Describe(new(true, false, 5, "error"), file));
        Assert.Contains("could not be started", DefenderFileScan.Describe(new(false, false, -1, ""), file));
    }

    [Fact]
    public void Banning_a_trusted_address_is_reported_as_not_done()
    {
        var root = Folder("ban");
        var ctx = NewContext(root, """{"wail2ban":[{"id":"w1","cidr":"203.0.113.0/24"}]}""");
        var cmds = new Commands(ctx, new Wail2Ban(ctx), new Scanner(ctx));
        Assert.False(cmds.Execute(new JsonObject { ["action"] = "block", ["blade"] = "wail2ban", ["ip"] = "203.0.113.5" }, trusted: true));
        Assert.True(cmds.LastFailed);
        Assert.Contains("trusted", cmds.LastNote);
        Assert.Empty(ctx.Blocks.Items);
        Assert.Contains(Events(ctx), e => e.Str("title").Contains("was not banned"));
        Directory.Delete(root, true);
    }

    [Fact]
    public void A_defender_allow_that_defender_refuses_is_reported_and_a_repeated_allow_is_added_once()
    {
        var root = Folder("defender");
        var ctx = NewContext(root);
        var calls = 0;
        var cmds = new Commands(ctx, new Wail2Ban(ctx), new Scanner(ctx)) { AddDefenderAllow = (_, _) => { calls++; return (false, "access denied"); } };
        var op = new JsonObject { ["action"] = "exclude", ["blade"] = "defender", ["kind"] = "asr", ["path"] = @"C:\Tools\a.exe" };
        Assert.False(cmds.Execute((JsonObject)op.DeepClone(), trusted: true));
        Assert.True(cmds.LastFailed);
        Assert.Empty(ctx.Excl["defender"]);

        cmds.AddDefenderAllow = (_, _) => { calls++; return (true, ""); };
        Assert.True(cmds.Execute((JsonObject)op.DeepClone(), trusted: true));
        Assert.True(cmds.Execute((JsonObject)op.DeepClone(), trusted: true));
        Assert.Single(ctx.Excl["defender"]);
        Assert.Equal(2, calls);
        Directory.Delete(root, true);
    }

    [Fact]
    public void Repeated_allows_are_added_once_and_removing_one_removes_old_copies()
    {
        var root = Folder("dups");
        var ctx = NewContext(root, """{"cve":[{"id":"c1","cve":"GHSA-1","package":"pillow"},{"id":"c2","cve":"GHSA-1","package":"pillow"},{"id":"c3","cve":"GHSA-2","package":"pillow"}]}""");
        var cmds = new Commands(ctx, new Wail2Ban(ctx), new Scanner(ctx));
        Assert.True(cmds.Execute(new JsonObject { ["action"] = "exclude", ["blade"] = "cve", ["cve"] = "GHSA-2", ["package"] = "pillow" }, trusted: true));
        Assert.True(cmds.Execute(new JsonObject { ["action"] = "exclude", ["blade"] = "wail2ban", ["cidr"] = "198.51.100.7" }, trusted: true));
        Assert.True(cmds.Execute(new JsonObject { ["action"] = "exclude", ["blade"] = "wail2ban", ["cidr"] = "198.51.100.7" }, trusted: true));
        var hash = new string('a', 64);
        Assert.True(cmds.Execute(new JsonObject { ["action"] = "exclude", ["blade"] = "ioc", ["sha256"] = hash }, trusted: true));
        Assert.True(cmds.Execute(new JsonObject { ["action"] = "exclude", ["blade"] = "ioc", ["sha256"] = hash }, trusted: true));
        Assert.Equal(3, ctx.Excl["cve"].Count);
        Assert.Single(ctx.Excl["wail2ban"]);
        Assert.Single(ctx.Excl["ioc"]);

        Assert.True(cmds.Execute(new JsonObject { ["action"] = "unexclude", ["id"] = "c1" }, trusted: true));
        Assert.Equal("c3", Assert.Single(ctx.Excl["cve"]).Str("id"));
        Directory.Delete(root, true);
    }

    [Fact]
    public void Project_folder_trust_is_offered_only_for_developer_folders()
    {
        var drive = Path.GetPathRoot(EdrPaths.SystemRoot)!.TrimEnd('\\');
        Assert.Null(ActionBuilder.DevFolderOf($@"{drive}\Downloads\evil.exe"));
        Assert.Null(ActionBuilder.DevFolderOf($@"{drive}\Games\x\a.exe"));
        Assert.Null(ActionBuilder.DevFolderOf($@"{drive}\Digital\x\a.exe"));
        Assert.Equal($@"{drive}\MyProjects\", ActionBuilder.DevFolderOf($@"{drive}\MyProjects\app\bin\a.exe"));
        Assert.Equal($@"{drive}\Dev\", ActionBuilder.DevFolderOf($@"{drive}\Dev\x\a.exe"));
        Assert.Null(ActionBuilder.DevFolderOf($@"{EdrPaths.ProfilesRoot}\bob\Downloads\x\a.exe"));
        Assert.True(ActionBuilder.IsDevFolderName("my-repos"));
        Assert.False(ActionBuilder.IsDevFolderName("Encoder"));
    }

    private static string Row(params (string Text, int Cells)[] cols) =>
        string.Concat(cols.Select(c => c.Text + new string(' ', Math.Max(1, c.Cells - c.Text.Sum(ch => ch is >= '\u2E80' and <= '\uA4CF' ? 2 : 1)))));

    [Fact]
    public void Translated_and_wide_character_winget_output_is_parsed()
    {
        var german = string.Join("\n",
            Row(("Name", 20), ("ID", 20), ("Version", 10), ("Verfügbar", 10), ("Quelle", 6)),
            new string('-', 66),
            Row(("微信 WeChat", 20), ("Tencent.WeChat", 20), ("3.9.1", 10), ("3.9.2", 10), ("winget", 6)),
            Row(("7 Days Tool", 20), ("Some.Tool", 20), ("1.0", 10), ("1.1", 10), ("winget", 6)),
            "2 Aktualisierungen verfügbar.");
        var r = WingetParser.Read(german.Split('\n'));
        Assert.True(r.Readable);
        Assert.Equal(2, r.Apps.Count);
        Assert.Equal("Tencent.WeChat", r.Apps[0].Id);
        Assert.Equal("微信 WeChat", r.Apps[0].Name);
        Assert.Equal("3.9.2", r.Apps[0].Latest);
        Assert.Equal("Some.Tool", r.Apps[1].Id);

        Assert.False(WingetParser.Read(["Paket Info", new string('-', 20), "x y"]).Readable);
        var none = WingetParser.Read(["Es wurden keine Updates gefunden."]);
        Assert.True(none.Readable);
        Assert.False(none.TableFound);
    }

    [Fact]
    public void Open_doors_check_counts_any_port_and_server_program_rules()
    {
        var anyPort = Sweep.ParseRule("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|Name=Allow all inbound|");
        var chrome = Sweep.ParseRule(@"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=C:\Program Files\Google\Chrome\Application\chrome.exe|Name=Chrome|");
        var sshd = Sweep.ParseRule(@"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|App=C:\Windows\System32\OpenSSH\sshd.exe|Name=OpenSSH|");
        var udp = Sweep.ParseRule("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Public|LPort=445|Name=UDP 445|");
        var ranged = Sweep.ParseRule("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Public|LPort2_10=5000-6000|Name=Ranged|");
        Assert.Single(Sweep.Exposure([3389], [anyPort]));
        Assert.Empty(Sweep.Exposure([3389], [chrome]));
        Assert.Single(Sweep.Exposure([22], [sshd]));
        Assert.Empty(Sweep.Exposure([3389], [sshd]));
        Assert.Empty(Sweep.Exposure([445], [udp]));
        Assert.Single(Sweep.Exposure([5985], [ranged]));
        Assert.Empty(Sweep.Exposure([3389], [ranged]));
    }
}
