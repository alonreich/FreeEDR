using System.Globalization;
using System.Reflection;
using System.Text.Json.Nodes;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class QaRound7Tests
{
    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-qa7", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(d, "data"));
        Directory.CreateDirectory(Path.Combine(d, "config"));
        return d;
    }

    private static void Cleanup(string root)
    {
        try { Directory.Delete(root, true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static Context Ctx(string root) => new(new EdrPaths(root, Path.Combine(root, "user", "x")));

    private static List<JsonObject> Events(Context ctx) =>
        File.Exists(ctx.Paths.EventsFile) ? File.ReadAllLines(ctx.Paths.EventsFile).Select(l => (JsonObject)JsonNode.Parse(l)!).ToList() : [];

    [Theory]
    [InlineData(@"PsExec64.exe \\fileserver -u CORP\admin -p S3cretPw! cmd.exe", "S3cretPw!")]
    [InlineData("sqlcmd.exe -S db01 -U sa -P S3cretPw! -Q \"select 1\"", "S3cretPw!")]
    [InlineData("schtasks.exe /create /tn Backup /tr C:\\b.cmd /ru CORP\\bob /rp S3cretPw!", "S3cretPw!")]
    [InlineData(@"net.exe use Z: \\fileserver\share S3cretPw! /user:CORP\bob", "S3cretPw!")]
    [InlineData(@"net use \\fileserver\IPC$ /user:CORP\bob S3cretPw!", "S3cretPw!")]
    public void Passwords_given_to_common_admin_tools_are_hidden(string line, string secret)
    {
        var hidden = SecretScrub.Text(line);
        Assert.DoesNotContain(secret, hidden);
        Assert.Contains(SecretScrub.Mask, hidden);
        Assert.Equal(hidden, SecretScrub.Text(hidden));
    }

    [Theory]
    [InlineData("net user /add eviladmin S3cretPw!", "eviladmin", "S3cretPw!")]
    [InlineData(@"C:\Windows\system32\net1.exe user /add eviladmin S3cretPw!", "eviladmin", "S3cretPw!")]
    public void Net_user_add_before_the_name_hides_the_password_and_keeps_the_account_name(string line, string account, string secret)
    {
        var hidden = SecretScrub.Text(line);
        Assert.DoesNotContain(secret, hidden);
        Assert.Contains(account, hidden);
    }

    [Theory]
    [InlineData("ssh -p 2222 bob@example.com")]
    [InlineData("mkdir -p C:\\work\\a")]
    [InlineData("net use Z: \\\\fileserver\\share /persistent:yes")]
    [InlineData("net user /add eviladmin *")]
    [InlineData("net user /domain")]
    [InlineData("net user bob /active:no")]
    [InlineData(@"schtasks.exe /create /tn Backup /tr C:\b.cmd /ru CORP\bob /rp *")]
    [InlineData(@"PsExec.exe \\host -u CORP\admin cmd.exe")]
    public void Admin_command_lines_without_a_password_stay_as_they_are(string line) => Assert.Equal(line, SecretScrub.Text(line));

    [Fact]
    public async Task A_feed_download_that_cannot_connect_tells_the_user_why_instead_of_HTTP_0()
    {
        var root = Folder("feed");
        try
        {
            var ctx = Ctx(root);
            ctx.UseConfig(new EdrConfig { IocFeedUrl = "http://127.0.0.1:1/ioc_sha256.txt" });
            var scanner = new Scanner(ctx);
            var steps = new List<(string Name, bool Ok, string Message)>();
            Scanner.StepFn step = (n, ok, m, _) => steps.Add((n, ok, m));
            var feed = typeof(Scanner).GetMethod("IocFeedAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
            await (Task)feed.Invoke(scanner, [step, CancellationToken.None])!;
            var (_, ok, message) = Assert.Single(steps);
            Assert.False(ok);
            Assert.DoesNotContain("HTTP 0", message);
            Assert.Contains("refused the connection", message);
            Assert.Contains("kept the previous list", message);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Feed_failure_reasons_are_plain_and_carry_no_key()
    {
        Assert.Contains("timed out", Scanner.FeedFailure(new TaskCanceledException()));
        var why = Scanner.FeedFailure(new HttpRequestException("failed for https://feed.example.com/list?token=abcdef123456"));
        Assert.DoesNotContain("abcdef123456", why);
    }

    [Fact]
    public void A_damaged_allow_list_is_set_aside_reported_and_not_replaced_by_an_empty_one()
    {
        var root = Folder("excl");
        try
        {
            var ctx = Ctx(root);
            File.WriteAllText(ctx.Paths.ExclusionsFile, "{ \"realtime\": [ { \"id\": \"a\" ");
            ctx.Excl.Load();
            Assert.Single(Directory.GetFiles(ctx.Paths.ConfigDir, "exclusions.json.corrupt-*"));
            Assert.Contains(Events(ctx), e => e.Str("severity") == "High" && e.Str("title").Contains("exclusions", StringComparison.Ordinal));
            ctx.Excl.Save();
            Assert.False(File.Exists(ctx.Paths.ExclusionsFile));
            ctx.Excl.Add("ioc", new JsonObject { ["sha256"] = new string('a', 64), ["image"] = "" }, "tester");
            var saved = (JsonObject)JsonNode.Parse(File.ReadAllText(ctx.Paths.ExclusionsFile))!;
            Assert.Single((JsonArray)saved["ioc"]!);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_damaged_verdict_list_is_set_aside_and_not_replaced_by_an_empty_one()
    {
        var root = Folder("blocks");
        try
        {
            var ctx = Ctx(root);
            File.WriteAllText(ctx.Paths.BlocklistFile, "not json");
            ctx.Blocks.Load();
            Assert.Empty(ctx.Blocks.Items);
            Assert.Single(Directory.GetFiles(ctx.Paths.ConfigDir, "blocklist.json.corrupt-*"));
            ctx.Blocks.Save();
            Assert.False(File.Exists(ctx.Paths.BlocklistFile));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Allow_list_edits_made_outside_the_engine_are_picked_up()
    {
        var root = Folder("reload");
        try
        {
            var ctx = Ctx(root);
            ctx.Excl.Load();
            ctx.Excl.Add("cve", new JsonObject { ["cve"] = "CVE-2026-0001", ["package"] = "pkg" }, "tester");
            var o = ctx.Excl.ToJson();
            ((JsonArray)o["cve"]!).Add((JsonNode)new JsonObject { ["id"] = "b", ["cve"] = "CVE-2026-0002", ["package"] = "pkg" });
            JsonFile.WriteAtomic(ctx.Paths.ExclusionsFile, o);
            File.SetLastWriteTimeUtc(ctx.Paths.ExclusionsFile, DateTime.UtcNow.AddSeconds(5));
            ctx.Excl.ReloadIfChanged();
            Assert.Equal(2, ctx.Excl["cve"].Count);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_timed_pause_ends_by_itself_and_is_reported_once()
    {
        var root = Folder("pause");
        try
        {
            var ctx = Ctx(root);
            ctx.State.Load();
            ctx.State.Set("sigmaPausedUntil", DateTime.Now.AddMinutes(-1).ToString("s", CultureInfo.InvariantCulture));
            Assert.False(ctx.State.IsPaused("sigma"));
            Assert.False(ctx.State.IsPaused("sigma"));
            Assert.Equal("", ctx.State.PausedUntil("sigma"));
            Assert.Single(Events(ctx), e => e.Str("title").Contains("resumed automatically", StringComparison.Ordinal));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Pausing_everything_pauses_each_detection_part_but_not_Wail2Ban()
    {
        var root = Folder("pause-all");
        try
        {
            var ctx = Ctx(root);
            ctx.State.Load();
            ctx.State.Set("edrPausedUntil", DateTime.Now.AddMinutes(30).ToString("s", CultureInfo.InvariantCulture));
            foreach (var b in new[] { "realtime", "malware", "ioc", "yara", "sigma", "cve" }) Assert.True(ctx.State.IsPaused(b), b);
            Assert.False(ctx.State.IsPaused("wail2ban"));
            ctx.State.Save();
            var reloaded = Ctx(root);
            reloaded.State.Load();
            Assert.True(reloaded.State.IsPaused("realtime"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Wail2Ban_strikes_survive_a_restart_and_decay_one_per_day()
    {
        var root = Folder("strikes");
        try
        {
            var ctx = Ctx(root);
            var twoDaysAgo = DateTimeOffset.UtcNow.AddDays(-2).ToUnixTimeMilliseconds() / 1000.0;
            File.WriteAllText(ctx.Paths.StrikesFile + ".bak", $"203.0.113.9 3 {twoDaysAgo.ToString(CultureInfo.InvariantCulture)}\r\n");
            var w = new Wail2Ban(ctx);
            w.ReadStrikes();
            Assert.Equal(3, w.StrikesOf("203.0.113.9"));
            Assert.Equal((1500d, 2), w.BanDuration("203.0.113.9"));
            w.SaveStrikes(force: true);
            var again = new Wail2Ban(ctx);
            again.ReadStrikes();
            Assert.Equal(2, again.StrikesOf("203.0.113.9"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Every_CSharp_test_class_is_reported_by_the_test_bundle()
    {
        string Repo(string rel)
        {
            for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
                if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return Path.Combine(d.FullName, rel);
            throw new FileNotFoundException(rel);
        }
        var unit = File.ReadAllText(Repo(@"tests\02-Unit.Tests.ps1"));
        Assert.Contains("Add-RemainingCSharpResults", unit);
        Assert.Contains("function Add-RemainingCSharpResults", File.ReadAllText(Repo(@"tests\TestKit.ps1")));
    }
}
