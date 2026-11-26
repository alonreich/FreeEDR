using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class QaRound5Tests
{
    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-qa5", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
    }

    private static string Repo(string rel)
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return Path.Combine(d.FullName, rel);
        throw new FileNotFoundException(rel);
    }

    private static void Cleanup(string root)
    {
        try
        {
            var me = WindowsIdentity.GetCurrent().User!;
            foreach (var f in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
            {
                var s = new FileSecurity();
                s.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
                new FileInfo(f).SetAccessControl(s);
            }
            Directory.Delete(root, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    [Fact]
    public void The_feed_key_is_made_admin_only_again_after_the_install_folder_ACLs_are_reset()
    {
        var root = Folder("key");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.ConfigDir);
            new EdrConfig { IocFeedUrl = "https://feeds.example.com/hashes.txt?apikey=TopSecret123" }.Save(paths.ConfigFile);
            Assert.Contains(paths.FeedKeyFile, paths.AdminOnlyFiles);
            Assert.Contains(paths.SigmaCsv, paths.AdminOnlyFiles);
            Assert.True(AdminOnly.IsAdminOnly(paths.FeedKeyFile));

            var reset = new FileSecurity();
            reset.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(EdrPaths.UsersSid), FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            reset.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
            new FileInfo(paths.FeedKeyFile).SetAccessControl(reset);
            Assert.False(AdminOnly.IsAdminOnly(paths.FeedKeyFile));

            foreach (var f in paths.AdminOnlyFiles) AdminOnly.File(f);
            Assert.True(AdminOnly.IsAdminOnly(paths.FeedKeyFile));
            Assert.False(File.Exists(paths.SigmaCsv));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Setup_and_the_engine_re_apply_every_admin_only_file_after_resetting_ACLs()
    {
        var installer = File.ReadAllText(Repo(@"src\Edr.Setup\Installer.cs"));
        var acl = installer[installer.IndexOf("private void UserFoldersAndAcl()", StringComparison.Ordinal)..];
        acl = acl[..acl.IndexOf("private static List<", StringComparison.Ordinal)];
        var reset = acl.IndexOf("SafeAcl.ResetTree(", StringComparison.Ordinal);
        var files = acl.IndexOf("paths.AdminOnlyFiles", StringComparison.Ordinal);
        Assert.True(reset > 0 && files > reset, "Installer: AdminOnlyFiles must be applied after the recursive ACL reset");
        Assert.DoesNotContain("\"/T\"", acl);
        Assert.Contains("_ctx.Paths.AdminOnlyFiles", File.ReadAllText(Repo(@"src\Edr.Engine\Engine.cs")));
    }

    [Fact]
    public void A_changed_feed_address_that_still_holds_the_hidden_key_is_refused()
    {
        const string full = "https://feeds.example.com/hashes.txt?apikey=TopSecret123";
        var hidden = EdrConfig.RedactUrl(full);
        Assert.Contains(EdrConfig.Hidden, hidden);

        foreach (var stored in new[] { hidden, full })
        {
            Assert.Equal("", EdrConfig.FeedEditProblem(hidden, stored));
            Assert.Equal("", EdrConfig.FeedEditProblem($"  {hidden} ", stored));
            Assert.Equal("", EdrConfig.FeedEditProblem("https://other.example.com/list.txt?key=new", stored));
            Assert.Equal("", EdrConfig.FeedEditProblem("", stored));
            Assert.NotEqual("", EdrConfig.FeedEditProblem(hidden.Replace("feeds.example.com", "other.example.com"), stored));
        }
        Assert.NotEqual("", EdrConfig.FeedEditProblem(hidden, EdrConfig.DefaultFeed));

        var helper = File.ReadAllText(Repo(@"src\Edr.Control\Program.cs"));
        Assert.True(helper.IndexOf("FeedEditProblem", StringComparison.Ordinal) is var p && p > 0 && p < helper.IndexOf("cfg.Applied(req)", StringComparison.Ordinal));
        Assert.Contains("FeedEditProblem", File.ReadAllText(Repo(@"src\Edr.Tray\Views\SettingsPage.cs")));
    }

    private static (Context Ctx, string Root) W2bContext(int failCount)
    {
        var d = Folder("w2b");
        Directory.CreateDirectory(Path.Combine(d, "data"));
        var ctx = new Context(new EdrPaths(d, Path.Combine(d, "local")));
        ctx.UseConfig(new EdrConfig { Wail2Ban = new() { Block = false, FailCount = failCount } });
        return (ctx, d);
    }

    private static List<JsonObject> Events(Context ctx) =>
        File.Exists(ctx.Paths.EventsFile) ? File.ReadAllLines(ctx.Paths.EventsFile).Select(l => (JsonObject)JsonNode.Parse(l)!).ToList() : [];

    [Fact]
    public void Wail2Ban_counts_every_failure_of_a_fast_burst_from_one_log()
    {
        var (ctx, root) = W2bContext(5);
        try
        {
            var w = new Wail2Ban(ctx);
            var t = DateTime.Now;
            for (var i = 0; i < 5; i++) w.AddFailure("203.0.113.60", "Security", t.AddMilliseconds(200 * i), replay: false);
            var ev = Events(ctx);
            Assert.Equal(4, ev.Count(e => e.Str("kind") == "fail"));
            Assert.Single(ev, e => e.Str("kind") == "guess" && e.Truthy("threshold"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Wail2Ban_pairs_an_RDP_failure_with_one_copy_from_the_other_log_only()
    {
        var (ctx, root) = W2bContext(3);
        try
        {
            var w = new Wail2Ban(ctx);
            var t = DateTime.Now;
            w.AddFailure("203.0.113.61", "Security", t, replay: false);
            w.AddFailure("203.0.113.61", "RdpCoreTS", t.AddMilliseconds(500), replay: false);
            w.AddFailure("203.0.113.61", "RdpCoreTS", t.AddSeconds(1), replay: false);
            w.AddFailure("203.0.113.61", "Security", t, replay: true);
            var ev = Events(ctx);
            Assert.Equal(2, ev.Count(e => e.Str("kind") == "fail"));
            Assert.DoesNotContain(ev, e => e.Str("kind") == "guess");
            w.AddFailure("203.0.113.61", "Security", t.AddSeconds(20), replay: false);
            Assert.Single(Events(ctx), e => e.Str("kind") == "guess");
        }
        finally { Cleanup(root); }
    }

    private static (TcpListener Listener, Task Serve, string Url) StallingServer(int size, CancellationToken stop)
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var held = new List<TcpClient>();
        var serve = Task.Run(async () =>
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    var c = await l.AcceptTcpClientAsync(stop);
                    held.Add(c);
                    var s = c.GetStream();
                    var buf = new byte[4096];
                    var req = "";
                    while (!req.Contains("\r\n\r\n")) { var n = await s.ReadAsync(buf, stop); if (n == 0) break; req += Encoding.ASCII.GetString(buf, 0, n); }
                    await s.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nContent-Type: application/octet-stream\r\n\r\n0123456789"), stop);
                    await s.FlushAsync(stop);
                }
            }
            catch (Exception e) when (e is OperationCanceledException or SocketException or IOException or ObjectDisposedException) { }
            finally { foreach (var c in held) c.Dispose(); }
        }, stop);
        return (l, serve, $"http://127.0.0.1:{((IPEndPoint)l.LocalEndpoint).Port}/FreeEDR-Setup.exe");
    }

    private static AppUpdateInfo Info(string url) =>
        new("v2026.11.20", new Version(2026, 11, 20, 0), "https://github.com/dev-user/FreeEDR/releases/tag/v2026.11.20", url, new string('A', 64), 4096, "", null);

    [Fact]
    public async Task A_stalled_update_download_is_retried_and_ends_as_a_failure_not_as_a_cancel()
    {
        var root = Folder("stall");
        using var stop = new CancellationTokenSource();
        var (listener, serve, url) = StallingServer(4096, stop.Token);
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "S-1-5-21-test"));
            var tries = 0;
            var release = new AppRelease(paths, _ => null, []) { StallAfter = TimeSpan.FromMilliseconds(300), RetryDelay = _ => { tries++; return TimeSpan.Zero; } };
            var e = await Assert.ThrowsAsync<IOException>(() => release.Download(Info(url), null, TestContext.Current.CancellationToken));
            Assert.Contains("stalled", e.Message);
            Assert.Equal(2, tries);
            Assert.True(File.Exists(release.SetupPath(Info(url)) + ".part"), "what was downloaded is kept for the next try");
        }
        finally { stop.Cancel(); listener.Stop(); await serve; Cleanup(root); }
    }

    [Fact]
    public async Task Cancelling_an_update_download_still_ends_as_a_cancel()
    {
        var root = Folder("cancel");
        using var stop = new CancellationTokenSource();
        var (listener, serve, url) = StallingServer(4096, stop.Token);
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "S-1-5-21-test"));
            var release = new AppRelease(paths, _ => null, []) { StallAfter = TimeSpan.FromSeconds(30), RetryDelay = _ => TimeSpan.Zero };
            using var user = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
            user.CancelAfter(TimeSpan.FromMilliseconds(500));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => release.Download(Info(url), null, user.Token));
        }
        finally { stop.Cancel(); listener.Stop(); await serve; Cleanup(root); }
    }

    [Fact]
    public void The_dashboard_tells_a_timeout_apart_from_the_users_cancel()
    {
        var updater = File.ReadAllText(Repo(@"src\Edr.Tray\Services\AppUpdater.cs"));
        Assert.Contains("catch (OperationCanceledException) when (cts.IsCancellationRequested)", updater);
        Assert.Contains("timed out", updater);
    }
}
