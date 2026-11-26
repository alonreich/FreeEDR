using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class ArchitectureAuditTests
{
    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-arch", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(d, "data"));
        Directory.CreateDirectory(Path.Combine(d, "config"));
        return d;
    }

    private static void Cleanup(params string[] roots)
    {
        foreach (var root in roots)
        {
            try { Directory.Delete(root, true); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    private static string Repo(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return Path.Combine(d!.FullName, rel);
    }

    private static Context Ctx(string root) => new(new EdrPaths(root, Path.Combine(root, "user", "x")));

    private static List<JsonObject> Events(Context ctx) =>
        File.Exists(ctx.Paths.EventsFile) ? File.ReadAllLines(ctx.Paths.EventsFile).Select(l => (JsonObject)JsonNode.Parse(l)!).ToList() : [];

    private static void Mklink(string flag, string link, string target)
    {
        using var p = Process.Start(new ProcessStartInfo(Path.Combine(EdrPaths.System32, "cmd.exe"), $"/d /c mklink {flag} \"{link}\" \"{target}\"")
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
        p.WaitForExit(30_000);
        Assert.True(p.ExitCode == 0, $"mklink {flag} failed");
    }

    private static string Sddl(string path) =>
        Directory.Exists(path)
            ? new DirectoryInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access)
            : new FileInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);

    private static void AddExplicitEveryoneRead(string file)
    {
        var fi = new FileInfo(file);
        var sec = fi.GetAccessControl();
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.ReadData, AccessControlType.Allow));
        fi.SetAccessControl(sec);
    }

    private static int ExplicitRules(string file) =>
        new FileInfo(file).GetAccessControl().GetAccessRules(true, false, typeof(SecurityIdentifier)).Count;

    [Fact]
    public void The_ACL_reset_never_follows_a_junction_or_changes_a_hard_linked_file_or_a_kept_folder()
    {
        var root = Folder("acl");
        var outside = Folder("acl-outside");
        try
        {
            var tree = Path.Combine(root, "tree");
            var sub = Path.Combine(tree, "sub");
            var keep = Path.Combine(tree, "keep");
            Directory.CreateDirectory(sub);
            Directory.CreateDirectory(keep);
            var own = Path.Combine(sub, "own.txt");
            var kept = Path.Combine(keep, "kept.txt");
            var secret = Path.Combine(outside, "secret.txt");
            var linked = Path.Combine(outside, "linked.txt");
            foreach (var f in new[] { own, kept, secret, linked }) { File.WriteAllText(f, "x"); AddExplicitEveryoneRead(f); }
            Mklink("/J", Path.Combine(tree, "junction"), outside);
            Mklink("/H", Path.Combine(tree, "hard.txt"), linked);
            var before = new[] { secret, linked, kept }.ToDictionary(f => f, Sddl);

            var r = SafeAcl.ResetTree(tree, [keep]);

            foreach (var (f, sddl) in before) Assert.Equal(sddl, Sddl(f));
            Assert.Equal(0, ExplicitRules(own));
            Assert.True(r.Links >= 2, $"links skipped: {r.Links}");
        }
        finally { Cleanup(root, outside); }
    }

    [Fact]
    public void A_user_writable_folder_is_locked_without_touching_what_is_inside_and_a_junction_is_refused()
    {
        var root = Folder("lock");
        var outside = Folder("lock-outside");
        try
        {
            var dir = Path.Combine(root, "state");
            Directory.CreateDirectory(dir);
            var child = Path.Combine(dir, "child.txt");
            File.WriteAllText(child, "x");
            AddExplicitEveryoneRead(child);
            var childBefore = Sddl(child);
            var me = WindowsIdentity.GetCurrent().User!.Value;

            SafeAcl.SetFolder(dir, SafeAcl.UserStateRules(me));

            Assert.StartsWith("D:P", Sddl(dir));
            Assert.Equal(childBefore, Sddl(child));
            var junction = Path.Combine(root, "junction");
            Mklink("/J", junction, outside);
            var outsideBefore = Sddl(outside);
            Assert.Throws<IOException>(() => SafeAcl.SetFolder(junction, SafeAcl.UserStateRules(me)));
            Assert.Equal(outsideBefore, Sddl(outside));
        }
        finally { Cleanup(root, outside); }
    }

    [Fact]
    public void Setup_locks_the_user_writable_folders_before_it_changes_the_install_folder_and_never_recurses_with_icacls()
    {
        var installer = File.ReadAllText(Repo(@"src\Edr.Setup\Installer.cs"));
        var acl = installer[installer.IndexOf("private void UserFoldersAndAcl()", StringComparison.Ordinal)..];
        acl = acl[..acl.IndexOf("private static List<", StringComparison.Ordinal)];
        Assert.DoesNotContain("\"/T\"", acl);
        var locked = acl.IndexOf("LockUserWritableFolders(", StringComparison.Ordinal);
        var rootAcl = acl.IndexOf("\"/inheritance:r\"", StringComparison.Ordinal);
        Assert.True(locked > 0 && rootAcl > locked, "inbox\\ and user\\ must be protected before the install folder's permissions propagate");
        Assert.Contains("SafeAcl.SetFolder(d, SafeAcl.UserStateRules(sid))", File.ReadAllText(Repo(@"src\Edr.Engine\Engine.cs")));
    }

    [Fact]
    public void Removing_old_update_downloads_does_not_follow_a_junction()
    {
        var root = Folder("purge");
        var outside = Folder("purge-outside");
        try
        {
            var victim = Path.Combine(outside, "FreeEDR-Setup-1.0.0.0.exe");
            File.WriteAllText(victim, "x");
            var update = Path.Combine(root, "update");
            Mklink("/J", update, outside);
            Assert.Equal(0, AppRelease.PurgeDownloads(update, new Version(9, 0, 0, 0)));
            Assert.True(File.Exists(victim));
        }
        finally { Cleanup(root, outside); }
    }

    [Theory]
    [InlineData("2001:db8:1:2::/64", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2::5", "2001:db8:1:2::5")]
    [InlineData("203.0.113.9", "203.0.113.9")]
    [InlineData("2001:db8:1:2::5/64", null)]
    [InlineData("2001:db8::/48", null)]
    [InlineData("10.0.0.0/64", null)]
    [InlineData("10.0.0.0/24", null)]
    public void Ban_targets_are_single_addresses_or_IPv6_slash_64_networks(string text, string? expected) =>
        Assert.Equal(expected, Ip.NormalizeBanTarget(text));

    [Fact]
    public void Address_ranges_overlap_both_ways()
    {
        Assert.Equal("2001:db8:1:2::/64", Ip.Network("2001:db8:1:2:aaaa::7", 64));
        Assert.True(Ip.Overlaps("2001:db8:1:2::/64", "2001:db8:1:2::10"));
        Assert.True(Ip.Overlaps("2001:db8:1:2::10", "2001:db8::/32"));
        Assert.False(Ip.Overlaps("2001:db8:1:3::/64", "2001:db8:1:2::10"));
        Assert.True(Ip.Overlaps("10.1.2.3", "10.0.0.0/8"));
        Assert.False(Ip.Overlaps("10.1.2.3", "2001:db8::/32"));
        Assert.True(PatternRules.IsValidOp(new JsonObject { ["action"] = "unban", ["ip"] = "2001:db8:1:2::/64" }));
        Assert.True(PatternRules.IsValidOp(new JsonObject { ["action"] = "block", ["blade"] = "wail2ban", ["ip"] = "2001:db8:1:2::/64" }));
        Assert.False(PatternRules.IsValidOp(new JsonObject { ["action"] = "unban", ["ip"] = "2001:db8::/48" }));
    }

    private static (Context Ctx, string Root) W2b(int failCount, bool block, string? trustedCidr = null)
    {
        var root = Folder("w2b");
        var ctx = Ctx(root);
        ctx.UseConfig(new EdrConfig { Wail2Ban = new() { Block = block, FailCount = failCount } });
        if (trustedCidr is not null)
        {
            File.WriteAllText(ctx.Paths.ExclusionsFile, $$"""{"wail2ban":[{"id":"t1","cidr":"{{trustedCidr}}"}]}""");
            ctx.Excl.Load();
        }
        return (ctx, root);
    }

    [Fact]
    public void Public_IPv6_addresses_of_one_slash_64_are_counted_together()
    {
        var (ctx, root) = W2b(3, block: false);
        try
        {
            var w = new Wail2Ban(ctx);
            var t = DateTime.Now;
            w.AddFailure("2001:db8:1:2::10", "Security", t, replay: false);
            w.AddFailure("2001:db8:1:2::11", "Security", t.AddSeconds(10), replay: false);
            w.AddFailure("2001:db8:1:2:aaaa::1", "Security", t.AddSeconds(20), replay: false);
            var ev = Events(ctx);
            var guess = Assert.Single(ev, e => e.Str("kind") == "guess");
            Assert.Equal("2001:db8:1:2::/64", guess.Str("ip"));
            Assert.All(ev.Where(e => e.Str("kind") == "fail"), e => Assert.Equal("2001:db8:1:2::/64", e.Str("ip")));
            Assert.Contains(ev, e => e.Str("address") == "2001:db8:1:2::11");
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Private_IPv6_addresses_and_a_network_holding_a_trusted_address_are_not_grouped()
    {
        var (ctx, root) = W2b(3, block: false, trustedCidr: "2001:db8:1:2::99");
        try
        {
            var w = new Wail2Ban(ctx);
            var t = DateTime.Now;
            for (var i = 1; i <= 3; i++) w.AddFailure($"fd00::{i}", "Security", t.AddSeconds(i), replay: false);
            for (var i = 1; i <= 3; i++) w.AddFailure($"2001:db8:1:2::{i}", "Security", t.AddSeconds(10 + i), replay: false);
            Assert.DoesNotContain(Events(ctx), e => e.Str("kind") == "guess");
            Assert.Equal("2001:db8:1:2::1", w.BanKey("2001:db8:1:2::1"));
            Assert.Equal("fd00::1", w.BanKey("fd00::1"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_full_block_list_reports_the_attacker_and_raises_one_alert_instead_of_adding_rules()
    {
        var (ctx, root) = W2b(3, block: true);
        try
        {
            var w = new Wail2Ban(ctx) { MaxBans = 0 };
            var t = DateTime.Now;
            for (var i = 0; i < 3; i++) w.AddFailure("203.0.113.80", "Security", t.AddSeconds(i), replay: false);
            for (var i = 0; i < 3; i++) w.AddFailure("203.0.113.81", "Security", t.AddSeconds(i), replay: false);
            var ev = Events(ctx);
            Assert.Equal(2, ev.Count(e => e.Str("kind") == "guess" && e.Truthy("listFull")));
            Assert.Single(ev, e => e.Str("title") == "Wail2Ban's block list is full");
            Assert.DoesNotContain(ev, e => e.ContainsKey("expires"));
            Assert.Equal(0, w.BansQueued);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_background_worker_coalesces_pending_jobs_and_refuses_work_when_full()
    {
        var root = Folder("bg");
        try
        {
            var ctx = Ctx(root);
            var inline = 0;
            new Background(ctx, "inline").Post("x", () => inline++);
            Assert.Equal(1, inline);

            using var bg = new Background(ctx, "test", capacity: 1);
            bg.Start();
            using var started = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            var ran = 0;
            Assert.True(bg.Post("blocker", () => { started.Set(); release.Wait(10_000); }));
            Assert.True(started.Wait(10_000, TestContext.Current.CancellationToken));
            Assert.True(bg.Post("b", () => Interlocked.Increment(ref ran)));
            Assert.True(bg.Post("b", () => Interlocked.Increment(ref ran)));
            Assert.False(bg.Post("c", () => Interlocked.Increment(ref ran)));
            release.Set();
            var until = DateTime.Now.AddSeconds(10);
            while (Volatile.Read(ref ran) < 1 && DateTime.Now < until) Thread.Sleep(20);
            Thread.Sleep(100);
            Assert.Equal(1, Volatile.Read(ref ran));
            Assert.Equal(1, bg.Dropped);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Slow_work_inside_a_command_lets_the_detection_loop_take_the_engine_gate()
    {
        var root = Folder("gate");
        try
        {
            var ctx = Ctx(root);
            var other = false;
            lock (ctx.Gate)
            {
                ctx.Outside(() =>
                {
                    var t = new Thread(() => { lock (ctx.Gate) other = true; });
                    t.Start();
                    Assert.True(t.Join(5000));
                });
                Assert.True(ctx.Gate.IsHeldByCurrentThread);
            }
            Assert.True(other);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_reader_keeps_its_allow_list_snapshot_while_a_command_adds_an_allow()
    {
        var root = Folder("cow");
        try
        {
            var ctx = Ctx(root);
            ctx.Excl.Load();
            var before = ctx.Excl["cve"];
            ctx.Excl.Add("cve", new JsonObject { ["cve"] = "CVE-2026-0002", ["package"] = "pkg" }, "tester");
            Assert.Empty(before);
            var entry = Assert.Single(ctx.Excl["cve"]);
            ctx.Excl.Remove("cve", (JsonObject)entry.DeepClone(), "tester");
            Assert.Empty(ctx.Excl["cve"]);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void The_engine_runs_commands_and_firewall_work_off_the_detection_loop()
    {
        var engine = File.ReadAllText(Repo(@"src\Edr.Engine\Engine.cs"));
        Assert.Equal(1, CountOf(engine, "_commands.RunQueued("));
        Assert.Equal(1, CountOf(engine, "_pipe.Drain("));
        Assert.Contains("private void CommandLoop()", engine);
        Assert.Contains("Later(_ctx.Enforcer, \"Permanent bans\"", engine);
        Assert.Contains("Later(_ctx.Enforcer, \"Ban expiry\"", engine);
        Assert.Contains("Later(_ctx.Maintenance, \"Defender status\"", engine);
        Assert.DoesNotContain("Services.Start(\"Sysmon64\", 15)) _ctx.Log.Audit(\"Sysmon service was stopped - restarted it\");\n                svc", engine);
        var commands = File.ReadAllText(Repo(@"src\Edr.Engine\Commands.cs"));
        Assert.Contains("ctx.Outside(() => add(kind", commands);
        Assert.Contains("ctx.Outside(() => removeDefenderAllow(", commands);
        Assert.Contains("ctx.FirewallChange(() => Firewall.MakePermanent(ip))", commands);
        Assert.Contains("public T FirewallChange<T>(Func<T> change) => Outside(", File.ReadAllText(Repo(@"src\Edr.Engine\Context.cs")));
    }

    private static int CountOf(string text, string what)
    {
        var n = 0;
        for (var i = text.IndexOf(what, StringComparison.Ordinal); i >= 0; i = text.IndexOf(what, i + what.Length, StringComparison.Ordinal)) n++;
        return n;
    }

    private static (TcpListener Listener, string Url) Server(byte[] body, bool sendLength, CancellationToken stop)
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        _ = Task.Run(async () =>
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    using var c = await l.AcceptTcpClientAsync(stop);
                    var s = c.GetStream();
                    var buf = new byte[4096];
                    var req = "";
                    while (!req.Contains("\r\n\r\n")) { var n = await s.ReadAsync(buf, stop); if (n == 0) break; req += Encoding.ASCII.GetString(buf, 0, n); }
                    var head = sendLength ? $"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n" : "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
                    await s.WriteAsync(Encoding.ASCII.GetBytes(head), stop);
                    try { await s.WriteAsync(body, stop); } catch (IOException) { }
                    await s.FlushAsync(stop);
                }
            }
            catch (Exception e) when (e is OperationCanceledException or SocketException or IOException or ObjectDisposedException) { }
        }, stop);
        return (l, $"http://127.0.0.1:{((IPEndPoint)l.LocalEndpoint).Port}/feed.txt");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_feed_larger_than_the_limit_is_refused_while_it_downloads(bool sendLength)
    {
        var root = Folder("feed");
        using var stop = new CancellationTokenSource();
        var (listener, url) = Server(new byte[50_000], sendLength, stop.Token);
        try
        {
            var file = Path.Combine(root, "feed.download");
            await Assert.ThrowsAsync<Scanner.FeedTooLargeException>(() => Scanner.DownloadBounded(Tools.Http, url, file, 10_000, TestContext.Current.CancellationToken));
            Assert.True(!File.Exists(file) || new FileInfo(file).Length <= 10_000);

            File.WriteAllText(file, string.Join("\n", Enumerable.Range(0, 120).Select(i => $"{i:x64};Test")));
            Assert.Equal(120, Scanner.CountHashes(file));
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            Cleanup(root);
        }
    }

    [Fact]
    public void A_limited_stream_stops_at_its_limit()
    {
        using var s = new Tools.LimitedStream(new MemoryStream(new byte[100]), 50);
        Assert.Throws<IOException>(() => s.CopyTo(Stream.Null));
        Assert.True(Scanner.MaxIocFeedBytes <= 64L * 1024 * 1024);
        Assert.True(Tools.MaxBufferedResponse <= 16 * 1024 * 1024);
    }

    [Fact]
    public void A_new_malware_list_is_swapped_in_whole_and_entry_names_are_bounded()
    {
        var root = Folder("ioc");
        try
        {
            var ctx = Ctx(root);
            Directory.CreateDirectory(ctx.Paths.RulesDir);
            File.WriteAllText(ctx.Paths.IocFile, $"{new string('a', 64)};{new string('n', 5000)}\n{new string('b', 64)};Two\n");
            using var rt = new Realtime(ctx);
            rt.UpdateIocSet();
            Assert.Equal(2, rt.IocCount);
            File.WriteAllText(ctx.Paths.IocFile, $"{new string('c', 64)};Three\n");
            File.SetLastWriteTimeUtc(ctx.Paths.IocFile, DateTime.UtcNow.AddMinutes(1));
            rt.UpdateIocSet();
            Assert.Equal(1, rt.IocCount);
            Assert.Contains("_ioc = fresh;", File.ReadAllText(Repo(@"src\Edr.Engine\Realtime.cs")));
            Assert.Contains("MaxIocNameChars", File.ReadAllText(Repo(@"src\Edr.Engine\Realtime.cs")));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Every_pinned_tool_pins_its_release_file_and_YARA_pins_its_compiler()
    {
        foreach (var t in Tools.Pinned)
        {
            Assert.Matches("^[0-9A-F]{64}$", t.AssetSha256);
            Assert.Matches("^[0-9A-F]{64}$", t.Sha256);
        }
        Assert.Matches("^[0-9A-F]{64}$", Tools.Spec("YARA")!.CompilerSha256);
        var realtime = File.ReadAllText(Repo(@"src\Edr.Engine\Realtime.cs"));
        Assert.DoesNotContain("Tools.RunCapture", realtime);
        Assert.Contains("Sandbox.RunCapture(_ctx.Paths.YaracExe", realtime);
    }

    [Fact]
    public async Task A_tool_archive_that_does_not_match_its_pin_is_refused_before_anything_is_unpacked()
    {
        var root = Folder("tool");
        using var stop = new CancellationTokenSource();
        var (listener, url) = Server(Encoding.ASCII.GetBytes("not the release archive"), true, stop.Token);
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            var tools = new Tools(paths);
            var install = typeof(Tools).GetMethod("InstallAsset", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var task = (Task)install.Invoke(tools, [Tools.Spec("Hayabusa")!, "hayabusa-4.3.1-win-x64.zip", url, TestContext.Current.CancellationToken])!;
            await Assert.ThrowsAsync<InvalidDataException>(() => task);
            Assert.False(Directory.Exists(paths.HayabusaDir) && Directory.EnumerateFileSystemEntries(paths.HayabusaDir).Any());
            Assert.False(Directory.Exists(Path.Combine(paths.DownloadDir, "x-Hayabusa")));
            Assert.False(File.Exists(Path.Combine(paths.DownloadDir, "hayabusa-4.3.1-win-x64.zip")));
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            Cleanup(root);
        }
    }
}
