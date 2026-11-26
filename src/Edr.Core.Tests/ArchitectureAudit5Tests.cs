using System.Diagnostics;
using System.Text.Json.Nodes;
using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class ArchitectureAudit5Tests
{
    private const string Unroutable = @"\\192.0.2.1\share\Downloads\tool.exe";

    private static string Folder(string name)
    {
        var d = Path.Combine(AppContext.BaseDirectory, "arch5", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
    }

    private static Context NewContext(string root) => new(new EdrPaths(root, Path.Combine(root, "user", "x")));

    private static string[] Lines(string file)
    {
        if (!File.Exists(file)) return [];
        using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var r = new StreamReader(fs);
        return r.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
    }

    private static List<JsonObject> Events(Context ctx) => Lines(ctx.Paths.EventsFile).Select(l => JsonFile.Parse(l) as JsonObject).OfType<JsonObject>().ToList();

    private static void Cleanup(string root)
    {
        try { Directory.Delete(root, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private sealed class CountingSigners : ISignerLookup
    {
        public int Calls;
        public string? SignerOf(string path) { Interlocked.Increment(ref Calls); return "Test Signer"; }
    }

    [Theory]
    [InlineData(@"\\192.0.2.1\share\x.exe")]
    [InlineData(@"\\attacker@8080\DavWWWRoot\Downloads\x.exe")]
    [InlineData(@"\\?\UNC\192.0.2.1\share\x.exe")]
    [InlineData(@"\\?\C:\Windows\notepad.exe")]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData(@"\??\UNC\host\share\x.exe")]
    [InlineData(@"C:relative\x.exe")]
    [InlineData(@"C:\x\..\y.exe")]
    [InlineData(@"C:\a.txt:stream\x.exe")]
    [InlineData("")]
    public void Network_device_and_odd_paths_are_not_local(string path) => Assert.False(LocalPath.IsLocal(path));

    [Fact]
    public void Paths_on_a_local_volume_are_local_whether_or_not_they_exist()
    {
        var d = Folder("local");
        try
        {
            File.WriteAllBytes(Path.Combine(d, "a.exe"), [1]);
            Assert.True(LocalPath.IsLocal(Path.Combine(d, "a.exe")));
            Assert.True(LocalPath.IsLocal(Path.Combine(d, "missing", "b.exe")));
            Assert.True(LocalPath.IsLocal(Path.Combine(d, "a.txt:ads")));
            Assert.True(LocalPath.IsLocal(EdrPaths.System32 + @"\notepad.exe"));
        }
        finally { Cleanup(d); }
    }

    [Fact]
    public void A_link_to_a_network_share_is_not_local_and_a_link_to_a_local_folder_is()
    {
        var d = Folder("links");
        try
        {
            var target = Directory.CreateDirectory(Path.Combine(d, "real")).FullName;
            var local = Path.Combine(d, "to-local");
            var remote = Path.Combine(d, "to-share");
            try
            {
                Directory.CreateSymbolicLink(local, target);
                Directory.CreateSymbolicLink(remote, @"\\192.0.2.1\share");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Assert.Skip($"symbolic links cannot be created by this account ({e.Message}); needs Developer Mode or elevation");
            }
            var clock = Stopwatch.StartNew();
            Assert.False(LocalPath.IsLocal(Path.Combine(remote, "Downloads", "x.exe")));
            Assert.True(clock.ElapsedMilliseconds < 1000, $"took {clock.ElapsedMilliseconds} ms: the share was contacted");
            Assert.True(LocalPath.IsLocal(Path.Combine(local, "x.exe")));
            Assert.Equal(@"\\192.0.2.1\share", LocalPath.SymlinkTarget(remote, out var isLink, out _)?.Replace(@"\??\UNC\", @"\\"));
            Assert.True(isLink);
        }
        finally { Cleanup(d); }
    }

    [Fact]
    public void The_engine_never_opens_a_network_path_from_an_event()
    {
        var clock = Stopwatch.StartNew();
        Assert.Null(Win32.FileChangeStamp(Unroutable));
        Assert.Null(new AuthenticodeSigners().SignerOf(Unroutable));
        Assert.Null(new AuthenticodeSigners().SubjectOf(Unroutable));
        Assert.Null(Sandbox.OwnerOf(Unroutable));
        Assert.Null(Sweep.LnkTarget(@"\\192.0.2.1\share\Startup\x.lnk"));
        var inner = new CountingSigners();
        var cache = new SignerCache(inner);
        Assert.Null(cache.SignerOf(Unroutable));
        cache.Warm(Unroutable);
        Assert.Equal(0, inner.Calls);
        Assert.True(clock.ElapsedMilliseconds < 2000, $"took {clock.ElapsedMilliseconds} ms: a network path was contacted");
    }

    [Fact]
    public void Realtime_reports_a_network_program_without_scanning_it()
    {
        var root = Folder("rt");
        try
        {
            using var rt = new Realtime(NewContext(root));
            var clock = Stopwatch.StartNew();
            var r = rt.ScanFile(Unroutable);
            Assert.Null(r.Hit);
            Assert.Equal(Realtime.NetworkPathNote, r.NotScanned);
            Assert.True(clock.ElapsedMilliseconds < 1000);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Rate_limit_counts_per_key_and_frees_up_after_the_window()
    {
        var t0 = new DateTime(2026, 11, 20, 12, 0, 0);
        var limit = new RateLimit(3, TimeSpan.FromMinutes(1));
        for (var i = 0; i < 3; i++) Assert.True(limit.Take("a", t0));
        Assert.False(limit.Take("a", t0.AddSeconds(30)));
        Assert.True(limit.Take("b", t0.AddSeconds(30)));
        Assert.True(limit.Take("a", t0.AddMinutes(1)));
        Assert.Equal(1, limit.Refused);
    }

    [Fact]
    public void Unelevated_pipe_callers_are_limited_and_elevated_ones_are_not()
    {
        var root = Folder("pipe");
        try
        {
            using var pipe = new PipeServer(NewContext(root));
            var user = "S-1-5-21-1-2-3-1001|user";
            for (var i = 0; i < PipeServer.UserCommandsPerMinute; i++) Assert.True(pipe.AllowCommand(user));
            Assert.False(pipe.AllowCommand(user));
            for (var i = 0; i < PipeServer.UserCommandsPerMinute; i++) Assert.True(pipe.AllowCommand("unknown"));
            Assert.False(pipe.AllowCommand("unknown"));
            for (var i = 0; i < 200; i++) Assert.True(pipe.AllowCommand("S-1-5-21-1-2-3-1001|elevated"));
            Assert.True(pipe.RateLimited >= 1);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Inbox_floods_are_cut_and_repeated_scan_refusals_write_one_event()
    {
        var root = Folder("flood");
        var ctx = NewContext(root);
        try
        {
            Directory.CreateDirectory(ctx.Paths.InboxDir);
            using var intake = new CommandIntake(ctx);
            for (var i = 0; i < CommandIntake.PerSweep; i++)
                File.WriteAllText(Path.Combine(ctx.Paths.InboxDir, $"{i:D2}.json"), """{"action":"scan-now"}""");
            ctx.State.Set("edrPausedUntil", Catalog.UntilResumed);
            intake.SweepOnce(1);
            var cmds = new Commands(ctx, new Wail2Ban(ctx), new Scanner(ctx));
            cmds.RunQueued(intake);
            Assert.Equal(CommandIntake.PerSweep - Commands.InboxPerTenMinutes, cmds.InboxLimited);
            Assert.Single(Events(ctx), e => e.Str("title") == "Scan not started");
            var log = Lines(ctx.Paths.EngineLog);
            Assert.Single(log, l => l.Contains("inbox requests in 10 minutes", StringComparison.Ordinal));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Refused_requests_are_logged_once_a_minute_with_a_count()
    {
        var root = Folder("logthrottle");
        try
        {
            var log = new TextLog(Path.Combine(root, "engine.log"));
            var q = new LogThrottle(TimeSpan.FromMinutes(1));
            var t0 = new DateTime(2026, 11, 20, 12, 0, 0);
            for (var i = 0; i < 10; i++) q.Warn(log, "k", "refused", t0.AddSeconds(i));
            q.Warn(log, "k", "refused", t0.AddMinutes(2));
            var lines = Lines(Path.Combine(root, "engine.log"));
            Assert.Equal(2, lines.Length);
            Assert.Contains("9 similar messages", lines[1]);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void The_service_sends_no_credentials_to_a_proxy()
    {
        Assert.Null(Tools.ProxyCredentials(runningAsSystem: true));
        Assert.NotNull(Tools.ProxyCredentials(runningAsSystem: false));
        var src = File.ReadAllText(Path.Combine(Repo(), "src", "Edr.Core", "Tools.cs"));
        Assert.Contains("DefaultProxyCredentials = ProxyCredentials(Native.Win32.IsSystem())", src);
    }

    private static string Repo()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return d?.FullName ?? throw new DirectoryNotFoundException("repository root not found");
    }
}
