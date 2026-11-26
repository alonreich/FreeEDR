using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class ArchitectureAudit3Tests
{
    private static readonly string Me = WindowsIdentity.GetCurrent().User!.Value;

    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-arch3", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(d, "data"));
        Directory.CreateDirectory(Path.Combine(d, "config"));
        return d;
    }

    private static void Cleanup(string root)
    {
        JsonFile.ReleaseRoot(root);
        try { Directory.Delete(root, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static FileStream? LockOut(string file)
    {
        try { return new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read); }
        catch (IOException) { return null; }
    }

    private static string[] Lines(string file)
    {
        using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var r = new StreamReader(fs);
        return r.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
    }

    private static JsonObject Ev(string title) => new() { ["blade"] = "system", ["severity"] = "Info", ["title"] = title };

    [Fact]
    public void A_held_view_cannot_be_locked_by_its_reader_and_writes_never_wait()
    {
        var root = Folder("view");
        var paths = new EdrPaths(root);
        var views = new EventViews(paths);
        var w = new EventWriter(paths, views: views) { HoldOpen = true };
        try
        {
            Directory.CreateDirectory(paths.ViewDir(Me));
            views.SetAccounts([new ViewAccount(Me, false, [])]);
            w.Append(Ev("first"));
            Assert.True(File.Exists(paths.ViewEventsFile(Me)));
            using (var locked = LockOut(paths.ViewEventsFile(Me))) Assert.Null(locked);
            using (var locked = LockOut(paths.EventsFile)) Assert.Null(locked);
            using (var reader = new FileStream(paths.ViewEventsFile(Me), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var clock = Stopwatch.StartNew();
                for (var i = 0; i < 50; i++) w.Append(Ev($"e{i}"));
                Assert.True(clock.ElapsedMilliseconds < 2000, $"50 events took {clock.ElapsedMilliseconds} ms");
            }
            Assert.Equal(51, Lines(paths.ViewEventsFile(Me)).Length);
            Assert.Equal(0, views.Failures);
        }
        finally { w.HoldOpen = false; Cleanup(root); }
    }

    [Fact]
    public void A_view_locked_before_the_engine_opened_it_costs_no_waiting()
    {
        var root = Folder("prelocked");
        var paths = new EdrPaths(root);
        var views = new EventViews(paths);
        var w = new EventWriter(paths, views: views) { HoldOpen = true };
        try
        {
            Directory.CreateDirectory(paths.ViewDir(Me));
            File.WriteAllText(paths.ViewEventsFile(Me), "");
            views.SetAccounts([new ViewAccount(Me, false, [])]);
            using var locked = LockOut(paths.ViewEventsFile(Me));
            Assert.NotNull(locked);
            var clock = Stopwatch.StartNew();
            for (var i = 0; i < 50; i++) w.Append(Ev($"e{i}"));
            Assert.True(clock.ElapsedMilliseconds < 2000, $"50 events took {clock.ElapsedMilliseconds} ms (the old code slept 1 s per event)");
            Assert.True(views.Failures > 0);
            Assert.Equal(50, Lines(paths.EventsFile).Length);
        }
        finally { w.HoldOpen = false; Cleanup(root); }
    }

    [Fact]
    public void Guarded_json_files_cannot_be_locked_and_are_replaced_while_readers_hold_them()
    {
        var root = Folder("guard");
        var file = Path.Combine(root, "config", "exclusions.json");
        JsonFile.GuardRoot(root);
        try
        {
            JsonFile.WriteAtomic(file, new JsonObject { ["v"] = 1 });
            Assert.True(JsonFile.HasGuard(file));
            using (var locked = LockOut(file)) Assert.Null(locked);
            using (var reader = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var clock = Stopwatch.StartNew();
                JsonFile.WriteAtomic(file, new JsonObject { ["v"] = 2 });
                Assert.True(clock.ElapsedMilliseconds < 1000, $"replace took {clock.ElapsedMilliseconds} ms");
            }
            Assert.Equal(2, JsonFile.ReadObject(file)!.Int("v"));
            Assert.Equal(1, JsonFile.ReadObject(file + ".bak")!.Int("v"));
            Assert.True(JsonFile.HasGuard(file + ".bak"));
            Assert.Empty(Directory.GetFiles(Path.Combine(root, "config"), "*.tmp"));
        }
        finally { Cleanup(root); }
        Assert.False(JsonFile.HasGuard(file));
    }

    [Fact]
    public void Atomic_replace_works_while_a_dashboard_reads_the_file_even_without_guards()
    {
        var root = Folder("noguard");
        var file = Path.Combine(root, "data", "status.json");
        try
        {
            JsonFile.WriteAtomic(file, new JsonObject { ["v"] = 1 });
            Assert.False(JsonFile.HasGuard(file));
            using (new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                JsonFile.WriteAtomic(file, new JsonObject { ["v"] = 2 });
            Assert.Equal(2, JsonFile.ReadObject(file)!.Int("v"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Admin_only_files_keep_their_protected_acl_after_a_replace()
    {
        var root = Folder("acl");
        var file = Path.Combine(root, "data", "cve-current.json");
        var dir = new DirectoryInfo(Path.Combine(root, "data"));
        var ds = dir.GetAccessControl();
        ds.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new SecurityIdentifier(Me), System.Security.AccessControl.FileSystemRights.FullControl,
                                                                               System.Security.AccessControl.AccessControlType.Allow));
        dir.SetAccessControl(ds);
        try
        {
            JsonFile.WriteAtomic(file, new JsonObject { ["v"] = 1 }, adminOnly: true);
            JsonFile.WriteAtomic(file, new JsonObject { ["v"] = 2 }, adminOnly: true);
            foreach (var f in new[] { file, file + ".bak" }.Where(File.Exists))
            {
                var acl = new FileInfo(f).GetAccessControl();
                Assert.True(acl.AreAccessRulesProtected, f);
                Assert.DoesNotContain(acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<System.Security.AccessControl.FileSystemAccessRule>(),
                                      r => ((SecurityIdentifier)r.IdentityReference).Value == EdrPaths.UsersSid);
            }
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Engine_guards_its_files_and_holds_its_logs_open()
    {
        var engine = File.ReadAllText(Repo(@"src\Edr.Engine\Engine.cs"));
        Assert.Contains("JsonFile.GuardRoot(_ctx.Paths.Root)", engine);
        Assert.Contains("_ctx.Log.HoldOpen = true", engine);
        Assert.Contains("_ctx.Events.HoldOpen = true", engine);
        Assert.Contains("Safely(\"File guards\", GuardOwnFiles)", engine);
        Assert.Contains("JsonFile.ReleaseRoot(_ctx.Paths.Root)", engine);
        foreach (var f in new[] { @"src\Edr.Engine\Wail2Ban.cs", @"src\Edr.Engine\Stores.cs", @"src\Edr.Core\EdrInputs.cs", @"src\Edr.Core\TrayState.cs" })
            Assert.DoesNotContain("File.ReadAllLines(file)", File.ReadAllText(Repo(f)));
    }

    private sealed class CountingSigners : ISignerLookup
    {
        public int Calls;
        public string? SignerOf(string path) { Interlocked.Increment(ref Calls); return "Test Signer"; }
    }

    [Fact]
    public void Signer_results_are_cached_by_change_stamp_also_in_user_writable_folders()
    {
        var dir = Folder("signer");
        var exe = Path.Combine(dir, "tool.exe");
        File.WriteAllBytes(exe, new byte[4096]);
        try
        {
            Assert.SkipWhen(Win32.FileChangeStamp(exe) is null, "no NTFS change journal on the temp volume");
            var inner = new CountingSigners();
            var cache = new SignerCache(inner);
            Assert.Equal("Test Signer", cache.SignerOf(exe));
            Assert.Equal("Test Signer", cache.SignerOf(exe));
            Assert.Equal(1, inner.Calls);
            using (var fs = new FileStream(exe, FileMode.Open, FileAccess.Write)) { fs.WriteByte(1); }
            cache.SignerOf(exe);
            Assert.Equal(2, inner.Calls);
        }
        finally { Cleanup(dir); }
    }

    [Fact]
    public void Uncached_signer_checks_over_the_budget_are_deferred_and_count_as_unsigned()
    {
        var dir = Folder("budget");
        var big = Path.Combine(dir, "big.exe");
        var small = Path.Combine(dir, "small.exe");
        File.WriteAllBytes(big, new byte[100_000]);
        File.WriteAllBytes(small, new byte[1_000]);
        try
        {
            Assert.SkipWhen(Win32.FileChangeStamp(big) is null, "no NTFS change journal on the temp volume");
            var inner = new CountingSigners();
            var deferred = new List<string>();
            var cache = new SignerCache(inner, budget: 50_000, defer: deferred.Add);
            Assert.Null(cache.SignerOf(big));
            Assert.Equal(0, inner.Calls);
            Assert.Equal(new[] { big }, deferred);
            Assert.Equal(1, cache.Deferred);
            Assert.Equal("Test Signer", cache.SignerOf(small));
            cache.Warm(big);
            Assert.Equal("Test Signer", cache.SignerOf(big));
            Assert.Equal(2, inner.Calls);
        }
        finally { Cleanup(dir); }
    }

    [Fact]
    public void Realtime_uses_the_main_loop_budget()
    {
        var src = File.ReadAllText(Repo(@"src\Edr.Engine\Realtime.cs"));
        Assert.Contains("new SignerCache(budget: SignerCache.MainLoopBudget, defer: DeferSignerCheck)", src);
        Assert.DoesNotContain("IsUserWritable(path)) return _inner", src);
    }

    [Fact]
    public void Sandbox_stops_a_program_whose_output_exceeds_the_cap()
    {
        var cmd = Path.Combine(EdrPaths.System32, "cmd.exe");
        var clock = Stopwatch.StartNew();
        var r = Sandbox.RunCapture(cmd, ["/c", "for /L %i in (1,1,2000000) do @echo 0123456789012345678901234567890123456789"], 120, maxOutputChars: 10_000,
                                   ct: TestContext.Current.CancellationToken);
        Assert.True(r.Started, r.Error);
        if (r.Error != Sandbox.OutputTooLarge(10_000)) TestAccount.SkipIfSandboxCannotStartHere(r);
        Assert.Equal(Sandbox.OutputTooLarge(10_000), r.Error);
        Assert.Equal("", r.Output);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(60), $"took {clock.Elapsed}");
        var src = File.ReadAllText(Repo(@"src\Edr.Core\Native\Sandbox.cs"));
        Assert.DoesNotContain("ReadToEndAsync", src);
    }

    [Fact]
    public void The_bounded_reader_stops_at_the_cap_without_reading_everything()
    {
        var text = new string('x', 5_000_000);
        using var ms = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(text));
        using var reader = new StreamReader(ms);
        var limit = new Sandbox.OutputLimit();
        var got = Sandbox.ReadBounded(reader, 100_000, limit);
        Assert.True(limit.Exceeded);
        Assert.True(got.Length <= 100_000);
        Assert.True(ms.Position < text.Length, "the reader must stop, not drain the stream");
        using var small = new StreamReader(new MemoryStream("ok"u8.ToArray()));
        var limit2 = new Sandbox.OutputLimit();
        Assert.Equal("ok", Sandbox.ReadBounded(small, 100, limit2));
        Assert.False(limit2.Exceeded);
    }

    [Fact]
    public void A_scanner_that_cannot_start_isolated_is_not_run_with_less_isolation()
    {
        var r = Sandbox.Isolated(@"C:\x\yara64.exe", new Sandbox.Result(true, Sandbox.DllInitFailed, "", ""));
        Assert.False(r.Started);
        Assert.StartsWith(Sandbox.NotIsolated, r.Error);
        Assert.Contains("yara64.exe", Sandbox.Degraded);
        var ok = new Sandbox.Result(true, 0, "out", "");
        Assert.Same(ok, Sandbox.Isolated("x.exe", ok));
        Assert.DoesNotContain("restricted: false", File.ReadAllText(Repo(@"src\Edr.Core\Native\Sandbox.cs")));
    }

    [Fact]
    public void Log_rotation_renames_and_never_loses_lines()
    {
        var root = Folder("log");
        var file = Path.Combine(root, "data", "engine.log");
        var log = new TextLog(file, maxBytes: 2_000);
        try
        {
            for (var i = 0; i < 100; i++) log.Info($"line {i:D3}");
            var old = TextLog.OldSegment(file);
            Assert.EndsWith("engine.old.log", old);
            Assert.True(File.Exists(old));
            Assert.True(new FileInfo(file).Length <= 2_000 + 100);
            var last = Lines(old).Concat(Lines(file)).ToList();
            Assert.Contains("line 099", last[^1]);
            var numbers = last.Select(l => int.Parse(l[^3..])).ToList();
            Assert.Equal(Enumerable.Range(numbers[0], numbers.Count), numbers);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public async Task Two_writers_of_one_log_never_overwrite_each_other()
    {
        var root = Folder("logs2");
        var file = Path.Combine(root, "data", "engine.log");
        var engine = new TextLog(file) { HoldOpen = true };
        var helper = new TextLog(file);
        try
        {
            var a = Task.Run(() => { for (var i = 0; i < 300; i++) engine.Info($"engine {i}"); }, TestContext.Current.CancellationToken);
            var b = Task.Run(() => { for (var i = 0; i < 300; i++) helper.Audit($"helper {i}"); }, TestContext.Current.CancellationToken);
            await Task.WhenAll(a, b);
            var lines = Lines(file);
            Assert.Equal(600, lines.Length);
            Assert.Equal(300, lines.Count(l => l.Contains("[I] engine ")));
            Assert.Equal(300, lines.Count(l => l.Contains("[A] helper ")));
            using (var locked = LockOut(file)) Assert.Null(locked);
        }
        finally { engine.HoldOpen = false; Cleanup(root); }
    }

    [Fact]
    public void A_held_log_deleted_by_an_administrator_is_started_again()
    {
        var root = Folder("logdel");
        var file = Path.Combine(root, "data", "engine.log");
        var log = new TextLog(file) { HoldOpen = true };
        var was = AppendFile.CheckEvery;
        AppendFile.CheckEvery = TimeSpan.Zero;
        try
        {
            log.Info("before");
            File.Delete(file);
            log.Info("after");
            Assert.True(File.Exists(file));
            Assert.Contains("after", Lines(file)[^1]);
        }
        finally { AppendFile.CheckEvery = was; log.HoldOpen = false; Cleanup(root); }
    }

    [Fact]
    public void The_log_is_never_rewritten_in_place()
    {
        var src = File.ReadAllText(Repo(@"src\Edr.Core\EventWriter.cs"));
        Assert.DoesNotContain("File.WriteAllLines", src);
        Assert.DoesNotContain("File.ReadAllLines", src);
    }

    private static string Repo(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return Path.Combine(d!.FullName, rel);
    }
}
