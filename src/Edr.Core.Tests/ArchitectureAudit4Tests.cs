using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class ArchitectureAudit4Tests
{
    private static string Repo(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return Path.Combine(d!.FullName, rel);
    }

    private static IEnumerable<(string File, string Text)> Sources(params string[] projects) =>
        projects.SelectMany(p => Directory.EnumerateFiles(Repo($@"src\{p}"), "*.cs", SearchOption.AllDirectories))
                .Where(f => !f.Contains(@"\obj\", StringComparison.OrdinalIgnoreCase) && !f.Contains(@"\bin\", StringComparison.OrdinalIgnoreCase))
                .Select(f => (Path.GetRelativePath(Repo("src"), f), File.ReadAllText(f)));

    private static IEnumerable<string> Hits(IEnumerable<(string File, string Text)> files, string pattern) =>
        files.SelectMany(f => f.Text.Split('\n').Select((line, i) => (f.File, Line: i + 1, Text: line)))
             .Where(l => Regex.IsMatch(l.Text, pattern))
             .Select(l => $"{l.File}:{l.Line}: {l.Text.Trim()}");

    [Fact]
    public void The_tray_never_discards_a_task_and_observes_unobserved_ones()
    {
        var tray = Sources("Edr.Tray").ToList();
        Assert.Empty(Hits(tray, @"(?<![\w.])_ = [A-Za-z_][\w.]*\("));
        Assert.Empty(Hits(tray, @"\basync void\b"));
        var program = File.ReadAllText(Repo(@"src\Edr.Tray\Program.cs"));
        Assert.Contains("TaskScheduler.UnobservedTaskException", program);
        Assert.Contains("TaskObserver.Configure(", program);
        var observer = File.ReadAllText(Repo(@"src\Edr.Tray\Services\TaskObserver.cs"));
        Assert.Contains("TaskContinuationOptions.OnlyOnFaulted", observer);
    }

    [Fact]
    public void Event_log_callback_failures_are_counted_and_reported()
    {
        var src = File.ReadAllText(Repo(@"src\Edr.Core\Native\EventLog.cs"));
        Assert.DoesNotContain("catch (Exception) { }", src);
        Assert.Contains("s.Drop(", src);
        Assert.Contains("Interlocked.Increment(ref _unattributed)", src);
        var engine = File.ReadAllText(Repo(@"src\Edr.Engine\Engine.cs"));
        Assert.Contains("ReportReadDrops();", engine);
        Assert.Contains("_readDroppedClosed += old.Dropped;", engine);
        Assert.Contains("[\"readDropped\"]", engine);
        Assert.Contains("_subs.Values.Sum(s => s.Dropped)", File.ReadAllText(Repo(@"src\Edr.Engine\Archive.cs")));
    }

    [Fact]
    public void Tray_and_engine_do_not_block_on_async_work()
    {
        Assert.Empty(Hits(Sources("Edr.Tray", "Edr.Engine"), @"GetAwaiter\(\)\.GetResult\(\)"));
        var core = Hits(Sources("Edr.Core"), @"GetAwaiter\(\)\.GetResult\(\)").ToList();
        Assert.True(core.All(h => h.StartsWith(@"Edr.Core\CommandDrop.cs", StringComparison.OrdinalIgnoreCase)), string.Join("\n", core));
        Assert.Empty(Hits(Sources("Edr.Tray", "Edr.Engine"), @"EngineNote\.Send\("));
        var controller = File.ReadAllText(Repo(@"src\Edr.Tray\Controller.cs"));
        Assert.Contains("WaitForPortAsync(Forensics.GuiPort, TimeSpan.FromSeconds(30), Closing)", controller);
        Assert.DoesNotContain("Thread.Sleep", controller);
        var net = File.ReadAllText(Repo(@"src\Edr.Engine\NetWatch.cs"));
        Assert.Contains("await Tools.Http.SendAsync(", net);
        Assert.DoesNotContain("Tools.Http.Send(", net);
    }

    [Fact]
    public async Task A_pipe_request_with_a_cancelled_token_returns_at_once_without_reaching_the_engine()
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var r = await EnginePipe.SendAsync(new JsonObject { ["action"] = "scan-now" }, 10_000, new CancellationToken(canceled: true));
        Assert.False(r.Reached);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), $"took {clock.Elapsed}");
    }

    [Fact]
    public async Task A_backup_round_trips_through_a_stream_and_an_oversized_file_is_refused()
    {
        var backup = SettingsBackup.Create(new EdrConfig { SigmaLookback = "3d" }, null);
        using var ms = new MemoryStream();
        await SettingsBackup.WriteAsync(ms, backup, TestContext.Current.CancellationToken);
        Assert.NotEqual(0xEF, ms.ToArray()[0]);
        ms.Position = 0;
        var read = await SettingsBackup.ReadAsync(ms, TestContext.Current.CancellationToken);
        Assert.False(read.TooLarge);
        Assert.Equal("3d", read.Backup!["settings"]!.AsObject().Str("sigmaLookback"));

        using var big = new MemoryStream(new byte[SettingsBackup.MaxBytes + 1]);
        Assert.True((await SettingsBackup.ReadAsync(big, TestContext.Current.CancellationToken)).TooLarge);

        using var bom = new MemoryStream(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(JsonFile.ToText(backup))).ToArray());
        Assert.NotNull((await SettingsBackup.ReadAsync(bom, TestContext.Current.CancellationToken)).Backup);
    }

    [Fact]
    public void A_private_feed_key_is_left_out_of_a_backup_file_unless_the_user_keeps_it()
    {
        var backup = SettingsBackup.Create(new EdrConfig { IocFeedUrl = "https://feeds.example.com/hashes.txt?apikey=TopSecret123" }, null);
        Assert.Equal(SettingsBackup.FeedInBackup.Secret, SettingsBackup.FeedOf(backup));
        var without = SettingsBackup.ForFile(backup, ["Game*"], keepSecretFeed: false);
        Assert.False(without["settings"]!.AsObject().ContainsKey("iocFeedUrl"));
        Assert.Equal("Game*", without["settings"]!["quietProcesses"]![0]!.GetValue<string>());
        Assert.True(SettingsBackup.ForFile(backup, [], keepSecretFeed: true)["settings"]!.AsObject().ContainsKey("iocFeedUrl"));
        Assert.True(backup["settings"]!.AsObject().ContainsKey("iocFeedUrl"));
    }

    [Fact]
    public void The_settings_page_does_no_file_io_or_parsing()
    {
        var page = File.ReadAllText(Repo(@"src\Edr.Tray\Views\SettingsPage.cs"));
        foreach (var banned in new[] { @"(?<!\w)File\.", @"(?<!\w)Directory\.", "new StreamWriter", "new StreamReader", @"JsonFile\.Parse", @"Encoding\.UTF8" })
            Assert.DoesNotMatch(banned, page);
    }

    [Fact]
    public void Product_code_has_no_empty_catch_all()
    {
        var product = Sources("Edr.Core", "Edr.Engine", "Edr.Tray", "Edr.Control", "Edr.Setup").ToList();
        Assert.Empty(Hits(product, @"catch\s*\{\s*\}"));
        Assert.Empty(Hits(product, @"catch\s*\(\s*Exception\s*\w*\s*\)\s*\{\s*\}"));
        Assert.Empty(Hits(product, @"\bcatch\s*\{"));
        Assert.Empty(Hits(product, @"Trace\.WriteLine"));
    }

    [Theory]
    [InlineData(typeof(EdrConfig))]
    [InlineData(typeof(Wail2BanConfig))]
    [InlineData(typeof(NetworkConfig))]
    [InlineData(typeof(ClipboardConfig))]
    [InlineData(typeof(Row))]
    [InlineData(typeof(SectionModel))]
    [InlineData(typeof(TrayModel))]
    public void Shared_models_have_no_public_setters(Type t)
    {
        var mutable = t.GetProperties()
            .Where(p => p.SetMethod is { IsPublic: true } s && !s.ReturnParameter.GetRequiredCustomModifiers().Contains(typeof(IsExternalInit)))
            .Select(p => p.Name).ToList();
        Assert.Empty(mutable);
        Assert.DoesNotContain(t.GetProperties(), p => p.PropertyType.IsGenericType && p.PropertyType.GetGenericTypeDefinition() == typeof(List<>));
    }

    [Fact]
    public void Applying_a_request_returns_a_new_config_and_leaves_the_old_one_alone()
    {
        var before = new EdrConfig();
        var after = before.Applied(new JsonObject { ["wail2ban"] = new JsonObject { ["failCount"] = 9, ["block"] = false }, ["network"] = new JsonObject { ["lookup"] = false } });
        Assert.Equal(5, before.Wail2Ban.FailCount);
        Assert.True(before.Wail2Ban.Block);
        Assert.True(before.Network.Lookup);
        Assert.Equal(9, after.Wail2Ban.FailCount);
        Assert.False(after.Wail2Ban.Block);
        Assert.False(after.Network.Lookup);
        Assert.NotSame(before.Wail2Ban, after.Wail2Ban);
    }

    [Fact]
    public void A_config_never_prints_its_private_feed_key()
    {
        var c = new EdrConfig { IocFeedUrl = "https://feeds.example.com/hashes.txt?apikey=TopSecret123" };
        Assert.DoesNotContain("TopSecret123", c.ToString());
    }

    [Fact]
    public void The_engine_publishes_settings_as_one_snapshot()
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-arch4", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(d, "data"));
        try
        {
            var ctx = new Context(new EdrPaths(d, Path.Combine(d, "local")));
            Assert.Null(typeof(Context).GetProperty(nameof(Context.Cfg))!.SetMethod);
            var stamp = new DateTime(2026, 11, 16, 10, 0, 0, DateTimeKind.Utc);
            var cfg = new EdrConfig { SigmaLookback = "5d" };
            ctx.UseConfig(cfg, stamp);
            Assert.Same(cfg, ctx.Cfg);
            Assert.Equal(stamp, ctx.CfgStamp);
            ctx.UseConfig(new EdrConfig());
            Assert.Equal(stamp, ctx.CfgStamp);
        }
        finally
        {
            JsonFile.ReleaseRoot(d);
            try { Directory.Delete(d, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void Rows_compare_by_identity_so_two_equal_looking_rows_stay_distinct()
    {
        var a = new Row { Kind = "builtin", Cols = ["x"] };
        var b = a with { };
        Assert.NotEqual(a, b);
        Assert.Equal(a, a);
        Assert.Equal(2, new HashSet<Row> { a, b }.Count);
    }
}
