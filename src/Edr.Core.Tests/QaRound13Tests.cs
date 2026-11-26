using System.Text.Json.Nodes;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

internal static class KnownDefect
{
    public static void Expect(int rank, string why, Action test)
    {
        Exception? failure = null;
        try { test(); }
        catch (Exception e) { failure = e; }
        if (failure is null)
            throw new Xunit.Sdk.XunitException($"QA #{rank} passes now: remove the KnownDefect.Expect marker ({why})");
        var first = failure.Message.Split('\n')[0].Trim();
        Assert.Skip($"QA #{rank} expected failure ({why}): {first}");
    }
}

public class QaRound13Tests
{
    private sealed class NoSigners : ISignerLookup { public string? SignerOf(string path) => null; }

    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-qa13", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(d, "data"));
        Directory.CreateDirectory(Path.Combine(d, "config"));
        return d;
    }

    private static void Cleanup(string root)
    {
        try { Directory.Delete(root, true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static List<JsonObject> Events(Context ctx) =>
        File.Exists(ctx.Paths.EventsFile) ? File.ReadAllLines(ctx.Paths.EventsFile).Select(l => (JsonObject)JsonNode.Parse(l)!).ToList() : [];

    [Theory]
    [InlineData("torn-json")]
    [InlineData("nul-padding")]
    public void QA1_the_first_event_after_a_crash_that_tore_the_last_line_is_still_shown(string damage)
    {
        var root = Folder("torn");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            new EventWriter(paths).Write("system", "Info", "before the crash");
            using (var fs = new FileStream(paths.EventsFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
            {
                var tail = damage == "torn-json" ? "{\"id\":\"torn\",\"time\":\"2026-11-2"u8.ToArray() : new byte[64];
                fs.Write(tail);
            }
            new EventWriter(paths).Write("realtime", "High", "first alert after the restart");

            var events = new List<Rec>();
            new EventTail(paths.EventsFile).ReadNew(events, drainAll: true);
            Assert.Contains(events, e => e.S("title") == "before the crash");
            Assert.Contains(events, e => e.S("title") == "first alert after the restart");
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA2_a_damaged_file_never_overwrites_the_last_good_backup()
    {
        var root = Folder("bak");
        try
        {
            var f = Path.Combine(root, "data", "prefs.json");
            JsonFile.WriteAtomic(f, new JsonObject { ["v"] = 1 });
            JsonFile.WriteAtomic(f, new JsonObject { ["v"] = 2 });
            Assert.Equal(1, JsonFile.ReadObject(f + ".bak")!.Int("v"));
            File.WriteAllText(f, "{\"v\":2,\"theme\":\"da", JsonFile.Utf8NoBom);
            JsonFile.WriteAtomic(f, new JsonObject { ["v"] = 3 });

            Assert.True(JsonFile.ReadObject(f + ".bak") is not null, $"the backup now holds damaged content: {File.ReadAllText(f + ".bak")}");
            Assert.Equal(1, JsonFile.ReadObject(f + ".bak")!.Int("v"));
            Assert.Equal(3, JsonFile.ReadObject(f)!.Int("v"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA2_update_history_survives_a_damaged_history_file_through_its_backup()
    {
        var root = Folder("hist");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.LocalDir);
            var first = new TrayState(paths, new NoSigners());
            first.Refresh();
            first.AddHistory("cve", "PYSEC-A", Rec.Parse("""{"id":"PYSEC-A"}""")!);
            Assert.True(first.FlushWrites(TimeSpan.FromSeconds(10)));
            first.AddHistory("cve", "PYSEC-B", Rec.Parse("""{"id":"PYSEC-B"}""")!);
            Assert.True(first.FlushWrites(TimeSpan.FromSeconds(10)));
            Assert.True(File.Exists(paths.HistoryFile + ".bak"));

            File.WriteAllText(paths.HistoryFile, "{\"items\":[{\"id\":\"x\",\"sec\":\"cv", JsonFile.Utf8NoBom);

            var next = new TrayState(paths, new NoSigners());
            next.Refresh();
            next.AddHistory("cve", "PYSEC-C", Rec.Parse("""{"id":"PYSEC-C"}""")!);
            Assert.True(next.FlushWrites(TimeSpan.FromSeconds(10)));
            next.Refresh();

            Assert.Contains(next.Inputs.History, h => h.S("key") == "PYSEC-A");
            Assert.Contains(next.Inputs.History, h => h.S("key") == "PYSEC-C");
            var reread = new TrayState(paths, new NoSigners());
            reread.Refresh();
            Assert.Equal(["PYSEC-A", "PYSEC-C"], reread.Inputs.History.Select(h => h.S("key")));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA3_a_full_tracking_list_forgets_the_oldest_attacker_not_a_returning_one()
    {
        var root = Folder("w2b");
        try
        {
            var ctx = new Context(new EdrPaths(root, Path.Combine(root, "user", "x")));
            ctx.UseConfig(new EdrConfig { Wail2Ban = new() { Block = false, FailCount = 2, MaxTrackedIps = 2 } });
            var w = new Wail2Ban(ctx);
            var t = DateTime.Now.AddMinutes(-5);
            const string a = "203.0.113.10", b = "203.0.113.20", c = "203.0.113.30";
            w.AddFailure(a, "Security", t, replay: false);
            w.AddFailure(a, "Security", t.AddSeconds(10), replay: false);
            w.AddFailure(b, "Security", t.AddSeconds(20), replay: false);
            w.AddFailure(a, "Security", t.AddSeconds(30), replay: false);
            w.AddFailure(c, "Security", t.AddSeconds(40), replay: false);
            w.AddFailure(a, "Security", t.AddSeconds(50), replay: false);

            Assert.Equal(2, Events(ctx).Count(e => e.Str("kind") == "guess" && e.Str("ip") == a));
            Assert.True(w.TrackedIps <= 2);
        }
        finally { Cleanup(root); }
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("128.0.0.0/1")]
    [InlineData("::/0")]
    [InlineData("2000::/3")]
    public void QA4_a_trust_that_covers_the_whole_internet_is_refused_for_wail2ban(string cidr)
    {
        var op = new JsonObject { ["action"] = "exclude", ["blade"] = "wail2ban", ["cidr"] = cidr };
        Assert.False(PatternRules.IsValidOp(new JsonObject { ["action"] = "exclude", ["blade"] = "network", ["cidr"] = cidr }));
        Assert.False(PatternRules.IsValidOp(op), $"wail2ban trust {cidr} accepted");
        Assert.NotNull(SettingsSeal.InvalidAllow("wail2ban", new JsonObject { ["id"] = "t", ["cidr"] = cidr }));
    }

    [Theory]
    [InlineData("10.0.0.0/8")]
    [InlineData("192.168.1.0/24")]
    [InlineData("203.0.113.7")]
    [InlineData("2001:db8:1:2::/64")]
    public void A_wail2ban_trust_of_a_LAN_or_a_single_address_stays_valid(string cidr) =>
        Assert.True(PatternRules.IsValidOp(new JsonObject { ["action"] = "exclude", ["blade"] = "wail2ban", ["cidr"] = cidr }));

    [Fact]
    public void Events_written_across_writer_restarts_are_all_read_in_order()
    {
        var root = Folder("events");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            for (var i = 0; i < 3; i++) new EventWriter(paths).Write("system", "Info", $"event {i}");
            var events = new List<Rec>();
            var tail = new EventTail(paths.EventsFile);
            tail.ReadNew(events, drainAll: true);
            new EventWriter(paths).Write("system", "Info", "event 3");
            var added = tail.ReadNew(events);
            Assert.Equal(["event 0", "event 1", "event 2", "event 3"], events.Select(e => e.S("title")));
            Assert.Equal("event 3", Assert.Single(added).S("title"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_damaged_settings_file_is_restored_from_its_backup_by_the_strict_reader()
    {
        var root = Folder("strict");
        try
        {
            var f = Path.Combine(root, "config", "exclusions.json");
            JsonFile.WriteAtomic(f, new JsonObject { ["v"] = 1 });
            JsonFile.WriteAtomic(f, new JsonObject { ["v"] = 2 });
            File.WriteAllText(f, "{\"v\":", JsonFile.Utf8NoBom);
            var restored = Assert.IsType<JsonObject>(JsonFile.ReadStrict(f));
            Assert.Equal(1, restored.Int("v"));
            Assert.Equal(1, JsonFile.ReadObject(f)!.Int("v"));
            Assert.Single(Directory.GetFiles(Path.GetDirectoryName(f)!, "exclusions.json.corrupt-*"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Wail2Ban_counts_each_address_separately_and_reports_the_threshold_once()
    {
        var root = Folder("w2b-basic");
        try
        {
            var ctx = new Context(new EdrPaths(root, Path.Combine(root, "user", "x")));
            ctx.UseConfig(new EdrConfig { Wail2Ban = new() { Block = false, FailCount = 3 } });
            var w = new Wail2Ban(ctx);
            var t = DateTime.Now.AddMinutes(-5);
            for (var i = 0; i < 3; i++) w.AddFailure("198.51.100.1", "Security", t.AddSeconds(10 * i), replay: false);
            for (var i = 0; i < 2; i++) w.AddFailure("198.51.100.2", "Security", t.AddSeconds(10 * i), replay: false);
            var ev = Events(ctx);
            Assert.Single(ev, e => e.Str("kind") == "guess" && e.Str("ip") == "198.51.100.1");
            Assert.DoesNotContain(ev, e => e.Str("kind") == "guess" && e.Str("ip") == "198.51.100.2");
            Assert.Equal(2, ev.Count(e => e.Str("kind") == "fail" && e.Str("ip") == "198.51.100.2"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA1_end_to_end_the_dashboard_shows_the_alerts_written_after_a_crash()
    {
        var root = Folder("torn-e2e");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.LocalDir);
            new EventWriter(paths).Write("system", "Info", "before the crash");
            var state = new TrayState(paths, new NoSigners());
            state.Refresh();
            using (var fs = new FileStream(paths.EventsFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) fs.Write(new byte[512]);
            var engine = new EventWriter(paths) { HoldOpen = true };
            engine.Write("realtime", "High", "alert one after the restart");
            engine.Write("realtime", "High", "alert two after the restart");
            engine.HoldOpen = false;
            state.Refresh();
            Assert.Equal(["before the crash", "alert one after the restart", "alert two after the restart"], state.Inputs.Events.Select(e => e.S("title")));
            Assert.Equal(0, engine.Failures);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA1_a_log_that_ends_cleanly_gets_no_extra_line_and_a_torn_one_is_closed()
    {
        var root = Folder("clean-log");
        try
        {
            var log = Path.Combine(root, "data", "engine.log");
            new TextLog(log).Info("one");
            new TextLog(log).Info("two");
            Assert.Equal(2, File.ReadAllLines(log).Length);
            File.AppendAllText(log, "2026-11-26 10:00:00 [I] torn");
            new TextLog(log).Info("three");
            var lines = File.ReadAllLines(log);
            Assert.Equal(4, lines.Length);
            Assert.EndsWith("torn", lines[2]);
            Assert.EndsWith("three", lines[3]);
        }
        finally { Cleanup(root); }
    }

    [Theory]
    [InlineData("")]
    [InlineData("{\"enabledLogs\":[\"x\"")]
    public void QA2_an_empty_or_damaged_record_file_is_read_from_its_backup(string damaged)
    {
        var root = Folder("managed");
        try
        {
            var f = Path.Combine(root, "config", "managed.json");
            JsonFile.WriteAtomic(f, new JsonObject { ["enabledLogs"] = new JsonArray("Microsoft-Windows-TaskScheduler/Operational") });
            JsonFile.WriteAtomic(f, new JsonObject { ["enabledLogs"] = new JsonArray("Microsoft-Windows-TaskScheduler/Operational"), ["v"] = 2 });
            File.WriteAllText(f, damaged, JsonFile.Utf8NoBom);
            var o = JsonFile.ReadObject(f);
            Assert.NotNull(o);
            Assert.Equal("Microsoft-Windows-TaskScheduler/Operational", Ps.Str(o!.Arr("enabledLogs")[0]));
            Assert.NotNull(EdrInputs.ReadJson(f));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA2_a_deleted_file_still_reads_as_missing_even_with_a_backup()
    {
        var root = Folder("missing");
        try
        {
            var f = Path.Combine(root, "config", "x.json");
            JsonFile.WriteAtomic(f, new JsonObject { ["v"] = 1 });
            JsonFile.WriteAtomic(f, new JsonObject { ["v"] = 2 });
            File.Delete(f);
            Assert.Null(JsonFile.ReadObject(f));
            Assert.Null(EdrInputs.ReadJson(f));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA2_text_files_written_atomically_still_keep_their_backup()
    {
        var root = Folder("text");
        try
        {
            var f = Path.Combine(root, "data", "strikes.txt");
            JsonFile.WriteTextAtomic(f, "203.0.113.1 1 0\r\n");
            JsonFile.WriteTextAtomic(f, "203.0.113.1 2 0\r\n");
            Assert.Equal("203.0.113.1 1 0\r\n", File.ReadAllText(f + ".bak"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA3_returning_attackers_never_push_the_tracking_list_over_its_cap()
    {
        var root = Folder("w2b-cap");
        try
        {
            var ctx = new Context(new EdrPaths(root, Path.Combine(root, "user", "x")));
            ctx.UseConfig(new EdrConfig { Wail2Ban = new() { Block = false, FailCount = 3, MaxTrackedIps = 5 } });
            var w = new Wail2Ban(ctx);
            var t = DateTime.Now.AddMinutes(-20);
            for (var round = 0; round < 40; round++)
            {
                w.AddFailure($"203.0.113.{round % 9 + 1}", "Security", t.AddSeconds(round * 10), replay: false);
                Assert.True(w.TrackedIps <= 5, $"{w.TrackedIps} addresses tracked after round {round}");
            }
            w.Housekeeping();
            Assert.True(w.TrackedIps <= 5);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void QA4_end_to_end_a_stored_whole_internet_trust_is_removed_and_bans_work_again()
    {
        var root = Folder("w2b-trust");
        try
        {
            var ctx = new Context(new EdrPaths(root, Path.Combine(root, "user", "x")));
            ctx.UseConfig(new EdrConfig { Wail2Ban = new() { Block = false, FailCount = 2 } });
            File.WriteAllText(ctx.Paths.ExclusionsFile, """{"wail2ban":[{"id":"t1","cidr":"0.0.0.0/0"},{"id":"t2","cidr":"10.0.0.0/8"}]}""");
            ctx.Excl.Load();
            Assert.Equal(["10.0.0.0/8"], ctx.Excl["wail2ban"].Select(x => x.Str("cidr")));
            Assert.Contains(Events(ctx), e => e.Str("action") == "allows-removed");
            var w = new Wail2Ban(ctx);
            Assert.Null(w.Whitelisted("198.51.100.9"));
            Assert.Equal("10.0.0.0/8", w.Whitelisted("10.1.2.3"));
            var t = DateTime.Now.AddMinutes(-5);
            w.AddFailure("198.51.100.9", "Security", t, replay: false);
            w.AddFailure("198.51.100.9", "Security", t.AddSeconds(10), replay: false);
            Assert.Single(Events(ctx), e => e.Str("kind") == "guess" && e.Str("ip") == "198.51.100.9");
        }
        finally { Cleanup(root); }
    }
}
