using System.Globalization;
using System.Text.Json.Nodes;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class QaRound10Tests
{
    private sealed class NoSigners : ISignerLookup { public string? SignerOf(string path) => null; }

    private static JsonObject Op(string json) => (JsonObject)JsonNode.Parse(json)!;

    [Theory]
    [InlineData(@"C:\*.exe", "image")]
    [InlineData(@"C:\*\*.exe", "image")]
    [InlineData(@"C:\[a-z]*", "image")]
    [InlineData(@"C:\*.exe", "parent")]
    [InlineData(@"C:\*.exe", "asr")]
    [InlineData("*[a-z][a-z][a-z]*", "detail")]
    public void A_pattern_that_matches_every_program_or_command_is_not_specific(string pattern, string kind) =>
        Assert.False(PatternRules.IsSpecific(pattern, kind), $"'{pattern}' ({kind}) matches everything but was accepted as specific");

    [Fact]
    public void The_drive_wide_patterns_really_match_everything()
    {
        foreach (var path in new[] { @"C:\Users\bob\Downloads\invoice.exe", @"C:\ProgramData\x\y\stealer.exe", @"C:\Windows\Temp\a.exe" })
        {
            Assert.True(Ps.Like(path, @"C:\*.exe"), path);
            Assert.True(Ps.Like(path, @"C:\*\*.exe"), path);
            Assert.True(Ps.Like(path, @"C:\[a-z]*"), path);
        }
        Assert.True(Ps.Like("powershell -enc SQBFAFgA", "*[a-z][a-z][a-z]*"));
    }

    [Fact]
    public void The_engine_refuses_and_ignores_a_drive_wide_allow()
    {
        Assert.False(PatternRules.IsValidOp(Op("""{"action":"exclude","blade":"realtime","rule":"*","image":"C:\\*.exe"}""")),
                     "a realtime allow for every .exe on C: passed the engine's validation");
        Assert.False(PatternRules.IsValidOp(Op("""{"action":"exclude","blade":"sigma","title":"*","image":"C:\\*.exe"}""")),
                     "a Sigma 'every rule' allow for every .exe on C: passed the engine's validation");
        Assert.False(PatternRules.IsValidOp(Op("""{"action":"exclude","blade":"sigma","title":"*","detail":"*[a-z][a-z][a-z]*"}""")),
                     "a Sigma 'every rule' allow for every command line passed the engine's validation");
        Assert.False(PatternRules.IsValidOp(Op("""{"action":"exclude","blade":"defender","kind":"asr","path":"C:\\*.exe"}""")),
                     "an ASR exclusion for every .exe on C: passed the engine's validation");

        var allow = Op("""{"id":"x","rule":"*","image":"C:\\*.exe"}""");
        var hit = Detection.RealtimeExcluded([], [allow], "Credential dumping", @"C:\Users\bob\Downloads\stealer.exe", @"C:\Windows\explorer.exe",
                                             "stealer.exe --dump", null, new NoSigners());
        Assert.Null(hit);
    }

    [Theory]
    [InlineData(@"C:\Tools\*.exe", "image")]
    [InlineData(@"C:\Program Files\Razer\*", "image")]
    [InlineData(@"*\pwsh.exe", "image")]
    [InlineData(@"C:\Users\me\source\repos\*", "image")]
    [InlineData(@"D:\dev\*", "parent")]
    [InlineData(@"C:\Program Files\*\Discord.exe", "image")]
    [InlineData(@"C:\Games\*.exe", "asr")]
    [InlineData("*vcpkg-init.cmd*", "detail")]
    public void Narrow_patterns_stay_accepted(string pattern, string kind) => Assert.True(PatternRules.IsSpecific(pattern, kind));

    [Fact]
    public void Trust_my_project_folder_allows_stay_valid()
    {
        foreach (var op in ActionBuilder.TrustFolderOps(@"D:\source\"))
            Assert.True(PatternRules.IsValidOp(op), op.ToJsonString());
    }

    [Theory]
    [InlineData("th-TH")]
    [InlineData("ar-SA")]
    [InlineData("fa-IR")]
    public void A_history_entry_is_stamped_with_todays_date_in_every_region_format(string culture)
    {
        var root = Path.Combine(Path.GetTempPath(), "freeedr-qa10", $"hist-{Guid.NewGuid():N}");
        var saved = CultureInfo.CurrentCulture;
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.LocalDir);
            var state = new TrayState(paths, new NoSigners());
            CultureInfo.CurrentCulture = new CultureInfo(culture);
            state.AddHistory("cve", "PYSEC-1", Rec.Parse("""{"id":"PYSEC-1"}""")!);
            CultureInfo.CurrentCulture = saved;
            Assert.True(state.FlushWrites(TimeSpan.FromSeconds(10)));
            state.Refresh();
            var time = Assert.Single(state.Inputs.History).S("time");
            var parsed = Ps.ToDate(time);
            Assert.True(parsed is { } t && Math.Abs((t - DateTime.Now).TotalMinutes) < 5,
                        $"history time '{time}' written under {culture} does not read back as now ({DateTime.Now:yyyy-MM-dd HH:mm:ss})");
        }
        finally
        {
            CultureInfo.CurrentCulture = saved;
            try { Directory.Delete(root, true); } catch (IOException) { }
        }
    }

    private static TrayModel CveModel(Rec history, DateTime scanned)
    {
        var x = new EdrInputs
        {
            Cve = Rec.Parse($$"""{"scanned":"{{scanned.ToString("s", CultureInfo.InvariantCulture)}}","items":[{"id":"PYSEC-1","cve":"CVE-2026-0001","package":"pillow","version":"9.0.0","fixed":"10.0.0","severity":"High","summary":"hole","path":"C:\\Python\\Lib\\site-packages"}]}"""),
            History = [history],
        };
        return new ModelBuilder(x, new NoSigners()).Build();
    }

    private static Rec Hist(string time) => Rec.Parse($$"""{"id":"h1","sec":"cve","key":"PYSEC-1","time":"{{time}}"}""")!;

    [Fact]
    public void An_updated_cve_waits_for_the_next_scan_and_comes_back_if_that_scan_still_finds_it()
    {
        var updated = DateTime.Now.AddMinutes(-10);
        var stamp = updated.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        Assert.Empty(CveModel(Hist(stamp), updated.AddMinutes(-60)).Sec["cve"].Rows[0]);
        Assert.Single(CveModel(Hist(stamp), updated.AddMinutes(5)).Sec["cve"].Rows[0]);
    }

    [Fact]
    public void An_update_recorded_under_a_Thai_calendar_does_not_hide_the_hole_after_a_later_scan()
    {
        var saved = CultureInfo.CurrentCulture;
        string stamp;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("th-TH");
            stamp = DateTime.Now.AddMinutes(-10).ToString("yyyy-MM-dd HH:mm:ss");
        }
        finally { CultureInfo.CurrentCulture = saved; }
        Assert.Single(CveModel(Hist(stamp), DateTime.Now).Sec["cve"].Rows[0]);
    }

    private static (Context Ctx, string Root) W2b(int failCount, int windowSeconds)
    {
        var root = Path.Combine(Path.GetTempPath(), "freeedr-qa10", $"w2b-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(root, "data"));
        Directory.CreateDirectory(Path.Combine(root, "config"));
        var ctx = new Context(new EdrPaths(root, Path.Combine(root, "local")));
        ctx.UseConfig(new EdrConfig { Wail2Ban = new() { Block = false, FailCount = failCount, WindowSeconds = windowSeconds } });
        return (ctx, root);
    }

    private static List<JsonObject> Events(Context ctx) =>
        File.Exists(ctx.Paths.EventsFile) ? File.ReadAllLines(ctx.Paths.EventsFile).Select(l => (JsonObject)JsonNode.Parse(l)!).ToList() : [];

    [Fact]
    public void Failures_spread_wider_than_the_window_never_add_up_to_a_ban()
    {
        var (ctx, root) = W2b(3, 60);
        try
        {
            var w = new Wail2Ban(ctx);
            var now = DateTime.Now;
            w.AddFailure("203.0.113.90", "Security", now.AddSeconds(-200), replay: false);
            w.AddFailure("203.0.113.90", "Security", now.AddSeconds(-130), replay: false);
            w.AddFailure("203.0.113.90", "Security", now, replay: false);
            Assert.DoesNotContain(Events(ctx), e => e.Str("kind") == "guess");

            w.AddFailure("203.0.113.91", "Security", now.AddSeconds(-20), replay: false);
            w.AddFailure("203.0.113.91", "Security", now.AddSeconds(-10), replay: false);
            w.AddFailure("203.0.113.91", "Security", now, replay: false);
            Assert.Single(Events(ctx), e => e.Str("kind") == "guess" && e.Str("ip") == "203.0.113.91");
        }
        finally { try { Directory.Delete(root, true); } catch (IOException) { } }
    }

    [Fact]
    public void A_replayed_failure_already_reported_is_not_counted_again()
    {
        var (ctx, root) = W2b(2, 600);
        try
        {
            var w = new Wail2Ban(ctx);
            var t = DateTime.Now.AddSeconds(-30);
            w.AddFailure("203.0.113.92", "Security", t, replay: false);
            w.AddFailure("203.0.113.92", "Security", t.AddSeconds(1), replay: false);
            Assert.Single(Events(ctx), e => e.Str("kind") == "guess");
            var again = new Wail2Ban(ctx);
            again.ReadStrikes();
            again.AddFailure("203.0.113.92", "Security", t, replay: true);
            again.AddFailure("203.0.113.92", "Security", t.AddSeconds(1), replay: true);
            Assert.Single(Events(ctx), e => e.Str("kind") == "guess");
        }
        finally { try { Directory.Delete(root, true); } catch (IOException) { } }
    }

    [Fact]
    public void Scan_slots_wrap_around_midnight_and_a_slot_that_is_now_counts_as_the_previous_one()
    {
        var times = new[] { "06:00", "18:00" };
        var (prev, next) = EdrConfig.ScanSlots(times, new DateTime(2026, 11, 16, 3, 0, 0));
        Assert.Equal(new DateTime(2026, 11, 15, 18, 0, 0), prev);
        Assert.Equal(new DateTime(2026, 11, 16, 6, 0, 0), next);
        (prev, next) = EdrConfig.ScanSlots(times, new DateTime(2026, 11, 16, 6, 0, 0));
        Assert.Equal(new DateTime(2026, 11, 16, 6, 0, 0), prev);
        Assert.Equal(new DateTime(2026, 11, 16, 18, 0, 0), next);
        (prev, next) = EdrConfig.ScanSlots(["bad"], new DateTime(2026, 11, 16, 20, 0, 0));
        Assert.Equal(new DateTime(2026, 11, 16, 18, 0, 0), prev);
        Assert.Equal(new DateTime(2026, 11, 17, 6, 0, 0), next);
    }
}
