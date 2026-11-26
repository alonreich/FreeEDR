using System.Text.Json.Nodes;
using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class QaRound8Tests
{
    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-qa8", $"{name}-{Guid.NewGuid():N}");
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

    private static JsonObject Allow(JsonObject op)
    {
        var x = new JsonObject();
        foreach (var (k, v) in op) if (k is not ("action" or "blade")) x[k] = v?.DeepClone();
        return x;
    }

    private sealed class NoSigners : ISignerLookup
    {
        public string? SignerOf(string path) => null;
    }

    private static EventRecord Defender1116(string path, string threatId = "2147735503", string threat = "Trojan:Win32/Test.A") =>
        EventRecord.FromXml($"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1116</EventID><TimeCreated SystemTime="2026-11-15T10:00:00.000Z"/>
            <Channel>Microsoft-Windows-Windows Defender/Operational</Channel></System><EventData>
            <Data Name="Threat ID">{threatId}</Data><Data Name="Threat Name">{threat}</Data><Data Name="Severity Name">Severe</Data>
            <Data Name="Process Name">C:\Windows\explorer.exe</Data><Data Name="Path">file:_{path}</Data></EventData></Event>
            """)!;

    private static Context CtxWithAllows(string root, JsonObject exclusions)
    {
        var ctx = Ctx(root);
        JsonFile.WriteAtomic(ctx.Paths.ExclusionsFile, exclusions);
        ctx.Excl.Load();
        return ctx;
    }

    private static List<JsonObject> Malware(Context ctx) => Events(ctx).Where(e => e.Str("blade") == "defender" && e.Str("kind") == "malware").ToList();

    [Fact]
    public void A_rule_only_realtime_allow_does_not_hide_Defender_malware_detections()
    {
        const string exe = @"C:\Tools\Contoso\agent.exe";
        var ev = new Rec((JsonObject)JsonNode.Parse("""{"blade":"realtime","rule":"Startup entry added or changed (Run key)","process":"C:\\Tools\\Contoso\\agent.exe"}""")!);
        var op = ActionBuilder.AllowOp(ev, "rule", _ => null)!;
        Assert.Equal("Startup entry added or changed (Run key)", op.Str("rule"));
        Assert.True(PatternRules.IsValidOp(op));

        var root = Folder("def-rule");
        try
        {
            var ctx = CtxWithAllows(root, new JsonObject { ["realtime"] = new JsonArray(Allow(op)) });
            new DefenderEvents(ctx).Handle(Defender1116(exe));
            Assert.True(Malware(ctx).Count == 1, "a realtime allow limited to one Sysmon rule must not silence Defender's malware detection of the same program");
            Assert.Equal("Critical", Malware(ctx)[0].Str("severity"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Trusting_a_project_folder_does_not_hide_Defender_malware_detections_in_it()
    {
        var realtime = ActionBuilder.TrustFolderOps(@"D:\Projects\").Where(o => o.Str("blade") == "realtime").Select(Allow).ToList();
        Assert.NotEmpty(realtime);
        realtime.Add((JsonObject)JsonNode.Parse("""{"rule":"*","image":"*\\FreeEDR-Setup*.exe"}""")!);
        var root = Folder("def-folder");
        try
        {
            var ctx = CtxWithAllows(root, new JsonObject { ["realtime"] = new JsonArray(realtime.Select(x => (JsonNode)x).ToArray()) });
            var d = new DefenderEvents(ctx);
            d.Handle(Defender1116(@"D:\Projects\downloaded\payload.exe"));
            d.Handle(Defender1116(@"C:\Users\Public\Downloads\FreeEDR-Setup.exe"));
            Assert.True(Malware(ctx).Count == 2, "trusted folders and trusted-app profiles must not silence Defender's malware detections");
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_Defender_threat_allow_still_hides_that_threat_only()
    {
        var threat = (JsonObject)JsonNode.Parse("""{"kind":"threat","path":"2147735503","note":"Trojan:Win32/Test.A"}""")!;
        Assert.True(Detection.DefenderExcluded([threat], "2147735503"));
        Assert.False(Detection.DefenderExcluded([threat], "2147000001"));
        Assert.True(Detection.DefenderExcluded([threat], "", "trojan:win32/test.a"));
        Assert.False(Detection.DefenderExcluded([threat], "", "Trojan:Win32/Other.B"));
        Assert.False(Detection.DefenderExcluded([threat], "", ""));

        var root = Folder("def-threat");
        try
        {
            var ctx = CtxWithAllows(root, new JsonObject { ["defender"] = new JsonArray(threat.DeepClone()) });
            var d = new DefenderEvents(ctx);
            d.Handle(Defender1116(@"C:\x\a.exe"));
            d.Handle(Defender1116(@"C:\x\b.exe", "2147000001", "Trojan:Win32/Other.B"));
            var hit = Assert.Single(Malware(ctx));
            Assert.Equal("2147000001", hit.Str("threatId"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Report_only_guessing_is_not_reported_again_after_an_engine_restart()
    {
        var root = Folder("w2b-replay");
        try
        {
            var ctx = Ctx(root);
            ctx.UseConfig(new EdrConfig { Wail2Ban = new() { Block = false, FailCount = 3 } });
            var t = DateTime.Now.AddMinutes(-5);
            var live = new Wail2Ban(ctx);
            for (var i = 0; i < 3; i++) live.AddFailure("203.0.113.70", "Security", t.AddSeconds(10 * i), replay: false);
            Assert.Single(Events(ctx), e => e.Str("kind") == "guess" && e.Str("ip") == "203.0.113.70");

            var afterRestart = Ctx(root);
            afterRestart.UseConfig(ctx.Cfg);
            afterRestart.State.Load();
            var replayed = new Wail2Ban(afterRestart);
            replayed.ReadStrikes();
            for (var i = 0; i < 3; i++) replayed.AddFailure("203.0.113.70", "Security", t.AddSeconds(10 * i), replay: true);

            Assert.True(Events(afterRestart).Count(e => e.Str("kind") == "guess" && e.Str("ip") == "203.0.113.70") == 1,
                "the same failed logons replayed at engine start must not raise a second 'Password guessing' alert");
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Report_only_replay_still_reports_new_guessing_and_unban_forgets_the_marker()
    {
        var root = Folder("w2b-replay-new");
        try
        {
            var cfg = new EdrConfig { Wail2Ban = new() { Block = false, FailCount = 3 } };
            var ctx = Ctx(root);
            ctx.UseConfig(cfg);
            var t = DateTime.Now.AddMinutes(-10);
            var live = new Wail2Ban(ctx);
            for (var i = 0; i < 3; i++) live.AddFailure("203.0.113.71", "Security", t.AddSeconds(i), replay: false);

            var after = Ctx(root);
            after.UseConfig(cfg);
            after.State.Load();
            var w = new Wail2Ban(after);
            w.ReadStrikes();
            for (var i = 0; i < 3; i++) w.AddFailure("203.0.113.71", "Security", t.AddSeconds(i), replay: true);
            for (var i = 0; i < 3; i++) w.AddFailure("203.0.113.71", "Security", t.AddMinutes(2).AddSeconds(i), replay: true);
            Assert.Equal(2, Events(after).Count(e => e.Str("kind") == "guess" && e.Str("ip") == "203.0.113.71"));

            w.Forget("203.0.113.71");
            var third = Ctx(root);
            third.UseConfig(cfg);
            third.State.Load();
            var w3 = new Wail2Ban(third);
            w3.ReadStrikes();
            for (var i = 0; i < 3; i++) w3.AddFailure("203.0.113.71", "Security", t.AddSeconds(i), replay: true);
            Assert.Equal(3, Events(third).Count(e => e.Str("kind") == "guess" && e.Str("ip") == "203.0.113.71"));
        }
        finally { Cleanup(root); }
    }
    [Fact]
    public void A_realtime_allow_round_trips_through_the_engine_and_the_inbox_cannot_add_one()
    {
        var root = Folder("allow-roundtrip");
        try
        {
            var ctx = Ctx(root);
            var cmds = new Commands(ctx, new Wail2Ban(ctx), new Scanner(ctx));
            var op = new JsonObject { ["action"] = "exclude", ["blade"] = "realtime", ["rule"] = "*", ["image"] = @"C:\Tools\Contoso\agent.exe" };

            Assert.False(cmds.Execute((JsonObject)op.DeepClone(), trusted: false));
            Assert.Empty(ctx.Excl["realtime"]);

            Assert.True(cmds.Execute((JsonObject)op.DeepClone(), trusted: true));
            Assert.True(cmds.Execute((JsonObject)op.DeepClone(), trusted: true));
            Assert.Single(ctx.Excl["realtime"]);

            var restarted = Ctx(root);
            restarted.Excl.Load();
            var saved = Assert.Single(restarted.Excl["realtime"]);
            Assert.NotNull(Detection.RealtimeExcluded([], restarted.Excl["realtime"], "Any rule", @"C:\Tools\Contoso\agent.exe", "", "", null, new NoSigners()));
            Assert.Null(Detection.RealtimeExcluded([], restarted.Excl["realtime"], "Any rule", @"C:\Tools\Contoso\other.exe", "", "", null, new NoSigners()));

            var cmds2 = new Commands(restarted, new Wail2Ban(restarted), new Scanner(restarted));
            Assert.True(cmds2.Execute(new JsonObject { ["action"] = "unexclude", ["id"] = saved.Str("id") }, trusted: true));
            var again = Ctx(root);
            again.Excl.Load();
            Assert.Empty(again.Excl["realtime"]);
            Assert.Contains(Events(again), e => e.Str("action") == "unexclude" && e.Str("rubric") == "realtime");
        }
        finally { Cleanup(root); }
    }
}
