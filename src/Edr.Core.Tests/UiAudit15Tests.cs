using System.Text.Json.Nodes;
using Xunit;

namespace Edr.Core.Tests;

public class UiAudit15Tests
{
    private static string Src(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return File.ReadAllText(Path.Combine(d!.FullName, rel));
    }

    private static string Root()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return d!.FullName;
    }

    private const string Key = "exposure|3389|Domain,Private,Public";

    private static Rec Port(string id = "p1", string key = Key, string sev = "High") => new(new JsonObject
    {
        ["id"] = id, ["blade"] = "exposure", ["severity"] = sev, ["title"] = "Remote Desktop is open to other networks (port 3389)",
        ["process"] = "", ["port"] = 3389, ["service"] = "Remote Desktop", ["profiles"] = "Domain, Private, Public", ["key"] = key,
    });

    private static Row RowOf(Rec e) => new()
    {
        Kind = "event", Sec = "wail2ban", Cols = [], Ev = e, Group = [e], Verdict = Verdicts.Of(e, 1, false, _ => null).Verdict,
    };

    [Fact]
    public void An_open_port_is_a_yellow_check_not_a_red_threat()
    {
        var r = RowOf(Port());
        Assert.Equal(Verdicts.NeedsYou, r.Verdict);
        Assert.Equal(Verdicts.Check, Verdicts.Danger(r).Level);
        Assert.Equal(Clear.Yellow, Clear.Colour(r));
        Assert.False(Clear.Pops(r.Ev!, r, "important"));
        var dump = new Rec(new JsonObject { ["id"] = "d1", ["blade"] = "realtime", ["rule"] = "LSASS memory dump", ["title"] = "LSASS memory dump", ["severity"] = "Critical", ["process"] = @"C:\x\a.exe" });
        var attack = new Row { Kind = "event", Sec = "edr", Cols = [], Ev = dump, Group = [dump], Verdict = Verdicts.Of(dump, 1, false, _ => null).Verdict };
        Assert.Equal(Verdicts.Act, Verdicts.Danger(attack).Level);
        Assert.Equal(Clear.Red, Clear.Colour(attack));
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("if (check > 0) return (Verdicts.Check, Clear.CheckTitle(check), Clear.CheckSentence);", home);
        Assert.Equal("1 thing to check", Clear.CheckTitle(1));
        Assert.Contains("Count(r => Clear.Colour(r) == Clear.Red)", home);
    }

    [Fact]
    public void An_open_port_offers_trust_block_later_in_neutral_colours()
    {
        var acts = ActionBuilder.For([RowOf(Port())], _ => null, _ => null, _ => false, _ => true, _ => false);
        var (main, more) = ActionBuilder.MainChoices(acts);
        Assert.Equal(["Trust", "Block", "Later"], main.Select(Clear.Simple));
        Assert.Equal([ActionKind.KeepOpen, ActionKind.LimitRdp, ActionKind.MarkReviewed], main.Select(a => a.Kind));
        Assert.Contains(more, a => a.Kind == ActionKind.CloseDoor);
        Assert.DoesNotContain(main, a => a.Style == "ok");
        Assert.All(main, a => Assert.NotNull(Clear.SimpleTip(a)));
        Assert.Contains("case ActionKind.KeepOpen:", Src(@"src\Edr.Tray\Controller.cs"));
    }

    [Fact]
    public void Keeping_a_port_open_holds_until_the_setup_changes()
    {
        var x = new EdrInputs();
        x.Reviewed.Add(ModelBuilder.KeepPrefix + Key);
        var mb = new ModelBuilder(x, NoSigners.Instance);
        Assert.True(mb.IsReviewed(Port("again")));
        Assert.False(mb.IsReviewed(Port("wider", "exposure|3389|Domain,Private,Public,Other")));
        Assert.False(mb.IsReviewed(new Rec(new JsonObject { ["id"] = "z", ["blade"] = "realtime", ["key"] = Key })));
    }

    [Fact]
    public void The_week_counts_only_what_needs_you()
    {
        var c = Src(@"src\Edr.Tray\Controller.cs");
        Assert.Contains("foreach (var r in s.Rows[0].Where(r => r.NeedsYou))", c);
        var home = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("Stat(needs.Count.ToString(), $\"left for you, of {sum.Alerts} recorded\"", home);
        Assert.Contains("Clear.WeekNumbers(sum.Alerts, needs.Count, sum.Bans, sum.SignInFailures)", home);
        Assert.Equal("14 recorded, 1 left for you, 0 bans, 0 failed sign-ins.", Clear.WeekNumbers(14, 1, 0, 0));
        var events = new[]
        {
            Port("a"),
            new Rec(new JsonObject { ["id"] = "old1", ["blade"] = "sigma", ["severity"] = "Info", ["time"] = DateTime.Now.ToString("s") }),
        };
        foreach (var e in events) e.Obj["time"] = DateTime.Now.AddHours(-1).ToString("s");
        var sum = PeriodSummary.Compute(events, DateTime.Now.AddDays(-7), DateTime.Now, e => e.S("id") == "a");
        Assert.Equal(1, sum.Open);
        Assert.Equal(2, sum.Alerts);
    }

    [Fact]
    public void A_scan_that_only_hit_the_old_log_limit_counts_as_ok()
    {
        var s = Src(@"src\Edr.Engine\Scanner.cs");
        Assert.Contains("step(\"Sigma event-log scan\", true, total > maxRows", s);
        var ok = new Rec(new JsonObject { ["blade"] = "system", ["kind"] = "scan", ["ok"] = true, ["time"] = DateTime.Now.AddHours(-1).ToString("s") });
        var bad = new Rec(new JsonObject { ["blade"] = "system", ["kind"] = "scan", ["ok"] = false, ["time"] = DateTime.Now.AddHours(-2).ToString("s") });
        var sum = PeriodSummary.Compute([ok, bad], DateTime.Now.AddDays(-7), DateTime.Now);
        Assert.Equal((1, 1), (sum.ScansOk, sum.ScansFailed));
    }

    [Fact]
    public void Part_status_lines_are_short_and_wrap()
    {
        foreach (var s in new[] { Clear.PartLine(0), Clear.PartLine(1), Clear.PartLine(12), Clear.UpdatesLine(0, false), Clear.UpdatesLine(9, false), Clear.UpdatesLine(1, true), "Not running" })
            Assert.True(s.Split(' ').Length <= 4, s);
        Assert.Equal("1 needs you", Clear.PartLine(1));
        Assert.Equal("9 updates waiting", Clear.UpdatesLine(9, false));
        var main = Src(@"src\Edr.Tray\MainWindow.axaml.cs");
        Assert.DoesNotContain("for your information)\")", main);
        Assert.DoesNotContain("Python packages: {", main);
        Assert.Contains("Ui.DotLine(color, Ui.T(status, \"\", 11.5, color))", Src(@"src\Edr.Tray\Views\HomePage.cs"));
    }

    [Fact]
    public void Simple_home_has_no_pause_buttons_and_no_repeated_blocks()
    {
        var h = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("action.IsVisible = _c.Prefs.Expert || st == \"paused\";", h);
        Assert.Contains("if (expert && _c.State.Model is { } mm && Updates(mm) is { } upd) body.Children.Add(upd);", h);
        var more = h[h.IndexOf("private Control More()", StringComparison.Ordinal)..];
        more = more[..more.IndexOf("private Control SensorTile()", StringComparison.Ordinal)];
        var expertBlock = more.IndexOf("if (expert)", StringComparison.Ordinal);
        Assert.True(expertBlock > 0 && more.IndexOf("Weekly(_c.State.Model)", StringComparison.Ordinal) > expertBlock);
        Assert.True(more.IndexOf("Pause all detection", StringComparison.Ordinal) > expertBlock);
    }

    [Fact]
    public void Home_and_open_port_alerts_use_plain_words()
    {
        Assert.Equal("Reachable from any network, also public Wi-Fi", Clear.Reach("Domain, Private, Public"));
        Assert.Equal("Reachable from your home and work networks", Clear.Reach("Domain, Private"));
        Assert.Equal(Verdicts.SetupWhy, Verdicts.Of(Port(), 1, false, _ => null).Why);
        Assert.Equal("All sensors working", Clear.SensorsLine(true));
        var ui = Src(@"src\Edr.Tray\Views\Ui.cs");
        Assert.Contains("s = $\"Port {e.S(\"port\")}  ·  {Clear.Reach(e.S(\"profiles\"))}\";", ui);
        Assert.DoesNotContain("{e.S(\"profiles\")} networks", ui);
        var h = Src(@"src\Edr.Tray\Views\HomePage.cs");
        Assert.Contains("if (!_c.Prefs.Expert)\r\n            return Ui.Card(Ui.DotLine(color, simpleLine), \"tile\");".Replace("\r\n", h.Contains("\r\n") ? "\r\n" : "\n"), h);
    }

    [Fact]
    public void The_hero_says_only_what_to_do_and_the_week_names_the_learning_end()
    {
        var h = Src(@"src\Edr.Tray\Views\HomePage.cs");
        var hero = h[h.IndexOf("private Control Hero(", StringComparison.Ordinal)..];
        hero = hero[..hero.IndexOf("private static Control Banner(", StringComparison.Ordinal)];
        Assert.DoesNotContain("Learning week", hero);
        Assert.Contains("Clear.LearningLine(inst.AddDays(7))", h);
        Assert.Equal("First week: FreeEDR learns your PC. Only critical pop-ups until Sat 26 Dec.", Clear.LearningLine(new DateTime(2026, 12, 26)));
    }

    [Fact]
    public void The_first_sentence_keeps_addresses_and_file_names_whole()
    {
        Assert.Equal("Someone signed in from the internet (203.0.113.77)", Clear.FirstSentence("Someone signed in from the internet (203.0.113.77)"));
        Assert.Equal("powershell.exe ran a script.", Clear.FirstSentence("powershell.exe ran a script. It came from Word."));
        Assert.Equal("Done!", Clear.FirstSentence("Done! More text"));
        Assert.Equal("One line", Clear.FirstSentence("One line"));
    }

    [Fact]
    public void No_view_cuts_text_off_and_the_layout_check_runs_in_the_test_suite()
    {
        foreach (var f in Directory.GetFiles(Path.Combine(Root(), @"src\Edr.Tray"), "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains(@"\obj\") && !f.Contains(@"\bin\")))
        {
            var t = File.ReadAllText(f);
            Assert.False(t.Contains("TextTrimming = TextTrimming.") || t.Contains(".TextTrimming = "), $"{Path.GetFileName(f)} cuts text off");
        }
        var app = Src(@"src\Edr.Tray\App.axaml.cs");
        Assert.Contains("File.WriteAllLines(Path.Combine(dir, LayoutAudit.FileName), _layoutProblems.Distinct());", app);
        Assert.Contains("await AuditPages(name, _window.MinWidth, _window.MinHeight);", app);
        var unit = Src(@"tests\02-Unit.Tests.ps1");
        Assert.Contains("UI: no text sticks out of its frame or is cut off", unit);
        Assert.Contains("layout-problems.txt", unit);
    }
}
