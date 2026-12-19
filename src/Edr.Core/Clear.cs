namespace Edr.Core;

public static class Clear
{
    public const string Red = "act", Yellow = "ask", Blue = "update", Grey = "history";
    public const int MaxWords = 12;

    public static string Colour(Row r)
    {
        if (r.Muted || r.Kind is "hist" or "banhist") return Grey;
        if (r.Kind is "cve" or "app") return Verdicts.Danger(r).Level == Verdicts.Act ? Red : Blue;
        if (r.Pinned || (r.Verdict == Verdicts.NeedsYou && (r.LaterBefore || Verdicts.IsSetupFinding(r.Ev)) && Verdicts.Danger(r).Level == Verdicts.Check)) return Yellow;
        if (r.Kind is "event" or "fail" or "defender" && Verdicts.Danger(r).Level == Verdicts.Act) return Red;
        return "";
    }

    public static string HistoryReason(Row r) =>
        !r.Muted ? "" : r.Learned ? "Learned" : r.AutoClosed ? "Closed by itself" : $"You chose {LaterWord}";

    public const string TrustWord = "Trust", BlockWord = "Block", LaterWord = "Later";

    public const string Safe = "Safe", Unsure = "Unsure", Dangerous = "Dangerous";

    public static (string What, string Danger, string Todo) ThreeLines(Row r)
    {
        var e = r.Ev;
        var what = r.Kind switch
        {
            "cve" => $"{r.Entry?.S("package")} has a security flaw.",
            "app" => $"{(r.Entry?.S("name") is { Length: > 0 } n ? n : r.Entry?.S("appId"))} has a newer version.",
            _ => FirstSentence(r.PlainTitle.Length > 0 ? r.PlainTitle : e is not null ? Plain.Title(e) : ""),
        };
        var level = Verdicts.Danger(r).Level;
        var danger = r.Muted ? Safe : r.Pinned ? Unsure : level == Verdicts.Act ? Dangerous : level == Verdicts.Check ? Unsure : Safe;
        var todo = r.Muted ? "Nothing. It is closed."
            : r.Pinned ? "Tell FreeEDR: was this you?"
            : r.Kind == "cve" ? level == Verdicts.Act ? "Press Update now. Criminals already use this flaw." : "Update when you have time."
            : r.Kind == "app" ? "Update when you have time."
            : level == Verdicts.Act ? $"Press {BlockWord}, unless you started this yourself."
            : r.LaterBefore ? $"It came back. Choose {TrustWord}, {BlockWord} or {LaterWord}."
            : level == Verdicts.Check ? $"Have a look. Then choose {TrustWord} or {BlockWord}."
            : "Nothing. This is just so you know.";
        return (what, danger, todo);
    }

    public static string FirstSentence(string text)
    {
        var t = (text ?? "").Trim();
        var m = Ps.Rx(@"[.!?](?=\s)").Match(t);
        return m.Success && m.Index > 0 ? t[..(m.Index + 1)] : t;
    }

    public static bool Pops(Rec e, Row? r, string notifyLevel)
    {
        if (notifyLevel == "all") return true;
        var blade = e.S("blade");
        var rank = Catalog.Rank(e.S("severity")) ?? 0;
        if (blade == "system") return e.S("kind") == "health" && rank >= 3;
        if (r is null) return Ps.Match(e.S("title"), Catalog.ConfirmPattern) || rank >= 4;
        if (r.Pinned) return true;
        return !r.Muted && r.List == 0 && Verdicts.Danger(r).Level == Verdicts.Act;
    }

    public static string WeekLine(int threats, int keptQuiet, int updates) =>
        $"This week: {Count(threats, "threat")}, {Count(keptQuiet, "normal thing")} kept quiet, {Count(updates, "update")} installed.";

    private static string Count(int n, string what) => $"{n} {what}{(n == 1 ? "" : "s")}";

    public static string Simple(TrayAction a) => a.Kind switch
    {
        ActionKind.Allow or ActionKind.TrustApp or ActionKind.ItWasMe => TrustWord,
        ActionKind.Flag => BlockWord,
        ActionKind.MarkReviewed => LaterWord,
        ActionKind.KeepOpen => TrustWord,
        ActionKind.LimitRdp or ActionKind.CloseDoor => BlockWord,
        _ => a.Label,
    };

    public static string? SimpleTip(TrayAction a) => a.Kind switch
    {
        ActionKind.ItWasMe => "It was me. Stop asking about this.",
        ActionKind.Flag => "It was not me, or it is bad. Block it.",
        ActionKind.MarkReviewed => "Hide it now. If it happens again, it comes back in yellow.",
        ActionKind.KeepOpen => "You need it open. Stop warning, until the setup changes.",
        ActionKind.LimitRdp => "Only your own network and VPN can connect. Remote Desktop keeps working there.",
        ActionKind.CloseDoor => "Close the port in Windows Firewall. Nothing outside this PC can connect.",
        ActionKind.Allow or ActionKind.TrustApp => "Normal for this PC. Stop alerting. You can undo it under Trusted.",
        _ => null,
    };

    public static string WelcomeTrustLine(int apps) => apps == 0
        ? "No app needs to be trusted on this PC."
        : $"{apps} {(apps == 1 ? "app you use is" : "apps you use are")} trusted. See {(apps == 1 ? "it" : "them")} under {TrustWord}ed.";

    public const string WelcomePopLine = "A pop-up appears. Choose " + TrustWord + ", " + BlockWord + " or " + LaterWord + ". Not sure? Choose " + LaterWord + ".";

    public static string HeaderLine(bool alive, bool expert, string heartbeat) =>
        !alive ? "Protection off" : expert && heartbeat.Length > 0 ? $"Protection on  ·  last check-in {heartbeat}" : "Protection on";

    public static string ModeWord(IReadOnlyList<string> blocking, int parts = 3) =>
        blocking.Count == 0 ? "Warn only" : blocking.Count >= parts ? "Blocking on" : $"Blocking: {string.Join(", ", blocking)}";

    public static string PartLine(int needsYou) => needsYou > 0 ? $"{needsYou} need{(needsYou == 1 ? "s" : "")} you" : "All clear";

    public static string UpdatesLine(int count, bool urgent) =>
        count == 0 ? "All up to date" : urgent ? "Urgent fix waiting" : $"{Count(count, "update")} waiting";

    public static string Reach(string profiles) =>
        profiles.Contains("Public", StringComparison.OrdinalIgnoreCase) ? "Reachable from any network, also public Wi-Fi" : "Reachable from your home and work networks";

    public static string WeekNumbers(int recorded, int needsYou, int bans, int fails) =>
        $"{recorded} recorded, {needsYou} left for you, {Count(bans, "ban")}, {Count(fails, "failed sign-in")}.";

    public static string LearningLine(DateTime end) =>
        $"First week: FreeEDR learns your PC. Only critical pop-ups until {end.ToString("ddd d MMM", System.Globalization.CultureInfo.InvariantCulture)}.";

    public static string SensorsLine(bool ok) => ok ? "All sensors working" : "A sensor needs attention";

    public static string CheckTitle(int n) => n == 1 ? "1 thing to check" : $"{n} things to check";

    public const string CheckSentence = "Nothing urgent. Have a look when you have time.";

    public const int RepeatAfter = 3;

    public static string? RepeatHint(Row r, bool closedOften)
    {
        var n = r.Group.Count + r.Related.Count;
        if (r.Pinned || (n < RepeatAfter && !closedOften)) return null;
        return n >= RepeatAfter ? $"This came back {n} times. Normal for you? Press {TrustWord}." : $"You chose {LaterWord} often. Normal for you? Press {TrustWord}.";
    }

    public static IEnumerable<string> Sentences(string text) =>
        System.Text.RegularExpressions.Regex.Split(text ?? "", @"(?<=[.!?])\s+").Select(x => x.Trim()).Where(x => x.Length > 0);

    public static int Words(string sentence) => sentence.Split([' ', '\t', '\n'], StringSplitOptions.RemoveEmptyEntries).Length;

    public static IEnumerable<string> TooLong(string text) => Sentences(text).Where(s => Words(s) > MaxWords);
}
