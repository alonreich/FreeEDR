namespace Edr.Core;

public static class Clear
{
    public const string Red = "act", Yellow = "ask", Blue = "update", Grey = "history";
    public const int MaxWords = 12;

    public static string Colour(Row r)
    {
        if (r.Muted || r.Kind is "hist" or "banhist") return Grey;
        if (r.Kind is "cve" or "app") return Verdicts.Danger(r).Level == Verdicts.Act ? Red : Blue;
        if (r.Pinned) return Yellow;
        if (r.Kind is "event" or "fail" or "defender" && Verdicts.Danger(r).Level == Verdicts.Act) return Red;
        return "";
    }

    public static string HistoryReason(Row r) =>
        !r.Muted ? "" : r.Learned ? "Learned" : r.AutoClosed ? "Closed by itself" : "You ignored";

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
            : level == Verdicts.Act ? "Press Block it, unless you started this yourself."
            : level == Verdicts.Check ? "Have a look. Then choose It's fine or Block it."
            : "Nothing. This is just so you know.";
        return (what, danger, todo);
    }

    public static string FirstSentence(string text)
    {
        var t = (text ?? "").Trim();
        var cut = t.IndexOfAny(['.', '!', '?']);
        return cut > 0 && cut < t.Length - 1 ? t[..(cut + 1)] : t;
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

    public static string Simple(TrayAction a, IReadOnlyList<TrayAction> main) => main.Any(m => m.Kind == ActionKind.ItWasMe) ? a.Label : a.Kind switch
    {
        ActionKind.Allow or ActionKind.TrustApp => "It's fine",
        ActionKind.Flag => "Block it",
        ActionKind.MarkReviewed => "Ask me later",
        _ => a.Label,
    };

    public const int RepeatAfter = 3;

    public static string? RepeatHint(Row r, bool closedOften)
    {
        var n = r.Group.Count + r.Related.Count;
        if (r.Pinned || (n < RepeatAfter && !closedOften)) return null;
        return n >= RepeatAfter ? $"This came back {n} times. Normal for you? Press It's fine." : "You closed this often. Normal for you? Press It's fine.";
    }

    public static IEnumerable<string> Sentences(string text) =>
        System.Text.RegularExpressions.Regex.Split(text ?? "", @"(?<=[.!?])\s+").Select(x => x.Trim()).Where(x => x.Length > 0);

    public static int Words(string sentence) => sentence.Split([' ', '\t', '\n'], StringSplitOptions.RemoveEmptyEntries).Length;

    public static IEnumerable<string> TooLong(string text) => Sentences(text).Where(s => Words(s) > MaxWords);
}
