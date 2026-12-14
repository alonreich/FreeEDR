namespace Edr.Core;

public sealed class NoiseBudget
{
    public const int Free = 20;
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);
    public static readonly TimeSpan SummaryEvery = TimeSpan.FromHours(1);
    public const int MaxKeys = 5000;

    private sealed class Slot
    {
        public DateTime Start;
        public int Count;
        public DateTime LastWritten;
        public int Folded;
    }

    private readonly Dictionary<string, Slot> _slots = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _gate = new();

    public static bool Applies(string blade, string severity, string title, string rule) =>
        (Ps.Eq(blade, "realtime") || Ps.Eq(blade, "sigma")) &&
        (Catalog.Rank(severity) ?? 2) < 4 &&
        !Ps.Match(title, Catalog.ConfirmPattern) &&
        !Catalog.NeverAllowedByWildcard.Contains(title) && !Catalog.NeverAllowedByWildcard.Contains(rule);

    public static string KeyOf(string blade, string title, string process, string parent) =>
        $"{blade}|{title}|{process}|{parent}";

    public static string? SigmaActivityKey(string title, SigmaProcess sp, string eventTime)
    {
        if (sp.Image.Length == 0 && sp.CmdLine.Length == 0) return null;
        var when = Ps.ToDate(eventTime) ?? DateTime.Now;
        var week = System.Globalization.ISOWeek.GetYear(when) * 100 + System.Globalization.ISOWeek.GetWeekOfYear(when);
        return $"{title}|{sp.Image}|{sp.Parent}|{Detection.Sha256Of(sp.CmdLine)}|{week}";
    }

    public int? Admit(string key, DateTime now)
    {
        lock (_gate)
        {
            if (!_slots.TryGetValue(key, out var s) || now - s.Start >= Window)
            {
                if (_slots.Count >= MaxKeys) _slots.Clear();
                _slots[key] = new Slot { Start = now, Count = 1, LastWritten = now };
                return 0;
            }
            s.Count++;
            if (s.Count <= Free) { s.LastWritten = now; return 0; }
            if (now - s.LastWritten < SummaryEvery) { s.Folded++; return null; }
            var folded = s.Folded;
            s.Folded = 0;
            s.LastWritten = now;
            return folded;
        }
    }
}
