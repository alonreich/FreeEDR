using System.Text;
using System.Text.Json.Nodes;

namespace Edr.Core;

public static class WingetParser
{
    public sealed record App(string Name, string Id, string Version, string Latest);

    public sealed record Result(List<App> Apps, bool TableFound, bool Readable);

    public static List<App> Parse(IEnumerable<string> lines) => Read(lines).Apps;

    public static Result Read(IEnumerable<string> lines)
    {
        var clean = lines.Select(l => l.TrimEnd('\r').Split('\r').Last().TrimEnd()).ToList();
        var apps = new List<App>();
        var sep = clean.FindIndex(l => IsSeparator(l));
        if (sep < 0) return new(apps, false, true);
        var h = sep - 1;
        while (h >= 0 && clean[h].Trim().Length == 0) h--;
        if (h < 0) return new(apps, true, false);
        var cols = Columns(clean[h]);
        if (cols.Count is < 4 or > 5) return new(apps, true, false);
        int cName = cols[0], cId = cols[1], cVer = cols[2], cAv = cols[3], cSrc = cols.Count > 4 ? cols[4] : -1;
        for (var i = sep + 1; i < clean.Count; i++)
        {
            var l = clean[i];
            if (IsSeparator(l)) continue;
            if (l.Trim().Length == 0 || Ps.Rx(@"^\d+\s+\S").IsMatch(l.Trim()) && !l.Contains("  ", StringComparison.Ordinal)) break;
            if (Width(l) <= cAv) continue;
            string Get(int a, int b)
            {
                var from = CharAt(l, a);
                var to = b < 0 ? l.Length : CharAt(l, b);
                return from >= l.Length || to <= from ? "" : l[from..to].Trim();
            }
            var app = new App(Get(cName, cId), Get(cId, cVer), Get(cVer, cAv), Get(cAv, cSrc));
            if (app.Id.Length > 0 && app.Latest.Length > 0 && !app.Id.Contains(' ')) apps.Add(app);
        }
        return new(apps, true, true);
    }

    private static bool IsSeparator(string l) => Ps.Rx(@"^-{10,}$").IsMatch(l.Trim());

    private static List<int> Columns(string header)
    {
        var cols = new List<int>();
        var cell = 0;
        var inWord = false;
        foreach (var r in header.EnumerateRunes())
        {
            var space = Rune.IsWhiteSpace(r);
            if (!space && !inWord) cols.Add(cell);
            inWord = !space;
            cell += CellsOf(r);
        }
        return cols;
    }

    private static int Width(string l) => l.EnumerateRunes().Sum(CellsOf);

    private static int CharAt(string l, int cell)
    {
        var at = 0;
        var i = 0;
        foreach (var r in l.EnumerateRunes())
        {
            if (at >= cell) return i;
            at += CellsOf(r);
            i += r.Utf16SequenceLength;
        }
        return l.Length;
    }

    private static int CellsOf(Rune r)
    {
        var c = r.Value;
        return c is >= 0x1100 and <= 0x115F or >= 0x2E80 and <= 0xA4CF or >= 0xAC00 and <= 0xD7A3 or >= 0xF900 and <= 0xFAFF
            or >= 0xFE30 and <= 0xFE4F or >= 0xFF00 and <= 0xFF60 or >= 0xFFE0 and <= 0xFFE6 or >= 0x1F300 and <= 0x1FAFF or >= 0x20000 and <= 0x3FFFD
            ? 2 : 1;
    }

    public static List<Rec> ToEvents(IEnumerable<App> apps, DateTime when)
    {
        var stamp = when.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        return apps.Select(a => new Rec(new JsonObject
        {
            ["id"] = $"app-{a.Id}", ["time"] = stamp, ["blade"] = "patch", ["kind"] = "app", ["severity"] = "Info",
            ["title"] = $"{a.Name}: {a.Version} -> {a.Latest}", ["process"] = a.Name, ["appId"] = a.Id, ["version"] = a.Version, ["latest"] = a.Latest,
            ["detail"] = $"winget id: {a.Id}",
        })).ToList();
    }
}
