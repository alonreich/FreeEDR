namespace Edr.Core;

public sealed record ItemLocation(string Program, string Folder, IReadOnlyList<int> Pids)
{
    public string Text
    {
        get
        {
            var where = Program.Length > 0 ? Program : Folder;
            if (where.Length == 0) return "";
            return Pids.Count == 0 ? where : $"{where}   ·   running now: PID {string.Join(", ", Pids.Take(6))}{(Pids.Count > 6 ? ", ..." : "")}";
        }
    }

    private static readonly string[] NotTheApp = ["unins", "uninstall", "setup", "update", "updater", "crashpad", "crashreport", "helper", "elevate", "installer", "vc_redist", "notification"];

    public static bool LooksLikeHelper(string exe)
    {
        var n = Path.GetFileNameWithoutExtension(exe).ToLowerInvariant();
        return NotTheApp.Any(n.Contains);
    }

    private static string Letters(string s) => new(s.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());

    public static string? MainProgram(ArpEntry e, string? folder, Func<string, bool> fileExists, Func<string, IEnumerable<(string Path, long Size)>> exesIn)
    {
        var icon = e.DisplayIcon.Trim();
        if (icon.Length > 0)
        {
            var path = icon.StartsWith('"') ? icon[1..].Split('"')[0] : icon.Split(',')[0].Trim();
            if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && Path.IsPathRooted(path) && !LooksLikeHelper(path) && fileExists(path)) return path;
        }
        if (folder is null || folder.Length == 0) return null;
        var exes = exesIn(folder).Where(x => !LooksLikeHelper(x.Path)).ToList();
        if (exes.Count == 0) return null;
        var name = Letters(e.DisplayName);
        var firstWord = Letters(e.DisplayName.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "");
        string N((string Path, long Size) x) => Letters(Path.GetFileNameWithoutExtension(x.Path));
        Func<string, bool>[] tiers =
        [
            n => n == name || n == firstWord,
            n => name.StartsWith(n, StringComparison.Ordinal),
            n => firstWord.Length > 1 && n.StartsWith(firstWord, StringComparison.Ordinal),
        ];
        foreach (var tier in tiers)
            if (exes.Where(x => N(x).Length > 1 && tier(N(x))).OrderByDescending(x => x.Size).FirstOrDefault() is { Path: not null } hit) return hit.Path;
        return exes.OrderByDescending(x => x.Size).First().Path;
    }

    public static string? PythonOf(Rec cve)
    {
        var p = cve.S("python");
        if (p.Length > 0 && Path.IsPathRooted(p)) return p;
        var m = Ps.Rx(@"^(.*?)\\Lib\\site-packages\\").Match(cve.S("path").Replace('/', '\\'));
        return m.Success ? Path.Combine(m.Groups[1].Value, "python.exe") : null;
    }

    public static List<int> PidsOf(string program, IEnumerable<(int Pid, string Path)> processes) =>
        program.Length == 0 ? [] : processes.Where(p => Ps.Eq(p.Path, program)).Select(p => p.Pid).Order().ToList();
}
