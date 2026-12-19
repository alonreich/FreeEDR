using System.Collections.Concurrent;

namespace Edr.Core;

public static class ProjectFolders
{
    public const int MaxDepth = 8;
    public static readonly TimeSpan CacheFor = TimeSpan.FromMinutes(10);

    private static readonly string[] MarkerDirs = [".git", ".hg", ".svn"];
    private static readonly string[] MarkerFiles = ["package.json", "Cargo.toml", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "CMakeLists.txt", "Directory.Build.props"];
    private static readonly string[] MarkerGlobs = ["*.sln", "*.slnx", "*.csproj", "*.vcxproj", "*.fsproj"];
    private static readonly string[] NeverCalm = [@"\AppData\", @"\Temp\", @"\Downloads\", @"\Users\Public\", @"\ProgramData\", @"\$Recycle.Bin\", @"\Windows\", @"\Program Files"];

    public static readonly HashSet<string> CalmRules = new(StringComparer.OrdinalIgnoreCase)
    {
        "Encoded PowerShell command", "PowerShell download or in-memory execution", "Windows script/LOLBin made a network connection",
        "Startup entry added or changed (Run key)", "Scheduled task created from command line",
        "PowerShell Base64 Encoded FromBase64String Cmdlet", "Script Interpreter Execution From Suspicious Folder", "Potential PowerShell Command Line Obfuscation",
        "Suspicious Encoded PowerShell Command Line", "Suspicious PowerShell Encoded Command Patterns", "PowerShell Base64 Encoded Invoke Keyword",
        "Base64 Encoded PowerShell Command Detected", "Potential WinAPI Calls Via PowerShell Scripts", "Silenttrinity Stager Msbuild Activity",
        "Potential CommandLine Obfuscation Using Unicode Characters From Suspicious Image", "New RUN Key Pointing to Suspicious Folder",
    };

    private static readonly ConcurrentDictionary<string, (bool Hit, DateTime At)> Cache = new(StringComparer.OrdinalIgnoreCase);

    internal static Func<string, bool> HasMarker { get; set; } = dir =>
    {
        try
        {
            if (!Native.LocalPath.IsLocal(dir)) return false;
            if (MarkerDirs.Any(d => Directory.Exists(Path.Combine(dir, d)))) return true;
            if (MarkerFiles.Any(f => File.Exists(Path.Combine(dir, f)))) return true;
            return MarkerGlobs.Any(g => Directory.EnumerateFiles(dir, g).Any());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException) { return false; }
    };

    internal static void ClearCache() => Cache.Clear();

    public static bool MayBeCalm(string path) =>
        path.Length > 3 && Path.IsPathRooted(path) && Ps.Rx(@"^[A-Za-z]:\\").IsMatch(path) && !NeverCalm.Any(n => path.Contains(n, StringComparison.OrdinalIgnoreCase));

    public static string? RootOf(string path)
    {
        if (!MayBeCalm(path)) return null;
        var dir = Path.GetDirectoryName(path);
        for (var i = 0; i < MaxDepth && dir is { Length: > 3 }; i++, dir = Path.GetDirectoryName(dir))
        {
            var now = DateTime.UtcNow;
            if (!Cache.TryGetValue(dir, out var c) || now - c.At > CacheFor)
            {
                c = (HasMarker(dir), now);
                if (Cache.Count > 5000) Cache.Clear();
                Cache[dir] = c;
            }
            if (c.Hit) return dir;
        }
        return null;
    }

    public static bool IsCalmEvent(Rec e, string process, string parent, Func<string, string?>? rootOf = null)
    {
        rootOf ??= RootOf;
        if ((Catalog.Rank(e.S("severity")) ?? 2) >= 4 || Verdicts.KeepsDanger(e)) return false;
        if (!CalmRules.Contains(e.S("rule")) && !CalmRules.Contains(e.S("title"))) return false;
        return new[] { process, parent }.Concat(e.Strings("ancestors").Take(1)).Any(p => p.Length > 0 && rootOf(p) is not null);
    }
}
