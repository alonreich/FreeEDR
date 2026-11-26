namespace Edr.Core;

public enum WingetFix { None, TryAgain, CloseApp, AsAdmin, Reinstall, Restart, Manual }

public sealed record WingetOutcome(bool Ok, bool Permanent, WingetFix Fix, string Why);

public sealed record WingetFailure(string Latest, uint Code, string When)
{
    public WingetOutcome Outcome => WingetResult.Explain(unchecked((int)Code));
}

public static class WingetResult
{
    public static string Hex(int code) => $"0x{unchecked((uint)code):X8}";

    public static WingetOutcome Explain(int exitCode) => unchecked((uint)exitCode) switch
    {
        0 => new(true, false, WingetFix.None, "Updated."),
        0x8A15008E => new(false, true, WingetFix.Manual,
            "The new version comes as a different kind of installer than the one on this PC, so winget cannot update it automatically"),
        0x8A150014 or 0x8A15002B => new(false, true, WingetFix.Manual,
            "winget offers the new version only as a different kind of installer than the one on this PC, so it cannot update it automatically"),
        0x8A150011 => new(false, false, WingetFix.TryAgain, "The downloaded installer did not match its published fingerprint, so winget did not run it"),
        0x80073D28 or 0x80070005 => new(false, true, WingetFix.AsAdmin, "The update needs administrator rights"),
        0x8A150056 => new(false, true, WingetFix.None, "The installer refuses to run as administrator"),
        0x8A150101 or 0x8A150103 or 0x80073D02 => new(false, false, WingetFix.CloseApp, "The app (or a file it uses) is open"),
        0x8A150109 => new(true, false, WingetFix.Restart, "Updated - restart Windows to finish"),
        0x8A15010A => new(false, false, WingetFix.Restart, "Windows must be restarted before this update can install"),
        0x8A15010B => new(true, false, WingetFix.Restart, "The installer is restarting Windows to finish"),
        0x8A15010C => new(false, false, WingetFix.None, "You cancelled the update"),
        0x8A15010D => new(false, true, WingetFix.Reinstall, "Another version of this app is already installed"),
        0x8A150102 => new(false, false, WingetFix.TryAgain, "Another installation was running"),
        0x8A150105 => new(false, false, WingetFix.TryAgain, "The disk is full"),
        0x8A150107 or 0x8A150008 => new(false, false, WingetFix.TryAgain, "The download failed (no network?)"),
        0x8A15010E => new(false, true, WingetFix.Reinstall, "A newer version is already installed than the one offered"),
        0x8A15010F => new(false, true, WingetFix.None, "Blocked by a Windows or organization policy"),
        0x8A150110 => new(false, false, WingetFix.TryAgain, "Something the app needs could not be installed"),
        _ => new(false, false, WingetFix.TryAgain, $"winget stopped with error {Hex(exitCode)}"),
    };

    public static string Advice(WingetFix fix, string name) => fix switch
    {
        WingetFix.AsAdmin => $"Choose \"Update as administrator\" for {name}.",
        WingetFix.Reinstall => $"Uninstall {name}, then choose \"Install the new version\" (right-click, or More actions).",
        WingetFix.Manual => $"Get the new version of {name} from its publisher: choose \"Get it from the publisher\" (right-click, or More actions).",
        WingetFix.CloseApp => $"Close {name} and try again.",
        WingetFix.Restart => "Restart Windows.",
        WingetFix.TryAgain => "Try again later.",
        _ => "",
    };
}

public static class WingetPage
{
    private static readonly string[] Order = ["Homepage", "Package Url", "Publisher Url", "Release Notes Url"];

    public static string Pick(IEnumerable<string> showOutput, string name)
    {
        var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in showOutput)
        {
            var line = raw.Trim();
            var colon = line.IndexOf(": ", StringComparison.Ordinal);
            if (colon <= 0) continue;
            var key = line[..colon].Trim();
            var url = line[(colon + 2)..].Trim();
            if (Array.IndexOf(Order, key) < 0 || found.ContainsKey(key) || Safe(url) is not { } ok) continue;
            found[key] = ok;
        }
        foreach (var key in Order)
            if (found.TryGetValue(key, out var u) && GitHubReleases(u) is { } rel) return rel;
        foreach (var key in Order)
            if (found.TryGetValue(key, out var u)) return u;
        return Search(name);
    }

    public static Dictionary<string, string> Fields(IEnumerable<string> showOutput)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? open = null;
        foreach (var raw in showOutput)
        {
            var line = raw.TrimEnd('\r');
            if (line.Trim().Length == 0) { open = null; continue; }
            if (line.StartsWith("Found ", StringComparison.Ordinal))
            {
                var t = line[6..];
                var b = t.LastIndexOf(" [", StringComparison.Ordinal);
                map.TryAdd("Found", (b > 0 ? t[..b] : t).Trim());
                continue;
            }
            if (open is not null && (line.StartsWith(' ') || line.StartsWith('\t')))
            {
                map[open] = (map[open] + " " + line.Trim()).Trim();
                continue;
            }
            open = null;
            var colon = line.IndexOf(':');
            if (colon <= 0 || line.StartsWith(' ')) continue;
            var key = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            if (key.Contains("http", StringComparison.OrdinalIgnoreCase) || map.ContainsKey(key)) continue;
            map[key] = value;
            if (value.Length == 0) open = key;
        }
        foreach (var k in map.Where(kv => kv.Value.Length == 0).Select(kv => kv.Key).ToList()) map.Remove(k);
        return map;
    }

    public static string Search(string name) =>
        "https://www.bing.com/search?q=" + Uri.EscapeDataString($"{(name.Length > 100 ? name[..100] : name)} official download");

    public static string? Safe(string url)
    {
        if (url.Length is 0 or > 2048 || url.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) return null;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps || u.UserInfo.Length > 0 || u.Host.Length == 0) return null;
        return u.AbsoluteUri;
    }

    public static string? GitHubReleases(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || !Ps.Eq(u.Host, "github.com")) return null;
        var parts = u.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !parts.Take(2).All(p => Ps.Match(p, @"^[A-Za-z0-9._-]{1,100}$"))) return null;
        return $"https://github.com/{parts[0]}/{parts[1]}/releases/latest";
    }
}
