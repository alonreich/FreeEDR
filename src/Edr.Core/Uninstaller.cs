using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Edr.Core;

public enum UninstallWhere { Program, StoreApp, WindowsFeature, OptionalFeature, InstalledApps, Pip }

public sealed record ArpEntry(string Key, string DisplayName, string DisplayVersion, string UninstallString, bool PerUser, bool NoRemove, bool WindowsInstaller,
                              string Publisher = "", string InstallLocation = "", string DisplayIcon = "");

public sealed record MsixEntry(string FullName, string DisplayName)
{
    public string Name => FullName.Split('_')[0];

    public string FamilyName => FullName.Split('_') is { Length: >= 5 } p ? $"{p[0]}_{p[^1]}" : FullName;
}

public sealed record UninstallPlan(UninstallWhere Where, string Name, string File, string Arguments, string Place, string Note = "")
{
    public string Display => Arguments.Length > 0 ? $"{(File.Contains(' ') ? $"\"{File}\"" : File)} {Arguments}" : File;
}

public static partial class Uninstaller
{
    public const string InstalledAppsUri = "ms-settings:appsfeatures";
    public const string OptionalFeaturesUri = "ms-settings:optionalfeatures";

    private static readonly string[] WindowsFeatures =
    [
        "Windows PowerShell 2.0", "Internet Explorer 11", "Windows Subsystem for Linux", "Hyper-V", "Windows Sandbox", "Virtual Machine Platform",
        ".NET Framework 3.5", "Telnet Client", "TFTP Client", "SMB 1.0/CIFS File Sharing Support", "Internet Information Services", "Work Folders Client",
        "Microsoft Print to PDF", "Microsoft XPS Document Writer", "Windows Projected File System", "Media Features", "Windows Hypervisor Platform",
    ];

    private static readonly string[] OptionalFeatures =
    [
        "OpenSSH Client", "OpenSSH Server", "WordPad", "Windows Media Player Legacy", "Internet Explorer mode", "Steps Recorder", "Math Recognizer",
        "Windows Hello Face", "Print Management", "Windows Fax and Scan", "Wireless Display", "Windows PowerShell ISE", "Notepad (system)", "Paint (system)",
        "XPS Viewer", "Quick Assist", "WMIC", "VBSCRIPT",
    ];

    private static readonly string[] PipProtected = ["pip", "setuptools", "wheel"];

    public static string? PipBlocked(string package) =>
        PipProtected.Any(p => Ps.Eq(p, package.Trim())) ? "Python needs it" : Ps.Rx(@"^[A-Za-z0-9_\-.]{1,100}$").IsMatch(package.Trim()) ? null : "unusual name";

    public static UninstallPlan? ForPip(Rec cve)
    {
        var pkg = cve.S("package").Trim();
        if (PipBlocked(pkg) is not null) return null;
        var py = ActionBuilder.SafePython(cve.T("python") ? cve.S("python") : "py");
        var (file, pre) = ActionBuilder.PythonLauncher(py);
        return new(UninstallWhere.Pip, pkg, file, string.Join(' ', pre.Append($"-m pip uninstall {pkg}")), $"Python package manager (pip) of {(py == "py" ? "the default Python" : py)}",
                   "A console window opens; pip lists the files it removes and asks Proceed (Y/n) before it removes anything.");
    }

    public static string Normalize(string s) => Ps.Rx(@"\s+").Replace(s.Replace(' ', ' '), " ").Trim().TrimEnd('…').TrimEnd('.').Trim();

    public static bool NameMatches(string listed, string installed)
    {
        if (listed.Length == 0 || installed.Length == 0) return false;
        var a = Normalize(listed);
        var b = Normalize(installed);
        if (Ps.Eq(a, b)) return true;
        var truncated = listed.TrimEnd().EndsWith('…') || listed.TrimEnd().EndsWith("...", StringComparison.Ordinal);
        return truncated && a.Length >= 8 && b.StartsWith(a, StringComparison.OrdinalIgnoreCase);
    }

    public static UninstallPlan Resolve(string name, string appId, string version, IReadOnlyList<ArpEntry> arp, Func<IReadOnlyList<MsixEntry>> msix, Func<string, bool> fileExists)
    {
        name = name.Trim();
        var hits = arp.Where(e => NameMatches(name, e.DisplayName)).ToList();
        var best = hits.OrderByDescending(e => version.Length > 0 && Ps.Eq(e.DisplayVersion, version))
                       .ThenByDescending(e => e.UninstallString.Length > 0 && !e.NoRemove)
                       .ThenBy(e => e.PerUser).FirstOrDefault();
        if (best is not null)
        {
            if (!best.NoRemove && ProgramCommand(best, fileExists) is { } cmd)
                return new(UninstallWhere.Program, best.DisplayName, cmd.File, cmd.Args,
                           best.PerUser ? "Its own uninstaller (installed for your account only)" : "Its own uninstaller (Programs and Features)",
                           "The uninstaller may ask for administrator approval and asks its own questions; nothing is removed before you confirm there.");
            return new(UninstallWhere.InstalledApps, best.DisplayName, InstalledAppsUri, "", "Settings > Apps > Installed apps",
                       best.NoRemove ? $"Its publisher does not allow removing \"{best.DisplayName}\" from Programs and Features; use Installed apps or the app's own setup."
                                     : $"Its uninstaller could not be found. Search for \"{best.DisplayName}\" in Installed apps and select Uninstall.");
        }

        var store = msix();
        var pkg = store.FirstOrDefault(p => appId.Length > 0 && Ps.Eq(p.Name, appId)) ?? store.FirstOrDefault(p => NameMatches(name, p.DisplayName));
        if (pkg is not null)
            return new(UninstallWhere.StoreApp, pkg.DisplayName.Length > 0 ? pkg.DisplayName : name, $"ms-settings:appsfeatures-app?{pkg.FamilyName}", "",
                       "Settings > Apps > Installed apps (Microsoft Store / MSIX app)", $"Its own page in Settings opens: select Uninstall there. If the page does not open, search for \"{name}\" in Installed apps.");

        if (WindowsFeatures.FirstOrDefault(f => NameMatches(name, f) || NameMatches(f, name)) is { } wf)
            return new(UninstallWhere.WindowsFeature, wf, Path.Combine(EdrPaths.System32, "OptionalFeatures.exe"), "", "Turn Windows features on or off",
                       $"Clear the box in front of \"{wf}\" and select OK.");
        if (OptionalFeatures.FirstOrDefault(f => NameMatches(name, f) || NameMatches(f, name)) is { } of)
            return new(UninstallWhere.OptionalFeature, of, OptionalFeaturesUri, "", "Settings > System > Optional features",
                       $"Find \"{of}\" under Added features, open it and select Remove.");

        return new(UninstallWhere.InstalledApps, name, InstalledAppsUri, "", "Settings > Apps > Installed apps",
                   $"FreeEDR could not find where \"{name}\" is registered. Search for it in Installed apps and select Uninstall.");
    }

    private static readonly Regex MsiCommand = new(@"^""?(?:[a-z]:\\[^""]*\\)?msiexec(?:\.exe)?""?\s+/[ix]\s*(\{[0-9a-f\-]{36}\})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex Guid = new(@"^\{[0-9a-f\-]{36}\}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static (string File, string Args)? ProgramCommand(ArpEntry e, Func<string, bool> fileExists)
    {
        var msiexec = Path.Combine(EdrPaths.System32, "msiexec.exe");
        var cmd = Environment.ExpandEnvironmentVariables(e.UninstallString.Trim());
        if (MsiCommand.Match(cmd) is { Success: true } m) return (msiexec, $"/x {m.Groups[1].Value.ToUpperInvariant()}");
        if (cmd.Length == 0) return e.WindowsInstaller && Guid.IsMatch(e.Key) ? (msiexec, $"/x {e.Key.ToUpperInvariant()}") : null;
        if (Ps.Rx(@"[\x00-\x1f]").IsMatch(cmd)) return null;
        if (SplitCommand(cmd, fileExists) is not { } parts) return null;
        return Path.IsPathRooted(parts.File) && fileExists(parts.File) ? parts : null;
    }

    public static (string File, string Args)? SplitCommand(string cmd, Func<string, bool> fileExists)
    {
        cmd = cmd.Trim();
        if (cmd.StartsWith('"'))
        {
            var end = cmd.IndexOf('"', 1);
            return end < 2 ? null : (cmd[1..end], cmd[(end + 1)..].Trim());
        }
        for (var i = cmd.IndexOf(' '); i > 0; i = cmd.IndexOf(' ', i + 1))
        {
            var head = cmd[..i];
            if (head.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && fileExists(head)) return (head, cmd[(i + 1)..].Trim());
        }
        if (fileExists(cmd)) return (cmd, "");
        var sp = cmd.IndexOf(' ');
        return sp < 0 ? (cmd, "") : (cmd[..sp], cmd[(sp + 1)..].Trim());
    }

    public static List<ArpEntry> ReadArp()
    {
        var list = new List<ArpEntry>();
        const string path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        foreach (var (hive, view, perUser) in new[] { (RegistryHive.LocalMachine, RegistryView.Registry64, false), (RegistryHive.LocalMachine, RegistryView.Registry32, false),
                                                      (RegistryHive.CurrentUser, RegistryView.Registry64, true), (RegistryHive.CurrentUser, RegistryView.Registry32, true) })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var k = root.OpenSubKey(path);
                if (k is null) continue;
                foreach (var name in k.GetSubKeyNames())
                {
                    try
                    {
                        using var s = k.OpenSubKey(name);
                        if (s?.GetValue("DisplayName") is not string dn || dn.Trim().Length == 0) continue;
                        if (s.GetValue("ParentKeyName") is string { Length: > 0 }) continue;
                        list.Add(new(name, dn.Trim(), s.GetValue("DisplayVersion") as string ?? "", s.GetValue("UninstallString") as string ?? "",
                                     perUser, s.GetValue("NoRemove") is int nr && nr != 0, s.GetValue("WindowsInstaller") is int wi && wi != 0,
                                     (s.GetValue("Publisher") as string ?? "").Trim(), (s.GetValue("InstallLocation") as string ?? "").Trim().Trim('"'), (s.GetValue("DisplayIcon") as string ?? "").Trim()));
                    }
                    catch (Exception x) when (x is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
                }
            }
            catch (Exception x) when (x is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        }
        return list.DistinctBy(e => (e.Key, e.PerUser, e.DisplayName)).ToList();
    }

    public static ArpEntry? FindArp(string name, string version, IReadOnlyList<ArpEntry> arp)
    {
        var n = Normalize(name);
        if (n.Length == 0) return null;
        var hits = arp.Where(e => Ps.Eq(Normalize(e.DisplayName), n) || (name.EndsWith('…') && Normalize(e.DisplayName).StartsWith(n, StringComparison.OrdinalIgnoreCase))).ToList();
        if (hits.Count == 0) hits = arp.Where(e => Normalize(e.DisplayName).StartsWith(n, StringComparison.OrdinalIgnoreCase) || n.StartsWith(Normalize(e.DisplayName), StringComparison.OrdinalIgnoreCase)).ToList();
        return hits.FirstOrDefault(e => Ps.Eq(e.DisplayVersion, version)) ?? hits.FirstOrDefault();
    }

    public static string? FolderOf(ArpEntry e, Func<string, bool> dirExists)
    {
        if (e.InstallLocation.Length > 0 && dirExists(e.InstallLocation)) return e.InstallLocation;
        foreach (var raw in new[] { e.DisplayIcon, e.UninstallString })
        {
            var t = raw.Trim();
            if (t.Length == 0) continue;
            var path = t.StartsWith('"') ? t[1..].Split('"')[0] : t.Split(',')[0];
            var i = path.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (i > 0) path = path[..(i + 4)];
            if (!Path.IsPathRooted(path) || Ps.Match(path, @"\\(msiexec|rundll32)\.exe$")) continue;
            if (Path.GetDirectoryName(path) is { } d && dirExists(d)) return d;
        }
        var name = e.DisplayName.Trim();
        if (name.Length < 3 || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return null;
        foreach (var root in new[] { EdrPaths.ProgramFiles, EdrPaths.ProgramFilesX86 }.Where(r => r.Length > 0))
        {
            if (dirExists(Path.Combine(root, name))) return Path.Combine(root, name);
            try
            {
                foreach (var sub in Directory.EnumerateDirectories(root).Take(400))
                    if (dirExists(Path.Combine(sub, name))) return Path.Combine(sub, name);
            }
            catch (Exception x) when (x is IOException or UnauthorizedAccessException) { }
        }
        return null;
    }

    public static List<MsixEntry> ReadMsix()
    {
        var list = new List<MsixEntry>();
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
            if (k is null) return list;
            foreach (var full in k.GetSubKeyNames())
            {
                try
                {
                    using var s = k.OpenSubKey(full);
                    var dn = s?.GetValue("DisplayName") as string ?? "";
                    list.Add(new(full, ResolveIndirect(full, dn)));
                }
                catch (Exception x) when (x is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
            }
        }
        catch (Exception x) when (x is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        return list;
    }

    public static string IndirectSource(string fullName, string value)
    {
        if (!value.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase)) return value;
        var name = fullName.Split('_')[0];
        var rest = value["ms-resource:".Length..];
        var uri = rest.StartsWith("//", StringComparison.Ordinal) ? "ms-resource:" + rest
                : rest.StartsWith('/') ? $"ms-resource://{name}{rest}"
                : rest.Contains('/') ? $"ms-resource://{name}/{rest}"
                : $"ms-resource://{name}/resources/{rest}";
        return $"@{{{fullName}?{uri}}}";
    }

    private static unsafe string ResolveIndirect(string fullName, string value)
    {
        if (!value.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase)) return value;
        var buf = stackalloc char[512];
        return SHLoadIndirectString(IndirectSource(fullName, value), buf, 512, 0) == 0 ? new string(buf) : "";
    }

    [LibraryImport("shlwapi.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static unsafe partial int SHLoadIndirectString(string source, char* outBuf, uint cchOutBuf, nint reserved);
}
