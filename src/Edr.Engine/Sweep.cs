using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;
using Microsoft.Win32;

namespace Edr.Engine;

internal static class Sweep
{
    internal sealed record Autostart(string Where, string Name, string Command);

    private static readonly Dictionary<string, string> HashCache = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, string?> YaraCache = new(StringComparer.Ordinal);
    public const int MaxYaraPerRun = 40;
    public const long MaxHashBytes = 200L * 1024 * 1024;

    public static readonly (int Port, string Service)[] WatchedPorts = Doors.Watched;

    public static readonly Dictionary<int, string[]> PortPrograms = new()
    {
        [22] = ["sshd.exe"], [23] = ["tlntsvr.exe"], [21] = ["filezilla server.exe", "filezilla-server.exe"],
        [5900] = ["winvnc.exe", "tvnserver.exe", "vncserver.exe", "uvnc_service.exe"], [3306] = ["mysqld.exe", "mariadbd.exe"],
        [1433] = ["sqlservr.exe"], [5432] = ["postgres.exe"],
    };

    public static JsonArray Run(EdrPaths paths, Func<string, string?> signerOf, ISet<string> ioc, string? compiledYara, string yaraExe, TextLog log, CancellationToken ct)
    {
        var found = new JsonArray();
        var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        void Note(string path, string why) { if (LocalPath.IsLocal(path) && File.Exists(path)) files.TryAdd(path, why); }

        foreach (var p in Win32.ProcessSnapshot().Values) Note(p.Path, "running now");
        var autostarts = Autostarts(paths);
        foreach (var a in autostarts)
        {
            ct.ThrowIfCancellationRequested();
            var exe = ExeOf(a.Command);
            if (exe is not null && exe.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) exe = LnkTarget(exe);
            if (exe is not null) Note(exe, $"starts automatically ({a.Where})");
            if (SuspiciousCommand(a.Command) is { } why)
                found.Add((JsonNode)Finding("sweep", "High", "Suspicious auto-start entry", exe ?? "", $"{a.Where}: {a.Name} = {ModelBuilder.Short(a.Command, 600)}\nWhy: {why}",
                    $"auto|{a.Where}|{a.Name}|{a.Command}", a));
            else if (exe is not null && IsBinary(exe) && LocalPath.IsLocal(exe) && File.Exists(exe) && Verdicts.IsUserWritable(exe) && !IsSystemFile(exe) && signerOf(exe) is null)
                found.Add((JsonNode)Finding("sweep", "High", "Unsigned program starts automatically from a user folder", exe,
                    $"{a.Where}: {a.Name} = {ModelBuilder.Short(a.Command, 600)}\nThe program has no valid digital signature and lives in a folder any program can write to.",
                    $"auto-unsigned|{a.Where}|{a.Name}|{exe}|{Win32.FileChangeStamp(exe)}", a));
        }

        var yaraLeft = MaxYaraPerRun;
        foreach (var (path, why) in files)
        {
            ct.ThrowIfCancellationRequested();
            if (IsSystemFile(path)) continue;
            var stamp = Win32.FileChangeStamp(path) ?? "";
            if (Sha256(path, stamp) is { } sha && ioc.Contains(sha))
            {
                found.Add((JsonNode)Finding("sweep", "Critical", "Known malware found on this PC", path, $"This file is on the public list of known malware. It is {why}.\nSHA256 {sha}",
                    $"ioc|{path}|{sha}", null, new JsonObject { ["sha256"] = sha }));
                continue;
            }
            if (yaraLeft <= 0 || compiledYara is null || !File.Exists(yaraExe) || signerOf(path) is not null) continue;
            if (stamp.Length > 0 && YaraCache.TryGetValue(stamp, out var cached)) { if (cached is not null) AddYara(found, path, why, cached, stamp); continue; }
            yaraLeft--;
            var run = Sandbox.RunCapture(yaraExe, ["-C", compiledYara, path], timeoutSeconds: 60, memoryMb: 1024, readAs: Sandbox.OwnerOf(path));
            if (!run.Started) continue;
            var r = Realtime.ParseYaraOutput(run.Exit, run.Output, run.Error);
            if (r.NotScanned is not null) continue;
            if (stamp.Length > 0) { if (YaraCache.Count > 5000) YaraCache.Clear(); YaraCache[stamp] = r.Hit; }
            if (r.Hit is not null) AddYara(found, path, why, r.Hit, stamp);
        }

        foreach (var e in Exposure()) found.Add((JsonNode)e);
        log.Info($"Start-up check: {files.Count} programs, {autostarts.Count} auto-start entries, {MaxYaraPerRun - yaraLeft} YARA scans, {found.Count} findings");
        return found;
    }

    private static void AddYara(JsonArray found, string path, string why, string hit, string stamp) =>
        found.Add((JsonNode)Finding("sweep", "Critical", $"YARA match: {hit}", path, $"The file matched the malware pattern \"{hit}\". It is {why}.", $"yara|{path}|{stamp}|{hit}", null,
            new JsonObject { ["yaraRule"] = hit }));

    private static JsonObject Finding(string blade, string sev, string title, string process, string detail, string key, Autostart? a, JsonObject? extra = null)
    {
        var o = new JsonObject { ["blade"] = blade, ["severity"] = sev, ["title"] = title, ["process"] = process, ["detail"] = detail, ["key"] = key };
        if (a is not null) { o["where"] = a.Where; o["entry"] = a.Name; o["command"] = ModelBuilder.Short(a.Command, 1000); }
        if (extra is not null) foreach (var (k, v) in extra) o[k] = v?.DeepClone();
        return o;
    }

    public static bool IsBinary(string path) => Ps.Match(Path.GetExtension(path), @"^\.(exe|dll|scr|com|cpl|sys)$");

    public static string? LnkTarget(string path)
    {
        if (!LocalPath.IsLocal(path)) return null;
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length > 256 * 1024) return null;
            var bytes = File.ReadAllBytes(path);
            foreach (var text in new[] { System.Text.Encoding.Unicode.GetString(bytes), System.Text.Encoding.Latin1.GetString(bytes) })
            {
                var m = Ps.Rx(@"[A-Za-z]:\\[^\x00-\x1f""<>|*?]{1,250}?\.(exe|bat|cmd|ps1|vbs|js|scr|dll|com)(?![a-z])").Match(text);
                if (m.Success) return m.Value;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return null;
    }

    private static bool IsSystemFile(string path) => path.StartsWith(EdrPaths.SystemRoot + "\\", StringComparison.OrdinalIgnoreCase) &&
                                                     !path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) && !path.Contains(@"\Tasks\", StringComparison.OrdinalIgnoreCase);

    private static string? Sha256(string path, string stamp)
    {
        if (stamp.Length > 0 && HashCache.TryGetValue(stamp, out var h)) return h;
        if (!LocalPath.IsLocal(path)) return null;
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length > MaxHashBytes) return null;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hex = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs));
            if (stamp.Length > 0) { if (HashCache.Count > 20000) HashCache.Clear(); HashCache[stamp] = hex; }
            return hex;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    public static List<Autostart> Autostarts(EdrPaths paths)
    {
        var list = new List<Autostart>();
        void Values(RegistryKey root, string sub, string where)
        {
            try
            {
                using var k = root.OpenSubKey(sub);
                if (k is null) return;
                foreach (var n in k.GetValueNames()) if (k.GetValue(n) is string s && s.Trim().Length > 0) list.Add(new(where, n, s));
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        }
        foreach (var run in new[] { "Run", "RunOnce" })
        {
            Values(Registry.LocalMachine, $@"SOFTWARE\Microsoft\Windows\CurrentVersion\{run}", $@"HKLM\{run}");
            Values(Registry.LocalMachine, $@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\{run}", $@"HKLM\{run} (32-bit)");
            try
            {
                foreach (var sid in Registry.Users.GetSubKeyNames().Where(s => Ps.Rx(@"^S-1-5-21-[\d-]+$").IsMatch(s)))
                    Values(Registry.Users, $@"{sid}\Software\Microsoft\Windows\CurrentVersion\{run}", $@"HKU\{sid}\{run}");
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        }
        try
        {
            using var wl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
            if (wl?.GetValue("Shell") is string shell && !Ps.Eq(shell.Trim(), "explorer.exe")) list.Add(new("Winlogon Shell", "Shell", shell));
            if (wl?.GetValue("Userinit") is string ui && !Ps.Match(ui.Trim().TrimEnd(','), @"^[a-z]:\\windows\\system32\\userinit\.exe$")) list.Add(new("Winlogon Userinit", "Userinit", ui));
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        try
        {
            using var ifeo = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options");
            foreach (var n in ifeo?.GetSubKeyNames() ?? [])
            {
                using var k = ifeo!.OpenSubKey(n);
                if (k?.GetValue("Debugger") is string d && d.Trim().Length > 0) list.Add(new("Debugger hijack (IFEO)", n, d));
            }
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }

        var startups = new List<string> { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)) };
        var pr = EdrPaths.ProfilesRoot;
        try { if (pr.Length > 0 && Directory.Exists(pr)) startups.AddRange(Directory.GetDirectories(pr).Select(d => Path.Combine(d, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"))); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        foreach (var dir in startups.Where(Directory.Exists))
            try { foreach (var f in Directory.EnumerateFiles(dir).Where(f => !Ps.Eq(Path.GetFileName(f), "desktop.ini"))) list.Add(new("Startup folder", Path.GetFileName(f), f)); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }

        try
        {
            using var svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (var n in svc?.GetSubKeyNames() ?? [])
            {
                using var k = svc!.OpenSubKey(n);
                if (k?.GetValue("ImagePath") is not string ip || ip.Trim().Length == 0) continue;
                if (k.GetValue("Start") is int start && start > 2) continue;
                list.Add(new("Service", n, NormalizeServicePath(ip)));
            }
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }

        var tasks = Path.Combine(EdrPaths.System32, "Tasks");
        if (Directory.Exists(tasks))
        {
            try
            {
                foreach (var f in Directory.EnumerateFiles(tasks, "*", SearchOption.AllDirectories).Take(5000))
                {
                    try
                    {
                        var fi = new FileInfo(f);
                        if (fi.Length > 1_000_000) continue;
                        var text = File.ReadAllText(f);
                        foreach (System.Text.RegularExpressions.Match m in Ps.Rx(@"<Exec>\s*<Command>([^<]*)</Command>(?:\s*<Arguments>([^<]*)</Arguments>)?").Matches(text))
                        {
                            var cmd = System.Net.WebUtility.HtmlDecode(m.Groups[1].Value.Trim());
                            var args = System.Net.WebUtility.HtmlDecode(m.Groups[2].Value.Trim());
                            if (cmd.Length > 0) list.Add(new("Scheduled task", Path.GetRelativePath(tasks, f), (cmd.Contains(' ') && !cmd.StartsWith('"') ? $"\"{cmd}\"" : cmd) + (args.Length > 0 ? " " + args : "")));
                        }
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return list;
    }

    public static string NormalizeServicePath(string ip)
    {
        var p = ip.Trim();
        if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p[4..];
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = EdrPaths.SystemRoot + p[11..];
        else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(EdrPaths.SystemRoot, p);
        return p;
    }

    public static string? ExeOf(string command)
    {
        var c = Environment.ExpandEnvironmentVariables(command.Trim());
        if (c.Length == 0) return null;
        string first;
        if (c.StartsWith('"')) { var end = c.IndexOf('"', 1); first = end > 1 ? c[1..end] : c.Trim('"'); }
        else
        {
            var m = Ps.Rx(@"^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|dll|scr|lnk|sys))(\s|,|$)").Match(c);
            first = m.Success ? m.Groups[1].Value : c.Split(' ')[0];
        }
        if (Ps.Match(Path.GetFileName(first), @"^rundll32(\.exe)?$"))
        {
            var rest = c[(c.IndexOf(Path.GetFileName(first), StringComparison.OrdinalIgnoreCase) + Path.GetFileName(first).Length)..].Trim().Trim('"');
            var dll = Ps.Rx(@"^""?([^"",]+\.(dll|ocx|cpl))").Match(rest);
            if (dll.Success) first = dll.Groups[1].Value;
        }
        if (!Path.IsPathRooted(first))
        {
            var sys = Path.Combine(EdrPaths.System32, first.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? first : first + ".exe");
            return File.Exists(sys) ? sys : null;
        }
        return first;
    }

    public static string? SuspiciousCommand(string command)
    {
        var c = command.ToLowerInvariant();
        if (Ps.Rx(@"(powershell|pwsh)(\.exe)?""?\s.*\s-(e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{20,}").IsMatch(c)) return "it runs a hidden (encoded) PowerShell command";
        if (Ps.Rx(@"(powershell|pwsh).*(downloadstring|downloadfile|invoke-webrequest|iwr |iex|invoke-expression|frombase64string)").IsMatch(c)) return "PowerShell downloads or runs code from memory";
        if (Ps.Rx(@"mshta(\.exe)?""?\s+(vbscript|javascript|https?:)").IsMatch(c)) return "mshta runs a script from the web or inline";
        if (Ps.Rx(@"regsvr32.*\s/i:\s*https?:").IsMatch(c) || Ps.Rx(@"rundll32.*javascript:").IsMatch(c)) return "a Windows tool loads code from the internet";
        if (Ps.Rx(@"certutil.*-(urlcache|decode)").IsMatch(c) || Ps.Rx(@"bitsadmin.*/transfer").IsMatch(c)) return "a Windows tool downloads or decodes a file";
        if (Ps.Rx(@"(wscript|cscript)(\.exe)?""?\s+.*\\(temp|appdata\\local\\temp|users\\public|downloads)\\").IsMatch(c)) return "a script runs from a temporary or public folder";
        if (Ps.Rx(@"\\(appdata\\local\\temp|windows\\temp|users\\public)\\[^\\]+\.(exe|dll|scr|bat|cmd|vbs|js|ps1)").IsMatch(c)) return "it starts a program from a temporary or public folder";
        return null;
    }

    internal sealed record FwRule(string Name, bool Active, string Dir, string Action, string[] LPorts, string[] Profiles, string[] Remote, int Protocol,
                                  string App = "", string Service = "", string Package = "");

    public static List<FwRule> FirewallRules()
    {
        var rules = new List<FwRule>();
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
            foreach (var n in k?.GetValueNames() ?? [])
                if (k!.GetValue(n) is string s) rules.Add(ParseRule(s));
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        return rules;
    }

    public static FwRule ParseRule(string s)
    {
        var parts = s.Split('|').Select(p => p.Split('=', 2)).Where(p => p.Length == 2).ToList();
        string One(string key) => parts.FirstOrDefault(p => Ps.Eq(p[0], key))?[1] ?? "";
        string[] All(string key) => parts.Where(p => Ps.Eq(p[0], key)).SelectMany(p => p[1].Split(',')).Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();
        var lports = parts.Where(p => p[0].StartsWith("LPort", StringComparison.OrdinalIgnoreCase)).SelectMany(p => p[1].Split(',')).Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();
        return new FwRule(One("Name"), Ps.Eq(One("Active"), "TRUE"), One("Dir"), One("Action"), lports, All("Profile"),
                          All("RA4").Concat(All("RA6")).ToArray(), int.TryParse(One("Protocol"), out var pr) ? pr : -1, One("App"), One("Svc"),
                          One("PFN").Length > 0 ? One("PFN") : One("AppPkgId"));
    }

    public static bool PortMatches(string[] lports, int port) => lports.Any(p =>
    {
        if (int.TryParse(p, out var v)) return v == port;
        var m = Ps.Rx(@"^(\d+)-(\d+)$").Match(p);
        return m.Success && int.Parse(m.Groups[1].Value) <= port && port <= int.Parse(m.Groups[2].Value);
    });

    public static bool RuleOpensPort(FwRule r, int port)
    {
        if (r.Package.Length > 0) return false;
        if (r.LPorts.Length > 0) return PortMatches(r.LPorts, port);
        if (r.App.Length == 0 && r.Service.Length == 0) return true;
        if (r.App.Length == 0) return false;
        var leaf = Path.GetFileName(Environment.ExpandEnvironmentVariables(r.App));
        return PortPrograms.TryGetValue(port, out var exes) && exes.Any(e => Ps.Eq(e, leaf));
    }

    public static bool OpenToOthers(FwRule r) =>
        r.Remote.Length == 0 || r.Remote.Any(a => !Ps.Rx(@"(?i)^(localsubnet|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80|::1|fc|fd)").IsMatch(a));

    public static List<JsonObject> Exposure() => Exposure(ListeningPorts(), FirewallRules());

    public static List<JsonObject> Exposure(IReadOnlyCollection<int> listening, IEnumerable<FwRule> rules)
    {
        var res = new List<JsonObject>();
        var list = rules.ToList();
        var all = list.Where(r => r.Active && Ps.Eq(r.Dir, "In") && Ps.Eq(r.Action, "Allow") && r.Protocol is 6 or -1).ToList();
        var blocks = list.Where(r => r.Active && Ps.Eq(r.Dir, "In") && Ps.Eq(r.Action, "Block") && r.Protocol is 6 or 256 or -1
                                     && r.App.Length == 0 && r.Service.Length == 0 && r.Package.Length == 0 && (r.Remote.Length == 0 || r.Name.StartsWith(RdpScope.RulePrefix + " ", StringComparison.Ordinal))).ToList();
        string[] ProfilesOf(FwRule r) => r.Profiles.Length == 0 ? ["Domain", "Private", "Public"] : r.Profiles;
        foreach (var (port, service) in WatchedPorts)
        {
            if (!listening.Contains(port)) continue;
            var open = all.Where(r => RuleOpensPort(r, port) && OpenToOthers(r)).ToList();
            if (open.Count == 0) continue;
            var closed = blocks.Where(r => r.LPorts.Length == 0 || PortMatches(r.LPorts, port)).SelectMany(ProfilesOf).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var profiles = open.SelectMany(ProfilesOf).Distinct(StringComparer.OrdinalIgnoreCase).Where(p => !closed.Contains(p)).Order().ToList();
            if (profiles.Count == 0) continue;
            var onPublic = profiles.Any(p => Ps.Eq(p, "Public"));
            var names = open.Select(r => r.Name.StartsWith('@') ? "(Windows built-in rule)" : r.Name).Distinct().Take(4);
            res.Add(new JsonObject
            {
                ["blade"] = "exposure", ["severity"] = onPublic ? "High" : "Medium",
                ["title"] = $"{service} is open to other networks (port {port})",
                ["process"] = "", ["port"] = port, ["service"] = service, ["profiles"] = string.Join(", ", profiles),
                ["detail"] = $"This PC accepts {service} connections on port {port}, and Windows Firewall allows them from any address on these network types: {string.Join(", ", profiles)}." +
                             (onPublic ? " That includes public networks (cafés, hotels) and the internet if your router forwards the port." : "") +
                             $" Firewall rules: {string.Join("; ", names)}.",
                ["key"] = $"exposure|{port}|{string.Join(",", profiles)}",
            });
        }
        return res;
    }

    public static HashSet<int> ListeningPorts()
    {
        var set = new HashSet<int>();
        try
        {
            foreach (var ep in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners())
                if (!IPAddress.IsLoopback(ep.Address)) set.Add(ep.Port);
        }
        catch (NetworkInformationException) { }
        return set;
    }
}
