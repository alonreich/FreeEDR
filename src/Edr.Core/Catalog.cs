namespace Edr.Core;

public sealed record SectionInfo(string Key, string Name, string[] Subs, string Block, string Allow, bool Security);

public static class Catalog
{
    public const string UntilResumed = "9999-12-31T00:00:00";

    public static readonly SectionInfo[] Sections =
    [
        new("malware", "Malware", ["Open", "Flagged", "Trusted"], "Flag as threat", "Trust", true),
        new("edr", "Running programs", ["Open", "Flagged", "Trusted"], "Flag as threat", "Trust", true),
        new("sigma", "Windows log check", ["Open", "Flagged", "Trusted"], "Flag as threat", "Trust this rule", true),
        new("cve", "CVE", ["Open", "Updated", "Hidden"], "Update now", "Hide", true),
        new("apps", "App Updates", ["Open", "Updated", "Hidden"], "Update now", "Hide", false),
        new("wail2ban", "Network & sign-ins", ["Open", "Banned", "Trusted"], "Ban IP", "Trust IP", true),
    ];

    public static SectionInfo Section(string key) => Sections.First(s => s.Key == key);

    public static readonly Dictionary<string, string> BladeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["edr"] = "EDR (real-time, YARA, IOC, Sigma, CVE)",
        ["malware"] = "Anti-Malware (IOC & YARA)",
        ["realtime"] = "Real-time (Sysmon)",
        ["ioc"] = "Malware hash (IOC)",
        ["yara"] = "YARA file scan",
        ["sigma"] = "Event-log scan (Sigma)",
        ["defender"] = "Microsoft Defender",
        ["wail2ban"] = "Network & sign-ins (sign-ins and the password-guessing guard)",
        ["sweep"] = "Start-up check (what was already on the PC)",
        ["exposure"] = "Network & sign-ins (open network doors)",
        ["network"] = "Network & sign-ins (network reputation and VPN gateways)",
        ["clipboard"] = "Running programs (copied text)",
        ["cve"] = "Vulnerability (CVE)",
        ["patch"] = "App updates (winget)",
        ["system"] = "EDR health",
    };

    public sealed record ModuleInfo(string Name, string Method);

    public sealed record ModuleTab(string Key, string Name, string PauseBlade, string[] Sections, string What, string Includes);

    public static readonly ModuleTab[] Modules =
    [
        new("live", "Running programs", "realtime", ["edr"],
            "Watches what programs do the moment they do it: programs starting other programs, start-up entries, password-theft attempts, risky Windows tools, and dangerous commands or swapped crypto addresses on your clipboard.",
            "Sysmon real-time rules, clipboard check"),
        new("malware", "Malware", "malware", ["malware"],
            "Checks programs against known-malware fingerprints and YARA patterns, shows what Microsoft Defender found, and what the start-up check found already on this PC.",
            "Malware fingerprints (IOC), YARA, Microsoft Defender, start-up check"),
        new("sigma", "Windows log check", "sigma", ["sigma"],
            "Twice a day, reads the Windows event logs with thousands of community (Sigma) rules to find what already happened, even before FreeEDR was installed.",
            "Sigma rules (Hayabusa) over the Windows event logs"),
        new("intrusion", "Network & sign-ins", "wail2ban", ["wail2ban"],
            "Watches sign-ins from other computers and the internet, blocks addresses that keep guessing passwords, warns about doors left open to the internet, about connections to known-malicious addresses and domains, and shows which VPN gateway (and its owner) this PC tunnels to.",
            "Failed and successful network sign-ins, bans, open ports, threat-list check of connections and DNS, VPN / IPsec gateways"),
        new("updates", "Updates", "cve", ["cve", "apps"],
            "Security holes with a ready fix (CVE) and optional app updates you can install with one click.",
            "OSV vulnerability scan (Python), winget app updates, FreeEDR's own tools"),
    ];

    public static ModuleTab? ModuleOfSection(string section) => Modules.FirstOrDefault(t => t.Sections.Contains(section));

    public static ModuleInfo Module(string? blade) => (blade ?? "").ToLowerInvariant() switch
    {
        "realtime" => new("Running programs", "live rule (Sysmon or a Windows log event)"),
        "ioc" => new("Malware", "known-malware fingerprint (SHA256 list)"),
        "yara" => new("Malware", "YARA file scan"),
        "sweep" => new("Start-up check", "check of what was already running or set to start on this PC"),
        "defender" => new("Defender", "Microsoft Defender detection, reported by FreeEDR"),
        "sigma" => new("Windows log check", "Sigma rule (Hayabusa) over the Windows event logs"),
        "wail2ban" => new("Network & sign-ins", "failed and remote sign-ins"),
        "exposure" => new("Network & sign-ins", "check of doors open to the network"),
        "network" => new("Network & sign-ins", "threat-list check of network connections, DNS names and VPN gateways"),
        "clipboard" => new("Running programs", "check of copied text (clipboard)"),
        "cve" => new("Vulnerabilities", "OSV-Scanner, packages with a known fix"),
        "patch" => new("App updates", "winget"),
        "system" => new("FreeEDR", "engine health and your own actions"),
        var b => new(b.Length > 0 ? b : "FreeEDR", ""),
    };

    public static readonly Dictionary<string, string> BladeSection = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ioc"] = "malware", ["yara"] = "malware", ["defender"] = "malware", ["realtime"] = "edr", ["sweep"] = "malware",
        ["sigma"] = "sigma", ["cve"] = "cve", ["patch"] = "apps", ["wail2ban"] = "wail2ban", ["exposure"] = "wail2ban",
        ["network"] = "wail2ban", ["clipboard"] = "edr",
    };

    public static readonly (string List, string Section)[] ExclusionLists =
    [
        ("realtimePath", "edr"), ("realtime", "edr"), ("ioc", "malware"), ("yara", "malware"),
        ("sigma", "sigma"), ("wail2ban", "wail2ban"), ("cve", "cve"), ("defender", "malware"), ("network", "wail2ban"),
    ];

    public static int? Rank(string? severity) => (severity ?? "").ToLowerInvariant() switch
    {
        "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, "info" => 0, _ => null,
    };

    public const string ConfirmPattern = "Successful login as|External Remote .* from Public IP|Log File Cleared|^Log Cleared|Event log cleared|New user or admin group change|Defender tampering|Defender exclusion added|FreeEDR or Sysmon tampering|Program started from FreeEDR.s user folders";

    public const string DefenderSigmaTitles = "^(Antivirus - |Defender Alert)";

    public static readonly HashSet<string> NeverAllowedByWildcard = new(StringComparer.OrdinalIgnoreCase)
    {
        "Credential dumping tool", "LSASS memory dump", "Code injected into LSASS", "LSASS memory read (credential theft)", "Shadow copy or recovery tampering",
        "Event log cleared", "Defender tampering", "FreeEDR or Sysmon tampering", "Program started from FreeEDR's user folders",
    };

    public static readonly string[] UnsafeSigners = ["Microsoft Windows", "Microsoft Windows Publisher", "Microsoft Corporation"];
    public const string ClaudeSigner = "Anthropic, PBC";
    public const int MaxAncestors = 3;
    public const int MaxChain = 8;

    public static readonly (string Blade, string Label)[] PauseLabels =
        [("realtime", "Running programs"), ("malware", "Malware checks"), ("sigma", "Sigma event-log scan"), ("cve", "Updates scan")];

    public static readonly Dictionary<string, string> ProfileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["claude-code"] = "Claude Code (Anthropic)", ["openai-codex"] = "ChatGPT / Codex (OpenAI)", ["antigravity"] = "Antigravity (Google Gemini AI IDE)",
        ["vcpkg"] = "Visual Studio Build Tools (vcpkg shell)", ["onedrive"] = "Microsoft OneDrive", ["office"] = "Microsoft Office updates (Click-to-Run)",
        ["google-drive"] = "Google Drive", ["razer"] = "Razer (Synapse / Cortex / App Engine)", ["installers"] = "Software installers (one-time RunOnce entries)",
        ["wpbbin"] = "OEM Motherboard Boot Binary (wpbbin.exe)", ["powershell-store"] = "PowerShell 7 from the Microsoft Store", ["keypulse"] = "KeyPulse", ["freesnip"] = "FreeSnip",
        ["edge"] = "Microsoft Edge & WebView (browser updates)", ["zoom"] = "Zoom Workplace (meeting launcher)",
        ["teams"] = "Microsoft Teams", ["slack"] = "Slack", ["webex"] = "Cisco Webex",
        ["vscode"] = "Visual Studio Code (Microsoft)", ["git"] = "Git for Windows",
        ["docker"] = "Docker Desktop", ["chrome"] = "Google Chrome", ["dropbox"] = "Dropbox",
    };

    public static readonly Dictionary<string, string> RuleSeverity = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Credential dumping tool"] = "Critical", ["LSASS memory dump"] = "Critical", ["Code injected into LSASS"] = "Critical",
        ["LSASS memory read (credential theft)"] = "High", ["Shadow copy or recovery tampering"] = "Critical", ["Defender tampering"] = "High",
        ["Defender exclusion added"] = "High", ["Event log cleared"] = "High", ["Encoded PowerShell command"] = "High",
        ["PowerShell download or in-memory execution"] = "High", ["Office app started a shell"] = "High", ["Winlogon hijack"] = "High",
        ["Debugger hijack (IFEO)"] = "High", ["Unsigned driver loaded"] = "High", ["mshta script execution"] = "High",
        ["certutil download or decode"] = "High", ["regsvr32/rundll32 script abuse"] = "High", ["bitsadmin download"] = "Medium",
        ["Script run from Downloads or Temp"] = "Medium", ["New user or admin group change"] = "High",
        ["Windows script/LOLBin made a network connection"] = "Medium", ["Startup entry added or changed (Run key)"] = "Medium",
        ["File added to a Startup folder"] = "Medium", ["Scheduled task created from command line"] = "Medium", ["Executable launched from Downloads"] = "Low",
        ["Command line imitates FreeEDR's own scripts"] = "High", ["FreeEDR or Sysmon tampering"] = "High",
        ["Program started from FreeEDR's user folders"] = "High", ["FreeEDR sensor heartbeat"] = "Info",
    };

    public static readonly Dictionary<string, string> PauseNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["edr"] = "All detection", ["realtime"] = "Running programs", ["malware"] = "Malware checks", ["sigma"] = "Windows log check",
        ["cve"] = "Updates scan", ["wail2ban"] = "Network & sign-ins",
    };
}
