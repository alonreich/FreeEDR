namespace Edr.Core;

public static class Verdicts
{
    public const string NeedsYou = "needs-you";
    public const string ProbablyFine = "probably-fine";
    public const string Info = "info";

    public static string Label(string v) => v switch { NeedsYou => "Needs you", ProbablyFine => "Probably fine", _ => "Info" };

    public const string Act = "act", Check = "check", Fyi = "fyi";

    public static (string Label, string Level) Danger(Row r)
    {
        if (r.Muted) return ("", "");
        if (r.Pinned) return ("Was this you?", Check);
        if (r.Verdict == NeedsYou && IsSetupFinding(r.Ev)) return ("Check", Check);
        var rank = Catalog.Rank(r.Ev?.S("severity") is { Length: > 0 } s ? s : r.Sev) ?? 0;
        if (r.Verdict == NeedsYou && r.LaterBefore && rank < 4) return ("Check", Check);
        if (r.Verdict == NeedsYou) return rank >= 3 ? ("Act now", Act) : ("Check", Check);
        if (r.Verdict is ProbablyFine or Info) return ("FYI", Fyi);
        if (r.Kind == "defender" && Defender.IsOwnAlert(r.Ev)) return ("Check", Check);
        if (r.Kind == "cve") return r.Entry?.T("exploited") == true ? ("Used in attacks: update now", Act) : rank >= 3 ? ("Update soon", Check) : ("FYI", Fyi);
        if (r.Kind == "defender") return rank >= 3 ? ("Act now", Act) : rank == 2 ? ("Check", Check) : ("FYI", Fyi);
        return ("", "");
    }

    public static IReadOnlyList<Row> UrgentFixes(TrayModel? m) =>
        m is not null && m.Sec.TryGetValue("cve", out var s) ? s.Rows[0].Where(r => !r.Muted && Danger(r).Level == Act).ToList() : [];

    public static string Worst(IEnumerable<Row> rows)
    {
        var levels = rows.Select(r => Danger(r).Level).ToList();
        return levels.Contains(Act) ? Act : levels.Contains(Check) ? Check : levels.Contains(Fyi) ? Fyi : "";
    }

    private static readonly HashSet<string> Lolbins = new(StringComparer.OrdinalIgnoreCase)
    {
        "pwsh.exe", "powershell.exe", "powershell_ise.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
        "certutil.exe", "bitsadmin.exe", "schtasks.exe", "reg.exe", "net.exe", "net1.exe", "wmic.exe", "msiexec.exe", "conhost.exe", "python.exe",
        "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "bash.exe", "sh.exe", "wsl.exe", "testhost.exe", "dotnet.exe",
    };

    private static readonly HashSet<string> LaunchSurfaces = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "olk.exe", "msaccess.exe", "mspub.exe", "onenote.exe",
        "visio.exe", "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe", "thunderbird.exe",
        "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe", "sumatrapdf.exe", "7zfm.exe", "winrar.exe",
    };

    private static readonly HashSet<string> SignatureNeverClears = new(Catalog.NeverAllowedByWildcard, StringComparer.OrdinalIgnoreCase)
    {
        "Office app started a shell", "Winlogon hijack", "Debugger hijack (IFEO)", "Command line imitates FreeEDR's own scripts",
        "Defender exclusion added", "New user or admin group change",
    };

    public static bool IsLaunchSurface(string path) => path.Length > 0 && LaunchSurfaces.Contains(Ps.Leaf(path));

    public static bool KeepsDanger(Rec e) => SignatureNeverClears.Contains(e.S("rule")) || SignatureNeverClears.Contains(e.S("title"));

    private static readonly HashSet<string> TestRunners = new(StringComparer.OrdinalIgnoreCase) { "testhost.exe", "testhost.x86.exe", "vstest.console.exe" };

    public static bool IsTestRunStartupEntry(Rec e, string process, Func<string, string?> signerOf)
    {
        if (process.Length == 0 || !TestRunners.Contains(Ps.Leaf(process))) return false;
        var what = e.S("title") + " " + e.S("rule");
        if (!Ps.Match(what, @"Run Key|Startup entry|Autorun")) return false;
        var target = Ps.Rx(@"(?:Details|Value|Detail)\s*:\s*""?([^""¦]+)").Match(e.S("detail")) is { Success: true } m ? m.Groups[1].Value : e.S("detail");
        if (!Ps.Match(target, @"\\(AppData\\Local\\)?Temp\\[^\\]*Test")) return false;
        return Path.IsPathRooted(process) && signerOf(process) is { } signer && signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsStartupFolderSettings(Rec e) =>
        Ps.Match(e.S("title") + " " + e.S("rule"), @"Startup folder") && Ps.Match(e.S("detail"), @"\\Start Menu\\Programs\\Startup\\desktop\.ini\s*$");

    public static bool IsLolbin(string path) => Lolbins.Contains(Ps.Leaf(path));

    public static bool IsUserWritable(string path)
    {
        if (path.Length == 0) return false;
        var pr = EdrPaths.ProfilesRoot;
        if (pr.Length > 0 && path.StartsWith(pr + "\\", StringComparison.OrdinalIgnoreCase)) return true;
        return path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\ProgramData\", StringComparison.OrdinalIgnoreCase) ||
               path.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase);
    }

    public static string? TrustedMaker(string process, string parent, IReadOnlyList<string> ancestors, Func<string, string?> signerOf)
    {
        string? Signed(string p) => p.Length == 0 || !Path.IsPathRooted(p) ? null : signerOf(p);
        if (process.Length > 0 && !IsLolbin(process) && Signed(process) is { Length: > 0 } s) return s;
        foreach (var p in new[] { parent }.Concat(ancestors).Where(p => p.Length > 0).Take(2))
        {
            if (IsLolbin(p) || IsLaunchSurface(p)) continue;
            return Signed(p) is { Length: > 0 } ps ? ps : null;
        }
        return null;
    }

    public const string SetupWhy = "Attackers can try to get in this way. Check whether you need it.";

    public static bool IsSetupFinding(Rec? e) => e is not null && Ps.Eq(e.S("blade"), "exposure");

    public static (string Verdict, string Why) Of(Rec e, int count, bool pinned, Func<string, string?> signerOf, Func<Rec, string, string, bool>? calm = null)
    {
        var sev = e.S("severity");
        var rank = Catalog.Rank(sev) ?? 2;
        if (pinned) return (NeedsYou, "Only you know whether this was you.");
        if (rank >= 4) return (NeedsYou, "Rated critical: check it now.");
        if (Ps.Eq(e.S("blade"), "defender") && e.S("kind").EndsWith("-audit", StringComparison.OrdinalIgnoreCase))
            return (Info, "Microsoft Defender only noted it (audit mode); nothing was blocked or harmed.");
        if (Ps.Eq(e.S("blade"), "sweep") && rank >= 3) return (NeedsYou, "Found on this PC by the start-up check.");
        if (rank <= 1) return (Info, "Low importance: for your information.");
        if (IsSetupFinding(e)) return (NeedsYou, SetupWhy);
        if (Ps.Eq(e.S("blade"), "network")) return (NeedsYou, "This PC talked to an address or name on a public threat list; a signed program can be misused too.");
        if (Ps.Eq(e.S("blade"), "clipboard")) return (NeedsYou, "Dangerous text is on your clipboard: check where it came from before you paste it.");
        var sigma = Ps.Eq(e.S("blade"), "sigma");
        var proc = sigma ? SigmaProcess.Of(e).Image : e.S("process");
        var par = sigma ? SigmaProcess.Of(e).Parent : e.S("parent");
        if (IsTestRunStartupEntry(e, proc, signerOf))
            return (Info, "A test run (testhost.exe) wrote a start-up entry pointing into a temporary test folder: normal while tests run.");
        if (IsStartupFolderSettings(e))
            return (Info, "Windows saved desktop.ini (how the folder looks) in a Startup folder. It cannot start anything.");
        if (KeepsDanger(e)) return (NeedsYou, rank >= 3 ? "A signature does not make this safe: have a look." : "Unusual for this PC: have a look.");
        if (calm?.Invoke(e, proc, par) == true) return (ProbablyFine, "Normal build or test work in one of your code folders.");
        if (TrustedMaker(proc, par, e.Strings("ancestors"), signerOf) is { } maker)
            return (ProbablyFine, $"Done by software with a valid digital signature ({maker}).");
        if (count >= (rank >= 3 ? 20 : 5)) return (ProbablyFine, $"Seen {count} times, always the same way: most likely normal for this PC.");
        return (NeedsYou, rank >= 3 ? "Unusual and rated high: have a look." : "Unusual for this PC: have a look.");
    }
}

public static class Plain
{
    private static readonly Dictionary<string, string> RuleTitles = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Encoded PowerShell command"] = "PowerShell ran a hidden (encoded) command",
        ["PowerShell download or in-memory execution"] = "PowerShell downloaded or ran code from memory",
        ["Shadow copy or recovery tampering"] = "Something tried to delete your backups",
        ["Credential dumping tool"] = "A password-stealing tool was started",
        ["LSASS memory dump"] = "Something tried to copy Windows' password memory",
        ["Code injected into LSASS"] = "A program injected code into Windows' password process",
        ["LSASS memory read (credential theft)"] = "A program read Windows' password memory",
        ["Defender tampering"] = "Something tried to weaken Microsoft Defender",
        ["FreeEDR or Sysmon tampering"] = "Something tried to stop or change FreeEDR or its sensor",
        ["Program started from FreeEDR's user folders"] = "A program ran from a FreeEDR data folder",
        ["Defender exclusion added"] = "A Microsoft Defender exclusion was added",
        ["Event log cleared"] = "Windows logs were erased",
        ["Office app started a shell"] = "An Office document opened a command window",
        ["Winlogon hijack"] = "Windows sign-in settings were changed",
        ["Debugger hijack (IFEO)"] = "A program was set to run instead of another one",
        ["Unsigned driver loaded"] = "A driver without a signature was loaded",
        ["mshta script execution"] = "A web script ran through mshta",
        ["certutil download or decode"] = "certutil downloaded or decoded a file",
        ["regsvr32/rundll32 script abuse"] = "rundll32/regsvr32 ran a script or web content",
        ["bitsadmin download"] = "bitsadmin downloaded a file",
        ["Script run from Downloads or Temp"] = "A script ran from Downloads or Temp",
        ["New user or admin group change"] = "A user account or the admin group was changed",
        ["Windows script/LOLBin made a network connection"] = "A Windows tool went online unexpectedly",
        ["Startup entry added or changed (Run key)"] = "A program set itself to start with Windows",
        ["File added to a Startup folder"] = "A file was put in the Startup folder",
        ["Scheduled task created from command line"] = "A scheduled task was created",
        ["Executable launched from Downloads"] = "A program ran from your Downloads folder",
        ["WMI persistence"] = "A hidden WMI auto-start was created",
        ["Command line imitates FreeEDR's own scripts"] = "A program pretends to be FreeEDR",
    };

    private static readonly (string Pattern, string Title)[] SigmaTitles =
    [
        (@"Quarantine", "A file was restored from Defender's quarantine"),
        (@"HackTool|CrackMapExec|Cobalt ?Strike|Metasploit|Empire|PowerSploit|Sliver|Silenttrinity Stager(?! Msbuild)", "Code typical of an attack tool was seen"),
        (@"Msbuild", "A build tool (MSBuild) went online or ran project code"),
        (@"Log (File )?Cleared|Eventlog Cleared", "Windows logs were erased"),
        (@"External Remote (SMB|RDP) Logon from Public IP|Logon from Public IP", "Someone signed in from the internet"),
        (@"Base64|Encoded|Obfuscat", "PowerShell ran a hidden (encoded) command"),
        (@"\bRUN Key\b|Run Key|Autorun|Startup Folder|Persistence", "A program set itself to start with Windows"),
        (@"Scheduled Task", "A scheduled task was created"),
        (@"^Antivirus|Defender", "Microsoft Defender found something"),
        (@"Mimikatz|LSASS|Credential Dump|Password Dump", "Possible password theft"),
        (@"User (Added|Created)|Local Admin|Admin Group|Group Membership", "A user account or admin group was changed"),
        (@"Download|Web Request|Curl|Wget|Invoke-WebRequest", "Something downloaded a file"),
        (@"Service (Installed|Creation)|New Service", "A new Windows service was installed"),
        (@"Remote Desktop|RDP", "Remote Desktop activity"),
        (@"WinAPI", "A PowerShell script called low-level Windows functions"),
        (@"Service Path|Service Binary|Service ImagePath", "A Windows service runs from an unusual folder"),
        (@"Cradle|Invoke-Expression|\bIEX\b", "PowerShell downloaded and ran code"),
        (@"Token Obfuscation|Obfuscation", "PowerShell ran a hidden (encoded) command"),
        (@"Process Injection|Inject", "A program injected code into another program"),
        (@"UAC Bypass", "Something tried to get admin rights without asking"),
        (@"Lsass|SAM Hive|NTDS", "Possible password theft"),
        (@"Firewall", "The Windows firewall was changed"),
        (@"Shadow Cop|VSS|Wbadmin|Bcdedit", "Something tried to delete your backups"),
        (@"Rundll32|Regsvr32|Mshta|Certutil|Bitsadmin|LOLBin|LOLBAS", "A Windows tool was used in an unusual way"),
    ];

    public static string Title(Rec e)
    {
        var blade = e.S("blade").ToLowerInvariant();
        var t = e.S("title");
        switch (blade)
        {
            case "realtime":
                return RuleTitles.TryGetValue(e.T("rule") ? e.S("rule") : t, out var r) ? r : t;
            case "sigma":
                foreach (var (p, title) in SigmaTitles) if (Ps.Match(t, p)) return title;
                return SigmaFallback(e);
            case "wail2ban" when Ps.Eq(e.S("kind"), "login"):
                return $"Someone signed in from the internet ({e.S("ip")})";
            case "ioc": return "Known malware found";
            case "yara": return "A file matched a malware pattern";
            default: return t;
        }
    }

    public static string SigmaFallback(Rec e)
    {
        var ch = e.S("channel");
        return (e.I("eventId"), ch) switch
        {
            (1, _) or (4688, _) => "A program started in an unusual way",
            (3, _) => "A program went online in an unusual way",
            (11, _) or (23, _) or (26, _) => "A file was created or deleted in an unusual place",
            (12, _) or (13, _) or (14, _) => "A Windows setting (registry) was changed in an unusual way",
            (7, _) => "A program loaded an unusual library",
            (8, _) or (10, _) => "A program reached into another program's memory",
            (4103, _) or (4104, _) => "A PowerShell script did something unusual",
            (7045, _) or (4697, _) => "A new Windows service was installed",
            (4624, _) or (4625, _) => "Unusual sign-in activity",
            _ when Ps.Match(ch, "Security") => "Windows recorded unusual security activity",
            _ => "Windows recorded unusual activity",
        };
    }

    public static string Goal(Rec e)
    {
        if (Ps.Eq(e.S("blade"), "clipboard"))
            return Ps.Eq(e.S("rule"), ClipboardRules.AddressSwap) ? "Send your crypto payment to the attacker" : "Trick you into running malware yourself";
        if (Ps.Eq(e.S("blade"), "network"))
            return Ps.Eq(e.S("kind"), "vpn") ? "Route this PC's traffic through a tunnel" : "Contact a malicious server (command, phishing or malware site)";
        if (Ps.Eq(e.S("blade"), "wail2ban") && e.S("kind") is "cracked" or "spray" or "lockout" or "guess" or "fail")
            return "Get into this PC by guessing a password";
        if (Ps.Eq(e.S("blade"), "defender"))
            return Defender.IsOwnAlert(e) ? "Nothing: it is FreeEDR's own program (a Defender false alarm)"
                : e.S("kind").StartsWith("asr", StringComparison.OrdinalIgnoreCase) ? "Do something Defender's attack rules treat as risky"
                : e.S("kind").StartsWith("cfa", StringComparison.OrdinalIgnoreCase) ? "Change files in your protected folders"
                : e.T("threat") ? $"Unknown: Defender named it {e.S("threat")}" : "Unknown: Defender flagged it as malware";
        var rule = e.T("rule") ? e.S("rule") : e.S("title");
        var t = (rule + " " + e.S("title")).ToLowerInvariant();
        if (t.Contains("lsass") || t.Contains("credential") || t.Contains("password")) return "Steal passwords";
        if (t.Contains("run key") || t.Contains("startup") || t.Contains("scheduled task") || t.Contains("wmi") || t.Contains("winlogon") || t.Contains("ifeo") || t.Contains("service"))
            return "Start automatically with Windows (stay on the PC)";
        if (t.Contains("log") && t.Contains("clear")) return "Hide tracks";
        if (t.Contains("defender")) return "Weaken antivirus protection";
        if (t.Contains("shadow") || t.Contains("ransom")) return "Prevent recovery (ransomware)";
        if (t.Contains("download") || t.Contains("network") || t.Contains("certutil") || t.Contains("bitsadmin")) return "Download or contact something on the internet";
        if (t.Contains("encoded") || t.Contains("base64") || t.Contains("obfusc")) return "Run commands while hiding what they are";
        if (t.Contains("user") || t.Contains("group")) return "Get more rights on this PC";
        if (t.Contains("signed in") || t.Contains("login") || t.Contains("logon")) return "Get into this PC from another computer";
        if (Ps.Eq(e.S("blade"), "ioc") || Ps.Eq(e.S("blade"), "yara") || Ps.Eq(e.S("blade"), "defender")) return "Run malicious software";
        return "Unknown - see the technical details";
    }

    public static (string Now, string Future) Outcome(Rec e)
    {
        var blade = e.S("blade").ToLowerInvariant();
        if (blade == "wail2ban")
            return e.S("kind") is "login" or "cracked" ? ("Allowed: the sign-in used a valid password.", "")
                 : Ps.Eq(e.S("kind"), "lockout") ? ("Windows locked the account for a while.", "")
                                               : ("Counted; the password-guessing guard blocks the address after repeated failures.", "Already enforced by the password-guessing guard.");
        if (blade == "defender")
            return e.S("kind").EndsWith("-audit", StringComparison.OrdinalIgnoreCase)
                ? ("Not blocked: Microsoft Defender runs this rule in audit mode.", "Switching the Defender rule to block mode would stop it.")
                : ("Handled by Microsoft Defender.", "Already enforced by Microsoft Defender.");
        if (blade == "clipboard") return ("Reported only: FreeEDR did not change or clear the clipboard.", "Do not paste the text; copy something else to replace it.");
        if (blade == "network")
            return ("Reported only: the connection was not blocked.", "Block the address or domain in your router or firewall if you do not need it.");
        return ("Detected only - not blocked: this part runs in monitor-only mode, so the action went ahead.", "Switch the part to Enforce to have FreeEDR stop such things.");
    }
}
