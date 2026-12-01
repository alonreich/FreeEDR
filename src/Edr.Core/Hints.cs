namespace Edr.Core;

public static class Hints
{
    public static readonly Dictionary<string, (string What, string Do)> Rules = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Encoded PowerShell command"] = ("PowerShell was started with a hidden (base64-encoded) command. Malware uses this to hide what it runs. Some legitimate tools also do it, for example AI coding assistants and installers.",
            "Look at \"Started by\". If it is a program you trust (for example claude.exe or an installer), trust everything it starts. Otherwise flag it and scan the program with Microsoft Defender."),
        ["PowerShell download or in-memory execution"] = ("PowerShell downloaded something or ran code straight from memory (DownloadString, Invoke-Expression, IEX, FromBase64String). This is the classic first step of a malware infection.",
            "If you did not just run a script yourself, check \"Started by\" and the command line. Trust it only if you trust the parent program."),
        ["Shadow copy or recovery tampering"] = ("Something tried to delete Windows backup snapshots or disable recovery. Ransomware does this right before encrypting files.",
            "URGENT unless you did this yourself: disconnect from the network, run a full Microsoft Defender scan, check the program and what started it."),
        ["Credential dumping tool"] = ("A command line contained commands of a well-known Windows password-stealing tool.",
            "URGENT: disconnect, run a Defender offline scan, change your passwords from another device."),
        ["LSASS memory dump"] = ("Something tried to dump the memory of LSASS, the Windows process that holds your passwords.",
            "URGENT unless you ran it yourself for debugging: disconnect, run a Defender offline scan, change passwords."),
        ["Code injected into LSASS"] = ("A program injected code into LSASS, the Windows process that holds your credentials.",
            "URGENT unless it is security software: disconnect and run a Defender offline scan."),
        ["LSASS memory read (credential theft)"] = ("A program opened LSASS (where Windows keeps credentials) with rights that allow reading passwords. Security and anti-cheat software sometimes do this too.",
            "If the program is antivirus, anti-cheat or a known Windows component, trust it. Otherwise treat it as urgent."),
        ["Defender tampering"] = ("A command tried to switch off or weaken Microsoft Defender.",
            "Unless you did this on purpose, treat it as urgent: check Windows Security settings and run a full scan."),
        ["FreeEDR sensor heartbeat"] = ("FreeEDR's own test file, written every 5 minutes so FreeEDR can see that Sysmon still reports. It is never shown as an alert.",
            "Nothing to do."),
        ["FreeEDR or Sysmon tampering"] = ("A command tried to stop, reconfigure or remove FreeEDR, its Sysmon sensor, or the Windows sign-in auditing the password-guessing guard needs.",
            "Unless you or FreeEDR Setup did this just now, treat it as urgent: check the command line and what started it, and look at FreeEDR's module checks on Home."),
        ["Program started from FreeEDR's user folders"] = ("A program was started from one of FreeEDR's data folders (user, inbox or data). FreeEDR never runs programs from there; malware may hide there because security tools often skip their own folder.",
            "Treat it as urgent: scan the file with Microsoft Defender and check what started it."),
        ["Defender exclusion added"] = ("A new Microsoft Defender exclusion was added. Malware adds exclusions so Defender will not scan it.",
            "If you did not add it, open Windows Security > Virus & threat protection > Exclusions and remove it."),
        ["Event log cleared"] = ("Windows event logs were cleared. Attackers do this to hide their tracks.",
            "Unless you cleared them yourself, investigate: check other alerts around the same time."),
        ["Office app started a shell"] = ("Word/Excel/PowerPoint/Outlook started a command prompt or script engine. This is how malicious documents infect PCs.",
            "Close the document you just opened, do not enable macros, run a Defender scan."),
        ["Winlogon hijack"] = ("The Windows sign-in program settings (Winlogon) were changed. Malware uses this to run at every sign-in.",
            "Unless you just installed system software, investigate the value shown below."),
        ["Debugger hijack (IFEO)"] = ("A \"debugger\" was attached to a program through Image File Execution Options. Malware uses this to run instead of the real program.",
            "Check the registry path below. It is legitimate only for developer tools."),
        ["Unsigned driver loaded"] = ("A kernel driver without a valid signature was loaded. Rootkits and some cheats/hacking tools do this.",
            "If you did not just install hardware or development drivers, investigate the driver path."),
        ["mshta script execution"] = ("mshta.exe ran. It is a built-in Windows program that malware abuses to run scripts from web pages or files.",
            "Legitimate use is rare on a home PC. Check the command line and the program that started it."),
        ["certutil download or decode"] = ("certutil.exe (a certificate tool) was used to download or decode a file - a well-known malware trick.",
            "Investigate unless you ran it yourself."),
        ["regsvr32/rundll32 script abuse"] = ("regsvr32/rundll32 was used to run a script or load something from the internet - a well-known malware trick.",
            "Investigate unless you recognise the command."),
        ["bitsadmin download"] = ("bitsadmin.exe downloaded a file. Some installers do this, malware does too.", "Check the command line for the download address."),
        ["Script run from Downloads or Temp"] = ("A .js/.vbs script was run from Downloads or a temp folder. Email/web malware often arrives this way.",
            "If you did not open a script on purpose, delete it and run a Defender scan."),
        ["New user or admin group change"] = ("A user account was created or someone was added to the Administrators group.",
            "Unless you did this, treat it as urgent: check Settings > Accounts > Other users."),
        ["Windows script/LOLBin made a network connection"] = ("A Windows tool that normally never goes online (mshta, rundll32, certutil, ...) made a network connection. Malware uses these to download payloads.",
            "Check the destination address. Trust it only if you know the program."),
        ["Startup entry added or changed (Run key)"] = ("A program added or changed something that starts automatically when you sign in.",
            "Fine if you just installed or configured an app. Otherwise check the value - it shows what will start with Windows."),
        ["File added to a Startup folder"] = ("A file was placed in a Startup folder, so it will run every time you sign in.", "Fine if you just installed an app. Otherwise check the file name."),
        ["Scheduled task created from command line"] = ("A scheduled task was created with schtasks.exe. Installers do this; so does malware, to survive reboots.",
            "Check the command line for what the task runs."),
        ["Executable launched from Downloads"] = ("A program was started directly from your Downloads folder.", "Usually this is you running an installer. Only worry if you did not open it yourself."),
        ["WMI persistence"] = ("A permanent WMI event subscription was created. This is a stealthy way for malware to run automatically.",
            "Rare on a home PC - investigate unless you know the software that did it."),
        ["Command line imitates FreeEDR's own scripts"] = ("A command line pretends to be one of FreeEDR's own programs, which are never reported. Malware may try this to stay hidden.",
            "Investigate the program and what started it. Run a Microsoft Defender scan."),
    };

    public static readonly Dictionary<string, (string What, string Do)> Blades = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ioc"] = ("This program's file fingerprint (SHA256) is on a public list of known malware (Neo23x0 signature-base).",
            "Scan it with Microsoft Defender (button below), which can remove it. Then flag it so it stays on record."),
        ["yara"] = ("The program file matched a YARA pattern of known hacking tools or ransomware.",
            "Scan it with Microsoft Defender unless it is a security tool you installed on purpose (then trust it)."),
        ["sigma"] = ("The scheduled scan of the Windows event logs matched a Sigma rule rated high or critical. It describes something that was already logged, possibly hours ago.",
            "If it was you (installing software, admin work), trust it. If not, flag it as a threat and look for the program in the other lists."),
        ["wail2ban"] = ("A computer tried to sign in to this PC over the network (Remote Desktop / file sharing). After repeated failures the password-guessing guard blocks the address in Windows Firewall for a while.",
            "If you do not know this address, ban it permanently. If it is one of your own devices, trust it."),
        ["cve"] = ("A Python package on this PC has a known security hole (CVE) that is fixed in a newer version.",
            "Click Update now: a window opens and installs the fixed version. \"Read about it\" opens the public advisory."),
        ["patch"] = ("A newer version is available. Updates often contain security fixes.", "Click Update now."),
        ["system"] = ("Status message from FreeEDR itself.", ""),
        ["sweep"] = ("FreeEDR's start-up check looked at what was already running or set to start automatically on this PC (also things from before FreeEDR was installed) and found this.",
            "Scan the file with Microsoft Defender (button below). If you do not know the program, ask the AI button or flag it; if it is yours, trust it."),
        ["network"] = ("A program on this PC talked to an internet address or looked up a domain name that is on a public threat list (botnet command servers, hijacked networks, malware, phishing and scam sites). FreeEDR only reports it; nothing was blocked.",
            "If you do not know why the program goes there, scan it with Microsoft Defender and check the address with the reputation buttons below. If it is a service you use and trust, trust the address or domain so it is no longer reported."),
        ["clipboard"] = ("Something dangerous was put on your clipboard.", "Do not paste it anywhere until you know where it came from."),
        ["exposure"] = ("A port into this PC is open to other networks: a service listens for connections and the Windows Firewall lets anyone reach it, including from the internet when your router forwards it.",
            "If you do not use it from outside, close it: turn the service off or limit the firewall rule to your own network. If you do use it, prefer a VPN and strong passwords."),
    };

    public static readonly Dictionary<string, (string What, string Do)> DefenderKinds = new(StringComparer.OrdinalIgnoreCase)
    {
        ["malware"] = ("Microsoft Defender detected malware and handled it (usually quarantined).",
            "Nothing to do. Windows Security > Protection history shows the details. Only if you are sure it is a false alarm: trust it."),
        ["own"] = ("Microsoft Defender flagged one of FreeEDR's own programs. New programs that few people use yet often get a false alarm from Defender's machine learning (threat names ending in \"!ml\").",
            "Since installation Defender skips FreeEDR's engine. If Defender removed a FreeEDR file, run FreeEDR Setup again to repair it. Do not trust the threat name in Defender: that would also hide real malware with the same name."),
        ["asr"] = ("Microsoft Defender attack surface reduction blocked a risky action.", "If you know and need this program, trust it."),
        ["cfa"] = ("Controlled folder access (ransomware protection) blocked an app from changing files in your protected folders.", "If you know the app, trust it."),
        ["asr-audit"] = ("Microsoft Defender attack surface reduction would have blocked this action. It runs in audit mode, so nothing was stopped.",
            "If you know this program, trust it so it is no longer listed. Otherwise investigate the program."),
        ["cfa-audit"] = ("Controlled folder access (ransomware protection) would have stopped this app from changing files in your protected folders. It runs in audit mode, so the change went through.",
            "If you know the app, trust it. If you do not know it, investigate - ransomware changes many files quickly."),
    };

    public static (string What, string Do) For(Rec? e)
    {
        if (e is null) return ("", "");
        if (e.T("rule") && Rules.TryGetValue(e.S("rule"), out var r)) return r;
        if (Defender.IsOwnAlert(e)) return DefenderKinds["own"];
        if (Ps.Eq(e.S("blade"), "defender") && DefenderKinds.TryGetValue(e.S("kind"), out var d)) return d;
        if (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "cracked"))
            return ("An address that had failed to sign in several times then signed in successfully: the password may have been guessed.",
                    "If it was not you, change that account's password now, ban the address, and limit Remote Desktop / SSH to your network or a VPN.");
        if (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "spray"))
            return ("Many different addresses are guessing the password of one account, each staying under the ban limit (a spread-out attack).",
                    "Use a long, unique password for that account and close Remote Desktop / SSH / file sharing to the internet. With blocking on, FreeEDR already blocked the addresses.");
        if (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "lockout"))
            return ("Windows locked an account because of too many wrong passwords.",
                    "If you mistyped it yourself, nothing to do. If not, someone is guessing that account's password: check \"Network & sign-ins\" for the address.");
        if (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "login"))
            return ("Someone signed in to this PC from the internet with a valid password (Remote Desktop or file sharing).",
                    "If it was you (for example from your phone or another network), answer \"Yes, it was me\". If not, ban the address, change that account's password and limit Remote Desktop to your network or a VPN.");
        if (Ps.Eq(e.S("blade"), "realtime") && Rules.TryGetValue(e.S("title"), out var t)) return t;
        if (Ps.Eq(e.S("blade"), "clipboard") && ClipboardRules.Hints.TryGetValue(e.T("rule") ? e.S("rule") : e.S("title"), out var c)) return c;
        if (Ps.Eq(e.S("blade"), "network") && Ps.Eq(e.S("kind"), "vpn"))
            return e.T("list")
                ? ("This PC's VPN / IPsec tunnel goes to a gateway address that is on a public threat list. Everything you send through the tunnel passes that gateway.",
                   "Check with your company or VPN provider that this is really their gateway before you use the tunnel. If it is, trust the address.")
                : ("This PC opened a VPN / IPsec tunnel (for example Check Point Office Mode, Cisco, Fortinet, WireGuard or Windows' own VPN). FreeEDR shows the gateway it goes to and who owns that address, and checked it against its threat lists: it is not on them.",
                   "Nothing to do if you started this VPN. If you did not, find out which program opened it.");
        return Blades.TryGetValue(e.S("blade"), out var b) ? b : ("", "");
    }
}
