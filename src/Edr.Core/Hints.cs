namespace Edr.Core;

public static class Hints
{
    public static readonly Dictionary<string, (string What, string Do)> Rules = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Encoded PowerShell command"] = ("PowerShell ran a hidden (encoded) command. Malware hides its commands this way. Some normal tools do it too, like AI coding helpers.",
            "Look at \"Started by\". Trust it if you know that program. Otherwise block it and scan with Microsoft Defender."),
        ["PowerShell download or in-memory execution"] = ("PowerShell downloaded code or ran code straight from memory. This is often the first step of an infection.",
            "Did you just run a script? Then it is fine. If not, check \"Started by\" and the command line."),
        ["Shadow copy or recovery tampering"] = ("Something tried to delete Windows backups or turn off recovery. Ransomware does this before it locks your files.",
            "URGENT unless you did this. Unplug the network. Run a full Microsoft Defender scan."),
        ["Credential dumping tool"] = ("A command used a well-known password-stealing tool.",
            "URGENT: unplug the network. Run a Defender offline scan. Change your passwords from another device."),
        ["LSASS memory dump"] = ("Something tried to copy LSASS memory. LSASS holds your Windows passwords.",
            "URGENT unless you were debugging. Unplug the network. Run a Defender offline scan. Change passwords."),
        ["Code injected into LSASS"] = ("A program injected code into LSASS. LSASS holds your Windows passwords.",
            "URGENT unless it is security software. Unplug the network. Run a Defender offline scan."),
        ["LSASS memory read (credential theft)"] = ("A program opened LSASS with rights to read passwords. Antivirus and anti-cheat tools sometimes do this.",
            "Antivirus, anti-cheat or Windows itself? Trust it. Otherwise treat it as urgent."),
        ["Defender tampering"] = ("A command tried to turn off or weaken Microsoft Defender.",
            "Did you do this on purpose? If not, it is urgent. Check Windows Security and run a full scan."),
        ["FreeEDR sensor heartbeat"] = ("FreeEDR's own test file, written every 5 minutes. It proves Sysmon still reports. It is never an alert.",
            "Nothing to do."),
        ["FreeEDR or Sysmon tampering"] = ("A command tried to stop or change FreeEDR, Sysmon or sign-in auditing.",
            "Did you or FreeEDR Setup just do this? If not, it is urgent. Check the command and what started it."),
        ["Program started from FreeEDR's user folders"] = ("A program started from a FreeEDR data folder. FreeEDR never runs programs from there. Malware may hide there.",
            "Treat it as urgent. Scan the file with Microsoft Defender. Check what started it."),
        ["Defender exclusion added"] = ("A new Microsoft Defender exclusion was added. Malware adds exclusions so Defender skips it.",
            "Not yours? Open Windows Security, then Virus & threat protection, then Exclusions. Remove it."),
        ["Event log cleared"] = ("Windows event logs were cleared. Attackers do this to hide their tracks.",
            "Did you clear them? If not, check other alerts from the same time."),
        ["Office app started a shell"] = ("Word, Excel, PowerPoint or Outlook started a command prompt or script. Bad documents infect PCs this way.",
            "Close the document you just opened. Do not enable macros. Run a Defender scan."),
        ["Winlogon hijack"] = ("Windows sign-in settings (Winlogon) were changed. Malware does this to run at every sign-in.",
            "Did you just install system software? If not, check the value shown below."),
        ["Debugger hijack (IFEO)"] = ("A \"debugger\" was attached to a program. Malware uses this to run instead of the real program.",
            "Check the registry path below. Only developer tools do this normally."),
        ["Unsigned driver loaded"] = ("A driver without a valid signature was loaded. Rootkits and some cheat tools do this.",
            "Did you just install hardware or developer drivers? If not, check the driver path."),
        ["mshta script execution"] = ("mshta.exe ran. Malware uses this Windows tool to run scripts from web pages.",
            "This is rare on a home PC. Check the command line and what started it."),
        ["certutil download or decode"] = ("certutil.exe downloaded or decoded a file. This is a well-known malware trick.",
            "Check it, unless you ran it yourself."),
        ["regsvr32/rundll32 script abuse"] = ("regsvr32 or rundll32 ran a script or loaded something from the internet. This is a well-known malware trick.",
            "Check it, unless you know the command."),
        ["bitsadmin download"] = ("bitsadmin.exe downloaded a file. Some installers do this. Malware does too.", "Check the command line for the download address."),
        ["Script run from Downloads or Temp"] = ("A .js or .vbs script ran from Downloads or a temp folder. Email and web malware often arrives this way.",
            "Did not open a script on purpose? Delete it and run a Defender scan."),
        ["New user or admin group change"] = ("A user account was created, or someone became an administrator.",
            "Not you? Treat it as urgent. Check Settings, then Accounts, then Other users."),
        ["Windows script/LOLBin made a network connection"] = ("A Windows tool that rarely goes online made a network connection. Malware uses such tools to download more malware.",
            "Check the address it reached. Trust it only if you know the program."),
        ["Startup entry added or changed (Run key)"] = ("A program set something to start when you sign in.",
            "Fine if you just installed or set up an app. Otherwise check what will start with Windows."),
        ["File added to a Startup folder"] = ("A file was put in a Startup folder. It will run at every sign-in.", "Fine if you just installed an app. Otherwise check the file name."),
        ["Scheduled task created from command line"] = ("A scheduled task was created with schtasks.exe. Installers do this. Malware does too, to survive restarts.",
            "Check the command line for what the task runs."),
        ["Executable launched from Downloads"] = ("A program started straight from your Downloads folder.", "Usually this is you running an installer. Worry only if you did not open it."),
        ["WMI persistence"] = ("A permanent WMI event subscription was created. Malware uses this to start itself quietly.",
            "Rare on a home PC. Check it, unless you know the software that did it."),
        ["Command line imitates FreeEDR's own scripts"] = ("A command pretends to be a FreeEDR program. Malware may try this to stay hidden.",
            "Check the program and what started it. Run a Microsoft Defender scan."),
    };

    public static readonly Dictionary<string, (string What, string Do)> Blades = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ioc"] = ("This file's fingerprint is on a public list of known malware.",
            "Scan it with Microsoft Defender (button below). Defender can remove it. Then block it."),
        ["yara"] = ("The file matches a pattern of known hacking tools or ransomware.",
            "Scan it with Microsoft Defender. Is it a security tool you installed? Then trust it."),
        ["sigma"] = ("The Windows log check found a risky pattern. It was logged earlier, maybe hours ago.",
            "Was it you, like installing software? Trust it. If not, block it."),
        ["wail2ban"] = ("A computer tried to sign in to this PC over the network. After repeated failures, FreeEDR blocks its address for a while.",
            "Unknown address? Block it for good. One of your own devices? Trust it."),
        ["cve"] = ("A Python package on this PC has a known security flaw. A newer version fixes it.",
            "Press Update now. A window opens and installs the fix."),
        ["patch"] = ("A newer version is available. Updates often fix security flaws.", "Press Update now."),
        ["system"] = ("Status message from FreeEDR itself.", ""),
        ["sweep"] = ("FreeEDR's start-up check found this among running or auto-start programs. It may be older than FreeEDR.",
            "Scan the file with Microsoft Defender. Unknown program? Ask the AI button or block it. Yours? Trust it."),
        ["network"] = ("A program on this PC reached an address on a threat list. FreeEDR only reports it. Nothing was blocked.",
            "Don't know why it goes there? Scan the program with Defender. Use the reputation buttons below. A service you trust? Trust the address."),
        ["clipboard"] = ("Something dangerous was put on your clipboard.", "Do not paste it until you know where it came from."),
        ["exposure"] = ("A port into this PC is open to other networks. Anyone the firewall lets through can connect, maybe from the internet.",
            "Not used from outside? Close it. Used from outside? Prefer a VPN and strong passwords."),
    };

    public static readonly Dictionary<string, (string What, string Do)> DefenderKinds = new(StringComparer.OrdinalIgnoreCase)
    {
        ["malware"] = ("Microsoft Defender found malware and handled it, usually by quarantine.",
            "Nothing to do. Windows Security, Protection history shows the details. Sure it is a false alarm? Trust it."),
        ["own"] = ("Microsoft Defender flagged one of FreeEDR's own programs. New programs often get such false alarms.",
            "Defender skips FreeEDR's engine since installation. A FreeEDR file removed? Run FreeEDR Setup again. Do not trust the threat name in Defender. That would hide real malware too."),
        ["asr"] = ("Microsoft Defender blocked a risky action.", "Know and need this program? Trust it."),
        ["cfa"] = ("Ransomware protection stopped an app from changing your protected folders.", "Know the app? Trust it."),
        ["asr-audit"] = ("Microsoft Defender would have blocked this action. It only watches now, so nothing was stopped.",
            "Know this program? Trust it so it is not listed again. Otherwise check the program."),
        ["cfa-audit"] = ("Ransomware protection would have stopped this app changing your protected folders. It only watches now.",
            "Know the app? Trust it. If not, check it. Ransomware changes many files quickly."),
    };

    public static (string What, string Do) For(Rec? e)
    {
        if (e is null) return ("", "");
        if (e.T("rule") && Rules.TryGetValue(e.S("rule"), out var r)) return r;
        if (Defender.IsOwnAlert(e)) return DefenderKinds["own"];
        if (Ps.Eq(e.S("blade"), "defender") && DefenderKinds.TryGetValue(e.S("kind"), out var d)) return d;
        if (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "cracked"))
            return ("An address failed to sign in several times, then got in. The password may have been guessed.",
                    "Not you? Change that password now and block the address. Limit Remote Desktop to your network or VPN.");
        if (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "spray"))
            return ("Many addresses are guessing one account's password. Each stays under the ban limit.",
                    "Use a long, unique password for that account. Close Remote Desktop and file sharing to the internet.");
        if (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "lockout"))
            return ("Windows locked an account after too many wrong passwords.",
                    "Did you mistype it? Then nothing to do. If not, someone is guessing that password.");
        if (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "login"))
            return ("Someone signed in to this PC from the internet. The password was right.",
                    "Was it you, maybe from your phone? Answer \"Yes, it was me\". If not, block the address. Then change that password.");
        if (Ps.Eq(e.S("blade"), "realtime") && Rules.TryGetValue(e.S("title"), out var t)) return t;
        if (Ps.Eq(e.S("blade"), "clipboard") && ClipboardRules.Hints.TryGetValue(e.T("rule") ? e.S("rule") : e.S("title"), out var c)) return c;
        if (Ps.Eq(e.S("blade"), "network") && Ps.Eq(e.S("kind"), "vpn"))
            return e.T("list")
                ? ("This PC's VPN tunnel goes to an address on a threat list. Everything in the tunnel passes it.",
                   "Ask your company or VPN provider if this is their gateway. If it is, trust the address.")
                : ("This PC opened a VPN tunnel. Its gateway is not on any threat list.",
                   "Started this VPN yourself? Nothing to do. If not, find which program opened it.");
        return Blades.TryGetValue(e.S("blade"), out var b) ? b : ("", "");
    }
}
