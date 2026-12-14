using System.Text;
using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed record Technique(string Id, string Name)
{
    public string Text => $"{Id} {Name}";
    public string Url => $"https://attack.mitre.org/techniques/{Id.Replace('.', '/')}/";
}

public static class Attack
{
    private static readonly (string Pattern, string Id, string Name)[] Map =
    [
        (@"Silenttrinity|Msbuild", "T1127.001", "Trusted Developer Utilities: MSBuild"),
        (@"HackTool|CrackMapExec|Mimikatz|Cobalt ?Strike|Metasploit", "T1588.002", "Obtain Capabilities: Tool"),
        (@"LSASS|Credential dump|Password Dump|credential theft|SAM Hive|NTDS", "T1003", "OS Credential Dumping"),
        (@"Shadow cop|recovery tampering|VSS|Wbadmin|Bcdedit", "T1490", "Inhibit System Recovery"),
        (@"Defender tampering|Defender exclusion|FreeEDR or Sysmon tampering|Firewall", "T1562.001", "Impair Defenses: Disable or Modify Tools"),
        (@"Log (File )?Cleared|Event log cleared|Eventlog Cleared", "T1070.001", "Indicator Removal: Clear Windows Event Logs"),
        (@"Encoded|Base64|Obfuscat", "T1027", "Obfuscated Files or Information"),
        (@"Run key|RUN Key|Startup folder|Startup entry", "T1547.001", "Boot or Logon Autostart: Registry Run Keys / Startup Folder"),
        (@"download|Cradle|in-memory|Web Request|certutil|bitsadmin", "T1105", "Ingress Tool Transfer"),
        (@"WinAPI|PowerShell", "T1059.001", "Command and Scripting Interpreter: PowerShell"),
        (@"Winlogon", "T1547.004", "Boot or Logon Autostart: Winlogon Helper DLL"),
        (@"Scheduled task", "T1053.005", "Scheduled Task/Job: Scheduled Task"),
        (@"WMI persistence", "T1546.003", "Event Triggered Execution: WMI Event Subscription"),
        (@"IFEO|Debugger hijack", "T1546.012", "Event Triggered Execution: Image File Execution Options Injection"),
        (@"Service (Path|Installed|Creation)|New Service", "T1543.003", "Create or Modify System Process: Windows Service"),
        (@"Unsigned driver", "T1014", "Rootkit"),
        (@"mshta", "T1218.005", "System Binary Proxy Execution: Mshta"),
        (@"regsvr32", "T1218.010", "System Binary Proxy Execution: Regsvr32"),
        (@"rundll32", "T1218.011", "System Binary Proxy Execution: Rundll32"),
        (@"LOLBin", "T1218", "System Binary Proxy Execution"),
        (@"Office app started a shell", "T1204.002", "User Execution: Malicious File"),
        (@"from Downloads|from Downloads or Temp|Run Key from Download", "T1204.002", "User Execution: Malicious File"),
        (@"New user|admin group|User (Added|Created)|Group Membership", "T1136.001", "Create Account: Local Account"),
        (@"Logon from Public IP|Successful login", "T1133", "External Remote Services"),
        (@"locked|wrong password|password guess|brute", "T1110", "Brute Force"),
        (@"Remote Desktop|RDP", "T1021.001", "Remote Services: Remote Desktop Protocol"),
        (@"Inject", "T1055", "Process Injection"),
        (@"UAC Bypass", "T1548.002", "Abuse Elevation Control Mechanism: Bypass UAC"),
    ];

    public static Technique? Of(Rec e)
    {
        var blade = e.S("blade").ToLowerInvariant();
        if (blade == "clipboard") return Ps.Eq(e.S("rule"), ClipboardRules.AddressSwap) ? new("T1565.002", "Data Manipulation: Transmitted Data Manipulation") : new("T1204.004", "User Execution: Malicious Copy and Paste");
        if (blade == "network") return Ps.Eq(e.S("kind"), "vpn") ? null : new("T1071", "Application Layer Protocol");
        if (blade == "wail2ban") return e.S("kind") is "login" or "cracked" ? new("T1078", "Valid Accounts") : new("T1110", "Brute Force");
        if (blade == "exposure") return new("T1133", "External Remote Services");
        if (blade is "ioc" or "yara" or "defender") return new("T1204.002", "User Execution: Malicious File");
        var text = $"{e.S("rule")} {e.S("title")} {Ps.Leaf(e.S("process"))}";
        foreach (var (p, id, name) in Map) if (Ps.Match(text, p)) return new(id, name);
        return null;
    }

    public static JsonObject SiemRecord(Rec e)
    {
        var o = (JsonObject)e.Obj.DeepClone();
        o["plainTitle"] = Plain.Title(e);
        if (Story.Of(e) is { } s)
        {
            o["actor"] = s.Actor;
            o["action"] = s.Action;
            o["target"] = s.Target;
        }
        if (Of(e) is { } t)
        {
            o["attackId"] = t.Id;
            o["attackName"] = t.Name;
        }
        o["host"] = Environment.MachineName;
        o["product"] = "FreeEDR";
        return o;
    }

    public static string SiemLines(IEnumerable<Rec> events)
    {
        var sb = new StringBuilder();
        foreach (var e in events) sb.Append(SiemRecord(e).ToJsonString()).Append('\n');
        return sb.ToString();
    }
}
