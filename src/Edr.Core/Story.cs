namespace Edr.Core;

public sealed record Story(string Actor, string Action, string Target)
{
    public const string NoActor = "Windows did not record the program";
    public const string Arrow = "  →  ";
    public const int MaxTarget = 160;

    public string Line => Target.Length > 0 ? $"{Actor}{Arrow}{Action}{Arrow}{Target}" : $"{Actor}{Arrow}{Action}";

    public static Dictionary<string, string> Fields(string? details)
    {
        var f = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in (details ?? "").Split('¦'))
        {
            var m = Ps.Rx(@":\s").Match(part);
            if (!m.Success) continue;
            f.TryAdd(part[..m.Index].Trim(), part[(m.Index + m.Length)..].Trim().TrimEnd('Â').Trim());
        }
        return f;
    }

    private static string Cut(string s) => ModelBuilder.Short(s.Replace('\n', ' ').Replace('\r', ' ').Trim(), MaxTarget);

    private static string Dest(string ip, string port, string host) =>
        ip.Length == 0 && host.Length == 0 ? "" : (host.Length > 0 && host != "-" ? $"{host} ({ip}{(port.Length > 0 ? ":" + port : "")})" : $"{ip}{(port.Length > 0 ? ":" + port : "")}");

    public static Story? Of(Rec e)
    {
        var blade = e.S("blade").ToLowerInvariant();
        return blade switch
        {
            "realtime" => Realtime(e),
            "sigma" => Sigma(e),
            "wail2ban" => SignIn(e),
            "network" => new(Who(e.S("process")), "connected to", Dest(e.S("destIp"), e.S("destPort"), e.S("destHost"))),
            "exposure" => new("Windows Firewall", "lets other networks reach", $"{(e.S("service").Length > 0 ? e.S("service") : "a service")} on port {e.S("port")}" + (e.S("profiles").Length > 0 ? $" ({e.S("profiles")} networks)" : "")),
            "clipboard" => new(Who(e.S("process")), "put risky text on the clipboard", Cut(e.S("excerpt"))),
            "ioc" or "yara" => new("Malware scan", "found a match in", Who(e.S("process"))),
            "defender" => new("Microsoft Defender", "found", e.T("path") ? e.S("path") : Who(e.S("process"))),
            _ => null,
        };
    }

    private static string Who(string path) => path.Length > 0 && Ps.Match(path, @"^([A-Za-z]:\\|\\\\)") ? path : path.Length > 0 && Ps.Match(path, @"\.exe$") ? path : NoActor;

    private static Story Realtime(Rec e)
    {
        var actor = Who(e.S("process"));
        var target = e.S("target");
        return e.I("sysmonId") switch
        {
            1 => new(actor, "ran the command", Cut(e.S("detail"))),
            3 => new(actor, "connected to", Dest(e.S("destIp"), e.S("destPort"), e.S("destHost"))),
            11 => new(actor, "created the file", Cut(target.Length > 0 ? target : e.S("detail"))),
            12 or 13 or 14 => new(actor, "changed the registry value", Cut(target.Length > 0 ? target : e.S("detail"))),
            8 or 10 => new(actor, "opened the memory of", Cut(target.Length > 0 ? target : e.S("detail"))),
            6 => new(actor, "loaded the driver", Cut(target.Length > 0 ? target : e.S("detail"))),
            _ => new(actor, "did", Cut(target.Length > 0 ? target : e.S("detail"))),
        };
    }

    private static Story Sigma(Rec e)
    {
        var f = Fields(e.S("detail"));
        var sp = SigmaProcess.Of(e);
        string V(params string[] keys) => keys.Select(k => f.GetValueOrDefault(k) ?? "").FirstOrDefault(v => v.Length > 0 && v != "-") ?? "";
        var actor = sp.Image.Length > 0 ? sp.Image : V("Path", "ScriptPath") is { Length: > 0 } script ? script : NoActor;
        if (e.S("title").Contains("Clear", StringComparison.OrdinalIgnoreCase) && V("Log", "Channel") is { Length: > 0 } log && sp.Image.Length == 0)
        {
            var who = V("SubjectUserName", "User");
            var pid = V("ClientProcessId");
            var by = who.Length > 0 ? who + (pid.Length > 0 ? $" (process {pid})" : "") : pid.Length > 0 ? $"Process {pid}" : NoActor;
            return new(by, "cleared the Windows log", log);
        }
        if (V("ScriptBlock") is { Length: > 0 } block) return new(actor == NoActor ? "A PowerShell script" : actor, "ran PowerShell code", Cut(block));
        if (V("TgtIP", "DestinationIp", "DestIp") is { Length: > 0 } ip) return new(actor, "connected to", Dest(ip, V("TgtPort", "DestinationPort", "DestPort"), V("TgtHost", "DestinationHostname")));
        if (V("RegKey", "TargetObject") is { Length: > 0 } key) return new(actor, "changed the registry value", Cut(key + (V("Details") is { Length: > 0 } d ? $" = {d}" : "")));
        if (V("TargetFilename", "File") is { Length: > 0 } file) return new(actor, "created the file", Cut(file));
        if (V("ServiceName") is { Length: > 0 } svc) return new(actor, "installed the service", Cut(svc + (V("ImagePath", "ServiceFileName") is { Length: > 0 } ipath ? $" ({ipath})" : "")));
        if (sp.CmdLine.Length > 0) return new(actor, "ran the command", Cut(sp.CmdLine));
        if (V("IpAddress", "SrcIP", "SourceAddress") is { Length: > 0 } src) return new($"A computer at {src}", "signed in as", V("TargetUserName", "User"));
        return new(actor, "did", Cut(e.S("title")));
    }

    private static Story SignIn(Rec e)
    {
        var from = e.S("ip").Length > 0 ? $"{e.S("ip")} ({Ip.NetLabel(e.S("ip"))})" : e.S("caller").Length > 0 ? $"Computer {e.S("caller")}" : "Unknown source";
        return e.S("kind") switch
        {
            "login" or "cracked" => new(from, "signed in as", e.S("user")),
            "lockout" => new(from, "locked out the account", e.S("user")),
            _ => new(from, "tried passwords for", e.S("user").Length > 0 ? e.S("user") : "an account"),
        };
    }
}
