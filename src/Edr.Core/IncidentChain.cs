namespace Edr.Core;

public sealed record ChainNode(string Kind, string Title, string Detail, string Note = "");

public static class IncidentChain
{
    public static List<ChainNode> Build(Rec e, string parentGuess = "")
    {
        var nodes = new List<ChainNode>();
        var blade = e.S("blade").ToLowerInvariant();
        if (blade == "network")
        {
            if (e.T("process")) nodes.Add(new("process", Ps.Leaf(e.S("process")), e.S("process"), e.T("pid") ? $"PID {e.S("pid")}" : ""));
            if (e.T("adapter")) nodes.Add(new("network", NetIdentity.CleanAdapter(e.S("adapter")), e.S("vpnKind"), e.T("localIp") ? $"Tunnel address {e.S("localIp")}" : "VPN / IPsec tunnel"));
            var dest = e.T("destHost") ? e.S("destHost") : e.S("destIp") + (e.T("destPort") ? $":{e.S("destPort")}" : "");
            nodes.Add(new("target", dest, e.T("owner") ? e.S("owner") : "Internet", e.T("list") ? $"On the threat list \"{e.S("list")}\"" : "Not on a threat list"));
            nodes.Add(Outcome(e));
            return nodes;
        }
        if (blade == "clipboard")
        {
            nodes.Add(new("process", e.T("process") ? Ps.Leaf(e.S("process")) : "Unknown program", e.S("process"), "Put the text on the clipboard"));
            nodes.Add(new("action", Plain.Title(e), e.S("excerpt"), "Copied text"));
            if (e.T("foreground") && !Ps.Eq(e.S("foreground"), e.S("process"))) nodes.Add(new("process", Ps.Leaf(e.S("foreground")), e.S("foreground"), "Window in front at the time"));
            nodes.Add(Outcome(e));
            return nodes;
        }
        if (blade == "wail2ban" || blade == "exposure")
        {
            if (e.T("ip")) nodes.Add(new("network", e.S("ip"), Ip.NetLabel(e.S("ip")), "Another computer"));
            var how = e.T("logonType") ? $"Sign-in type {e.S("logonType")}" : "Network";
            if (e.T("port")) how = $"Port {e.S("port")}";
            nodes.Add(new("action", Plain.Title(e), ModelBuilder.Short(e.S("detail"), 300), how));
            if (e.T("user")) nodes.Add(new("target", e.S("user"), "Account on this PC"));
            nodes.Add(Outcome(e));
            return nodes;
        }

        var sigma = blade == "sigma";
        var sp = sigma ? SigmaProcess.Of(e) : null;
        var proc = sigma ? sp!.Image : e.S("process");
        var parent = sigma ? sp!.Parent : e.S("parent");
        var anc = e.Strings("ancestors");
        if (parent == "-") parent = "";
        void Proc(string path, string note)
        {
            if (nodes.Count > 0 && nodes[^1].Kind == "process" && Ps.Eq(nodes[^1].Detail, path))
            {
                nodes[^1] = nodes[^1] with { Note = note.Length > 0 ? note : nodes[^1].Note, Title = nodes[^1].Title + " (ran itself again)" };
                return;
            }
            nodes.Add(new("process", Ps.Leaf(path), path, note));
        }
        var ancPids = e["ancestorPids"] is System.Text.Json.Nodes.JsonArray ap ? ap.Select(x => Ps.Str(x)).ToList() : [];
        for (var i = anc.Count - 1; i >= 0; i--)
            if (anc[i].Length > 0) Proc(anc[i], (i < ancPids.Count && ancPids[i].Length > 0 ? $"PID {ancPids[i]} · " : "") + "Started the next one");
        if (parent.Length == 0 && anc.Count == 0 && e.T("parentPid"))
            nodes.Add(parentGuess.Length > 0
                ? new("process", Ps.Leaf(parentGuess), parentGuess, $"PID {e.S("parentPid")} · already closed; name taken from an earlier alert")
                : new("process", $"Process {e.S("parentPid")}", "", "Already closed: Windows did not record its name, and FreeEDR was not running to see it"));
        if (parent.Length > 0)
            Proc(parent, ((e.T("parentPid") ? $"PID {e.S("parentPid")}" : "") + (e.T("parentResolved") ? " (found by FreeEDR)" : "")).Trim());
        if (proc.Length > 0)
        {
            var who = new List<string>();
            if (e.T("pid")) who.Add($"PID {e.S("pid")}");
            if (e.T("user")) who.Add(e.S("user"));
            if (e.T("integrity")) who.Add($"{e.S("integrity")} rights");
            Proc(proc, string.Join(" · ", who));
        }
        var cmd = sigma ? sp!.CmdLine : e.I("sysmonId") == 1 ? StripNotes(e.S("detail")) : "";
        if (cmd.Length > 0) nodes.Add(new("command", "Command it ran", ModelBuilder.Short(cmd, 400), Decode(cmd) is { Length: > 0 } d ? "Decoded: " + ModelBuilder.Short(d, 300) : ""));
        var target = Target(e);
        if (target is not null) nodes.Add(target);
        nodes.Add(new("goal", "What it tried to do", Plain.Goal(e)));
        nodes.Add(Outcome(e));
        return nodes;
    }

    private static ChainNode Outcome(Rec e)
    {
        var (now, future) = Plain.Outcome(e);
        return new("outcome", now, future);
    }

    private static ChainNode? Target(Rec e)
    {
        switch (e.I("sysmonId"))
        {
            case 3:
            {
                var host = e.S("destHost");
                var where = $"{(e.T("destIp") ? e.S("destIp") : "?")}:{e.S("destPort")}";
                return new("network", host.Length > 0 && host != "-" ? host : where, $"{e.S("protocol")} connection to {where}" + (e.T("srcPort") ? $" from local port {e.S("srcPort")}" : ""),
                           e.T("destIp") ? Ip.NetLabel(e.S("destIp")) : "");
            }
            case 8 or 10: return new("target", Ps.Leaf(e.S("target")), e.T("target") ? e.S("target") : e.S("detail"), e.T("targetPid") ? $"PID {e.S("targetPid")}" : "Another process");
            case 11: return new("file", Ps.Leaf(e.S("target")), e.T("target") ? e.S("target") : e.S("detail"), "File written");
            case 12 or 13 or 14: return new("registry", "Registry", ModelBuilder.Short(e.S("detail"), 400), e.T("eventType") ? e.S("eventType") : "Setting changed");
            case 6: return new("file", "Driver", e.S("detail"), "Loaded into Windows");
        }
        if (Ps.Eq(e.S("blade"), "sigma") && Ps.Rx(@"RegKey:\s*([^\xA6]+)").Match(e.S("detail")) is { Success: true } rk)
            return new("registry", "Registry", rk.Groups[1].Value.Trim(), "Setting changed");
        if (Ps.Eq(e.S("blade"), "defender") && e.T("path") && !Ps.Eq(Defender.PathFrom($"Path: {e.S("path")}"), Defender.PathFrom($"Path: {e.S("process")}")))
            return new("file", Ps.Leaf(e.S("path")), e.S("path"), e.S("kind").StartsWith("cfa", StringComparison.OrdinalIgnoreCase) ? "Protected place" : "File Defender flagged");
        return null;
    }

    public static string StripNotes(string detail) =>
        string.Join("\n", detail.Split('\n').Where(l => !l.StartsWith("YARA could not check", StringComparison.Ordinal) && !l.StartsWith("The program's behaviour is allowed", StringComparison.Ordinal))).Trim();

    public static string Decode(string cmd)
    {
        var m = Ps.Rx(@"(?i)\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+""?([A-Za-z0-9+/=]{8,})").Match(cmd);
        if (!m.Success) return "";
        try
        {
            var b = Convert.FromBase64String(m.Groups[1].Value);
            var s = System.Text.Encoding.Unicode.GetString(b);
            return s.Any(c => c == '\0') ? System.Text.Encoding.UTF8.GetString(b) : s.Trim();
        }
        catch (FormatException) { return ""; }
    }
}
