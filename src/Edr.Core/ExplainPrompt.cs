using System.Text;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static class ExplainPrompt
{
    public const string Header = "=== SYSTEM & FREEEDR CONTEXT ===";

    public const string UserInstruction =
        "I am not a computer expert. Answer in this exact format, short short short, plain words, no jargon:\n" +
        "1. SHOULD I WORRY? Yes / Maybe / No - one sentence why.\n" +
        "2. CHANCE IT IS SAFE (false alarm): a percentage, and the one or two facts that decide it.\n" +
        "3. WHAT HAPPENED, step by step like for a 10-year-old: which program started which, what it touched (files, settings, network address and port) and what it tried to achieve. Did it succeed? (FreeEDR only detects; it did not block it.)\n" +
        "4. WHY IT WAS FLAGGED: what normally causes this, and what triggered it here.\n" +
        "5. WHAT TO DO NOW: 1-3 simple steps. Should I trust it in FreeEDR (Trust), only hide this alert (Ignore), or flag it as a threat (Flag as threat), and why.\n" +
        "6. PICTURE: make ONE image (generate a picture; if you cannot make images, draw it as an SVG or Mermaid diagram) that tells the WHOLE story of this alert so a beginner understands it in 10 seconds. " +
        "Use every fact above and skip nothing important: each program as a box with its name, its PID and its FULL file path; arrows numbered 1, 2, 3... in time order for \"started\", \"wrote / changed\", \"read\" and \"connected to\"; " +
        "every file, registry key or setting it touched, with its full path; every network connection with the remote address, port, protocol (TCP/UDP), direction (in / out), the PID and program that made it, and who owns the address if known; " +
        "the user account (as written above) and the time. Colors: RED = the suspicious step, YELLOW = unusual, GREEN = normal Windows or a trusted program. " +
        "Put one short plain-words caption under each step (for example \"Word started PowerShell\"), a one-line legend, and a big title that says what happened. Big readable text, no jargon in the captions. Write paths and addresses exactly as given, keeping the placeholders (X, %USERPROFILE%, <user>...).\n" +
        "If you need more facts to decide, ask me at most 3 simple yes/no questions, or give me one command to run, say exactly where (\"PowerShell as administrator\" or \"Command Prompt\"), and ask me to paste the whole output back.\n" +
        "Only go into detail if I ask.";

    public sealed record Provider(string Id, string Name, string Url, string[] Markers, string[] InputHints);

    public static readonly Provider[] Providers =
    [
        new("gemini", "Google Gemini (free)", "https://gemini.google.com/app", ["Gemini"], ["Enter a prompt", "Ask Gemini", "prompt"]),
        new("claude", "Claude (Anthropic)", "https://claude.ai/new", ["Claude"], ["Write your prompt", "How can I help", "Reply to Claude", "prompt"]),
        new("chatgpt", "ChatGPT (OpenAI)", "https://chatgpt.com/", ["ChatGPT"], ["prompt-textarea", "Ask anything", "Message ChatGPT", "prompt"]),
        new("copilot", "Microsoft Copilot", "https://copilot.microsoft.com/", ["Copilot"], ["userInput", "Message Copilot", "prompt"]),
    ];

    public static string ButtonTip(string provider) =>
        $"Opens {provider} in your browser, waits until its message box is ready, pastes the whole story of this alert (your account, PC name, e-mail addresses and secrets hidden) and sends it. It asks for a plain answer and a simple picture of what happened.";

    public static Provider ProviderOf(string? id) => Providers.FirstOrDefault(p => p.Id == id) ?? Providers[0];

    private static readonly Regex EmailRx = new(@"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b", RegexOptions.CultureInvariant);

    private static readonly Regex MachineSidRx = new(@"\bS-1-5-21-\d+-\d+-\d+(?=-\d+\b|\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly HashSet<string> WellKnownAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        "SYSTEM", "LOCAL SERVICE", "LocalService", "NETWORK SERVICE", "NetworkService", "Administrator", "Administrators", "Guest", "DefaultAccount",
        "WDAGUtilityAccount", "ANONYMOUS LOGON", "NT AUTHORITY", "BUILTIN", "NT SERVICE", "Window Manager", "Font Driver Host", "WORKGROUP", "-", "N/A",
    };

    public static string Private(string text, string? userName = null, string? machineName = null, IEnumerable<string>? accounts = null, string? profile = null)
    {
        var t = SecretScrub.Text(text);
        t = PromptMask.Folders(t, profile, userName);
        t = EmailRx.Replace(t, "<email>");
        t = MachineSidRx.Replace(t, "S-1-5-21-<this-PC>");
        if (machineName is { Length: > 1 })
            t = Regex.Replace(t, $@"\b{Regex.Escape(machineName)}\b", "<this-PC>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (userName is { Length: > 1 })
            t = Word(userName).Replace(t, "<user>");
        var n = 0;
        foreach (var (domain, name) in (accounts ?? []).Select(SplitAccount).Where(a => a.Name.Length > 1).DistinctBy(a => (a.Domain.ToUpperInvariant(), a.Name.ToUpperInvariant())))
        {
            if (domain.Length > 1 && !WellKnownAccounts.Contains(domain) && !Ps.Eq(domain, machineName ?? "")) t = Word(domain).Replace(t, "<domain>");
            if (WellKnownAccounts.Contains(name) || Ps.Eq(name, userName ?? "") || name.EndsWith('$')) continue;
            var label = $"<account-{++n}>";
            t = Word(name).Replace(t, label);
        }
        return PromptMask.Ips(t);
    }

    private static Regex Word(string s) =>
        new($@"(?<![A-Za-z0-9_.-]){Regex.Escape(s)}(?![A-Za-z0-9_-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static (string Domain, string Name) SplitAccount(string account)
    {
        var a = (account ?? "").Trim();
        var i = a.LastIndexOf('\\');
        if (i >= 0) return (a[..i].Trim(), a[(i + 1)..].Trim());
        var at = a.IndexOf('@');
        return at > 0 ? ("", a[..at].Trim()) : ("", a);
    }

    public static IEnumerable<string> AccountsIn(Rec e, IReadOnlyList<Rec>? related) =>
        new[] { e }.Concat(related ?? []).SelectMany(r => new[] { r.S("user"), r.S("targetUser"), r.S("subjectUser") }).Where(s => s.Length > 0);

    public static string Build(Rec e, DateTimeOffset now, IReadOnlyList<Rec>? related = null, string? userName = null, string? machineName = null) =>
        Private(BuildRaw(e, now, related), userName ?? Environment.UserName, machineName ?? Environment.MachineName, AccountsIn(e, related),
                userName is null ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) : null);

    private static string BuildRaw(Rec e, DateTimeOffset now, IReadOnlyList<Rec>? related)
    {
        var sb = new StringBuilder();
        sb.AppendLine(Header);
        sb.AppendLine("Application: FreeEDR (Free single-PC EDR + Wail2Ban for Windows)");
        sb.AppendLine("Detection Model: Detect-only (FreeEDR detects, explains and logs; it never stops, deletes or quarantines files outside of Wail2Ban firewall bans).");
        sb.AppendLine("What it protects: one Windows 10/11 home PC. Parts: Running programs (Sysmon real-time rules), Malware (malware fingerprints, YARA, Microsoft Defender), Sigma (event-log scan), Network & sign-ins (network sign-ins, Wail2Ban bans), Updates.");
        sb.AppendLine($"Machine Local Time: {now:yyyy-MM-dd HH:mm:ss zzz} (UTC offset: {now:zzz})");
        sb.AppendLine(PromptMask.Legend);
        sb.AppendLine();

        sb.AppendLine("=== DETECTED INCIDENT TELEMETRY ===");
        sb.AppendLine($"Blade (Module): {e.S("blade")} ({Catalog.BladeNames.GetValueOrDefault(e.S("blade"), e.S("blade"))})");
        sb.AppendLine($"Alert Title: {e.S("title")}");
        if (e.T("rule") && e.S("rule") != e.S("title")) sb.AppendLine($"Rule Name: {e.S("rule")}");
        sb.AppendLine($"Severity: {e.S("severity")}");
        sb.AppendLine($"Event Logged Time: {e.S("time")}");
        if (e.T("eventTime")) sb.AppendLine($"Original Event Time: {e.S("eventTime")}");

        var sigma = Ps.Eq(e.S("blade"), "sigma");
        var prog = sigma ? SigmaProcess.Of(e).Image : e.S("process");
        var par = ActionBuilder.ParentOf(e);
        if (prog.Length > 0) sb.AppendLine($"Target / Process: {prog}");
        if (par.Length > 0) sb.AppendLine($"Started By (Parent): {par}");
        var anc = e.Strings("ancestors");
        if (anc.Count > 0) sb.AppendLine($"Process Ancestor Chain: {string.Join(" -> ", anc)}");
        var lineage = ActionBuilder.Lineage(e);
        if (lineage.Count > 0)
        {
            sb.AppendLine("Process chain, top (oldest) to bottom (this alert), full path and PID:");
            var n = 1;
            foreach (var (path, pid) in lineage) sb.AppendLine($"  {n++}. {path}{(pid.Length > 0 ? $"  (PID {pid})" : "  (PID not recorded)")}");
        }
        if (e.T("user")) sb.AppendLine($"User Account: {e.S("user")}");
        if (e.T("ip")) sb.AppendLine($"Network Address: {e.S("ip")} ({Ip.NetLabel(e.S("ip"))})");
        if (e.T("sha256")) sb.AppendLine($"File SHA256: {e.S("sha256")}");
        if (e.T("threat")) sb.AppendLine($"Threat: {e.S("threat")}");
        if (e.T("sysmonId")) sb.AppendLine($"Sysmon Event ID: {e.S("sysmonId")}");
        if (e.T("eventId")) sb.AppendLine($"Windows Event ID: {e.S("eventId")}");
        if (e.T("detail")) sb.AppendLine($"Command / Telemetry Details:\n{e.S("detail")}");
        sb.AppendLine($"FreeEDR's own first guess: {Plain.Title(e)}. Goal it suggests: {Plain.Goal(e)}.");
        var (what, todo) = Hints.For(e);
        if (what.Length > 0) sb.AppendLine($"FreeEDR's explanation: {what}");
        if (todo.Length > 0) sb.AppendLine($"FreeEDR's advice: {todo}");
        sb.AppendLine();

        sb.AppendLine("=== EVERY RECORDED FIELD OF THIS ALERT ===");
        foreach (var (k, v) in e.Obj)
        {
            if (k.StartsWith('_') || !Ps.Truthy(v)) continue;
            var text = Ps.Str(v);
            sb.AppendLine(text.Contains('\n') ? $"{k}:\n{text}" : $"{k}: {text}");
        }
        sb.AppendLine();

        var chain = IncidentChain.Build(e);
        if (chain.Count > 0)
        {
            sb.AppendLine("=== CHAIN OF EVENTS (oldest first) ===");
            var i = 1;
            foreach (var n in chain) sb.AppendLine($"{i++}. [{n.Kind}] {n.Title}: {ModelBuilder.Short(n.Detail, 600)}{(n.Note.Length > 0 ? $" ({ModelBuilder.Short(n.Note, 400)})" : "")}");
            sb.AppendLine();
        }

        if (related is { Count: > 0 })
        {
            sb.AppendLine("=== RECENT SURROUNDING / RELATED LOGS ===");
            foreach (var r in related)
            {
                var rprog = Ps.Eq(r.S("blade"), "sigma") ? SigmaProcess.Of(r).Image : r.S("process");
                var detail = r.S("detail");
                if (detail.Length == 0 && r.T("ip")) detail = $"IP: {r.S("ip")}";
                else if (r.T("ip")) detail += $" | IP: {r.S("ip")}";
                var rpar = ActionBuilder.ParentOf(r);
                sb.AppendLine($"[{r.S("time")}] [{r.S("blade")}] [{r.S("severity")}] {r.S("title")}{(rprog.Length > 0 ? $" | Process: {rprog}" : "")}{(rpar.Length > 0 ? $" | Parent: {rpar}" : "")}{(r.T("user") ? $" | User: {r.S("user")}" : "")}{(detail.Length > 0 ? $" | Detail: {ModelBuilder.Short(detail, 1000)}" : "")}");
            }
            sb.AppendLine();
        }

        if (e.T("ip") && related is { Count: > 0 })
        {
            var ip = e.S("ip");
            var same = related.Where(r => Ps.Eq(r.S("ip"), ip)).ToList();
            if (same.Count > 0)
            {
                sb.AppendLine($"=== ACTIVITY FROM {ip} ===");
                foreach (var g in same.GroupBy(r => r.S("title")).OrderByDescending(g => g.Count()))
                {
                    var times = g.Select(r => r.S("time")).Where(t => t.Length > 0).Order(StringComparer.Ordinal).ToList();
                    sb.AppendLine($"{g.Count()} x {g.Key}{(times.Count > 0 ? $" (first {times[0]}, last {times[^1]})" : "")}");
                }
                sb.AppendLine();
            }
        }

        sb.AppendLine("=== USER QUESTION & INSTRUCTIONS ===");
        sb.AppendLine(UserInstruction);

        return sb.ToString();
    }
}
