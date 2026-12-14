using System.Globalization;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class Commands(Context ctx, Wail2Ban w2b, Scanner scanner)
{
    public const int InboxPerTenMinutes = 20;
    private readonly RateLimit _inbox = new(InboxPerTenMinutes, TimeSpan.FromMinutes(10));
    private readonly LogThrottle _quiet = new(TimeSpan.FromMinutes(1));
    public long InboxLimited => _inbox.Refused;

    public void RunQueued(CommandIntake intake)
    {
        for (var i = 0; i < 50 && intake.TryDequeue(out var r); i++)
        {
            if (!r.Trusted && !_inbox.Take("inbox"))
            {
                _quiet.Warn(ctx.Log, "inbox-limit", $"inbox\\ request '{r.Cmd.Str("action")}' discarded: more than {InboxPerTenMinutes} inbox requests in 10 minutes");
                continue;
            }
            if (!r.Trusted) r.Cmd["user"] = "a local account (inbox)";
            try { Execute(r.Cmd, r.Trusted); }
            catch (Exception e) { ctx.Log.Error($"Command failed: {e.Message}"); }
        }
    }

    public string LastNote { get; private set; } = "";

    public bool LastFailed { get; private set; }

    public bool Execute(JsonObject cmd, bool trusted)
    {
        LastNote = "";
        LastFailed = false;
        return Run(cmd, trusted);
    }

    private static string Short(string s) => s.Length <= 64 ? s : s[..64] + "...";

    private bool NotDone(string why)
    {
        LastFailed = true;
        LastNote = why;
        return false;
    }

    private void Refuse(string title, string why)
    {
        ctx.Event("system", "Medium", title, detail: why, extra: new() { ["kind"] = "status" });
        NotDone(why);
    }

    private bool Run(JsonObject cmd, bool trusted)
    {
        var action = cmd.Str("action");
        if (!trusted && !PatternRules.InboxActions.Contains(action)) { _quiet.Warn(ctx.Log, "unelevated", $"Ignored '{Short(action)}' from an unelevated caller (needs admin)"); return false; }
        if (action != "batch" && !PatternRules.IsValidOp(cmd)) { _quiet.Warn(ctx.Log, trusted ? "invalid-admin" : "invalid", $"Refused invalid '{Short(action)}' request"); return false; }
        var user = cmd.Str("user").Length > 0 ? cmd.Str("user") : "administrator";
        switch (action)
        {
            case "pause":
            {
                var b = cmd.Str("blade");
                var m = cmd.Int("minutes");
                var until = m > 0 ? DateTime.Now.AddMinutes(m).ToString("s", CultureInfo.InvariantCulture) : Catalog.UntilResumed;
                ctx.State.Set(b + "PausedUntil", until);
                ctx.State.Save();
                if (b is "edr" or "sigma" or "cve") scanner.Stop($"{b} paused");
                var dur = m > 0 ? $"{m}m" : "indefinite";
                ctx.Audit("PAUSE", b, user, $"[DURATION: {dur}] [UNTIL: {until}]", $"Forensic Audit: Rubric '{b}' paused for {dur} by '{user}'. Until: {until}");
                ctx.Event("system", "Medium", $"{Catalog.PauseNames.GetValueOrDefault(b, b)} paused {(m > 0 ? $"for {m} minutes" : "until you resume it")}",
                          detail: $"Forensic Audit: Rubric {b} paused for {dur} by {user} until {until}",
                          extra: new() { ["kind"] = "audit", ["rubric"] = b, ["action"] = "pause", ["user"] = user, ["duration"] = dur, ["until"] = until });
                break;
            }
            case "resume":
            {
                var b = cmd.Str("blade");
                if (ctx.State.PausedUntil(b).Length == 0) return true;
                ctx.State.Set(b + "PausedUntil", null);
                ctx.State.Save();
                ctx.Audit("RESUME", b, user, "[DURATION: 0] [UNTIL: NOW]", $"Forensic Audit: Rubric '{b}' resumed by '{user}'");
                ctx.Event("system", "Info", $"{Catalog.PauseNames.GetValueOrDefault(b, b)} resumed", detail: $"Forensic Audit: Rubric {b} resumed by {user}",
                          extra: new() { ["kind"] = "audit", ["rubric"] = b, ["action"] = "resume", ["user"] = user });
                break;
            }
            case "scan-now":
            {
                var (started, why) = scanner.StartManual();
                if (!started) return NotDone(why);
                LastNote = why;
                break;
            }
            case "block":
                Flag(cmd);
                if (LastFailed) return false;
                break;
            case "unblock":
                Unflag(cmd.Str("id"));
                if (LastFailed) return false;
                break;
            case "batch":
                if (cmd["ops"] is not JsonArray ops || ops.Count > PatternRules.MaxBatch) { ctx.Log.Warn("Refused batch (missing or over the cap)"); return false; }
                var all = true;
                foreach (var op in ops.OfType<JsonObject>())
                {
                    if (!PatternRules.BatchActions.Contains(op.Str("action"))) continue;
                    op["user"] = user;
                    all &= Run(op, trusted);
                }
                return all;
            case "unban": Unban(Ip.NormalizeBanTarget(cmd.Str("ip"))!); break;
            case "close-door" or "open-door":
            {
                var port = cmd.Int("port");
                var close = cmd.Str("action") == "close-door";
                var service = Doors.ServiceOf(port);
                try
                {
                    var ok = ctx.FirewallChange(() => { if (close) { Firewall.CloseDoor(port); return true; } return Firewall.OpenDoor(port); });
                    if (!ok) return NotDone($"Windows Firewall did not remove the rule that closes port {port}. The reason is in the engine log.");
                }
                catch (Exception e) when (e is IOException or ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    ctx.Log.Warn($"Firewall: {(close ? "closing" : "opening")} port {port} failed: {e.Message}");
                    return NotDone($"Windows Firewall did not {(close ? "close" : "open")} port {port}: {e.Message}");
                }
                ctx.Audit(close ? "CLOSE-DOOR" : "OPEN-DOOR", $"port {port}", user, $"[SERVICE: {service}]", $"Forensic Audit: port {port} ({service}) {(close ? "closed" : "opened again")} by '{user}'");
                ctx.Event("system", "Info", close ? $"Port {port} closed ({service})" : $"Port {port} opened again ({service})",
                          detail: close ? $"A Windows Firewall rule now blocks port {port} on every network. Open it again in Settings > Closed ports."
                                        : $"FreeEDR's Windows Firewall rule for port {port} was removed. Other firewall rules decide again whether it is reachable.",
                          extra: new() { ["kind"] = "audit", ["port"] = port, ["action"] = cmd.Str("action"), ["user"] = user });
                break;
            }
            case "limit-rdp":
            {
                var keep = cmd["keep"] is JsonArray ka ? ka.Select(Ps.Str).Where(RdpScope.IsValidKeep).Take(RdpScope.MaxKeep).ToList() : [];
                try
                {
                    if (!ctx.FirewallChange(() => { Firewall.LimitRdp(keep); return true; })) return NotDone("Windows Firewall did not limit Remote Desktop. The reason is in the engine log.");
                }
                catch (Exception e) when (e is IOException or ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    ctx.Log.Warn($"Firewall: limiting Remote Desktop failed: {e.Message}");
                    return NotDone($"Windows Firewall did not limit Remote Desktop: {e.Message}");
                }
                var kept = keep.Count > 0 ? string.Join(", ", keep) : "none";
                ctx.Audit("LIMIT-RDP", "port 3389", user, $"[KEEP: {kept}]", $"Forensic Audit: Remote Desktop limited to the local network and {kept} by '{user}'");
                ctx.Event("system", "Info", "Remote Desktop limited to your own network",
                          detail: $"A Windows Firewall rule now blocks port 3389 from the internet. Still allowed: your local network{(keep.Count > 0 ? $" and {kept}" : "")}. Undo it in Settings > Closed ports.",
                          extra: new() { ["kind"] = "audit", ["port"] = RdpScope.Port, ["action"] = "limit-rdp", ["user"] = user });
                break;
            }
            case "exclude":
                Exclude(cmd, user);
                if (LastFailed) return false;
                break;
            case "unexclude":
                if (!Unexclude(cmd.Str("id"), user)) return NotDone("Microsoft Defender did not remove the allow: it is still active and stays listed. The reason is in Activity > Messages.");
                break;
            case "note":
            {
                var extra = new JsonObject { ["kind"] = cmd.Str("kind"), ["by"] = user };
                if (cmd.Str("tool").Length > 0) extra["tool"] = cmd.Str("tool");
                if (cmd.ContainsKey("ok")) extra["ok"] = cmd.Truthy("ok");
                ctx.Event("system", cmd.Str("severity"), cmd.Str("title"), cmd.Str("process"), cmd.Str("detail"), extra);
                break;
            }
            case "restore":
            {
                var ip = cmd.Str("ip");
                var ok = ip.Length > 0 ? ctx.FirewallChange(() => Firewall.RemoveEnforceBlock(ip)) : false;
                var msg = ip.Length > 0 ? (ok ? $"{ip} is no longer blocked" : $"{ip} could not be unblocked") : "";
                if (ip.Length == 0)
                {
                    var r = ctx.Outside(() =>
                    {
                        try { return Enforcement.Restore(ctx.Paths.EnforceQuarantineDir, cmd.Str("id")); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return (false, ex.Message, (JsonObject?)null); }
                    });
                    ok = r.Item1; msg = r.Item2;
                }
                ctx.Audit("RESTORE", "enforce", user, msg, $"Forensic Audit: '{user}' restored an item Enforce had stopped");
                ctx.Event("system", ok ? "Info" : "Medium", ok ? "Restored after Enforce" : "Could not restore after Enforce", detail: msg,
                          extra: new() { ["kind"] = "audit", ["action"] = "restore", ["user"] = user, ["quarantineId"] = cmd.Str("id").Length > 0 ? cmd.Str("id") : null });
                if (!ok) return NotDone(msg);
                LastNote = "done";
                break;
            }
            case "set-config" when trusted:
            {
                var req = (JsonObject)cmd["config"]!;
                var cfg = EdrConfig.Load(ctx.Paths.ConfigFile, strict: true);
                if (EdrConfig.FeedEditProblem(req.Str("iocFeedUrl"), cfg.IocFeedUrl) is { Length: > 0 } why) return NotDone(why);
                var next = cfg.Applied(req);
                next.Save(ctx.Paths.ConfigFile);
                ctx.Guard.Sealed(ctx.Paths.ConfigFile);
                ctx.Audit("SET-CONFIG", "settings", user, JsonFile.ToText(EdrConfig.Redacted(req), false), $"Forensic Audit: settings changed by '{user}'");
                LastNote = "done";
                break;
            }
            default: ctx.Log.Warn($"Command '{action}' is handled by the control helper, not the engine"); return false;
        }
        return true;
    }

    private void Flag(JsonObject cmd)
    {
        var blade = cmd.Str("blade");
        var entry = new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString("N"), ["added"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), ["blade"] = blade,
            ["title"] = cmd.Str("title"), ["image"] = "", ["sha256"] = "", ["ip"] = "", ["enforce"] = false, ["quarantine"] = "", ["note"] = "", ["hits"] = 0,
        };
        switch (blade)
        {
            case "realtime" or "ioc" or "yara":
            {
                var img = cmd.Str("image");
                if (ctx.Blocks.Items.Any(b => Ps.Eq(b.Str("image"), img))) return;
                entry["image"] = img; entry["sha256"] = cmd.Str("sha256");
                entry["note"] = "Flagged as a threat by you. FreeEDR only detects: the program was not stopped or moved. Scan it with Microsoft Defender, which can remove it.";
                break;
            }
            case "sigma":
                if (ctx.Blocks.Items.Any(b => b.Str("blade") == "sigma" && b.Str("title") == entry.Str("title"))) return;
                entry["note"] = "Confirmed as a threat by you.";
                break;
            case "wail2ban":
            {
                var ip = Ip.NormalizeBanTarget(cmd.Str("ip"))!;
                if (ctx.Blocks.Items.Any(b => b.Str("ip") == ip)) return;
                if (w2b.IsSelf(ip)) { Refuse($"{ip} was not banned", $"{ip} is one of this PC's own addresses, so Wail2Ban never bans it."); return; }
                if (w2b.Whitelisted(ip) is { } trusted)
                {
                    ctx.Log.Warn($"Cannot ban {ip}: it is in the trusted list ({trusted})");
                    Refuse($"{ip} was not banned", $"{ip} is in the trusted list ({trusted}). Untrust it under Trusted first.");
                    return;
                }
                entry["ip"] = ip;
                if (ctx.Cfg.Wail2Ban.Block)
                {
                    entry["enforce"] = true;
                    try { ctx.FirewallChange(() => Firewall.MakePermanent(ip)); }
                    catch (Exception e) when (e is IOException or ArgumentException)
                    {
                        var still = Firewall.HasBan(ip) ? " Its current temporary block stays in place." : "";
                        ctx.Event("wail2ban", "High", $"Failed to block {ip}", detail: e.Message + still, extra: new() { ["ip"] = ip });
                        LastFailed = true;
                        LastNote = $"Windows Firewall did not accept the permanent block for {ip}.{still}";
                        return;
                    }
                    entry["note"] = "Blocked permanently in Windows Firewall by you.";
                    ctx.AppEvent($"Blocked {ip} permanently (by user)", 1000);
                }
                else entry["note"] = Wail2Ban.RecordedOnlyNote;
                break;
            }
            default: return;
        }
        ctx.Blocks.Items.Add(entry);
        ctx.Blocks.Save();
        var what = entry.Str("image").Length > 0 ? entry.Str("image") : entry.Str("ip").Length > 0 ? entry.Str("ip") : entry.Str("title");
        var verb = blade == "wail2ban" && entry.Truthy("enforce") ? "Banned" : "Flagged";
        ctx.Log.Audit($"{verb} ({blade}) by user: {what} - {entry.Str("note")}");
        ctx.Event("system", "Info", $"{verb} by you: {(entry.Str("image").Length > 0 ? Ps.Leaf(entry.Str("image")) : what)}", detail: entry.Str("note"), extra: new() { ["kind"] = "verdict" });
    }

    private void Unflag(string id)
    {
        var hit = ctx.Blocks.Items.FirstOrDefault(b => b.Str("id") == id);
        if (hit is null) return;
        var note = "Removed.";
        var q = hit.Str("quarantine");
        if (q.Length > 0 && File.Exists(q))
        {
            var dest = hit.Str("image");
            if (File.Exists(dest)) dest += $".restored-{DateTime.Now:yyyyMMddHHmmss}";
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                File.Move(q, dest);
                note = $"Restored from quarantine to {dest}.";
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                ctx.Log.Error($"Restore from quarantine failed: {e.Message}");
                ctx.Event("system", "Medium", $"Could not restore {Ps.Leaf(hit.Str("image"))} from quarantine", detail: e.Message, extra: new() { ["kind"] = "status" });
                NotDone($"The verdict stays: the file could not be restored from quarantine ({e.Message}).");
                return;
            }
        }
        ctx.Blocks.Items.Remove(hit);
        ctx.Blocks.Save();
        if (hit.Str("blade") == "wail2ban" && hit.Str("ip").Length > 0)
        {
            ctx.FirewallChange(() => Firewall.RemoveBan(hit.Str("ip")));
            ctx.AppEvent($"Removed IP {hit.Str("ip")} from firewall rules", 2000);
        }
        var what = hit.Str("image").Length > 0 ? hit.Str("image") : hit.Str("ip").Length > 0 ? hit.Str("ip") : hit.Str("title");
        ctx.Log.Audit($"Verdict removed ({hit.Str("blade")}) by user: {what} - {note}");
        ctx.Event("system", "Info", $"Verdict removed by you: {(hit.Str("image").Length > 0 ? Ps.Leaf(hit.Str("image")) : what)}", detail: note, extra: new() { ["kind"] = "verdict" });
    }

    private void Unban(string ip)
    {
        foreach (var b in ctx.Blocks.Items.Where(b => b.Str("ip") == ip).ToList()) Unflag(b.Str("id"));
        ctx.FirewallChange(() => Firewall.RemoveBan(ip));
        w2b.Forget(ip);
        ctx.Log.Audit($"Unbanned {ip} by user");
        ctx.AppEvent($"Removed IP {ip} from firewall rules", 2000);
        ctx.Event("wail2ban", "Info", $"Unblocked {ip} (by you)", extra: new() { ["ip"] = ip, ["kind"] = "unban" });
    }

    private void Exclude(JsonObject c, string user)
    {
        switch (c.Str("blade"))
        {
            case "realtime":
            {
                var anc = c.Str("parent").Length > 0 ? Math.Clamp(c.Int("ancestors"), 1, Catalog.MaxAncestors) : 0;
                var f = new JsonObject
                {
                    ["rule"] = c.Str("rule").Length > 0 ? c.Str("rule") : "*", ["image"] = c.Str("image"), ["parent"] = c.Str("parent"), ["raw"] = c.Str("raw"),
                    ["signer"] = c.Str("signer"), ["parentSigner"] = c.Str("parentSigner"), ["ancestors"] = anc, ["detail"] = c.Str("detail"), ["profile"] = c.Str("profile"),
                };
                if (c.Str("match").Length > 0) f["match"] = c.Str("match");
                if (c.Str("chain").Length > 0) f["chain"] = c.Str("chain");
                if (ctx.Excl.Exists("realtime", f, ["rule", "image", "parent", "chain", "signer", "parentSigner", "detail", "match"])) return;
                ctx.Excl.Add("realtime", f, user);
                break;
            }
            case "ioc":
            {
                var f = new JsonObject { ["sha256"] = c.Str("sha256"), ["image"] = c.Str("image") };
                if (!ctx.Excl.Exists("ioc", f, ["sha256", "image"])) ctx.Excl.Add("ioc", f, user);
                break;
            }
            case "yara":
            {
                var f = new JsonObject { ["image"] = c.Str("image"), ["raw"] = c.Str("raw") };
                if (!ctx.Excl.Exists("yara", f, ["image"])) ctx.Excl.Add("yara", f, user);
                break;
            }
            case "sigma":
            {
                var f = new JsonObject { ["title"] = c.Str("title").Length > 0 ? c.Str("title") : "*", ["parent"] = c.Str("parent"), ["parentSigner"] = c.Str("parentSigner"), ["profile"] = c.Str("profile") };
                if (c.Str("image").Length > 0) f["image"] = c.Str("image");
                if (c.Str("detail").Length > 0) { f["detail"] = c.Str("detail"); f["match"] = c.Str("match"); }
                if (ctx.Excl.Exists("sigma", f, ["title", "parent", "parentSigner", "image", "detail", "match"])) return;
                ctx.Excl.Add("sigma", f, user);
                break;
            }
            case "cve":
            {
                var f = new JsonObject { ["cve"] = c.Str("cve"), ["package"] = c.Str("package") };
                if (!ctx.Excl.Exists("cve", f, ["cve", "package"])) ctx.Excl.Add("cve", f, user);
                break;
            }
            case "wail2ban":
            {
                var cidr = c.Str("cidr");
                if (!ctx.Excl.Exists("wail2ban", new() { ["cidr"] = cidr }, ["cidr"])) ctx.Excl.Add("wail2ban", new() { ["cidr"] = cidr, ["note"] = c.Str("note") }, user);
                foreach (var b in ctx.Blocks.Items.Where(b => b.Str("ip").Length > 0 && Ip.Overlaps(b.Str("ip"), cidr)).ToList()) Unflag(b.Str("id"));
                var inside = ctx.Outside(() => Firewall.BanRules()).Select(r => r.Ip).Where(ip => Ip.Overlaps(ip, cidr)).ToList();
                foreach (var b in inside) { ctx.FirewallChange(() => Firewall.RemoveBan(b)); w2b.Forget(b); }
                break;
            }
            case "network":
            {
                var f = c.Str("domain").Length > 0
                    ? new JsonObject { ["domain"] = c.Str("domain").Trim().ToLowerInvariant() }
                    : new JsonObject { ["cidr"] = NetFeeds.NormalizeCidr(c.Str("cidr")) ?? c.Str("cidr") };
                if (ctx.Excl.Exists("network", f, ["cidr", "domain"])) break;
                f["note"] = c.Str("note");
                ctx.Excl.Add("network", f, user);
                break;
            }
            case "defender":
            {
                var kind = c.Str("kind").Length > 0 ? c.Str("kind") : "asr";
                if (ctx.Excl["defender"].Any(x => Ps.Eq(x.Str("path"), c.Str("path")) && (x.Str("kind").Length > 0 ? x.Str("kind") : "asr") == kind)) break;
                var add = AddDefenderAllow;
                var (ok, err) = ctx.Outside(() => add(kind, c.Str("path")));
                if (ok) ctx.Excl.Add("defender", new() { ["kind"] = kind, ["path"] = c.Str("path"), ["note"] = c.Str("note") }, user);
                else
                {
                    ctx.Event("system", "Medium", "Could not add Defender exclusion", detail: $"{c.Str("path")} : {err}", extra: new() { ["kind"] = "status" });
                    NotDone($"Microsoft Defender did not accept the allow for {c.Str("path")}: {err}");
                }
                break;
            }
        }
    }

    internal Func<string, string, (bool Ok, string Error)> RemoveDefenderAllow { get; set; } = Defender.RemoveAllow;

    internal Func<string, string, (bool Ok, string Error)> AddDefenderAllow { get; set; } = Defender.AddAllow;

    private bool Unexclude(string id, string user)
    {
        var removeDefenderAllow = RemoveDefenderAllow;
        if (ctx.Excl.Find(id) is not { } hit) return true;
        if (hit.List == "defender")
        {
            var kind = hit.Entry.Str("kind").Length > 0 ? hit.Entry.Str("kind") : "asr";
            var (ok, err) = ctx.Outside(() => removeDefenderAllow(kind, hit.Entry.Str("path")));
            if (!ok)
            {
                ctx.Log.Error($"Remove Defender exclusion failed: {err}");
                ctx.Event("system", "Medium", "Could not untrust in Microsoft Defender", detail: $"{hit.Entry.Str("path")} ({kind}): {err}. It is still trusted in Defender and stays under Trusted; try again later.",
                          extra: new() { ["kind"] = "status" });
                return false;
            }
        }
        ctx.Excl.Remove(hit.List, hit.Entry, user);
        foreach (var dup in ctx.Excl[hit.List].Where(x => SameAllow(x, hit.Entry)).ToList()) ctx.Excl.Remove(hit.List, dup, user);
        return true;
    }

    internal static bool SameAllow(JsonObject a, JsonObject b)
    {
        static IEnumerable<(string, string)> Fields(JsonObject o) =>
            o.Where(kv => kv.Key is not ("id" or "added" or "note" or "raw" or "profile") && Ps.Truthy(kv.Value))
             .Select(kv => (kv.Key, Ps.Str(kv.Value).ToLowerInvariant())).OrderBy(t => t.Key, StringComparer.Ordinal);
        return Fields(a).SequenceEqual(Fields(b));
    }
}
