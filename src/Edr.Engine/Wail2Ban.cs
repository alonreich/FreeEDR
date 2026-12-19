using System.Globalization;
using System.Net.NetworkInformation;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class Wail2Ban(Context ctx)
{
    private sealed class Attempt(DateTime time, string source)
    {
        public readonly DateTime Time = time;
        public readonly string Source = source;
        public bool Paired;
    }

    public const double TwinSeconds = 3;
    private readonly SignInWatch _signIns = new();
    private sealed class Strike { public int Count; public double Epoch; }

    private readonly Dictionary<string, List<Attempt>> _attempts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<(string Ip, long Seq)> _order = new();
    private readonly Dictionary<string, long> _orderSeq = new(StringComparer.OrdinalIgnoreCase);
    private long _seq;
    private readonly Dictionary<string, Strike> _strikes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _loginSeen = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _selfIps = new(StringComparer.OrdinalIgnoreCase);
    private bool _strikesDirty;
    private DateTime _lastStrikesSave = DateTime.Now;
    private bool _capWarned;

    public const string ReportedKey = "w2bReported";
    public const int MaxReported = 5000;
    private readonly Dictionary<string, long> _reported = new(StringComparer.OrdinalIgnoreCase);
    private bool _reportedDirty;
    private DateTime _lastReportedSave = DateTime.MinValue;

    public const int MaxActiveBans = 2000;
    public static readonly TimeSpan FullListAlertEvery = TimeSpan.FromHours(1);
    internal int MaxBans { get; init; } = MaxActiveBans;
    private int _bansQueued;
    private DateTime _fullListAlert = DateTime.MinValue;

    public int TrackedIps => _attempts.Count;
    public int BansQueued => Volatile.Read(ref _bansQueued);

    private static double Epoch() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;

    public void UpdateSelfIps()
    {
        _selfIps.Clear();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                foreach (var a in ni.GetIPProperties().UnicastAddresses)
                    if (Ip.Normalize(a.Address.ToString()) is { } n) _selfIps.Add(n);
        }
        catch (NetworkInformationException e) { ctx.Log.Warn($"Could not read local IPs: {e.Message}"); }
    }

    public bool IsSelf(string ip) => _selfIps.Contains(ip) || (ip.Contains('/') && _selfIps.Any(s => Ip.Overlaps(s, ip)));

    public string? Whitelisted(string ip) => ctx.Excl["wail2ban"].FirstOrDefault(w => Ip.Overlaps(ip, w.Str("cidr")))?.Str("cidr");

    public string BanKey(string ip)
    {
        if (!Ip.IsV6(ip) || Ip.IsPrivate(ip)) return ip;
        var net = Ip.Network(ip, Ip.V6BanPrefix);
        if (net is null || IsSelf(net) || Whitelisted(net) is not null) return ip;
        return net;
    }

    public void ReadStrikes()
    {
        _strikes.Clear();
        ReadReported();
        var file = File.Exists(ctx.Paths.StrikesFile) ? ctx.Paths.StrikesFile : File.Exists(ctx.Paths.StrikesFile + ".bak") ? ctx.Paths.StrikesFile + ".bak" : null;
        if (file is null) return;
        try
        {
            foreach (var line in (JsonFile.ReadText(file, throwOnError: true) ?? "").Split('\n'))
            {
                var p = line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 2 || !int.TryParse(p[1], out var c) || Ip.NormalizeBanTarget(p[0]) is null) continue;
                var ep = p.Length >= 3 && double.TryParse(p[2], NumberStyles.Float, CultureInfo.InvariantCulture, out var e) ? e : Epoch();
                _strikes[p[0]] = new Strike { Count = c, Epoch = ep };
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { ctx.Log.Warn($"Failed to read strikes from {file}: {e.Message}"); }
    }

    private void ReadReported()
    {
        _reported.Clear();
        if (ctx.State.GetObject(ReportedKey) is not { } o) return;
        foreach (var (ip, v) in o)
            if (Ip.NormalizeBanTarget(ip) is { } n && long.TryParse(Ps.Str(v), NumberStyles.Integer, CultureInfo.InvariantCulture, out var ticks) && ticks > 0)
                _reported[n] = ticks;
    }

    private void SaveReported(bool force)
    {
        if (!_reportedDirty) return;
        if (!force && (DateTime.Now - _lastReportedSave).TotalSeconds < 30) return;
        var o = new JsonObject();
        foreach (var (ip, ticks) in _reported) o[ip] = ticks.ToString(CultureInfo.InvariantCulture);
        ctx.State.Set(ReportedKey, o);
        ctx.State.Save();
        _reportedDirty = false;
        _lastReportedSave = DateTime.Now;
    }

    private void MarkReported(string ip, DateTime lastFailure)
    {
        if (_reported.Count >= MaxReported && !_reported.ContainsKey(ip))
            _reported.Remove(_reported.MinBy(kv => kv.Value).Key);
        _reported[ip] = lastFailure.Ticks;
        _reportedDirty = true;
        SaveReported(force: false);
    }

    public void SaveStrikes(bool force = false)
    {
        _strikesDirty = true;
        if (!force && (DateTime.Now - _lastStrikesSave).TotalSeconds < 30) return;
        var text = string.Concat(_strikes.Select(kv => $"{kv.Key} {kv.Value.Count} {kv.Value.Epoch.ToString(CultureInfo.InvariantCulture)}\r\n"));
        try { JsonFile.WriteTextAtomic(ctx.Paths.StrikesFile, text); _strikesDirty = false; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { ctx.Log.Error($"Save-Strikes failed: {e.Message}"); }
        _lastStrikesSave = DateTime.Now;
    }

    public int StrikesOf(string ip) => _strikes.TryGetValue(ip, out var s) ? s.Count : 0;

    public (double Seconds, int Strike) BanDuration(string ip)
    {
        var now = Epoch();
        var count = 0;
        if (_strikes.TryGetValue(ip, out var s))
        {
            count = s.Count;
            var decay = (int)Math.Floor((now - s.Epoch) / 86400);
            if (decay > 0) count = Math.Max(0, count - decay);
        }
        count++;
        _strikes[ip] = new Strike { Count = count, Epoch = now };
        SaveStrikes();
        var cap = Ip.IsPrivate(ip) ? ctx.Cfg.Wail2Ban.MaxBanPrivateSec : ctx.Cfg.Wail2Ban.MaxBanPublicSec;
        return (Math.Min(Math.Pow(5, count) * 60, cap), count);
    }

    public void AddFailure(string rawIp, string source, DateTime when, bool replay, string user = "")
    {
        if (ctx.State.IsPaused("wail2ban")) return;
        var address = Ip.Normalize(rawIp);
        if (address is null || address is "0.0.0.0" or "255.255.255.255" or "::" || _selfIps.Contains(address) || Whitelisted(address) is not null) return;
        var ip = BanKey(address);
        if (replay && _strikes.TryGetValue(ip, out var st) && when <= DateTimeOffset.FromUnixTimeMilliseconds((long)(st.Epoch * 1000)).LocalDateTime) return;
        if (replay && _reported.TryGetValue(ip, out var rep) && when.Ticks <= rep) return;

        var window = ctx.Cfg.Wail2Ban.WindowSeconds;
        var cutoff = DateTime.Now.AddSeconds(-window);
        if (_attempts.TryGetValue(ip, out var list)) list.RemoveAll(a => a.Time < cutoff);
        else
        {
            if (_attempts.Count >= ctx.Cfg.Wail2Ban.MaxTrackedIps)
            {
                while (_order.Count > 0)
                {
                    var oldest = _order.Dequeue();
                    if (!IsCurrent(oldest)) continue;
                    _attempts.Remove(oldest.Ip);
                    _orderSeq.Remove(oldest.Ip);
                    if (!_capWarned) { ctx.Log.Warn($"Wail2Ban tracked IP cap ({ctx.Cfg.Wail2Ban.MaxTrackedIps}) reached; evicting oldest IPs"); _capWarned = true; }
                    break;
                }
            }
            _attempts[ip] = list = [];
            _orderSeq[ip] = ++_seq;
            _order.Enqueue((ip, _seq));
        }
        if (list.Any(a => a.Time == when && Ps.Eq(a.Source, source))) return;
        if (list.FirstOrDefault(a => !a.Paired && !Ps.Eq(a.Source, source) && Math.Abs((a.Time - when).TotalSeconds) <= TwinSeconds) is { } twin)
        {
            twin.Paired = true;
            return;
        }
        list.Add(new Attempt(when, source));
        _signIns.Failure(ip, user, when);
        if (!replay && _signIns.CheckSpray(user, DateTime.Now) is { } spray) SprayFound(spray, source);
        var limit = ctx.Cfg.Wail2Ban.FailCount;
        if (list.Count >= limit)
        {
            Ban(ip, list.Count, list.Max(a => a.Time));
            _attempts.Remove(ip);
        }
        else if (!replay)
        {
            var extra = new JsonObject { ["ip"] = ip, ["kind"] = "fail", ["source"] = source };
            if (ip != address) extra["address"] = address;
            ctx.Event("wail2ban", "Low", $"Failed network logon from {address}",
                      detail: $"Failure {list.Count} of {limit} within {window / 60} minutes (source: {source}).{GroupNote(ip, address)}", extra: extra);
        }
    }

    private bool IsCurrent((string Ip, long Seq) o) => _attempts.ContainsKey(o.Ip) && _orderSeq.TryGetValue(o.Ip, out var s) && s == o.Seq;

    private static string GroupNote(string key, string address) =>
        key == address ? "" : $" IPv6 addresses of one network ({key}) are counted and blocked together, so an attacker cannot dodge the count by changing address.";

    private void Ban(string ip, int count, DateTime lastFailure)
    {
        if (Whitelisted(ip) is { } why) { ctx.Log.Warn($"{ip} reached {count} failed logons but is whitelisted ({why})"); return; }
        var scope = Ip.IsPrivate(ip) ? "private/LAN address" : ip.Contains('/') ? "public internet network" : "public internet address";
        if (!ctx.Cfg.Wail2Ban.Block)
        {
            ctx.Log.Audit($"Password guessing from {ip} ({count} failed logons) - report only, not blocked");
            ctx.Event("wail2ban", "Medium", $"Password guessing from {ip} ({count} failed logons)",
                      detail: $"Wail2Ban is set to report only, so the address was not blocked. Source is a {scope}.",
                      extra: new() { ["ip"] = ip, ["kind"] = "guess", ["threshold"] = true });
            MarkReported(ip, lastFailure);
            return;
        }
        var job = "ban:" + ip;
        if (ctx.Enforcer.IsPending(job) || Firewall.HasBan(ip)) { ctx.Log.Warn($"{ip} already blocked"); return; }
        if (Firewall.BanCount + BansQueued >= MaxBans)
        {
            ListFull(ip, count, scope);
            return;
        }
        var (seconds, strike) = BanDuration(ip);
        var expire = DateTime.Now.AddSeconds(seconds).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        Interlocked.Increment(ref _bansQueued);
        if (!ctx.Enforcer.Post(job, () => AddBan(ip, count, strike, seconds, expire, scope)))
        {
            Interlocked.Decrement(ref _bansQueued);
            ctx.Log.Error($"Firewall work queue full: {ip} was not blocked");
            ctx.Event("wail2ban", "High", $"Failed to block {ip}", detail: "FreeEDR's firewall work queue is full (a very large attack); the address was not blocked.", extra: new() { ["ip"] = ip });
        }
    }

    private void AddBan(string ip, int count, int strike, double seconds, string expire, string scope)
    {
        try
        {
            Firewall.AddBan(ip, expire);
            var msg = $"Blocked {ip} until {expire} ({count} failed logons, strike {strike})";
            ctx.Log.Audit(msg);
            ctx.AppEvent(msg, 1000);
            ctx.Event("wail2ban", "Medium", $"Blocked {ip} after {count} failed logons", detail: $"Blocked for {Format.Duration(seconds)} (strike {strike}), until {expire}. Source is a {scope}.",
                      extra: new() { ["ip"] = ip, ["expires"] = expire, ["strike"] = strike, ["threshold"] = true });
        }
        catch (Exception e) when (e is IOException or ArgumentException or System.ComponentModel.Win32Exception)
        {
            var msg = $"Could not add firewall block for {ip}: {e.Message}";
            ctx.Log.Error(msg);
            ctx.AppEvent(msg, 1001, 1);
            ctx.Event("wail2ban", "High", $"Failed to block {ip}", detail: msg, extra: new() { ["ip"] = ip });
        }
        finally { Interlocked.Decrement(ref _bansQueued); }
    }

    private void ListFull(string ip, int count, string scope)
    {
        ctx.Log.Warn($"Password guessing from {ip} ({count} failed logons) not blocked: {MaxBans} addresses are already blocked");
        ctx.Event("wail2ban", "Medium", $"Password guessing from {ip} ({count} failed logons)",
                  detail: $"Not blocked: Wail2Ban already blocks {MaxBans} addresses, its upper limit. Source is a {scope}.",
                  extra: new() { ["ip"] = ip, ["kind"] = "guess", ["threshold"] = true, ["listFull"] = true });
        if (DateTime.Now - _fullListAlert < FullListAlertEvery) return;
        _fullListAlert = DateTime.Now;
        ctx.Event("wail2ban", "High", "Wail2Ban's block list is full",
                  detail: $"{MaxBans} addresses are blocked at once (a large, spread-out attack). New attackers are reported but not blocked until bans expire. " +
                          "Close the attacked service to the internet (Remote Desktop: allow it only on the LAN or through a VPN).",
                  extra: new() { ["kind"] = "health", ["limit"] = MaxBans });
    }

    private void SprayFound(Spray s, string source)
    {
        var how = s.Speed == "fast" ? $"within {SignInRules.FastWindow.TotalHours:0} hour" : $"within {SignInRules.SlowWindow.TotalHours:0} hours";
        var blocking = ctx.Cfg.Wail2Ban.Block;
        ctx.Log.Audit($"Spread-out password guessing against {s.User}: {s.Failures} failures from {s.Ips.Count} addresses {how}");
        ctx.Event("wail2ban", "Critical", $"Password guessing against account {s.User} from {s.Ips.Count} addresses",
                  detail: $"{s.Failures} wrong passwords for {s.User} from {s.Ips.Count} different addresses {how} (last via {source}). Each address stayed under the ban limit, which is how spread-out attacks hide. " +
                          (blocking ? "All of them are being blocked." : "Blocking is off, so none were blocked.") + $" Addresses: {string.Join(", ", s.Ips.Take(20))}{(s.Ips.Count > 20 ? ", ..." : "")}",
                  extra: new() { ["kind"] = "spray", ["user"] = s.User, ["ips"] = string.Join(",", s.Ips), ["speed"] = s.Speed });
        if (!blocking) return;
        foreach (var ip in s.Ips)
        {
            Ban(ip, s.Failures, DateTime.Now);
            _attempts.Remove(ip);
        }
    }

    private bool Cracked(string ip, string user, string how, DateTime when)
    {
        var key = BanKey(ip);
        if (_signIns.FailuresBeforeSuccess(key, when) is not (> 0 and var n)) return false;
        ctx.Log.Audit($"Successful {how} as {user} from {ip} after {n} failed sign-ins");
        ctx.Event("wail2ban", "Critical", $"Signed in after {n} wrong passwords: {user} from {ip}",
                  detail: $"{how}. This address failed to sign in {n} times in the last {SignInRules.CrackedWindow.TotalHours:0} hours, then succeeded: the password may have been guessed. If it was not you, change this account's password now and ban the address.",
                  extra: new() { ["ip"] = ip, ["kind"] = "cracked", ["user"] = user, ["failures"] = n });
        return true;
    }

    public void SshEvent(EventRecord r, bool replay)
    {
        if (SignInRules.ParseSsh(r["payload"]) is not { } line) return;
        if (!line.Success) { AddFailure(line.Ip, "OpenSSH", r.Time, replay, line.User); return; }
        if (replay || ctx.State.IsPaused("wail2ban")) return;
        if (_selfIps.Contains(line.Ip) || Whitelisted(line.Ip) is not null) return;
        if (Cracked(line.Ip, line.User, $"SSH ({line.Method})", r.Time)) return;
        if (Ip.IsPrivate(line.Ip)) return;
        RemoteLogin(line.Ip, line.User, $"SSH sign-in ({line.Method})", "", $"SSH sign-in with {line.Method}.", "ssh", r.Time);
    }

    public void SqlFailure(EventRecord r, bool replay)
    {
        var values = r.Data.Values.ToList();
        if (SignInRules.SqlClientIp(values) is not { } ip) return;
        AddFailure(ip, "SQL Server", r.Time, replay, SignInRules.SqlUser(values));
    }

    public void Lockout(EventRecord r)
    {
        if (ctx.State.IsPaused("wail2ban")) return;
        var user = r["TargetUserName"];
        var from = r["TargetDomainName"] is { Length: > 0 } c && c != "-" ? c : "unknown";
        ctx.Log.Audit($"Account {user} locked out (caller: {from})");
        if (SignInRules.IsLocalCaller(from, Environment.MachineName))
        {
            ctx.Event("wail2ban", "Info", $"Account {user} was locked after wrong passwords typed at this PC",
                      detail: $"Windows locked the account after repeated wrong passwords typed at this PC ({from}). Nothing came from the network.",
                      extra: new() { ["kind"] = "lockout", ["user"] = user, ["caller"] = from, ["local"] = true });
            return;
        }
        ctx.Event("wail2ban", "High", $"Account {user} was locked after too many wrong passwords",
                  detail: $"Windows locked the account after repeated wrong passwords. Caller computer: {from}. If you did not mistype it yourself, someone is guessing this account's password.",
                  extra: new() { ["kind"] = "lockout", ["user"] = user, ["caller"] = from });
    }

    public void LogonSuccess(EventRecord r)
    {
        if (ctx.State.IsPaused("wail2ban")) return;
        var ip = IpFrom(r, fallback: false);
        if (ip is null || _selfIps.Contains(ip) || Whitelisted(ip) is not null) return;
        var user = $"{r["TargetDomainName"]}\\{r["TargetUserName"]}".Trim('\\');
        var how = r["LogonType"] == "10" ? "Remote Desktop" : "network logon (file sharing, or Remote Desktop with NLA)";
        if (Cracked(ip, user, how, r.Time)) return;
        if (Ip.IsPrivate(ip)) return;
        var proc = r["ProcessName"] is { Length: > 0 } pn && pn != "-" ? pn : "";
        RemoteLogin(ip, user, how, proc, $"{how}. Workstation: {r["WorkstationName"]}. Authentication: {r["AuthenticationPackageName"]}.", r["LogonType"], r.Time);
    }

    private void RemoteLogin(string ip, string user, string how, string proc, string detail, string logonType, DateTime when)
    {
        var key = $"{ip}|{user}";
        if (_loginSeen.TryGetValue(key, out var seen) && (DateTime.Now - seen).TotalMinutes < 30) return;
        _loginSeen[key] = DateTime.Now;
        ctx.Log.Audit($"Successful {how} as {user} from public IP {ip}");
        var logins = ctx.State.Seen(LoginSeenKey);
        logins.Add(LoginKey(ip, when.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture)));
        ctx.State.SetSeen(LoginSeenKey, logins, 2000);
        if (ctx.State.Seen(Scanner.VpnGatewaysKey) is var gw && (gw.Contains(ip) || gw.Contains(Ip.Normalize(ip) ?? ip)))
        {
            ctx.Event("wail2ban", "Low", $"Sign-in as {user} through your VPN ({ip})", proc, detail + " The address is a VPN gateway this PC uses.",
                      new() { ["ip"] = ip, ["kind"] = "login", ["user"] = user, ["logonType"] = logonType, ["viaVpn"] = true });
            return;
        }
        ctx.Event("wail2ban", "High", $"Successful login as {user} from {ip} (public internet)", proc, detail,
                  new() { ["ip"] = ip, ["kind"] = "login", ["user"] = user, ["logonType"] = logonType });
    }

    public const string LoginSeenKey = "loginSeen";

    public static string LoginKey(string ip, string minute) => $"{Ip.Normalize(ip) ?? ip}|{minute}";

    public static string? IpFrom(EventRecord r, bool fallback = true)
    {
        foreach (var k in new[] { "IpAddress", "IPString", "ClientIP", "ClientAddress", "Address" })
            if (Ip.Normalize(r[k]) is { } n) return n;
        if (!fallback) return null;
        foreach (var v in r.Data.Values)
        {
            var m = Ps.Rx(@"(\d{1,3}(\.\d{1,3}){3})").Match(v);
            if (m.Success && Ip.Normalize(m.Groups[1].Value) is { } n) return n;
        }
        return null;
    }

    public void SyncRecentFailures()
    {
        foreach (var r in EventSubscription.Query("Security", "(EventID=4625)", TimeSpan.FromSeconds(ctx.Cfg.Wail2Ban.WindowSeconds)))
            if (IpFrom(r, fallback: false) is { } ip) AddFailure(ip, "Security", r.Time, replay: true);
    }

    public void Housekeeping()
    {
        var cutoff = DateTime.Now.AddSeconds(-ctx.Cfg.Wail2Ban.WindowSeconds);
        foreach (var k in _attempts.Keys.ToList())
        {
            _attempts[k].RemoveAll(a => a.Time < cutoff);
            if (_attempts[k].Count == 0) _attempts.Remove(k);
        }
        if (_attempts.Count < ctx.Cfg.Wail2Ban.MaxTrackedIps) _capWarned = false;
        if (_order.Count > _attempts.Count * 2 + 1000)
        {
            var keep = _order.Where(IsCurrent).ToList();
            _order.Clear();
            foreach (var k in keep) _order.Enqueue(k);
            foreach (var k in _orderSeq.Keys.Where(k => !_attempts.ContainsKey(k)).ToList()) _orderSeq.Remove(k);
        }
        var now = Epoch();
        foreach (var (k, s) in _strikes.ToList())
        {
            var decay = (int)Math.Floor((now - s.Epoch) / 86400);
            var decayed = decay > 0 ? Math.Max(0, s.Count - decay) : s.Count;
            if (decayed == 0 && now - s.Epoch >= 604_800) { _strikes.Remove(k); _strikesDirty = true; }
        }
        foreach (var (k, t) in _loginSeen.ToList()) if ((DateTime.Now - t).TotalMinutes >= 30) _loginSeen.Remove(k);
        _signIns.Prune(DateTime.Now);
        if (_strikesDirty) SaveStrikes(force: true);
        var oldest = DateTime.Now.AddDays(-7).Ticks;
        foreach (var k in _reported.Where(kv => kv.Value < oldest).Select(kv => kv.Key).ToList()) { _reported.Remove(k); _reportedDirty = true; }
        SaveReported(force: true);
    }

    public void ExpireBans()
    {
        try
        {
            var now = DateTime.Now;
            foreach (var b in Firewall.BanRules())
            {
                if (b.Expires is not { } exp || exp >= now) continue;
                bool removed;
                lock (ctx.FirewallGate)
                    removed = Firewall.KnownBans().FirstOrDefault(k => Ps.Eq(k.Ip, b.Ip)) is { Expires: { } still } && still < now && Firewall.RemoveBan(b.Ip);
                if (!removed) continue;
                ctx.Log.Audit($"Ban expired, unblocked {b.Ip}");
                ctx.AppEvent($"Removed IP {b.Ip} from firewall rules", 2000);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { ctx.Log.Error($"Expired-ban cleanup failed: {e.Message}"); }
    }

    public JsonArray BannedList()
    {
        var list = new JsonArray();
        var now = DateTime.Now;
        try
        {
            foreach (var b in Firewall.KnownBans().OrderBy(b => b.Ip, StringComparer.OrdinalIgnoreCase))
            {
                if (b.Expires is { } exp && exp < now) continue;
                list.Add((JsonNode)new JsonObject
                {
                    ["ip"] = b.Ip,
                    ["expires"] = b.Permanent ? "Permanent" : b.Expires?.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) ?? "",
                    ["strikes"] = StrikesOf(b.Ip), ["private"] = Ip.IsPrivate(b.Ip), ["permanent"] = b.Permanent,
                });
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { ctx.Log.Error($"Reading the ban list failed: {e.Message}"); }
        return list;
    }

    public void RepairPermanentBans()
    {
        List<(string Id, string Ip, bool RecordedOnly)> todo;
        lock (ctx.Gate)
        {
            if (!ctx.Cfg.Wail2Ban.Block) return;
            todo = ctx.Blocks.Items.Where(b => b.Str("blade") == "wail2ban" && b.Str("ip").Length > 0).Select(b => (b.Str("id"), b.Str("ip"), !b.Truthy("enforce"))).ToList();
        }
        var enforced = new List<(string Id, string Ip)>();
        foreach (var (id, ip, recordedOnly) in todo)
        {
            lock (ctx.FirewallGate)
            {
                if (!StillBanned(id, ip)) continue;
                if (Firewall.HasBan(ip))
                {
                    if (!recordedOnly) continue;
                    try { Firewall.MakePermanent(ip); } catch (Exception e) when (e is IOException or ArgumentException) { continue; }
                }
                else
                {
                    try { Firewall.AddBan(ip, "never"); }
                    catch (Exception e) when (e is IOException or ArgumentException) { ctx.Log.Warn($"Could not re-apply the block for {ip}: {e.Message}"); continue; }
                }
            }
            if (!recordedOnly) { ctx.Log.Audit($"Re-applied permanent block for {ip}"); continue; }
            enforced.Add((id, ip));
        }
        if (enforced.Count == 0) return;
        lock (ctx.Gate)
        {
            foreach (var (id, ip) in enforced)
            {
                if (ctx.Blocks.Items.FirstOrDefault(b => b.Str("id") == id) is not { } b) continue;
                b["enforce"] = true;
                b["note"] = EnforcedLaterNote;
                ctx.Log.Audit($"Blocked {ip} permanently: banned by the user while Wail2Ban was report-only, blocking is now on");
                ctx.AppEvent($"Blocked {ip} permanently (by user, blocking turned on)", 1000);
                ctx.Event("wail2ban", "Info", $"Blocked {ip} permanently", detail: EnforcedLaterNote, extra: new() { ["ip"] = ip, ["kind"] = "verdict" });
            }
            ctx.Blocks.Save();
        }
    }

    private bool StillBanned(string id, string ip)
    {
        lock (ctx.Gate)
            return ctx.Cfg.Wail2Ban.Block && ctx.Blocks.Items.Any(b => b.Str("id") == id && b.Str("ip") == ip);
    }

    public const string RecordedOnlyNote =
        "Banned by you while Wail2Ban is set to report only: not blocked now. It is blocked permanently in Windows Firewall as soon as you turn blocking on.";

    public const string EnforcedLaterNote =
        "Banned by you while Wail2Ban was set to report only; blocking is now on, so it is blocked permanently in Windows Firewall.";

    public void ApplyRdpIpv6Setting() => ctx.Enforcer.Post("rdp-ipv6", ApplyRdpIpv6Now);

    private void ApplyRdpIpv6Now()
    {
        try
        {
            if (ctx.Cfg.Wail2Ban.Block && ctx.Cfg.Wail2Ban.BlockRdpIpv6) Firewall.AddRdpIpv6Blocks();
            else Firewall.RemoveRdpIpv6Blocks();
        }
        catch (Exception e) when (e is IOException or System.ComponentModel.Win32Exception) { ctx.Log.Error($"IPv6 RDP block rules: {e.Message}"); }
    }

    public void Forget(string ip)
    {
        _strikes.Remove(ip);
        _attempts.Remove(ip);
        if (_reported.Remove(ip)) { _reportedDirty = true; SaveReported(force: true); }
        SaveStrikes(force: true);
    }
}

internal static class Format
{
    public static string Duration(double seconds)
    {
        var t = TimeSpan.FromSeconds(seconds);
        if (t.TotalDays >= 1) return t.TotalDays.ToString("0.#", CultureInfo.InvariantCulture) + " days";
        if (t.TotalHours >= 1) return t.TotalHours.ToString("0.#", CultureInfo.InvariantCulture) + " hours";
        return t.TotalMinutes.ToString("0", CultureInfo.InvariantCulture) + " minutes";
    }
}
