using System.Globalization;
using System.Net.NetworkInformation;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class NetWatch(Context ctx) : IDisposable
{
    public static readonly TimeSpan Every = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan VpnEvery = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan RepeatAfter = TimeSpan.FromHours(24);
    public static readonly TimeSpan OwnerCacheDays = TimeSpan.FromDays(30);
    public const int MaxRemembered = 20_000;

    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;
    private string _lookupError = "";
    private volatile NetReputation _rep = NetReputation.Empty;
    private volatile JsonObject _status = new() { ["state"] = "starting" };
    private readonly Dictionary<string, DateTime> _alerted = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _dnsSeen = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool> _vpnSeen = new(StringComparer.OrdinalIgnoreCase);

    internal enum VpnReport { None, New, NowFlagged }

    internal static VpnReport VpnChange(Dictionary<string, bool> seen, string key, bool flagged)
    {
        if (!seen.TryGetValue(key, out var was)) { seen[key] = flagged; return VpnReport.New; }
        seen[key] = flagged;
        return flagged && !was ? VpnReport.NowFlagged : VpnReport.None;
    }
    private JsonArray _vpn = [];
    private DateTime _nextUpdate = DateTime.MinValue, _nextVpn = DateTime.MinValue, _listsStamp = DateTime.MinValue;
    private string _listError = "";
    private long _checked, _alerts;
    private JsonObject? _owners;

    public JsonObject Status() => (JsonObject)_status.DeepClone();

    public DateTime LastCycle { get; private set; } = DateTime.Now;

    public NetReputation Lists => _rep;

    public void Start()
    {
        Directory.CreateDirectory(ctx.Paths.NetRepDir);
        ReloadLists();
        _loop = Task.Run(() => LoopAsync(_stop.Token));
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await CycleAsync(ct); LastCycle = DateTime.Now; }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception e) { ctx.Log.Error($"Network watch failed: {e.GetType().Name}: {e.Message}"); }
            try { await Task.Delay(Every, ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    private readonly System.Collections.Concurrent.ConcurrentQueue<string> _ownerWanted = new();

    public void WantOwner(JsonObject alert)
    {
        var ip = alert.Str("destIp");
        if (ip.Length == 0 && Ps.Eq(alert.Str("blade"), "wail2ban") && Ps.Eq(alert.Str("kind"), "login")) ip = alert.Str("ip");
        if (ip.Length == 0 || alert.Str("owner").Length > 0 || !Lookups.IsPublicIp(ip) || _ownerWanted.Count > 200) return;
        _ownerWanted.Enqueue(ip);
    }

    private bool _ownersCaughtUp;

    private void CatchUpOwners()
    {
        if (_ownersCaughtUp) return;
        _ownersCaughtUp = true;
        try
        {
            var recent = new List<Rec>();
            new EventTail(ctx.Paths.EventsFile).ReadNew(recent, null, drainAll: true);
            foreach (var e in recent.Where(e => (Ps.Eq(e.S("blade"), "realtime") && e.T("destIp")) || (Ps.Eq(e.S("blade"), "wail2ban") && Ps.Eq(e.S("kind"), "login"))).TakeLast(100)) WantOwner(e.Obj);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { ctx.Log.Warn($"Owner catch-up skipped: {e.Message}"); }
    }

    private async Task LookUpWantedOwnersAsync(CancellationToken ct)
    {
        CatchUpOwners();
        for (var n = 0; n < 20 && _ownerWanted.TryDequeue(out var ip); n++)
            if (ctx.Cfg.Network.Lookup) await OwnerOfAsync(ip, ct);
    }

    private async Task CycleAsync(CancellationToken ct)
    {
        var cfg = ctx.Cfg.Network;
        var paused = ctx.State.IsPaused("edr");
        if (cfg.Update && DateTime.Now >= _nextUpdate) await UpdateListsAsync(ct);
        ReloadIfChanged();
        await LookUpWantedOwnersAsync(ct);
        if (!cfg.Watch || paused)
        {
            Publish(cfg.Watch ? "paused" : "off");
            return;
        }
        var procs = new Dictionary<int, string>();
        string ImageOf(int pid)
        {
            if (pid <= 4) return pid == 4 ? "System" : "";
            if (!procs.TryGetValue(pid, out var p)) procs[pid] = p = Win32.ImageAndStart(pid).Path;
            return p;
        }
        var conns = NetTable.TcpConnections();
        foreach (var c in conns)
        {
            if (!Lookups.IsPublicIp(c.Remote)) continue;
            _checked++;
            if (_rep.IpListed(c.Remote) is not { } list) continue;
            var image = ImageOf(c.Pid);
            await ReportAddressAsync(c.Remote, c.RemotePort, image, c.Pid, list, ct);
        }
        DnsCheck();
        if (DateTime.Now >= _nextVpn) { _nextVpn = DateTime.Now + VpnEvery; await VpnAsync(conns, ImageOf, ct); }
        Trim();
        Publish("on", conns.Count);
    }

    private bool Allowed(string ip = "", string domain = "")
    {
        foreach (var x in ctx.Excl["network"])
        {
            if (ip.Length > 0 && x.Str("cidr").Length > 0 && Ip.InCidr(ip, x.Str("cidr"))) return true;
            if (domain.Length > 0 && x.Str("domain").Length > 0 && (Ps.Eq(domain, x.Str("domain")) || domain.EndsWith("." + x.Str("domain"), StringComparison.OrdinalIgnoreCase))) return true;
        }
        return false;
    }

    private bool Due(string key)
    {
        if (_alerted.TryGetValue(key, out var t) && DateTime.Now - t < RepeatAfter) return false;
        _alerted[key] = DateTime.Now;
        return true;
    }

    private async Task ReportAddressAsync(string ip, int port, string image, int pid, string list, CancellationToken ct)
    {
        if (Allowed(ip: ip) || !Due($"ip|{ip}|{image}")) return;
        _alerts++;
        var sev = NetReputation.SeverityOf(list);
        var who = image.Length > 0 ? Ps.Leaf(image) : pid > 0 ? $"process {pid}" : "a program";
        var owner = ctx.Cfg.Network.Lookup ? await OwnerOfAsync(ip, ct) : null;
        var detail = $"{who} is connected to {ip}:{port}, which is on the threat list \"{list}\".{(owner is not null ? $" The address belongs to {owner.Text}." : "")}" +
                     " FreeEDR only reports it; the connection was not blocked.";
        ctx.Event("network", sev, "Connection to a blocklisted address", image, detail, new()
        {
            ["kind"] = "bad-ip", ["destIp"] = ip, ["destPort"] = port, ["pid"] = pid, ["list"] = list, ["owner"] = owner?.Text ?? "",
        });
    }

    private void DnsCheck()
    {
        var now = DateTime.Now;
        foreach (var raw in NetTable.DnsCacheNames())
        {
            var name = raw.Trim().TrimEnd('.').ToLowerInvariant();
            if (_dnsSeen.TryGetValue(name, out var seen) && now - seen < TimeSpan.FromHours(1)) continue;
            _dnsSeen[name] = now;
            _checked++;
            if (_rep.DomainListed(name) is not { } hit) continue;
            if (Allowed(domain: name) || !Due($"dns|{hit.Domain}")) continue;
            _alerts++;
            ctx.Event("network", NetReputation.SeverityOf(hit.Source), "This PC looked up a known-malicious domain", "",
                      $"A program on this PC looked up {name}{(hit.Domain != name ? $" (part of {hit.Domain})" : "")}, which is on the threat list \"{hit.Source}\" (malware, phishing or scam). " +
                      "Windows' DNS cache does not say which program it was: look at the other alerts around this time and at the browser history. FreeEDR only reports it.",
                      new() { ["kind"] = "bad-domain", ["destHost"] = name, ["domain"] = hit.Domain, ["list"] = hit.Source });
        }
    }

    private void RememberGateway(string ip)
    {
        var known = ctx.State.Seen(Scanner.VpnGatewaysKey);
        if (known.Add(ip)) ctx.State.SetSeen(Scanner.VpnGatewaysKey, known, 50);
    }

    private async Task VpnAsync(List<NetTable.Connection> conns, Func<int, string> imageOf, CancellationToken ct)
    {
        var tunnels = new JsonArray();
        var vpnIfs = new Dictionary<int, (string Name, string Kind, string Local)>();
        NetworkInterface[] nics;
        try { nics = NetworkInterface.GetAllNetworkInterfaces(); }
        catch (NetworkInformationException) { nics = []; }
        var physicalIfs = new HashSet<int>();
        foreach (var n in nics)
        {
            if (n.OperationalStatus != OperationalStatus.Up) continue;
            int index;
            try { index = n.GetIPProperties().GetIPv4Properties()?.Index ?? -1; }
            catch (NetworkInformationException) { index = -1; }
            if (NetIdentity.IsVpnAdapter(n.Description, n.Name, n.NetworkInterfaceType))
            {
                var local = n.GetIPProperties().UnicastAddresses.Select(a => a.Address.ToString()).FirstOrDefault(a => !a.StartsWith("fe80", StringComparison.OrdinalIgnoreCase) && !a.StartsWith("169.254.", StringComparison.Ordinal)) ?? "";
                if (local.Length == 0 && n.NetworkInterfaceType != NetworkInterfaceType.Ppp) continue;
                if (index >= 0) vpnIfs[index] = (n.Name, NetIdentity.VpnKind(n.Description, n.Name), local);
                else vpnIfs[-1 - vpnIfs.Count] = (n.Name, NetIdentity.VpnKind(n.Description, n.Name), local);
            }
            else if (index >= 0 && n.NetworkInterfaceType != NetworkInterfaceType.Loopback) physicalIfs.Add(index);
        }
        if (vpnIfs.Count == 0)
        {
            if (_vpnSeen.Count > 0) ctx.Log.Info("VPN: no tunnel is up any more");
            _vpnSeen.Clear();
            _vpn = tunnels;
            return;
        }
        var peers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in NetTable.Routes())
            if (r.PrefixBits == 32 && physicalIfs.Contains(r.IfIndex) && Lookups.IsPublicIp(r.Destination)) peers.Add(r.Destination);
        foreach (var c in conns)
        {
            if (!Lookups.IsPublicIp(c.Remote)) continue;
            var leaf = Path.GetFileName(imageOf(c.Pid));
            if (leaf.Length > 0 && NetIdentity.VpnPrograms.Any(p => Ps.Eq(p, leaf))) peers.Add(c.Remote);
        }
        var names = NetIdentity.CleanAdapter(string.Join(", ", vpnIfs.Values.Select(v => v.Name)));
        var kind = vpnIfs.Values.Select(v => v.Kind).FirstOrDefault(k => k != "VPN / tunnel") ?? "VPN / tunnel";
        var localIps = string.Join(", ", vpnIfs.Values.Select(v => v.Local).Where(s => s.Length > 0));
        var peerList = new JsonArray();
        foreach (var p in peers.Take(20))
        {
            var owner = ctx.Cfg.Network.Lookup ? await OwnerOfAsync(p, ct) : null;
            var listed = _rep.IpListed(p);
            peerList.Add((JsonNode)new JsonObject { ["ip"] = p, ["owner"] = owner?.Text ?? "", ["network"] = owner?.Network ?? "", ["listed"] = listed ?? "" });
            var flagged = listed is not null && !Allowed(ip: p);
            if (VpnChange(_vpnSeen, $"{names}|{p}", flagged) == VpnReport.None) continue;
            var who = owner is not null ? $" ({owner.Text})" : ctx.Cfg.Network.Lookup ? " (owner unknown: no answer from the internet registry)" : "";
            if (flagged)
            {
                _alerts++;
                ctx.Event("network", "High", "VPN gateway is on a threat list", "",
                          $"The VPN / IPsec tunnel {names} ({kind}) goes to {p}{who}, which is on the threat list \"{listed}\". Check with whoever runs this VPN before you send anything through it.",
                          new() { ["kind"] = "vpn", ["destIp"] = p, ["adapter"] = names, ["vpnKind"] = kind, ["localIp"] = localIps, ["owner"] = owner?.Text ?? "", ["list"] = listed });
            }
            else
            {
                RememberGateway(p);
                ctx.Event("network", "Info", $"VPN connected to {p}{who}", "",
                          $"{kind}: the tunnel {names}{(localIps.Length > 0 ? $" (this PC's tunnel address {localIps})" : "")} goes to the gateway {p}{who}. The gateway is not on any of FreeEDR's threat lists.",
                          new() { ["kind"] = "vpn", ["destIp"] = p, ["adapter"] = names, ["vpnKind"] = kind, ["localIp"] = localIps, ["owner"] = owner?.Text ?? "" });
            }
        }
        tunnels.Add((JsonNode)new JsonObject { ["adapter"] = names, ["kind"] = kind, ["localIp"] = localIps, ["gateways"] = peerList });
        _vpn = tunnels;
    }

    private async Task<NetIdentity.Owner?> OwnerOfAsync(string ip, CancellationToken ct)
    {
        _owners ??= JsonFile.ReadObject(ctx.Paths.NetOwnersFile) ?? new JsonObject();
        if (_owners[ip] is JsonObject c && Ps.ToDate(c.Str("at")) is { } at && DateTime.Now - at < OwnerCacheDays)
            return c.Str("name").Length + c.Str("network").Length > 0 ? new NetIdentity.Owner(c.Str("name"), c.Str("network"), c.Str("country"), c.Str("range")) : null;
        NetIdentity.Owner? o = null;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            using var req = new HttpRequestMessage(HttpMethod.Get, NetIdentity.RdapUrl(ip));
            req.Headers.Accept.ParseAdd("application/rdap+json");
            using var resp = await Tools.Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            if (resp.IsSuccessStatusCode)
                o = NetIdentity.ParseRdap(JsonFile.Parse(await Tools.ReadTextBounded(resp.Content, 512 * 1024, cts.Token)) as JsonObject);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e) when (e is HttpRequestException or IOException or TaskCanceledException or OperationCanceledException or InvalidDataException or System.Text.Json.JsonException)
        {
            var why = $"{e.GetType().Name}: {Scanner.FeedFailure(e)}";
            if (why != _lookupError) ctx.Log.Warn($"Address owner lookup (RDAP) failed for {ip}: {why}");
            _lookupError = why;
            return null;
        }
        _lookupError = "";
        if (_owners.Count > 2000) _owners.Clear();
        _owners[ip] = new JsonObject
        {
            ["at"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture), ["name"] = o?.Name ?? "", ["network"] = o?.Network ?? "",
            ["country"] = o?.Country ?? "", ["range"] = o?.Range ?? "",
        };
        try { JsonFile.WriteAtomic(ctx.Paths.NetOwnersFile, _owners); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { ctx.Log.Warn($"Could not save {ctx.Paths.NetOwnersFile}: {e.Message}"); }
        return o;
    }

    private async Task UpdateListsAsync(CancellationToken ct)
    {
        var meta = NetFeeds.ReadMeta(ctx.Paths.NetRepDir);
        var last = meta is not null && meta.Str("source") == "online" ? Ps.ToDate(meta.Str("updated")) : null;
        if (last is { } l && DateTime.Now - l < NetFeeds.UpdateEvery) { _nextUpdate = l + NetFeeds.UpdateEvery; return; }
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMinutes(10));
            var result = await NetFeeds.UpdateAsync(Tools.Http, ctx.Paths.NetRepDir, Scanner.FeedFailure, cts.Token, s => ctx.Log.Info($"Threat lists: {s}"));
            var before = _listError;
            _listError = result.Str("error");
            if (_listError.Length == 0)
            {
                _nextUpdate = DateTime.Now + NetFeeds.UpdateEvery;
                ctx.Log.Info($"Threat lists updated: {result.Int("ips")} address ranges, {result.Int("domains")} domains");
            }
            else
            {
                _nextUpdate = DateTime.Now + NetFeeds.RetryAfter;
                if (_listError != before) ctx.Log.Warn($"Threat lists not updated ({_listError}); using the lists FreeEDR already has (offline or air-gapped PCs keep the copy from Setup)");
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { _nextUpdate = DateTime.Now + NetFeeds.RetryAfter; }
    }

    private void ReloadIfChanged()
    {
        var f = Path.Combine(ctx.Paths.NetRepDir, NetFeeds.IpFileName);
        var d = Path.Combine(ctx.Paths.NetRepDir, NetFeeds.DomainFileName);
        var stamp = new[] { f, d }.Where(File.Exists).Select(File.GetLastWriteTimeUtc).DefaultIfEmpty(DateTime.MinValue).Max();
        if (stamp != _listsStamp) ReloadLists();
    }

    private void ReloadLists()
    {
        var f = Path.Combine(ctx.Paths.NetRepDir, NetFeeds.IpFileName);
        var d = Path.Combine(ctx.Paths.NetRepDir, NetFeeds.DomainFileName);
        _listsStamp = new[] { f, d }.Where(File.Exists).Select(File.GetLastWriteTimeUtc).DefaultIfEmpty(DateTime.MinValue).Max();
        _rep = NetReputation.Load(ctx.Paths.NetRepDir);
        ctx.Log.Info($"Threat lists loaded: {_rep.IpCount} address ranges, {_rep.DomainCount} domains");
        if (_rep.IpCount + _rep.DomainCount == 0)
            ctx.Log.Warn($"No threat lists in {ctx.Paths.NetRepDir}: network reputation checks start after the first download");
    }

    private void Trim()
    {
        if (_alerted.Count > MaxRemembered)
            foreach (var k in _alerted.Where(kv => DateTime.Now - kv.Value >= RepeatAfter).Select(kv => kv.Key).ToList()) _alerted.Remove(k);
        if (_alerted.Count > MaxRemembered) _alerted.Clear();
        if (_dnsSeen.Count > MaxRemembered) _dnsSeen.Clear();
    }

    private void Publish(string state, int connections = 0)
    {
        var meta = NetFeeds.ReadMeta(ctx.Paths.NetRepDir);
        _status = new JsonObject
        {
            ["state"] = state,
            ["checked"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture),
            ["connections"] = connections,
            ["lookups"] = _checked,
            ["alerts"] = _alerts,
            ["lists"] = new JsonObject
            {
                ["ips"] = _rep.IpCount, ["domains"] = _rep.DomainCount,
                ["updated"] = meta?.Str("updated") ?? "", ["source"] = meta?.Str("source") ?? "",
                ["autoUpdate"] = ctx.Cfg.Network.Update, ["error"] = _listError.Length > 0 ? _listError : null,
                ["nextUpdate"] = ctx.Cfg.Network.Update && _nextUpdate > DateTime.MinValue ? _nextUpdate.ToString("s", CultureInfo.InvariantCulture) : null,
            },
            ["vpn"] = _vpn.DeepClone(),
        };
    }

    public void Dispose()
    {
        _stop.Cancel();
        if (_loop is { } loop && !loop.Wait(TimeSpan.FromSeconds(3))) ctx.Log.Warn("Network watch did not stop within 3 seconds");
    }
}
