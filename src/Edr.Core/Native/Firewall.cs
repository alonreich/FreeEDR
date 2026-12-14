using System.Diagnostics;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Edr.Core.Native;

public sealed record BanRule(string Ip, string Description)
{
    public bool Permanent => Description.Trim().EndsWith("never", StringComparison.OrdinalIgnoreCase);

    public DateTime? Expires
    {
        get
        {
            var m = Ps.Rx(@"^Expire:\s*(.+)$").Match(Description.Trim());
            return m.Success && !Permanent && DateTime.TryParse(m.Groups[1].Value.Trim(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d) ? d : null;
        }
    }
}

[SupportedOSPlatform("windows")]
public static class Firewall
{
    private const string RulesKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

    public static IEnumerable<Dictionary<string, string>> AllRules()
    {
        using var k = Registry.LocalMachine.OpenSubKey(RulesKey);
        if (k is null) yield break;
        foreach (var n in k.GetValueNames())
        {
            if (k.GetValue(n) is not string s) continue;
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Id"] = n };
            foreach (var part in s.Split('|'))
            {
                var i = part.IndexOf('=');
                if (i > 0) d.TryAdd(part[..i], part[(i + 1)..]);
            }
            yield return d;
        }
    }

    private static readonly Lock IndexGate = new();
    private static Dictionary<string, BanRule>? _index;

    private static List<BanRule> ReadBanRules() =>
        AllRules().Where(r => r.TryGetValue("Name", out var n) && n.StartsWith(EdrPaths.FwRulePrefix + " ", StringComparison.Ordinal))
                  .Select(r => new BanRule(r["Name"][(EdrPaths.FwRulePrefix.Length + 1)..].Trim(), r.GetValueOrDefault("Desc") ?? ""))
                  .GroupBy(b => b.Ip, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();

    public static List<BanRule> BanRules()
    {
        var fresh = ReadBanRules();
        lock (IndexGate) _index = fresh.ToDictionary(b => b.Ip, StringComparer.OrdinalIgnoreCase);
        return fresh;
    }

    private static Dictionary<string, BanRule> Index()
    {
        lock (IndexGate)
        {
            if (_index is not null) return _index;
        }
        BanRules();
        lock (IndexGate) return _index!;
    }

    public static List<BanRule> KnownBans()
    {
        var index = Index();
        lock (IndexGate) return [.. index.Values];
    }

    public static int BanCount
    {
        get
        {
            var index = Index();
            lock (IndexGate) return index.Count;
        }
    }

    public static bool HasBan(string ip)
    {
        var n = Ip.NormalizeBanTarget(ip);
        if (n is null) return false;
        var index = Index();
        lock (IndexGate) return index.ContainsKey(n);
    }

    private static void Known(string target, string? description)
    {
        var index = Index();
        lock (IndexGate)
        {
            if (description is null) index.Remove(target);
            else index[target] = new BanRule(target, description);
        }
    }

    public static void AddBan(string ip, string expireText)
    {
        var n = Ip.NormalizeBanTarget(ip) ?? throw new ArgumentException("invalid address", nameof(ip));
        if (!Ps.Rx(@"^(never|\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})$").IsMatch(expireText)) throw new ArgumentException("invalid expiry", nameof(expireText));
        var rc = Netsh($"advfirewall firewall add rule name=\"{EdrPaths.FwRulePrefix} {n}\" dir=in action=block protocol=any remoteip={n} profile=any enable=yes description=\"Expire: {expireText}\"");
        if (rc != 0) throw new IOException($"netsh could not add the block rule for {n} (exit {rc})");
        Known(n, $"Expire: {expireText}");
    }

    public static void MakePermanent(string ip)
    {
        var n = Ip.NormalizeBanTarget(ip) ?? throw new ArgumentException("invalid address", nameof(ip));
        if (!HasBan(n)) { AddBan(n, "never"); return; }
        var rc = Netsh($"advfirewall firewall set rule name=\"{EdrPaths.FwRulePrefix} {n}\" new description=\"Expire: never\"");
        if (rc != 0) throw new IOException($"netsh could not make the block for {n} permanent (exit {rc})");
        Known(n, "Expire: never");
    }

    public static bool RemoveBan(string ip)
    {
        var n = Ip.NormalizeBanTarget(ip);
        if (n is null || !HasBan(n)) return false;
        if (Netsh($"advfirewall firewall delete rule name=\"{EdrPaths.FwRulePrefix} {n}\"") != 0) return false;
        Known(n, null);
        return true;
    }

    public static int RemoveAllBans()
    {
        var n = 0;
        foreach (var b in BanRules()) if (RemoveBan(b.Ip)) n++;
        return n;
    }

    public static bool AddEnforceBlock(string ip)
    {
        var n = Ip.NormalizeBanTarget(ip);
        if (n is null) return false;
        if (EnforceBlocks().Contains(n, StringComparer.OrdinalIgnoreCase)) return true;
        return Netsh($"advfirewall firewall add rule name=\"{EdrPaths.FwEnforcePrefix} {n}\" dir=out action=block protocol=any remoteip={n} profile=any enable=yes description=\"FreeEDR Enforce: address on a threat list\"") == 0;
    }

    public static bool RemoveEnforceBlock(string ip)
    {
        var n = Ip.NormalizeBanTarget(ip);
        return n is not null && Netsh($"advfirewall firewall delete rule name=\"{EdrPaths.FwEnforcePrefix} {n}\"") == 0;
    }

    public static List<string> EnforceBlocks() =>
        AllRules().Where(r => r.TryGetValue("Name", out var nm) && nm.StartsWith(EdrPaths.FwEnforcePrefix + " ", StringComparison.Ordinal))
                  .Select(r => r["Name"][(EdrPaths.FwEnforcePrefix.Length + 1)..].Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public static int RemoveAllEnforceBlocks() => EnforceBlocks().Count(RemoveEnforceBlock);

    public static readonly string[] RdpIpv6Rules = ["Block RDP IPv6 (TCP 3389)", "Block RDP IPv6 (UDP 3389)"];

    public static bool RuleExists(string displayName) => AllRules().Any(r => r.TryGetValue("Name", out var n) && n == displayName);

    public static void AddRdpIpv6Blocks()
    {
        foreach (var (name, proto) in new[] { (RdpIpv6Rules[0], "TCP"), (RdpIpv6Rules[1], "UDP") })
            if (!RuleExists(name)) Netsh($"advfirewall firewall add rule name=\"{name}\" dir=in action=block protocol={proto} localport=3389 remoteip=::/1,8000::/1 profile=any");
    }

    public static void RemoveRdpIpv6Blocks()
    {
        foreach (var name in RdpIpv6Rules) if (RuleExists(name)) Netsh($"advfirewall firewall delete rule name=\"{name}\"");
    }

    public static SortedSet<int> ClosedDoors() => ClosedDoors(AllRules());

    internal static SortedSet<int> ClosedDoors(IEnumerable<IReadOnlyDictionary<string, string>> rules)
    {
        var list = rules.ToList();
        var set = new SortedSet<int>(list.Select(Doors.ClosesPort).Where(p => p is not null).Select(p => p!.Value));
        if (list.Any(r => (r.GetValueOrDefault("Name") ?? "").StartsWith(RdpScope.RulePrefix + " ", StringComparison.Ordinal))) set.Add(RdpScope.Port);
        return set;
    }

    public static void LimitRdp(IReadOnlyList<string> keep) => LimitRdp(keep, Netsh);

    internal static void LimitRdp(IReadOnlyList<string> keep, Func<string, int> netsh)
    {
        RemoveRdpLimit(netsh);
        var v4 = string.Join(",", RdpScope.BlockedV4(keep));
        var added = new List<string>();
        foreach (var proto in new[] { "TCP", "UDP" })
        {
            foreach (var (name, remote) in new[] { (RdpScope.RuleName(proto), v4), (RdpScope.RuleName(proto + "v6"), RdpScope.BlockedV6) })
            {
                var rc = netsh($"advfirewall firewall add rule name=\"{name}\" dir=in action=block protocol={proto} localport={RdpScope.Port} remoteip={remote} profile=any enable=yes description=\"{DoorRuleDescription}\"");
                if (rc != 0)
                {
                    foreach (var n in added) netsh($"advfirewall firewall delete rule name=\"{n}\"");
                    throw new IOException($"netsh could not add the rule that limits Remote Desktop ({proto}, exit {rc})");
                }
                added.Add(name);
            }
        }
    }

    private static readonly string[] RdpLimitProtocols = ["TCP", "UDP", "TCPv6", "UDPv6"];

    internal static bool RemoveRdpLimit(Func<string, int> netsh)
    {
        var ok = true;
        foreach (var proto in RdpLimitProtocols)
        {
            var name = RdpScope.RuleName(proto);
            if (RuleExists(name)) ok &= netsh($"advfirewall firewall delete rule name=\"{name}\"") == 0;
        }
        return ok;
    }

    public const string DoorRuleDescription = "Closed from the FreeEDR dashboard. Open it again in FreeEDR: Settings > Closed ports.";

    public static void CloseDoor(int port) => CloseDoor(port, () => AllRules(), Netsh);

    internal static void CloseDoor(int port, Func<IEnumerable<IReadOnlyDictionary<string, string>>> rules, Func<string, int> netsh)
    {
        if (!Doors.IsClosable(port)) throw new ArgumentException("port FreeEDR does not close", nameof(port));
        var added = new List<string>();
        foreach (var proto in Doors.Protocols(port))
        {
            var name = Doors.RuleName(port, proto);
            var same = rules().Where(r => r.GetValueOrDefault("Name") == name).ToList();
            if (same.Any(r => Doors.ClosesPort(r) == port)) continue;
            if (same.Count > 0 && netsh($"advfirewall firewall delete rule name=\"{name}\"") is var del and not 0)
                Fail($"netsh could not replace the switched-off rule that closes port {port} ({proto}, exit {del})");
            var rc = netsh($"advfirewall firewall add rule name=\"{name}\" dir=in action=block protocol={proto} localport={port} profile=any enable=yes description=\"{DoorRuleDescription}\"");
            if (rc != 0) Fail($"netsh could not add the rule that closes port {port} ({proto}, exit {rc})");
            added.Add(name);
        }

        void Fail(string message)
        {
            foreach (var name in added) netsh($"advfirewall firewall delete rule name=\"{name}\"");
            throw new IOException(message);
        }
    }

    public static bool OpenDoor(int port)
    {
        if (!Doors.IsClosable(port)) return false;
        var ok = port != RdpScope.Port || RemoveRdpLimit(Netsh);
        foreach (var proto in new[] { "TCP", "UDP" })
        {
            var name = Doors.RuleName(port, proto);
            if (RuleExists(name)) ok &= Netsh($"advfirewall firewall delete rule name=\"{name}\"") == 0;
        }
        return ok;
    }

    public static int RemoveAllClosedDoors()
    {
        var n = 0;
        var ports = new SortedSet<int>(AllRules().Select(r => Doors.PortOfRule(r.GetValueOrDefault("Name"))).Where(p => p is not null).Select(p => p!.Value));
        foreach (var p in ports) if (OpenDoor(p)) n++;
        return n;
    }

    public const int NetshTimeoutMs = 30_000;

    private static int Netsh(string args) => RunBounded(Path.Combine(EdrPaths.System32, "netsh.exe"), args, NetshTimeoutMs);

    internal static int RunBounded(string exe, string args, int timeoutMs)
    {
        var psi = new ProcessStartInfo(exe, args)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        using var p = Process.Start(psi)!;
        var drain = Task.WhenAll(p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
        if (!p.WaitForExit(timeoutMs))
        {
            ProcessKill.Tree(p);
            return -1;
        }
        drain.Wait(5000);
        return p.ExitCode;
    }
}

public static class ProcessKill
{
    public static bool Tree(Process p)
    {
        ArgumentNullException.ThrowIfNull(p);
        try
        {
            p.Kill(entireProcessTree: true);
            return true;
        }
        catch (InvalidOperationException) { return false; }
        catch (System.ComponentModel.Win32Exception) { return false; }
    }
}

[SupportedOSPlatform("windows")]
public static class PowerShellRunner
{
    public sealed record Result(int ExitCode, string Output, string Error);

    public static Result Run(string script, IDictionary<string, string>? env = null, int timeoutSeconds = 120)
    {
        var psi = new ProcessStartInfo(EdrPaths.WindowsPowerShell)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                                  "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; " + script })
            psi.ArgumentList.Add(a);
        psi.Environment.Remove("PSModulePath");
        if (env is not null) foreach (var (k, v) in env) psi.Environment[k] = v;
        using var p = Process.Start(psi)!;
        var outTask = p.StandardOutput.ReadToEndAsync();
        var errTask = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(timeoutSeconds * 1000)) { ProcessKill.Tree(p); return new Result(-1, "", "timeout"); }
        var drained = Task.WaitAll([outTask, errTask], TimeSpan.FromSeconds(10));
        return drained
            ? new Result(p.ExitCode, outTask.Result, errTask.Result)
            : new Result(p.ExitCode, outTask.IsCompletedSuccessfully ? outTask.Result : "", errTask.IsCompletedSuccessfully ? errTask.Result : "output still open after exit");
    }
}
