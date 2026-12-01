using System.Globalization;
using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed record ModuleProbe(string Id, string Module, string Name, bool Ok, string Problem = "", string Severity = "High", bool Tamper = true, TimeSpan Grace = default);

public sealed record ModuleChange(ModuleProbe Probe, bool Recovered, DateTime Since);

public sealed class ModuleHealth
{
    public static readonly Dictionary<string, string> ModuleNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["engine"] = "FreeEDR engine", ["realtime"] = "Running programs (Sysmon sensor)", ["malware"] = "Anti-Malware (YARA and malware hashes)",
        ["scan"] = "Scheduled scans (Sigma event logs, CVE, malware hashes)", ["wail2ban"] = "Network & sign-ins (password-guessing guard)", ["defender"] = "Microsoft Defender",
        ["network"] = "Network threat lists", ["patch"] = "App updates (winget)",
    };

    private readonly Dictionary<string, (bool Ok, string Problem, DateTime Since, string Module, string Name)> _s = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTime> _failingSince = new(StringComparer.Ordinal);

    public ModuleHealth(JsonObject? saved = null)
    {
        foreach (var (id, v) in saved ?? [])
            if (v is JsonObject o && Ps.ToDate(o.Str("since")) is { } since)
                _s[id] = (o.Truthy("ok"), o.Str("problem"), since, o.Str("module"), o.Str("name"));
    }

    public List<ModuleChange> Update(IEnumerable<ModuleProbe> probes, DateTime now)
    {
        var changes = new List<ModuleChange>();
        foreach (var p in probes)
        {
            if (p.Ok) _failingSince.Remove(p.Id);
            else if (p.Grace > TimeSpan.Zero && (!_s.TryGetValue(p.Id, out var was) || was.Ok))
            {
                if (!_failingSince.TryGetValue(p.Id, out var first)) { _failingSince[p.Id] = now; continue; }
                if (now - first < p.Grace) continue;
            }
            if (!_s.TryGetValue(p.Id, out var prev))
            {
                _s[p.Id] = (p.Ok, p.Problem, now, p.Module, p.Name);
                if (!p.Ok) changes.Add(new(p, false, now));
                continue;
            }
            if (prev.Ok == p.Ok && (p.Ok || prev.Problem == p.Problem)) { _s[p.Id] = (prev.Ok, prev.Problem, prev.Since, p.Module, p.Name); continue; }
            var since = prev.Ok != p.Ok ? now : prev.Since;
            _s[p.Id] = (p.Ok, p.Problem, since, p.Module, p.Name);
            changes.Add(new(p, p.Ok, prev.Ok != p.Ok ? prev.Since : since));
        }
        return changes;
    }

    public JsonObject ToJson()
    {
        var o = new JsonObject();
        foreach (var (id, v) in _s.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            o[id] = new JsonObject
            {
                ["ok"] = v.Ok, ["problem"] = v.Problem.Length > 0 ? v.Problem : null, ["since"] = v.Since.ToString("s", CultureInfo.InvariantCulture),
                ["module"] = v.Module, ["name"] = v.Name,
            };
        return o;
    }

    public JsonObject Status()
    {
        var o = new JsonObject();
        foreach (var g in _s.GroupBy(kv => kv.Value.Module).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var bad = g.Where(kv => !kv.Value.Ok).ToList();
            o[g.Key] = new JsonObject
            {
                ["name"] = ModuleNames.GetValueOrDefault(g.Key, g.Key), ["ok"] = bad.Count == 0,
                ["problems"] = bad.Select(kv => kv.Value.Problem).ToJsonArray(),
                ["checks"] = g.Count(),
            };
        }
        return o;
    }

    public static string Title(ModuleChange c) =>
        c.Recovered ? $"{ModuleNames.GetValueOrDefault(c.Probe.Module, c.Probe.Module)} works again: {c.Probe.Name}"
                    : $"{ModuleNames.GetValueOrDefault(c.Probe.Module, c.Probe.Module)} check failed: {c.Probe.Name}";
}
