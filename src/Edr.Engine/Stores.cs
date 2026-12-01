using System.Globalization;
using System.Text.Json.Nodes;
using Edr.Core;

namespace Edr.Engine;

internal sealed class EngineState(Context ctx)
{
    private readonly Lock _gate = new();
    private JsonObject _s = new();
    private bool _corrupted;

    public static readonly string[] PauseKeys = ["edr", "realtime", "malware", "sigma", "cve", "wail2ban"];
    private static readonly string[] EdrChildren = ["realtime", "malware", "ioc", "yara", "sigma", "cve"];

    public void Load()
    {
        lock (_gate) LoadLocked();
    }

    private void LoadLocked()
    {
        try { _s = JsonFile.ReadStrict(ctx.Paths.StateFile) as JsonObject ?? new JsonObject(); }
        catch (InvalidDataException e)
        {
            ctx.Log.Error($"State file load failed: {e.Message}");
            ctx.SetAside(ctx.Paths.StateFile);
            _corrupted = true;
            _s = new JsonObject();
            ctx.Event("system", "High", "Settings file damaged - state unrecoverable", detail: $"State file was damaged and could not be recovered: {e.Message}", extra: new() { ["kind"] = "status" });
        }
    }

    public void Save()
    {
        lock (_gate) SaveLocked();
    }

    private void SaveLocked()
    {
        if (_corrupted)
        {
            var hasData = PauseKeys.Any(k => _s.Str(k + "PausedUntil").Length > 0) || new[] { "sigmaSeen", "cveSeen", "toolSeen", "defSeen" }.Any(k => _s.Objects(k).Any() || (_s[k] as JsonArray)?.Count > 0);
            if (!hasData) { ctx.Log.Error("Save-State skipped: state is uninitialized from a corrupt file"); return; }
            _corrupted = false;
        }
        try { JsonFile.WriteAtomic(ctx.Paths.StateFile, _s); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { ctx.Log.Error($"State save failed: {e.Message}"); }
    }

    public string Get(string key) { lock (_gate) return _s.Str(key); }
    public void Set(string key, JsonNode? value) { lock (_gate) _s[key] = value; }
    public bool? GetBool(string key) { lock (_gate) return _s[key] is JsonValue v && v.TryGetValue(out bool b) ? b : null; }
    public JsonObject? GetObject(string key) { lock (_gate) return _s[key] is JsonObject o ? (JsonObject)o.DeepClone() : null; }

    public HashSet<string> Seen(string key)
    {
        lock (_gate) return _s[key] is JsonArray a ? a.Select(Ps.Str).Where(s => s.Length > 0).ToHashSet(StringComparer.Ordinal) : new HashSet<string>(StringComparer.Ordinal);
    }

    public void SetSeen(string key, IEnumerable<string> items, int keep)
    {
        var arr = items.TakeLast(keep).ToJsonArray();
        lock (_gate) _s[key] = arr;
    }

    public string PausedUntil(string blade) { lock (_gate) return _s.Str(blade + "PausedUntil"); }

    public bool IsPaused(string blade)
    {
        lock (_gate)
        {
            if (EdrChildren.Contains(blade) && Active("edr")) return true;
            return Active(blade);
        }
    }

    private bool Active(string blade)
    {
        var u = PausedUntil(blade);
        if (u.Length == 0) return false;
        if (Ps.ToDate(u) is { } until && until > DateTime.Now) return true;
        _s[blade + "PausedUntil"] = null;
        Save();
        var name = Catalog.PauseNames.GetValueOrDefault(blade) ?? blade;
        ctx.Log.Audit($"{blade} pause expired - resumed automatically");
        ctx.Event("system", "Info", $"{name} resumed automatically", detail: "The timed pause ended.", extra: new() { ["kind"] = "status" });
        return false;
    }

    public string State(string blade) => IsPaused(blade) ? "paused" : "on";
}

internal sealed class ExclusionStore(Context ctx)
{
    public static readonly string[] Lists = ["realtimePath", "realtime", "ioc", "yara", "sigma", "wail2ban", "cve", "defender", "network"];
    private readonly Lock _write = new();
    private volatile Dictionary<string, List<JsonObject>> _x = Empty();
    private DateTime _stamp = DateTime.MinValue;
    private bool _corrupted;

    public List<JsonObject> this[string list] => _x.TryGetValue(list, out var l) ? l : [];

    public static Dictionary<string, List<JsonObject>> Empty() => Lists.ToDictionary(l => l, _ => new List<JsonObject>());

    public void Load()
    {
        lock (_write)
        {
            var dropped = new List<string>();
            try { _x = Clean(Parse(JsonFile.ReadStrict(ctx.Paths.ExclusionsFile) as JsonObject), dropped); }
            catch (InvalidDataException e)
            {
                ctx.Log.Error($"Exclusions load failed: {e.Message}");
                ctx.SetAside(ctx.Paths.ExclusionsFile);
                _corrupted = true;
                _x = Empty();
                ctx.Event("system", "High", "Settings file damaged - exclusions unrecoverable", detail: $"Exclusions file was damaged and could not be recovered: {e.Message}", extra: new() { ["kind"] = "status" });
            }
            if (dropped.Count > 0) { ReportDropped(dropped); Save(); }
            _stamp = Stamp();
        }
    }

    internal static Dictionary<string, List<JsonObject>> Clean(Dictionary<string, List<JsonObject>> x, List<string> dropped)
    {
        var clean = Empty();
        foreach (var (list, items) in x)
            foreach (var e in items)
            {
                if (SettingsSeal.InvalidAllow(list, e) is { } why) dropped.Add($"{list}: {string.Join(", ", e.Where(kv => kv.Key is not ("id" or "added") && Ps.Truthy(kv.Value)).Select(kv => $"{kv.Key}={Ps.Str(kv.Value)}"))} ({why})");
                else clean[list].Add(e);
            }
        return clean;
    }

    private void ReportDropped(List<string> dropped)
    {
        var shown = dropped.Take(10).ToList();
        ctx.Log.Warn($"{dropped.Count} allow(s) not accepted: {string.Join(" | ", shown)}");
        ctx.Event("system", "Medium", $"{dropped.Count} trust{(dropped.Count == 1 ? " was" : "s were")} removed: too broad",
                  detail: $"These trusts are too broad, trust a program by its name alone, or are malformed, so they could hide real attacks: {string.Join("; ", shown)}{(dropped.Count > shown.Count ? $" (and {dropped.Count - shown.Count} more)" : "")}. Trust the program again from its alert if you still need it.",
                  extra: new() { ["kind"] = "audit", ["action"] = "allows-removed", ["count"] = dropped.Count });
    }

    private DateTime Stamp() => File.Exists(ctx.Paths.ExclusionsFile) ? File.GetLastWriteTimeUtc(ctx.Paths.ExclusionsFile) : DateTime.MinValue;

    public static Dictionary<string, List<JsonObject>> Parse(JsonObject? o)
    {
        var x = Empty();
        if (o is null) return x;
        foreach (var l in Lists) if (o[l] is JsonArray a) x[l] = a.OfType<JsonObject>().Select(n => (JsonObject)n.DeepClone()).ToList();
        return x;
    }

    internal static JsonObject? ParseBytes(byte[] b)
    {
        try { return b.Length == 0 ? null : JsonFile.Parse(JsonFile.Utf8NoBom.GetString(b).TrimStart('﻿')) as JsonObject; }
        catch (ArgumentException) { return null; }
    }

    public JsonObject ToJson()
    {
        var snapshot = _x;
        var o = new JsonObject();
        foreach (var l in Lists) o[l] = new JsonArray((snapshot.TryGetValue(l, out var items) ? items : []).Select(n => (JsonNode)n.DeepClone()).ToArray());
        return o;
    }

    public void Save()
    {
        lock (_write)
        {
            if (_corrupted)
            {
                if (!_x.Values.Any(v => v.Count > 0)) { ctx.Log.Error("Save-Exclusions skipped: in-memory exclusions are empty from an unrecoverable corrupt file"); return; }
                _corrupted = false;
            }
            JsonFile.WriteAtomic(ctx.Paths.ExclusionsFile, ToJson());
            ctx.Guard.Sealed(ctx.Paths.ExclusionsFile);
            _stamp = Stamp();
        }
    }

    public void ReloadIfChanged()
    {
        lock (_write)
        {
            if (!File.Exists(ctx.Paths.ExclusionsFile))
            {
                if (_stamp != DateTime.MinValue) { _x = Empty(); _stamp = DateTime.MinValue; _corrupted = false; ctx.Log.Info("Exclusions file removed - reset in-memory exclusions to empty"); }
                return;
            }
            var t = Stamp();
            if (t == _stamp) return;
            if (ctx.Guard.Check(ctx.Paths.ExclusionsFile, (a, b) => SettingsSeal.AddedAllows(ParseBytes(a), ParseBytes(b))) == SettingsGuard.Verdict.Reverted)
            {
                _stamp = Stamp();
                return;
            }
            try
            {
                var dropped = new List<string>();
                var fresh = Clean(Parse(JsonFile.ReadStrict(ctx.Paths.ExclusionsFile) as JsonObject), dropped);
                if (dropped.Count > 0) ReportDropped(dropped);
                if (_x.Values.Any(v => v.Count > 0) && !fresh.Values.Any(v => v.Count > 0))
                    ctx.Log.Warn("Exclusions reload returned empty while in-memory exclusions exist; keeping in-memory exclusions");
                else { _x = fresh; _corrupted = false; }
            }
            catch (InvalidDataException e) { ctx.Log.Warn($"Exclusions reload failed: {e.Message}"); }
            _stamp = t;
        }
    }

    private void Publish(string list, List<JsonObject> items)
    {
        var next = new Dictionary<string, List<JsonObject>>(_x) { [list] = items };
        _x = next;
    }

    public bool Exists(string list, JsonObject f, string[] keys)
    {
        lock (_write)
        {
            var items = this[list];
            for (var i = 0; i < items.Count; i++)
            {
                var x = items[i];
                if (!keys.All(k => x.Str(k) == f.Str(k))) continue;
                if (f.Str("profile").Length > 0 && x.Str("profile").Length == 0)
                {
                    var copy = (JsonObject)x.DeepClone();
                    copy["profile"] = f.Str("profile");
                    Publish(list, [.. items.Take(i), copy, .. items.Skip(i + 1)]);
                    Save();
                }
                return true;
            }
            return false;
        }
    }

    public JsonObject Add(string list, JsonObject fields, string user)
    {
        var entry = new JsonObject { ["id"] = Guid.NewGuid().ToString("N"), ["added"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) };
        foreach (var (k, v) in fields) entry[k] = v?.DeepClone();
        lock (_write)
        {
            Publish(list, [.. this[list], entry]);
            Save();
        }
        var summary = Summary(entry, ["image", "parent", "rule", "title", "path", "cidr", "domain", "sha256", "cve", "signer", "detail"]);
        if (list == "defender") summary = DefenderSummary(entry);
        ctx.Audit("EXCLUDE", list, user, $"[ENTRY: {summary}]", $"Forensic Audit: Rubric '{list}' allow added by '{user}': {summary}");
        var extra = AuditExtra(new JsonObject { ["kind"] = "audit", ["action"] = "exclude", ["rubric"] = list, ["user"] = user, ["id"] = entry.Str("id") }, fields);
        ctx.Event("system", "Medium", AuditTitle("Trusted", list, summary), detail: $"Forensic Audit: trust added to {list} by {user} ({summary})", extra: extra);
        return entry;
    }

    public (string List, JsonObject Entry)? Find(string id)
    {
        foreach (var l in Lists) if (this[l].FirstOrDefault(x => x.Str("id") == id) is { } e) return (l, e);
        return null;
    }

    public void Remove(string list, JsonObject entry, string user)
    {
        var id = entry.Str("id");
        lock (_write)
        {
            Publish(list, this[list].Where(x => !ReferenceEquals(x, entry) && (id.Length == 0 || x.Str("id") != id)).ToList());
            Save();
        }
        var summary = string.Join(", ", entry.Where(kv => kv.Key is not ("id" or "added") && Ps.Truthy(kv.Value)).Select(kv => $"{kv.Key}={Ps.Str(kv.Value)}"));
        if (list == "defender") summary = DefenderSummary(entry);
        ctx.Audit("UNEXCLUDE", list, user, $"[ID: {entry.Str("id")}] [ENTRY: {summary}]", $"Forensic Audit: Rubric '{list}' allow removed by '{user}': {summary}");
        var extra = AuditExtra(new JsonObject { ["kind"] = "audit", ["action"] = "unexclude", ["rubric"] = list, ["user"] = user, ["id"] = entry.Str("id") }, entry);
        ctx.Event("system", "Medium", AuditTitle("Untrusted", list, summary), detail: $"Forensic Audit: trust removed from {list} by {user} ({summary})", extra: extra);
    }

    private static readonly string[] EventFields = ["id", "time", "blade", "severity", "title", "process", "detail", "kind", "action", "rubric", "user"];

    internal static string AuditTitle(string verb, string list, string summary) => list == "defender" ? $"{verb} in Defender: {summary}" : $"{verb}: {summary} ({list})";

    internal static string DefenderSummary(JsonObject entry) => (entry.Str("kind").Length > 0 ? entry.Str("kind") : "asr") switch
    {
        "threat" => entry.Str("note").Length > 0 ? $"threat {entry.Str("note")} (ID {entry.Str("path")})" : $"threat ID {entry.Str("path")}",
        "cfa" => $"app {entry.Str("path")} (Controlled folder access)",
        _ => $"{entry.Str("path")} (attack rules)",
    };

    internal static JsonObject AuditExtra(JsonObject extra, JsonObject fields)
    {
        foreach (var (k, v) in fields)
        {
            if (!Ps.Truthy(v)) continue;
            var key = EventFields.Contains(k) ? "entry" + char.ToUpperInvariant(k[0]) + k[1..] : k;
            if (!extra.ContainsKey(key)) extra[key] = Ps.Str(v);
        }
        return extra;
    }

    private static string Summary(JsonObject f, string[] keys)
    {
        var parts = keys.Where(k => f.Str(k).Length > 0).Select(k => $"{k}={f.Str(k)}").ToList();
        return parts.Count > 0 ? string.Join(", ", parts) : string.Join(" | ", f.Where(kv => kv.Key is not ("id" or "added") && Ps.Truthy(kv.Value)).Select(kv => Ps.Str(kv.Value)));
    }
}

internal sealed class Blocklist(Context ctx)
{
    public List<JsonObject> Items { get; private set; } = [];
    private bool _corrupted;

    public void Load()
    {
        try { Items = (JsonFile.ReadStrict(ctx.Paths.BlocklistFile) as JsonObject)?.Objects("items").Select(o => (JsonObject)o.DeepClone()).ToList() ?? []; }
        catch (InvalidDataException e)
        {
            ctx.Log.Error($"Blocklist load failed: {e.Message}");
            ctx.SetAside(ctx.Paths.BlocklistFile);
            _corrupted = true;
            Items = [];
            ctx.Event("system", "High", "Settings file damaged - blocklist unrecoverable", detail: $"Blocklist file was damaged and could not be recovered: {e.Message}", extra: new() { ["kind"] = "status" });
        }
        _stamp = File.Exists(ctx.Paths.BlocklistFile) ? File.GetLastWriteTimeUtc(ctx.Paths.BlocklistFile) : DateTime.MinValue;
    }

    public void Save()
    {
        if (_corrupted)
        {
            if (Items.Count == 0) { ctx.Log.Error("Save-Blocks skipped: in-memory blocks are empty from an unrecoverable corrupt file"); return; }
            _corrupted = false;
        }
        JsonFile.WriteAtomic(ctx.Paths.BlocklistFile, new JsonObject { ["items"] = new JsonArray(Items.Select(i => (JsonNode)i.DeepClone()).ToArray()) });
        ctx.Guard.Sealed(ctx.Paths.BlocklistFile);
        _stamp = File.Exists(ctx.Paths.BlocklistFile) ? File.GetLastWriteTimeUtc(ctx.Paths.BlocklistFile) : DateTime.MinValue;
    }

    private DateTime _stamp = DateTime.MinValue;

    public void CheckIfChanged()
    {
        var t = File.Exists(ctx.Paths.BlocklistFile) ? File.GetLastWriteTimeUtc(ctx.Paths.BlocklistFile) : DateTime.MinValue;
        if (t == _stamp) return;
        _stamp = t;
        if (ctx.Guard.Check(ctx.Paths.BlocklistFile) == SettingsGuard.Verdict.Reverted) _stamp = File.Exists(ctx.Paths.BlocklistFile) ? File.GetLastWriteTimeUtc(ctx.Paths.BlocklistFile) : DateTime.MinValue;
        else Load();
    }
}
