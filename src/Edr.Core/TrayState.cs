using System.Text.Json.Nodes;
using Edr.Core.Native;

namespace Edr.Core;

public sealed class TrayState
{
    public EdrPaths Paths { get; }

    public EdrInputs Inputs => _published;
    public TrayModel? Model => _model;
    public Overall Overall => _overall;
    public EdrConfig Config => _config;
    public DateTime ConfigStamp { get; private set; }

    public bool SettingsActive => Status?.S("settingsLoaded") is { Length: > 0 } s
        && DateTime.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var t)
        && t.ToUniversalTime() >= ConfigStamp;
    public ISignerLookup Signers { get; }
    public string CurrentSid { get; } = EdrPaths.CurrentUserSid;
    public bool Dirty { get => _dirty; set => _dirty = value; }

    public IReadOnlyList<Rec> NewEvents => _newEvents;

    public EngineProblem? EngineProblem => _engineProblem;
    private volatile EngineProblem? _engineProblem;
    private DateTime _diagnosedAt = DateTime.MinValue;

    private readonly Lock _gate = new();
    private readonly Lock _refreshGate = new();
    private readonly EdrInputs _work = new();
    private volatile EdrInputs _published = new();
    private volatile TrayModel? _model;
    private volatile Overall _overall = new("down", "Starting...", "");
    private volatile EdrConfig _config = new();
    private volatile bool _dirty = true;
    private volatile IReadOnlyList<Rec> _newEvents = [];
    private Task<bool>? _running;

    private EventTail? _tail;
    private readonly Dictionary<string, DateTime> _stamps = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _versions = new(StringComparer.OrdinalIgnoreCase);
    private Task _writes = Task.CompletedTask;
    private bool _first = true;

    public TrayLog Log { get; }

    public TrayState(EdrPaths paths, ISignerLookup? signers = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        Paths = paths;
        Log = new TrayLog(paths.TrayLog);
        Signers = signers ?? new CachedSigners(new AuthenticodeSigners());
    }

    internal Lock RefreshGate => _refreshGate;

    public Task PendingWrites { get { lock (_gate) return _writes; } }

    public bool FlushWrites(TimeSpan timeout) => PendingWrites.Wait(timeout);

    public Task<bool> RefreshAsync()
    {
        if (_running is { IsCompleted: false } r) return r;
        return _running = Task.Run(Refresh);
    }

    public bool Refresh()
    {
        lock (_refreshGate) return RefreshCore();
    }

    private bool RefreshCore()
    {
        var fresh = new List<Rec>();
        ReadChanged(fresh);
        Diagnose();
        EdrInputs snapshot;
        lock (_gate)
        {
            if (!_dirty)
            {
                _newEvents = fresh;
                _overall = ModelBuilder.GetOverall(_model, _published.Status, DateTime.Now);
                return false;
            }
            _dirty = false;
            snapshot = _work.Snapshot();
            snapshot.Now = DateTime.Now;
        }
        var model = new ModelBuilder(snapshot, Signers).Build();
        _published = snapshot;
        _model = model;
        _overall = ModelBuilder.GetOverall(model, snapshot.Status, DateTime.Now);
        _newEvents = fresh;
        return true;
    }

    private void Diagnose()
    {
        if (ModelBuilder.EngineAlive(_work.Status, DateTime.Now)) { _engineProblem = null; return; }
        if (DateTime.Now - _diagnosedAt < TimeSpan.FromMinutes(1) && _engineProblem is not null) return;
        _diagnosedAt = DateTime.Now;
        try { _engineProblem = EngineDiagnosis.Diagnose(Paths); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException) { _engineProblem = EngineDiagnosis.Explain(true, true, null); }
    }

    private static DateTime Stamp(string path) => File.Exists(path) ? File.GetLastWriteTimeUtc(path) : DateTime.MinValue;

    private bool Changed(string path, out DateTime stamp)
    {
        stamp = Stamp(path);
        lock (_gate) return !_stamps.TryGetValue(path, out var old) || old != stamp;
    }

    private bool Changed(string path)
    {
        if (!Changed(path, out var t)) return false;
        lock (_gate) _stamps[path] = t;
        return true;
    }

    private void ReadChanged(List<Rec> fresh)
    {
        var w = _work;
        if (_first)
        {
            ReadSysmonConfig();
            _tail = new EventTail(Paths.ReadableEventsFile);
        }
        if (Changed(Paths.StatusFile)) { w.Status = EdrInputs.ReadJson(Paths.StatusFile); Dirty = true; }
        if (Changed(Paths.ReadableCveFile)) { w.Cve = EdrInputs.ReadJson(Paths.ReadableCveFile); Dirty = true; }
        if (Changed(Paths.ScanResultFile)) { w.ScanResult = EdrInputs.ReadJson(Paths.ScanResultFile); Dirty = true; }
        if (Changed(Paths.ExclusionsFile)) { w.Exclusions = EdrInputs.ReadExclusions(Paths.ExclusionsFile); Dirty = true; }
        if (Changed(Paths.NetOwnersFile)) { w.Owners = EdrInputs.ReadJson(Paths.NetOwnersFile); Dirty = true; }
        if (Changed(Paths.BlocklistFile)) { w.Blocks = EdrInputs.ReadJson(Paths.BlocklistFile)?.Recs("items").ToList() ?? []; Dirty = true; }
        if (Changed(Paths.ConfigFile, out var cfgStamp))
        {
            _config = EdrConfig.Load(Paths.ConfigFile);
            lock (_gate) _stamps[Paths.ConfigFile] = cfgStamp;
            ConfigStamp = cfgStamp;
            Dirty = true;
        }
        ReloadShared(Paths.HistoryFile, () => EdrInputs.ReadJson(Paths.HistoryFile)?.Recs("items").ToList() ?? [], h => w.History = h);
        ReloadShared(Paths.ReviewedFile, () => ReadLines(Paths.ReviewedFile), l => { w.Reviewed.Clear(); w.Reviewed.UnionWith(l); });
        ReloadShared(Paths.IgnoredAppsFile, () => ReadLines(Paths.IgnoredAppsFile).Distinct(StringComparer.OrdinalIgnoreCase).ToList(), l => { w.Ignored.Clear(); w.Ignored.AddRange(l); });
        if (_tail is not null)
        {
            var added = _tail.ReadNew(w.Events, w, drainAll: _first);
            if (_tail.WasReset) Dirty = true;
            if (added.Count > 0) { Dirty = true; if (!_first) fresh.AddRange(added); }
        }
        _first = false;
    }

    private void ReloadShared<T>(string path, Func<T> read, Action<T> apply)
    {
        if (!Changed(path, out var stamp)) return;
        long version;
        lock (_gate)
        {
            if (_pending.ContainsKey(path)) return;
            version = _versions.GetValueOrDefault(path);
        }
        var value = read();
        lock (_gate)
        {
            if (_pending.ContainsKey(path) || _versions.GetValueOrDefault(path) != version) return;
            apply(value);
            _stamps[path] = stamp;
            Dirty = true;
        }
    }

    private void QueueWrite(string path, string text)
    {
        _versions[path] = _versions.GetValueOrDefault(path) + 1;
        _pending[path] = _pending.GetValueOrDefault(path) + 1;
        _writes = _writes.ContinueWith(_ => WriteNow(path, text), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
    }

    private void WriteNow(string path, string text)
    {
        try { JsonFile.WriteTextAtomic(path, text); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Log.Write($"Could not save {Path.GetFileName(path)}: {ex.Message}"); }
        var stamp = Stamp(path);
        lock (_gate)
        {
            if (_pending.TryGetValue(path, out var n) && n > 1) _pending[path] = n - 1;
            else _pending.Remove(path);
            _stamps[path] = stamp;
        }
    }

    private static string Lines(IEnumerable<string> lines) => string.Concat(lines.Select(l => l + Environment.NewLine));

    private void ReadSysmonConfig()
    {
        try
        {
            var doc = new System.Xml.XmlDocument();
            if (!File.Exists(Paths.SysmonConfig)) return;
            doc.Load(Paths.SysmonConfig);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (System.Xml.XmlElement g in doc.SelectNodes("/Sysmon/EventFiltering/RuleGroup[@name='BuiltInExclusions']/ProcessCreate/Image")!)
                if (g.InnerText.Length > 0 && seen.Add(g.InnerText)) _work.BuiltIn.Add(g.InnerText);
            foreach (System.Xml.XmlElement n in doc.SelectNodes("//EventFiltering//*[@name]")!)
                if (n.LocalName != "RuleGroup") _work.RuleNames.Add(n.GetAttribute("name"));
        }
        catch (Exception e) when (e is System.Xml.XmlException or IOException or UnauthorizedAccessException) { }
    }

    private static List<string> ReadLines(string path)
    {
        try { return File.Exists(path) ? File.ReadAllLines(path).Select(l => l.Trim()).Where(l => l.Length > 0).ToList() : []; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }

    public bool EngineAlive => ModelBuilder.EngineAlive(Inputs.Status, DateTime.Now);

    public Rec? Status => Inputs.Status;

    public string PauseState(string blade) => ModelBuilder.PauseState(Inputs.Status, blade)?.S("state") ?? "unknown";

    public bool IsProfileOn(string id) => new[] { "realtime", "sigma" }.Any(l => Inputs.Exclusions[l].Any(x => x.S("profile") == id));

    public bool ParentAllowed(string parent)
    {
        var pat = PatternRules.VersionlessPattern(parent);
        return Inputs.Exclusions["realtime"].Any(x => x.S("parent") == pat) && Inputs.Exclusions["sigma"].Any(x => x.S("parent") == pat);
    }

    public bool IsReviewed(Rec e) => new ModelBuilder(Inputs, Signers).IsReviewed(e);

    public void SetReviewed(IEnumerable<Rec> events, bool reviewed)
    {
        var ids = events.Select(e => e.S("id")).Where(i => i.Length > 0).ToList();
        if (ids.Count == 0) return;
        lock (_gate)
        {
            if (reviewed) _work.Reviewed.UnionWith(ids);
            else _work.Reviewed.ExceptWith(ids);
            QueueWrite(Paths.ReviewedFile, Lines(_work.Reviewed));
            Dirty = true;
        }
    }

    public void SetKeptOpen(IEnumerable<Rec> events, bool keep)
    {
        var keys = events.Where(Verdicts.IsSetupFinding).Select(e => e.S("key")).Where(k => k.Length > 0).Select(k => ModelBuilder.KeepPrefix + k).ToList();
        var ids = events.Select(e => e.S("id")).Where(i => i.Length > 0).ToList();
        if (keys.Count == 0 && ids.Count == 0) return;
        lock (_gate)
        {
            if (keep) { _work.Reviewed.UnionWith(keys); _work.Reviewed.UnionWith(ids); }
            else { _work.Reviewed.ExceptWith(keys); _work.Reviewed.ExceptWith(ids); }
            QueueWrite(Paths.ReviewedFile, Lines(_work.Reviewed));
            Dirty = true;
        }
    }

    public string AddHistory(string sec, string key, Rec entry)
    {
        var o = (JsonObject)entry.Obj.DeepClone();
        o["id"] = Guid.NewGuid().ToString("N");
        o["sec"] = sec;
        o["key"] = key;
        o["time"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        lock (_gate)
        {
            _work.History = [.. _work.History, new Rec(o)];
            SaveHistory();
        }
        return o.Str("id");
    }

    public void RemoveHistory(string id)
    {
        lock (_gate)
        {
            _work.History = _work.History.Where(h => h.S("id") != id).ToList();
            SaveHistory();
        }
    }

    private void SaveHistory()
    {
        QueueWrite(Paths.HistoryFile, JsonFile.ToText(new JsonObject { ["items"] = new JsonArray(_work.History.Select(h => (JsonNode)h.Obj.DeepClone()).ToArray()) }));
        Dirty = true;
    }

    public void SetAppHidden(string id, bool hidden)
    {
        lock (_gate)
        {
            if (hidden) { if (!_work.Ignored.Contains(id, StringComparer.OrdinalIgnoreCase)) _work.Ignored.Add(id); }
            else _work.Ignored.RemoveAll(i => Ps.Eq(i, id));
            QueueWrite(Paths.IgnoredAppsFile, Lines(_work.Ignored));
            Dirty = true;
        }
    }

    public void SetPatchResults(List<Rec> apps, DateTime checkedAt)
    {
        lock (_gate)
        {
            _work.PatchEvents.Clear();
            _work.PatchEvents.AddRange(apps);
            _work.PatchChecked = checkedAt;
            Dirty = true;
        }
    }
}
