using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using System.Xml;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class Realtime : IDisposable
{
    private readonly Context _ctx;
    private readonly SignerCache _signers;
    private DateTime _deferLogged = DateTime.MinValue;
    private volatile Dictionary<string, string> _ioc = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _iocStamp = DateTime.MinValue;
    private readonly HashSet<string> _ruleNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _nearMiss = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<int, Win32.ProcInfo> _snapshot = [];
    private DateTime _snapshotTime = DateTime.MinValue;
    private readonly BlockingCollection<YaraJob> _yaraQueue = new(200);
    private readonly ConcurrentDictionary<string, string?> _yaraCache = new(StringComparer.OrdinalIgnoreCase);
    private Thread? _yaraThread;
    private readonly CancellationTokenSource _stop = new();
    private List<string> _yaraRuleFiles = [];

    public string? StaleRule { get; private set; }
    public DateTime StaleRuleTime { get; private set; } = DateTime.MinValue;
    public int Dropped { get; private set; }
    public int YaraBacklog => _yaraQueue.Count;
    public int IocCount => _ioc.Count;
    public IReadOnlyList<string> YaraRuleNames => _yaraRuleFiles.Select(Path.GetFileName).Select(s => s ?? "").ToList();

    private sealed record YaraJob(string Blade, string Severity, string Title, string Image, string Detail, JsonObject Extra, bool OnlyIfHit = false);

    public const int AllowedYaraShare = 100;

    public Realtime(Context ctx)
    {
        _ctx = ctx;
        _signers = new SignerCache(budget: SignerCache.MainLoopBudget, defer: DeferSignerCheck);
    }

    private void DeferSignerCheck(string path)
    {
        _ctx.Maintenance.Post($"signer:{path}", () => _signers.Warm(path));
        if (DateTime.Now - _deferLogged < TimeSpan.FromMinutes(10)) return;
        _deferLogged = DateTime.Now;
        _ctx.Log.Warn($"Signature checks of large or many new programs were moved off the detection path (latest: {path}); until a check finishes, allows that need its signer do not apply");
    }

    public const int MaxIocNameChars = 200;

    public void UpdateIocSet()
    {
        var f = _ctx.Paths.IocFile;
        var info = new FileInfo(f);
        if (!info.Exists) return;
        var t = info.LastWriteTimeUtc;
        if (t == _iocStamp) return;
        _iocStamp = t;
        if (info.Length > Scanner.MaxIocFeedBytes)
        {
            _ctx.Log.Error($"IOC hash list not loaded: {info.Length / 1048576} MB is over the {Scanner.MaxIocFeedBytes / 1048576} MB limit; the previous list ({_ioc.Count} hashes) stays");
            _ctx.Event("system", "High", "The malware hash list is too large and was not loaded",
                       detail: $"{f} is {info.Length / 1048576} MB, more than the {Scanner.MaxIocFeedBytes / 1048576} MB FreeEDR accepts. The previous list ({_ioc.Count} hashes) is still used. Check the malware list address in Settings.",
                       extra: new() { ["kind"] = "health" });
            return;
        }
        var fresh = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var truncated = false;
        foreach (var l in File.ReadLines(f))
        {
            var m = Ps.Rx(@"^\s*([0-9a-fA-F]{64})\s*(?:;(.*))?$").Match(l);
            if (!m.Success) continue;
            if (fresh.Count >= Scanner.MaxIocHashes && !fresh.ContainsKey(m.Groups[1].Value)) { truncated = true; break; }
            var name = m.Groups[2].Value;
            fresh[m.Groups[1].Value] = name.Length > MaxIocNameChars ? name[..MaxIocNameChars] : name;
        }
        _ioc = fresh;
        if (truncated) _ctx.Log.Warn($"IOC hash list holds more than {Scanner.MaxIocHashes} hashes; only the first {Scanner.MaxIocHashes} are used");
        _ctx.Log.Info($"IOC hash list loaded: {fresh.Count} SHA256 hashes");
    }

    private void SensorStateChanged(EventRecord r)
    {
        if (r.Id == 4)
        {
            var state = r["State"];
            _ctx.Log.Audit($"Sysmon service state: {state}");
            if (!Ps.Eq(state, "Stopped") || PlannedNow()) return;
            _ctx.Event("realtime", "High", "Sysmon sensor was stopped", "", $"The Sysmon service reported that it stopped at {r.Time:yyyy-MM-dd HH:mm:ss}, not by FreeEDR Setup. Running programs is blind until it runs again; FreeEDR tries to start it within a few minutes.",
                       new() { ["rule"] = "FreeEDR or Sysmon tampering", ["kind"] = "tamper", ["sysmonId"] = 4 });
            return;
        }
        var got = Ps.Rx("^.*=").Replace(r["ConfigurationFileHash"].Trim(), "");
        UpdateRuleNames();
        if (got.Length > 0 && Ps.Eq(got, _configHash)) { _ctx.Log.Audit("Sysmon rules were applied again (FreeEDR's own rule file)"); return; }
        _ctx.Log.Warn($"Sysmon rules changed: {r["Configuration"]} ({r["ConfigurationFileHash"]}), expected FreeEDR's config\\sysmonconfig.xml");
        _ctx.Event("realtime", "High", "Sysmon's rules were replaced", r["Configuration"],
                   $"Sysmon now uses rules from {(r["Configuration"].Length > 0 ? r["Configuration"] : "an unknown source")}, not FreeEDR's config\\sysmonconfig.xml. Running programs may miss attacks. If you did not change Sysmon yourself, repair FreeEDR with Setup.",
                   new() { ["rule"] = "FreeEDR or Sysmon tampering", ["kind"] = "tamper", ["sysmonId"] = 16, ["configHash"] = r["ConfigurationFileHash"] });
    }

    private bool PlannedNow() =>
        JsonFile.ReadObject(EngineGap.PlannedFile(_ctx.Paths)) is { } p && Ps.ToDate(p.Str("at")) is { } at && DateTime.Now - at < EngineGap.PlanValid;

    public void UpdateRuleNames()
    {
        _ruleNames.Clear();
        try { _configHash = File.Exists(_ctx.Paths.SysmonConfig) ? Tools.Sha256Of(_ctx.Paths.SysmonConfig) : ""; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { _configHash = ""; }
        try
        {
            var doc = new XmlDocument();
            doc.Load(_ctx.Paths.SysmonConfig);
            foreach (XmlElement n in doc.SelectNodes("//EventFiltering//*[@name]")!)
                if (n.LocalName != "RuleGroup") _ruleNames.Add(n.GetAttribute("name"));
        }
        catch (Exception e) when (e is XmlException or IOException or UnauthorizedAccessException) { _ctx.Log.Warn($"Could not read the Sysmon rule names: {e.Message}"); }
    }

    public void UpdateYaraRules()
    {
        _yaraRuleFiles = [];
        var yara = _ctx.Paths.YaraExe;
        if (!File.Exists(yara)) return;
        var probe = Path.Combine(EdrPaths.System32, "notepad.exe");
        foreach (var r in Directory.Exists(_ctx.Paths.RulesDir) ? Directory.GetFiles(_ctx.Paths.RulesDir, "*.yar") : [])
        {
            var run = Sandbox.RunCapture(yara, [r, probe], timeoutSeconds: 60, memoryMb: 1024);
            if (!run.Started) { _ctx.Log.Warn($"YARA rule file {Path.GetFileName(r)} not checked (sandbox could not start: {run.Error}); loaded as is"); _yaraRuleFiles.Add(r); }
            else if (run.Error.Length == 0 && run.Exit == 0) _yaraRuleFiles.Add(r);
            else _ctx.Log.Warn($"YARA rule file skipped (does not compile): {Path.GetFileName(r)} (exit 0x{run.Exit:X8}{(run.Error.Length > 0 ? ", " + run.Error : "")}{(run.Output.Trim().Length > 0 ? ", " + run.Output.Trim().Split('\n')[0] : "")})");
        }
        _ctx.Log.Info($"YARA rule files loaded: {string.Join(", ", YaraRuleNames)}");
        if (File.Exists(_ctx.Paths.YaracExe) && _yaraRuleFiles.Count > 0) Precompile();
    }

    private void Precompile()
    {
        var work = _ctx.SandboxWork();
        var output = Path.Combine(work, "rules.yarc");
        DropFile.TryDelete(output);
        var run = Sandbox.RunCapture(_ctx.Paths.YaracExe, [.. _yaraRuleFiles, output], timeoutSeconds: 120, memoryMb: 1024, workDir: work,
                                     env: new Dictionary<string, string> { ["TEMP"] = work, ["TMP"] = work });
        try
        {
            if (!run.Started) { JsonFile.TryDelete(_ctx.Paths.CompiledYara); _ctx.Log.Warn($"YARA rules not precompiled (sandbox could not start: {run.Error}); rule files are used directly"); return; }
            if (run.Error.Length > 0 || run.Exit != 0 || !File.Exists(output) || SafeAcl.IsLinkOrHardLink(output))
            {
                JsonFile.TryDelete(_ctx.Paths.CompiledYara);
                _ctx.Log.Warn($"Failed to precompile YARA rules with yarac64 (exit code {run.Exit}{(run.Error.Length > 0 ? ", " + run.Error : "")}); rule files are used directly");
                return;
            }
            var tmp = _ctx.Paths.CompiledYara + ".tmp";
            File.Copy(output, tmp, true);
            File.Move(tmp, _ctx.Paths.CompiledYara, true);
            _ctx.Log.Info("YARA rules precompiled (in the sandbox)");
        }
        finally { DropFile.TryDelete(output); }
    }

    public void StartYaraWorker()
    {
        _yaraThread = new Thread(YaraLoop) { IsBackground = true, Name = "YARA worker" };
        _yaraThread.Start();
        _ctx.Log.Info("YARA background worker started");
    }

    private void YaraLoop()
    {
        foreach (var job in _yaraQueue.GetConsumingEnumerable(_stop.Token).AsEnumerableSafe())
        {
            var blade = job.Blade; var sev = job.Severity; var title = job.Title; var detail = job.Detail;
            var hit = false;
            try
            {
                var r = ScanFile(job.Image);
                if (r.Hit is not null) { hit = true; blade = "yara"; sev = "Critical"; title = $"YARA match: {r.Hit}"; job.Extra["yaraRule"] = r.Hit; }
                else if (r.NotScanned is not null && !job.OnlyIfHit) NotScanned(job, r.NotScanned, ref detail);
            }
            catch (Exception e)
            {
                _ctx.Log.Warn($"YARA scan failed: {e.Message}");
                if (!job.OnlyIfHit) NotScanned(job, $"the scan failed ({e.GetType().Name})", ref detail);
            }
            if (job.OnlyIfHit && !hit) continue;
            _ctx.Event(blade, sev, title, job.Image, detail, job.Extra);
        }
    }

    private long _yaraNotScanned, _yaraNotScannedReported;
    private DateTime _yaraNotScannedAlert = DateTime.MinValue;

    public long YaraNotScanned => Interlocked.Read(ref _yaraNotScanned);

    private void NotScanned(YaraJob job, string why, ref string detail)
    {
        job.Extra["yaraNotScanned"] = why;
        detail = (detail.Length > 0 ? detail + "\n" : "") + $"YARA could not check this file: {why}.";
        Interlocked.Increment(ref _yaraNotScanned);
    }

    public void ReportYaraNotScanned()
    {
        var n = YaraNotScanned;
        if (n == _yaraNotScannedReported || DateTime.Now - _yaraNotScannedAlert < TimeSpan.FromHours(1)) return;
        var count = n - _yaraNotScannedReported;
        _yaraNotScannedReported = n;
        _yaraNotScannedAlert = DateTime.Now;
        _ctx.Event("system", "Medium", $"YARA could not check {count} file{(count == 1 ? "" : "s")}",
                   detail: "The program behind these alerts was not scanned by YARA (unreadable, larger than 50 MB, a scan that timed out, or the sandbox could not start). " +
                           "Each alert says why. Scan such a file with Microsoft Defender.",
                   extra: new() { ["kind"] = "health", ["count"] = count });
    }

    private bool _sandboxWarned;
    public const long YaraMaxBytes = 50L * 1024 * 1024;

    internal readonly record struct YaraResult(string? Hit, string? NotScanned);

    internal YaraResult ScanFile(string image)
    {
        if (!LocalPath.IsLocal(image)) return new(null, NetworkPathNote);
        var fi = new FileInfo(image);
        if (!fi.Exists) return new(null, "the file no longer exists");
        if (fi.Length > YaraMaxBytes) return new(null, "larger than 50 MB");
        var key = Win32.FileChangeStamp(image);
        if (key is not null && _yaraCache.TryGetValue(key, out var cached)) return new(cached, null);
        string[] args = File.Exists(_ctx.Paths.CompiledYara) ? ["-C", _ctx.Paths.CompiledYara, image] : [.. _yaraRuleFiles, image];
        if (!File.Exists(_ctx.Paths.YaraExe) || args.Length <= 1) return new(null, "YARA or its rules are not installed");
        var run = Sandbox.RunCapture(_ctx.Paths.YaraExe, args, timeoutSeconds: 60, memoryMb: 1024, readAs: Sandbox.OwnerOf(image));
        if (!run.Started)
        {
            if (!_sandboxWarned) { _ctx.Log.Error($"YARA sandbox could not start, file not scanned: {run.Error}"); _sandboxWarned = true; }
            return new(null, "the YARA sandbox could not start");
        }
        var r = ParseYaraOutput(run.Exit, run.Output, run.Error);
        if (r.NotScanned is null && key is not null)
        {
            if (_yaraCache.Count > 1000) _yaraCache.Clear();
            _yaraCache[key] = r.Hit;
        }
        return r;
    }

    internal static YaraResult ParseYaraOutput(int exit, string output, string error)
    {
        if (error.Length > 0) return new(null, error == "timeout" ? "the scan timed out" : error);
        var lines = output.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
        var err = lines.FirstOrDefault(l => l.StartsWith("error", StringComparison.OrdinalIgnoreCase));
        var hit = lines.FirstOrDefault(l => !l.StartsWith("error", StringComparison.OrdinalIgnoreCase) && !l.StartsWith("warning", StringComparison.OrdinalIgnoreCase))?.Split(' ')[0].Trim();
        if (!string.IsNullOrEmpty(hit)) return new(hit, null);
        if (err is not null) return new(null, err.Length > 200 ? err[..200] : err);
        if (exit != 0) return new(null, $"YARA ended with exit code {exit}");
        return new(null, null);
    }

    private readonly Dictionary<int, (Win32.ProcInfo P, DateTime Seen)> _history = [];
    public const int MaxHistory = 20_000;
    public static readonly TimeSpan HistoryKeep = TimeSpan.FromMinutes(15);

    private Dictionary<int, Win32.ProcInfo> Snapshot()
    {
        if ((DateTime.Now - _snapshotTime).TotalSeconds >= 2)
        {
            _snapshot = Win32.ProcessSnapshot();
            _snapshotTime = DateTime.Now;
            foreach (var (pid, p) in _snapshot) if (p.Path.Length > 0) _history[pid] = (p, _snapshotTime);
            PruneHistory();
        }
        return _snapshot;
    }

    private void Remember(Win32.ProcInfo p)
    {
        if (p.Pid <= 4 || p.Path.Length == 0) return;
        _history[p.Pid] = (p, DateTime.Now);
        PruneHistory();
    }

    private void PruneHistory()
    {
        if (_history.Count < MaxHistory / 2) return;
        var cut = DateTime.Now - HistoryKeep;
        foreach (var k in _history.Where(kv => kv.Value.Seen < cut).Select(kv => kv.Key).ToList()) _history.Remove(k);
        if (_history.Count >= MaxHistory)
            foreach (var k in _history.OrderBy(kv => kv.Value.Seen).Take(_history.Count - MaxHistory / 2).Select(kv => kv.Key).ToList()) _history.Remove(k);
    }

    private Win32.ProcInfo? Find(int pid)
    {
        if (pid <= 4) return null;
        if (Snapshot().TryGetValue(pid, out var p) && p.Path.Length > 0) return p;
        return _history.TryGetValue(pid, out var h) ? h.P : null;
    }

    internal static DateTime CreatedOf(EventRecord r) =>
        DateTime.TryParse(r["UtcTime"], System.Globalization.CultureInfo.InvariantCulture,
                          System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var t)
            ? t.ToLocalTime() : DateTime.MinValue;

    private List<(string Path, int Pid)> Lineage(EventRecord r, string parent, string image)
    {
        var list = new List<(string Path, int Pid)>();
        Win32.ProcInfo? p = null;
        int.TryParse(r["ParentProcessId"], out var ppid);
        var pidText = r["ProcessId"].Length > 0 ? r["ProcessId"] : r["SourceProcessId"];
        int.TryParse(pidText, out var pid);
        if (r.Id == 1)
        {
            if (parent.Length > 0) list.Add((parent, ppid));
            if (Find(ppid) is { } q && Ps.Eq(q.Path, parent)) p = q;
            if (pid > 4 && image.Length > 0) Remember(new Win32.ProcInfo(pid, ppid, image, CreatedOf(r)));
        }
        else if (Find(pid) is { } self && (image.Length == 0 || Ps.Eq(self.Path, image)))
        {
            if (Find(self.ParentPid) is { } q && q.Path.Length > 0 && (self.Created == DateTime.MinValue || q.Created <= self.Created)) { list.Add((q.Path, q.Pid)); p = q; }
        }
        else if (parent.Length > 0) list.Add((parent, ppid));
        while (p is not null && list.Count < Catalog.MaxChain && Find(p.ParentPid) is { } up)
        {
            if (up.Path.Length == 0 || (p.Created != DateTime.MinValue && up.Created > p.Created) || list.Any(x => x.Pid == up.Pid)) break;
            list.Add((up.Path, up.Pid));
            p = up;
        }
        return list;
    }

    private string ResolveParent(EventRecord r)
    {
        var par = r["ParentImage"].Trim();
        if (par.Length > 0 && par != "-") return par;
        if (!int.TryParse(r["ParentProcessId"], out var pid) || pid <= 4) return "";
        return Snapshot().TryGetValue(pid, out var p) && p.Path.Length > 0 ? p.Path : "";
    }

    public Action<string>? Canary { get; set; }

    private long _rechecks;

    public bool YaraWorkerAlive => _yaraThread?.IsAlive == true;

    private string _configHash = "";

    public void Handle(EventRecord r) => Handle(r, null);

    private void Handle(EventRecord r, List<string>? knownAncestors)
    {
        if (r.Id is 4 or 16) { SensorStateChanged(r); return; }
        var rule = r["RuleName"].Trim();
        if (rule == "-") rule = "";
        if (r.Id == 11 && rule == Watchdog.CanaryRule) { Canary?.Invoke(r["TargetFilename"]); return; }
        if (_ctx.State.IsPaused("realtime")) return;
        if (rule.Length == 0 && r.Id is 19 or 20 or 21) rule = "WMI persistence";
        if (rule.Length == 0) return;

        switch (OwnProcess.Check(r.Data, _ctx.Paths.Root))
        {
            case OwnProcess.Verdict.Own: return;
            case OwnProcess.Verdict.NearMiss:
                var nm = Ps.Rx("FreeEDR-|EDR-(Engine|Scan|Tray|Control)").IsMatch(r["CommandLine"]) ? r["CommandLine"] : r["ParentCommandLine"];
                if (_nearMiss.Add(nm))
                {
                    var img0 = r["Image"].Length > 0 ? r["Image"] : r["ParentImage"];
                    _ctx.Log.Warn($"Command line imitates FreeEDR's own programs: {nm}");
                    _ctx.Event("realtime", "High", "Command line imitates FreeEDR's own scripts", img0, nm,
                               new() { ["rule"] = "Command line imitates FreeEDR's own scripts", ["user"] = r["User"], ["parent"] = r["ParentImage"], ["sysmonId"] = r.Id });
                }
                break;
        }

        var oldRule = _ruleNames.Count > 0 && rule != "WMI persistence" && !_ruleNames.Contains(rule);
        if (oldRule) { StaleRule = rule; StaleRuleTime = DateTime.Now; }
        var image = r["Image"].Length > 0 ? r["Image"] : r["SourceImage"].Length > 0 ? r["SourceImage"] : r["ImageLoaded"];
        var parentRaw = r["ParentImage"].Trim();
        var parent = r.Id == 1 ? ResolveParent(r) : parentRaw == "-" ? "" : parentRaw;
        List<(string Path, int Pid)>? lineage = null;
        List<(string Path, int Pid)> LineageNow() => lineage ??= Lineage(r, parent, image);
        if (parent.Length == 0 && r.Id != 1)
        {
            if (knownAncestors is { Count: > 0 }) parent = knownAncestors[0];
            else if (knownAncestors is null && LineageNow() is { Count: > 0 } up) parent = up[0].Path;
        }
        var detail = r.Id switch
        {
            3 => $"Connected to {r["DestinationIp"]}:{r["DestinationPort"]} {r["DestinationHostname"]}".Trim(),
            6 => $"Driver: {r["ImageLoaded"]}  Signature: {r["Signature"]} ({r["SignatureStatus"]})",
            8 => $"Injected into: {r["TargetImage"]}",
            10 => $"Opened {r["TargetImage"]} with access {r["GrantedAccess"]}",
            11 => $"Created: {r["TargetFilename"]}",
            12 or 13 or 14 => r["TargetObject"] + (r["Details"].Length > 0 ? " = " + r["Details"] : ""),
            19 or 20 or 21 => $"WMI {r["Operation"]} {r["EventType"]}: {r["Name"]} {r["Query"]} {r["Destination"]}".Trim(),
            _ => r["CommandLine"],
        };

        if (Detection.BuiltInBenign(rule, r.Id, image, detail, r["EventType"]) is not null) return;

        var anc = knownAncestors;
        IReadOnlyList<string> AncestorsOf(int n) => (anc ??= LineageNow().Select(x => x.Path).ToList()).Take(Math.Max(1, n)).ToList();
        var hash = r["Hashes"].Length > 0 ? Ps.Rx(",.*$").Replace(Ps.Rx("^.*SHA256=").Replace(r["Hashes"], ""), "") : "";
        var deferredBefore = _signers.Deferred;
        if (Detection.RealtimeExcluded(_ctx.Excl["realtimePath"], _ctx.Excl["realtime"], rule, image, parent, detail, AncestorsOf, _signers) is { } allow)
        {
            if (r.Id == 1 && allow.Str("profile").Length > 0 && (allow.Str("parent").Length > 0 || allow.Str("signer").Length > 0)) _ctx.Proven.Add(r["CommandLine"], allow.Str("profile"));
            _ctx.AllowHits.Hit(allow);
            AllowedMalwareCheck(r, rule, image, parent, detail, hash, allow);
            return;
        }
        if (knownAncestors is null && _signers.Deferred != deferredBefore)
        {
            var chain = AncestorsOf(Catalog.MaxChain).ToList();
            var check = new[] { image, parent }.Concat(chain).Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (_ctx.Maintenance.Post($"Signer re-check {Interlocked.Increment(ref _rechecks)}", () =>
                {
                    foreach (var p in check) _signers.Warm(p);
                    lock (_ctx.Gate) Handle(r, chain);
                }))
                return;
        }

        var blade = "realtime";
        var sev = Catalog.RuleSeverity.TryGetValue(rule, out var s) ? s : r.Id is 19 or 20 or 21 ? "High" : "Medium";
        var title = rule;
        var extra = new JsonObject { ["rule"] = rule, ["sha256"] = hash, ["parent"] = parent, ["user"] = r["User"], ["sysmonId"] = r.Id };
        ChainFields(r, extra, parentRaw, parent);
        if (oldRule) extra["oldRule"] = true;
        if (image.Length > 0 && !LocalPath.IsLocal(image)) extra["networkPath"] = true;
        {
            var a = AncestorsOf(Catalog.MaxChain).Skip(1).ToList();
            if (a.Count > 0) extra["ancestors"] = a.ToJsonArray();
            if (knownAncestors is null && lineage is { Count: > 1 } lin && !extra.ContainsKey("ancestorPids"))
                extra["ancestorPids"] = new JsonArray(lin.Skip(1).Select(x => (JsonNode?)JsonValue.Create(x.Pid)).ToArray());
            if (parent.Length > 0 && !extra.ContainsKey("parentPid") && lineage is { Count: > 0 } l0 && l0[0].Pid > 4) extra["parentPid"] = l0[0].Pid.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        if (_ctx.Startup.IsRepeat(r.Id, rule, detail)) return;

        if (!_ctx.State.IsPaused("malware"))
        {
            if (KnownMalware(hash) is { } name)
            {
                blade = "ioc"; sev = "Critical";
                title = name.Length > 0 ? $"Known malware: {name}" : $"Known malware hash ({rule})";
                extra["threat"] = name;
            }
            if (YaraCandidate(image))
            {
                if (_yaraQueue.TryAdd(new YaraJob(blade, sev, title, image, detail, extra))) return;
                extra["yaraSkipped"] = true;
                Dropped++;
            }
        }
        _ctx.Event(blade, sev, title, image, detail, extra);
    }

    internal static void ChainFields(EventRecord r, JsonObject extra, string parentRaw, string parent)
    {
        static string Cap(string s, int n) => s.Length > n ? s[..n] + "..." : s;
        void Set(string k, string v) { if (v.Length > 0 && v != "-") extra[k] = v; }
        Set("pid", r["ProcessId"].Length > 0 ? r["ProcessId"] : r["SourceProcessId"]);
        Set("parentPid", r["ParentProcessId"]);
        Set("parentCmd", Cap(r["ParentCommandLine"], 600));
        Set("eventType", r["EventType"]);
        Set("integrity", r["IntegrityLevel"]);
        var created = CreatedOf(r);
        if (created == DateTime.MinValue) created = r.Time;
        if (created != DateTime.MinValue && !extra.ContainsKey("eventTime"))
            extra["eventTime"] = created.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        if (parent.Length > 0 && (parentRaw.Length == 0 || parentRaw == "-")) extra["parentResolved"] = true;
        switch (r.Id)
        {
            case 3:
                Set("destIp", r["DestinationIp"]); Set("destPort", r["DestinationPort"]); Set("destHost", r["DestinationHostname"]);
                Set("srcPort", r["SourcePort"]); Set("protocol", r["Protocol"]);
                break;
            case 8 or 10: Set("target", r["TargetImage"]); Set("targetPid", r["TargetProcessId"]); break;
            case 11: Set("target", r["TargetFilename"]); break;
            case 12 or 13 or 14: Set("target", r["TargetObject"]); break;
            case 6: Set("target", r["ImageLoaded"]); break;
        }
    }

    private string? KnownMalware(string hash) =>
        hash.Length > 0 && _ioc.TryGetValue(hash, out var name) && !_ctx.Excl["ioc"].Any(x => Ps.Eq(x.Str("sha256"), hash)) ? name : null;

    public const string NetworkPathNote = "the program is on a network path or behind a link to one: FreeEDR does not open it as SYSTEM";

    private bool YaraCandidate(string image) =>
        image.Length > 0 && !image.StartsWith(EdrPaths.SystemRoot + "\\", StringComparison.OrdinalIgnoreCase) && LocalPath.IsLocal(image) && File.Exists(image) &&
        !_ctx.Excl["yara"].Any(x => Ps.Like(image, x.Str("image")));

    private void AllowedMalwareCheck(EventRecord r, string rule, string image, string parent, string detail, string hash, JsonObject allow)
    {
        if (_ctx.State.IsPaused("malware")) return;
        var extra = new JsonObject
        {
            ["rule"] = rule, ["sha256"] = hash, ["parent"] = parent, ["user"] = r["User"], ["sysmonId"] = r.Id,
            ["allowedBehaviour"] = allow.Str("id").Length > 0 ? allow.Str("id") : "built-in",
        };
        var note = "The program's behaviour is allowed in FreeEDR, but the program itself matched a malware check.";
        if (KnownMalware(hash) is { } name)
        {
            extra["threat"] = name;
            _ctx.Event("ioc", "Critical", name.Length > 0 ? $"Known malware: {name}" : $"Known malware hash ({rule})", image, $"{detail}\n{note}", extra);
            return;
        }
        if (YaraCandidate(image) && _yaraQueue.Count < AllowedYaraShare)
            _yaraQueue.TryAdd(new YaraJob("realtime", "Medium", rule, image, $"{detail}\n{note}", extra, OnlyIfHit: true));
    }

    public void Dispose()
    {
        _stop.Cancel();
        _yaraQueue.CompleteAdding();
        _yaraThread?.Join(3000);
    }
}

internal sealed class SignerCache(ISignerLookup? inner = null, long budget = 0, Action<string>? defer = null) : ISignerLookup
{
    public const long MainLoopBudget = 256L * 1024 * 1024;
    public const int MaxEntries = 2000;

    private readonly ISignerLookup _inner = inner ?? new Edr.Core.Native.AuthenticodeSigners();
    private readonly Dictionary<string, string?> _cache = new(StringComparer.Ordinal);
    private DateTime _window = DateTime.MinValue;
    private long _used, _deferred, _checked;

    public long Deferred => Interlocked.Read(ref _deferred);
    public long Checked => Interlocked.Read(ref _checked);

    public string? SignerOf(string path)
    {
        if (!LocalPath.IsLocal(path) || !File.Exists(path)) return null;
        var k = Win32.FileChangeStamp(path);
        if (k is not null) lock (_cache) if (_cache.TryGetValue(k, out var s)) return s;
        if (budget > 0 && !TakeBudget(path))
        {
            Interlocked.Increment(ref _deferred);
            if (k is not null) defer?.Invoke(path);
            return null;
        }
        return Verify(path, k);
    }

    public void Warm(string path)
    {
        if (!LocalPath.IsLocal(path) || !File.Exists(path)) return;
        var k = Win32.FileChangeStamp(path);
        if (k is null) return;
        lock (_cache) if (_cache.ContainsKey(k)) return;
        Verify(path, k);
    }

    private string? Verify(string path, string? k)
    {
        Interlocked.Increment(ref _checked);
        var v = _inner.SignerOf(path);
        if (k is not null)
            lock (_cache)
            {
                if (_cache.Count >= MaxEntries) _cache.Clear();
                _cache[k] = v;
            }
        return v;
    }

    private bool TakeBudget(string path)
    {
        long size;
        try { size = new FileInfo(path).Length; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
        lock (_cache)
        {
            var now = DateTime.UtcNow;
            if (now - _window >= TimeSpan.FromMinutes(1)) { _window = now; _used = 0; }
            if (size > budget || _used + size > budget) return false;
            _used += size;
            return true;
        }
    }
}

internal static class EnumerableExtensions
{
    public static IEnumerable<T> AsEnumerableSafe<T>(this IEnumerable<T> source)
    {
        using var e = source.GetEnumerator();
        while (true)
        {
            try { if (!e.MoveNext()) yield break; }
            catch (OperationCanceledException) { yield break; }
            yield return e.Current;
        }
    }
}
