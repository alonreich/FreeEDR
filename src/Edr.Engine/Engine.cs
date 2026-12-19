using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Security.AccessControl;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class Engine : IDisposable
{
    private sealed record Watch(string Sid, string Channel, string XPath, bool Optional = false);
    private sealed record Item(string Sid, string? Xml, string? Bookmark, int Error);

    private static readonly Watch[] Watches =
    [
        new("w2b-4625", "Security", "*[System[(EventID=4625)]]"),
        new("w2b-rdp140", "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", "*[System[(EventID=140)]]"),
        new("rt-sysmon", "Microsoft-Windows-Sysmon/Operational", "*[System[(EventID=1 or EventID=3 or EventID=4 or EventID=6 or EventID=8 or EventID=10 or EventID=11 or EventID=12 or EventID=13 or EventID=14 or EventID=19 or EventID=20 or EventID=21 or EventID=16)]]"),
        new("def", "Microsoft-Windows-Windows Defender/Operational", "*[System[(EventID=1116 or EventID=1121 or EventID=1122 or EventID=1123 or EventID=1124)]]"),
        new("logon-ok", "Security", "*[System[(EventID=4624)] and EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']]"),
        new("clear-sec", "Security", "*[System[(EventID=1102)]]"),
        new("clear-sys", "System", "*[System[(EventID=104)]]"),
        new("w2b-lockout", "Security", "*[System[(EventID=4740)]]"),
        new("w2b-sql", "Application", "*[System[(EventID=18456)]]"),
        new("w2b-ssh", "OpenSSH/Operational", "*[System[(EventID=4)]]", Optional: true),
    ];

    private readonly Context _ctx;
    private readonly Wail2Ban _w2b;
    private readonly Realtime _rt;
    private readonly DefenderEvents _def;
    private readonly Scanner _scanner;
    private readonly Commands _commands;
    private readonly EventArchive _archive;
    private readonly PipeServer _pipe;
    private readonly CommandIntake _intake;
    private readonly NetWatch _net;
    private readonly ClipboardReports _clip;
    private readonly Watchdog _watch;
    private const int QueueCapacity = 10_000;
    private readonly BlockingCollection<Item> _queue = new(QueueCapacity);
    private CancellationToken _stop;
    private volatile string? _closingSid;
    private long _intakeDropped;
    private long _intakeDroppedReported;
    private long _readDroppedClosed;
    private long _readDroppedReported;
    private readonly Dictionary<string, EventSubscription> _subs = [];
    private readonly Dictionary<string, string> _watchErrors = [];
    private readonly Dictionary<string, string> _bookmarks = [];
    private bool _bookmarksDirty;
    private DateTime _bookmarksSaved = DateTime.Now;
    private int _lagSeconds;
    private Mutex? _mutex;

    private bool _sysmonOk = true;
    private string _sysmonMsg = "";
    private string _sysmonSvc = "";
    private string _sysmonDrv = "";
    private DateTime _lastSysmonRestart = DateTime.MinValue;
    private readonly AutoResetEvent _commandSignal = new(false);
    private Thread? _commandThread;

    internal EnforceWorker Enforce { get; }

    public Engine(EdrPaths paths)
    {
        _ctx = new Context(paths);
        _w2b = new Wail2Ban(_ctx);
        _rt = new Realtime(_ctx);
        _def = new DefenderEvents(_ctx);
        _scanner = new Scanner(_ctx);
        _commands = new Commands(_ctx, _w2b, _scanner);
        _archive = new EventArchive(_ctx);
        _pipe = new PipeServer(_ctx);
        _intake = new CommandIntake(_ctx);
        _net = new NetWatch(_ctx);
        _clip = new ClipboardReports(_ctx);
        _watch = new Watchdog(_ctx);
        _rt.Canary = _watch.SawCanary;
        _ctx.Changed = _pipe.Changed;
        Enforce = new EnforceWorker(_ctx);
        _ctx.Alerted = e => { Enforce.Consider(e); _net.WantOwner(e); };
        _pipe.Queued = () => _commandSignal.Set();
    }

    private void Safely(string name, Action a)
    {
        lock (_ctx.Gate)
        {
            try { a(); }
            catch (Exception e) { _ctx.Log.Error($"{name} failed: {e.GetType().Name}: {e.Message}"); }
        }
    }

    private void Later(Background worker, string name, Action a) =>
        Safely(name, () => { if (!worker.Post(name, a)) _ctx.Log.Warn($"{name}: the {worker.Name} queue is full, skipped this time"); });

    private void CommandLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            WaitHandle.WaitAny([_commandSignal, _stop.WaitHandle], 250);
            if (_stop.IsCancellationRequested) break;
            Safely("Commands", () => _commands.RunQueued(_intake));
            Safely("Pipe requests", () => _pipe.Drain(RunPipeRequest));
        }
    }

    private bool AcquireMutex()
    {
        try
        {
            var sec = new MutexSecurity();
            sec.AddAccessRule(new MutexAccessRule(new System.Security.Principal.SecurityIdentifier(EdrPaths.SystemSid), MutexRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new MutexAccessRule(new System.Security.Principal.SecurityIdentifier(EdrPaths.AdminsSid), MutexRights.FullControl, AccessControlType.Allow));
            _mutex = MutexAcl.Create(true, EdrPaths.EngineMutex, out var created, sec);
            if (created) return true;
            var others = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(EdrPaths.EngineExe)).Where(p => p.Id != Environment.ProcessId).ToList();
            if (others.Count > 0) return false;
            _ctx.Log.Warn($"Mutex '{EdrPaths.EngineMutex}' existed without a running engine; continuing.");
            return true;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
        {
            _ctx.Log.Error($"Failed to acquire the engine mutex: {e.Message}");
            return true;
        }
    }

    public int Run(CancellationToken stop)
    {
        _stop = stop;
        foreach (var d in new[] { _ctx.Paths.DataDir, _ctx.Paths.ControlDir, _ctx.Paths.InboxDir }) Directory.CreateDirectory(d);
        if (!AcquireMutex()) { _ctx.Log.Warn("Another engine is running - exiting"); return 0; }
        JsonFile.Recovered = (path, why) =>
        {
            _ctx.Log.Warn($"Settings file '{path}' damaged ({why}) - restored from backup");
            _ctx.Event("system", "High", "Settings file damaged - restored from backup", detail: $"File '{path}' was damaged and restored from backup.", extra: new() { ["kind"] = "status" });
        };
        HoldOwnFiles();
        _ctx.Log.Audit($"Engine started (PID {Environment.ProcessId}, {Version()})");
        _ctx.LoadConfig(strict: true);
        _ctx.State.Load();
        Safely("Engine downtime", ReportDowntime);
        Safely("Settings guard", _ctx.Guard.Start);
        _watch.Load();
        _ctx.Proven.Load(_ctx.State.Seen("provenCommands"));
        _ctx.Startup.Load(_ctx.State.Seen("startupValues"));
        _ctx.AllowHits.Load(_ctx.State.GetObject("allowHits"));
        _ctx.Excl.Load();
        _ctx.Blocks.Load();
        Safely("File guards", GuardOwnFiles);
        _sysmonOk = _ctx.State.GetBool("sysmonOk") != false;
        _ctx.Enforcer.Start();
        _ctx.Maintenance.Start();

        Later(_ctx.Maintenance, "User folders", () =>
        {
            UserFolders.Ensure(_ctx.Paths, repair: true);
            if (Directory.Exists(_ctx.Paths.InboxDir)) SafeAcl.SetFolder(_ctx.Paths.InboxDir, SafeAcl.InboxRules());
            UpdateStage.RemoveLeftovers(_ctx.Paths);
        });
        Safely("Event views", () => UserFolders.RefreshViews(_ctx));
        Safely("Admin-only folders", () =>
        {
            foreach (var d in _ctx.Paths.AdminOnlyDirs) Edr.Core.Native.AdminOnly.Directory(d);
            foreach (var f in _ctx.Paths.AdminOnlyFiles) Edr.Core.Native.AdminOnly.File(f);
        });
        Safely("Local IPs", _w2b.UpdateSelfIps);
        Safely("Strikes", _w2b.ReadStrikes);
        Safely("Bookmarks", LoadBookmarks);
        Safely("IOC list", _rt.UpdateIocSet);
        Safely("Sandbox session", () => { Sandbox.PrepareSession(); _ctx.Log.Info($"Sandbox: RESTRICTED {Sandbox.Session}"); });
        Safely("YARA rules", _rt.UpdateYaraRules);
        Safely("YARA worker", _rt.StartYaraWorker);
        Safely("Sysmon rules", _rt.UpdateRuleNames);
        Safely("IPv6 RDP rules", _w2b.ApplyRdpIpv6Setting);
        Safely("Startup sync", _w2b.SyncRecentFailures);
        foreach (var w in Watches) Safely($"Watcher {w.Sid}", () => StartWatch(w));
        Safely("Event archive", _archive.Start);
        Safely("Network watch", _net.Start);
        Safely("Pipe", _pipe.Start);
        Safely("Command intake", _intake.Start);
        _commandThread = new Thread(CommandLoop) { IsBackground = true, Name = "Engine commands" };
        _commandThread.Start();
        Safely("Sysmon health", SysmonHealth);
        Later(_ctx.Maintenance, "Defender status", _def.UpdateStatus);
        Later(_ctx.Enforcer, "Ban expiry", _w2b.ExpireBans);
        Safely("Status", WriteStatus);

        var now = DateTime.Now;
        DateTime nextStatus = now, nextMinute = now.AddSeconds(60), nextFive = now.AddMinutes(5), nextTen = now.AddMinutes(10);
        var nextSettings = now.AddSeconds(5);
        var cadence = Stopwatch.StartNew();
        var sinceCadence = 0;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var batch = 0;
                while (batch < 50)
                {
                    Item? it;
                    try { if (!_queue.TryTake(out it, batch == 0 ? 1000 : 0, stop)) break; }
                    catch (OperationCanceledException) { break; }
                    batch++; sinceCadence++;
                    Safely("Event handling", () => Handle(it));
                    if (sinceCadence >= 50 || cadence.ElapsedMilliseconds >= 2000)
                    {
                        Safely("Exclusions reload", _ctx.Excl.ReloadIfChanged);
                        if (DateTime.Now >= nextStatus) { nextStatus = DateTime.Now.AddSeconds(15); Safely("Status", WriteStatus); }
                        SaveBookmarks();
                        sinceCadence = 0;
                        cadence.Restart();
                    }
                }
                now = DateTime.Now;
                if (now >= nextSettings)
                {
                    nextSettings = now.AddSeconds(5);
                    Safely("Settings reload", () => { if (_ctx.ReloadConfigIfChanged()) { _w2b.ApplyRdpIpv6Setting(); nextStatus = now; } });
                }
                Safely("Exclusions reload", _ctx.Excl.ReloadIfChanged);
                if (now >= nextMinute)
                {
                    nextMinute = now.AddSeconds(60);
                    Safely("Attempts cleanup", _w2b.Housekeeping);
                    Later(_ctx.Enforcer, "Permanent bans", _w2b.RepairPermanentBans);
                    Later(_ctx.Enforcer, "Ban expiry", _w2b.ExpireBans);
                    Safely("Sysmon health", SysmonHealth);
                    Safely("Scan", _scanner.Watch);
                    Safely("Intake drops", ReportIntakeDrops);
                    Safely("Command intake health", _intake.CheckStalls);
                    Safely("Worker health", () => { _ctx.Enforcer.CheckStall(); _ctx.Maintenance.CheckStall(); });
                    Safely("YARA coverage", _rt.ReportYaraNotScanned);
                    Safely("Sandbox", ReportSandbox);
                    Safely("Event writes", ReportEventWriteFailures);
                    Safely("Event archive health", ReportArchiveProblem);
                    Safely("Verdicts file", _ctx.Blocks.CheckIfChanged);
                    Safely("Log clear summary", ReportClearBurst);
                    Safely("Broad trusts", ExpireBroadTrusts);
                    Safely("Module checks", CheckModules);
                    Later(_ctx.Maintenance, "User folders", () => UserFolders.Ensure(_ctx.Paths));
                    Later(_ctx.Maintenance, "Event views", () => UserFolders.RefreshViews(_ctx));
                }
                if (now >= nextFive)
                {
                    nextFive = now.AddMinutes(5);
                    Safely("Local IPs", _w2b.UpdateSelfIps);
                    Later(_ctx.Maintenance, "IOC list", _rt.UpdateIocSet);
                    foreach (var w in Watches.Where(w => _watchErrors.ContainsKey(w.Sid))) Safely($"Watcher {w.Sid}", () => StartWatch(w));
                    Safely("Event archive", _archive.RetryMissing);
                }
                if (now >= nextTen) { nextTen = now.AddMinutes(10); Later(_ctx.Maintenance, "Defender status", _def.UpdateStatus); }
                if (now >= nextStatus) { nextStatus = now.AddSeconds(15); Safely("Status", WriteStatus); }
                SaveBookmarks();
            }
        }
        finally
        {
            _commandSignal.Set();
            _commandThread?.Join(5000);
            Safely("Scan stop", () => _scanner.Stop("engine stopping"));
            Safely("Shutdown strikes save", () => _w2b.SaveStrikes(force: true));
            _bookmarksDirty = true;
            Safely("Shutdown bookmarks save", () => SaveBookmarks(force: true));
            _ctx.State.Set("lastAlive", DateTime.Now.ToString("s", CultureInfo.InvariantCulture));
            _ctx.State.Set("lastStop", ServiceHost.ShutdownRequested ? "shutdown" : "stop");
            Safely("Shutdown state save", _ctx.State.Save);
            _ctx.Log.Audit($"Engine stopped ({(ServiceHost.ShutdownRequested ? "Windows is shutting down" : "service stop")})");
        }
        return 0;
    }

    private PipeServer.Outcome RunPipeRequest(JsonObject cmd, bool admin)
    {
        if (PatternRules.UserPipeActions.Contains(cmd.Str("action"))) return _clip.Report(cmd);
        var ok = _commands.Execute(cmd, admin);
        return new PipeServer.Outcome(ok, _commands.LastNote, _commands.LastFailed);
    }

    private void Handle(Item it)
    {
        if (it.Xml is null)
        {
            _ctx.Log.Error($"Watcher {it.Sid} error {it.Error} - restarting it");
            if (Watches.FirstOrDefault(w => w.Sid == it.Sid) is { } w) StartWatch(w);
            return;
        }
        if (it.Bookmark is not null) { _bookmarks[it.Sid] = it.Bookmark; _bookmarksDirty = true; }
        var r = EventRecord.FromXml(it.Xml);
        if (r is null) return;
        _lagSeconds = Math.Max(0, (int)(DateTime.Now - r.Time).TotalSeconds);
        var replay = r.Time < _ctx.Started;
        switch (it.Sid)
        {
            case "w2b-4625": if (Wail2Ban.IpFrom(r, fallback: false) is { } ip) _w2b.AddFailure(ip, "Security", r.Time, replay); break;
            case "w2b-rdp140": if (Wail2Ban.IpFrom(r) is { } ip2) _w2b.AddFailure(ip2, "RdpCoreTS", r.Time, replay); break;
            case "rt-sysmon": _rt.Handle(r); break;
            case "def": _def.Handle(r); break;
            case "logon-ok": _w2b.LogonSuccess(r); break;
            case "w2b-lockout": if (!replay) _w2b.Lockout(r); break;
            case "w2b-sql": _w2b.SqlFailure(r, replay); break;
            case "w2b-ssh": _w2b.SshEvent(r, replay); break;
            case "clear-sec" or "clear-sys": LogCleared(r); break;
        }
    }

    private void LogCleared(EventRecord r)
    {
        var log = r.Id == 1102 ? "Security" : r["Channel"].Length > 0 ? r["Channel"] : "a Windows log";
        var who = r["SubjectUserName"].Length > 0 ? (r["SubjectDomainName"].Length > 0 ? $"{r["SubjectDomainName"]}\\{r["SubjectUserName"]}" : r["SubjectUserName"]) : "unknown";
        var copy = _archive.WriteProblem.Length == 0 && _archive.Dropped == 0
            ? "FreeEDR's copy in data\\archive\\ still has what was archived before."
            : $"FreeEDR's copy in data\\archive\\ has what was archived before, but it may be incomplete: {(_archive.WriteProblem.Length > 0 ? _archive.WriteProblem : $"{_archive.Dropped} events could not be archived")}.";
        _ctx.Log.Audit($"Windows log '{log}' was cleared by {who}");
        if (_clears.Add(DateTime.Now, who, log)) return;
        _ctx.Event("realtime", "High", "Event log cleared", "", $"The {log} log was cleared by {who} at {r.Time:yyyy-MM-dd HH:mm:ss}. {copy}",
                   new() { ["rule"] = "Event log cleared", ["user"] = who, ["channel"] = log, ["kind"] = "log-cleared", ["eventId"] = r.Id });
    }

    private readonly ClearBurst _clears = new();

    private void ReportClearBurst()
    {
        if (_clears.TakeSummary(DateTime.Now) is not { } s) return;
        _ctx.Event("realtime", "High", $"{s.Count} more Windows logs were cleared", "",
                   $"Right after the first one, {s.Count} more logs were cleared by {s.Who} within {ClearBurst.Window.TotalMinutes:0} minutes (a tool or script that clears every log at once): {string.Join(", ", s.Logs)}{(s.Count > s.Logs.Count ? ", ..." : "")}. FreeEDR's copy in data\\archive\\ keeps what was archived before.",
                   new() { ["rule"] = "Event log cleared", ["user"] = s.Who, ["kind"] = "log-cleared", ["count"] = s.Count });
    }

    private void StartWatch(Watch w)
    {
        if (_subs.Remove(w.Sid, out var old))
        {
            _readDroppedClosed += old.Dropped;
            _closingSid = w.Sid;
            try { old.Dispose(); } finally { _closingSid = null; }
        }
        var bm = _bookmarks.GetValueOrDefault(w.Sid);
        void OnEvent(string xml, string? bookmark) => Enqueue(new Item(w.Sid, xml, bookmark, 0));
        void OnError(int code) => Enqueue(new Item(w.Sid, null, null, code));
        try
        {
            try { _subs[w.Sid] = EventSubscription.Start(w.Channel, w.XPath, bm, OnEvent, OnError); }
            catch (InvalidDataException e)
            {
                _ctx.Log.Warn($"Corrupt bookmark for {w.Sid}, falling back to now: {e.Message}");
                _bookmarks.Remove(w.Sid);
                _bookmarksDirty = true;
                _ctx.Event("system", "Medium", "Events may have been missed", detail: $"Watcher {w.Sid} bookmark was corrupt, falling back to current time: {e.Message}", extra: new() { ["kind"] = "status", ["sid"] = w.Sid });
                _subs[w.Sid] = EventSubscription.Start(w.Channel, w.XPath, null, OnEvent, OnError);
            }
            _watchErrors.Remove(w.Sid);
            _ctx.Log.Info($"Watching {w.Channel}{(bm is not null ? " from bookmark" : "")}");
        }
        catch (IOException e) when (w.Optional)
        {
            _ctx.Log.Info($"{w.Channel} is not on this PC: not watched ({e.Message})");
        }
        catch (IOException e)
        {
            _watchErrors[w.Sid] = e.Message;
            _ctx.Log.Error($"Cannot watch {w.Channel}: {e.Message}");
        }
    }

    private void Enqueue(Item it)
    {
        if (_queue.TryAdd(it)) return;
        try
        {
            while (!_stop.IsCancellationRequested && _closingSid != it.Sid)
                if (_queue.TryAdd(it, 250, _stop)) return;
        }
        catch (Exception e) when (e is OperationCanceledException or InvalidOperationException or ObjectDisposedException) { }
        Interlocked.Increment(ref _intakeDropped);
    }

    private void ReportDowntime()
    {
        var boot = DateTime.Now - TimeSpan.FromMilliseconds(Environment.TickCount64);
        var planned = JsonFile.ReadObject(EngineGap.PlannedFile(_ctx.Paths));
        var verdict = EngineGap.Assess(Ps.ToDate(_ctx.State.Get("lastAlive")), _ctx.State.Get("lastStop"), boot, DateTime.Now, planned);
        if (planned is not null)
        {
            _ctx.Log.Audit($"Engine restart planned by {planned.Str("by")} ({planned.Str("reason")})");
            JsonFile.TryDelete(EngineGap.PlannedFile(_ctx.Paths));
        }
        if (verdict is not null)
        {
            _ctx.Log.Warn($"{verdict.Title}: {verdict.Detail}");
            _ctx.Event("system", verdict.Severity, verdict.Title, detail: verdict.Detail, extra: new() { ["kind"] = "tamper", ["module"] = "engine", ["check"] = "engine-downtime" });
            if (verdict.Severity == "High") _ctx.AppEvent($"FreeEDR: {verdict.Title}. {verdict.Detail}", 4002, 2);
        }
        _ctx.State.Set("lastAlive", DateTime.Now.ToString("s", CultureInfo.InvariantCulture));
        _ctx.State.Set("lastStop", "");
        _ctx.State.Save();
    }

    private DateTime _aliveSaved = DateTime.MinValue;

    private void CheckModules()
    {
        if (DateTime.Now - _aliveSaved >= TimeSpan.FromMinutes(1))
        {
            _aliveSaved = DateTime.Now;
            _ctx.State.Set("lastAlive", DateTime.Now.ToString("s", CultureInfo.InvariantCulture));
            _ctx.State.Save();
        }
        var sysmon = _sysmonSvc != nameof(Services.State.Missing) && _sysmonSvc.Length > 0;
        _watch.Tick(sysmon);
        _watch.Check(new Watchdog.Inputs(
            SysmonInstalled: sysmon,
            RealtimePaused: _ctx.State.IsPaused("realtime"),
            MalwarePaused: _ctx.State.IsPaused("malware") || _ctx.State.IsPaused("edr"),
            ScanPaused: _ctx.State.IsPaused("edr") || (_ctx.State.IsPaused("sigma") && _ctx.State.IsPaused("cve")) || _ctx.Cfg.ScanTimes.Count == 0,
            Wail2BanPaused: _ctx.State.IsPaused("wail2ban"),
            SecurityWatchError: _watchErrors.GetValueOrDefault("w2b-4625") ?? "",
            YaraInstalled: File.Exists(_ctx.Paths.YaraExe),
            YaraRules: _rt.YaraRuleNames.Count,
            YaraWorker: _rt.YaraWorkerAlive,
            IocHashes: _rt.IocCount,
            Defender: _def.Status,
            LastScanEnd: Ps.ToDate(_ctx.State.Get("lastScanEnd")),
            ScanRunning: _scanner.Running,
            NetworkOn: _ctx.Cfg.Network.Watch && !_ctx.State.IsPaused("edr"),
            NetworkLastCycle: _net.LastCycle,
            AsService: Win32.IsSystem(),
            DefenderWatchError: _watchErrors.GetValueOrDefault("def") ?? "",
            IocListWritten: File.Exists(_ctx.Paths.IocFile) ? File.GetLastWriteTime(_ctx.Paths.IocFile) : null));
        if (_ctx.AllowHits.TakeDirty()) { _ctx.State.Set("allowHits", _ctx.AllowHits.ToJson()); _ctx.State.Save(); }
        if (_ctx.Proven.TakeDirty()) { _ctx.State.SetSeen("provenCommands", _ctx.Proven.ToSaved(), ProvenCommands.Keep); _ctx.State.Save(); }
        if (_ctx.Startup.TakeDirty()) { _ctx.State.SetSeen("startupValues", _ctx.Startup.ToSaved(), StartupValues.Keep); _ctx.State.Save(); }
    }

    private DateTime _nextBroadCheck = DateTime.MinValue;

    private void ExpireBroadTrusts()
    {
        var now = DateTime.Now;
        if (now < _nextBroadCheck) return;
        _nextBroadCheck = now.AddHours(6);
        foreach (var list in new[] { "realtimePath", "realtime", "sigma" })
            foreach (var x in _ctx.Excl[list].ToList())
                if (Calm.BroadExpired(AllowRisk.Of(list, new Rec(x)) is not null, x.Str("added"), _ctx.AllowHits.LastHitOf(x.Str("id")), _ctx.AllowHits.Since, now))
                    _ctx.Excl.Remove(list, x, $"FreeEDR (broad trust not used for {Calm.BroadAllowDays} days)");
    }

    private string _sandboxReported = "";

    private void ReportSandbox()
    {
        var d = Sandbox.Degraded;
        if (d.Length == 0 || d == _sandboxReported) return;
        _sandboxReported = d;
        _ctx.Log.Error($"Sandbox degraded: {d}");
        _ctx.Event("system", "High", "FreeEDR's sandbox could not isolate a scanner",
                   detail: $"{d}. FreeEDR did not run it without isolation (it could then read what only SYSTEM may read), so that check is skipped until the sandbox works. Real-time detection is not affected. Restart the PC; if this stays, reinstall FreeEDR.",
                   extra: new() { ["kind"] = "health" });
    }

    private string _archiveProblemReported = "";

    private void ReportArchiveProblem()
    {
        var problem = _archive.WriteProblem;
        if (problem.Length > 0 && problem != _archiveProblemReported)
        {
            _ctx.Log.Error($"Event archive: {problem} ({_archive.Dropped} events not archived so far)");
            _ctx.Event("system", "Medium", "The event-log archive is not keeping a full copy",
                       detail: $"FreeEDR's copy of the Windows event logs (data\\archive\\) is not up to date: {problem}. Detection is not affected, but a log someone clears may not be fully saved.",
                       extra: new() { ["kind"] = "health", ["dropped"] = _archive.Dropped });
        }
        else if (problem.Length == 0 && _archiveProblemReported.Length > 0)
            _ctx.Event("system", "Info", "The event-log archive works again", extra: new() { ["kind"] = "health" });
        _archiveProblemReported = problem;
    }

    private long ReadDropped => _readDroppedClosed + _subs.Values.Sum(s => s.Dropped) + EventSubscription.UnattributedDrops;

    private void ReportIntakeDrops()
    {
        ReportReadDrops();
        var n = Interlocked.Read(ref _intakeDropped);
        if (n == _intakeDroppedReported) return;
        var lost = n - _intakeDroppedReported;
        _intakeDroppedReported = n;
        _ctx.Log.Error($"{lost} event log records were dropped by the intake queue");
        _ctx.Event("system", "High", "Events may have been missed", detail: $"{lost} Windows event log records could not be queued for analysis (engine stopping or a watcher restarting during a flood).",
                   extra: new() { ["kind"] = "health", ["dropped"] = lost });
    }

    private void ReportReadDrops()
    {
        var n = ReadDropped;
        if (n == _readDroppedReported) return;
        var lost = n - _readDroppedReported;
        _readDroppedReported = n;
        var why = _subs.Values.Select(s => s.LastDropReason).LastOrDefault(r => r.Length > 0) ?? "";
        _ctx.Log.Error($"{lost} event log records could not be read by a watcher{(why.Length > 0 ? $" (last: {why})" : "")}");
        _ctx.Event("system", "High", "Events may have been missed",
                   detail: $"{lost} Windows event log records were delivered but could not be read for analysis{(why.Length > 0 ? $": {why}" : "")}.",
                   extra: new() { ["kind"] = "health", ["dropped"] = lost, ["stage"] = "read" });
    }

    private long _eventFailuresReported;
    private DateTime _eventFailuresAt = DateTime.MinValue;

    private void ReportEventWriteFailures()
    {
        var n = _ctx.Events.Failures;
        if (n == _eventFailuresReported || DateTime.Now - _eventFailuresAt < TimeSpan.FromMinutes(10)) return;
        _eventFailuresAt = DateTime.Now;
        var lost = n - _eventFailuresReported;
        _eventFailuresReported = n;
        var why = _ctx.Events.LastError;
        _ctx.Log.Error($"{lost} events could not be written to events.jsonl: {why}");
        _ctx.AppEvent($"FreeEDR could not record {lost} alerts or messages in its events file ({why}). Check free disk space and the FreeEDR data folder.", 4000, 2);
        _ctx.Event("system", "High", "Alerts could not be recorded", detail: $"{lost} alerts or messages could not be written to the events file ({why}). This is also recorded in the engine log and in the Windows Application log (source wail2ban, event 4000).",
                   extra: new() { ["kind"] = "health", ["lost"] = lost });
    }

    private void LoadBookmarks()
    {
        if (JsonFile.ReadObject(_ctx.Paths.BookmarksFile) is { } o)
            foreach (var (k, v) in o) if (Ps.Str(v).Length > 0) _bookmarks[k] = Ps.Str(v);
        _ctx.Log.Info($"Loaded {_bookmarks.Count} watcher bookmarks");
    }

    private void SaveBookmarks(bool force = false)
    {
        if (!_bookmarksDirty || (!force && (DateTime.Now - _bookmarksSaved).TotalSeconds < 15)) return;
        var o = new JsonObject();
        foreach (var (k, v) in _bookmarks) o[k] = v;
        try { JsonFile.WriteAtomic(_ctx.Paths.BookmarksFile, o); _bookmarksDirty = false; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { _ctx.Log.Warn($"Failed to save bookmarks: {e.Message}"); }
        _bookmarksSaved = DateTime.Now;
    }

    private static readonly TimeSpan SysmonRestartGrace = TimeSpan.FromSeconds(90);

    private void SysmonHealth()
    {
        var svc = Services.Query("Sysmon64");
        var drv = Services.Query("SysmonDrv");
        var msg = "";
        if (svc == Services.State.Missing) msg = "Sysmon is not installed";
        else if (svc != Services.State.Running)
        {
            if (DateTime.Now - _lastSysmonRestart > TimeSpan.FromMinutes(5))
            {
                _lastSysmonRestart = DateTime.Now;
                _ctx.Maintenance.Post("Sysmon restart", () =>
                {
                    if (!Services.Start("Sysmon64", 15)) return;
                    _ctx.Log.Audit("Sysmon service was stopped - restarted it");
                    _ctx.Event("system", "Medium", "Sysmon sensor was stopped and FreeEDR started it again",
                               detail: "The Sysmon service was not running, so Running programs was blind for a while. FreeEDR started it again. If you did not stop it, someone may have tried to switch detection off.",
                               extra: new() { ["kind"] = "tamper", ["module"] = "realtime", ["check"] = "sysmon-restart" });
                });
            }
            if (DateTime.Now - _lastSysmonRestart < SysmonRestartGrace && _sysmonOk)
            {
                _sysmonSvc = svc.ToString();
                return;
            }
            if (svc != Services.State.Running) msg = $"Sysmon service is {svc}";
        }
        if (msg.Length == 0 && drv != Services.State.Missing && drv != Services.State.Running) msg = $"Sysmon driver is {drv} - restart the PC";
        if (msg.Length == 0 && _watchErrors.ContainsKey("rt-sysmon")) msg = "Sysmon event log not readable";
        if (msg.Length == 0 && _rt.StaleRule is { } sr && (DateTime.Now - _rt.StaleRuleTime).TotalMinutes < 60)
            msg = $"Sysmon still runs an old rule set (alert \"{sr}\" is not in config\\sysmonconfig.xml) - restart the PC";
        var ok = msg.Length == 0;
        if (ok != _sysmonOk)
        {
            if (ok) _ctx.Event("system", "Info", "Sysmon sensor is healthy again", extra: new() { ["kind"] = "health" });
            else _ctx.Event("system", "High", "Sysmon sensor is not working", detail: $"{msg}. Real-time detection is blind until this is fixed.", extra: new() { ["kind"] = "health" });
        }
        if (_ctx.State.GetBool("sysmonOk") != ok) { _ctx.State.Set("sysmonOk", ok); _ctx.State.Save(); }
        _sysmonOk = ok;
        _sysmonMsg = ok ? "Running" : msg;
        _sysmonSvc = svc.ToString();
        _sysmonDrv = drv.ToString();
    }

    private JsonObject PauseInfo(string blade, string state)
    {
        var own = _ctx.State.PausedUntil(blade);
        return new JsonObject { ["state"] = state, ["pausedUntil"] = own.Length > 0 ? own : state == "paused" ? _ctx.State.PausedUntil("edr") : null };
    }

    private void WriteStatus()
    {
        var edrState = _watchErrors.ContainsKey("rt-sysmon") ? "error" : _ctx.State.State("edr");
        var w2State = _watchErrors.ContainsKey("w2b-4625") ? "error" : _ctx.State.State("wail2ban");
        var backlog = _queue.Count + _rt.YaraBacklog;
        if (backlog == 0) _lagSeconds = 0;
        var status = new JsonObject
        {
            ["heartbeat"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture),
            ["engineStarted"] = _ctx.Started.ToString("s", CultureInfo.InvariantCulture),
            ["version"] = Version(),
            ["mode"] = EnforceConfig.Parts.Any(_ctx.Cfg.Enforce.On) ? "enforce" : "detect-only",
            ["enforceMode"] = new JsonObject { ["realtime"] = _ctx.Cfg.Enforce.Realtime, ["malware"] = _ctx.Cfg.Enforce.Malware, ["network"] = _ctx.Cfg.Enforce.Network },
            ["backlog"] = backlog,
            ["dropped"] = _rt.Dropped,
            ["intakeDropped"] = Interlocked.Read(ref _intakeDropped),
            ["readDropped"] = ReadDropped,
            ["eventWriteFailures"] = _ctx.Events.Failures,
            ["eventViews"] = new JsonObject { ["accounts"] = _ctx.Events.Views?.Accounts.Count ?? 0, ["failures"] = _ctx.Events.Views?.Failures ?? 0 },
            ["lagSeconds"] = _lagSeconds,
            ["edr"] = new JsonObject
            {
                ["state"] = edrState, ["pausedUntil"] = NullIfEmpty(_ctx.State.PausedUntil("edr")), ["error"] = _watchErrors.GetValueOrDefault("rt-sysmon"),
                ["iocHashes"] = _rt.IocCount, ["yaraRules"] = _rt.YaraRuleNames.ToJsonArray(), ["yaraNotScanned"] = _rt.YaraNotScanned,
            },
            ["realtime"] = PauseInfo("realtime", _ctx.State.State("realtime")),
            ["malware"] = PauseInfo("malware", _ctx.State.State("malware")),
            ["sigma"] = PauseInfo("sigma", _ctx.State.State("sigma")),
            ["cve"] = PauseInfo("cve", _ctx.State.State("cve")),
            ["wail2ban"] = new JsonObject
            {
                ["state"] = w2State, ["pausedUntil"] = NullIfEmpty(_ctx.State.PausedUntil("wail2ban")), ["error"] = _watchErrors.GetValueOrDefault("w2b-4625"),
                ["banned"] = _w2b.BannedList(), ["bansQueued"] = _w2b.BansQueued, ["maxBans"] = Wail2Ban.MaxActiveBans, ["rdp140"] = !_watchErrors.ContainsKey("w2b-rdp140"), ["block"] = _ctx.Cfg.Wail2Ban.Block,
                ["tracked"] = _w2b.TrackedIps,
            },
            ["sysmon"] = new JsonObject { ["ok"] = _sysmonOk, ["message"] = _sysmonMsg, ["service"] = _sysmonSvc, ["driver"] = _sysmonDrv },
            ["defender"] = _def.Status?.DeepClone(),
            ["defenderMode"] = _ctx.Cfg.DefenderMode,
            ["scan"] = new JsonObject
            {
                ["running"] = _scanner.Running, ["lastStart"] = NullIfEmpty(_ctx.State.Get("lastScanStart")), ["lastEnd"] = NullIfEmpty(_ctx.State.Get("lastScanEnd")),
                ["ok"] = _ctx.State.GetBool("lastScanOk") is { } ok ? ok : null, ["summary"] = _ctx.State.Get("lastScanSummary"),
                ["nextDue"] = _scanner.NextDue().ToString("s", CultureInfo.InvariantCulture), ["times"] = _ctx.Cfg.ScanTimes.ToJsonArray(),
            },
            ["blocks"] = _ctx.Blocks.Items.Count,
            ["archive"] = _archive.Status(),
            ["network"] = _net.Status(),
            ["clipboard"] = _clip.Status(),
            ["modules"] = _watch.Status(),
            ["settingsGuard"] = _ctx.Guard.Status(),
            ["pipe"] = _pipe.Status(),
            ["commandIntake"] = _intake.Status(),
            ["workers"] = new JsonObject { ["firewall"] = _ctx.Enforcer.Status(), ["maintenance"] = _ctx.Maintenance.Status() },
            ["allowHits"] = _ctx.AllowHits.ToJson(),
            ["installedAt"] = _ctx.Cfg.InstalledAt,
            ["settingsLoaded"] = _ctx.CfgStamp == DateTime.MinValue ? null : _ctx.CfgStamp.ToString("o", CultureInfo.InvariantCulture),
        };
        if (status["commandIntake"] is JsonObject intake) intake["inboxLimited"] = _commands.InboxLimited;
        JsonFile.WriteAtomic(_ctx.Paths.StatusFile, status);
        _pipe.Changed();
    }

    private static JsonNode? NullIfEmpty(string s) => s.Length > 0 ? s : null;

    public static string Version() => typeof(Engine).Assembly.GetName().Version?.ToString() ?? "";

    private void HoldOwnFiles()
    {
        JsonFile.GuardRoot(_ctx.Paths.Root);
        _ctx.Log.HoldOpen = true;
        _ctx.Events.HoldOpen = true;
    }

    internal IEnumerable<string> OwnJsonFiles()
    {
        var p = _ctx.Paths;
        foreach (var f in new[] { p.StateFile, p.ExclusionsFile, p.BlocklistFile, p.StrikesFile, p.BookmarksFile, p.StatusFile, p.ScanResultFile, p.NetOwnersFile, p.CveFile })
        {
            yield return f;
            yield return f + ".bak";
        }
    }

    private void GuardOwnFiles()
    {
        var held = new List<string>();
        foreach (var f in OwnJsonFiles())
            if (JsonFile.Guard(f) is { Length: > 0 } why) held.Add($"{Path.GetFileName(f)} ({why})");
        if (held.Count == 0) return;
        _ctx.Log.Warn($"Another program holds FreeEDR's files open so that the engine may not be able to save them: {string.Join(", ", held)}");
        _ctx.Event("system", "High", "Another program blocks FreeEDR's settings files",
                   detail: $"These files are held open by another program, so FreeEDR may not be able to save changes to them until it closes them: {string.Join(", ", held)}. " +
                           "Detection keeps running. Close programs that have FreeEDR's files open, or restart the PC.",
                   extra: new() { ["kind"] = "health" });
    }

    public void Dispose()
    {
        _ctx.Log.HoldOpen = false;
        _ctx.Events.HoldOpen = false;
        JsonFile.ReleaseRoot(_ctx.Paths.Root);
        _ctx.Enforcer.Dispose();
        _ctx.Maintenance.Dispose();
        _pipe.Dispose();
        _intake.Dispose();
        _archive.Dispose();
        _net.Dispose();
        foreach (var s in _subs.Values) s.Dispose();
        _subs.Clear();
        _rt.Dispose();
        try { _mutex?.ReleaseMutex(); } catch (ApplicationException) { }
        _mutex?.Dispose();
    }
}

internal static class UserFolders
{
    public static void Ensure(EdrPaths paths, bool repair = false)
    {
        foreach (var (sid, _) in Accounts.All())
        {
            var d = paths.UserStateDir(sid);
            var exists = Directory.Exists(d);
            if (exists && !repair) continue;
            if (!exists) Directory.CreateDirectory(d);
            SafeAcl.SetFolder(d, SafeAcl.UserStateRules(sid));
        }
    }

    public static List<ViewAccount> Views(EdrPaths paths, IEnumerable<(string Sid, string Profile)> accounts, ISet<string> admins, Func<string, List<string>> namesOf, TextLog log,
                                          Action<string, System.Security.AccessControl.DirectorySecurity>? setAcl = null)
    {
        setAcl ??= SafeAcl.SetFolder;
        if (!Directory.Exists(paths.ViewsDir)) Directory.CreateDirectory(paths.ViewsDir);
        setAcl(paths.ViewsDir, SafeAcl.ViewsRootRules());
        var list = accounts.ToList();
        var names = list.ToDictionary(a => a.Sid, a => namesOf(a.Sid), StringComparer.OrdinalIgnoreCase);
        var shortCount = names.Values.SelectMany(n => n.Where(x => !x.Contains('\\')).Distinct(StringComparer.OrdinalIgnoreCase))
                              .GroupBy(x => x, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        var views = new List<ViewAccount>();
        foreach (var (sid, _) in list)
        {
            var d = paths.ViewDir(sid);
            try
            {
                if (!Directory.Exists(d)) Directory.CreateDirectory(d);
                setAcl(d, SafeAcl.ViewRules(sid));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                log.Warn($"Event view for {sid} not available: {e.Message}");
                continue;
            }
            var own = names[sid].Where(n => n.Contains('\\') || shortCount.GetValueOrDefault(n) == 1).ToList();
            views.Add(new ViewAccount(sid, admins.Contains(sid), own));
        }
        return views;
    }

    public static void RefreshViews(Context ctx)
    {
        if (ctx.Events.Views is not { } v) return;
        var views = Views(ctx.Paths, Accounts.All(), LocalGroups.Administrators(), LocalGroups.NamesOf, ctx.Log);
        v.SetAccounts(views);
        if (!File.Exists(ctx.Paths.CveFile)) return;
        var stamp = File.GetLastWriteTimeUtc(ctx.Paths.CveFile);
        if (views.All(a => File.Exists(ctx.Paths.ViewCveFile(a.Sid)) && File.GetLastWriteTimeUtc(ctx.Paths.ViewCveFile(a.Sid)) >= stamp)) return;
        if (JsonFile.ReadObject(ctx.Paths.CveFile) is { } cve) v.WriteCve(cve);
    }
}
