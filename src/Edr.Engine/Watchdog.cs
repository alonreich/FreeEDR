using System.Globalization;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class Watchdog(Context ctx)
{
    public static readonly TimeSpan CanaryEvery = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan CanaryLate = TimeSpan.FromMinutes(4);
    public static readonly TimeSpan ScanOverdue = TimeSpan.FromHours(26);
    public static readonly TimeSpan NetworkLate = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan ResumeGap = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan NetworkGrace = TimeSpan.FromMinutes(10);
    public const string CanaryRule = "FreeEDR sensor heartbeat";
    public static readonly TimeSpan IocStale = TimeSpan.FromDays(3);

    private ModuleHealth _health = new();
    private long _canaryWritten, _canarySeen;
    private DateTime _nextCanary = DateTime.Now.AddMinutes(1);
    private volatile Slow _slow = new();
    private DateTime _nextSlow = DateTime.MinValue;
    private DateTime _lastCheck = DateTime.MinValue;
    private DateTime _awakeSince = DateTime.MinValue;

    internal static DateTime AwakeSince(DateTime previousCheck, DateTime now, DateTime awakeSince) =>
        previousCheck != DateTime.MinValue && (now - previousCheck > ResumeGap || now < previousCheck) ? now : awakeSince;

    internal static bool NetworkLoopOk(DateTime now, DateTime lastCycle, DateTime awakeSince) =>
        now - (lastCycle > awakeSince ? lastCycle : awakeSince) < NetworkLate;

    private sealed record Slow(bool Done = false, Services.StartMode Engine = Services.StartMode.Unknown, Services.StartMode Sysmon = Services.StartMode.Unknown,
                               Services.StartMode SysmonDrv = Services.StartMode.Unknown, bool? LogonFailures = null, bool Firewall = true, List<string>? BadTools = null);

    public string CanaryDir => Path.Combine(ctx.Paths.DataDir, "heartbeat");

    public void Load() => _health = new ModuleHealth(ctx.State.GetObject("moduleHealth"));

    public void SawCanary(string file)
    {
        if (!file.StartsWith(CanaryDir + "\\", StringComparison.OrdinalIgnoreCase)) return;
        Interlocked.Exchange(ref _canarySeen, DateTime.Now.Ticks);
    }

    public void WriteCanary()
    {
        Directory.CreateDirectory(CanaryDir);
        foreach (var f in Directory.EnumerateFiles(CanaryDir, "*.canary").ToList()) DropFile.TryDelete(f);
        var now = DateTime.Now;
        JsonFile.WriteTextAtomic(Path.Combine(CanaryDir, $"sensor-{now.Ticks}.canary"), now.ToString("o", CultureInfo.InvariantCulture));
        Interlocked.Exchange(ref _canaryWritten, now.Ticks);
    }

    public void Tick(bool sysmonExpected)
    {
        var now = DateTime.Now;
        if (sysmonExpected && now >= _nextCanary)
        {
            _nextCanary = now + CanaryEvery;
            ctx.Maintenance.Post("Sensor heartbeat", WriteCanary);
        }
        if (now >= _nextSlow)
        {
            _nextSlow = now.AddMinutes(10);
            ctx.Maintenance.Post("Module checks", () => _slow = ReadSlow());
        }
    }

    private Slow ReadSlow()
    {
        var bad = new List<string>();
        foreach (var t in Tools.Pinned)
        {
            var exe = new Tools(ctx.Paths).ExePath(t);
            if (!File.Exists(exe)) continue;
            if (Ps.Eq(Tools.Sha256Of(exe), t.Sha256)) continue;
            if (t.Updatable && Ps.Eq(new AuthenticodeSigners().SignerOf(exe), t.Publisher)) continue;
            bad.Add(t.Name);
        }
        if (File.Exists(ctx.Paths.YaracExe) && Tools.Pinned.FirstOrDefault(t => t.CompilerSha256.Length > 0) is { } y && !Ps.Eq(Tools.Sha256Of(ctx.Paths.YaracExe), y.CompilerSha256)) bad.Add("YARA compiler");
        return new Slow(true, Services.StartType(EdrPaths.ServiceName), Services.StartType("Sysmon64"), Services.StartType("SysmonDrv"),
                        AuditPolicy.LogonFailuresAudited(), !ctx.Cfg.Wail2Ban.Block || Services.Query("MpsSvc") == Services.State.Running, bad);
    }

    public sealed record Inputs(bool SysmonInstalled, bool RealtimePaused, bool MalwarePaused, bool ScanPaused, bool Wail2BanPaused, string SecurityWatchError,
                                bool YaraInstalled, int YaraRules, bool YaraWorker, int IocHashes, JsonObject? Defender, DateTime? LastScanEnd, bool ScanRunning,
                                bool NetworkOn, DateTime NetworkLastCycle, bool AsService, string DefenderWatchError = "", DateTime? IocListWritten = null);

    public IEnumerable<ModuleProbe> Probes(Inputs i)
    {
        var now = DateTime.Now;
        var started = ctx.Started;
        var slow = _slow;
        if (i.AsService && slow.Done)
            yield return new("engine-start", "engine", "service start type", slow.Engine == Services.StartMode.Automatic,
                             $"The FreeEDR service is set to start {Describe(slow.Engine)} instead of automatically: it will not run after the next restart.");
        if (i.SysmonInstalled)
        {
            var written = new DateTime(Interlocked.Read(ref _canaryWritten));
            var seen = new DateTime(Interlocked.Read(ref _canarySeen));
            if (written.Ticks > 0 && now - written > CanaryLate && now - _awakeSince > CanaryLate)
                yield return new("sensor-heartbeat", "realtime", "sensor heartbeat", seen >= written,
                                 $"Sysmon did not report FreeEDR's test file written at {written:HH:mm}: the sensor, its driver or its rules were stopped, removed or changed, so new attacks may not be seen.");
            if (slow.Done)
            {
                yield return new("sysmon-start", "realtime", "Sysmon start type", slow.Sysmon == Services.StartMode.Automatic,
                                 $"The Sysmon service is set to start {Describe(slow.Sysmon)}: Running programs stops after the next restart.");
                yield return new("sysmon-driver-start", "realtime", "Sysmon driver start type", slow.SysmonDrv is Services.StartMode.Boot or Services.StartMode.System or Services.StartMode.Automatic,
                                 $"The Sysmon driver is set to start {Describe(slow.SysmonDrv)}: Running programs stops after the next restart.");
            }
        }
        if (!i.MalwarePaused && i.YaraInstalled)
        {
            yield return new("yara-rules", "malware", "YARA rules loaded", i.YaraRules > 0, "No YARA rule file is loaded: new programs are not checked by YARA.");
            yield return new("yara-worker", "malware", "YARA worker", i.YaraWorker, "The YARA worker thread is not running: new programs are not checked by YARA.");
        }
        if (!i.MalwarePaused && now - started > TimeSpan.FromMinutes(10))
            yield return new("ioc-list", "malware", "malware hash list", i.IocHashes > 0, "The malware hash list is empty: known malware files are not recognised by their hash.", "Medium");
        if (!i.MalwarePaused && i.IocListWritten is { } iw && now - started > TimeSpan.FromHours(3))
            yield return new("ioc-age", "malware", "malware hash list up to date", now - iw < IocStale,
                             $"The malware hash list was last updated on {iw:yyyy-MM-dd}: every update since failed (see the last scans' problems). The previous list is still used.", "Medium");
        if (slow.Done && slow.BadTools is { } bad)
            yield return new("tool-integrity", "malware", "scanner programs unchanged", bad.Count == 0,
                             $"These scanner programs in FreeEDR's bin folder do not match the versions FreeEDR installed: {string.Join(", ", bad)}. They may have been replaced; repair FreeEDR with Setup.");
        if (!i.ScanPaused && now - started > TimeSpan.FromHours(3))
        {
            var last = i.LastScanEnd ?? DateTime.MinValue;
            yield return new("scan-schedule", "scan", "scheduled scan", i.ScanRunning || now - last < ScanOverdue,
                             last == DateTime.MinValue ? "No scheduled scan has finished yet: Sigma, CVE and malware-hash scans are not running."
                                                       : $"The last scan finished {last:yyyy-MM-dd HH:mm}, more than a day ago: Sigma, CVE and malware-hash scans are not running on schedule.", "Medium");
        }
        if (!i.Wail2BanPaused)
        {
            yield return new("wail2ban-watch", "wail2ban", "Security log watcher", i.SecurityWatchError.Length == 0,
                             $"The Security log cannot be watched ({i.SecurityWatchError}): failed sign-ins are not counted.");
            if (slow.Done && slow.LogonFailures is { } audited)
                yield return new("wail2ban-audit", "wail2ban", "failed sign-in auditing", audited,
                                 "Windows no longer records failed sign-ins (audit policy \"Logon\" failure is off): Wail2Ban cannot see password guessing.");
            if (slow.Done)
                yield return new("wail2ban-firewall", "wail2ban", "Windows Firewall service", slow.Firewall,
                                 "The Windows Firewall service is not running: Wail2Ban's bans do not block anything.");
        }
        if (now - started > TimeSpan.FromMinutes(15))
            yield return new("defender-watch", "defender", "Defender event watcher", i.DefenderWatchError.Length == 0,
                             $"Microsoft Defender's event log cannot be watched ({i.DefenderWatchError}): Defender detections are not shown in FreeEDR.", "Medium");
        if (i.Defender is { } d)
        {
            yield return new("defender-realtime", "defender", "real-time protection", d["realtime"] is not JsonValue rv || !rv.TryGetValue(out bool rt) || rt,
                             "Microsoft Defender's real-time protection is off.");
            yield return new("defender-signatures", "defender", "virus definitions", d.Int("signatureAgeDays") <= 7,
                             $"Microsoft Defender's virus definitions are {d.Int("signatureAgeDays")} days old.", "Medium");
        }
        if (i.NetworkOn && now - started > TimeSpan.FromMinutes(10))
            yield return new("network-loop", "network", "network check loop", NetworkLoopOk(now, i.NetworkLastCycle, _awakeSince),
                             $"The network threat-list check has not run since {i.NetworkLastCycle:HH:mm}.", "Medium", Tamper: false, Grace: NetworkGrace);
    }

    public void Check(Inputs i)
    {
        var checkNow = DateTime.Now;
        _awakeSince = AwakeSince(_lastCheck, checkNow, _awakeSince);
        _lastCheck = checkNow;
        var changes = _health.Update(Probes(i).ToList(), checkNow);
        foreach (var c in changes)
        {
            var title = ModuleHealth.Title(c);
            if (c.Recovered)
            {
                ctx.Log.Info(title);
                ctx.Event("system", "Info", title, detail: $"Failed since {c.Since:yyyy-MM-dd HH:mm}.", extra: new() { ["kind"] = "health", ["module"] = c.Probe.Module, ["check"] = c.Probe.Id });
            }
            else
            {
                ctx.Log.Warn($"{title}: {c.Probe.Problem}");
                ctx.Event("system", c.Probe.Severity, title,
                          detail: c.Probe.Tamper
                              ? $"{c.Probe.Problem} This can be an accident (an update, a setting) or someone switching protection off on purpose. If you did not change it, look into it now."
                              : $"{c.Probe.Problem} FreeEDR keeps trying; this usually fixes itself.",
                          extra: new() { ["kind"] = c.Probe.Tamper ? "tamper" : "health", ["module"] = c.Probe.Module, ["check"] = c.Probe.Id });
                if (c.Probe.Severity == "High") ctx.AppEvent($"FreeEDR: {title}. {c.Probe.Problem}", 4002, 2);
            }
        }
        if (changes.Count > 0) { ctx.State.Set("moduleHealth", _health.ToJson()); ctx.State.Save(); }
    }

    public JsonObject Status()
    {
        var s = _health.Status();
        s["heartbeat"] = new JsonObject
        {
            ["written"] = Stamp(Interlocked.Read(ref _canaryWritten)), ["seen"] = Stamp(Interlocked.Read(ref _canarySeen)),
        };
        return s;
    }

    private static JsonNode? Stamp(long ticks) => ticks > 0 ? new DateTime(ticks).ToString("s", CultureInfo.InvariantCulture) : null;

    private static string Describe(Services.StartMode m) => m switch
    {
        Services.StartMode.Disabled => "\"disabled\"", Services.StartMode.Manual => "\"manual\"", Services.StartMode.Unknown => "in a way FreeEDR cannot read (or it was removed)",
        _ => $"\"{m.ToString().ToLowerInvariant()}\"",
    };
}
