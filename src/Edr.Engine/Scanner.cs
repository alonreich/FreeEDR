using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class Scanner(Context ctx)
{
    public const string VpnGatewaysKey = "vpnGateways";

    internal delegate void StepFn(string name, bool ok, string message, bool skipped = false);

    private Task<JsonObject>? _task;
    private CancellationTokenSource? _cts;
    private DateTime _started;
    private string _trigger = "schedule";
    private DateTime _lastManual = DateTime.MinValue;

    public bool Running => _task is { IsCompleted: false };

    public DateTime NextDue()
    {
        var (prev, next) = EdrConfig.ScanSlots(ctx.Cfg.ScanTimes, DateTime.Now);
        var last = Ps.ToDate(ctx.State.Get("lastScanStart")) ?? DateTime.MinValue;
        if (last < prev) return prev < ctx.Started ? ctx.Started.AddMinutes(5) : prev;
        return next;
    }

    public bool Start(string trigger)
    {
        if (Running || ctx.State.IsPaused("edr")) return false;
        _trigger = trigger;
        _started = DateTime.Now;
        ctx.State.Set("lastScanStart", _started.ToString("s", CultureInfo.InvariantCulture));
        ctx.State.Save();
        _cts = new CancellationTokenSource(TimeSpan.FromHours(2));
        var token = _cts.Token;
        _task = Task.Run(() => RunAsync(token), token);
        ctx.Log.Audit($"Scan started ({trigger})");
        return true;
    }

    public static readonly TimeSpan ManualInterval = TimeSpan.FromMinutes(2);

    public (bool Started, string Message) StartManual()
    {
        if (ctx.State.IsPaused("edr")) return NotStarted("Detection is paused - resume it first.");
        if (Running) return (true, "A scan is already running. You will be told when it finishes.");
        var wait = _lastManual + ManualInterval - DateTime.Now;
        if (wait > TimeSpan.Zero)
            return NotStarted($"A scan was started less than {ManualInterval.TotalMinutes:0} minutes ago. Try again in {Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds))} seconds.");
        if (!Start("manual")) return NotStarted("The scan could not start.");
        _lastManual = DateTime.Now;
        return (true, "");
    }

    private DateTime _lastNotStarted = DateTime.MinValue;
    private long _notStartedQuiet;

    private (bool, string) NotStarted(string why)
    {
        if (DateTime.Now - _lastNotStarted < ManualInterval)
        {
            Interlocked.Increment(ref _notStartedQuiet);
            return (false, why);
        }
        _lastNotStarted = DateTime.Now;
        var quiet = Interlocked.Exchange(ref _notStartedQuiet, 0);
        ctx.Event("system", "Info", "Scan not started", detail: quiet > 0 ? $"{why} ({quiet} more scan requests since the last message were not started either.)" : why,
                  extra: new() { ["kind"] = "status" });
        return (false, why);
    }

    public void Stop(string why)
    {
        if (!Running) return;
        _cts?.Cancel();
        ctx.Log.Audit($"Scan stopped: {why}");
    }

    public void Watch()
    {
        if (_task is not null)
        {
            if (!_task.IsCompleted) return;
            JsonObject? result = null;
            try { if (_task.IsCompletedSuccessfully) result = _task.Result; }
            catch (AggregateException e) { ctx.Log.Error($"Scan failed: {e.InnerException?.Message}"); }
            _task = null;
            if (result is null && _cts?.IsCancellationRequested == true && (DateTime.Now - _started).TotalHours >= 2) ctx.Log.Audit("Scan stopped: exceeded 2 hours");
            Complete(result);
            return;
        }
        if (!ctx.State.IsPaused("edr") && DateTime.Now >= NextDue()) Start("schedule");
    }

    private async Task<JsonObject> RunAsync(CancellationToken ct)
    {
        var result = new JsonObject
        {
            ["started"] = _started.ToString("s", CultureInfo.InvariantCulture), ["finished"] = null,
            ["steps"] = new JsonArray(), ["sigma"] = new JsonArray(), ["vulns"] = new JsonArray(), ["tools"] = new JsonArray(), ["toolCheck"] = null,
        };
        var log = new TextLog(ctx.Paths.ScanLog, 2L * 1024 * 1024);
        void Step(string name, bool ok, string message, bool skipped = false)
        {
            var s = new JsonObject { ["name"] = name, ["ok"] = ok, ["message"] = message, ["time"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture) };
            if (skipped) s["skipped"] = true;
            result.Arr("steps").Add((JsonNode)s);
            log.Write(ok ? 'I' : 'E', $"{name}: {message}");
        }
        log.Info("=== Scan started");
        try
        {
            await IocFeedAsync(Step, ct);
            StartupCheck(result, Step, log, ct);
            Sigma(result, Step, log, ct);
            Osv(result, Step, log, ct);
            await KnownExploitedAsync(result, Step, ct);
            await ToolVersionsAsync(result, Step, ct);
        }
        catch (OperationCanceledException) { Step("Scan", false, "stopped (paused, or running over 2 hours)"); }
        result["finished"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture);
        try { JsonFile.WriteAtomic(ctx.Paths.ScanResultFile, PublicResult(result)); } catch (IOException e) { log.Error($"Could not write scan-result.json: {e.Message}"); }
        log.Info("=== Scan finished");
        return result;
    }

    internal static readonly string[] PrivateResultKeys = ["sigma", "sweep", "vulns"];

    internal static JsonObject PublicResult(JsonObject result)
    {
        var o = (JsonObject)result.DeepClone();
        foreach (var k in PrivateResultKeys) if (o[k] is JsonArray a) { o[k + "Count"] = a.Count; o.Remove(k); }
        return o;
    }

    public const long MaxIocFeedBytes = Tools.MaxFeedBytes;
    public const int MaxIocHashes = 1_000_000;

    internal sealed class FeedTooLargeException(long limit) : IOException($"the list is larger than {limit / 1048576} MB, FreeEDR's limit")
    {
    }

    internal static async Task DownloadBounded(HttpClient http, string url, string file, long maxBytes, CancellationToken ct)
    {
        using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();
        if (resp.Content.Headers.ContentLength > maxBytes) throw new FeedTooLargeException(maxBytes);
        await using var input = await resp.Content.ReadAsStreamAsync(ct);
        await using var output = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.None);
        var buffer = new byte[81920];
        long total = 0;
        int n;
        while ((n = await input.ReadAsync(buffer, ct)) > 0)
        {
            total += n;
            if (total > maxBytes) throw new FeedTooLargeException(maxBytes);
            await output.WriteAsync(buffer.AsMemory(0, n), ct);
        }
    }

    internal static int CountHashes(string file) =>
        File.ReadLines(file).Count(l => Ps.Rx(@"^\s*[0-9a-fA-F]{64}\s*(;|$)").IsMatch(l.TrimEnd('\r')));

    private async Task IocFeedAsync(StepFn step, CancellationToken ct)
    {
        const string name = "IOC hash feed update";
        if (ctx.State.IsPaused("malware")) { step(name, true, "Skipped: Anti-Malware is paused", skipped: true); return; }
        if (ctx.Cfg.FeedKeyHidden)
        {
            step(name, false, $"the key of the malware list address could not be read (config\\{EdrConfig.FeedKeyName} is missing or from another PC): enter the address again in Settings");
            return;
        }
        var f = ctx.Paths.IocFile;
        var tmp = f + ".download";
        var code = 0;
        var valid = 0;
        var why = "";
        var used = ctx.Cfg.IocFeedUrl;
        try
        {
            used = await FetchFeedAsync(u => DownloadBounded(Tools.Http, u, tmp, MaxIocFeedBytes, ct), FeedSources(ctx.Cfg.IocFeedUrl), ct);
            code = 200;
            valid = CountHashes(tmp);
            var before = File.Exists(f) ? CountHashes(f) : 0;
            if (valid >= 100 && Scanner.Shrank(valid, before))
            {
                why = $"the new list has {valid} hashes, far fewer than the {before} in use (the source may have been emptied or tampered with)";
                ctx.Event("system", "Medium", "The malware hash update was refused", detail: $"{why}. FreeEDR keeps the previous list. If the list shrinks again, check the malware list address in Settings.",
                          extra: new() { ["kind"] = "tamper", ["module"] = "malware", ["check"] = "ioc-shrink" });
                valid = 0;
                code = 0;
            }
            else if (valid >= 100) File.Move(tmp, f, true);
        }
        catch (HttpRequestException e) when (e.StatusCode is { } status)
        {
            code = (int)status;
        }
        catch (Exception e) when (e is HttpRequestException or IOException or TaskCanceledException)
        {
            if (ct.IsCancellationRequested) throw new OperationCanceledException();
            why = e is FeedTooLargeException ? e.Message : FeedFailure(e);
        }
        finally { JsonFile.TryDelete(tmp); }
        if (valid >= 100) step(name, true, $"{valid} SHA256 malware hashes from {EdrConfig.RedactUrl(used)}{(used != ctx.Cfg.IocFeedUrl ? " (mirror: the main address could not be reached)" : "")}");
        else
        {
            var have = File.Exists(f) ? File.ReadLines(f).Count(l => Ps.Rx(@"^\s*[0-9a-fA-F]{64}").IsMatch(l)) : 0;
            var what = code > 0 ? $"HTTP {code}" : why.Length > 0 ? $"download failed: {why}" : "download failed";
            step(name, false, $"{what}, {valid} usable hashes - kept the previous list ({have} hashes)");
        }
    }

    internal static string FeedFailure(Exception e)
    {
        if (e is TaskCanceledException) return "no answer in time (timed out)";
        var inner = e;
        while (inner.InnerException is { } i) inner = i;
        var text = inner is System.Net.Sockets.SocketException se
            ? se.SocketErrorCode switch
            {
                System.Net.Sockets.SocketError.HostNotFound or System.Net.Sockets.SocketError.NoData or System.Net.Sockets.SocketError.TryAgain => "the server name could not be found (DNS)",
                System.Net.Sockets.SocketError.ConnectionRefused => "the server refused the connection",
                System.Net.Sockets.SocketError.TimedOut => "the server did not answer (timed out)",
                System.Net.Sockets.SocketError.NetworkUnreachable or System.Net.Sockets.SocketError.HostUnreachable or System.Net.Sockets.SocketError.NetworkDown => "no network connection",
                _ => se.Message,
            }
            : inner is System.Security.Authentication.AuthenticationException ? "the secure connection (TLS) failed" : inner.Message;
        return ModelBuilder.Short(SecretScrub.Text(text.Trim()), 200);
    }

    public const string StartupCheckName = "Start-up check (what is already on this PC)";

    private void StartupCheck(JsonObject result, StepFn step, TextLog log, CancellationToken ct)
    {
        if (ctx.State.IsPaused("malware")) { step(StartupCheckName, true, "Skipped: Malware checks are paused", skipped: true); return; }
        using var quiet = Sandbox.BackgroundThread();
        var ioc = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (File.Exists(ctx.Paths.IocFile))
                foreach (var l in File.ReadLines(ctx.Paths.IocFile))
                    if (Ps.Rx(@"^\s*([0-9a-fA-F]{64})").Match(l) is { Success: true } m) ioc.Add(m.Groups[1].Value);
        }
        catch (IOException) { }
        var signers = new SignerCache();
        var compiled = File.Exists(ctx.Paths.CompiledYara) ? ctx.Paths.CompiledYara : null;
        try
        {
            var found = Sweep.Run(ctx.Paths, signers.SignerOf, ioc, compiled, ctx.Paths.YaraExe, log, ct);
            result["sweep"] = found;
            step(StartupCheckName, true, $"{found.Count} finding(s) in running programs, auto-start entries, services, scheduled tasks and open network ports");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            step(StartupCheckName, false, e.Message);
        }
    }

    internal string SigmaLookbackNow() => ctx.State.Get("deepSigmaDone").Length == 0 ? DeepLookback : ctx.Cfg.SigmaLookback;

    public const string DeepLookback = "30d";

    private void Sigma(JsonObject result, StepFn step, TextLog log, CancellationToken ct)
    {
        if (ctx.State.IsPaused("sigma")) { step("Sigma rules update", true, "Skipped: Sigma scanning is paused", skipped: true); step("Sigma event-log scan", true, "Skipped: Sigma scanning is paused", skipped: true); return; }
        var haya = ctx.Paths.HayabusaExe;
        if (!File.Exists(haya)) { step("Sigma event-log scan", false, $"hayabusa.exe not found in {ctx.Paths.HayabusaDir}"); return; }
        var lookback = SigmaLookbackNow();
        result["sigmaLookback"] = lookback;
        var (updated, updateMsg) = UpdateSigmaRules(haya, log, ct);
        if (updated) ctx.State.Set("sigmaRulesUpdated", DateTime.Now.ToString("s", CultureInfo.InvariantCulture));
        var rulesAge = RulesAgeDays(ctx.State.Get("sigmaRulesUpdated"), Path.Combine(ctx.Paths.HayabusaDir, "rules"));
        step("Sigma rules update", updated || rulesAge < StaleRulesDays, updated ? updateMsg : $"{updateMsg}; the installed rules are {rulesAge} day{(rulesAge == 1 ? "" : "s")} old");
        ct.ThrowIfCancellationRequested();
        int exit;
        string output;

        var csv = ctx.Paths.SigmaCsv;
        JsonFile.TryDelete(csv);
        var work = SandboxWork();
        var workCsv = Path.Combine(work, "hayabusa_last_scan.csv");
        JsonFile.TryDelete(workCsv);
        var logs = Path.Combine(work, "evtx");
        DropFolder(logs);
        DropFile.TryDelete(workCsv);
        Sandbox.Result run;
        try
        {
            if (new DriveInfo(Path.GetPathRoot(work)!).AvailableFreeSpace < EventArchive.MinFreeBytes)
            { step("Sigma event-log scan", false, "less than 2 GB free on the system drive - skipped"); return; }
            var copied = LogExport.Recent(Lookback(lookback), logs, MaxLogCopyBytes, ct);
            log.Info($"Event logs copied for the Sigma scan ({lookback}{(lookback != ctx.Cfg.SigmaLookback ? ", first deep scan" : "")}): {copied.Logs} logs, {copied.Bytes / 1024 / 1024} MB{(copied.Failed > 0 ? $", {copied.Failed} failed ({copied.FirstError})" : "")}");
            if (copied.Logs == 0) { step("Sigma event-log scan", false, $"no event log could be copied ({copied.FirstError})"); return; }
            run = Sandbox.RunCapture(haya, ["dfir-timeline", "-d", logs, "-w", "-q", "-Q", "-K", "-C", "-m", "high", "--time-offset", lookback, "-o", workCsv],
                                     3600, 4096, ctx.Paths.HayabusaDir, SandboxEnv(work), ct);
        }
        finally { DropFolder(logs); }
        ct.ThrowIfCancellationRequested();
        if (!run.Started) { step("Sigma event-log scan", false, $"sandbox could not start: {run.Error}"); return; }
        (exit, output) = (run.Exit, run.Output + run.Error);
        if (File.Exists(workCsv)) { File.Move(workCsv, csv, true); Edr.Core.Native.AdminOnly.File(csv); }
        if (HayabusaFailed(exit, output)) { log.Info(output.Trim()); step("Sigma event-log scan", false, $"Hayabusa failed (exit code {exit}) - see data\\scan.log"); return; }
        if (!File.Exists(csv)) { step("Sigma event-log scan", true, $"0 high/critical hits in the last {lookback}"); return; }
        const int maxRows = 2000;
        var queue = new Queue<Dictionary<string, string>>();
        var total = 0;
        string[]? header = null;
        foreach (var row in Csv.Read(csv))
        {
            if (header is null) { header = row; continue; }
            if (row.Length == 1 && row[0].Length == 0) continue;
            total++;
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < header.Length && i < row.Length; i++) d[header[i]] = row[i];
            if (queue.Count >= maxRows) queue.Dequeue();
            queue.Enqueue(d);
        }
        foreach (var h in queue)
        {
            string G(string k) => h.TryGetValue(k, out var v) ? v : "";
            var details = G("ExtraFieldInfo").Length > 0 ? $"{G("Details")} ¦ {G("ExtraFieldInfo")}" : G("Details");
            result.Arr("sigma").Add((JsonNode)new JsonObject
            {
                ["title"] = G("RuleTitle"), ["level"] = G("Level"), ["details"] = details, ["timestamp"] = G("Timestamp"), ["computer"] = G("Computer"),
                ["channel"] = G("Channel"), ["eventId"] = G("EventID"), ["recordId"] = G("RecordID"), ["ruleId"] = G("RuleID"),
            });
        }
        step("Sigma event-log scan", total <= maxRows, total > maxRows
            ? $"{total} high/critical hits in the last {lookback}; only the newest {maxRows} were checked. The rest are in data\\hayabusa_last_scan.csv, which only an administrator can open (it holds raw event-log data)"
            : $"{total} high/critical hits in the last {lookback}");
    }

    private void Osv(JsonObject result, StepFn step, TextLog log, CancellationToken ct)
    {
        const string name = "Python vulnerability scan (OSV)";
        if (ctx.State.IsPaused("cve")) { step(name, true, "Skipped: CVE vulnerability scanning is paused", skipped: true); return; }
        var osv = ctx.Paths.OsvExe;
        if (!File.Exists(osv)) { step(name, false, "osv-scanner.exe not found"); return; }
        var targets = new List<(string Dir, string Owner)>();
        foreach (var (sid, profile) in Accounts.All())
        {
            var py = Path.Combine(profile, "AppData", "Local", "Programs", "Python");
            if (Directory.Exists(py)) targets.Add((py, sid));
            var pkgs = Path.Combine(profile, "AppData", "Local", "Packages");
            if (Directory.Exists(pkgs))
                try { foreach (var d in Directory.GetDirectories(pkgs, "PythonSoftwareFoundation.Python*")) targets.Add((d, sid)); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        var failed = new List<string>();
        var noFix = 0;
        foreach (var (dir, owner) in targets)
        {
            ct.ThrowIfCancellationRequested();
            var run = Sandbox.RunCapture(osv, OsvParser.Args(dir), 1200, 2048, ctx.Paths.BinDir, SandboxEnv(SandboxWork()), ct, 64_000_000, readAs: owner);
            ct.ThrowIfCancellationRequested();
            var (o, problem) = OsvParser.Outcome(run);
            if (problem is not null) { failed.Add(dir); log.Error($"OSV scan of {dir} failed: {problem}"); continue; }
            if (o is null) continue;
            foreach (var v in OsvParser.Rows(o, owner, ref noFix)) result.Arr("vulns").Add((JsonNode)v);
        }
        if (failed.Count > 0) step(name, false, $"no result for {string.Join(", ", failed)} - kept the previous list (see data\\scan.log)");
        else step(name, true, $"{result.Arr("vulns").Count} vulnerabilities with an available update in {targets.Count} folders ({noFix} without a fix yet are not shown)");
    }

    public const long MaxLogCopyBytes = 1L << 30;

    internal static TimeSpan Lookback(string s)
    {
        if (s.Length >= 2 && int.TryParse(s[..^1], out var n) && n > 0)
            return char.ToLowerInvariant(s[^1]) switch { 'd' => TimeSpan.FromDays(n), 'h' => TimeSpan.FromHours(n), _ => TimeSpan.FromDays(2) };
        return TimeSpan.FromDays(2);
    }

    internal static bool HayabusaFailed(int exit, string output) =>
        exit != 0 || output.Contains("[ERROR]", StringComparison.Ordinal);

    private void DropFolder(string dir)
    {
        try { Tools.DeleteTree(dir); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { ctx.Log.Warn($"Could not remove {dir}: {e.Message}"); }
    }

    public const int StaleRulesDays = 30;

    public const string PublicLogonTitles = @"Logon from Public IP|Logon From Public IP";

    internal static int RulesAgeDays(string lastUpdate, string rulesDir)
    {
        var when = Ps.ToDate(lastUpdate);
        if (when is null)
            try { when = Directory.Exists(rulesDir) ? Directory.GetLastWriteTime(rulesDir) : null; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { when = null; }
        return when is { } w ? Math.Max(0, (int)(DateTime.Now - w).TotalDays) : StaleRulesDays;
    }

    private (bool Ok, string Message) UpdateSigmaRules(string haya, TextLog log, CancellationToken ct)
    {
        var rules = Path.Combine(ctx.Paths.HayabusaDir, "rules");
        if (!Directory.Exists(rules)) return (false, $"no rule set in {rules}");
        var stage = Path.Combine(SandboxWork(), "hayabusa-rules");
        var fresh = rules + ".new";
        var old = rules + ".old";
        try
        {
            Tools.DeleteTree(stage);
            Tools.CopyTree(rules, stage);
            ct.ThrowIfCancellationRequested();
            var run = Sandbox.RunCapture(haya, ["update-rules", "-q", "-K", "-r", stage], 600, 2048, Path.GetDirectoryName(stage), SandboxEnv(SandboxWork()), ct);
            ct.ThrowIfCancellationRequested();
            if (!run.Started) return (false, $"sandbox could not start: {run.Error}");
            var said = ToolOutput.Clean(run.Output + "\n" + run.Error);
            if (said.Length > 0) log.Info(said);
            if (run.Exit != 0) return (false, $"exit code {run.Exit}{(run.Error.Length > 0 ? $" ({ToolOutput.Clean(run.Error)})" : "")} - kept the installed rules");
            if (ToolOutput.RuleUpdateFailure(said) is { Length: > 0 } why) return (false, $"the rule download failed ({why}) - kept the installed rules");
            var count = Directory.EnumerateFiles(stage, "*.yml", SearchOption.AllDirectories).Count();
            if (count < 1000) return (false, $"the update holds only {count} rules - kept the installed rules");
            var installed = Directory.EnumerateFiles(rules, "*.yml", SearchOption.AllDirectories).Count();
            if (Shrank(count, installed))
            {
                ctx.Event("system", "Medium", "The Sigma rule update was refused", detail: $"The update holds {count} rules, far fewer than the {installed} installed (the source may have been emptied or tampered with). FreeEDR keeps the installed rules.",
                          extra: new() { ["kind"] = "tamper", ["module"] = "scan", ["check"] = "sigma-shrink" });
                return (false, $"the update holds only {count} of {installed} rules - kept the installed rules");
            }

            Tools.DeleteTree(fresh);
            Tools.CopyTree(stage, fresh);
            Tools.DeleteTree(old);
            Directory.Move(rules, old);
            try { Directory.Move(fresh, rules); }
            catch (IOException) { Directory.Move(old, rules); throw; }
            Tools.DeleteTree(old);
            return (true, $"{count} rules (updated in the sandbox)");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (!Directory.Exists(rules) && Directory.Exists(old)) try { Directory.Move(old, rules); } catch (IOException) { }
            return (false, $"{e.Message} - kept the installed rules");
        }
        finally
        {
            try { Tools.DeleteTree(stage); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            try { Tools.DeleteTree(fresh); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    private string SandboxWork() => ctx.SandboxWork();

    private bool ProfileOn(string profile) => ctx.Excl["sigma"].Any(x => x.Str("profile") == profile) || ctx.Excl["realtime"].Any(x => x.Str("profile") == profile);

    public static readonly string[] DefaultFeedMirrors = ["https://cdn.jsdelivr.net/gh/Neo23x0/signature-base@master/iocs/hash-iocs.txt"];

    internal static TimeSpan[] FeedRetryDelays { get; set; } = [TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(90)];

    public static IReadOnlyList<string> FeedSources(string configured) =>
        configured == EdrConfig.DefaultFeed ? [configured, .. DefaultFeedMirrors] : [configured];

    internal static async Task<string> FetchFeedAsync(Func<string, Task> download, IReadOnlyList<string> sources, CancellationToken ct)
    {
        Exception? last = null;
        for (var attempt = 0; attempt <= FeedRetryDelays.Length; attempt++)
        {
            if (attempt > 0) await Task.Delay(FeedRetryDelays[attempt - 1], ct);
            foreach (var url in sources)
            {
                try { await download(url); return url; }
                catch (FeedTooLargeException) { throw; }
                catch (Exception e) when (e is HttpRequestException or IOException || (e is TaskCanceledException && !ct.IsCancellationRequested)) { last = e; }
            }
        }
        throw last ?? new IOException("no source for the malware list");
    }

    public const double MinKeptShare = 0.8;

    public static bool Shrank(int fresh, int have) => have >= 1000 && fresh < have * MinKeptShare;

    private static Dictionary<string, string> SandboxEnv(string work) => new() { ["TEMP"] = work, ["TMP"] = work };

    private async Task ToolVersionsAsync(JsonObject result, StepFn step, CancellationToken ct)
    {
        var tools = new Tools(ctx.Paths);
        var ok = 0;
        var parts = new List<string>();
        foreach (var t in Tools.Pinned)
        {
            ct.ThrowIfCancellationRequested();
            var current = tools.InstalledVersion(t);
            var rel = await tools.LatestRelease(t.Repo, null, ct);
            var latest = rel is { } r ? Tools.VersionOf(r.Tag) : null;
            var outdated = latest is not null && current is not null && Version.TryParse(latest, out var lv) && Version.TryParse(current, out var cv) && lv > cv;
            if (latest is not null && current is not null) ok++;
            result.Arr("tools").Add((JsonNode)new JsonObject { ["name"] = t.Name, ["current"] = current, ["latest"] = latest, ["outdated"] = outdated, ["url"] = rel?.Url ?? $"https://github.com/{t.Repo}/releases" });
            parts.Add($"{t.Name} {current}{(outdated ? $" -> {latest} available" : "")}");
        }
        if (ok > 0) result["toolCheck"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture);
        step("EDR tool version check", ok > 0, string.Join(", ", parts));
    }

    private async Task KnownExploitedAsync(JsonObject result, StepFn step, CancellationToken ct)
    {
        const string name = "Known exploited vulnerabilities (CISA list)";
        var vulns = result.Arr("vulns").OfType<JsonObject>().ToList();
        if (vulns.Count == 0) return;
        var file = ctx.Paths.KevFile;
        var tmp = file + ".download";
        var note = "";
        try
        {
            await DownloadBounded(Tools.Http, KnownExploited.Url, tmp, KnownExploited.MaxBytes, ct);
            var fresh = KnownExploited.ParseFeed(await File.ReadAllTextAsync(tmp, ct));
            if (fresh.Count >= KnownExploited.MinIds) await File.WriteAllLinesAsync(file, fresh.Order(StringComparer.Ordinal), ct);
            else note = "the downloaded list was nearly empty, kept the saved one";
        }
        catch (Exception e) when (e is HttpRequestException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException || (e is TaskCanceledException && !ct.IsCancellationRequested))
        {
            note = $"download failed ({e.Message}), used the saved list";
        }
        finally
        {
            try { File.Delete(tmp); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        ct.ThrowIfCancellationRequested();
        var ids = File.Exists(file) ? KnownExploited.ReadIds(File.ReadLines(file)) : [];
        var marked = KnownExploited.Mark(vulns, ids);
        step(name, ids.Count > 0, ids.Count == 0
            ? $"no list yet ({note}): every update stays a normal update"
            : $"{marked} of {vulns.Count} vulnerabilities are being used in real attacks{(note.Length > 0 ? $" ({note})" : "")}");
    }

    internal static bool OsvListReplaced(JsonObject res) =>
        res.Objects("steps").Any(s => s.Str("name").Contains("OSV", StringComparison.Ordinal) && s.Truthy("ok") && !s.Truthy("skipped"));

    private void Complete(JsonObject? res)
    {
        res ??= JsonFile.ReadObject(ctx.Paths.ScanResultFile);
        if (res is not null && (Ps.ToDate(res.Str("started")) is not { } st || st < _started.AddSeconds(-5))) res = null;
        ctx.State.Set("lastScanEnd", DateTime.Now.ToString("s", CultureInfo.InvariantCulture));
        int newSigma = 0, newCve = 0, newSweep = 0;
        var problems = new List<string>();
        var signers = new SiblingVersionSigners(new SignerCache());
        if (res is null) problems.Add("scan produced no result file");
        else
        {
            foreach (var s in res.Objects("steps")) if (!s.Truthy("ok")) problems.Add($"{s.Str("name")}: {s.Str("message")}");
            var seen = ctx.State.Seen("sigmaSeen");
            var defSeen = ctx.State.Seen("defSeen");
            var sameActivity = ctx.State.Seen("sigmaActivity");
            var vpnGateways = ctx.State.Seen(VpnGatewaysKey);
            var liveLogins = ctx.State.Seen(Wail2Ban.LoginSeenKey);
            foreach (var hit in res.Objects("sigma"))
            {
                var title = hit.Str("title");
                if (title.Length == 0 || Ps.Match(title, @"\(Sysmon Alert\)$")) continue;
                if (!seen.Add($"{title}|{hit.Str("computer")}|{hit.Str("channel")}|{hit.Str("recordId")}")) continue;
                var sp = SigmaProcess.FromDetails(hit.Str("details"));
                if (!ctx.State.IsPaused("realtime") && Calm.IsLiveTwin(title, hit.Str("level"), hit.Str("details"))) continue;
                var sev = Calm.SigmaSeverity(title, hit.Str("level"), sp, signers.SignerOf);
                if (Ps.Match(title, Catalog.DefenderSigmaTitles))
                {
                    if (Defender.NotDetectionEvents.Contains(hit.Str("eventId"))) continue;
                    var tm = Ps.Rx("Threat(?: Name)?: ([^¦]+)").Match(hit.Str("details"));
                    var threat = tm.Success ? tm.Groups[1].Value.Trim() : title;
                    var ts = hit.Str("timestamp");
                    if (!defSeen.Add($"{threat}|{ts[..Math.Min(16, ts.Length)]}")) continue;
                    var threatId = Defender.ThreatIdFrom(hit.Str("details"));
                    if (Detection.DefenderExcluded(ctx.Excl["defender"], threatId, threat)) continue;
                    var target = Defender.PathFrom(hit.Str("details"));
                    var own = Defender.IsOwnProgram(target, ctx.Paths.Root);
                    var defExtra = new JsonObject { ["kind"] = own ? "own" : "malware", ["threat"] = threat, ["eventTime"] = ts, ["source"] = "Sigma scan of the Defender log" };
                    if (threatId.Length > 0) defExtra["threatId"] = threatId;
                    if (target.Length > 0) defExtra["path"] = target;
                    ctx.Event("defender", own ? "Medium" : sev, own ? $"Defender flagged FreeEDR's own program: {threat}" : $"Defender detected malware: {threat}", sp.Image, hit.Str("details"), defExtra);
                    continue;
                }
                if (Ps.Match(title, PublicLogonTitles) && SigmaProcess.SourceIp(hit.Str("details")) is { Length: > 0 } loginIp &&
                    liveLogins.Contains(Wail2Ban.LoginKey(loginIp, hit.Str("timestamp")[..Math.Min(16, hit.Str("timestamp").Length)]))) continue;
                if (Detection.SigmaExcluded(ctx.Excl["sigma"], title, sp.Parent, signers, sp.Image, sp.CmdLine) is { } sigmaAllow) { ctx.AllowHits.Hit(sigmaAllow); continue; }
                if (ctx.Proven.CoversSigma(title, sp.CmdLine) && ProfileOn(ctx.Proven.ProfileOf(sp.CmdLine)!)) continue;
                if (NoiseBudget.SigmaActivityKey(title, sp, hit.Str("timestamp")) is { } activity && !Ps.Match(title, Catalog.ConfirmPattern) && !sameActivity.Add(activity)) continue;
                newSigma++;
                var viaVpn = SigmaProcess.SourceIp(hit.Str("details")) is { Length: > 0 } src && vpnGateways.Contains(src) ? src : "";
                var sigmaExtra = new JsonObject
                {
                    ["level"] = hit.Str("level"), ["eventTime"] = hit.Str("timestamp"), ["channel"] = hit.Str("channel"), ["eventId"] = hit.Str("eventId"),
                    ["recordId"] = hit.Str("recordId"), ["ruleId"] = hit.Str("ruleId"), ["parent"] = sp.Parent, ["computer"] = hit.Str("computer"),
                };
                if (viaVpn.Length > 0) sigmaExtra["viaVpn"] = viaVpn;
                var history = ModelBuilder.BeforeInstall(hit.Str("timestamp"), ctx.Cfg.InstalledAt);
                if (history) sigmaExtra["beforeInstall"] = true;
                ctx.Event("sigma", viaVpn.Length > 0 || history ? "Info" : sev, title, sp.Image.Length > 0 ? sp.Image : hit.Str("computer"),
                          viaVpn.Length > 0 ? $"Via: your VPN gateway {viaVpn} ¦ {hit.Str("details")}" : hit.Str("details"), sigmaExtra);
            }
            ctx.State.SetSeen("sigmaSeen", seen, 20000);
            ctx.State.SetSeen("defSeen", defSeen, 2000);
            ctx.State.SetSeen("sigmaActivity", sameActivity, 20000);
            if (res.Objects("steps").Any(s => s.Str("name") == "Sigma event-log scan" && s.Truthy("ok") && !s.Truthy("skipped")))
                ctx.State.Set("deepSigmaDone", DateTime.Now.ToString("s", CultureInfo.InvariantCulture));
            var sweepSeen = ctx.State.Seen("sweepSeen");
            foreach (var f in res.Objects("sweep"))
            {
                if (f.Str("key").Length == 0 || !sweepSeen.Add(f.Str("key"))) continue;
                if (f.Str("process").Length > 0 && (ctx.Excl["realtime"].Any(x => (x.Str("rule") is "*" or "") && x.Str("image").Length > 0 && Ps.Like(f.Str("process"), x.Str("image"))) ||
                                                   ctx.Excl["ioc"].Any(x => Ps.Eq(x.Str("sha256"), f.Str("sha256"))))) continue;
                var extra = new JsonObject();
                foreach (var (k, v) in f) if (k is not ("blade" or "severity" or "title" or "process" or "detail")) extra[k] = v?.DeepClone();
                ctx.Event(f.Str("blade"), f.Str("severity"), f.Str("title"), f.Str("process"), f.Str("detail"), extra);
                newSweep++;
            }
            ctx.State.SetSeen("sweepSeen", sweepSeen, 5000);
            if (OsvListReplaced(res))
            {
                var cve = new JsonObject { ["scanned"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture), ["items"] = res["vulns"]?.DeepClone() ?? new JsonArray() };
                JsonFile.WriteAtomic(ctx.Paths.CveFile, cve, adminOnly: Win32.IsSystem());
                ctx.Events.Views?.WriteCve(cve);
            }
            var cveSeen = ctx.State.Seen("cveSeen");
            var fresh = new List<JsonObject>();
            foreach (var v in res.Objects("vulns"))
            {
                if (v.Str("id").Length == 0 || !cveSeen.Add(v.Str("id"))) continue;
                if (ctx.Excl["cve"].Any(x => x.Str("cve") == v.Str("id") || x.Str("cve") == v.Str("cve"))) continue;
                fresh.Add(v);
            }
            foreach (var g in fresh.GroupBy(v => $"{v.Str("package")}|{v.Str("version")}|{v.Str("path")}|{v.Str("owner")}", StringComparer.OrdinalIgnoreCase))
            {
                var vs = g.ToList();
                newCve += vs.Count;
                var worst = vs.OrderByDescending(v => Catalog.Rank(v.Str("severity")) ?? 2).First();
                var fix = vs.Select(v => v.Str("fixed")).Where(f => f.Length > 0).Aggregate("", (a, b) => a.Length == 0 || PyVersion.Compare(b, a) > 0 ? b : a);
                var title = vs.Count == 1
                    ? $"{worst.Str("cve")} in {worst.Str("package")} {worst.Str("version")} (fixed in {worst.Str("fixed")})"
                    : $"{worst.Str("package")} {worst.Str("version")}: {vs.Count} security problems (update to {fix})";
                var exploited = vs.Any(v => v.Truthy("exploited"));
                var cveSev = exploited ? "Critical" : (Catalog.Rank(worst.Str("severity")) ?? 2) >= 3 ? "Medium" : worst.Str("severity").Length > 0 ? worst.Str("severity") : "Medium";
                ctx.Event("cve", cveSev, exploited ? $"{title} - used in real attacks" : title, worst.Str("package"), worst.Str("summary"),
                          new()
                          {
                              ["cve"] = worst.Str("cve"), ["vulnId"] = worst.Str("id"), ["package"] = worst.Str("package"), ["version"] = worst.Str("version"), ["fixed"] = fix,
                              ["path"] = worst.Str("path"), ["owner"] = worst.Str("owner").Length > 0 ? worst.Str("owner") : null,
                              ["cves"] = vs.Count > 1 ? vs.Select(v => v.Str("cve")).Distinct().ToJsonArray() : null,
                              ["exploited"] = exploited ? true : null,
                          });
            }
            ctx.State.SetSeen("cveSeen", cveSeen, 50000);
            var toolSeen = ctx.State.Seen("toolSeen");
            foreach (var t in res.Objects("tools"))
            {
                if (t.Str("latest").Length == 0 || !t.Truthy("outdated") || !toolSeen.Add($"{t.Str("name")}|{t.Str("latest")}")) continue;
                ctx.Event("patch", "Info", $"EDR tool update: {t.Str("name")} {t.Str("current")} -> {t.Str("latest")}", t.Str("name"), $"Download: {t.Str("url")}",
                          new() { ["kind"] = "tool", ["tool"] = t.Str("name"), ["url"] = t.Str("url"), ["version"] = t.Str("current"), ["latest"] = t.Str("latest") });
            }
            ctx.State.SetSeen("toolSeen", toolSeen, 500);
            if (res.Str("toolCheck").Length > 0) ctx.State.Set("lastToolCheck", res.Str("toolCheck"));
        }
        ctx.State.Set("lastScanOk", problems.Count == 0);
        var summary = $"{newSigma} new Sigma alerts, {newCve} new vulnerabilities to patch, {newSweep} new start-up check findings" + (problems.Count > 0 ? "; problems: " + string.Join("; ", problems) : "");
        ctx.State.Set("lastScanSummary", summary);
        ctx.State.Save();
        ctx.Event("system", problems.Count > 0 ? "Medium" : "Info", $"Scan finished: {newSigma} new Sigma alerts, {newCve} new vulnerabilities",
                  detail: problems.Count > 0 ? "Problems: " + string.Join("\n", problems) : "All scan steps completed.",
                  extra: new() { ["kind"] = "scan", ["trigger"] = _trigger, ["newSigma"] = newSigma, ["newCve"] = newCve, ["newSweep"] = newSweep, ["ok"] = problems.Count == 0 });
        ctx.Log.Audit($"Scan finished: {summary}");
    }
}

internal static class Accounts
{
    public static List<(string Sid, string Profile)> All()
    {
        var list = new List<(string, string)>();
        try
        {
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
            if (k is null) return list;
            foreach (var sid in k.GetSubKeyNames())
            {
                if (!Ps.Rx(@"^S-1-(5-21|12-1)-[\d-]+$").IsMatch(sid)) continue;
                using var s = k.OpenSubKey(sid);
                var p = Environment.ExpandEnvironmentVariables(s?.GetValue("ProfileImagePath") as string ?? "");
                if (p.Length > 0 && Directory.Exists(p)) list.Add((sid, p));
            }
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        return list;
    }
}

internal static class Csv
{
    public static IEnumerable<string[]> Read(string path)
    {
        using var sr = new StreamReader(path, Encoding.UTF8);
        var fields = new List<string>();
        var sb = new StringBuilder();
        var inQuotes = false;
        int c;
        while ((c = sr.Read()) >= 0)
        {
            var ch = (char)c;
            if (inQuotes)
            {
                if (ch == '"') { if (sr.Peek() == '"') { sb.Append('"'); sr.Read(); } else inQuotes = false; }
                else sb.Append(ch);
                continue;
            }
            switch (ch)
            {
                case '"': inQuotes = true; break;
                case ',': fields.Add(sb.ToString()); sb.Clear(); break;
                case '\r': break;
                case '\n':
                    fields.Add(sb.ToString()); sb.Clear();
                    yield return fields.ToArray();
                    fields.Clear();
                    break;
                default: sb.Append(ch); break;
            }
        }
        if (sb.Length > 0 || fields.Count > 0) { fields.Add(sb.ToString()); yield return fields.ToArray(); }
    }
}

internal static class OsvParser
{
    public const int NoPackagesExit = 128;

    public static string[] Args(string dir) => ["scan", "source", "-r", dir, "--x-plugins", "python/wheelegg", "--format", "json"];

    public static (JsonObject? Report, string? Problem) Outcome(Sandbox.Result run)
    {
        if (!run.Started) return (null, $"the sandbox could not start ({run.Error})");
        if (run.Error.Length > 0) return (null, run.Error == "timeout" ? "it timed out" : run.Error);
        var output = run.Output;
        if (ReportOf(output) is { } o) return (o, null);
        if (run.Exit == NoPackagesExit && output.Contains("No package sources found", StringComparison.OrdinalIgnoreCase)) return (null, null);
        return run.Exit == 0 ? (null, null) : (null, $"exit {run.Exit}{(output.Trim().Length == 0 ? ", no output" : "")}");
    }

    internal static JsonObject? ReportOf(string output)
    {
        var jsonEnd = output.LastIndexOf('}');
        if (jsonEnd < 0) return null;
        var tries = 0;
        for (var start = output.IndexOf('{'); start >= 0 && start < jsonEnd && tries < 50; start = output.IndexOf('{', start + 1))
        {
            if (start > 0 && output[start - 1] != '\n') continue;
            tries++;
            if (JsonFile.Parse(output[start..(jsonEnd + 1)]) is JsonObject o && o.ContainsKey("results")) return o;
        }
        return null;
    }

    public static IEnumerable<JsonObject> Rows(JsonObject o, string? owner, ref int noFix)
    {
        var rows = new List<JsonObject>();
        foreach (var res in o.Objects("results"))
        {
            var srcPath = (res["source"] as JsonObject)?.Str("path") ?? "";
            foreach (var pkg in res.Objects("packages"))
            {
                var p = pkg["package"] as JsonObject;
                var name = p?.Str("name") ?? ""; var ver = p?.Str("version") ?? "";
                var byId = pkg.Objects("vulnerabilities").ToDictionary(v => v.Str("id"), v => v, StringComparer.Ordinal);
                var groups = pkg.Objects("groups").ToList();
                if (groups.Count == 0) groups = byId.Values.Select(v => new JsonObject { ["ids"] = new JsonArray(v.Str("id")), ["aliases"] = v["aliases"]?.DeepClone(), ["max_severity"] = "" }).ToList();
                foreach (var g in groups)
                {
                    var ids = (g["ids"] as JsonArray)?.Select(Ps.Str).ToList() ?? [];
                    var vs = ids.Where(byId.ContainsKey).Select(i => byId[i]).ToList();
                    if (vs.Count == 0) continue;
                    string? fix = null;
                    foreach (var v in vs) if (FixVersion(v, name, ver) is { } f && (fix is null || PyVersion.Compare(f, fix) > 0)) fix = f;
                    if (fix is null) { noFix++; continue; }
                    var all = ids.Concat((g["aliases"] as JsonArray)?.Select(Ps.Str) ?? []).Concat(vs.SelectMany(v => (v["aliases"] as JsonArray)?.Select(Ps.Str) ?? []))
                                 .Where(s => s.Length > 0).Distinct().ToList();
                    var cve = all.FirstOrDefault(s => s.StartsWith("CVE-", StringComparison.Ordinal)) ?? vs[0].Str("id");
                    var (python, fixPkg) = PipTarget(srcPath, name);
                    var row = new JsonObject
                    {
                        ["id"] = vs[0].Str("id"), ["cve"] = cve, ["aliases"] = all.ToJsonArray(), ["package"] = name, ["version"] = ver, ["fixed"] = fix,
                        ["score"] = g.Str("max_severity"), ["severity"] = SeverityName(g.Str("max_severity")),
                        ["summary"] = vs.Select(v => v.Str("summary")).FirstOrDefault(s => s.Length > 0) ?? "",
                        ["path"] = srcPath, ["python"] = python, ["fixPackage"] = fixPkg,
                    };
                    if (owner is not null) row["owner"] = owner;
                    rows.Add(row);
                }
            }
        }
        return rows;
    }

    public static string? FixVersion(JsonObject v, string package, string installed)
    {
        var norm = Ps.Rx("[-_.]+").Replace(package, "-").ToLowerInvariant();
        string? best = null;
        foreach (var a in v.Objects("affected"))
        {
            var pn = (a["package"] as JsonObject)?.Str("name") ?? "";
            if (pn.Length > 0 && Ps.Rx("[-_.]+").Replace(pn, "-").ToLowerInvariant() != norm) continue;
            foreach (var r in a.Objects("ranges"))
                foreach (var ev in r.Objects("events"))
                {
                    var f = ev.Str("fixed");
                    if (f.Length == 0 || !Ps.Rx(@"^\d+(\.\d+)*([a-z]+\d*)?(\.post\d+)?$").IsMatch(f)) continue;
                    if (PyVersion.Compare(f, installed) <= 0) continue;
                    if (best is null || PyVersion.Compare(f, best) < 0) best = f;
                }
        }
        return best;
    }

    public static string SeverityName(string score) =>
        !double.TryParse(score, NumberStyles.Float, CultureInfo.InvariantCulture, out var s) ? "Medium" : s >= 9 ? "Critical" : s >= 7 ? "High" : s >= 4 ? "Medium" : "Low";

    public static (string? Python, string Package) PipTarget(string path, string package)
    {
        var p = path.Replace('/', '\\');
        string? python = null;
        var m = Ps.Rx(@"^(.*?)\\Lib\\site-packages\\").Match(p);
        if (m.Success) { var exe = Path.Combine(m.Groups[1].Value, "python.exe"); if (File.Exists(exe)) python = exe; }
        else if (Ps.Rx(@"\\Packages\\PythonSoftwareFoundation\.Python\.(\d+\.\d+)_").Match(p) is { Success: true } s) python = "python" + s.Groups[1].Value;
        var v = Ps.Rx(@"\\site-packages\\([^\\]+)\\_vendor\\").Match(p);
        return (python, v.Success ? v.Groups[1].Value : package);
    }
}
