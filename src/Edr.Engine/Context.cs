using System.Globalization;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class Context
{
    public Context(EdrPaths paths)
    {
        Paths = paths;
        Log = new TextLog(paths.EngineLog);
        Events = new EventWriter(paths, adminOnly: Win32.IsSystem(), views: new EventViews(paths));
        State = new EngineState(this);
        Excl = new ExclusionStore(this);
        Blocks = new Blocklist(this);
        Guard = new SettingsGuard(this);
        Enforcer = new Background(this, "firewall");
        Maintenance = new Background(this, "maintenance");
    }

    public Lock Gate { get; } = new();

    public Background Enforcer { get; }

    public Background Maintenance { get; }

    public T Outside<T>(Func<T> slow)
    {
        if (!Gate.IsHeldByCurrentThread) return slow();
        Gate.Exit();
        try { return slow(); }
        finally { Gate.Enter(); }
    }

    public void Outside(Action slow) => Outside(() => { slow(); return true; });

    public Lock FirewallGate { get; } = new();

    public T FirewallChange<T>(Func<T> change) => Outside(() => { lock (FirewallGate) return change(); });

    public void FirewallChange(Action change) => FirewallChange(() => { change(); return true; });

    public string SandboxWork()
    {
        var d = Path.Combine(Paths.DataDir, "sandbox");
        if (!Sandbox.LowIntegrityFolder(d)) Log.Warn($"Could not prepare {d} (low-integrity label, sandbox-only permissions): sandboxed tools cannot write their output");
        return d;
    }

    public EdrPaths Paths { get; }
    public TextLog Log { get; }
    public EventWriter Events { get; }
    private sealed record ConfigSnapshot(EdrConfig Cfg, DateTime Stamp);
    private ConfigSnapshot _config = new(new EdrConfig(), DateTime.MinValue);

    public EdrConfig Cfg => Volatile.Read(ref _config).Cfg;
    public DateTime CfgStamp => Volatile.Read(ref _config).Stamp;

    public void UseConfig(EdrConfig cfg, DateTime? stamp = null)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        Volatile.Write(ref _config, new ConfigSnapshot(cfg, stamp ?? CfgStamp));
    }
    public EngineState State { get; }
    public ExclusionStore Excl { get; }
    public Blocklist Blocks { get; }
    public SettingsGuard Guard { get; }
    public ProvenCommands Proven { get; } = new();
    public StartupValues Startup { get; } = new();
    public AllowHits AllowHits { get; } = new();
    public DateTime Started { get; } = DateTime.Now;

    public Action? Changed { get; set; }

    public Action<JsonObject>? Alerted { get; set; }

    public NoiseBudget Noise { get; } = new();

    public JsonObject Event(string blade, string severity, string title, string process = "", string detail = "", JsonObject? extra = null)
    {
        if (NoiseBudget.Applies(blade, severity, title, extra?.Str("rule") ?? ""))
        {
            var folded = Noise.Admit(NoiseBudget.KeyOf(blade, title, process, extra?.Str("parent") ?? ""), DateTime.Now);
            if (folded is null) return new JsonObject { ["blade"] = blade, ["severity"] = severity, ["title"] = title, ["process"] = process, ["detail"] = detail, ["folded"] = true };
            if (folded > 0) (extra ??= [])["repeats"] = folded.Value;
        }
        var e = Events.Write(blade, severity, title, process, detail, extra);
        Changed?.Invoke();
        Alerted?.Invoke(e);
        return e;
    }

    public void AppEvent(string text, int id, ushort type = 4) => Win32.WriteAppEvent(EdrPaths.EventSource, text, id, type);

    public void Audit(string action, string rubric, string user, string tail, string appText)
    {
        var now = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        Log.Audit($"[FORENSIC-AUDIT] [{now}] [USER: {user}] [RUBRIC: {rubric}] [ACTION: {action}] {tail}");
        AppEvent(appText, 3000);
    }

    public void SetAside(string file)
    {
        try { File.Move(file, $"{file}.corrupt-{DateTime.Now:yyyyMMdd-HHmmss}", true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Log.Warn($"Could not set the damaged file {file} aside: {e.Message}"); }
    }

    private void SealFeedKey()
    {
        if (EdrConfig.SealFeedKey(Paths.ConfigFile, Win32.IsSystem())) Log.Info($"config\\{EdrConfig.FeedKeyName}: the feed key is now sealed to the engine's own account (DPAPI, SYSTEM)");
    }

    public void LoadConfig(bool strict)
    {
        SealFeedKey();
        EdrConfig cfg;
        try { cfg = EdrConfig.Load(Paths.ConfigFile, strict); }
        catch (InvalidDataException e)
        {
            Log.Error($"Config load failed: {e.Message}");
            SetAside(Paths.ConfigFile);
            cfg = new EdrConfig();
            Event("system", "High", "Settings file damaged - config unrecoverable", detail: $"Config file was damaged and could not be recovered: {e.Message}", extra: new() { ["kind"] = "status" });
        }
        UseConfig(cfg, File.Exists(Paths.ConfigFile) ? File.GetLastWriteTimeUtc(Paths.ConfigFile) : DateTime.MinValue);
    }

    public bool ReloadConfigIfChanged()
    {
        var t = File.Exists(Paths.ConfigFile) ? File.GetLastWriteTimeUtc(Paths.ConfigFile) : DateTime.MinValue;
        if (t == CfgStamp) return false;
        if (Guard.Check(Paths.ConfigFile, (a, b) => SettingsSeal.ChangedKeys(ExclusionStore.ParseBytes(a), ExclusionStore.ParseBytes(b))) == SettingsGuard.Verdict.Reverted)
        {
            UseConfig(Cfg, File.Exists(Paths.ConfigFile) ? File.GetLastWriteTimeUtc(Paths.ConfigFile) : DateTime.MinValue);
            return false;
        }
        SealFeedKey();
        var cfg = Cfg;
        try { cfg = EdrConfig.Load(Paths.ConfigFile); Log.Info("Settings reloaded"); }
        catch (InvalidDataException e) { Log.Warn($"Settings reload failed: {e.Message}"); }
        UseConfig(cfg, t);
        return true;
    }
}
