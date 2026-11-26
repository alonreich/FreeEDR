using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class SettingsGuard(Context ctx)
{
    private byte[] _key = [];
    private readonly Dictionary<string, string> _seals = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, byte[]> _good = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _gate = new();
    public long Reverted { get; private set; }
    public long Accepted { get; private set; }
    public string LastProblem { get; private set; } = "";

    public bool Ready => _key.Length > 0;

    public void Start()
    {
        lock (_gate)
        {
            var keyFile = SettingsSeal.KeyFile(ctx.Paths);
            var replaced = false;
            if (File.Exists(keyFile))
            {
                try { _key = Convert.FromBase64String(Dpapi.Unprotect(File.ReadAllBytes(keyFile))); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or FormatException)
                {
                    ctx.Log.Warn($"config\\{SettingsSeal.KeyName} could not be read ({e.Message}); a new integrity key is made");
                    replaced = true;
                }
            }
            if (_key.Length != 32)
            {
                _key = SettingsSeal.NewKey();
                AdminOnly.WriteAllBytes(keyFile, Dpapi.Protect(Convert.ToBase64String(_key), machineScope: !Win32.IsSystem()));
            }
            var stored = JsonFile.ReadObject(SettingsSeal.SealsFile(ctx.Paths));
            var sealedBefore = ctx.State.GetBool("settingsSealed") == true;
            var accept = JsonFile.ReadObject(SettingsSeal.AcceptFile(ctx.Paths));
            var changed = new List<string>();
            foreach (var f in SettingsSeal.Guarded(ctx.Paths))
            {
                var name = Path.GetFileName(f);
                var content = SettingsSeal.Content(f);
                var tag = SettingsSeal.Tag(_key, name, content);
                var old = stored?.Str(name) ?? "";
                if (old.Length > 0 && old != tag) changed.Add(name);
                _seals[name] = tag;
                _good[name] = content;
            }
            if (accept is not null)
            {
                Accepted++;
                JsonFile.TryDelete(SettingsSeal.AcceptFile(ctx.Paths));
                var what = changed.Count > 0 ? string.Join(", ", changed) : "no file content changed";
                ctx.Log.Audit($"Settings accepted after {accept.Str("reason")} by {accept.Str("by")} ({what})");
                if (changed.Count > 0)
                    ctx.Event("system", "Info", "Settings changed while the engine was stopped", detail: $"{Ps.Str(accept.Str("reason"))} by {accept.Str("by")} at {accept.Str("at")} changed: {what}.",
                              extra: new() { ["kind"] = "audit", ["action"] = "settings-accept", ["user"] = accept.Str("by"), ["files"] = changed.ToJsonArray() });
            }
            else if (replaced)
                Problem("FreeEDR's settings integrity key was replaced", "config\\integrity.key could not be read, so FreeEDR could not check whether its settings were changed while it was not running. A new key was made.", changed);
            else if (stored is null && sealedBefore)
                Problem("FreeEDR's settings integrity record was removed", "data\\integrity.json was deleted, so FreeEDR cannot tell whether its settings, trusts and flags were changed while it was not running. Check Trusted and Settings for changes you did not make.", changed);
            else if (changed.Count > 0)
                Problem("FreeEDR's settings were changed outside FreeEDR", $"{string.Join(", ", changed)} changed while the FreeEDR engine was not running, and not through FreeEDR's dashboard, helper or Setup. Check Trusted and Settings for changes you did not make.", changed);
            Save();
            if (!sealedBefore) { ctx.State.Set("settingsSealed", true); ctx.State.Save(); }
        }
    }

    public void Sealed(string file)
    {
        lock (_gate)
        {
            if (!Ready) return;
            var name = Path.GetFileName(file);
            var content = SettingsSeal.Content(file);
            _seals[name] = SettingsSeal.Tag(_key, name, content);
            _good[name] = content;
            Save();
        }
    }

    public enum Verdict { Unchanged, Accepted, Reverted }

    public Verdict Check(string file, Func<byte[], byte[], List<string>>? describe = null)
    {
        lock (_gate)
        {
            if (!Ready) return Verdict.Accepted;
            var name = Path.GetFileName(file);
            var content = SettingsSeal.Content(file);
            var tag = SettingsSeal.Tag(_key, name, content);
            if (_seals.TryGetValue(name, out var s) && s == tag) return Verdict.Unchanged;
            var before = _good.GetValueOrDefault(name) ?? [];
            var details = describe?.Invoke(before, content) ?? [];
            var accept = JsonFile.ReadObject(SettingsSeal.AcceptFile(ctx.Paths));
            if (accept is not null)
            {
                Accepted++;
                JsonFile.TryDelete(SettingsSeal.AcceptFile(ctx.Paths));
                _seals[name] = tag;
                _good[name] = content;
                Save();
                ctx.Log.Audit($"{name} change accepted ({accept.Str("reason")} by {accept.Str("by")})");
                return Verdict.Accepted;
            }
            Reverted++;
            var shown = details.Take(10).ToList();
            var more = details.Count > shown.Count ? $" (and {details.Count - shown.Count} more)" : "";
            Problem("FreeEDR's settings were changed outside FreeEDR",
                    $"{name} was changed by a program other than FreeEDR (not through the dashboard, the helper or Setup). FreeEDR put the previous version back." +
                    (shown.Count > 0 ? $" Changed: {string.Join("; ", shown)}{more}." : ""), [name]);
            try
            {
                if (before.Length > 0) JsonFile.WriteTextAtomic(file, JsonFile.Utf8NoBom.GetString(before));
                _seals[name] = SettingsSeal.Tag(_key, name, SettingsSeal.Content(file));
                Save();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { ctx.Log.Error($"Could not put {name} back: {e.Message}"); }
            return Verdict.Reverted;
        }
    }

    private void Problem(string title, string detail, List<string> files)
    {
        LastProblem = title;
        ctx.Log.Warn($"{title}: {detail}");
        ctx.Event("system", "High", title, detail: detail, extra: new() { ["kind"] = "tamper", ["files"] = files.ToJsonArray() });
        ctx.AppEvent($"FreeEDR: {title}. {detail}", 4001, 2);
    }

    private void Save()
    {
        var o = new JsonObject();
        foreach (var (k, v) in _seals) o[k] = v;
        try { JsonFile.WriteAtomic(SettingsSeal.SealsFile(ctx.Paths), o, adminOnly: true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { ctx.Log.Warn($"Could not save data\\{SettingsSeal.SealsName}: {e.Message}"); }
    }

    public JsonObject Status() => new() { ["ok"] = Ready, ["reverted"] = Reverted, ["accepted"] = Accepted, ["lastProblem"] = LastProblem.Length > 0 ? LastProblem : null };
}
