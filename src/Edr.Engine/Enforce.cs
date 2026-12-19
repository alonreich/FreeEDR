using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Engine;

internal sealed class EnforceWorker(Context ctx)
{
    private readonly SignerCache _signers = new();
    private readonly Enforcement.RateGuard _guard = new();
    private readonly HashSet<string> _tripped = new(StringComparer.Ordinal);

    public void Consider(JsonObject e)
    {
        var part = EnforceConfig.PartOfBlade(e.Str("blade"));
        if (part.Length == 0 || !ctx.Cfg.Enforce.On(part)) return;
        var snapshot = (JsonObject)e.DeepClone();
        ctx.Enforcer.Post($"enforce|{e.Str("id")}", () => Act(new Rec(snapshot)));
    }

    private void Act(Rec e)
    {
        var cfg = ctx.Cfg;
        foreach (var p in EnforceConfig.Parts) if (!cfg.Enforce.On(p)) _tripped.Remove(p);
        var part = EnforceConfig.PartOfBlade(e.S("blade"));
        if (_tripped.Contains(part)) return;
        if (Enforcement.Plan(e, cfg, ctx.Paths.Root, _signers.SignerOf, (ev, p, pa) => ProjectFolders.IsCalmEvent(ev, p, pa)) is not { } plan) return;
        if (!_guard.Allow(DateTime.Now))
        {
            _tripped.Add(part);
            ctx.Log.Warn($"Enforce for {EnforceConfig.PartName(part)} stopped acting: more than {Enforcement.MaxPerMinute} actions in a minute");
            ctx.Event("system", "High", $"Enforce for {EnforceConfig.PartName(part)} switched itself to monitor only",
                      detail: $"It would have stopped more than {Enforcement.MaxPerMinute} things in one minute, which usually means a normal program is being caught by mistake. Alerts are still shown. Switch Enforce off and on again to re-arm it.",
                      extra: new() { ["kind"] = "enforce-tripped", ["part"] = part });
            return;
        }
        var done = new List<string>();
        var failed = new List<string>();
        string? quarantineId = null;
        if (plan.Kill)
        {
            var (now, _) = Win32.ImageAndStart(plan.Pid);
            if (now.Length > 0 && Ps.Eq(now, plan.Image)) { Win32.Kill(plan.Pid); done.Add($"ended {Ps.Leaf(plan.Image)} (PID {plan.Pid})"); }
            else if (now.Length > 0) failed.Add($"PID {plan.Pid} now belongs to another program, so it was left alone");
        }
        if (plan.Quarantine)
        {
            for (var i = 0; i < 5 && quarantineId is null; i++)
            {
                try { quarantineId = Enforcement.Quarantine(ctx.Paths.EnforceQuarantineDir, plan.Image, e).Str("id"); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (i == 4) failed.Add($"its file could not be locked away ({ex.Message})");
                    else Thread.Sleep(400);
                }
            }
            if (quarantineId is not null) done.Add($"locked {plan.Image} away (restorable)");
        }
        if (plan.BlockIp.Length > 0)
        {
            if (ctx.FirewallChange(() => Firewall.AddEnforceBlock(plan.BlockIp))) done.Add($"blocked {plan.BlockIp} in Windows Firewall for every program");
            else failed.Add($"{plan.BlockIp} could not be blocked");
        }
        if (done.Count == 0 && failed.Count == 0) return;
        var title = Plain.Title(e);
        var detail = (done.Count > 0 ? "FreeEDR " + string.Join(", ", done) + "." : "FreeEDR could not act.") +
                     (failed.Count > 0 ? " Not done: " + string.Join("; ", failed) + "." : "") +
                     " If this was a mistake, open the alert and choose \"Restore and trust\".";
        ctx.Event("system", done.Count > 0 ? "Medium" : "High", done.Count > 0 ? $"Stopped by Enforce: {title}" : $"Enforce could not stop: {title}", e.S("process"), detail,
                  new()
                  {
                      ["kind"] = "enforced", ["part"] = part, ["alertId"] = e.S("id"), ["pid"] = plan.Kill ? plan.Pid : null,
                      ["quarantineId"] = quarantineId, ["path"] = quarantineId is not null ? plan.Image : null, ["blockedIp"] = plan.BlockIp.Length > 0 ? plan.BlockIp : null,
                  });
        ctx.Audit("ENFORCE", part, "FreeEDR", $"{title}: {string.Join(", ", done)}", $"FreeEDR Enforce: {title}");
    }
}
