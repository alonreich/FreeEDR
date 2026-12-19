using System.Diagnostics;
using System.Security;
using Edr.Core;
using Microsoft.Win32;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace Edr.Tray.Services;

public sealed class Notifier
{
    public const string Aumid = "FreeEDR.Tray";
    private readonly TrayState _state;
    private readonly Preferences _prefs;
    private readonly Queue<DateTime> _recent = new();
    private readonly List<Rec> _digest = [];
    private readonly PopGate _gate = new();
    private readonly List<Rec> _quietQueue = [];
    private DateTime _digestDue = DateTime.MaxValue;
    private DateTime _lastQuietCheck = DateTime.MinValue;
    private bool _engineDownShown;
    private ToastNotifier? _notifier;
    private DateTime _lastTick = DateTime.Now;
    private DateTime _resumedAt = DateTime.MinValue;
    private DateTime? _downSince;
    private readonly List<(string Title, string Text, string Launch, IReadOnlyList<(string Label, string Args)> Buttons)> _held = [];
    public static readonly TimeSpan DownGrace = TimeSpan.FromMinutes(2);

    public string Token { get; } = ToastLink.NewToken();

    public Notifier(TrayState state, Preferences prefs)
    {
        _state = state;
        _prefs = prefs;
    }

    public void Register(string iconPng, string exe, bool dev)
    {
        try
        {
            using (var p = Registry.CurrentUser.CreateSubKey($@"Software\Classes\{ToastLink.Scheme}"))
            {
                p.SetValue("", "URL:FreeEDR notification");
                p.SetValue("URL Protocol", "");
                using var cmd = p.CreateSubKey(@"shell\open\command");
                cmd.SetValue("", $"\"{exe}\"{(dev ? " --dev" : "")} --activate \"%1\"");
            }
            using var k = Registry.CurrentUser.CreateSubKey($@"Software\Classes\AppUserModelId\{Aumid}");
            k.SetValue("DisplayName", "FreeEDR");
            if (File.Exists(iconPng)) k.SetValue("IconUri", iconPng);
            k.SetValue("IconBackgroundColor", "FF1E2C47");
            _notifier = ToastNotificationManager.CreateToastNotifier(Aumid);
        }
        catch (Exception e) { _state.Log.Write($"Toast registration failed (notifications fall back to the dashboard): {e.GetType().Name}: {e.Message}"); }
    }

    public bool InLearningWeek => Ps.ToDate(_state.Config.InstalledAt) is { } t && DateTime.Now - t < TimeSpan.FromDays(7);

    public void Consider(Rec e, bool act = false)
    {
        if (!ShouldNotify(e)) return;
        if (QuietAppRunning()) { _quietQueue.Add(e); return; }
        var (what, count) = _gate.Next(PopGate.KeyOf(e), DateTime.Now);
        if (what == PopGate.Outcome.Update) { ShowEvent(e, act, count); return; }
        if (what == PopGate.Outcome.Digest)
        {
            _digest.Add(e);
            if (_digestDue == DateTime.MaxValue) _digestDue = DateTime.Now.AddHours(1);
            return;
        }
        while (_recent.Count > 0 && (DateTime.Now - _recent.Peek()).TotalSeconds > 60) _recent.Dequeue();
        if (_recent.Count >= 3)
        {
            _digest.Add(e);
            if (_digestDue == DateTime.MaxValue) _digestDue = DateTime.Now.AddSeconds(60);
            return;
        }
        _recent.Enqueue(DateTime.Now);
        ShowEvent(e, act, 1);
    }

    private bool ShouldNotify(Rec e)
    {
        var rank = Catalog.Rank(e.S("severity")) ?? 0;
        var blade = e.S("blade");
        var kind = e.S("kind");
        var detection = blade is "realtime" or "ioc" or "yara" or "sigma" or "defender";
        var pinned = Ps.Match(e.S("title"), Catalog.ConfirmPattern);
        if (blade == "system" && kind == "health") return rank >= 3 || !InLearningWeek;
        if (blade == "system" && kind == "tool-update") return true;
        if (InLearningWeek) return (detection && rank >= 4) || pinned;
        return _prefs.NotifyLevel switch
        {
            "critical" => (detection && rank >= 4) || pinned,
            "all" => (detection && rank >= 2) || (blade == "wail2ban" && rank >= 2) || (blade == "system" && kind == "scan"),
            _ => (detection && rank >= 3) || (blade == "wail2ban" && rank >= 2) ||
                 (blade == "system" && kind == "scan" && (e.S("trigger") == "manual" || rank >= 2 || e.I("newSigma") > 0)),
        };
    }

    private void ShowEvent(Rec e, bool act, int count)
    {
        var id = e.S("id");
        var rank = Catalog.Rank(e.S("severity")) ?? 0;
        var body = e.S("blade") == "system" ? Short(e.S("detail"), 160) : Hints.For(e).What is { Length: > 0 } w ? Short(w, 160) : "Click to see what it means and what to do.";
        var pinned = Ps.Match(e.S("title"), Catalog.ConfirmPattern);
        IReadOnlyList<(string Label, string Args)> buttons = e.S("blade") == "system" ? [("Open", "page|home")] : PopGate.Buttons(id, pinned, act);

        var scenario = rank >= 4 ? "reminder" : "";
        var title = e.S("blade") == "system" ? e.S("title") : Plain.Title(e) is { Length: > 0 } pt ? pt : e.S("title");
        Show((pinned ? "Was this you? " : rank >= 4 || act ? "Act now: " : "") + title + (count > 1 ? $" (x{count})" : ""), body,
            e.S("blade") == "system" ? "page|home" : $"open|{id}", buttons, scenario, PopGate.TagOf(PopGate.KeyOf(e)), silent: count > 1);
    }

    public void Tick()
    {
        if (_digest.Count > 0 && DateTime.Now >= _digestDue)
        {
            var n = _digest.Count;
            var crit = _digest.Count(x => Catalog.Rank(x.S("severity")) >= 4);
            _digest.Clear();
            _digestDue = DateTime.MaxValue;
            Show($"{n} more alert{(n == 1 ? "" : "s")}", crit > 0 ? $"{crit} of them critical." : "Open FreeEDR to see them.",
                 "page|all", [("Open", "page|all")]);
        }
        if (_quietQueue.Count > 0 && (DateTime.Now - _lastQuietCheck).TotalSeconds >= 10)
        {
            _lastQuietCheck = DateTime.Now;
            if (!QuietAppRunning())
            {
                var n = _quietQueue.Count;
                var high = _quietQueue.Count(x => Catalog.Rank(x.S("severity")) >= 3);
                _quietQueue.Clear();
                Show($"While pop-ups were paused: {n} alert{(n == 1 ? "" : "s")}", $"{high} high or critical.", "page|all", [("Open", "page|all")]);
            }
        }
        var now = DateTime.Now;
        if (now - _lastTick > TimeSpan.FromSeconds(60)) _resumedAt = now;
        _lastTick = now;
        var locked = Edr.Core.Native.Win32.IsSessionLocked();
        if (!locked && _held.Count > 0)
        {
            var held = _held.ToList();
            _held.Clear();
            if (held.Count <= 2) foreach (var h in held) Show(h.Title, h.Text, h.Launch, h.Buttons);
            else Show($"While this PC was locked: {held.Count} notifications", string.Join(" · ", held.Take(3).Select(h => Short(h.Title, 60))), "page|all", [("Open", "page|all")]);
        }
        var alive = _state.EngineAlive;
        if (alive) { _downSince = null; _engineDownShown = false; return; }
        _downSince ??= now;
        if (!_engineDownShown && _state.Status is not null && now - _downSince.Value >= DownGrace && now - _resumedAt >= DownGrace)
        {
            _engineDownShown = true;
            Show("FreeEDR engine is not running", "Detection is off. Open FreeEDR and press Restart engine on Home, or restart the PC.", "page|home", [("Open FreeEDR", "page|home")]);
        }
    }

    public bool JustResumed => DateTime.Now - _resumedAt < DownGrace;

    public void Show(string title, string text, string launchArgs, IReadOnlyList<(string Label, string Args)> buttons, string scenario = "", string tag = "", bool silent = false)
    {
        if (_notifier is null) return;
        if (Edr.Core.Native.Win32.IsSessionLocked())
        {
            if (_held.Count < 50) _held.Add((title, text, launchArgs, buttons));
            return;
        }
        try
        {
            var sb = new System.Text.StringBuilder();
            sb.Append($"<toast launch=\"{Esc(ToastLink.Make(launchArgs, Token))}\" activationType=\"protocol\"{(scenario.Length > 0 ? $" scenario=\"{scenario}\"" : "")}><visual><binding template=\"ToastGeneric\">");
            sb.Append($"<text hint-maxLines=\"2\">{Esc(Short(title, 120))}</text><text>{Esc(Short(text, 260))}</text>");
            sb.Append("<text placement=\"attribution\">FreeEDR</text></binding></visual>");
            if (buttons.Count > 0)
            {
                sb.Append("<actions>");
                foreach (var (label, args) in buttons.Take(5)) sb.Append($"<action content=\"{Esc(label)}\" arguments=\"{Esc(ToastLink.Make(args, Token))}\" activationType=\"protocol\"/>");
                if (scenario == "reminder" && !buttons.Any(b => b.Args.StartsWith("later|", StringComparison.Ordinal))) sb.Append("<action content=\"Dismiss\" arguments=\"dismiss\" activationType=\"system\"/>");
                sb.Append("</actions>");
            }
            sb.Append("</toast>");
            var xml = new XmlDocument();
            xml.LoadXml(sb.ToString());
            var toast = new ToastNotification(xml) { ExpirationTime = DateTimeOffset.Now.AddDays(2), SuppressPopup = silent };
            if (tag.Length > 0) toast.Tag = tag;
            _notifier.Show(toast);
        }
        catch (Exception e) { _state.Log.Write($"Toast failed: {e.GetType().Name}: {e.Message}"); }
    }

    public DateTime PausedUntil { get; set; }

    public bool Paused => DateTime.Now < PausedUntil;

    private bool QuietAppRunning()
    {
        if (Paused) return true;
        if (Edr.Core.Native.Win32.IsFullScreenGameRunning()) return true;
        IReadOnlyList<string> patterns = _prefs.QuietProcesses ?? _state.Config.QuietProcesses;
        if (patterns.Count == 0) return false;
        try
        {
            foreach (var p in Process.GetProcesses())
                using (p)
                {
                    string name;
                    try { name = p.ProcessName; }
                    catch (InvalidOperationException) { continue; }
                    if (patterns.Any(pat =>
                    {
                        var clean = EdrConfig.CleanQuietName(pat);
                        return Ps.Like(name, clean) || Ps.Like(name, pat);
                    })) return true;
                }
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            _state.Log.Write($"Quiet mode: running programs could not be listed ({e.Message}); notifications are not held back this time");
        }
        return false;
    }

    private static string Short(string s, int max) => s.Length > max ? s[..(max - 3)] + "..." : s;
    private static string Esc(string s) => SecurityElement.Escape(s) ?? "";
}
