using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;

namespace Edr.Tray.Services;

public sealed class ClipboardWatch(Func<bool> enabled, Action<string> log, Func<bool>? clearSecrets = null, Action<string>? cleared = null) : IDisposable
{
    public static readonly TimeSpan SecretLifetime = TimeSpan.FromSeconds(60);
    private uint _secretSeq;
    private DateTime _secretUntil = DateTime.MaxValue;
    private string _secretKind = "";

    public static readonly TimeSpan Poll = TimeSpan.FromMilliseconds(250);
    public static readonly TimeSpan RepeatAfter = TimeSpan.FromMinutes(10);

    private static readonly string[] SkipOwners =
        ["excel.exe", "winword.exe", "powerpnt.exe", "onenote.exe", "msaccess.exe", "visio.exe", "mspub.exe", "photoshop.exe", "acrobat.exe", "acrord32.exe"];

    private static readonly string[] ClipboardSync =
    [
        "rdpclip.exe", "mstsc.exe", "msrdc.exe", "vmtoolsd.exe", "vboxtray.exe", "vmconnect.exe", "textinputhost.exe", "explorer.exe", "ditto.exe",
        "clipboardfusion.exe", "clipclip.exe", "1password.exe", "keepass.exe", "keepassxc.exe", "bitwarden.exe", "phonelink.exe", "yourphone.exe",
    ];

    private readonly CancellationTokenSource _stop = new();
    private readonly Dictionary<string, DateTime> _sent = new(StringComparer.Ordinal);
    private Thread? _thread;
    private uint _seq;
    private string? _lastCrypto;
    private DateTime _lastCryptoAt;
    private readonly int _self = Environment.ProcessId;

    public long Checked { get; private set; }
    public long Found { get; private set; }

    public void Start()
    {
        if (_thread is not null) return;
        _thread = new Thread(Loop) { IsBackground = true, Name = "Clipboard check", Priority = ThreadPriority.BelowNormal };
        _thread.Start();
    }

    private void Loop()
    {
        try { _seq = ClipboardReader.GetClipboardSequenceNumber(); }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException) { return; }
        while (!_stop.Token.WaitHandle.WaitOne(Poll))
        {
            try { Tick(); }
            catch (Exception e) { log($"Clipboard check failed: {e.GetType().Name}: {e.Message}"); }
        }
    }

    private void Tick()
    {
        var seq = ClipboardReader.GetClipboardSequenceNumber();
        if (seq == _seq)
        {
            if (DateTime.Now >= _secretUntil)
            {
                _secretUntil = DateTime.MaxValue;
                if (seq == _secretSeq && clearSecrets?.Invoke() == true && Win32.ClearClipboard())
                {
                    _seq = ClipboardReader.GetClipboardSequenceNumber();
                    cleared?.Invoke(_secretKind);
                }
            }
            return;
        }
        _seq = seq;
        _secretUntil = DateTime.MaxValue;
        if (!enabled() && clearSecrets?.Invoke() != true) return;
        var snap = ClipboardReader.Read(Skip);
        if (snap.Text is not { Length: > 0 } text) return;
        if (clearSecrets?.Invoke() == true && text.Length <= 16_384 && SecretScan.InText(text) is { Count: > 0 } secrets)
        {
            _secretSeq = seq;
            _secretKind = secrets[0].Kind;
            _secretUntil = DateTime.Now + SecretLifetime;
        }
        if (!enabled()) return;
        if (OwnClipboard.IsOwn(text)) return;
        Checked++;
        var owner = snap.OwnerPid > 0 ? Win32.ImageAndStart(snap.OwnerPid).Path : "";
        var fg = Win32.ForegroundProcess();
        var ownerIsForeground = snap.OwnerPid > 0 && (snap.OwnerPid == fg.Pid || ClipboardSync.Any(n => Ps.Eq(n, Path.GetFileName(owner))));
        var now = DateTime.Now;
        var finding = ClipboardRules.Swap(_lastCrypto, _lastCryptoAt, text, now, ownerIsForeground) ?? ClipboardRules.Inspect(text);
        if (ClipboardRules.CryptoKind(text) is not null) { _lastCrypto = text.Trim(); _lastCryptoAt = now; }
        if (finding is null) return;
        var key = $"{finding.Rule}|{Hash(text)}";
        if (_sent.TryGetValue(key, out var at) && now - at < RepeatAfter) return;
        if (_sent.Count > 500) _sent.Clear();
        _sent[key] = now;
        Found++;
        var cmd = new JsonObject
        {
            ["action"] = "clipboard", ["rule"] = finding.Rule, ["excerpt"] = finding.Excerpt, ["app"] = owner, ["foreground"] = fg.Path,
        };
        ReportAsync(cmd, finding.Rule, _stop.Token).Observe();
    }

    private async Task ReportAsync(JsonObject cmd, string rule, CancellationToken ct)
    {
        var r = await EnginePipe.SendAsync(cmd, 5000, ct);
        if (ct.IsCancellationRequested) return;
        if (!r.Answered || !r.Ok) log($"Clipboard finding '{rule}' not recorded by the engine: {r.Message}");
    }

    private bool Skip(int ownerPid)
    {
        if (ownerPid == _self) return true;
        if (ownerPid <= 0) return false;
        var leaf = Path.GetFileName(Win32.ImageAndStart(ownerPid).Path);
        return SkipOwners.Any(s => Ps.Eq(s, leaf));
    }

    private static string Hash(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..16];

    public void Dispose()
    {
        _stop.Cancel();
        _thread?.Join(1000);
    }
}
