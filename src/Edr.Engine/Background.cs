using System.Collections.Concurrent;
using System.Text.Json.Nodes;

namespace Edr.Engine;

internal sealed class Background(Context ctx, string name, int capacity = Background.DefaultCapacity) : IDisposable
{
    public const int DefaultCapacity = 4096;
    public static readonly TimeSpan StallAfter = TimeSpan.FromMinutes(3);

    private readonly BlockingCollection<(string Key, Action Work)> _queue = new(capacity);
    private readonly ConcurrentDictionary<string, byte> _pending = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _stop = new();
    private Thread? _thread;
    private long _busySince, _done, _failed, _dropped;
    private volatile string _busyKey = "";
    private bool _stallReported;

    public string Name => name;
    public bool Started => _thread is not null;
    public int Queued => _queue.Count;
    public long Dropped => Interlocked.Read(ref _dropped);

    public void Start()
    {
        if (_thread is not null) return;
        _thread = new Thread(Loop) { IsBackground = true, Name = $"Engine {name} worker" };
        _thread.Start();
    }

    public bool IsPending(string key) => _pending.ContainsKey(key);

    public bool Post(string key, Action work)
    {
        if (_thread is null)
        {
            Run(key, work);
            return true;
        }
        if (!_pending.TryAdd(key, 0)) return true;
        if (_queue.TryAdd((key, work))) return true;
        _pending.TryRemove(key, out _);
        Interlocked.Increment(ref _dropped);
        return false;
    }

    private void Loop()
    {
        try
        {
            foreach (var (key, work) in _queue.GetConsumingEnumerable(_stop.Token))
            {
                _pending.TryRemove(key, out _);
                Run(key, work);
            }
        }
        catch (OperationCanceledException) { }
    }

    private void Run(string key, Action work)
    {
        _busyKey = key;
        Interlocked.Exchange(ref _busySince, DateTime.Now.Ticks);
        try { work(); Interlocked.Increment(ref _done); }
        catch (Exception e)
        {
            Interlocked.Increment(ref _failed);
            ctx.Log.Error($"{name} job '{key}' failed: {e.GetType().Name}: {e.Message}");
        }
        finally { Interlocked.Exchange(ref _busySince, 0); }
    }

    private bool Stuck()
    {
        var since = Interlocked.Read(ref _busySince);
        return since != 0 && DateTime.Now - new DateTime(since) > StallAfter;
    }

    public void CheckStall()
    {
        var stuck = Stuck();
        if (stuck && !_stallReported)
        {
            _stallReported = true;
            ctx.Log.Error($"Engine {name} worker is stuck on '{_busyKey}'");
            ctx.Event("system", "High", $"FreeEDR's {name} work is blocked",
                      detail: $"'{_busyKey}' has not finished for over {StallAfter.TotalMinutes:0} minutes; later {name} work waits. Real-time detection is not affected.",
                      extra: new() { ["kind"] = "health", ["worker"] = name });
        }
        else if (!stuck && _stallReported)
        {
            _stallReported = false;
            ctx.Event("system", "Info", $"FreeEDR's {name} work runs again", extra: new() { ["kind"] = "health", ["worker"] = name });
        }
    }

    public JsonObject Status() => new()
    {
        ["queued"] = _queue.Count, ["done"] = Interlocked.Read(ref _done), ["failed"] = Interlocked.Read(ref _failed),
        ["dropped"] = Interlocked.Read(ref _dropped), ["stuck"] = Stuck(),
    };

    public void Dispose()
    {
        _stop.Cancel();
        _thread?.Join(2000);
    }
}
