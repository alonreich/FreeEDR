using Edr.Core;

namespace Edr.Engine;

internal sealed class RateLimit(int max, TimeSpan window, int maxKeys = 1000)
{
    private readonly Dictionary<string, Queue<DateTime>> _hits = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private long _refused;

    public int Max => max;
    public TimeSpan Window => window;
    public long Refused => Interlocked.Read(ref _refused);

    public bool Take(string key, DateTime? at = null)
    {
        var now = at ?? DateTime.Now;
        lock (_gate)
        {
            if (!_hits.TryGetValue(key, out var q))
            {
                if (_hits.Count >= maxKeys) Prune(now);
                _hits[key] = q = new Queue<DateTime>();
            }
            while (q.Count > 0 && now - q.Peek() >= window) q.Dequeue();
            if (q.Count >= max)
            {
                Interlocked.Increment(ref _refused);
                return false;
            }
            q.Enqueue(now);
            return true;
        }
    }

    private void Prune(DateTime now)
    {
        foreach (var k in _hits.Where(kv => kv.Value.Count == 0 || now - kv.Value.Last() >= window).Select(kv => kv.Key).ToList()) _hits.Remove(k);
        if (_hits.Count >= maxKeys) _hits.Clear();
    }
}

internal sealed class LogThrottle(TimeSpan every)
{
    private readonly Dictionary<string, (DateTime Last, long Quiet)> _seen = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    public bool Warn(TextLog log, string key, string text, DateTime? at = null)
    {
        var now = at ?? DateTime.Now;
        long quiet;
        lock (_gate)
        {
            if (_seen.TryGetValue(key, out var s) && now - s.Last < every)
            {
                _seen[key] = (s.Last, s.Quiet + 1);
                return false;
            }
            quiet = s.Quiet;
            if (_seen.Count > 200) _seen.Clear();
            _seen[key] = (now, 0);
        }
        log.Warn(quiet > 0 ? $"{text} ({quiet} similar messages since the last one were not logged)" : text);
        return true;
    }
}
