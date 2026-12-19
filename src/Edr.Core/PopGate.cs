using System.Security.Cryptography;
using System.Text;

namespace Edr.Core;

public sealed class PopGate
{
    public const int DailyCap = 5;
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);

    public enum Outcome { Show, Update, Digest }

    private readonly Dictionary<string, (DateTime First, int Count)> _seen = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<DateTime> _shown = [];

    public (Outcome What, int Count) Next(string key, DateTime now)
    {
        foreach (var old in _seen.Where(p => now - p.Value.First >= Window).Select(p => p.Key).ToList()) _seen.Remove(old);
        _shown.RemoveAll(t => now - t >= Window);
        if (_seen.TryGetValue(key, out var s))
        {
            _seen[key] = (s.First, s.Count + 1);
            return (Outcome.Update, s.Count + 1);
        }
        if (_shown.Count >= DailyCap) return (Outcome.Digest, 1);
        _seen[key] = (now, 1);
        _shown.Add(now);
        return (Outcome.Show, 1);
    }

    public static string KeyOf(Rec e) =>
        string.Join("|", e.S("blade"), e.S("title"), Ps.Leaf(e.S("process")), Ps.Leaf(e.S("parent"))).ToLowerInvariant();

    public static string TagOf(string key) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)))[..16];

    public static IReadOnlyList<(string Label, string Args)> Buttons(string id, bool pinned, bool act)
    {
        if (pinned) return [(Clear.TrustWord, $"me|{id}"), (Clear.BlockWord, $"no|{id}"), (Clear.LaterWord, $"later|{id}")];
        if (act) return [(Clear.TrustWord, $"trust|{id}"), (Clear.BlockWord, $"block|{id}"), (Clear.LaterWord, $"later|{id}")];
        return [("Open", $"open|{id}")];
    }
}
