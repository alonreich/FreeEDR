using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Edr.Core;

public sealed class ProvenCommands
{
    public const int Keep = 5000;
    private readonly ConcurrentDictionary<string, string> _map = new(StringComparer.Ordinal);
    private int _dirty;

    public static string Key(string commandLine) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(commandLine.Trim())));

    public void Add(string commandLine, string profile)
    {
        if (commandLine.Trim().Length == 0 || profile.Length == 0) return;
        if (_map.Count >= Keep) _map.Clear();
        if (_map.TryAdd(Key(commandLine), profile)) Interlocked.Exchange(ref _dirty, 1);
    }

    public string? ProfileOf(string commandLine) => commandLine.Trim().Length > 0 && _map.TryGetValue(Key(commandLine), out var p) ? p : null;

    public bool CoversSigma(string title, string commandLine) => ProfileOf(commandLine) is { } p && Profiles.CoversSigma(p, title);

    public void Load(IEnumerable<string> saved)
    {
        foreach (var s in saved)
        {
            var i = s.IndexOf('|');
            if (i == 64) _map.TryAdd(s[..64], s[65..]);
        }
    }

    public IEnumerable<string> ToSaved() => _map.Select(kv => $"{kv.Key}|{kv.Value}");

    public bool TakeDirty() => Interlocked.Exchange(ref _dirty, 0) == 1;

    public int Count => _map.Count;
}
