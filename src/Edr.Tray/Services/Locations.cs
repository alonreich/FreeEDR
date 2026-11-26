using Edr.Core;
using Edr.Core.Native;

namespace Edr.Tray.Services;

public sealed class Locations
{
    private static readonly TimeSpan Fresh = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan ArpFresh = TimeSpan.FromMinutes(10);

    private readonly Lock _gate = new();
    private readonly Dictionary<string, (ItemLocation? Loc, DateTime At)> _cache = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Row> _queue = new(StringComparer.Ordinal);
    private List<ArpEntry>? _arp;
    private DateTime _arpAt;
    private int _running;

    public event Action? Changed;

    public static bool Applies(Row r) => r.Kind is "app" or "hidden" or "cve" or "hist" && r.Entry is not null;

    private static string KeyOf(Row r) => $"{r.Kind}|{r.Key}";

    public ItemLocation? Get(Row r)
    {
        if (!Applies(r)) return null;
        var key = KeyOf(r);
        lock (_gate)
        {
            var hit = _cache.TryGetValue(key, out var c);
            if (!hit || DateTime.UtcNow - c.At > Fresh) _queue[key] = r;
            if (Interlocked.Exchange(ref _running, 1) == 0) Task.Run(Work).Observe();
            return hit ? c.Loc : null;
        }
    }

    private async Task Work()
    {
        try
        {
            var changed = false;
            while (true)
            {
                List<KeyValuePair<string, Row>> batch;
                lock (_gate)
                {
                    batch = [.. _queue];
                    _queue.Clear();
                }
                if (batch.Count == 0) break;
                var procs = Win32.ProcessSnapshot().Values.Select(p => (p.Pid, p.Path)).ToList();
                foreach (var (key, row) in batch)
                {
                    ItemLocation? loc;
                    try { loc = Resolve(row, procs); }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { loc = null; }
                    lock (_gate)
                    {
                        changed |= !_cache.TryGetValue(key, out var old) || old.Loc?.Text != loc?.Text;
                        _cache[key] = (loc, DateTime.UtcNow);
                    }
                }
                await Task.Yield();
            }
            if (changed) Changed?.Invoke();
        }
        finally
        {
            Volatile.Write(ref _running, 0);
            bool more;
            lock (_gate) more = _queue.Count > 0;
            if (more && Interlocked.Exchange(ref _running, 1) == 0) Task.Run(Work).Observe();
        }
    }

    private ItemLocation? Resolve(Row r, List<(int Pid, string Path)> procs)
    {
        var v = r.Entry!;
        if (r.Kind is "cve" || r.Kind == "hist" && v.T("cve"))
        {
            var python = ItemLocation.PythonOf(v) is { } p && File.Exists(p) ? p : "";
            var folder = ActionBuilder.CveFolder(v) ?? "";
            if (python.Length == 0 && folder.Length == 0) return null;
            return new ItemLocation(python, folder, ItemLocation.PidsOf(python, procs));
        }
        var name = r.Kind == "hidden" ? r.EntryId ?? "" : v.S("process");
        if (name.Length == 0) name = v.S("name");
        if (name.Length == 0) return null;
        List<ArpEntry> arp;
        lock (_gate)
        {
            if (_arp is null || DateTime.UtcNow - _arpAt > ArpFresh) { _arp = null; }
            arp = _arp ?? [];
        }
        if (arp.Count == 0)
        {
            arp = Uninstaller.ReadArp();
            lock (_gate) { _arp = arp; _arpAt = DateTime.UtcNow; }
        }
        var entry = Uninstaller.FindArp(name, v.S("version"), arp);
        if (entry is null) return null;
        var dir = Uninstaller.FolderOf(entry, Directory.Exists);
        var exe = ItemLocation.MainProgram(entry, dir, File.Exists, TopExes);
        if (exe is null && dir is null) return null;
        return new ItemLocation(exe ?? "", dir ?? Path.GetDirectoryName(exe!) ?? "", ItemLocation.PidsOf(exe ?? "", procs));
    }

    private static IEnumerable<(string, long)> TopExes(string folder)
    {
        try { return new DirectoryInfo(folder).EnumerateFiles("*.exe", SearchOption.TopDirectoryOnly).Take(200).Select(f => (f.FullName, f.Length)).ToList(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return []; }
    }
}
