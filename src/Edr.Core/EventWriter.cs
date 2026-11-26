using System.Globalization;
using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed class EventWriter(EdrPaths paths, bool adminOnly = false, EventViews? views = null)
{
    private const long RotateBytes = 20L * 1024 * 1024;
    private readonly Lock _gate = new();

    public EventViews? Views => views;

    public JsonObject Write(string blade, string severity, string title, string process = "", string detail = "", JsonObject? extra = null)
    {
        var e = new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString("N"),
            ["time"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            ["blade"] = blade,
            ["severity"] = severity,
            ["title"] = title,
            ["process"] = process,
            ["detail"] = detail,
        };
        if (extra is not null)
            foreach (var (k, v) in extra.ToList())
            {
                extra.Remove(k);
                e[k] = v;
            }
        Append(e);
        return e;
    }

    private long _failures;
    private string _lastError = "";
    private readonly AppendFile _file = new(paths.EventsFile, withDelete: true, beforeCreate: adminOnly ? () => CreateAdminOnly(paths.EventsFile) : null);

    public long Failures => Interlocked.Read(ref _failures);

    public string LastError { get { lock (_gate) return _lastError; } }

    public bool HoldOpen
    {
        get { lock (_gate) return _file.HoldOpen; }
        set
        {
            lock (_gate)
            {
                _file.HoldOpen = value;
                if (!value) _file.Close();
                if (views is not null) views.HoldOpen = value;
            }
        }
    }

    public bool Append(JsonObject e)
    {
        SecretScrub.Event(e);
        lock (_gate)
        {
            try
            {
                Directory.CreateDirectory(paths.DataDir);
                Rotate();
                var line = JsonFile.ToText(e, indented: false);
                var ok = _file.Write(JsonFile.Utf8NoBom.GetBytes(line + '\n'));
                views?.Append(e, line);
                return ok || Failed(_file.LastError.Length > 0 ? _file.LastError : "the events file is not writable");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Failed(ex.Message); }
        }
    }

    private void Rotate()
    {
        if (_file.Length() <= RotateBytes) return;
        if (!_file.Rotate(Path.Combine(paths.DataDir, $"events-{DateTime.Now:yyyyMMdd-HHmmss}.jsonl"))) { _lastError = _file.LastError; return; }
        try
        {
            var archives = new DirectoryInfo(paths.DataDir).GetFiles("events-*.jsonl").OrderBy(f => f.LastWriteTimeUtc).ToList();
            foreach (var old in archives.Take(Math.Max(0, archives.Count - 5))) JsonFile.TryDelete(old.FullName);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _lastError = $"rotation clean-up failed: {ex.Message}"; }
    }

    private bool Failed(string why)
    {
        _lastError = why;
        Interlocked.Increment(ref _failures);
        return false;
    }

    private static void CreateAdminOnly(string file)
    {
        try
        {
            using var fs = System.IO.FileSystemAclExtensions.Create(new FileInfo(file), FileMode.CreateNew, System.Security.AccessControl.FileSystemRights.Write | System.Security.AccessControl.FileSystemRights.Synchronize,
                                                                  FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.None, Native.AdminOnly.FileRules());
        }
        catch (IOException) when (File.Exists(file)) { }
    }
}

public sealed class TextLog(string path, long maxBytes = 5L * 1024 * 1024)
{
    private readonly Lock _gate = new();
    private readonly AppendFile _file = new(path, withDelete: false);

    public static string OldSegment(string path) => Path.Combine(Path.GetDirectoryName(path) ?? "", Path.GetFileNameWithoutExtension(path) + ".old" + Path.GetExtension(path));

    public bool HoldOpen
    {
        get { lock (_gate) return _file.HoldOpen; }
        set { lock (_gate) { _file.HoldOpen = value; if (!value) _file.Close(); } }
    }

    public string LastError { get { lock (_gate) return _file.LastError; } }

    public void Write(char level, string text)
    {
        lock (_gate)
        {
            try
            {
                if (_file.Length() > maxBytes) _file.Rotate(OldSegment(path));
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                _file.Write(JsonFile.Utf8NoBom.GetBytes($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} [{level}] {SecretScrub.Text(text)}" + '\n'));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    public void Info(string t) => Write('I', t);
    public void Warn(string t) => Write('W', t);
    public void Error(string t) => Write('E', t);
    public void Audit(string t) => Write('A', t);

}
