using Microsoft.Win32.SafeHandles;

namespace Edr.Core;

public sealed class AppendFile(string path, bool withDelete, Action? beforeCreate = null) : IDisposable
{
    public static readonly TimeSpan RetryAfter = TimeSpan.FromSeconds(30);
    internal static TimeSpan CheckEvery { get; set; } = TimeSpan.FromSeconds(5);

    private SafeFileHandle? _h;
    private DateTime _retryAt = DateTime.MinValue, _checkAt = DateTime.MinValue;

    public string Path => path;
    public bool HoldOpen { get; set; }
    public string LastError { get; private set; } = "";

    public bool Write(ReadOnlySpan<byte> data)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                if (_h is not null && HoldOpen && DateTime.UtcNow >= _checkAt)
                {
                    _checkAt = DateTime.UtcNow + CheckEvery;
                    if (!File.Exists(path)) Close();
                }
                if (_h is null)
                {
                    if (HoldOpen && DateTime.UtcNow < _retryAt) return false;
                    if (beforeCreate is not null && !File.Exists(path)) beforeCreate();
                    _h = Native.FileHandles.OpenAppend(path, withDelete);
                    if (EndsMidLine(path)) Native.FileHandles.Append(_h, "\n"u8);
                }
                Native.FileHandles.Append(_h, data);
                LastError = "";
                if (!HoldOpen) Close();
                return true;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Close();
                LastError = e.Message;
                if (HoldOpen) { _retryAt = DateTime.UtcNow + RetryAfter; return false; }
                if (attempt >= 2 || e is UnauthorizedAccessException) return false;
                Thread.Sleep(50);
            }
        }
    }

    internal static bool EndsMidLine(string file)
    {
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length == 0) return false;
            fs.Seek(-1, SeekOrigin.End);
            return fs.ReadByte() != '\n';
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    public long Length()
    {
        if (_h is not null) { var n = Native.FileHandles.Length(_h); if (n >= 0) return n; }
        try { var fi = new FileInfo(path); return fi.Exists ? fi.Length : 0; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return 0; }
    }

    public bool Rotate(string archive)
    {
        try
        {
            if (_h is not null && withDelete) Native.FileHandles.Rename(_h, archive);
            else File.Move(path, archive, true);
            Close();
            _retryAt = DateTime.MinValue;
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            LastError = $"rotation failed: {e.Message}";
            return false;
        }
    }

    public void Close()
    {
        _h?.Dispose();
        _h = null;
    }

    public void Dispose() => Close();
}
