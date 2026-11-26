using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class LocalPath
{
    public const int MaxLinks = 8;

    private const uint DriveRemovable = 2, DriveFixed = 3, DriveCdRom = 5, DriveRamDisk = 6;
    private const uint InvalidAttributes = 0xFFFFFFFF;
    private const uint ReparsePoint = 0x400;
    private const uint SymlinkTag = 0xA000000C;
    private const uint SymlinkRelative = 1;

    public static bool IsLocal(string? path) => IsLocal(path, 0);

    private static bool IsLocal(string? path, int depth)
    {
        if (depth > MaxLinks || !DriveLetterPath(path)) return false;
        var p = path!.Trim().Replace('/', '\\');
        var type = GetDriveTypeW(p[..3]);
        if (type is not (DriveFixed or DriveRemovable or DriveCdRom or DriveRamDisk)) return false;
        var parts = p[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Any(part => part is "." or "..")) return false;
        var cur = p[..2];
        foreach (var part in parts)
        {
            cur += "\\" + part;
            var a = GetFileAttributesW(cur);
            if (a == InvalidAttributes) return true;
            if ((a & ReparsePoint) == 0) continue;
            if (!LinkStaysLocal(cur, depth)) return false;
        }
        return true;
    }

    public static bool DriveLetterPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var p = path.Trim();
        if (p.Length < 3 || p.Length > 32_000 || !char.IsAsciiLetter(p[0]) || p[1] != ':' || p[2] is not ('\\' or '/')) return false;
        return p.IndexOf('\0') < 0 && p.IndexOf(':', 2) is var c && (c < 0 || p.IndexOfAny(['\\', '/'], c) < 0);
    }

    private static bool LinkStaysLocal(string link, int depth)
    {
        var target = SymlinkTarget(link, out var isSymlink, out var relative);
        if (target is null) return false;
        if (!isSymlink) return true;
        if (relative)
        {
            if (target.StartsWith('\\')) return false;
            var parent = Path.GetDirectoryName(link);
            if (parent is null) return false;
            return IsLocal(Path.GetFullPath(Path.Combine(parent, target)), depth + 1);
        }
        if (target.StartsWith(@"\??\", StringComparison.Ordinal)) target = target[4..];
        return DriveLetterPath(target) && IsLocal(target, depth + 1);
    }

    internal static string? SymlinkTarget(string path, out bool isSymlink, out bool relative)
    {
        isSymlink = false;
        relative = false;
        using var h = CreateFileW(path, 0x80, 0x7, 0, 3, 0x00200000 | 0x02000000, 0);
        if (h.IsInvalid) return null;
        var buf = stackalloc byte[16 * 1024];
        if (!DeviceIoControl(h, 0x000900A8, null, 0, buf, 16 * 1024, out var got, 0) || got < 20) return null;
        if (*(uint*)buf != SymlinkTag) return "";
        isSymlink = true;
        var substOffset = *(ushort*)(buf + 8);
        var substLength = *(ushort*)(buf + 10);
        relative = (*(uint*)(buf + 16) & SymlinkRelative) != 0;
        if (20 + substOffset + substLength > got) return null;
        return new string((char*)(buf + 20 + substOffset), 0, substLength / 2);
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetDriveTypeW(string root);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetFileAttributesW(string path);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeviceIoControl(SafeFileHandle h, uint code, void* inBuf, uint inSize, void* outBuf, uint outSize, out uint returned, nint overlapped);
}
