using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class FileHandles
{
    private const uint Delete = 0x00010000, Synchronize = 0x00100000, ReadData = 0x0001, AppendData = 0x0004, ReadAttributes = 0x0080;
    private const uint ShareAll = 0x7, OpenExisting = 3, OpenAlways = 4, Normal = 0x80;
    private const int FileRenameInfo = 3, FileRenameInfoEx = 22;
    private const uint RenameReplace = 0x1, RenamePosix = 0x2, RenameIgnoreReadOnly = 0x40;

    public static SafeFileHandle? OpenGuard(string path, out int error)
    {
        var h = CreateFileW(path, Delete | ReadData | Synchronize | ReadAttributes, ShareAll, 0, OpenExisting, Normal, 0);
        error = h.IsInvalid ? Marshal.GetLastPInvokeError() : 0;
        if (!h.IsInvalid) return h;
        h.Dispose();
        return null;
    }

    public static SafeFileHandle OpenAppend(string path, bool withDelete)
    {
        var h = CreateFileW(path, AppendData | Synchronize | ReadAttributes | (withDelete ? Delete : 0), ShareAll, 0, OpenAlways, Normal, 0);
        if (!h.IsInvalid) return h;
        var e = Marshal.GetLastPInvokeError();
        h.Dispose();
        throw Error(e, path);
    }

    public static void Append(SafeFileHandle h, ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return;
        var ov = new NativeOverlapped { OffsetLow = -1, OffsetHigh = -1 };
        fixed (byte* p = data)
        {
            if (!WriteFile(h, p, (uint)data.Length, out var written, &ov)) throw Error(Marshal.GetLastPInvokeError(), "append");
            if (written != data.Length) throw new IOException($"append wrote {written} of {data.Length} bytes");
        }
    }

    public static long Length(SafeFileHandle h) => GetFileSizeEx(h, out var size) ? size : -1;

    public static void Rename(SafeFileHandle h, string target, Action? releaseTarget = null)
    {
        var full = Path.GetFullPath(target);
        var e = SetRename(h, full, FileRenameInfoEx, RenameReplace | RenamePosix | RenameIgnoreReadOnly);
        if (e is 87 or 50 or 1)
        {
            releaseTarget?.Invoke();
            e = SetRename(h, full, FileRenameInfo, 1);
        }
        if (e != 0) throw Error(e, target);
    }

    private static int SetRename(SafeFileHandle h, string target, int cls, uint flags)
    {
        var nameBytes = target.Length * 2;
        var size = 24 + nameBytes + 2;
        var buf = (byte*)NativeMemory.AllocZeroed((nuint)size);
        try
        {
            *(uint*)buf = flags;
            *(uint*)(buf + 16) = (uint)nameBytes;
            fixed (char* n = target) Buffer.MemoryCopy(n, buf + 20, nameBytes, nameBytes);
            return SetFileInformationByHandle(h, cls, buf, (uint)size) ? 0 : Marshal.GetLastPInvokeError();
        }
        finally { NativeMemory.Free(buf); }
    }

    private static IOException Error(int code, string what) =>
        new($"{what}: {Marshal.GetPInvokeErrorMessage(code)}", unchecked((int)(0x80070000u | (uint)code)));

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(string name, uint access, uint share, nint sa, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WriteFile(SafeFileHandle h, byte* buffer, uint count, out uint written, NativeOverlapped* overlapped);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(SafeFileHandle h, int cls, void* info, uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileSizeEx(SafeFileHandle h, out long size);
}
