using System.Runtime.InteropServices;

namespace Edr.Core.Native;

public static partial class ClipboardReader
{
    public const int MaxBytes = 128 * 1024;
    private const uint CfUnicodeText = 13;

    public readonly record struct Snapshot(uint Sequence, string? Text, int OwnerPid, bool Private);

    [LibraryImport("user32.dll")]
    public static partial uint GetClipboardSequenceNumber();

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint owner);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsClipboardFormatAvailable(uint format);

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint GetClipboardData(uint format);

    [LibraryImport("user32.dll")]
    private static partial nint GetClipboardOwner();

    [LibraryImport("user32.dll", EntryPoint = "RegisterClipboardFormatW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterClipboardFormat(string name);

    [LibraryImport("kernel32.dll")]
    private static partial nuint GlobalSize(nint mem);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalLock(nint mem);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint mem);

    private static readonly Lazy<uint[]> PrivateFormats = new(() =>
        [RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing"), RegisterClipboardFormat("Clipboard Viewer Ignore")]);

    private static readonly Lazy<uint> HistoryFormat = new(() => RegisterClipboardFormat("CanIncludeInClipboardHistory"));

    public static int OwnerPid()
    {
        var w = GetClipboardOwner();
        if (w == 0) return 0;
        Win32.GetWindowThreadProcessId(w, out var pid);
        return (int)pid;
    }

    public static Snapshot Read(Func<int, bool> skipOwner)
    {
        var seq = GetClipboardSequenceNumber();
        var owner = OwnerPid();
        if (!IsClipboardFormatAvailable(CfUnicodeText) || skipOwner(owner)) return new(seq, null, owner, false);
        if (PrivateFormats.Value.Any(f => f != 0 && IsClipboardFormatAvailable(f))) return new(seq, null, owner, true);
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (!OpenClipboard(0)) { Thread.Sleep(25); continue; }
            try
            {
                if (HistoryFormat.Value != 0 && IsClipboardFormatAvailable(HistoryFormat.Value) && GetClipboardData(HistoryFormat.Value) is var hh && hh != 0 &&
                    GlobalSize(hh) >= 4 && GlobalLock(hh) is var hp && hp != 0)
                {
                    var allowed = Marshal.ReadInt32(hp);
                    GlobalUnlock(hh);
                    if (allowed == 0) return new(seq, null, owner, true);
                }
                var h = GetClipboardData(CfUnicodeText);
                if (h == 0) return new(seq, null, owner, false);
                var size = (long)GlobalSize(h);
                if (size <= 0 || size > MaxBytes) return new(seq, null, owner, false);
                var p = GlobalLock(h);
                if (p == 0) return new(seq, null, owner, false);
                try { return new(seq, Marshal.PtrToStringUni(p, (int)(size / 2))?.Split('\0')[0], owner, false); }
                finally { GlobalUnlock(h); }
            }
            finally { CloseClipboard(); }
        }
        return new(seq, null, owner, false);
    }
}
