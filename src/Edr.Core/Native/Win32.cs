using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static partial class Win32
{

    public static string[] SplitCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return [];
        var p = CommandLineToArgvW(commandLine, out var argc);
        if (p == 0) return [];
        try
        {
            var result = new string[argc];
            for (var i = 0; i < argc; i++) result[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(p, i * IntPtr.Size)) ?? "";
            return result;
        }
        finally { LocalFree(p); }
    }

    [LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint CommandLineToArgvW(string lpCmdLine, out int pNumArgs);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint hMem);

    public static bool RegisterRestart(string args) => RegisterApplicationRestart(args, 4 | 8) == 0;

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegisterApplicationRestart(string pwzCommandline, uint dwFlags);

    public static string? FileIdentity(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (GetFileInformationByHandle(fs.SafeFileHandle.DangerousGetHandle(), out var fi))
            {
                var index = ((ulong)fi.FileIndexHigh << 32) | fi.FileIndexLow;
                var size = ((ulong)fi.FileSizeHigh << 32) | fi.FileSizeLow;
                var write = ((long)fi.LastWriteHigh << 32) | fi.LastWriteLow;
                return $"{fi.VolumeSerialNumber:X8}:{index:X16}:{size}:{write}";
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return null;
    }

    public static string? FileIdOf(Microsoft.Win32.SafeHandles.SafeFileHandle h) =>
        GetFileInformationByHandle(h.DangerousGetHandle(), out var fi) ? $"{fi.VolumeSerialNumber:X8}:{fi.FileIndexHigh:X8}{fi.FileIndexLow:X8}" : null;

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public uint CreationLow, CreationHigh, AccessLow, AccessHigh;
        public uint LastWriteLow, LastWriteHigh;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(nint hFile, out ByHandleFileInformation info);

    public static unsafe string? FileChangeStamp(string path)
    {
        if (!LocalPath.IsLocal(path)) return null;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var h = fs.SafeFileHandle.DangerousGetHandle();
            if (!GetFileInformationByHandle(h, out var fi)) return null;
            var buf = stackalloc byte[1024];
            if (!DeviceIoControl(h, 0x000900EB, null, 0, buf, 1024, out var got, 0) || got < 8) return null;
            var major = *(ushort*)(buf + 4);
            var usnOffset = major switch { 2 => 24, 3 => 40, _ => -1 };
            if (usnOffset < 0 || got < usnOffset + 8) return null;
            var usn = *(long*)(buf + usnOffset);
            if (usn <= 0) return null;
            var index = ((ulong)fi.FileIndexHigh << 32) | fi.FileIndexLow;
            return $"{fi.VolumeSerialNumber:X8}:{index:X16}:{usn:X16}";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool DeviceIoControl(nint hDevice, uint code, void* inBuf, uint inSize, void* outBuf, uint outSize, out uint returned, nint overlapped);

    public sealed record ProcInfo(int Pid, int ParentPid, string Path, DateTime Created);

    public static Dictionary<int, ProcInfo> ProcessSnapshot()
    {
        var map = new Dictionary<int, ProcInfo>();
        var snap = CreateToolhelp32Snapshot(0x2, 0);
        if (snap == -1) return map;
        try
        {
            var e = new ProcessEntry32 { dwSize = (uint)Marshal.SizeOf<ProcessEntry32>() };
            if (!Process32FirstW(snap, ref e)) return map;
            do
            {
                var pid = (int)e.th32ProcessID;
                if (pid <= 4) continue;
                var (path, created) = ImageAndStart(pid);
                map[pid] = new ProcInfo(pid, (int)e.th32ParentProcessID, path, created);
            } while (Process32NextW(snap, ref e));
        }
        finally { CloseHandle(snap); }
        return map;
    }

    public static (string Path, DateTime Created) ImageAndStart(int pid)
    {
        var h = OpenProcess(0x1000, false, (uint)pid);
        if (h == 0) return ("", DateTime.MinValue);
        try
        {
            var buf = new char[1024];
            var len = (uint)buf.Length;
            var path = QueryFullProcessImageNameW(h, 0, buf, ref len) ? new string(buf, 0, (int)len) : "";
            var created = GetProcessTimes(h, out var c, out _, out _, out _) ? DateTime.FromFileTime(c) : DateTime.MinValue;
            return (path, created);
        }
        finally { CloseHandle(h); }
    }

    public static string? PipeClientKey(Microsoft.Win32.SafeHandles.SafePipeHandle pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe, out var pid) || pid == 0) return null;
        var h = OpenProcess(0x1000, false, pid);
        if (h == 0) return null;
        try
        {
            if (!OpenProcessToken(h, 0x0008 | 0x0002, out var tok)) return null;
            try
            {
                using var id = new System.Security.Principal.WindowsIdentity(tok);
                var admin = new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                return id.User is { } sid ? $"{sid.Value}|{(admin ? "elevated" : "user")}" : null;
            }
            catch (Exception e) when (e is ArgumentException or System.Security.SecurityException or UnauthorizedAccessException) { return null; }
            finally { CloseHandle(tok); }
        }
        finally { CloseHandle(h); }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(nint process, uint access, out nint token);

    public static string CommandLineOf(int pid)
    {
        var h = OpenProcess(0x1000, false, (uint)pid);
        if (h == 0) return "";
        try
        {
            var size = 0;
            NtQueryInformationProcess(h, 60, 0, 0, ref size);
            if (size <= 0 || size > 1 << 20) return "";
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                if (NtQueryInformationProcess(h, 60, buf, size, ref size) != 0) return "";
                var length = (ushort)Marshal.ReadInt16(buf);
                var str = Marshal.ReadIntPtr(buf, IntPtr.Size);
                return str == 0 ? "" : Marshal.PtrToStringUni(str, length / 2) ?? "";
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        finally { CloseHandle(h); }
    }

    public static void Kill(int pid)
    {
        try { using var p = System.Diagnostics.Process.GetProcessById(pid); p.Kill(true); p.WaitForExit(5000); }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException) { }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ProcessEntry32
    {
        public uint dwSize, cntUsage, th32ProcessID;
        public nint th32DefaultHeapID;
        public uint th32ModuleID, cntThreads, th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        public fixed char szExeFile[260];
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint CreateToolhelp32Snapshot(uint flags, uint pid);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool Process32FirstW(nint snap, ref ProcessEntry32 entry);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool Process32NextW(nint snap, ref ProcessEntry32 entry);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(nint h, uint flags, [Out] char[] name, ref uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(nint h, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("ntdll.dll")]
    private static partial int NtQueryInformationProcess(nint h, int infoClass, nint info, int length, ref int returnLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseHandle(nint h);

    public static void WriteAppEvent(string source, string text, int id, ushort type = 4)
    {
        var h = RegisterEventSourceW(null, source);
        if (h == 0) return;
        try
        {
            var p = Marshal.StringToHGlobalUni(text);
            var arr = Marshal.AllocHGlobal(IntPtr.Size);
            try
            {
                Marshal.WriteIntPtr(arr, p);
                ReportEventW(h, type, 0, (uint)id, 0, 1, 0, arr, 0);
            }
            finally { Marshal.FreeHGlobal(arr); Marshal.FreeHGlobal(p); }
        }
        finally { DeregisterEventSource(h); }
    }

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint RegisterEventSourceW(string? server, string source);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ReportEventW(nint h, ushort type, ushort category, uint id, nint sid, ushort numStrings, uint dataSize, nint strings, nint data);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeregisterEventSource(nint h);

    public static bool IsAdministrator()
    {
        using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    public static bool IsSystem()
    {
        using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return id.User?.Value == EdrPaths.SystemSid;
    }

    [LibraryImport("user32.dll")]
    public static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    private static partial uint GetSysColor(int index);

    public const int ColorWindow = 5, ColorWindowText = 8, ColorHighlight = 13, ColorHighlightText = 14, ColorGrayText = 17, ColorHotLight = 26;

    public static (byte R, byte G, byte B) SysColor(int index)
    {
        var c = GetSysColor(index);
        return ((byte)(c & 0xFF), (byte)((c >> 8) & 0xFF), (byte)((c >> 16) & 0xFF));
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint OpenInputDesktop(uint dwFlags, [MarshalAs(UnmanagedType.Bool)] bool fInherit, uint dwDesiredAccess);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SwitchDesktop(nint hDesktop);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseDesktop(nint hDesktop);

    public static bool IsSessionLocked()
    {
        var h = OpenInputDesktop(0, false, 0x0100);
        if (h == 0) return true;
        try { return !SwitchDesktop(h); }
        finally { CloseDesktop(h); }
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint hWndNewOwner);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint SetClipboardData(uint uFormat, nint hMem);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalAlloc(uint uFlags, nuint dwBytes);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalLock(nint hMem);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint hMem);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalFree(nint hMem);

    public static bool ClearClipboard()
    {
        for (var i = 0; i < 5; i++)
        {
            if (OpenClipboard(0))
            {
                try { return EmptyClipboard(); }
                finally { CloseClipboard(); }
            }
            Thread.Sleep(30);
        }
        return false;
    }

    public static bool SetClipboardText(string text)
    {
        if (text is null) return false;
        OwnClipboard.Remember(text);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            if (OpenClipboard(0))
            {
                try
                {
                    if (!EmptyClipboard()) return false;
                    var bytes = (text.Length + 1) * sizeof(char);
                    var hGlobal = GlobalAlloc(0x0002, (nuint)bytes);
                    if (hGlobal == 0) return false;
                    var target = GlobalLock(hGlobal);
                    if (target == 0) { GlobalFree(hGlobal); return false; }
                    try
                    {
                        unsafe
                        {
                            fixed (char* src = text)
                            {
                                Buffer.MemoryCopy(src, (void*)target, bytes, bytes);
                            }
                        }
                    }
                    finally { GlobalUnlock(hGlobal); }
                    if (SetClipboardData(13, hGlobal) == 0)
                    {
                        GlobalFree(hGlobal);
                        return false;
                    }
                    return true;
                }
                finally { CloseClipboard(); }
            }
            Thread.Sleep(50);
        }
        return false;
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    public static partial uint GetWindowThreadProcessId(nint hWnd, out uint processId);

    [LibraryImport("shell32.dll")]
    public static partial int SHQueryUserNotificationState(out int pquns);

    public static bool IsFullScreenGameRunning() =>
        SHQueryUserNotificationState(out var state) == 0 && state is 3 or 4;

    public static (int Pid, string ProcessName, string Path) ForegroundProcess()
    {
        var hwnd = GetForegroundWindow();
        if (hwnd == 0) return (0, "", "");
        GetWindowThreadProcessId(hwnd, out var pid);
        if (pid <= 4) return ((int)pid, "", "");
        var (path, _) = ImageAndStart((int)pid);
        var name = path.Length > 0 ? System.IO.Path.GetFileNameWithoutExtension(path) : "";
        if (name.Length == 0)
        {
            try { using var p = System.Diagnostics.Process.GetProcessById((int)pid); name = p.ProcessName; }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException) { name = ""; }
        }
        return ((int)pid, name, path);
    }

    public readonly record struct AppProcess(int Pid, string Name, string Title, string Path, bool IsGame);

    public static List<AppProcess> RunningApplications()
    {
        var list = new List<AppProcess>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ignore = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "FreeEDR-Tray", "FreeEDR-Engine", "FreeEDR-Control", "FreeEDR-Installer",
            "explorer", "System", "Idle", "svchost", "smss", "csrss", "wininit", "services",
            "lsass", "winlogon", "fontdrvhost", "dwm", "SearchHost", "StartMenuExperienceHost",
            "TextInputHost", "ShellExperienceHost", "ApplicationFrameHost", "LockApp", "conhost",
            "RuntimeBroker", "taskhostw", "sihost", "ctfmon", "SecurityHealthSystray", "SecurityHealthService"
        };

        foreach (var p in System.Diagnostics.Process.GetProcesses())
        {
            using (p)
            {
                var pid = p.Id;
                if (pid <= 4) continue;
                string name;
                try { name = p.ProcessName; }
                catch (InvalidOperationException) { continue; }
                if (string.IsNullOrEmpty(name) || ignore.Contains(name) || !seen.Add(name)) continue;
                string title;
                try { title = p.MainWindowTitle; }
                catch (InvalidOperationException) { continue; }
                string path;
                try { path = p.MainModule?.FileName ?? ""; }
                catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException) { path = ""; }
                if (path.Length == 0) (path, _) = ImageAndStart(pid);
                var isGame = IsGameHeuristic(name, path, title.Length > 0);
                list.Add(new AppProcess(pid, name, title, path, isGame));
            }
        }

        return list.OrderByDescending(x => x.IsGame).ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static readonly string[] GameNames =
    [
        "fortnite", "valorant", "minecraft", "roblox", "cyberpunk", "leagueclient", "league of legends", "overwatch",
        "dota", "cs2", "r5apex", "genshin", "destiny2", "warzone", "pubg", "tslgame",
    ];

    public static bool IsGameHeuristic(string name, string path, bool hasWindow = true)
    {
        if (string.IsNullOrEmpty(name)) return false;
        var n = name.ToLowerInvariant();
        if (n.EndsWith("service", StringComparison.Ordinal) || n.EndsWith("svc", StringComparison.Ordinal) ||
            n.EndsWith("service3", StringComparison.Ordinal) || n.Contains("redist") || n.Contains("helper") ||
            n.Contains("updater") || n.Contains("crashhandler") || n.StartsWith("gamebar", StringComparison.Ordinal) ||
            n.StartsWith("gameinput", StringComparison.Ordinal) || n.StartsWith("gamingservices", StringComparison.Ordinal))
            return false;
        if (!hasWindow) return false;
        var p = (path ?? "").Replace('/', '\\').ToLowerInvariant();
        if (p.Contains(@"\steamapps\common\") || p.Contains(@"\epic games\") || p.Contains(@"\riot games\") ||
            p.Contains(@"\battle.net\") || p.Contains(@"\gog galaxy\games\") || p.Contains(@"\ubisoft game launcher\games\") ||
            p.Contains(@"\xboxgames\"))
            return true;
        return n.Contains("game") || GameNames.Any(g => n.Contains(g, StringComparison.Ordinal));
    }
}
