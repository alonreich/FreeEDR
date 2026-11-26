using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class AiAutoPaste
{
    public enum Outcome { Sent, SentUnverified, PastedNotSent, NotReady, SignedOut, PageNotLoaded, Busy }

    public static readonly string[] Browsers =
    [
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "arc", "chromium", "librewolf", "waterfox", "floorp",
        "zen", "thorium", "yandex", "whale", "iexplore",
    ];

    private static readonly string[] UnsafeFieldWords = ["mail", "password", "passcode", "username", "user name", "login", "log in", "sign in", "phone", "otp", "verification"];
    private static readonly string[] SignInTitleWords = ["log in", "login", "sign in", "sign-in", "sign up", "signup", "verify"];

    private static int _running;

    public static bool IsBrowser(string exeName, string? defaultBrowserExe = null)
    {
        var n = Path.GetFileNameWithoutExtension(exeName ?? "").ToLowerInvariant();
        if (n.Length == 0) return false;
        if (defaultBrowserExe is { Length: > 0 } d && n == Path.GetFileNameWithoutExtension(d).ToLowerInvariant()) return true;
        return Browsers.Contains(n);
    }

    public static bool IsChatTitle(string title, IReadOnlyList<string> markers)
    {
        if (string.IsNullOrWhiteSpace(title)) return false;
        if (!markers.Any(m => m.Length > 0 && title.Contains(m, StringComparison.OrdinalIgnoreCase))) return false;
        return !SignInTitleWords.Any(w => title.Contains(w, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsSafeField(string name, string automationId, bool isPassword)
    {
        if (isPassword) return false;
        var both = $"{name} {automationId}";
        return !UnsafeFieldWords.Any(w => both.Contains(w, StringComparison.OrdinalIgnoreCase));
    }

    public static string Snippet(string text)
    {
        foreach (var line in text.Split('\n'))
        {
            var l = line.Trim();
            if (l.Length >= 12) return l.Length > 40 ? l[..40] : l;
        }
        return text.Trim().Length > 40 ? text.Trim()[..40] : text.Trim();
    }

    public static void AllowBrowserForeground() => AllowSetForegroundWindow(-1);

    public static Task<Outcome> RunAsync(string text, IReadOnlyList<string> titleMarkers, TimeSpan timeout, IReadOnlyList<string>? inputHints = null, CancellationToken ct = default)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1) return Task.FromResult(Outcome.Busy);
        var tcs = new TaskCompletionSource<Outcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        var t = new Thread(() =>
        {
            var com = CoInitializeEx(0, 0);
            try { tcs.TrySetResult(Run(text, titleMarkers, inputHints ?? [], timeout, ct)); }
            catch (Exception) { tcs.TrySetResult(Outcome.NotReady); }
            finally
            {
                if (com >= 0) CoUninitialize();
                Volatile.Write(ref _running, 0);
            }
        }) { IsBackground = true, Name = "FreeEDR Ask AI paste" };
        t.Start();
        return tcs.Task;
    }

    public enum AfterPaste { Send, SendUnverified, Stop }

    public static AfterPaste Judge(string? before, string? after, string snippet)
    {
        if (after is not null && after.Contains(snippet, StringComparison.Ordinal)) return AfterPaste.Send;
        if (string.IsNullOrWhiteSpace(before) && string.IsNullOrWhiteSpace(after)) return AfterPaste.SendUnverified;
        return AfterPaste.Stop;
    }

    public static int PickInput(IReadOnlyList<(string Name, string AutomationId)> candidates, IReadOnlyList<string> hints)
    {
        for (var h = 0; h < hints.Count; h++)
            for (var i = 0; i < candidates.Count; i++)
                if (hints[h].Length > 0 && ($"{candidates[i].Name} {candidates[i].AutomationId}").Contains(hints[h], StringComparison.OrdinalIgnoreCase)) return i;
        return candidates.Count - 1;
    }

    private static Outcome Run(string text, IReadOnlyList<string> markers, IReadOnlyList<string> hints, TimeSpan timeout, CancellationToken ct)
    {
        var clsid = new Guid("FF48DBA4-60EF-4201-AA87-54103EEF594E");
        var iid = new Guid("30CBE57D-D9D0-452A-AB13-7AC5AC4825EE");
        if (CoCreateInstance(clsid, 0, 1, iid, out var uia) < 0 || uia == 0) return Outcome.NotReady;
        try
        {
            var defaultBrowser = DefaultBrowserExe();
            var watch = Stopwatch.StartNew();
            nint ready = 0;
            var readySince = 0L;
            var lastFocusTry = -10_000L;
            var focusTries = 0;
            var sawPage = false;
            var sawSignIn = false;
            while (true)
            {
                if (ct.IsCancellationRequested || watch.Elapsed > timeout)
                    return sawSignIn ? Outcome.SignedOut : sawPage ? Outcome.NotReady : Outcome.PageNotLoaded;
                Thread.Sleep(300);
                var hwnd = Probe(uia, markers, defaultBrowser);
                if (hwnd == 0)
                {
                    ready = 0;
                    var page = ChatWindow(markers, defaultBrowser, out var signIn);
                    sawSignIn |= signIn;
                    if (page == 0) continue;
                    sawPage = true;
                    if (focusTries < 8 && watch.ElapsedMilliseconds - lastFocusTry >= 2500 && watch.ElapsedMilliseconds >= 2500 && WaitInputIdle(TimeSpan.FromMilliseconds(500), ct))
                    {
                        lastFocusTry = watch.ElapsedMilliseconds;
                        focusTries++;
                        FocusInput(uia, page, hints);
                    }
                    continue;
                }
                sawPage = true;
                if (hwnd != ready) { ready = hwnd; readySince = watch.ElapsedMilliseconds; continue; }
                if (watch.ElapsedMilliseconds - readySince >= 1500) break;
            }

            if (!WaitInputIdle(TimeSpan.FromSeconds(3), ct)) return Outcome.NotReady;
            if (!Win32.SetClipboardText(text)) return Outcome.NotReady;
            if (Probe(uia, markers, defaultBrowser) != ready) return Outcome.NotReady;
            var before = FocusedValue(uia);
            Chord(VkControl, (ushort)'V');

            var snippet = Snippet(text);
            string? last = null;
            for (var i = 0; i < 20; i++)
            {
                Thread.Sleep(250);
                if (GetForegroundWindow() != ready) return Outcome.PastedNotSent;
                last = FocusedValue(uia) ?? last;
                if (last is not null && last.Contains(snippet, StringComparison.Ordinal)) break;
            }
            var verdict = Judge(before, last, snippet);
            if (verdict == AfterPaste.Stop) return Outcome.PastedNotSent;

            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (!WaitInputIdle(TimeSpan.FromSeconds(3), ct)) return Outcome.PastedNotSent;
                if (Probe(uia, markers, defaultBrowser) != ready) return attempt == 0 ? Outcome.PastedNotSent : Outcome.Sent;
                Key(VkReturn);
                if (verdict == AfterPaste.SendUnverified) return Outcome.SentUnverified;
                Thread.Sleep(1500);
                if (GetForegroundWindow() != ready) return Outcome.Sent;
                var now = FocusedValue(uia);
                if (now is null || !now.Contains(snippet, StringComparison.Ordinal)) return Outcome.Sent;
                Thread.Sleep(1000);
            }
            return Outcome.PastedNotSent;
        }
        finally { Release(uia); }
    }

    private static nint ChatWindow(IReadOnlyList<string> markers, string? defaultBrowser, out bool signIn)
    {
        signIn = false;
        var hwnd = GetForegroundWindow();
        if (hwnd == 0) return 0;
        GetWindowThreadProcessId(hwnd, out var pid);
        if (pid == 0 || pid == (uint)Environment.ProcessId || !IsBrowser(ImageName(pid), defaultBrowser)) return 0;
        var title = WindowTitle(hwnd);
        if (IsChatTitle(title, markers)) return hwnd;
        signIn = markers.Any(m => m.Length > 0 && title.Contains(m, StringComparison.OrdinalIgnoreCase));
        return 0;
    }

    private static void FocusInput(nint uia, nint hwnd, IReadOnlyList<string> hints)
    {
        nint root = 0, cond = 0, array = 0;
        var picked = new List<nint>();
        try
        {
            if (((delegate* unmanaged[Stdcall]<nint, nint, nint*, int>)VTable(uia, 6))(uia, hwnd, &root) < 0 || root == 0) return;
            var v = new Variant { Vt = VtBool, Ptr = -1 };
            if (((delegate* unmanaged[Stdcall]<nint, int, Variant, nint*, int>)VTable(uia, 23))(uia, UiaIsValuePatternAvailable, v, &cond) < 0 || cond == 0) return;
            if (((delegate* unmanaged[Stdcall]<nint, int, nint, nint*, int>)VTable(root, 6))(root, 4, cond, &array) < 0 || array == 0) return;
            int count = 0;
            ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(array, 3))(array, &count);
            var info = new List<(string Name, string AutomationId)>();
            for (var i = 0; i < Math.Min(count, 400); i++)
            {
                nint el = 0;
                if (((delegate* unmanaged[Stdcall]<nint, int, nint*, int>)VTable(array, 4))(array, i, &el) < 0 || el == 0) continue;
                int type = 0, password = 0, enabled = 0, focusable = 0;
                ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(el, 21))(el, &type);
                ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(el, 35))(el, &password);
                ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(el, 28))(el, &enabled);
                ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(el, 27))(el, &focusable);
                var name = BstrProp(el, 23);
                var autoId = BstrProp(el, 29);
                var ok = type is UiaEdit or UiaGroup or UiaCustom or UiaText or UiaPane && password == 0 && enabled != 0 && focusable != 0
                         && IsSafeField(name, autoId, false) && BoolProperty(el, UiaValueIsReadOnly) != true && BoolProperty(el, UiaIsOffscreen) != true
                         && InsideWebPage(uia, el);
                if (!ok) { Release(el); continue; }
                picked.Add(el);
                info.Add((name, autoId));
            }
            if (picked.Count == 0) return;
            var target = picked[PickInput(info, hints)];
            ((delegate* unmanaged[Stdcall]<nint, int>)VTable(target, 3))(target);
        }
        finally
        {
            foreach (var el in picked) Release(el);
            Release(array);
            Release(cond);
            Release(root);
        }
    }

    private static nint Probe(nint uia, IReadOnlyList<string> markers, string? defaultBrowser)
    {
        var hwnd = GetForegroundWindow();
        if (hwnd == 0) return 0;
        GetWindowThreadProcessId(hwnd, out var pid);
        if (pid == 0 || pid == (uint)Environment.ProcessId) return 0;
        var exe = ImageName(pid);
        if (!IsBrowser(exe, defaultBrowser)) return 0;
        if (!IsChatTitle(WindowTitle(hwnd), markers)) return 0;

        nint el = 0;
        if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)VTable(uia, 8))(uia, &el) < 0 || el == 0) return 0;
        try
        {
            int elPid = 0, type = 0, password = 0;
            ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(el, 20))(el, &elPid);
            if (elPid != (int)pid && !string.Equals(ImageName((uint)elPid), exe, StringComparison.OrdinalIgnoreCase)) return 0;
            ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(el, 21))(el, &type);
            ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(el, 35))(el, &password);
            var name = BstrProp(el, 23);
            var autoId = BstrProp(el, 29);
            if (!IsSafeField(name, autoId, password != 0)) return 0;
            var valueAvailable = BoolProperty(el, UiaIsValuePatternAvailable);
            var readOnly = valueAvailable == true && BoolProperty(el, UiaValueIsReadOnly) == true;
            if (readOnly) return 0;
            var editable = type == UiaEdit || (valueAvailable == true && type is UiaGroup or UiaCustom or UiaText or UiaPane or UiaDocument);
            if (!editable) return 0;
            return InsideWebPage(uia, el) ? hwnd : 0;
        }
        finally { Release(el); }
    }

    private static bool InsideWebPage(nint uia, nint el)
    {
        nint walker = 0;
        if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)VTable(uia, 14))(uia, &walker) < 0 || walker == 0) return false;
        try
        {
            var cur = el;
            ((delegate* unmanaged[Stdcall]<nint, uint>)VTable(cur, 1))(cur);
            try
            {
                for (var depth = 0; depth < 80; depth++)
                {
                    nint parent = 0;
                    if (((delegate* unmanaged[Stdcall]<nint, nint, nint*, int>)VTable(walker, 3))(walker, cur, &parent) < 0 || parent == 0) return false;
                    Release(cur);
                    cur = parent;
                    int type = 0;
                    ((delegate* unmanaged[Stdcall]<nint, int*, int>)VTable(cur, 21))(cur, &type);
                    if (type == UiaDocument) return true;
                    if (type == UiaWindow) return false;
                }
                return false;
            }
            finally { Release(cur); }
        }
        finally { Release(walker); }
    }

    private static string? FocusedValue(nint uia)
    {
        nint el = 0;
        if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)VTable(uia, 8))(uia, &el) < 0 || el == 0) return null;
        try
        {
            Variant v = default;
            if (((delegate* unmanaged[Stdcall]<nint, int, Variant*, int>)VTable(el, 10))(el, UiaValueValue, &v) < 0) return null;
            try { return v.Vt == VtBstr ? Marshal.PtrToStringBSTR(v.Ptr) ?? "" : null; }
            finally { VariantClear(&v); }
        }
        finally { Release(el); }
    }

    private static bool? BoolProperty(nint el, int id)
    {
        Variant v = default;
        if (((delegate* unmanaged[Stdcall]<nint, int, Variant*, int>)VTable(el, 10))(el, id, &v) < 0) return null;
        try { return v.Vt == VtBool ? (short)v.Ptr != 0 : null; }
        finally { VariantClear(&v); }
    }

    private static string BstrProp(nint el, int slot)
    {
        nint b = 0;
        if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)VTable(el, slot))(el, &b) < 0 || b == 0) return "";
        try { return Marshal.PtrToStringBSTR(b) ?? ""; }
        finally { Marshal.FreeBSTR(b); }
    }

    private static void* VTable(nint obj, int slot) => (*(void***)obj)[slot];

    private static void Release(nint obj)
    {
        if (obj != 0) ((delegate* unmanaged[Stdcall]<nint, uint>)VTable(obj, 2))(obj);
    }

    private static bool WaitInputIdle(TimeSpan max, CancellationToken ct)
    {
        var w = Stopwatch.StartNew();
        ReadOnlySpan<int> keys = [0x01, 0x02, 0x04, 0x10, 0x11, 0x12, 0x5B, 0x5C];
        while (w.Elapsed < max && !ct.IsCancellationRequested)
        {
            var held = false;
            foreach (var k in keys) held |= (GetAsyncKeyState(k) & 0x8000) != 0;
            if (!held) return true;
            Thread.Sleep(100);
        }
        return false;
    }

    private static string? DefaultBrowserExe()
    {
        try
        {
            using var choice = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice");
            if (choice?.GetValue("ProgId") is not string progId || progId.Length == 0) return null;
            using var cmd = Registry.ClassesRoot.OpenSubKey($@"{progId}\shell\open\command");
            if (cmd?.GetValue(null) is not string line) return null;
            var args = Win32.SplitCommandLine(line);
            return args.Length > 0 ? Path.GetFileName(args[0]) : null;
        }
        catch (Exception) { return null; }
    }

    private static string ImageName(uint pid)
    {
        var h = OpenProcess(0x1000, 0, pid);
        if (h == 0) return "";
        try
        {
            var buf = stackalloc char[1024];
            var len = 1024;
            return QueryFullProcessImageNameW(h, 0, buf, &len) != 0 ? Path.GetFileName(new string(buf, 0, len)) : "";
        }
        finally { CloseHandle(h); }
    }

    private static string WindowTitle(nint hwnd)
    {
        var buf = stackalloc char[512];
        var n = GetWindowTextW(hwnd, buf, 512);
        return n > 0 ? new string(buf, 0, n) : "";
    }

    private static void Chord(ushort modifier, ushort key)
    {
        var inputs = stackalloc Input[4];
        inputs[0] = Input.Key(modifier, false);
        inputs[1] = Input.Key(key, false);
        inputs[2] = Input.Key(key, true);
        inputs[3] = Input.Key(modifier, true);
        SendInput(4, inputs, sizeof(Input));
    }

    private static void Key(ushort key)
    {
        var inputs = stackalloc Input[2];
        inputs[0] = Input.Key(key, false);
        inputs[1] = Input.Key(key, true);
        SendInput(2, inputs, sizeof(Input));
    }

    private const ushort VkControl = 0x11, VkReturn = 0x0D;
    private const int UiaEdit = 50004, UiaDocument = 50030, UiaGroup = 50026, UiaCustom = 50025, UiaText = 50020, UiaPane = 50033, UiaWindow = 50032;
    private const int UiaIsValuePatternAvailable = 30043, UiaValueValue = 30045, UiaValueIsReadOnly = 30046, UiaIsOffscreen = 30022;
    private const ushort VtBool = 11, VtBstr = 8;

    [StructLayout(LayoutKind.Sequential)]
    private struct Variant
    {
        public ushort Vt;
        public ushort R1, R2, R3;
        public nint Ptr;
        public nint Extra;
    }

    [StructLayout(LayoutKind.Explicit, Size = 40)]
    private struct Input
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public ushort Vk;
        [FieldOffset(10)] public ushort Scan;
        [FieldOffset(12)] public uint Flags;
        [FieldOffset(16)] public uint Time;
        [FieldOffset(24)] public nuint Extra;

        public static Input Key(ushort vk, bool up) => new() { Type = 1, Vk = vk, Flags = up ? 0x0002u : 0u };
    }

    [LibraryImport("ole32.dll")] private static partial int CoInitializeEx(nint reserved, uint coInit);
    [LibraryImport("ole32.dll")] private static partial void CoUninitialize();
    [LibraryImport("ole32.dll")] private static partial int CoCreateInstance(in Guid clsid, nint outer, uint context, in Guid iid, out nint ppv);
    [LibraryImport("oleaut32.dll")] private static partial int VariantClear(Variant* v);
    [LibraryImport("user32.dll")] private static partial nint GetForegroundWindow();
    [LibraryImport("user32.dll")] private static partial uint GetWindowThreadProcessId(nint hwnd, out uint pid);
    [LibraryImport("user32.dll")] private static partial int GetWindowTextW(nint hwnd, char* text, int max);
    [LibraryImport("user32.dll")] private static partial short GetAsyncKeyState(int vk);
    [LibraryImport("user32.dll")] private static partial uint SendInput(uint count, Input* inputs, int size);
    [LibraryImport("user32.dll")] private static partial int AllowSetForegroundWindow(int pid);
    [LibraryImport("kernel32.dll")] private static partial nint OpenProcess(uint access, int inherit, uint pid);
    [LibraryImport("kernel32.dll")] private static partial int QueryFullProcessImageNameW(nint process, uint flags, char* name, int* size);
    [LibraryImport("kernel32.dll")] private static partial int CloseHandle(nint h);
}
