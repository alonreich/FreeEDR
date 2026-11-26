using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class Sandbox
{
    public sealed record Result(bool Started, int Exit, string Output, string Error);

    public static readonly string[] BaseRestrictingSids = ["S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-12"];

    public static bool IsAccountSid(string? sid) =>
        sid is not null && System.Text.RegularExpressions.Regex.IsMatch(sid, @"^S-1-(5-21|12-1)(-\d+){4,}$");

    public static IReadOnlyList<string> RestrictingSids(string? readAs) => IsAccountSid(readAs) ? [.. BaseRestrictingSids, readAs!] : BaseRestrictingSids;

    public static string? OwnerOf(string path)
    {
        if (!LocalPath.IsLocal(path)) return null;
        try
        {
            var sid = new FileInfo(path).GetAccessControl(System.Security.AccessControl.AccessControlSections.Owner)
                                        .GetOwner(typeof(System.Security.Principal.SecurityIdentifier))?.Value;
            return IsAccountSid(sid) ? sid : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or SystemException) { return null; }
    }

    public const int DllInitFailed = unchecked((int)0xC0000142);

    public static string Degraded { get; private set; } = "";

    public const string NotIsolated = "not run: the sandbox could not isolate it";

    public static Result RunCapture(string exe, IEnumerable<string> args, int timeoutSeconds = 60, int memoryMb = 512, string? workDir = null,
                                    IReadOnlyDictionary<string, string>? env = null, CancellationToken ct = default, int maxOutputChars = 1_000_000,
                                    string? readAs = null)
    {
        PrepareSession();
        return Isolated(exe, RunOnce(exe, args.ToList(), timeoutSeconds, memoryMb, workDir, env, ct, maxOutputChars, readAs, restricted: true));
    }

    internal static Result Isolated(string exe, Result r)
    {
        if (!r.Started || r.Exit != DllInitFailed || r.Output.Length > 0) return r;
        Degraded = $"{Path.GetFileName(exe)} could not start with the restricting SIDs (0xC0000142): {Session}";
        return new(false, r.Exit, "", $"{NotIsolated} ({Path.GetFileName(exe)} failed to start with the restricting SIDs, 0xC0000142)");
    }

    private static int _prepared;
    public static string Session { get; private set; } = "";

    public static void PrepareSession()
    {
        if (Interlocked.Exchange(ref _prepared, 1) != 0) return;
        if (!Win32.IsSystem()) { Session = "unchanged (not the SYSTEM service; an interactive session's desktop already admits the sandbox)"; return; }
        var ws = Grant(GetProcessWindowStation(), 0x1 | 0x2 | 0x20 | 0x100 | 0x00020000);
        var desk = Grant(GetThreadDesktop(GetCurrentThreadId()), 0x1 | 0x2 | 0x4 | 0x40 | 0x80 | 0x00020000);
        Session = $"window station {ws}, desktop {desk}";
    }

    private static string Grant(nint obj, int rights)
    {
        if (obj == 0) return "not found";
        try
        {
            uint need = 0, info = 4;
            GetUserObjectSecurity(obj, ref info, null, 0, out need);
            if (need == 0) return $"unreadable (error {Marshal.GetLastPInvokeError()})";
            var buf = new byte[need];
            fixed (byte* b = buf) if (!GetUserObjectSecurity(obj, ref info, b, need, out _)) return $"unreadable (error {Marshal.GetLastPInvokeError()})";
            var sd = new System.Security.AccessControl.RawSecurityDescriptor(buf, 0);
            var restricted = new System.Security.Principal.SecurityIdentifier("S-1-5-12");
            var dacl = sd.DiscretionaryAcl ?? new System.Security.AccessControl.RawAcl(2, 0);
            foreach (var ace in dacl)
                if (ace is System.Security.AccessControl.CommonAce c && c.SecurityIdentifier == restricted && c.AceQualifier == System.Security.AccessControl.AceQualifier.AccessAllowed && (c.AccessMask & rights) == rights)
                    return "already allowed";
            dacl.InsertAce(dacl.Count, new System.Security.AccessControl.CommonAce(System.Security.AccessControl.AceFlags.None, System.Security.AccessControl.AceQualifier.AccessAllowed, rights, restricted, false, null));
            sd.DiscretionaryAcl = dacl;
            var bytes = new byte[sd.BinaryLength];
            sd.GetBinaryForm(bytes, 0);
            var dinfo = 4u;
            fixed (byte* b = bytes) return SetUserObjectSecurity(obj, ref dinfo, b) ? "allowed" : $"not changed (error {Marshal.GetLastPInvokeError()})";
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException) { return $"not changed ({e.Message})"; }
    }

    private static Result RunOnce(string exe, List<string> args, int timeoutSeconds, int memoryMb, string? workDir,
                                  IReadOnlyDictionary<string, string>? env, CancellationToken ct, int maxOutputChars, string? readAs, bool restricted)
    {
        nint proc = 0, tok = 0, low = 0, admins = 0, job = 0, pipeRead = 0, pipeWrite = 0, attrs = 0;
        var restrictSids = new List<nint>();
        var pi = default(ProcessInformation);
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), 0x0001 | 0x0002 | 0x0008 | 0x0080, out proc)) return Fail("OpenProcessToken");
            if (!ConvertStringSidToSidW("S-1-5-32-544", out admins) || !ConvertStringSidToSidW("S-1-16-4096", out low)) return Fail("ConvertStringSidToSid");
            foreach (var s in restricted ? RestrictingSids(readAs) : [])
            {
                if (!ConvertStringSidToSidW(s, out var p)) return Fail("ConvertStringSidToSid(restricting)");
                restrictSids.Add(p);
            }
            var disable = new SidAndAttributes { Sid = admins, Attributes = 0 };
            var restrict = stackalloc SidAndAttributes[restrictSids.Count];
            for (var i = 0; i < restrictSids.Count; i++) restrict[i] = new SidAndAttributes { Sid = restrictSids[i], Attributes = 0 };
            if (!CreateRestrictedToken(proc, 0x1, 1, &disable, 0, 0, (uint)restrictSids.Count, (nint)restrict, out tok)) return Fail("CreateRestrictedToken");
            var label = new TokenMandatoryLabel { Label = new SidAndAttributes { Sid = low, Attributes = 0x20 } };
            if (!SetTokenInformation(tok, 25, &label, (uint)(sizeof(TokenMandatoryLabel) + GetLengthSid(low)))) return Fail("SetTokenInformation(integrity)");
            var dacl = DefaultDacl();
            fixed (byte* d = dacl)
            {
                var info = new TokenDefaultDacl { Dacl = (nint)d };
                if (!SetTokenInformation(tok, 6, &info, (uint)sizeof(TokenDefaultDacl))) return Fail("SetTokenInformation(default DACL)");
            }

            job = CreateJobObjectW(0, null);
            if (job == 0) return Fail("CreateJobObject");
            var limits = new JobExtendedLimits();
            limits.Basic.LimitFlags = 0x2000 | 0x0008 | 0x0100 | 0x0400;
            limits.Basic.ActiveProcessLimit = 1;
            limits.ProcessMemoryLimit = (nuint)((long)memoryMb * 1024 * 1024);
            if (!SetInformationJobObject(job, 9, &limits, (uint)sizeof(JobExtendedLimits))) return Fail("SetInformationJobObject");

            var sa = new SecurityAttributes { Length = (uint)sizeof(SecurityAttributes), Inherit = 1 };
            if (!CreatePipe(out pipeRead, out pipeWrite, &sa, 0)) return Fail("CreatePipe");
            SetHandleInformation(pipeRead, 1, 0);

            nuint attrSize = 0;
            InitializeProcThreadAttributeList(0, 1, 0, ref attrSize);
            attrs = Marshal.AllocHGlobal((nint)attrSize);
            if (!InitializeProcThreadAttributeList(attrs, 1, 0, ref attrSize)) { Marshal.FreeHGlobal(attrs); attrs = 0; return Fail("InitializeProcThreadAttributeList"); }
            var inherit = pipeWrite;
            if (!UpdateProcThreadAttribute(attrs, 0, 0x20002, &inherit, (nuint)sizeof(nint), 0, 0)) return Fail("UpdateProcThreadAttribute");

            var si = new StartupInfoEx { Info = new StartupInfo { Cb = (uint)sizeof(StartupInfoEx), Flags = 0x100, StdOutput = pipeWrite, StdError = pipeWrite }, AttributeList = attrs };
            var cmd = CommandLine(exe, args) + "\0";
            var block = EnvironmentBlock(env);
            fixed (char* c = cmd)
            fixed (char* e = block)
            {
                var flags = 0x00000004u | 0x08000000 | 0x01000000 | 0x00080000 | BelowNormalPriorityClass | (block is null ? 0u : 0x400);
                if (!CreateProcessAsUserW(tok, exe, c, 0, 0, true, flags, (nint)e, workDir ?? Path.GetDirectoryName(exe), &si, &pi)
                    && !CreateProcessAsUserW(tok, exe, c, 0, 0, true, flags & ~0x01000000u, (nint)e, workDir ?? Path.GetDirectoryName(exe), &si, &pi))
                    return Fail("CreateProcessAsUser");
            }
            if (!AssignProcessToJobObject(job, pi.Process)) { TerminateProcess(pi.Process, 1); return Fail("AssignProcessToJobObject"); }
            Background(pi.Process);
            CloseHandle(pipeWrite); pipeWrite = 0;

            using var reader = new StreamReader(new FileStream(new SafeFileHandle(pipeRead, ownsHandle: true), FileAccess.Read, 4096), Encoding.UTF8);
            pipeRead = 0;
            var limit = new OutputLimit();
            var output = Task.Run(() => ReadBounded(reader, maxOutputChars, limit));
            ResumeThread(pi.Thread);
            var deadline = DateTime.UtcNow.AddSeconds(timeoutSeconds);
            while (WaitForSingleObject(pi.Process, 500) != 0)
            {
                if (!limit.Exceeded && !ct.IsCancellationRequested && DateTime.UtcNow < deadline) continue;
                TerminateJobObject(job, 1);
                output.Wait(2000);
                return new(true, -1, "", limit.Exceeded ? OutputTooLarge(maxOutputChars) : ct.IsCancellationRequested ? "cancelled" : "timeout");
            }
            GetExitCodeProcess(pi.Process, out var exit);
            var text = output.Wait(5000) ? output.Result : "";
            if (limit.Exceeded) return new(true, -1, "", OutputTooLarge(maxOutputChars));
            return new(true, (int)exit, text, "");
        }
        finally
        {
            if (pi.Thread != 0) CloseHandle(pi.Thread);
            if (pi.Process != 0) CloseHandle(pi.Process);
            if (pipeWrite != 0) CloseHandle(pipeWrite);
            if (pipeRead != 0) CloseHandle(pipeRead);
            if (attrs != 0) { DeleteProcThreadAttributeList(attrs); Marshal.FreeHGlobal(attrs); }
            if (job != 0) CloseHandle(job);
            if (tok != 0) CloseHandle(tok);
            if (proc != 0) CloseHandle(proc);
            if (low != 0) LocalFree(low);
            if (admins != 0) LocalFree(admins);
            foreach (var p in restrictSids) LocalFree(p);
        }
    }

    internal sealed class OutputLimit { public volatile bool Exceeded; }

    public static string OutputTooLarge(int max) => $"stopped: its output was over {max:N0} characters";

    internal static string ReadBounded(StreamReader reader, int max, OutputLimit limit)
    {
        var sb = new StringBuilder();
        var buf = new char[8192];
        try
        {
            int n;
            while ((n = reader.Read(buf, 0, buf.Length)) > 0)
            {
                if (sb.Length + n > max) { limit.Exceeded = true; break; }
                sb.Append(buf, 0, n);
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException) { }
        return sb.ToString();
    }

    private static byte[] DefaultDacl()
    {
        using var me = System.Security.Principal.WindowsIdentity.GetCurrent();
        var sids = new[] { me.User!.Value, "S-1-5-18", "S-1-5-12" }.Distinct().ToArray();
        var acl = new System.Security.AccessControl.RawAcl(2, sids.Length);
        for (var i = 0; i < sids.Length; i++)
            acl.InsertAce(i, new System.Security.AccessControl.CommonAce(System.Security.AccessControl.AceFlags.None, System.Security.AccessControl.AceQualifier.AccessAllowed,
                                                                         0x10000000, new System.Security.Principal.SecurityIdentifier(sids[i]), false, null));
        var bytes = new byte[acl.BinaryLength];
        acl.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static string? EnvironmentBlock(IReadOnlyDictionary<string, string>? overrides)
    {
        if (overrides is null || overrides.Count == 0) return null;
        var vars = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry kv in Environment.GetEnvironmentVariables()) vars[(string)kv.Key] = (string?)kv.Value ?? "";
        foreach (var (k, v) in overrides) vars[k] = v;
        var sb = new StringBuilder();
        foreach (var (k, v) in vars) sb.Append(k).Append('=').Append(v).Append('\0');
        return sb.Append('\0').ToString();
    }

    public static bool LowIntegrityFolder(string dir)
    {
        Directory.CreateDirectory(dir);
        var (rc, _) = Tools.RunCapture(Path.Combine(EdrPaths.System32, "icacls.exe"), [dir, "/setintegritylevel", "(OI)(CI)low"], timeoutSeconds: 30);
        if (rc != 0) return false;
        try { SafeAcl.SetFolder(dir, SafeAcl.SandboxRules()); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
        return true;
    }

    private static Result Fail(string step) => new(false, -1, "", $"{step} failed (error {Marshal.GetLastPInvokeError()})");

    public static string CommandLine(string exe, IEnumerable<string> args)
    {
        var sb = new StringBuilder();
        Quote(sb, exe);
        foreach (var a in args) { sb.Append(' '); Quote(sb, a); }
        return sb.ToString();
    }

    private static void Quote(StringBuilder sb, string a)
    {
        if (a.Length > 0 && a.IndexOfAny([' ', '\t', '\n', '\v', '"']) < 0) { sb.Append(a); return; }
        sb.Append('"');
        for (var i = 0; i < a.Length; i++)
        {
            var slashes = 0;
            while (i < a.Length && a[i] == '\\') { slashes++; i++; }
            if (i == a.Length) { sb.Append('\\', slashes * 2); break; }
            if (a[i] == '"') sb.Append('\\', slashes * 2 + 1).Append('"');
            else sb.Append('\\', slashes).Append(a[i]);
        }
        sb.Append('"');
    }

    [StructLayout(LayoutKind.Sequential)] private struct SidAndAttributes { public nint Sid; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] private struct TokenMandatoryLabel { public SidAndAttributes Label; }
    [StructLayout(LayoutKind.Sequential)] private struct TokenDefaultDacl { public nint Dacl; }
    [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { public uint Length; public nint Descriptor; public int Inherit; }
    public const uint BelowNormalPriorityClass = 0x00004000;

    public static void Background(nint process)
    {
        var io = 1;
        NtSetInformationProcess(process, 33, &io, sizeof(int));
        var memory = 2u;
        SetProcessInformation(process, 0, &memory, sizeof(uint));
    }

    public static IDisposable BackgroundThread() => new BackgroundMode(SetThreadPriority(GetCurrentThread(), 0x00010000));

    private sealed class BackgroundMode(bool on) : IDisposable
    {
        private bool _on = on;

        public void Dispose()
        {
            if (!_on) return;
            _on = false;
            SetThreadPriority(GetCurrentThread(), 0x00020000);
        }
    }

    [LibraryImport("kernel32.dll")] private static partial nint GetCurrentThread();
    [LibraryImport("kernel32.dll")][return: MarshalAs(UnmanagedType.Bool)] private static partial bool SetThreadPriority(nint thread, int priority);
    [LibraryImport("ntdll.dll")] private static partial int NtSetInformationProcess(nint process, int infoClass, void* info, int length);
    [LibraryImport("kernel32.dll")][return: MarshalAs(UnmanagedType.Bool)] private static partial bool SetProcessInformation(nint process, int infoClass, void* info, uint length);

    [StructLayout(LayoutKind.Sequential)] private struct ProcessInformation { public nint Process, Thread; public uint ProcessId, ThreadId; }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public uint Cb;
        public nint Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public ushort ShowWindow, Reserved2Size;
        public nint Reserved2, StdInput, StdOutput, StdError;
    }

    [StructLayout(LayoutKind.Sequential)] private struct StartupInfoEx { public StartupInfo Info; public nint AttributeList; }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobBasicLimits
    {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobExtendedLimits
    {
        public JobBasicLimits Basic;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public nuint ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

    [LibraryImport("kernel32.dll")] private static partial nint GetCurrentProcess();
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool CloseHandle(nint h);
    [LibraryImport("kernel32.dll")] private static partial nint LocalFree(nint h);
    [LibraryImport("advapi32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool OpenProcessToken(nint process, uint access, out nint token);
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool ConvertStringSidToSidW(string sid, out nint psid);
    [LibraryImport("advapi32.dll")] private static partial uint GetLengthSid(nint sid);
    [LibraryImport("user32.dll", SetLastError = true)] private static partial nint GetProcessWindowStation();
    [LibraryImport("user32.dll", SetLastError = true)] private static partial nint GetThreadDesktop(uint thread);
    [LibraryImport("kernel32.dll")] private static partial uint GetCurrentThreadId();
    [LibraryImport("user32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool GetUserObjectSecurity(nint obj, ref uint info, byte* sd, uint length, out uint needed);
    [LibraryImport("user32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool SetUserObjectSecurity(nint obj, ref uint info, byte* sd);
    [LibraryImport("advapi32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateRestrictedToken(nint existing, uint flags, uint disableCount, SidAndAttributes* disable, uint deletePrivCount, nint deletePrivs, uint restrictCount, nint restrict, out nint newToken);
    [LibraryImport("advapi32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool SetTokenInformation(nint token, int cls, void* info, uint length);
    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)] private static partial nint CreateJobObjectW(nint attributes, string? name);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool SetInformationJobObject(nint job, int cls, void* info, uint length);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool AssignProcessToJobObject(nint job, nint process);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool TerminateJobObject(nint job, uint exit);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool TerminateProcess(nint process, uint exit);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool CreatePipe(out nint read, out nint write, SecurityAttributes* sa, uint size);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool SetHandleInformation(nint h, uint mask, uint flags);
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)][return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessAsUserW(nint token, string? app, char* cmdLine, nint procAttr, nint threadAttr, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint flags, nint env, string? cwd, StartupInfoEx* si, ProcessInformation* pi);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool InitializeProcThreadAttributeList(nint list, uint count, uint flags, ref nuint size);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool UpdateProcThreadAttribute(nint list, uint flags, nuint attribute, void* value, nuint size, nint previous, nint returnSize);
    [LibraryImport("kernel32.dll")] private static partial void DeleteProcThreadAttributeList(nint list);
    [LibraryImport("kernel32.dll", SetLastError = true)] private static partial uint ResumeThread(nint thread);
    [LibraryImport("kernel32.dll", SetLastError = true)] private static partial uint WaitForSingleObject(nint h, uint ms);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool GetExitCodeProcess(nint process, out uint exit);
}
