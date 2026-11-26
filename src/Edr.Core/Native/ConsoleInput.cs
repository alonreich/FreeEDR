using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class ConsoleInput
{
    public sealed record Result(bool Started, int Exit, string Output, string Error);

    public static Result Run(string exe, IEnumerable<string> args, string secret, string prompt = "password", int timeoutSeconds = 60, string? workDir = null)
    {
        nint inRead = 0, inWrite = 0, outRead = 0, outWrite = 0, hpc = 0, attrs = 0, job = 0;
        var pi = default(ProcessInformation);
        Task<string>? drain = null;
        var output = new StringBuilder();
        try
        {
            if (!CreatePipe(out inRead, out inWrite, 0, 0) || !CreatePipe(out outRead, out outWrite, 0, 0)) return Fail("CreatePipe");
            var hr = CreatePseudoConsole(new Coord { X = 120, Y = 40 }, inRead, outWrite, 0, out hpc);
            if (hr != 0) return new(false, -1, "", $"CreatePseudoConsole failed (0x{hr:X8})");
            CloseHandle(inRead); inRead = 0;
            CloseHandle(outWrite); outWrite = 0;

            job = CreateJobObjectW(0, null);
            if (job == 0) return Fail("CreateJobObject");
            var limits = new JobExtendedLimits();
            limits.Basic.LimitFlags = 0x2000;
            if (!SetInformationJobObject(job, 9, &limits, (uint)sizeof(JobExtendedLimits))) return Fail("SetInformationJobObject");

            nuint size = 0;
            InitializeProcThreadAttributeList(0, 1, 0, ref size);
            attrs = Marshal.AllocHGlobal((nint)size);
            if (!InitializeProcThreadAttributeList(attrs, 1, 0, ref size)) { Marshal.FreeHGlobal(attrs); attrs = 0; return Fail("InitializeProcThreadAttributeList"); }
            if (!UpdateProcThreadAttribute(attrs, 0, 0x00020016, (void*)hpc, (nuint)sizeof(nint), 0, 0)) return Fail("UpdateProcThreadAttribute");

            var si = new StartupInfoEx { Info = new StartupInfo { Cb = (uint)sizeof(StartupInfoEx), Flags = 0x100 }, AttributeList = attrs };
            var cmd = Sandbox.CommandLine(exe, args) + "\0";
            fixed (char* c = cmd)
            {
                if (!CreateProcessW(exe, c, 0, 0, false, 0x00080000 | 0x00000004, 0, workDir ?? Path.GetDirectoryName(exe), &si, &pi)) return Fail("CreateProcess");
            }
            if (!AssignProcessToJobObject(job, pi.Process)) return Fail("AssignProcessToJobObject");

            var reader = new FileStream(new SafeFileHandle(outRead, ownsHandle: true), FileAccess.Read, 4096);
            outRead = 0;
            drain = Task.Run(() =>
            {
                var buf = new byte[4096];
                int n;
                try { while ((n = reader.Read(buf, 0, buf.Length)) > 0) lock (output) output.Append(Encoding.UTF8.GetString(buf, 0, n)); }
                catch (IOException) { }
                finally { reader.Dispose(); }
                lock (output) return output.ToString();
            });
            ResumeThread(pi.Thread);

            var typed = 0;
            var line = Encoding.UTF8.GetBytes(secret + "\r");
            var deadline = DateTime.UtcNow.AddSeconds(timeoutSeconds);
            while (WaitForSingleObject(pi.Process, 100) != 0)
            {
                if (DateTime.UtcNow >= deadline)
                {
                    CloseHandle(job); job = 0;
                    return new(true, -1, Clean(Snapshot(output)).Replace(secret, "(hidden)", StringComparison.Ordinal), "timeout");
                }
                var asked = Prompts(Clean(Snapshot(output)), prompt);
                if (asked > typed)
                {
                    fixed (byte* b = line)
                        if (!WriteFile(inWrite, b, (uint)line.Length, out _, 0)) break;
                    typed = asked;
                }
            }
            GetExitCodeProcess(pi.Process, out var exit);
            ClosePseudoConsole(hpc); hpc = 0;
            var text = drain.Wait(5000) ? drain.Result : Snapshot(output);
            return new(true, (int)exit, Clean(text).Replace(secret, "(hidden)", StringComparison.Ordinal), typed == 0 ? "the program did not ask for the password" : "");
        }
        finally
        {
            if (hpc != 0) ClosePseudoConsole(hpc);
            if (pi.Thread != 0) CloseHandle(pi.Thread);
            if (pi.Process != 0) CloseHandle(pi.Process);
            foreach (var h in new[] { inRead, inWrite, outRead, outWrite }) if (h != 0) CloseHandle(h);
            if (attrs != 0) { DeleteProcThreadAttributeList(attrs); Marshal.FreeHGlobal(attrs); }
            if (job != 0) CloseHandle(job);
        }
    }

    private static string Snapshot(StringBuilder sb) { lock (sb) return sb.ToString(); }

    internal static int Prompts(string output, string prompt)
    {
        var n = 0;
        for (var i = output.IndexOf(prompt, StringComparison.OrdinalIgnoreCase); i >= 0; i = output.IndexOf(prompt, i + prompt.Length, StringComparison.OrdinalIgnoreCase)) n++;
        return n;
    }

    internal static string Clean(string s) => System.Text.RegularExpressions.Regex.Replace(s, @"\x1B(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1B]*(\x07|\x1B\\)|[@-Z\\-_])", "").Trim();

    private static Result Fail(string step) => new(false, -1, "", $"{step} failed (error {Marshal.GetLastPInvokeError()})");

    [StructLayout(LayoutKind.Sequential)] private struct Coord { public short X, Y; }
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

    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool CreatePipe(out nint read, out nint write, nint sa, uint size);
    [LibraryImport("kernel32.dll")] private static partial int CreatePseudoConsole(Coord size, nint input, nint output, uint flags, out nint hpc);
    [LibraryImport("kernel32.dll")] private static partial void ClosePseudoConsole(nint hpc);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool CloseHandle(nint h);
    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)] private static partial nint CreateJobObjectW(nint attributes, string? name);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool SetInformationJobObject(nint job, int cls, void* info, uint length);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool AssignProcessToJobObject(nint job, nint process);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool InitializeProcThreadAttributeList(nint list, uint count, uint flags, ref nuint size);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool UpdateProcThreadAttribute(nint list, uint flags, nuint attribute, void* value, nuint size, nint previous, nint returnSize);
    [LibraryImport("kernel32.dll")] private static partial void DeleteProcThreadAttributeList(nint list);
    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)][return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessW(string? app, char* cmdLine, nint procAttr, nint threadAttr, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint flags, nint env, string? cwd, StartupInfoEx* si, ProcessInformation* pi);
    [LibraryImport("kernel32.dll", SetLastError = true)] private static partial uint ResumeThread(nint thread);
    [LibraryImport("kernel32.dll", SetLastError = true)] private static partial uint WaitForSingleObject(nint h, uint ms);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool GetExitCodeProcess(nint process, out uint exit);
    [LibraryImport("kernel32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)] private static partial bool WriteFile(nint file, byte* buffer, uint count, out uint written, nint overlapped);
}
