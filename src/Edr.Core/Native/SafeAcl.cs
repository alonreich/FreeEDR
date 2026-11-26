using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class SafeAcl
{
    private static readonly SecurityIdentifier Sys = new(EdrPaths.SystemSid);
    private static readonly SecurityIdentifier Adm = new(EdrPaths.AdminsSid);
    private static readonly SecurityIdentifier Users = new(EdrPaths.UsersSid);
    private const InheritanceFlags All = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

    public static DirectorySecurity UserRootRules()
    {
        var s = Protected();
        s.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.ReadAndExecute, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    public const FileSystemRights NoExecuteRead = FileSystemRights.Read | FileSystemRights.Synchronize;

    public const FileSystemRights NoExecuteModify = (FileSystemRights.Modify | FileSystemRights.Synchronize) & ~FileSystemRights.ExecuteFile;

    public static DirectorySecurity InboxRules()
    {
        var s = Protected();
        s.AddAccessRule(new FileSystemAccessRule(Users, NoExecuteRead, All, PropagationFlags.None, AccessControlType.Allow));
        s.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.Write | FileSystemRights.Delete, All, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    public static DirectorySecurity UserStateRules(string sid)
    {
        var s = Protected();
        s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), NoExecuteModify, All, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    public static DirectorySecurity ViewsRootRules()
    {
        var s = Protected();
        s.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.Traverse | FileSystemRights.ReadAttributes | FileSystemRights.Synchronize, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    public static DirectorySecurity ViewRules(string sid)
    {
        var s = Protected();
        s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.ReadAndExecute, All, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    public static readonly SecurityIdentifier SandboxSid = new(WellKnownSidType.RestrictedCodeSid, null);

    public static DirectorySecurity SandboxRules()
    {
        var s = Protected();
        s.AddAccessRule(new FileSystemAccessRule(SandboxSid, FileSystemRights.Modify, All, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    private static DirectorySecurity Protected()
    {
        var s = new DirectorySecurity();
        s.SetAccessRuleProtection(true, false);
        s.SetOwner(Adm);
        s.AddAccessRule(new FileSystemAccessRule(Sys, FileSystemRights.FullControl, All, PropagationFlags.None, AccessControlType.Allow));
        s.AddAccessRule(new FileSystemAccessRule(Adm, FileSystemRights.FullControl, All, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    public static void SetFolder(string dir, DirectorySecurity rules)
    {
        using var h = Open(dir, false, out var canSetOwner) ?? throw new IOException($"{dir}: cannot be opened (error {Marshal.GetLastPInvokeError()})");
        if (!GetFileInformationByHandle(h, out var fi)) throw new IOException($"{dir}: cannot be queried (error {Marshal.GetLastPInvokeError()})");
        if ((fi.FileAttributes & ReparsePoint) != 0) throw new IOException($"{dir} is a link (junction or symbolic link); its permissions were not changed");
        if ((fi.FileAttributes & DirectoryAttr) == 0) throw new IOException($"{dir} is not a folder");
        var sd = rules.GetSecurityDescriptorBinaryForm();
        fixed (byte* p = sd)
        {
            if (canSetOwner && SetKernelObjectSecurity(h, OwnerInfo | DaclInfo, p)) return;
            if (SetKernelObjectSecurity(h, DaclInfo, p)) return;
        }
        throw new IOException($"{dir}: permissions not set (error {Marshal.GetLastPInvokeError()})");
    }

    public readonly record struct TreeResult(int Reset, int Links, List<string> Problems);

    public static TreeResult ResetTree(string root, IReadOnlyCollection<string> skip)
    {
        var problems = new List<string>();
        int reset = 0, links = 0;
        var skipSet = new HashSet<string>(skip.Select(Full), StringComparer.OrdinalIgnoreCase);
        var acl = stackalloc byte[16];
        if (!InitializeAcl(acl, 16, 2)) throw new IOException($"InitializeAcl failed (error {Marshal.GetLastPInvokeError()})");
        var admBytes = new byte[Adm.BinaryLength];
        Adm.GetBinaryForm(admBytes, 0);
        var pending = new Stack<string>();
        pending.Push(Full(root));
        fixed (byte* owner = admBytes)
        {
            while (pending.Count > 0)
            {
                var dir = pending.Pop();
                IEnumerable<string> children;
                try { children = Directory.EnumerateFileSystemEntries(dir).ToList(); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { problems.Add($"{dir}: {e.Message}"); continue; }
                foreach (var child in children)
                {
                    if (skipSet.Contains(Full(child))) continue;
                    using var h = Open(child, false, out var canSetOwner);
                    if (h is null) { problems.Add($"{child}: cannot be opened (error {Marshal.GetLastPInvokeError()})"); continue; }
                    if (!GetFileInformationByHandle(h, out var fi)) { problems.Add($"{child}: cannot be queried"); continue; }
                    var isDir = (fi.FileAttributes & DirectoryAttr) != 0;
                    if ((fi.FileAttributes & ReparsePoint) != 0 || (!isDir && fi.NumberOfLinks > 1)) { links++; problems.Add($"{child}: a link, left unchanged and not followed"); continue; }
                    var rc = canSetOwner ? SetSecurityInfo(h, 1, OwnerInfo | DaclInfo | UnprotectedDacl, owner, null, acl, null) : -1;
                    if (rc != 0) rc = SetSecurityInfo(h, 1, DaclInfo | UnprotectedDacl, null, null, acl, null);
                    if (rc == 0) reset++; else problems.Add($"{child}: permissions not reset (error {rc})");
                    if (isDir) pending.Push(child);
                }
            }
        }
        return new TreeResult(reset, links, problems);
    }

    public static bool IsLinkOrHardLink(string path)
    {
        using var h = Open(path, readOnly: true);
        if (h is null || !GetFileInformationByHandle(h, out var fi)) return false;
        return (fi.FileAttributes & ReparsePoint) != 0 || ((fi.FileAttributes & DirectoryAttr) == 0 && fi.NumberOfLinks > 1);
    }

    private static string Full(string p) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p));

    private const uint OwnerInfo = 0x1, DaclInfo = 0x4, UnprotectedDacl = 0x20000000;
    private const uint ReparsePoint = 0x400, DirectoryAttr = 0x10;

    private static SafeFileHandle? Open(string path, bool readOnly = false) => Open(path, readOnly, out _);

    private static SafeFileHandle? Open(string path, bool readOnly, out bool canSetOwner)
    {
        const uint readControl = 0x00020000, writeDac = 0x00040000, writeOwner = 0x00080000, readAttributes = 0x80;
        canSetOwner = false;
        if (readOnly) return TryOpen(path, readAttributes);
        if (TryOpen(path, readControl | writeDac | writeOwner | readAttributes) is { } h)
        {
            canSetOwner = true;
            return h;
        }
        return TryOpen(path, readControl | writeDac | readAttributes);
    }

    private static SafeFileHandle? TryOpen(string path, uint access)
    {
        var h = CreateFileW(path, access, 0x7, 0, 3, 0x02000000 | 0x00200000, 0);
        if (!h.IsInvalid) return h;
        h.Dispose();
        return null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public uint CreationLow, CreationHigh, AccessLow, AccessHigh;
        public uint LastWriteLow, LastWriteHigh;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(SafeFileHandle h, out ByHandleFileInformation info);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetKernelObjectSecurity(SafeFileHandle h, uint info, byte* descriptor);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InitializeAcl(byte* acl, int length, int revision);

    [LibraryImport("advapi32.dll")]
    private static partial int SetSecurityInfo(SafeFileHandle h, int type, uint info, byte* owner, byte* group, byte* dacl, byte* sacl);
}
