using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class AuditPolicy
{
    public static readonly Guid Logon = new("0cce9215-69ae-11d9-bed3-505054503030");
    public const uint Success = 1, Failure = 2;

    public static uint? Query(Guid subcategory)
    {
        EnableSecurityPrivilege();
        var g = subcategory;
        if (!AuditQuerySystemPolicy(&g, 1, out var info) || info == 0) return null;
        try { return ((PolicyInformation*)info)->AuditingInformation; }
        finally { AuditFree(info); }
    }

    public static bool? LogonFailuresAudited() => Query(Logon) is { } v ? (v & Failure) != 0 : null;

    private static void EnableSecurityPrivilege()
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out var token)) return;
        try
        {
            if (!LookupPrivilegeValueW(null, "SeSecurityPrivilege", out var luid)) return;
            var tp = new TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
            AdjustTokenPrivileges(token, false, &tp, 0, 0, 0);
        }
        finally { Win32.CloseHandle(token); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct PolicyInformation { public Guid AuditSubCategoryGuid; public uint AuditingInformation; public Guid AuditCategoryGuid; }

    [StructLayout(LayoutKind.Sequential, Pack = 4)] private struct TokenPrivileges { public uint Count; public long Luid; public uint Attributes; }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AuditQuerySystemPolicy(Guid* subcategories, uint count, out nint policy);

    [LibraryImport("advapi32.dll")]
    private static partial void AuditFree(nint buffer);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(nint process, uint access, out nint token);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool LookupPrivilegeValueW(string? system, string name, out long luid);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AdjustTokenPrivileges(nint token, [MarshalAs(UnmanagedType.Bool)] bool disableAll, TokenPrivileges* state, uint length, nint previous, nint returned);
}
