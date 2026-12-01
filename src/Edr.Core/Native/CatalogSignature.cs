using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class CatalogSignature
{
    public static string? CatalogOf(string path)
    {
        foreach (var algorithm in new[] { "SHA256", null })
        {
            if (Find(path, algorithm) is { } cat) return cat;
        }
        return null;
    }

    public static bool Verify(string path, string catalog)
    {
        using var h = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        foreach (var algorithm in new[] { "SHA256", null })
        {
            var hash = Hash(h, algorithm);
            if (hash is null) continue;
            var tag = Convert.ToHexString(hash);
            var catPath = Marshal.StringToHGlobalUni(catalog);
            var member = Marshal.StringToHGlobalUni(path);
            var memberTag = Marshal.StringToHGlobalUni(tag);
            var info = Marshal.AllocHGlobal(Marshal.SizeOf<CatalogInfo>());
            fixed (byte* pHash = hash)
            {
                try
                {
                    Marshal.StructureToPtr(new CatalogInfo
                    {
                        cbStruct = (uint)Marshal.SizeOf<CatalogInfo>(), pcwszCatalogFilePath = catPath, pcwszMemberTag = memberTag,
                        pcwszMemberFilePath = member, hMemberFile = h.DangerousGetHandle(), pbCalculatedFileHash = (nint)pHash, cbCalculatedFileHash = (uint)hash.Length,
                    }, info, false);
                    var data = new WinTrustData
                    {
                        cbStruct = (uint)Marshal.SizeOf<WinTrustData>(), dwUIChoice = 2, fdwRevocationChecks = 0, dwUnionChoice = 2, pCatalog = info,
                        dwStateAction = 0, dwProvFlags = 0x1000,
                    };
                    var action = GenericVerifyV2;
                    if (WinVerifyTrust(-1, ref action, ref data) == 0) return true;
                }
                finally
                {
                    Marshal.FreeHGlobal(info);
                    Marshal.FreeHGlobal(memberTag);
                    Marshal.FreeHGlobal(member);
                    Marshal.FreeHGlobal(catPath);
                }
            }
        }
        return false;
    }

    private static string? Find(string path, string? algorithm)
    {
        if (!CryptCATAdminAcquireContext2(out var admin, 0, algorithm, 0, 0)) return null;
        try
        {
            using var h = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hash = Hash(h, algorithm, admin);
            if (hash is null) return null;
            fixed (byte* p = hash)
            {
                var cat = CryptCATAdminEnumCatalogFromHash(admin, p, (uint)hash.Length, 0, 0);
                if (cat == 0) return null;
                try
                {
                    var info = new CatalogFileInfo { cbStruct = (uint)sizeof(CatalogFileInfo) };
                    if (!CryptCATCatalogInfoFromContext(cat, ref info, 0)) return null;
                    return new string(info.wszCatalogFile);
                }
                finally { CryptCATAdminReleaseCatalogContext(admin, cat, 0); }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
        finally { CryptCATAdminReleaseContext(admin, 0); }
    }

    private static byte[]? Hash(SafeFileHandle h, string? algorithm, nint admin = 0)
    {
        var own = admin == 0;
        if (own && !CryptCATAdminAcquireContext2(out admin, 0, algorithm, 0, 0)) return null;
        try
        {
            uint size = 0;
            CryptCATAdminCalcHashFromFileHandle2(admin, h.DangerousGetHandle(), ref size, null, 0);
            if (size == 0 || size > 128) return null;
            var hash = new byte[size];
            fixed (byte* p = hash)
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, h.DangerousGetHandle(), ref size, p, 0)) return null;
            return hash;
        }
        finally { if (own) CryptCATAdminReleaseContext(admin, 0); }
    }

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct CatalogFileInfo
    {
        public uint cbStruct;
        public fixed char wszCatalogFile[260];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CatalogInfo
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public nint pcwszCatalogFilePath;
        public nint pcwszMemberTag;
        public nint pcwszMemberFilePath;
        public nint hMemberFile;
        public nint pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public nint pcCatalogContext;
        public nint hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pCatalog;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    [LibraryImport("wintrust.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminAcquireContext2(out nint admin, nint subsystem, string? hashAlgorithm, nint strongHashPolicy, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseContext(nint admin, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminCalcHashFromFileHandle2(nint admin, nint file, ref uint size, byte* hash, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    private static partial nint CryptCATAdminEnumCatalogFromHash(nint admin, byte* hash, uint size, uint flags, nint prevCatInfo);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATCatalogInfoFromContext(nint catInfo, ref CatalogFileInfo info, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseCatalogContext(nint admin, nint catInfo, uint flags);

    [LibraryImport("wintrust.dll")]
    private static partial int WinVerifyTrust(nint hwnd, ref Guid pgActionId, ref WinTrustData pWVTData);
}
