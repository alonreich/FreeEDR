using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public sealed partial class AuthenticodeSigners(bool checkRevocation = false) : ISignerLookup
{
    private static readonly string[] MicrosoftNames = ["Microsoft Corporation", "Microsoft Windows Publisher", "Microsoft Windows"];

    public static bool IsMicrosoftSubject(string? subject)
    {
        var n = AppRelease.NormalizeSubject(subject);
        return MicrosoftNames.Any(cn => string.Equals(n, $"C=US, CN={cn}, L=Redmond, O=Microsoft Corporation, S=Washington", StringComparison.OrdinalIgnoreCase));
    }

    public string? SignerOf(string path)
    {
        if (!LocalPath.IsLocal(path) || !File.Exists(path)) return null;
        try
        {
            if (!IsTrusted(path)) return CatalogSignerOf(path);
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var name = cert.GetNameInfo(X509NameType.SimpleName, false);
            return string.IsNullOrEmpty(name) ? null : name;
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public string? SubjectOf(string path)
    {
        if (!LocalPath.IsLocal(path) || !File.Exists(path)) return null;
        try
        {
            if (!IsTrusted(path)) return null;
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var subject = AppRelease.NormalizeSubject(cert.SubjectName.Decode(X500DistinguishedNameFlags.UseNewLines | X500DistinguishedNameFlags.DoNotUsePlusSign));
            return subject.Length == 0 ? null : subject;
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public string? CatalogSignerOf(string path)
    {
        try
        {
            if (CatalogSignature.CatalogOf(path) is not { } cat || !File.Exists(cat) || !CatalogSignature.Verify(path, cat)) return null;
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(cat));
#pragma warning restore SYSLIB0057
            var name = cert.GetNameInfo(X509NameType.SimpleName, false);
            return string.IsNullOrEmpty(name) ? null : name;
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or IOException or UnauthorizedAccessException) { return null; }
    }

    private bool IsTrusted(string path)
    {
        var file = Marshal.StringToHGlobalUni(path);
        var fileInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(new WinTrustFileInfo { cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(), pcwszFilePath = file }, fileInfo, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2,
                fdwRevocationChecks = checkRevocation ? 1u : 0u,
                dwUnionChoice = 1,
                pFile = fileInfo,
                dwStateAction = 0,
                dwProvFlags = checkRevocation ? 0x80u : 0x1000u,
            };
            var action = GenericVerifyV2;
            return WinVerifyTrust(-1, ref action, ref data) == 0;
        }
        finally
        {
            Marshal.FreeHGlobal(fileInfo);
            Marshal.FreeHGlobal(file);
        }
    }

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [LibraryImport("wintrust.dll")]
    private static partial int WinVerifyTrust(nint hwnd, ref Guid pgActionId, ref WinTrustData pWVTData);

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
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
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }
}
