using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static unsafe partial class Dpapi
{
    private const int LocalMachine = 0x4, UiForbidden = 0x1;
    private static readonly byte[] Entropy = "FreeEDR.ioc-feed.v1"u8.ToArray();

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int Size; public byte* Data; }

    [LibraryImport("crypt32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(Blob* input, char* description, Blob* entropy, nint reserved, nint prompt, int flags, Blob* output);

    [LibraryImport("crypt32.dll", SetLastError = true)][return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(Blob* input, char** description, Blob* entropy, nint reserved, nint prompt, int flags, Blob* output);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint mem);

    public static byte[] Protect(string text, bool machineScope = true) => Run(Encoding.UTF8.GetBytes(text), protect: true, machineScope);

    public const int FlagsOffset = 40;

    public static bool IsMachineScope(byte[] blob) =>
        blob.Length >= FlagsOffset + 4 && (BitConverter.ToInt32(blob, FlagsOffset) & LocalMachine) != 0;

    public static string Unprotect(byte[] blob) => Encoding.UTF8.GetString(Run(blob, protect: false));

    private static byte[] Run(byte[] data, bool protect, bool machineScope = true)
    {
        fixed (byte* d = data)
        fixed (byte* e = Entropy)
        {
            var input = new Blob { Size = data.Length, Data = d };
            var entropy = new Blob { Size = Entropy.Length, Data = e };
            var output = default(Blob);
            var ok = protect
                ? CryptProtectData(&input, null, &entropy, 0, 0, (machineScope ? LocalMachine : 0) | UiForbidden, &output)
                : CryptUnprotectData(&input, null, &entropy, 0, 0, UiForbidden, &output);
            if (!ok) throw new System.Security.Cryptography.CryptographicException($"DPAPI {(protect ? "protect" : "unprotect")} failed (error {Marshal.GetLastPInvokeError()})");
            try { return new ReadOnlySpan<byte>(output.Data, output.Size).ToArray(); }
            finally { LocalFree((nint)output.Data); }
        }
    }
}
