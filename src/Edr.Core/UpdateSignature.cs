using System.Security.Cryptography;
using System.Text;

namespace Edr.Core;

public static class UpdateSignature
{
    public const string Extension = ".sig";
    public const int MaxBytes = 4096;

    public static readonly string[] PublicKeys =
    [
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpBs6yxfem+g4N6DJwapT5rmxdugQ1IOtao9uCkAXnu0a/oW3AWBTuaFW5nhWF2Bf85HLFtxnwzah741TKK4s3Q==",
    ];

    public static bool Configured => PublicKeys.Length > 0;

    public static byte[] Message(string tag, string assetName, string sha256Hex) =>
        Encoding.UTF8.GetBytes($"FreeEDR-update-signature-v1\n{tag.Trim()}\n{Path.GetFileName(assetName.Trim())}\n{sha256Hex.Trim().ToUpperInvariant()}\n");

    public static string Sign(string privateKeyPem, string tag, string assetName, string sha256Hex)
    {
        using var k = ECDsa.Create();
        k.ImportFromPem(privateKeyPem);
        if (k.KeySize != 256) throw new CryptographicException("the update key must be ECDSA P-256");
        return Convert.ToBase64String(k.SignData(Message(tag, assetName, sha256Hex), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    public static bool Verify(string tag, string assetName, string sha256Hex, string? signature, IEnumerable<string>? keys = null)
    {
        if (string.IsNullOrWhiteSpace(signature) || signature.Length > MaxBytes) return false;
        byte[] sig;
        try { sig = Convert.FromBase64String(signature.Trim()); }
        catch (FormatException) { return false; }
        var msg = Message(tag, assetName, sha256Hex);
        foreach (var key in keys ?? PublicKeys)
        {
            try
            {
                using var k = ECDsa.Create();
                k.ImportSubjectPublicKeyInfo(Convert.FromBase64String(key), out _);
                if (k.KeySize == 256 && k.VerifyData(msg, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return true;
            }
            catch (Exception e) when (e is CryptographicException or FormatException) { }
        }
        return false;
    }

    public static (string PrivatePem, string PublicSpki) NewKey()
    {
        using var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (k.ExportPkcs8PrivateKeyPem(), Convert.ToBase64String(k.ExportSubjectPublicKeyInfo()));
    }
}
