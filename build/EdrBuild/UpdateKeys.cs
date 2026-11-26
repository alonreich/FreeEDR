using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Edr.Core;

namespace EdrBuild;

internal static class UpdateKeys
{
    public const string SecretVariable = "EDR_UPDATE_KEY";

    public static int Create(string root, string privateKeyFile)
    {
        var target = Path.GetFullPath(privateKeyFile);
        var repo = Path.GetFullPath(root).TrimEnd('\\') + "\\";
        if (target.StartsWith(repo, StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine($"ERROR: {target} is inside the repository; write the private key somewhere outside it (it must never be committed)");
            return 2;
        }
        if (File.Exists(target)) { Console.Error.WriteLine($"ERROR: {target} exists already; nothing was changed"); return 2; }
        var source = Path.Combine(root, "src", "Edr.Core", "UpdateSignature.cs");
        var text = File.ReadAllText(source);
        var anchor = new Regex(@"(public static readonly string\[\] PublicKeys =\s*\[\s*\n)");
        if (!anchor.IsMatch(text)) { Console.Error.WriteLine($"ERROR: the PublicKeys list was not found in {source}"); return 2; }
        var (pem, spki) = UpdateSignature.NewKey();
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        File.WriteAllText(target, pem);
        File.WriteAllText(source, anchor.Replace(text, m => m.Value + $"        \"{spki}\",\n", 1));
        Console.WriteLine($"Private key written to {target}.");
        Console.WriteLine($"1. Add it as the repository secret {SecretVariable} (GitHub > Settings > Secrets and variables > Actions), then delete the file.");
        Console.WriteLine($"2. Commit {Path.GetRelativePath(root, source)} (it now holds the public key) and release: from that release on, unsigned installs install only updates signed with this key.");
        return 0;
    }

    public static int SignFiles(string tag, string[] files)
    {
        var pem = Environment.GetEnvironmentVariable(SecretVariable);
        if (string.IsNullOrWhiteSpace(pem))
        {
            if (UpdateSignature.Configured)
            {
                Console.Error.WriteLine($"ERROR: {SecretVariable} is not set, but installed copies only accept updates signed with FreeEDR's update key");
                return 1;
            }
            Console.WriteLine($"WARN: no update key ({SecretVariable} not set and no public key in UpdateSignature.cs): no .sig files are written; unsigned installs will not install this update by themselves");
            return 0;
        }
        foreach (var f in files)
        {
            if (!File.Exists(f)) { Console.Error.WriteLine($"ERROR: {f} does not exist"); return 1; }
            var sha = Tools.Sha256Of(f);
            string sig;
            try { sig = UpdateSignature.Sign(pem, tag, Path.GetFileName(f), sha); }
            catch (Exception e) when (e is CryptographicException or ArgumentException) { Console.Error.WriteLine($"ERROR: {SecretVariable} is not a usable ECDSA P-256 private key ({e.GetType().Name})"); return 1; }
            if (UpdateSignature.Configured && !UpdateSignature.Verify(tag, Path.GetFileName(f), sha, sig))
            {
                Console.Error.WriteLine($"ERROR: {SecretVariable} does not belong to any public key in UpdateSignature.cs: installed copies would refuse this update");
                return 1;
            }
            File.WriteAllText(f + UpdateSignature.Extension, sig);
            Console.WriteLine($"Signed {Path.GetFileName(f)} for {tag} -> {Path.GetFileName(f)}{UpdateSignature.Extension}");
        }
        return 0;
    }
}
