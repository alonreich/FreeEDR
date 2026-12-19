using System.Text;

namespace EdrBuild;

internal static class Gates
{
    public static readonly string[] DataFiles =
    [
        @"config\sysmonconfig.template.xml", @"rules\custom_edr.yar", @"rules\ransomware.yar",
        "README.md", @"docs\user\USER_GUIDE.md", @"docs\install\INSTALLATION.md", @"docs\install\UNINSTALL.md",
        @"docs\CHANGELOG.md",
    ];

    public static readonly (string Project, string BinSub, string Exe)[] Programs =
    [
        ("Edr.Engine", "", "FreeEDR-Engine.exe"),
        ("Edr.Control", "", "FreeEDR-Control.exe"),
        ("Edr.Setup", "", "FreeEDR-Installer.exe"),
        ("Edr.Tray", "tray", "FreeEDR-Tray.exe"),
    ];

    public static bool ProjectFiles(string root, BuildLog log)
    {
        var missing = DataFiles.Where(f => !File.Exists(Path.Combine(root, f))).ToList();
        foreach (var f in missing) log.Error($"project file missing: {f}");
        foreach (var (p, _, _) in Programs)
            if (!File.Exists(Path.Combine(root, "src", p, p + ".csproj"))) { log.Error($"project missing: src\\{p}\\{p}.csproj"); missing.Add(p); }
        if (missing.Count > 0) return false;
        log.Success($"[Files] {DataFiles.Length} data files and {Programs.Length} programs");
        return true;
    }

    public static bool Encodings(string root, BuildLog log)
    {
        var ok = true;
        foreach (var f in DataFiles)
        {
            var bytes = File.ReadAllBytes(Path.Combine(root, f));
            var bom = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF;
            if (f.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) && (bom || bytes.Any(b => b > 0x7F))) { log.Error($"{f}: must be ASCII without BOM"); ok = false; }
            if (f.EndsWith(".md", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
            {
                try { _ = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes); }
                catch (DecoderFallbackException) { log.Error($"{f}: not valid UTF-8"); ok = false; }
            }
        }
        if (ok) log.Success("[Encoding] .yar ASCII without BOM, docs and config valid UTF-8");
        return ok;
    }

    public static bool PrivacyScan(string root, BuildLog log)
    {
        if (!Directory.Exists(Path.Combine(root, ".git"))) { log.Info("[Privacy] not a git checkout: skipped"); return true; }
        if (Cli.Run("git", ["config", "core.hooksPath", ".githooks"], log, root, quiet: true) != 0) log.Warn("[Privacy] could not switch on the git hooks in .githooks");
        var rc = Cli.Run(Cli.WindowsPowerShell, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", Path.Combine(root, "developer_tools", "Privacy-Scan.ps1"), "-Repo", root], log, root);
        if (rc != 0) { log.Error("[Privacy] personal or real-PC data in the repository (see above; AGENTS.md): remove it, never commit it"); return false; }
        log.Success("[Privacy] no personal data in the repository; commit and push hooks are on");
        return true;
    }

    public static bool DotnetTests(string root, BuildLog log)
    {
        var rc = Cli.Run("dotnet", ["test", "--project", Path.Combine(root, "src", "Edr.Core.Tests"), "-c", "Release"], log, Path.Combine(root, "src"));
        if (rc != 0) { log.Error($"C# tests failed (exit {rc})"); return false; }
        log.Success("[Tests] C# tests passed");
        return true;
    }

    public static bool Publish(string root, string outDir, string version, string informational, BuildLog log)
    {
        Cli.EnsureVswhereOnPath();
        foreach (var (project, _, exe) in Programs)
        {
            var dir = Path.Combine(outDir, project);
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
            var rc = Cli.Run("dotnet", ["publish", Path.Combine(root, "src", project), "-c", "Release", "-o", dir, $"-p:Version={version}", $"-p:FileVersion={version}", $"-p:InformationalVersion={informational}", "-p:IncludeSourceRevisionInInformationalVersion=false"],
                             log, Path.Combine(root, "src"), quiet: true);
            var path = Path.Combine(dir, exe);
            if (rc != 0 || !File.Exists(path)) { log.Error($"NativeAOT publish of {project} failed (exit {rc})"); return false; }
            log.Success($"[NativeAOT] {exe}  {new FileInfo(path).Length / 1024.0 / 1024.0:0.0} MB");
        }
        return true;
    }

    public static bool ExternalSigning => Environment.GetEnvironmentVariable("EDR_SIGN_EXTERNAL") == "1";

    public static bool ExportForSigning(string from, string pattern, string to, BuildLog log)
    {
        if (Directory.Exists(to)) Directory.Delete(to, true);
        var files = Directory.GetFiles(from, pattern, SearchOption.AllDirectories);
        if (files.Length == 0) { log.Error($"[Signing] nothing to sign in {from} ({pattern})"); return false; }
        foreach (var f in files)
        {
            var dest = Path.Combine(to, Path.GetRelativePath(from, f));
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            File.Copy(f, dest, true);
        }
        log.Success($"[Signing] {files.Length} file(s) ready for external signing in {to}");
        return true;
    }

    public static bool ImportSigned(string from, string to, string pattern, BuildLog log)
    {
        if (!Directory.Exists(from)) { log.Error($"[Signing] the signed files are missing: {from}"); return false; }
        var expect = Environment.GetEnvironmentVariable("EDR_SIGN_EXPECT")?.Trim() ?? "";
        var wanted = Directory.GetFiles(to, pattern, SearchOption.AllDirectories).Select(f => Path.GetRelativePath(to, f)).ToList();
        var signers = new Edr.Core.Native.AuthenticodeSigners();
        foreach (var rel in wanted)
        {
            var src = Path.Combine(from, rel);
            if (!File.Exists(src)) src = Directory.GetFiles(from, Path.GetFileName(rel), SearchOption.AllDirectories).FirstOrDefault() ?? "";
            if (src.Length == 0) { log.Error($"[Signing] no signed copy of {rel} in {from}"); return false; }
            var signer = signers.SignerOf(Path.GetFullPath(src));
            if (signer is null) { log.Error($"[Signing] {rel}: the returned file has no valid Authenticode signature"); return false; }
            if (expect.Length > 0 && !string.Equals(signer, expect, StringComparison.OrdinalIgnoreCase)) { log.Error($"[Signing] {rel} is signed by '{signer}', expected '{expect}'"); return false; }
            File.Copy(src, Path.Combine(to, rel), true);
        }
        log.Success($"[Signing] {wanted.Count} signed file(s) checked and taken back{(expect.Length > 0 ? $" (signer {expect})" : "")}");
        return true;
    }

    public static bool Sign(IEnumerable<string> files, bool required, BuildLog log)
    {
        if (ExternalSigning)
        {
            log.Info("[Signing] external signing (SignPath): these files are signed between the build stages");
            return true;
        }
        var thumb = Environment.GetEnvironmentVariable("EDR_SIGN_THUMBPRINT");
        var dlib = Environment.GetEnvironmentVariable("EDR_SIGN_DLIB");
        var meta = Environment.GetEnvironmentVariable("EDR_SIGN_METADATA");
        var list = files.Where(File.Exists).ToList();
        if (string.IsNullOrWhiteSpace(thumb) && (string.IsNullOrWhiteSpace(dlib) || string.IsNullOrWhiteSpace(meta)))
        {
            if (required)
            {
                log.Error("[Signing] a release build must be signed: set EDR_SIGN_THUMBPRINT, or EDR_SIGN_DLIB + EDR_SIGN_METADATA (EDR_ALLOW_UNSIGNED=1 allows an unsigned release). See docs\\agents\\AGENT_WORKFLOW.md §3.");
                return false;
            }
            log.Warn($"[Signing] not configured: {list.Count} file(s) left unsigned (SmartScreen may warn). See docs\\agents\\AGENT_WORKFLOW.md §3 (code signing).");
            return true;
        }
        var signtool = Cli.FindSigntool();
        if (signtool is null) { log.Error("[Signing] configured, but signtool.exe (Windows SDK) was not found. Set EDR_SIGNTOOL."); return false; }
        var args = new List<string> { "sign", "/fd", "SHA256", "/tr", Environment.GetEnvironmentVariable("EDR_SIGN_TIMESTAMP") ?? "http://timestamp.acs.microsoft.com", "/td", "SHA256" };
        if (!string.IsNullOrWhiteSpace(thumb)) args.AddRange(["/sha1", thumb.Trim()]);
        else args.AddRange(["/dlib", dlib!, "/dmdf", meta!]);
        args.AddRange(list);
        var rc = Cli.Run(signtool, args, log, quiet: true);
        if (rc != 0) { log.Error($"[Signing] signtool failed (exit {rc})"); return false; }
        log.Success($"[Signing] {list.Count} file(s) signed");
        return true;
    }

    public static bool SecretScan(IEnumerable<string> files, string root, BuildLog log)
    {
        var bad = new List<string>();
        var n = 0;
        foreach (var f in files.Where(File.Exists))
        {
            n++;
            foreach (var h in Edr.Core.SecretScan.InFile(f).DistinctBy(h => h.Kind)) bad.Add($"{Path.GetRelativePath(root, f)}: {h.Kind} at offset 0x{h.Offset:X}");
        }
        if (bad.Count > 0)
        {
            log.Error($"[Secrets] credential-shaped data found in what would ship (value not shown; remove it and rotate it): {string.Join("; ", bad)}");
            return false;
        }
        log.Success($"[Secrets] {n} shipped files carry no token, API key or private key");
        return true;
    }

    public static string Vault(string root) =>
        Environment.GetEnvironmentVariable("FREEEDR_SENSITIVE_DIR") is { Length: > 0 } v ? v : Path.GetFullPath(Path.Combine(root, "..", "Projects_Sensitive_Data", "FreeEDR"));

    public static IEnumerable<string> LooseUpdateKeys(string? vault = null)
    {
        var dir = Path.Combine(vault ?? Vault(Directory.GetCurrentDirectory()), "keys");
        if (!Directory.Exists(dir)) yield break;
        foreach (var f in Directory.EnumerateFiles(dir, "*.pem"))
        {
            string head;
            try { head = File.ReadLines(f).FirstOrDefault() ?? ""; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            if (head.Contains("PRIVATE KEY", StringComparison.Ordinal) && !head.Contains("ENCRYPTED", StringComparison.Ordinal)) yield return f;
        }
    }

    public static void UpdateKeyOnDisk(BuildLog log)
    {
        foreach (var f in LooseUpdateKeys())
            log.Warn($"[Secrets] an unencrypted update-signing private key is on this PC ({f}): any program running as you can read it and sign a fake FreeEDR update. Store it as the GitHub secret EDR_UPDATE_KEY, keep an encrypted offline copy, then delete the file (docs\\agents\\AGENT_WORKFLOW.md §3).");
    }

    public static bool LiveSelfTest(string trayExe, BuildLog log)
    {
        var installed = Path.Combine(Environment.GetEnvironmentVariable("ProgramW6432") ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "FreeEDR");
        if (!File.Exists(Path.Combine(installed, "data", "status.json"))) { log.Info($"[Self-test] skipped: FreeEDR is not installed on this PC ({installed})"); return true; }
        var rc = Cli.Run(trayExe, ["--selftest"], log, quiet: true);
        if (rc != 0) { log.Error($"the tray could not build its model from this PC's live data (exit {rc})"); return false; }
        log.Success("[Self-test] the tray builds its model from this PC's live data");
        return true;
    }
}
