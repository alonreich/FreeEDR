using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static partial class UpdateStage
{
    public const string Action = "install-update";
    public const string StageFolder = "update-stage";

    public static bool IsValid(JsonObject op) =>
        op.All(kv => kv.Key is "action" or "file" or "tag" or "asset" or "sha256" or "user") &&
        (Ps.Eq(op.Str("asset"), AppRelease.SetupAsset) || Ps.Eq(op.Str("asset"), AppRelease.UpdateAsset)) &&
        TagRx().IsMatch(op.Str("tag")) && Sha256Rx().IsMatch(op.Str("sha256")) &&
        op.Str("file").Length is > 0 and < 400 && Path.IsPathRooted(op.Str("file")) && NameRx().IsMatch(Path.GetFileName(op.Str("file")));

    public static string SourceProblem(EdrPaths paths, string file)
    {
        string full;
        try { full = Path.GetFullPath(file); }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { return "not a valid path"; }
        if (!NameRx().IsMatch(Path.GetFileName(full))) return "not a FreeEDR installer name";
        var update = Path.GetDirectoryName(full);
        var account = update is null ? null : Path.GetDirectoryName(update);
        if (update is null || account is null || !Ps.Eq(Path.GetFileName(update), "update") || !SidRx().IsMatch(Path.GetFileName(account)) ||
            !Ps.Eq(Path.GetDirectoryName(account), Path.TrimEndingDirectorySeparator(Path.GetFullPath(paths.UserDir))))
            return "not in a dashboard's update folder";
        return "";
    }

    public sealed record Staged(bool Ok, string Message, string Folder = "", string File = "");

    public static Staged Stage(EdrPaths paths, JsonObject cmd, Func<string, string?>? signerOf = null, string[]? keys = null)
    {
        if (!IsValid(cmd)) return new(false, "the request is not valid");
        var source = cmd.Str("file");
        if (SourceProblem(paths, source) is { Length: > 0 } where) return new(false, $"the installer is {where}");
        var tag = cmd.Str("tag");
        var installed = File.Exists(paths.VersionFile) ? File.ReadAllText(paths.VersionFile).Trim() : "";
        if (AppVersion.Parse(tag) is not { } incoming) return new(false, "the version is not valid");
        if (AppVersion.Parse(installed) is { } have && incoming <= have)
            return new(false, $"FreeEDR {incoming} is not newer than the installed {have}: an older or the same version is never installed this way");
        var root = Path.Combine(paths.DataDir, StageFolder);
        Native.AdminOnly.Directory(root);
        var folder = Path.Combine(root, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        var staged = Path.Combine(folder, Path.GetFileName(source));
        try
        {
            string sha;
            using (var output = new FileStream(staged, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                var why = Native.DropFile.CopyOut(source, AppRelease.MaxSetupBytes, output);
                if (why.Length > 0) return Fail(folder, $"the downloaded installer could not be copied safely: {why}");
                output.Position = 0;
                sha = Convert.ToHexString(SHA256.HashData(output));
            }
            if (!Ps.Eq(sha, cmd.Str("sha256"))) return Fail(folder, "the installer does not match the SHA256 fingerprint GitHub publishes for this release");
            string? sig = null;
            var sigSource = AppRelease.SignaturePath(source);
            if (File.Exists(sigSource))
            {
                using var ms = new MemoryStream();
                if (Native.DropFile.CopyOut(sigSource, UpdateSignature.MaxBytes, ms).Length == 0) sig = Encoding.UTF8.GetString(ms.ToArray());
            }
            var installedSigner = (signerOf ?? (f => new Native.AuthenticodeSigners().SubjectOf(f)))(paths.EnginePath);
            var stagedSigner = (signerOf ?? (f => new Native.AuthenticodeSigners(checkRevocation: true).SubjectOf(f)))(staged);
            var updateKeys = keys ?? UpdateSignature.PublicKeys;
            var updateSigned = UpdateSignature.Verify(tag, cmd.Str("asset"), sha, sig, updateKeys);
            var (ok, msg) = AppRelease.SignerVerdict(installedSigner, stagedSigner, updateSigned: updateSigned, keysConfigured: updateKeys.Length > 0);
            return ok ? new(true, msg, folder, staged) : Fail(folder, msg);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return Fail(folder, $"the installer could not be staged: {e.Message}");
        }
    }

    public static void Remove(string folder)
    {
        try { if (folder.Length > 0 && Directory.Exists(folder)) Directory.Delete(folder, true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    public static void RemoveLeftovers(EdrPaths paths)
    {
        var root = Path.Combine(paths.DataDir, StageFolder);
        if (!Directory.Exists(root)) return;
        foreach (var d in Directory.GetDirectories(root)) Remove(d);
    }

    private static Staged Fail(string folder, string why)
    {
        Remove(folder);
        return new(false, why);
    }

    [GeneratedRegex(@"^FreeEDR-(Setup|Update)-\d{1,4}(\.\d{1,5}){1,3}\.exe$", RegexOptions.IgnoreCase)] private static partial Regex NameRx();
    [GeneratedRegex(@"^v?\d{4}\.\d{1,2}\.\d{1,2}(\.\d{1,5})?$")] private static partial Regex TagRx();
    [GeneratedRegex(@"^[0-9a-fA-F]{64}$")] private static partial Regex Sha256Rx();
    [GeneratedRegex(@"^S-1-5-21(-\d+){3,4}$")] private static partial Regex SidRx();
}
