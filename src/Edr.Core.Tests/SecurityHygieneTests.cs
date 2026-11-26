using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Edr.Core.Native;
using Xunit;

namespace Edr.Core.Tests;

public class SecurityHygieneTests
{
    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-hygiene", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
    }

    private static string Repo(string rel)
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return Path.Combine(d.FullName, rel);
        throw new FileNotFoundException(rel);
    }

    private static void Unlock(string path)
    {
        var me = WindowsIdentity.GetCurrent().User!;
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        if (Directory.Exists(path))
        {
            var s = new DirectorySecurity();
            s.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(path).SetAccessControl(s);
            foreach (var e in Directory.GetFileSystemEntries(path)) Unlock(e);
        }
        else if (File.Exists(path))
        {
            var s = new FileSecurity();
            s.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(s);
        }
    }

    private static void Cleanup(string root)
    {
        try { Unlock(root); Directory.Delete(root, true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    [Fact]
    public void Archive_Velociraptor_and_Sigma_output_are_admin_only()
    {
        var root = Folder("acl");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Assert.Contains(paths.ArchiveDir, paths.AdminOnlyDirs);
            Assert.Contains(paths.VelociraptorDataDir, paths.AdminOnlyDirs);
            Directory.CreateDirectory(paths.ArchiveDir);
            File.WriteAllText(Path.Combine(paths.ArchiveDir, "old.xml.gz"), "x");
            Assert.False(AdminOnly.IsAdminOnly(paths.ArchiveDir));
            foreach (var d in paths.AdminOnlyDirs) AdminOnly.Directory(d);
            foreach (var d in paths.AdminOnlyDirs) Assert.True(AdminOnly.IsAdminOnly(d), d);
            Assert.True(AdminOnly.IsAdminOnly(Path.Combine(paths.ArchiveDir, "old.xml.gz")), "a file archived before the fix keeps the folder's new rules");

            File.WriteAllText(paths.SigmaCsv, "hits");
            AdminOnly.File(paths.SigmaCsv);
            Assert.True(AdminOnly.IsAdminOnly(paths.SigmaCsv));

            var secret = Path.Combine(root, "secret.bin");
            AdminOnly.WriteAllBytes(secret, [1, 2, 3]);
            Assert.True(AdminOnly.IsAdminOnly(secret));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Engine_and_installer_lock_the_folders_and_the_installer_no_longer_allows_a_threat()
    {
        var engine = File.ReadAllText(Repo(@"src\Edr.Engine\Engine.cs"));
        Assert.Contains("AdminOnly.Directory", engine);
        Assert.Contains("AdminOnly.Directory", File.ReadAllText(Repo(@"src\Edr.Engine\Archive.cs")));
        Assert.Contains("AdminOnly.File(csv)", File.ReadAllText(Repo(@"src\Edr.Engine\Scanner.cs")));
        var installer = File.ReadAllText(Repo(@"src\Edr.Setup\Installer.cs"));
        Assert.Contains("AdminOnly.Directory", installer);
        Assert.DoesNotContain("ThreatIDDefaultAction_Actions", installer);
        Assert.Contains("DropSetupThreatAllow", installer);
        foreach (var f in Directory.GetFiles(Repo("src"), "*.cs", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }).Where(f => !f.Contains(@"\obj\") && !f.Contains(@"\bin\") && !f.Contains(".Tests")))
            Assert.DoesNotContain("-ThreatIDDefaultAction_Ids 2147731250 -ThreatIDDefaultAction_Actions", File.ReadAllText(f));
    }

    [Fact]
    public void The_setup_threat_allow_is_always_removed_on_install_and_uninstall()
    {
        Assert.Equal("2147731250", Defender.SetupThreatId);
        var defender = File.ReadAllText(Repo(@"src\Edr.Core\Defender.cs"));
        Assert.Contains("removeThreats.Add(SetupThreatId);", defender);
        Assert.DoesNotContain("HadBeforeInstall", defender);
    }

    [Theory]
    [InlineData("tool.exe --password hunter2 --verbose", "hunter2")]
    [InlineData("tool.exe --password=hunter2", "hunter2")]
    [InlineData("Connect-Thing -Password 'hunter2' -Force", "hunter2")]
    [InlineData("cmdkey /add:server /user:bob /pass:hunter2", "hunter2")]
    [InlineData("cmdkey /add:server /user:bob /p:hunter2", "hunter2")]
    [InlineData("net user bob Hunter2! /add", "Hunter2!")]
    [InlineData("C:\\Windows\\system32\\net1.exe user bob Hunter2!", "Hunter2!")]
    [InlineData("curl -u bob:hunter2 https://example.com", "hunter2")]
    [InlineData("git clone https://bob:hunter2@example.com/repo.git", "hunter2")]
    [InlineData("curl https://example.com/feed?token=abcdef123&x=1", "abcdef123")]
    [InlineData("curl -H \"Authorization: Bearer abcdef123456\" https://example.com", "abcdef123456")]
    [InlineData("$p = ConvertTo-SecureString \"hunter2\" -AsPlainText -Force", "hunter2")]
    [InlineData("app.exe Server=db;User Id=sa;Password=hunter2;", "hunter2")]
    [InlineData("set GITHUB_TOKEN=abcdefabcdef", "abcdefabcdef")]
    [InlineData("echo ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")]
    [InlineData("node x.js sk-ant-ABCDEFGHIJKLMNOPQRSTUVWX", "sk-ant-ABCDEFGHIJKLMNOPQRSTUVWX")]
    public void Secrets_on_command_lines_are_hidden(string line, string secret)
    {
        var hidden = SecretScrub.Text(line);
        Assert.DoesNotContain(secret, hidden);
        Assert.Contains(SecretScrub.Mask, hidden);
        Assert.Equal(hidden, SecretScrub.Text(hidden));
    }

    [Theory]
    [InlineData("mkdir -p C:\\work\\a")]
    [InlineData("ssh -p 22 bob@example.com")]
    [InlineData("\"C:\\Program Files\\Git\\cmd\\git.exe\" status --porcelain")]
    [InlineData("net user bob /active:yes")]
    [InlineData("net user bob *")]
    [InlineData("powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\x\\y.ps1")]
    [InlineData("reg add HKLM\\Software\\Run /v Tool /d C:\\tool.exe")]
    public void Everyday_command_lines_are_left_as_they_are(string line) => Assert.Equal(line, SecretScrub.Text(line));

    [Fact]
    public void Events_written_to_the_shared_file_carry_no_secret_and_allows_from_them_still_match()
    {
        var root = Folder("events");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            var raw = "tool.exe --password hunter2 --sync";
            new EventWriter(paths).Write("realtime", "High", "Test", "C:\\tool.exe", raw,
                new JsonObject { ["parentCmd"] = "cmd /c net user bob Hunter2! /add", ["sha256"] = new string('A', 64) });
            var text = File.ReadAllText(paths.EventsFile);
            Assert.DoesNotContain("hunter2", text);
            Assert.DoesNotContain("Hunter2!", text);
            Assert.Contains(new string('A', 64), text);
            var shown = SecretScrub.Text(raw);
            Assert.True(Detection.DetailMatches(raw, shown, "exact"));
            Assert.True(Detection.DetailMatches(raw, Detection.Sha256Of(shown), "sha256"));
            Assert.True(Detection.DetailMatches(raw, raw, "exact"));
            Assert.False(Detection.DetailMatches("tool.exe --other", shown, "exact"));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void ExplainPrompt_Private_redacts_secrets_account_profile_and_PC_name()
    {
        var text = "User Account: OFFICE-PC\\user2\nCommand: \"C:\\Users\\user2\\AppData\\Local\\x.exe\" --token abc123def C:\\Users\\Public\\a.txt C:\\Users\\user4\\b.txt";
        var t = ExplainPrompt.Private(text, "user2", "OFFICE-PC");
        Assert.DoesNotContain("user2", t);
        Assert.DoesNotContain("OFFICE-PC", t);
        Assert.DoesNotContain("abc123def", t);
        Assert.DoesNotContain("other", t);
        Assert.Contains(@"C:\Users\Public\a.txt", t);
        Assert.Contains(@"%LOCALAPPDATA%\x.exe", t);
        Assert.Contains(@"C:\Users\<user-2>\b.txt", t);
    }

    [Fact]
    public void Update_signature_binds_tag_file_and_hash_to_the_owner_key()
    {
        var (key, pub) = UpdateSignature.NewKey();
        var sha = Convert.ToHexString(SHA256.HashData([1, 2, 3]));
        var sig = UpdateSignature.Sign(key, "v2026.11.14", "FreeEDR-Update.exe", sha);
        Assert.True(UpdateSignature.Verify("v2026.11.14", "FreeEDR-Update.exe", sha.ToLowerInvariant(), sig, [pub]));
        Assert.False(UpdateSignature.Verify("v2026.11.13", "FreeEDR-Update.exe", sha, sig, [pub]));
        Assert.False(UpdateSignature.Verify("v2026.11.14", "FreeEDR-Setup.exe", sha, sig, [pub]));
        Assert.False(UpdateSignature.Verify("v2026.11.14", "FreeEDR-Update.exe", Convert.ToHexString(SHA256.HashData([9])), sig, [pub]));
        Assert.False(UpdateSignature.Verify("v2026.11.14", "FreeEDR-Update.exe", sha, sig, [UpdateSignature.NewKey().PublicSpki]));
        Assert.False(UpdateSignature.Verify("v2026.11.14", "FreeEDR-Update.exe", sha, "not base64!", [pub]));
        Assert.False(UpdateSignature.Verify("v2026.11.14", "FreeEDR-Update.exe", sha, null, [pub]));
        Assert.False(UpdateSignature.Verify("v2026.11.14", "FreeEDR-Update.exe", sha, sig, []));
    }

    [Fact]
    public void A_release_lists_its_update_signature_only_from_the_project_download_folder()
    {
        static JsonObject Asset(string name, string url, long size) => new() { ["name"] = name, ["browser_download_url"] = url, ["size"] = size, ["digest"] = "sha256:" + new string('a', 64) };
        const string dl = "https://github.com/dev-user/FreeEDR/releases/download/v2026.11.14/";
        var release = new JsonObject
        {
            ["tag_name"] = "v2026.11.14",
            ["assets"] = new JsonArray(Asset("FreeEDR-Update.exe", dl + "FreeEDR-Update.exe", 1000), Asset("FreeEDR-Update.exe.sig", dl + "FreeEDR-Update.exe.sig", 96)),
        };
        Assert.Equal(dl + "FreeEDR-Update.exe.sig", AppRelease.Parse(release, preferUpdate: true)!.SigUrl);
        ((JsonArray)release["assets"]!)[1] = Asset("FreeEDR-Update.exe.sig", "https://example.com/FreeEDR-Update.exe.sig", 96);
        Assert.Equal("", AppRelease.Parse(release, preferUpdate: true)!.SigUrl);
        ((JsonArray)release["assets"]!)[1] = Asset("FreeEDR-Update.exe.sig", dl + "FreeEDR-Update.exe.sig", 1_000_000);
        Assert.Equal("", AppRelease.Parse(release, preferUpdate: true)!.SigUrl);
    }

    [Fact]
    public void Release_workflow_pins_actions_and_gives_the_token_only_to_GitHub_steps()
    {
        var yml = File.ReadAllText(Repo(@".github\workflows\release.yml"));
        foreach (var line in yml.Split('\n').Where(l => l.TrimStart().StartsWith("- uses:") || l.TrimStart().StartsWith("uses:")))
            Assert.Matches(@"uses:\s*[\w\-]+/[\w\-]+@[0-9a-f]{40}\b", line);
        Assert.Contains("persist-credentials: false", yml);
        var top = yml[..yml.IndexOf("jobs:", StringComparison.Ordinal)];
        Assert.DoesNotContain("github.token", top);
        Assert.DoesNotContain("EDR_GITHUB_TOKEN", yml);
        Assert.DoesNotMatch(@"\bgit push\b", yml);
        Assert.Contains("--sign-update", yml);
        Assert.Contains("Remove the code-signing certificate", yml);
        var build = yml[yml.IndexOf("- name: Build (", StringComparison.Ordinal)..yml.IndexOf("- name: Sign the installers", StringComparison.Ordinal)];
        Assert.DoesNotContain("GH_TOKEN", build);
        Assert.DoesNotContain("github.token", build);
    }

    [Fact]
    public void Dpapi_round_trips_on_this_PC()
    {
        var blob = Dpapi.Protect("https://example.com/feed?key=abc");
        Assert.DoesNotContain("abc", System.Text.Encoding.UTF8.GetString(blob));
        Assert.Equal("https://example.com/feed?key=abc", Dpapi.Unprotect(blob));
    }

    [Fact]
    public void A_feed_key_is_kept_out_of_the_shared_settings_file()
    {
        var root = Folder("feed");
        try
        {
            var file = Path.Combine(root, "edr-config.json");
            const string url = "https://feeds.example.com/hashes.txt?apikey=TopSecret123";
            var cfg = new EdrConfig { IocFeedUrl = url };
            cfg.Save(file);
            var json = File.ReadAllText(file);
            Assert.DoesNotContain("TopSecret123", json);
            Assert.Contains(EdrConfig.Hidden, json);
            var keyFile = EdrConfig.FeedKeyFile(file);
            Assert.True(File.Exists(keyFile));
            Assert.True(AdminOnly.IsAdminOnly(keyFile));

            var loaded = EdrConfig.Load(file);
            if (TestAccount.Elevated)
            {
                Assert.Equal(url, loaded.IocFeedUrl);
                Assert.False(loaded.FeedKeyHidden);
            }
            else
            {
                Assert.True(loaded.FeedKeyHidden);
                Assert.Equal(EdrConfig.RedactUrl(url), loaded.IocFeedUrl);
                loaded = loaded.Applied(new JsonObject { ["iocFeedUrl"] = loaded.IocFeedUrl });
                Assert.True(loaded.FeedKeyHidden);
                loaded = loaded.Applied(new JsonObject { ["iocFeedUrl"] = "https://x.example.com/(hidden)/a.txt" });
                Assert.Equal(EdrConfig.RedactUrl(url), loaded.IocFeedUrl);
            }
            var plain = new EdrConfig { IocFeedUrl = loaded.IocFeedUrl };
            plain = plain.Applied(new JsonObject { ["iocFeedUrl"] = EdrConfig.DefaultFeed });
            Assert.Equal(EdrConfig.DefaultFeed, plain.IocFeedUrl);
            Assert.False(plain.FeedKeyHidden);
        }
        finally { Cleanup(root); }
    }
}
