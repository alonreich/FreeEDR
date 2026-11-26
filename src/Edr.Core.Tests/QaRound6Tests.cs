using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Xunit;

namespace Edr.Core.Tests;

public class QaRound6Tests
{
    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-qa6", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
    }

    private static string Repo(string rel)
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return Path.Combine(d.FullName, rel);
        throw new FileNotFoundException(rel);
    }

    private static void Cleanup(string root)
    {
        try
        {
            var me = WindowsIdentity.GetCurrent().User!;
            foreach (var f in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
            {
                var s = new FileSecurity();
                s.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
                new FileInfo(f).SetAccessControl(s);
            }
            Directory.Delete(root, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    [Fact]
    public void Saving_settings_hides_a_plaintext_feed_key_left_in_the_previous_settings_file()
    {
        const string full = "https://feeds.example.com/hashes.txt?apikey=TopSecret123";
        var root = Folder("bak");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.ConfigDir);
            File.WriteAllText(paths.ConfigFile, new JsonObject { ["iocFeedUrl"] = full }.ToJsonString());
            var cfg = EdrConfig.Load(paths.ConfigFile, strict: true);
            Assert.Equal(full, cfg.IocFeedUrl);
            cfg.Save(paths.ConfigFile);

            var bak = paths.ConfigFile + ".bak";
            Assert.True(File.Exists(bak), "WriteAtomic keeps the previous file as .bak");
            foreach (var f in new[] { paths.ConfigFile, bak })
            {
                var text = File.ReadAllText(f);
                Assert.DoesNotContain("TopSecret123", text);
                Assert.Contains(EdrConfig.Hidden, text);
            }
            Assert.True(((JsonObject)JsonNode.Parse(File.ReadAllText(bak))!).Truthy("iocFeedKeyed"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_settings_backup_without_a_secret_is_left_as_it_is()
    {
        var root = Folder("bak2");
        try
        {
            var bak = Path.Combine(root, "edr-config.json.bak");
            var text = new JsonObject { ["iocFeedUrl"] = EdrConfig.DefaultFeed }.ToJsonString();
            File.WriteAllText(bak, text);
            EdrConfig.ScrubBackup(bak);
            Assert.Equal(text, File.ReadAllText(bak));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void Setups_backups_of_the_previous_version_are_admin_only()
    {
        var root = Folder("backups");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            var b = Path.Combine(paths.DataDir, "backup-20261115-101010");
            Directory.CreateDirectory(Path.Combine(b, "config"));
            Assert.Contains(b, paths.AdminOnlyDirs);
            Assert.Contains(paths.ArchiveDir, paths.AdminOnlyDirs);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_ban_made_while_report_only_says_it_is_enforced_later_and_its_record_is_updated_when_it_is()
    {
        var w2b = File.ReadAllText(Repo(@"src\Edr.Engine\Wail2Ban.cs"));
        var repair = w2b[w2b.IndexOf("public void RepairPermanentBans()", StringComparison.Ordinal)..];
        repair = repair[..repair.IndexOf("public void ApplyRdpIpv6Setting()", StringComparison.Ordinal)];
        Assert.Contains("Truthy(\"enforce\")", repair);
        Assert.Contains("b[\"enforce\"] = true", repair);
        Assert.Contains("EnforcedLaterNote", repair);
        Assert.Contains("ctx.Blocks.Save()", repair);
        Assert.Contains("Wail2Ban.RecordedOnlyNote", File.ReadAllText(Repo(@"src\Edr.Engine\Commands.cs")));
        Assert.Contains("blocked once you turn blocking on", File.ReadAllText(Repo(@"src\Edr.Tray\Controller.cs")));
    }

    [Fact]
    public void Archive_write_problems_are_in_the_status_and_reported_to_the_user()
    {
        var archive = File.ReadAllText(Repo(@"src\Edr.Engine\Archive.cs"));
        Assert.Contains("[\"error\"] = Problem.Length > 0 ? Problem : null", archive);
        Assert.DoesNotContain("_subs.Count == Sources.Length ? null", archive);
        var engine = File.ReadAllText(Repo(@"src\Edr.Engine\Engine.cs"));
        Assert.Contains("Safely(\"Event archive health\", ReportArchiveProblem)", engine);
        var cleared = engine[engine.IndexOf("private void LogCleared(", StringComparison.Ordinal)..];
        Assert.Contains("may be incomplete", cleared[..cleared.IndexOf("private void StartWatch(", StringComparison.Ordinal)]);
    }

    private static AppUpdateInfo Info(string sha, long size, string sigUrl = "") =>
        new("v2026.11.20", new Version(2026, 11, 20, 0), "https://github.com/dev-user/FreeEDR/releases/tag/v2026.11.20",
            "http://127.0.0.1:1/FreeEDR-Setup.exe", sha, size, "", null, AppRelease.SetupAsset, sigUrl);

    [Fact]
    public async Task A_complete_part_file_is_checked_and_finished_without_asking_for_more_bytes()
    {
        var root = Folder("part");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "S-1-5-21-test"));
            var bytes = new byte[5000];
            new Random(7).NextBytes(bytes);
            var info = Info(Convert.ToHexString(SHA256.HashData(bytes)), bytes.Length);
            var release = new AppRelease(paths, _ => null, []) { RetryDelay = _ => TimeSpan.Zero };
            Directory.CreateDirectory(release.UpdateDir);
            File.WriteAllBytes(release.SetupPath(info) + ".part", bytes);

            var setup = await release.Download(info, null, TestContext.Current.CancellationToken);
            Assert.Equal(release.SetupPath(info), setup);
            Assert.Equal(bytes, File.ReadAllBytes(setup));
            Assert.False(File.Exists(setup + ".part"));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_missing_update_signature_file_keeps_the_download_for_a_retry()
    {
        var root = Folder("sig");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "S-1-5-21-test"));
            var info = Info(new string('A', 64), 10, sigUrl: "https://github.com/dev-user/FreeEDR/releases/download/v2026.11.20/FreeEDR-Setup.exe.sig");
            var keyed = new AppRelease(paths, _ => null, ["MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"]);
            var setup = keyed.SetupPath(info);
            Directory.CreateDirectory(Path.GetDirectoryName(setup)!);
            File.WriteAllText(setup, "x");

            Assert.True(keyed.SignatureMissing(info, setup));
            File.WriteAllText(AppRelease.SignaturePath(setup), "c2ln");
            Assert.False(keyed.SignatureMissing(info, setup));
            File.Delete(AppRelease.SignaturePath(setup));

            Assert.False(new AppRelease(paths, _ => null, []).SignatureMissing(info, setup));
            Assert.False(keyed.SignatureMissing(info with { SigUrl = "" }, setup));
            Assert.False(new AppRelease(paths, _ => "CN=FreeEDR", ["k"]).SignatureMissing(info, setup));

            var updater = File.ReadAllText(Repo(@"src\Edr.Tray\Services\AppUpdater.cs"));
            var check = updater.IndexOf("_release.SignatureMissing(info, setup)", StringComparison.Ordinal);
            Assert.True(check > 0 && check < updater.IndexOf("_release.Verify(info, setup)", StringComparison.Ordinal));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void An_interrupted_update_is_checked_automatically_only_when_automatic_checks_are_on()
    {
        var updater = File.ReadAllText(Repo(@"src\Edr.Tray\Services\AppUpdater.cs"));
        var tick = updater[updater.IndexOf("public void Tick()", StringComparison.Ordinal)..];
        tick = tick[..tick.IndexOf("public async Task Check(", StringComparison.Ordinal)];
        var interrupted = tick.IndexOf("Interrupted is not null", StringComparison.Ordinal);
        var guard = tick.IndexOf("_prefs.UpdateCheck && !DevInstall", StringComparison.Ordinal);
        var check = tick.IndexOf("Check(manual: true)", StringComparison.Ordinal);
        Assert.True(interrupted > 0 && guard > interrupted && check > guard);
    }

    [Fact]
    public void Texts_about_the_Sigma_CSV_and_the_Defender_scan_match_what_happens()
    {
        var scanner = File.ReadAllText(Repo(@"src\Edr.Engine\Scanner.cs"));
        Assert.Contains("only an administrator can open", scanner);
        Assert.DoesNotContain("for the rest\"", scanner);
        var guide = File.ReadAllText(Repo(@"docs\user\USER_GUIDE.md"));
        Assert.DoesNotContain("window you can watch", guide);
        Assert.Contains("in the background", guide);
    }
}
