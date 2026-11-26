using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Edr.Core.Native;
using Xunit;

namespace Edr.Core.Tests;

public class AppSecAudit6Tests
{
    private static Rec R(string json) => Rec.Parse(json)!;

    private static string RepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return d.FullName;
        throw new FileNotFoundException("project_structure.txt");
    }

    private static string Repo(string rel) => Path.Combine(RepoRoot(), rel);

    private static string Src(string rel) => File.ReadAllText(Repo(rel));

    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-appsec6", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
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

    private static string Fake(string prefix, int n, string alphabet = "QWERTYUIOPLKJHGFDSAZXCVBNMqwertyuioplkjhgfdsazxcvbnm") =>
        prefix + new string(RandomNumberGenerator.GetItems<char>(alphabet, n));

    [Fact]
    public void Ask_AI_hides_the_account_the_PC_other_accounts_mail_addresses_and_machine_SIDs()
    {
        var e = R("""
            {"id":"x1","blade":"realtime","title":"New local account","severity":"High","user":"CORP\\frank",
             "process":"C:\\Users\\user2\\AppData\\Local\\Temp\\tool.exe","parent":"C:\\Windows\\explorer.exe",
             "detail":"net user eve P4ssw0rd! /add on OFFICE-PC by user2, mail dana.levi@example.org, SID S-1-5-21-1111111111-2222222222-3333333333-1001",
             "time":"2026-11-20 10:00:00"}
            """);
        var related = new[] { R("""{"id":"x2","blade":"realtime","title":"Process Created","user":"OFFICE-PC\\user2","process":"C:\\Windows\\System32\\cmd.exe","time":"2026-11-20 09:59:00"}""") };
        var prompt = ExplainPrompt.Build(e, DateTimeOffset.Now, related, userName: "user2", machineName: "OFFICE-PC");
        foreach (var leak in new[] { "user2", "OFFICE-PC", "frank", "CORP", "P4ssw0rd!", "dana.levi@example.org", "1111111111-2222222222-3333333333" })
            Assert.DoesNotContain(leak, prompt, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"%TEMP%\tool.exe", prompt);
        Assert.Contains("<account-1>", prompt);
        Assert.Contains("<email>", prompt);
        Assert.Contains("S-1-5-21-<this-PC>-1001", prompt);
        Assert.Contains("New local account", prompt);
        Assert.Contains(@"C:\Windows\System32\cmd.exe", prompt);
    }

    [Fact]
    public void Ask_AI_keeps_well_known_service_accounts_readable()
    {
        var e = R("""{"id":"y1","blade":"realtime","title":"Service installed","severity":"Medium","user":"NT AUTHORITY\\SYSTEM","detail":"by NT AUTHORITY\\SYSTEM","time":"2026-11-20 10:00:00"}""");
        var prompt = ExplainPrompt.Build(e, DateTimeOffset.Now, null, userName: "user2", machineName: "OFFICE-PC");
        Assert.Contains(@"NT AUTHORITY\SYSTEM", prompt);
    }

    [Fact]
    public void The_dashboard_sends_only_the_redacted_prompt_to_the_AI_site()
    {
        var c = Src(@"src\Edr.Tray\Controller.cs");
        Assert.Matches(new Regex(@"var prompt = ExplainPrompt\.Build\("), c);
        Assert.Contains("AiAutoPaste.RunAsync(prompt,", c);
        Assert.DoesNotContain("BuildRaw", c);
        var p = Src(@"src\Edr.Core\ExplainPrompt.cs");
        Assert.Contains("Private(BuildRaw(", p);
        Assert.Contains("private static string BuildRaw(", p);
    }

    [Fact]
    public void Engine_and_tray_logs_hide_secrets_before_they_reach_the_file()
    {
        var root = Folder("logs");
        try
        {
            var token = Fake("ghp_", 36);
            var engine = Path.Combine(root, "engine.log");
            new TextLog(engine).Warn($"tool.exe --password Hunter2Pass ran with {token} and https://u:pw123456@host/x?apikey=K3yValue99");
            var tray = Path.Combine(root, "tray.log");
            new TrayLog(tray).Write($"Authorization: Bearer {token}");
            foreach (var text in new[] { File.ReadAllText(engine), File.ReadAllText(tray) })
            {
                Assert.DoesNotContain(token, text);
                Assert.Contains(SecretScrub.Mask, text);
            }
            var e = File.ReadAllText(engine);
            Assert.DoesNotContain("Hunter2Pass", e);
            Assert.DoesNotContain("pw123456", e);
            Assert.DoesNotContain("K3yValue99", e);
        }
        finally { Cleanup(root); }
    }

    private static async Task<(int Port, Task Server)> ServeOnce(byte[] header, long bodyBytes, CancellationToken ct)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync(ct);
                await using var s = client.GetStream();
                var buf = new byte[4096];
                _ = await s.ReadAsync(buf, ct);
                await s.WriteAsync(header, ct);
                var chunk = new byte[64 * 1024];
                for (long sent = 0; sent < bodyBytes; sent += chunk.Length) await s.WriteAsync(chunk, ct);
            }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException) { }
            finally { listener.Stop(); }
        }, ct);
        await Task.Yield();
        return (port, server);
    }

    [Fact]
    public async Task A_tool_download_stops_at_its_size_cap_and_leaves_no_partial_file()
    {
        var root = Folder("dl");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            var tools = new Tools(new EdrPaths(root, Path.Combine(root, "user", "x")));
            var file = Path.Combine(root, "big.bin");

            var (port, server) = await ServeOnce(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"), 3L * 1024 * 1024, cts.Token);
            var ex = await Assert.ThrowsAsync<IOException>(() => tools.Download($"http://127.0.0.1:{port}/big.bin", file, cts.Token, maxBytes: 1024 * 1024));
            Assert.Contains("limit", ex.Message);
            Assert.False(File.Exists(file), "the partial download is deleted");
            await server;

            (port, server) = await ServeOnce(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {10L * 1024 * 1024 * 1024}\r\nConnection: close\r\n\r\n"), 0, cts.Token);
            await Assert.ThrowsAsync<IOException>(() => tools.Download($"http://127.0.0.1:{port}/huge.bin", file, cts.Token, maxBytes: 1024 * 1024));
            Assert.False(File.Exists(file));
            await server;
        }
        finally { Cleanup(root); }
        Assert.InRange(Tools.MaxToolDownloadBytes, 100L * 1024 * 1024, 1024L * 1024 * 1024);
    }

    [Fact]
    public void Velociraptor_has_a_session_limit_and_its_password_is_revoked_when_it_closes()
    {
        Assert.InRange(Forensics.SessionLimit, TimeSpan.FromMinutes(15), TimeSpan.FromHours(4));
        var root = Folder("vr");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            var logged = new List<string>();
            Assert.False(Forensics.Watch(paths, Environment.ProcessId, TimeSpan.FromSeconds(1), logged.Add), "the watch never touches a process that is not FreeEDR's Velociraptor");
            Assert.Contains(logged, l => l.Contains("nothing done", StringComparison.Ordinal));
            Assert.False(Forensics.Revoke(paths), "nothing to revoke without Velociraptor");
        }
        finally { Cleanup(root); }

        var c = Src(@"src\Edr.Control\Program.cs");
        Assert.Contains("Forensics.WatchSwitch", c);
        Assert.Contains("StartWatch(pid)", c);
        Assert.Contains("closes by itself after", c);
        var f = Src(@"src\Edr.Core\Forensics.cs");
        Assert.Contains("ProcessKill.Tree(p)", f);
        Assert.Contains("Revoke(paths)", f);
    }

    [Fact]
    public void Dpapi_scope_is_visible_in_the_blob_and_user_scope_round_trips()
    {
        var machine = Dpapi.Protect("https://x.example/a?k=1");
        var user = Dpapi.Protect("https://x.example/a?k=1", machineScope: false);
        Assert.True(Dpapi.IsMachineScope(machine));
        Assert.False(Dpapi.IsMachineScope(user));
        Assert.Equal("https://x.example/a?k=1", Dpapi.Unprotect(user));
        Assert.False(Dpapi.IsMachineScope([1, 2, 3]));
    }

    [Fact]
    public void The_engine_reseals_a_machine_wide_feed_key_to_its_own_account()
    {
        var root = Folder("seal");
        try
        {
            var cfg = Path.Combine(root, "edr-config.json");
            var key = EdrConfig.FeedKeyFile(cfg);
            File.WriteAllBytes(key, Dpapi.Protect("https://feeds.example.com/h.txt?apikey=SealMe123"));
            Assert.False(EdrConfig.SealFeedKey(cfg, asSystem: false), "only the engine (SYSTEM) reseals");
            Assert.True(Dpapi.IsMachineScope(File.ReadAllBytes(key)));
            Assert.True(EdrConfig.SealFeedKey(cfg, asSystem: true));
            Assert.True(AdminOnly.IsAdminOnly(key));
            if (TestAccount.Elevated)
            {
                var blob = File.ReadAllBytes(key);
                Assert.False(Dpapi.IsMachineScope(blob));
                Assert.Equal("https://feeds.example.com/h.txt?apikey=SealMe123", Dpapi.Unprotect(blob));
                Assert.False(EdrConfig.SealFeedKey(cfg, asSystem: true), "a sealed key is left as it is");
            }
        }
        finally { Cleanup(root); }
        var ctx = Src(@"src\Edr.Engine\Context.cs");
        Assert.Equal(2, Regex.Matches(ctx, @"SealFeedKey\(\);").Count);
        Assert.Contains("machineScope: !Native.Win32.IsSystem()", Src(@"src\Edr.Core\EdrConfig.cs"));
    }

    [Fact]
    public void Updates_are_checked_against_a_compiled_in_owner_key_and_an_unsigned_release_needs_it()
    {
        Assert.True(UpdateSignature.Configured, "UpdateSignature.PublicKeys must hold FreeEDR's update key: without it an unsigned install trusts only GitHub's digest");
        foreach (var k in UpdateSignature.PublicKeys)
        {
            using var ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(Convert.FromBase64String(k), out _);
            Assert.Equal(256, ec.KeySize);
        }
        var b = Src(@"build\EdrBuild\Program.cs");
        Assert.Contains("!dev && !requireSigning && !UpdateSignature.Configured", b);
        var wf = Src(@".github\workflows\release.yml");
        Assert.Contains("EDR_UPDATE_KEY: ${{ secrets.EDR_UPDATE_KEY }}", wf);
        Assert.Contains("--sign-update", wf);
    }

    [Fact]
    public void Release_tools_and_packages_are_pinned_and_verified()
    {
        var wf = Src(@".github\workflows\release.yml");
        foreach (Match m in Regex.Matches(wf, @"choco install [^\r\n]+"))
            Assert.Contains("--version", m.Value);
        Assert.Contains("Get-AuthenticodeSignature $iscc", wf);
        Assert.DoesNotMatch(new Regex(@"(?m)^\s*-?\s*uses:\s*[^@\s]+@(?![0-9a-f]{40}\b)"), wf);

        var nuget = Src("nuget.config");
        Assert.Contains("<clear />", nuget);
        Assert.Contains(@"key=""signatureValidationMode"" value=""require""", nuget);
        Assert.Matches(new Regex(@"<repository name=""nuget.org""[^>]*>\s*(<certificate fingerprint=""[0-9a-f]{64}""[^>]*/>\s*)+</repository>"), nuget);
        Assert.Contains("<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>", Src(@"src\Directory.Build.props"));
        foreach (var p in new[] { "Edr.Core", "Edr.Engine", "Edr.Control", "Edr.Setup", "Edr.Tray", "Edr.Core.Tests" })
            Assert.True(File.Exists(Repo($@"src\{p}\packages.lock.json")), $"src\\{p}\\packages.lock.json is missing: restore once and commit it");
    }

    [Fact]
    public void The_secret_scanner_finds_every_credential_shape_and_ignores_placeholders()
    {
        var samples = new Dictionary<string, string>
        {
            ["GitHub token"] = Fake("ghp_", 36),
            ["GitHub fine-grained token"] = Fake("github_pat_", 40),
            ["private key (PEM)"] = "-----BEGIN " + "PRIVATE KEY-----\nMIIB",
            ["AWS access key"] = Fake("AKIA", 16, "QWERTYUPLKJHGFDSZXCVBNM234567"),
            ["Google API key"] = Fake("AIza", 35),
            ["Slack token"] = Fake("xoxb-", 24),
            ["GitLab token"] = Fake("glpat-", 20),
            ["AI provider API key"] = Fake("sk-ant-", 30),
            ["JSON web token"] = Fake("eyJ", 16) + "." + Fake("eyJ", 16) + "." + Fake("", 16),
            ["Azure storage key"] = "AccountKey=" + Fake("", 44),
            ["abuse.ch Auth-Key"] = "Auth-Key: " + Fake("", 48, "fedcba987654"),
        };
        foreach (var (kind, value) in samples)
        {
            Assert.Contains(SecretScan.InText($"x = \"{value}\";"), h => h.Kind == kind);
            Assert.Contains(SecretScan.InBytes(Encoding.Unicode.GetBytes($"\0{value}\0")), h => h.Kind == kind);
            Assert.Contains(SecretScan.InBytes(Encoding.UTF8.GetBytes($"\u0001{value}\u0002")), h => h.Kind == kind);
        }
        foreach (var fine in new[] { "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "AKIAIOSFODNN7EXAMPLE", "sk-sksl-sisma-nosma-sesmj-nosmj-sesmn-fisms", "ioc-feed.key", "https://example.com/(hidden)/x" })
            Assert.Empty(SecretScan.InText(fine));
    }

    private static IEnumerable<string> CsFiles(string dir)
    {
        var stack = new Stack<string>([dir]);
        while (stack.Count > 0)
        {
            var d = stack.Pop();
            foreach (var s in Directory.GetDirectories(d)) if (Path.GetFileName(s) is not ("bin" or "obj")) stack.Push(s);
            foreach (var f in Directory.GetFiles(d, "*.cs")) yield return f;
        }
    }

    private static IEnumerable<string> RepoFiles()
    {
        var root = RepoRoot();
        var skipDirs = new[] { ".git", ".dev-run", ".claude", "bin", "obj", "compiled", "results", "TestResults", ".vs", "node_modules", "__pycache__" };
        var skipExt = new[] { ".png", ".ico", ".gz", ".zip", ".exe", ".dll", ".pdb", ".yarc", ".nupkg" };
        var stack = new Stack<string>([root]);
        while (stack.Count > 0)
        {
            var d = stack.Pop();
            foreach (var s in Directory.GetDirectories(d)) if (!skipDirs.Contains(Path.GetFileName(s), StringComparer.OrdinalIgnoreCase)) stack.Push(s);
            foreach (var f in Directory.GetFiles(d))
                if (!skipExt.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase) && new FileInfo(f).Length < 8 * 1024 * 1024) yield return f;
        }
    }

    [Fact]
    public void No_credential_is_committed_anywhere_in_the_repository()
    {
        var root = RepoRoot();
        var hits = RepoFiles().SelectMany(f => SecretScan.InFile(f).Select(h => $"{Path.GetRelativePath(root, f)}: {h.Kind} at {h.Offset}")).ToList();
        Assert.True(hits.Count == 0, "credential-shaped data (value not shown): " + string.Join("; ", hits));
        var keyFiles = RepoFiles().Where(f => Path.GetExtension(f) is ".pem" or ".pfx" or ".p12" or ".key" or ".snk" || Path.GetFileName(f).StartsWith(".env", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.True(keyFiles.Count == 0, "key or environment files in the repository: " + string.Join("; ", keyFiles.Select(f => Path.GetRelativePath(root, f))));
    }

    [Fact]
    public void Product_code_holds_no_hard_coded_password_or_key_literal()
    {
        var root = RepoRoot();
        var literal = new Regex(@"(?i)\b(?:password|passwd|pwd|secret|apikey|api_key|accesstoken|authkey|clientsecret|privatekey)\w*\s*(?:=|:)\s*@?""(?<v>[^""\s{}]{6,})""", RegexOptions.CultureInvariant);
        var bad = new List<string>();
        foreach (var dir in new[] { "src", "build" })
            foreach (var f in CsFiles(Path.Combine(root, dir)))
            {
                var rel = Path.GetRelativePath(root, f);
                if (rel.Contains(@"\bin\") || rel.Contains(@"\obj\") || rel.StartsWith(@"src\Edr.Core.Tests\", StringComparison.OrdinalIgnoreCase)) continue;
                foreach (Match m in literal.Matches(File.ReadAllText(f)).Where(m => !Regex.IsMatch(m.Groups["v"].Value, "^[A-Z][A-Z0-9_]+$"))) bad.Add($"{rel}: {m.Value[..Math.Min(24, m.Value.Length)]}...");
            }
        Assert.True(bad.Count == 0, string.Join("; ", bad));
    }

    [Fact]
    public void Product_code_never_turns_off_TLS_checks_or_sends_a_token_outside_GitHub()
    {
        var root = RepoRoot();
        foreach (var f in CsFiles(Path.Combine(root, "src")).Where(f => !f.Contains(@"\Edr.Core.Tests\")))
        {
            var t = File.ReadAllText(f);
            Assert.DoesNotContain("ServerCertificateCustomValidationCallback", t);
            Assert.DoesNotContain("DangerousAcceptAnyServerCertificateValidator", t);
            Assert.DoesNotContain("ServicePointManager.ServerCertificateValidationCallback", t);
            Assert.DoesNotMatch(new Regex(@"""http://(?!schemas\.|www\.w3\.org|127\.0\.0\.1|localhost)"), t);
        }
        var tools = Src(@"src\Edr.Core\Tools.cs");
        var auth = tools.IndexOf("EDR_GITHUB_TOKEN", StringComparison.Ordinal);
        Assert.True(auth > 0);
        Assert.Contains("https://api.github.com/repos/", tools[Math.Max(0, auth - 400)..auth]);
    }

    [Fact]
    public void Secret_values_never_reach_a_log_line_or_an_event_in_clear()
    {
        var root = RepoRoot();
        foreach (var f in CsFiles(Path.Combine(root, "src")).Where(f => !f.Contains(@"\Edr.Core.Tests\")))
        {
            foreach (var line in File.ReadLines(f))
            {
                if (!Regex.IsMatch(line, @"\b(?:log|Log|_log|wlog)\.(?:Info|Warn|Error|Audit|Write)\(|EngineNote\.Send\(|Event\(")) continue;
                Assert.DoesNotMatch(new Regex(@"\{(?![^}]*RedactUrl)[^}]*IocFeedUrl[^}]*\}"), line);
                Assert.DoesNotMatch(new Regex(@"\{[^}]*\.Password\}"), line);
                Assert.DoesNotMatch(new Regex(@"\{[^}]*(?:EDR_UPDATE_KEY|SIGN_PFX|privateKeyPem|pem)\}"), line);
            }
        }
        var gates = Src(@"build\EdrBuild\Gates.cs");
        Assert.Contains("Edr.Core.SecretScan.InFile(f)", gates);
        Assert.Contains("Gates.SecretScan(", Src(@"build\EdrBuild\Program.cs"));
    }
}
