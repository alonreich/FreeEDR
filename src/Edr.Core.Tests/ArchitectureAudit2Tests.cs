using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Edr.Core.Native;
using Edr.Engine;
using Xunit;

namespace Edr.Core.Tests;

public class ArchitectureAudit2Tests
{
    private static readonly string Me = WindowsIdentity.GetCurrent().User!.Value;

    private static string Folder(string name)
    {
        var d = Path.Combine(Path.GetTempPath(), "freeedr-arch2", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(d, "data"));
        Directory.CreateDirectory(Path.Combine(d, "config"));
        return d;
    }

    private static void Cleanup(string root)
    {
        try
        {
            foreach (var d in Directory.Exists(root) ? Directory.GetDirectories(root, "*", SearchOption.AllDirectories).Prepend(root) : [])
            {
                var s = new DirectorySecurity();
                s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(Me), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                try { new DirectoryInfo(d).SetAccessControl(s); } catch (Exception e) when (e is UnauthorizedAccessException or IOException) { }
            }
            Directory.Delete(root, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static string Repo(string rel)
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) d = d.Parent;
        return Path.Combine(d!.FullName, rel);
    }

    [Fact]
    public void Velociraptor_gets_a_new_random_password_every_time()
    {
        var a = Forensics.NewPassword();
        var b = Forensics.NewPassword();
        Assert.NotEqual(a, b);
        Assert.Matches(@"^[A-HJ-NP-Za-km-z2-9]{5}(-[A-HJ-NP-Za-km-z2-9]{5}){3}$", a);
        Assert.DoesNotContain("password", a, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Velociraptor_config_listens_only_locally_and_has_no_built_in_user()
    {
        var merge = (JsonObject)JsonNode.Parse(Forensics.MergeJson(@"C:\x\data\velociraptor"))!;
        foreach (var k in new[] { "API", "GUI", "Frontend", "Monitoring" }) Assert.Equal("127.0.0.1", merge[k]!["bind_address"]!.GetValue<string>());
        Assert.True(((JsonObject)merge["GUI"]!).ContainsKey("initial_users"));
        Assert.Null(merge["GUI"]!["initial_users"]);
        Assert.True(Forensics.LocalOnly("API:\n  bind_address: 127.0.0.1\nGUI:\n  bind_address: 127.0.0.1\n"));
        Assert.False(Forensics.LocalOnly("API:\n  bind_address: 127.0.0.1\nFrontend:\n  bind_address: 0.0.0.0\n"));
        Assert.False(Forensics.LocalOnly(""));
    }

    [Fact]
    public void Forensics_goes_through_the_elevated_helper_with_full_disclosure()
    {
        Assert.True(PatternRules.IsValidCommand(new JsonObject { ["action"] = "forensics", ["user"] = "a" }, out _));
        Assert.False(PatternRules.IsValidCommand(new JsonObject { ["action"] = "forensics", ["datastore"] = @"C:\Users\Public" }, out _));
        var cmd = new JsonObject { ["action"] = "forensics" };
        Assert.Contains("Velociraptor", RequestSummary.Describe(cmd));
        Assert.True(RequestSummary.Weakens(cmd));
        var tray = File.ReadAllText(Repo(@"src\Edr.Tray\Controller.cs"));
        Assert.DoesNotContain("admin / password", tray);
        Assert.DoesNotContain("Shell.Elevated(v", tray);
        Assert.Contains("\"forensics\" => StartForensics(paths)", File.ReadAllText(Repo(@"src\Edr.Control\Program.cs")));
    }

    [Fact]
    public void A_secret_is_typed_into_a_pseudo_console_and_never_shown_in_the_output()
    {
        var cmd = Path.Combine(EdrPaths.System32, "cmd.exe");
        var secret = Forensics.NewPassword();
        var r = ConsoleInput.Run(cmd, ["/v:on", "/c", "set /p X=Enter password: & echo got:!X!"], secret, "password:", 30);
        Assert.True(r.Started, r.Error);
        Assert.Equal("", r.Error);
        Assert.Equal(0, r.Exit);
        Assert.Contains("got:(hidden)", r.Output);
        Assert.DoesNotContain(secret, r.Output);
    }

    [Fact]
    public async Task Velociraptor_accepts_only_the_new_password()
    {
        var ct = TestContext.Current.CancellationToken;
        var cached = Repo(@"obj\tools-cache\bin\velociraptor.exe");
        Assert.SkipUnless(File.Exists(cached), "obj\\tools-cache not filled yet (dev_build.cmd fills it)");
        using (var probe = new TcpClient())
        {
            var busy = false;
            try { await probe.ConnectAsync(IPAddress.Loopback, Forensics.GuiPort, ct).AsTask().WaitAsync(TimeSpan.FromMilliseconds(500), ct); busy = probe.Connected; }
            catch (Exception e) when (e is SocketException or TimeoutException) { }
            Assert.SkipWhen(busy, "port 8889 is in use (a Velociraptor is running)");
        }
        var root = Folder("velociraptor");
        Process? gui = null;
        var compat = Environment.GetEnvironmentVariable("__COMPAT_LAYER");
        try
        {
            if (!TestAccount.Elevated) Environment.SetEnvironmentVariable("__COMPAT_LAYER", "RunAsInvoker");
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.BinDir);
            File.Copy(cached, paths.VelociraptorExe);
            var prep = Forensics.Prepare(paths, adminOnly: false);
            Assert.True(prep.Ok, prep.Message);
            var yaml = File.ReadAllText(Path.Combine(paths.VelociraptorDataDir, "server.config.yaml"));
            Assert.True(Forensics.LocalOnly(yaml));
            Assert.DoesNotContain("password_hash", yaml);

            var psi = new ProcessStartInfo(paths.VelociraptorExe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in new[] { "gui", "--datastore", paths.VelociraptorDataDir, "--nobrowser", "--noclient" }) psi.ArgumentList.Add(a);
            gui = Process.Start(psi)!;
            _ = gui.StandardOutput.ReadToEndAsync(ct);
            _ = gui.StandardError.ReadToEndAsync(ct);
            var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
            async Task<int> Status(string pw)
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, Forensics.Url + "api/v1/GetUserUITraits");
                req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes($"admin:{pw}")));
                try { using var resp = await http.SendAsync(req, ct); return (int)resp.StatusCode; } catch (HttpRequestException) { return 0; } catch (TaskCanceledException) { return 0; }
            }
            var until = DateTime.UtcNow.AddSeconds(60);
            while (await Status("x") == 0 && DateTime.UtcNow < until) await Task.Delay(500, ct);
            Assert.Equal(401, await Status("password"));
            Assert.Equal(200, await Status(prep.Password));
        }
        finally
        {
            try { gui?.Kill(true); gui?.WaitForExit(5000); } catch (InvalidOperationException) { }
            Environment.SetEnvironmentVariable("__COMPAT_LAYER", compat);
            Cleanup(root);
        }
    }

    [Fact]
    public void Sandbox_restricting_sids_add_only_an_ordinary_account()
    {
        Assert.Equal(Sandbox.BaseRestrictingSids, Sandbox.RestrictingSids(null));
        Assert.Equal(Sandbox.BaseRestrictingSids, Sandbox.RestrictingSids("S-1-5-18"));
        Assert.Equal(Sandbox.BaseRestrictingSids, Sandbox.RestrictingSids("S-1-5-32-544"));
        Assert.Equal(Sandbox.BaseRestrictingSids, Sandbox.RestrictingSids("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
        Assert.Contains(Me, Sandbox.RestrictingSids(Me));
        Assert.DoesNotContain(EdrPaths.SystemSid, Sandbox.BaseRestrictingSids);
        Assert.DoesNotContain(EdrPaths.AdminsSid, Sandbox.BaseRestrictingSids);
    }

    [Fact]
    public void Sandbox_reads_an_account_private_file_only_as_that_account()
    {
        Assert.SkipWhen(TestAccount.Elevated, "elevated test session: new files are owned by Administrators, not by an ordinary account (run the tests unelevated to check the per-account read)");
        var dir = Path.Combine(Path.GetTempPath(), "freeedr-arch2", $"private-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var s = new DirectorySecurity();
        s.SetAccessRuleProtection(true, false);
        s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(Me), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(EdrPaths.SystemSid), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(s);
        var file = Path.Combine(dir, "secret.txt");
        File.WriteAllText(file, "marker-7f3a");
        try
        {
            Assert.Equal(Me, Sandbox.OwnerOf(file));
            var cmd = Path.Combine(EdrPaths.System32, "cmd.exe");
            var asOwner = Sandbox.RunCapture(cmd, ["/c", "type", file], 30, readAs: Me, ct: TestContext.Current.CancellationToken);
            Assert.True(asOwner.Started, asOwner.Error);
            TestAccount.SkipIfSandboxCannotStartHere(asOwner);
            Assert.Contains("marker-7f3a", asOwner.Output);
            var asNobody = Sandbox.RunCapture(cmd, ["/c", "type", file], 30, ct: TestContext.Current.CancellationToken);
            Assert.True(asNobody.Started, asNobody.Error);
            Assert.DoesNotContain("marker-7f3a", asNobody.Output);
        }
        finally { Cleanup(dir); }
    }

    [Fact]
    public void Sandbox_work_folder_is_not_readable_by_accounts_and_only_restricted_code_may_write()
    {
        var rules = SafeAcl.SandboxRules().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.DoesNotContain(rules, r => ((SecurityIdentifier)r.IdentityReference).Value is EdrPaths.UsersSid or "S-1-5-11" or "S-1-1-0");
        Assert.Contains(rules, r => r.IdentityReference == SafeAcl.SandboxSid && r.FileSystemRights.HasFlag(FileSystemRights.Modify));
        Assert.Contains("readAs: Sandbox.OwnerOf(image)", File.ReadAllText(Repo(@"src\Edr.Engine\Realtime.cs")));
        Assert.Contains("readAs: Sandbox.OwnerOf(path)", File.ReadAllText(Repo(@"src\Edr.Engine\Sweep.cs")));
        Assert.Contains("readAs: owner", File.ReadAllText(Repo(@"src\Edr.Engine\Scanner.cs")));
    }

    [Fact]
    public void Firewall_changes_run_outside_the_engine_gate_and_inside_the_firewall_gate()
    {
        var root = Folder("fwgate");
        try
        {
            var ctx = new Context(new EdrPaths(root, Path.Combine(root, "user", "x")));
            bool gateHeld = true, fwHeld = false;
            lock (ctx.Gate)
            {
                ctx.FirewallChange(() => { gateHeld = ctx.Gate.IsHeldByCurrentThread; fwHeld = ctx.FirewallGate.IsHeldByCurrentThread; });
                Assert.True(ctx.Gate.IsHeldByCurrentThread);
            }
            Assert.False(gateHeld);
            Assert.True(fwHeld);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_verdict_is_removed_before_its_firewall_rule_and_the_repair_rechecks_it_under_the_firewall_gate()
    {
        var commands = File.ReadAllText(Repo(@"src\Edr.Engine\Commands.cs"));
        var unflag = commands[commands.IndexOf("private void Unflag", StringComparison.Ordinal)..];
        unflag = unflag[..unflag.IndexOf("private void Unban", StringComparison.Ordinal)];
        Assert.True(unflag.IndexOf("ctx.Blocks.Items.Remove(hit)", StringComparison.Ordinal) < unflag.IndexOf("Firewall.RemoveBan", StringComparison.Ordinal));
        foreach (var change in new[] { "Firewall.RemoveBan", "Firewall.AddBan", "Firewall.MakePermanent" })
            Assert.DoesNotContain($"ctx.Outside(() => {change}", commands);
        var w2b = File.ReadAllText(Repo(@"src\Edr.Engine\Wail2Ban.cs"));
        var repair = w2b[w2b.IndexOf("public void RepairPermanentBans", StringComparison.Ordinal)..];
        var gate = repair.IndexOf("lock (ctx.FirewallGate)", StringComparison.Ordinal);
        Assert.True(gate > 0 && gate < repair.IndexOf("StillBanned(id, ip)", StringComparison.Ordinal) && repair.IndexOf("StillBanned(id, ip)", StringComparison.Ordinal) < repair.IndexOf("Firewall.AddBan(ip, \"never\")", StringComparison.Ordinal));
    }

    private static readonly ViewAccount Alice = new("S-1-5-21-1-2-3-1001", false, [@"PC\alice", "alice"]);
    private static readonly ViewAccount Admin = new("S-1-5-21-1-2-3-1002", true, [@"PC\admin", "admin"]);

    [Fact]
    public void Event_views_share_pc_wide_events_and_keep_personal_ones_private()
    {
        JsonObject E(string blade, string user = "", string kind = "", string owner = "")
        {
            var o = new JsonObject { ["blade"] = blade };
            if (user.Length > 0) o["user"] = user;
            if (kind.Length > 0) o["kind"] = kind;
            if (owner.Length > 0) o["owner"] = owner;
            return o;
        }
        Assert.True(EventViews.Visible(E("realtime", @"PC\alice"), Alice));
        Assert.False(EventViews.Visible(E("realtime", @"PC\bob"), Alice));
        Assert.False(EventViews.Visible(E("realtime"), Alice));
        Assert.False(EventViews.Visible(E("sigma"), Alice));
        Assert.False(EventViews.Visible(E("sweep"), Alice));
        Assert.True(EventViews.Visible(E("system", @"PC\bob", "audit"), Alice));
        Assert.True(EventViews.Visible(E("wail2ban", kind: "fail"), Alice));
        Assert.False(EventViews.Visible(E("wail2ban", @"PC\bob", "login"), Alice));
        Assert.True(EventViews.Visible(E("wail2ban", "alice", "login"), Alice));
        Assert.True(EventViews.Visible(E("defender"), Alice));
        Assert.False(EventViews.Visible(E("cve", owner: "S-1-5-21-1-2-3-1003"), Alice));
        Assert.True(EventViews.Visible(E("cve", owner: Alice.Sid), Alice));
        Assert.True(EventViews.Visible(E("realtime", @"PC\bob"), Admin));
        Assert.True(EventViews.Visible(E("sigma"), Admin));
    }

    [Fact]
    public void The_writer_copies_each_event_into_the_matching_views_only()
    {
        var root = Folder("views");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            foreach (var a in new[] { Alice, Admin }) Directory.CreateDirectory(paths.ViewDir(a.Sid));
            var views = new EventViews(paths);
            views.SetAccounts([Alice, Admin]);
            var w = new EventWriter(paths, views: views);
            w.Write("realtime", "High", "Bob's tool", @"C:\Users\bob\x.exe", "", new() { ["user"] = @"PC\bob" });
            w.Write("realtime", "High", "Alice's tool", @"C:\Users\alice\y.exe", "", new() { ["user"] = @"PC\alice" });
            w.Write("system", "Info", "Engine started");
            var alice = File.ReadAllText(paths.ViewEventsFile(Alice.Sid));
            var admin = File.ReadAllText(paths.ViewEventsFile(Admin.Sid));
            Assert.DoesNotContain("Bob's tool", alice);
            Assert.Contains("Alice's tool", alice);
            Assert.Contains("Engine started", alice);
            Assert.Equal(3, File.ReadAllLines(paths.ViewEventsFile(Admin.Sid)).Length);
            Assert.Equal(3, File.ReadAllLines(paths.EventsFile).Length);

            views.WriteCve(new JsonObject { ["scanned"] = "x", ["items"] = new JsonArray(new JsonObject { ["id"] = "1", ["owner"] = "S-1-5-21-1-2-3-1003" }, new JsonObject { ["id"] = "2" }) });
            Assert.Single(JsonFile.ReadObject(paths.ViewCveFile(Alice.Sid))!.Objects("items"));
            Assert.Equal(2, JsonFile.ReadObject(paths.ViewCveFile(Admin.Sid))!.Objects("items").Count());
            Assert.EndsWith(Path.Combine("views", EdrPaths.CurrentUserSid, "events.jsonl"), paths.ReadableEventsFile);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_view_rotates_and_keeps_one_archive()
    {
        var root = Folder("rotate");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.ViewDir(Admin.Sid));
            var views = new EventViews(paths, rotateBytes: 200);
            views.SetAccounts([Admin]);
            var w = new EventWriter(paths, views: views);
            for (var i = 0; i < 40; i++) w.Write("system", "Info", $"event {i} " + new string('x', 40));
            Assert.True(Directory.GetFiles(paths.ViewDir(Admin.Sid), "events-*.jsonl").Length <= EventViews.ArchivesKept);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_short_account_name_shared_by_two_accounts_is_not_used_to_match_events()
    {
        var root = Folder("names");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            var names = new Dictionary<string, List<string>> { ["S-1-5-21-1-2-3-1001"] = [@"PC\alice", "alice"], ["S-1-12-1-1-2-3-4"] = [@"AzureAD\alice", "alice"], [Me] = [@"PC\me", "me"] };
            var acls = new Dictionary<string, DirectorySecurity>(StringComparer.OrdinalIgnoreCase);
            var views = UserFolders.Views(paths, names.Keys.Select(s => (s, root)), new HashSet<string> { Me }, s => names[s], new TextLog(Path.Combine(root, "log.txt")),
                                          (d, rules) => acls[d] = rules);
            Assert.Equal(3, views.Count);
            Assert.DoesNotContain("alice", views.Single(v => v.Sid == "S-1-5-21-1-2-3-1001").Names);
            Assert.Contains(@"PC\alice", views.Single(v => v.Sid == "S-1-5-21-1-2-3-1001").Names);
            Assert.True(views.Single(v => v.Sid == Me).Admin);
            var acl = acls[paths.ViewDir("S-1-5-21-1-2-3-1001")].GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
            Assert.True(acls[paths.ViewDir("S-1-5-21-1-2-3-1001")].AreAccessRulesProtected);
            Assert.DoesNotContain(acl, r => ((SecurityIdentifier)r.IdentityReference).Value == EdrPaths.UsersSid);
            Assert.Contains(acl, r => ((SecurityIdentifier)r.IdentityReference).Value == "S-1-5-21-1-2-3-1001" && !r.FileSystemRights.HasFlag(FileSystemRights.WriteData));
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void The_public_scan_result_holds_no_per_account_findings_and_the_master_files_are_admin_only()
    {
        var full = new JsonObject
        {
            ["steps"] = new JsonArray(new JsonObject { ["name"] = "x" }), ["tools"] = new JsonArray(),
            ["sigma"] = new JsonArray(new JsonObject { ["details"] = "CommandLine: secret" }), ["sweep"] = new JsonArray(), ["vulns"] = new JsonArray(new JsonObject(), new JsonObject()),
        };
        var pub = Scanner.PublicResult(full);
        Assert.False(pub.ContainsKey("sigma"));
        Assert.False(pub.ContainsKey("vulns"));
        Assert.Equal(2, pub["vulnsCount"]!.GetValue<int>());
        Assert.True(full.ContainsKey("sigma"));
        var paths = new EdrPaths(@"C:\x");
        Assert.Contains(paths.EventsFile, paths.AdminOnlyFiles);
        Assert.Contains(paths.CveFile, paths.AdminOnlyFiles);
        Assert.Contains("paths.ViewsDir", File.ReadAllText(Repo(@"src\Edr.Setup\Installer.cs")));
    }

    [Fact]
    public void Marking_reviewed_does_not_wait_for_a_running_refresh_and_is_saved_in_order()
    {
        var root = Folder("tray");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.LocalDir);
            var state = new TrayState(paths, new NoSigners());
            state.Refresh();
            using var holding = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            var refresh = new Thread(() => { lock (state.RefreshGate) { holding.Set(); release.Wait(10_000, TestContext.Current.CancellationToken); } });
            refresh.Start();
            Assert.True(holding.Wait(5000, TestContext.Current.CancellationToken));
            var clock = Stopwatch.StartNew();
            for (var i = 0; i < 20; i++) state.SetReviewed([Rec.Parse($$"""{"id":"e{{i}}"}""")!], true);
            state.SetReviewed([Rec.Parse("""{"id":"e3"}""")!], false);
            state.SetAppHidden("app1", true);
            state.AddHistory("cve", "k", Rec.Parse("""{"id":"h"}""")!);
            Assert.True(clock.ElapsedMilliseconds < 2000, $"the UI calls waited {clock.ElapsedMilliseconds} ms");
            release.Set();
            refresh.Join();
            Assert.True(state.FlushWrites(TimeSpan.FromSeconds(10)));
            var saved = File.ReadAllLines(paths.ReviewedFile);
            Assert.Equal(19, saved.Length);
            Assert.DoesNotContain("e3", saved);
            state.Refresh();
            Assert.Contains("e19", state.Inputs.Reviewed);
            Assert.DoesNotContain("e3", state.Inputs.Reviewed);
            Assert.Contains("app1", state.Inputs.Ignored);
            Assert.Single(state.Inputs.History);
        }
        finally { Cleanup(root); }
    }

    [Fact]
    public void A_refresh_still_picks_up_a_reviewed_list_changed_on_disk()
    {
        var root = Folder("tray2");
        try
        {
            var paths = new EdrPaths(root, Path.Combine(root, "user", "x"));
            Directory.CreateDirectory(paths.LocalDir);
            var state = new TrayState(paths, new NoSigners());
            state.SetReviewed([Rec.Parse("""{"id":"a"}""")!], true);
            Assert.True(state.FlushWrites(TimeSpan.FromSeconds(10)));
            state.Refresh();
            File.WriteAllLines(paths.ReviewedFile, ["a", "b"]);
            File.SetLastWriteTimeUtc(paths.ReviewedFile, DateTime.UtcNow.AddMinutes(1));
            state.Refresh();
            Assert.Contains("b", state.Inputs.Reviewed);
        }
        finally { Cleanup(root); }
    }
}
