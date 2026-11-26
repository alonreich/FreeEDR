using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Edr.Core.Native;

namespace Edr.Core;

public static class Forensics
{
    public const string User = "admin";
    public const string Url = "https://127.0.0.1:8889/";
    public const int GuiPort = 8889;
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";

    public sealed record Prepared(bool Ok, string Password, string Message);

    public static string NewPassword()
    {
        var chars = RandomNumberGenerator.GetItems<char>(Alphabet, 20);
        return string.Join('-', Enumerable.Range(0, 4).Select(i => new string(chars, i * 5, 5)));
    }

    public static string MergeJson(string datastore)
    {
        var o = new JsonObject
        {
            ["Client"] = new JsonObject
            {
                ["server_urls"] = new JsonArray("https://localhost:8000/"), ["use_self_signed_ssl"] = true,
                ["writeback_windows"] = Path.Combine(datastore, "Velociraptor.writeback.%NONCE%.yaml"), ["tempdir_windows"] = Path.Combine(datastore, "temp"),
            },
            ["API"] = new JsonObject { ["bind_address"] = "127.0.0.1" },
            ["GUI"] = new JsonObject { ["bind_address"] = "127.0.0.1", ["bind_port"] = GuiPort, ["initial_users"] = null },
            ["Frontend"] = new JsonObject { ["hostname"] = "localhost", ["bind_address"] = "127.0.0.1", ["bind_port"] = 8000 },
            ["Monitoring"] = new JsonObject { ["bind_address"] = "127.0.0.1" },
            ["Datastore"] = new JsonObject { ["implementation"] = "FileBaseDataStore", ["location"] = datastore, ["filestore_directory"] = datastore },
        };
        return JsonFile.ToText(o, indented: false);
    }

    public static bool LocalOnly(string serverYaml)
    {
        var binds = System.Text.RegularExpressions.Regex.Matches(serverYaml, @"(?m)^\s*bind_address:\s*(\S+)\s*$").Select(m => m.Groups[1].Value.Trim('"', '\'')).ToList();
        return binds.Count > 0 && binds.All(b => b is "127.0.0.1" or "localhost" or "::1");
    }

    public static bool Running(EdrPaths paths) => Win32.ProcessSnapshot().Values.Any(p => Ps.Eq(p.Path, paths.VelociraptorExe));

    public static Prepared Prepare(EdrPaths paths, bool adminOnly = true)
    {
        var exe = paths.VelociraptorExe;
        if (!File.Exists(exe)) return new(false, "", "Velociraptor is not installed.");
        if (Running(paths)) return new(false, "", "Velociraptor is already running. Close its window first, then start it again to get a new password.");
        var ds = paths.VelociraptorDataDir;
        if (adminOnly) AdminOnly.Directory(ds); else Directory.CreateDirectory(ds);
        Directory.CreateDirectory(Path.Combine(ds, "temp"));
        var server = Path.Combine(ds, "server.config.yaml");
        var client = Path.Combine(ds, "client.config.yaml");

        var yaml = File.Exists(server) ? File.ReadAllText(server) : "";
        if (yaml.Length == 0 || !LocalOnly(yaml))
        {
            var (rc, text, err) = Stdout(exe, ["--nobanner", "config", "generate", "--merge", MergeJson(ds)], ds);
            if (rc != 0 || !text.Contains("GUI:", StringComparison.Ordinal) || !LocalOnly(text)) return new(false, "", $"Velociraptor could not create its configuration (exit {rc}): {Last(err)}");
            if (File.Exists(server)) File.Move(server, server + $".old-{DateTime.Now:yyyyMMddHHmmss}", true);
            Write(server, text, adminOnly);
            JsonFile.TryDelete(client);
        }
        if (!File.Exists(client))
        {
            var (rc, text, err) = Stdout(exe, ["--nobanner", "--config", server, "config", "client"], ds);
            if (rc != 0 || text.Trim().Length == 0) return new(false, "", $"Velociraptor could not create its client configuration (exit {rc}): {Last(err)}");
            Write(client, text, adminOnly);
        }

        var password = NewPassword();
        var r = ConsoleInput.Run(exe, ["--nobanner", "--config", server, "user", "add", "--role", "administrator", User], password, "password:", 60, ds);
        if (!r.Started || r.Exit != 0 || r.Error.Length > 0)
            return new(false, "", $"Velociraptor's sign-in could not be set (exit {r.Exit}{(r.Error.Length > 0 ? ", " + r.Error : "")}): {Last(r.Output)}");
        return new(true, password, "");
    }

    public static readonly TimeSpan SessionLimit = TimeSpan.FromHours(2);
    public const string WatchSwitch = "--velociraptor-watch";

    public static int Start(EdrPaths paths)
    {
        var psi = new ProcessStartInfo(paths.VelociraptorExe) { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Minimized, WorkingDirectory = paths.VelociraptorDataDir };
        foreach (var a in new[] { "gui", "--datastore", paths.VelociraptorDataDir, "--nobrowser" }) psi.ArgumentList.Add(a);
        try { using var p = Process.Start(psi); return p?.Id ?? 0; }
        catch (System.ComponentModel.Win32Exception) { return 0; }
    }

    public static bool IsVelociraptor(EdrPaths paths, int pid) =>
        Win32.ProcessSnapshot().TryGetValue(pid, out var p) && Ps.Eq(p.Path, paths.VelociraptorExe);

    public static bool Watch(EdrPaths paths, int pid, TimeSpan limit, Action<string> log)
    {
        if (!IsVelociraptor(paths, pid)) { log($"Velociraptor watch: process {pid} is not {paths.VelociraptorExe}; nothing done"); return false; }
        try
        {
            using var p = Process.GetProcessById(pid);
            if (!p.WaitForExit(limit))
            {
                ProcessKill.Tree(p);
                p.WaitForExit(30_000);
                log($"Velociraptor closed after {limit.TotalHours:0.#} hours (session limit)");
            }
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
        var revoked = Revoke(paths);
        log(revoked ? "Velociraptor's one-time password was revoked" : "Velociraptor's one-time password could not be revoked; it is replaced the next time Velociraptor starts");
        return revoked;
    }

    public static bool Revoke(EdrPaths paths)
    {
        var server = Path.Combine(paths.VelociraptorDataDir, "server.config.yaml");
        if (!File.Exists(paths.VelociraptorExe) || !File.Exists(server) || Running(paths)) return false;
        var r = ConsoleInput.Run(paths.VelociraptorExe, ["--nobanner", "--config", server, "user", "add", "--role", "administrator", User], NewPassword(), "password:", 60, paths.VelociraptorDataDir);
        return r.Started && r.Exit == 0 && r.Error.Length == 0;
    }

    private static void Write(string file, string text, bool adminOnly)
    {
        if (adminOnly) AdminOnly.WriteAllBytes(file, Encoding.UTF8.GetBytes(text));
        else File.WriteAllText(file, text, JsonFile.Utf8NoBom);
    }

    private static string Last(string text) => text.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.Length > 0) ?? "";

    private static (int Exit, string Output, string Error) Stdout(string exe, IEnumerable<string> args, string workDir)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = workDir };
        foreach (var a in args) psi.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEndAsync();
            var e = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(60_000)) return (-1, "", "timeout");
            return (p.ExitCode, o.Wait(5000) ? o.Result : "", e.Wait(5000) ? e.Result : "");
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return (-1, "", ex.Message); }
    }
}
