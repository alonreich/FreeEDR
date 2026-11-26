using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using Edr.Core;

namespace Edr.Tray.Services;

public enum CommandResult { Done, Cancelled, Refused, Failed, TooLarge, Busy, Unconfirmed, Incomplete, Queued }

public sealed class Commands(TrayState state)
{
    private bool _busy;

    public bool Busy => _busy;

    public string LastMessage { get; private set; } = "";

    public Action? Slow { get; set; }

    public static readonly TimeSpan SlowAfter = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan GiveUpAfter = TimeSpan.FromMinutes(30);

    public static CommandResult FromExitCode(int code) => code switch
    {
        0 => CommandResult.Done, 2 => CommandResult.Refused, 4 => CommandResult.Cancelled, 6 => CommandResult.TooLarge,
        7 => CommandResult.Unconfirmed, 8 => CommandResult.Incomplete, 9 => CommandResult.Queued, _ => CommandResult.Failed,
    };

    public async Task<CommandResult> Admin(JsonObject cmd)
    {
        if (_busy) return CommandResult.Busy;
        if (cmd.Str("user").Length == 0) cmd["user"] = Environment.UserName;
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonFile.ToText(cmd, indented: false)));
        if (b64.Length > 30_000) return CommandResult.TooLarge;
        var exe = Path.Combine(state.Paths.BinDir, EdrPaths.ControlExe);
        if (!File.Exists(exe)) return CommandResult.Failed;
        _busy = true;
        try
        {
            var psi = new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" };
            psi.ArgumentList.Add("--payload");
            psi.ArgumentList.Add(b64);
            using var p = Process.Start(psi);
            if (p is null) return CommandResult.Failed;
            var exit = p.WaitForExitAsync();
            if (await Task.WhenAny(exit, Task.Delay(SlowAfter)) != exit)
            {
                Slow?.Invoke();
                if (await Task.WhenAny(exit, Task.Delay(GiveUpAfter - SlowAfter)) != exit) { state.Dirty = true; return CommandResult.Unconfirmed; }
            }
            state.Dirty = true;
            return FromExitCode(p.ExitCode);
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return CommandResult.Cancelled; }
        catch (Win32Exception) { return CommandResult.Failed; }
        finally { _busy = false; }
    }

    public async Task<CommandResult> Ops(IEnumerable<JsonObject?> ops)
    {
        var list = new List<JsonObject>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var o in ops)
            if (o is not null && seen.Add(string.Join(";", o.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key}={Ps.Str(kv.Value)}")))) list.Add(o);
        if (list.Count == 0) return CommandResult.Refused;
        var cmd = list.Count == 1 ? list[0] : new JsonObject { ["action"] = "batch", ["ops"] = new JsonArray(list.Select(o => (JsonNode)o).ToArray()) };
        var paths = state.Paths;
        var summary = await Task.Run(() => RequestSummary.Build(cmd, RequestSummary.LookupFor(paths)));
        if (!summary.Complete) return CommandResult.TooLarge;
        return await Admin(cmd);
    }

    public async Task<CommandResult> User(JsonObject cmd)
    {
        LastMessage = "";
        if (cmd.Str("user").Length == 0) cmd["user"] = Environment.UserName;
        var r = await EnginePipe.SendAsync(cmd, 5_000);
        if (r.Answered)
        {
            state.Dirty = true;
            LastMessage = r.Ok && r.Message == "done" ? "" : r.Message;
            return r.Ok ? CommandResult.Done : r.Failed ? CommandResult.Incomplete : CommandResult.Refused;
        }
        if (r.Unanswered) return CommandResult.Unconfirmed;
        try
        {
            CommandDrop.Write(state.Paths.InboxDir, cmd);
            state.Dirty = true;
            return r.Busy ? CommandResult.Done : CommandResult.Queued;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return await Admin(cmd); }
    }

    public static string Explain(CommandResult r) => r switch
    {
        CommandResult.Done => "Done. The lists update within a few seconds.",
        CommandResult.Cancelled => "Cancelled - Windows administrator approval was not given. Nothing was changed.",
        CommandResult.Refused => "FreeEDR refused this change (it would be too broad or is not valid). Nothing was changed.",
        CommandResult.TooLarge => $"Too many changes for one administrator approval (at most {RequestSummary.MaxLines}; a trusted app counts as one). Select fewer items and try again.",
        CommandResult.Busy => "Another administrator action is still in progress. Please wait for it to finish.",
        CommandResult.Unconfirmed => "The request was sent, but FreeEDR did not confirm it in time. It may still be carried out: check the lists in a minute before you try again.",
        CommandResult.Incomplete => "FreeEDR could not carry out all of this change. The reason is in All > Messages.",
        CommandResult.Queued => "The FreeEDR engine is not running, so nothing has changed yet. The request is saved and is carried out when the engine starts again (Settings > Advanced settings > Troubleshoot > Restart engine).",
        _ => "The change could not be completed. The engine log has the details (Settings > Open logs).",
    };
}

public static class Shell
{

    public static bool OpenUrl(string url)
    {
        if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return false;
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); return true; } catch (Win32Exception) { return false; }
    }

    public static bool OpenDocument(string path)
    {
        if (!File.Exists(path)) return false;
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); return true; }
        catch (Win32Exception) { return Notepad(path); }
    }

    public static bool ShowInExplorer(string path)
    {
        if (Directory.Exists(path))
        {
            var psi = new ProcessStartInfo(Path.Combine(EdrPaths.SystemRoot, "explorer.exe"));
            psi.ArgumentList.Add(path);
            try { Process.Start(psi); return true; } catch (Win32Exception) { return false; }
        }
        if (!File.Exists(path)) return false;
        var psiFile = new ProcessStartInfo(Path.Combine(EdrPaths.SystemRoot, "explorer.exe"));
        psiFile.ArgumentList.Add($"/select,{path}");
        try { Process.Start(psiFile); return true; } catch (Win32Exception) { return false; }
    }

    public static bool Notepad(string path)
    {
        if (!File.Exists(path)) return false;
        var psi = new ProcessStartInfo(Path.Combine(EdrPaths.System32, "notepad.exe"));
        psi.ArgumentList.Add(path);
        try { Process.Start(psi); return true; } catch (Win32Exception) { return false; }
    }

    public static bool Run(string file, IEnumerable<string> args)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, CreateNoWindow = false };
        foreach (var a in args) psi.ArgumentList.Add(a);
        try { Process.Start(psi); return true; } catch (Win32Exception) { return false; }
    }

    public static Process? Start(string file, IEnumerable<string> args, bool elevated = false)
    {
        var psi = elevated ? new ProcessStartInfo(file) { UseShellExecute = true, Verb = "runas" } : new ProcessStartInfo(file) { UseShellExecute = false, CreateNoWindow = false };
        foreach (var a in args) psi.ArgumentList.Add(a);
        try { return Process.Start(psi); } catch (Win32Exception) { return null; }
    }

    public enum LaunchResult { Started, Cancelled, Failed }

    private static LaunchResult Launch(ProcessStartInfo psi)
    {
        try { Process.Start(psi)?.Dispose(); return LaunchResult.Started; }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return LaunchResult.Cancelled; }
        catch (Win32Exception) { return LaunchResult.Failed; }
    }

    public static bool IsSafeSettingsUri(string uri) => Ps.Rx(@"^ms-settings:[a-z\-]+(\?[A-Za-z0-9._\-]{1,200})?$").IsMatch(uri);

    public static LaunchResult ProgramsAndFeatures()
    {
        var psi = new ProcessStartInfo(Path.Combine(EdrPaths.System32, "control.exe")) { UseShellExecute = true };
        psi.ArgumentList.Add("appwiz.cpl");
        return Launch(psi);
    }

    public static LaunchResult Uninstall(UninstallPlan plan)
    {
        switch (plan.Where)
        {
            case UninstallWhere.Pip:
            {
                var psi = new ProcessStartInfo(plan.File) { UseShellExecute = false, CreateNoWindow = false };
                foreach (var a in plan.Arguments.Split(' ', StringSplitOptions.RemoveEmptyEntries).TakeWhile(a => a != "-m").Concat(["-m", "pip", "uninstall", plan.Name])) psi.ArgumentList.Add(a);
                return Launch(psi);
            }
            case UninstallWhere.Program or UninstallWhere.WindowsFeature:
                if (!Path.IsPathRooted(plan.File) || !File.Exists(plan.File)) return LaunchResult.Failed;
                return Launch(new ProcessStartInfo(plan.File) { Arguments = plan.Arguments, UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(plan.File) ?? "" });
            default:
                if (!IsSafeSettingsUri(plan.File)) return LaunchResult.Failed;
                var r = Launch(new ProcessStartInfo(plan.File) { UseShellExecute = true });
                return r == LaunchResult.Failed && plan.File != Uninstaller.InstalledAppsUri ? Launch(new ProcessStartInfo(Uninstaller.InstalledAppsUri) { UseShellExecute = true }) : r;
        }
    }

    public static bool Elevated(string file, IEnumerable<string> args, bool minimized = false)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = true, Verb = "runas", WindowStyle = minimized ? ProcessWindowStyle.Minimized : ProcessWindowStyle.Normal };
        foreach (var a in args) psi.ArgumentList.Add(a);
        try { Process.Start(psi); return true; } catch (Win32Exception) { return false; }
    }
}
