using System.Diagnostics;
using Edr.Core;

namespace Edr.Tray.Services;

public sealed class WingetCheck(TrayState state)
{
    private Task<string?>? _task;
    private DateTime _next = DateTime.Now.AddSeconds(45);
    private bool _loaded;

    public bool Running => _task is { IsCompleted: false };
    public DateTime? LastChecked { get; private set; }
    public string LastProblem { get; private set; } = "";

    public void CheckSoon(TimeSpan delay) => _next = DateTime.Now + delay;

    public void CheckNow()
    {
        if (Running) return;
        _next = DateTime.MinValue;
        Tick();
    }

    private DateTime? LastOkAt()
    {
        if (LastChecked is { } c) return c;
        try { return File.Exists(state.Paths.WingetFile) ? File.GetLastWriteTime(state.Paths.WingetFile) : null; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    private void LoadSaved()
    {
        _loaded = true;
        try
        {
            if (!File.Exists(state.Paths.WingetFile)) return;
            var when = File.GetLastWriteTime(state.Paths.WingetFile);
            if (DateTime.Now - when > TimeSpan.FromDays(7)) return;
            LastChecked = when;
            state.SetPatchResults(WingetParser.ToEvents(WingetParser.Parse(File.ReadAllLines(state.Paths.WingetFile)), when), when);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    public static readonly TimeSpan Overdue = TimeSpan.FromDays(3);
    private readonly DateTime _started = DateTime.Now;

    public static string OverdueProblem(DateTime? lastOk, DateTime started, DateTime now) =>
        now - started < TimeSpan.FromHours(1) ? ""
        : lastOk is null ? (now - started > Overdue ? "no successful winget check since the dashboard started, more than 3 days ago" : "")
        : now - lastOk.Value > Overdue ? $"the last successful winget check was on {lastOk.Value:yyyy-MM-dd}, more than 3 days ago" : "";

    public void Tick()
    {
        if (!_loaded) LoadSaved();
        if (_task is null && LastProblem.Length == 0 && OverdueProblem(LastOkAt(), _started, DateTime.Now) is { Length: > 0 } late) LastProblem = late;
        if (_task is not null)
        {
            if (!_task.IsCompleted) return;
            var output = _task.IsCompletedSuccessfully ? _task.Result : null;
            _task = null;
            if (output is null) { LastProblem = "winget could not be run (is App Installer installed?)"; return; }
            var read = WingetParser.Read(output.Split('\n'));
            LastProblem = read.Readable ? "" : "winget's list of updates could not be read (unexpected column layout), so app updates may be missing here";
            try { File.WriteAllText(state.Paths.WingetFile, output); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            LastChecked = DateTime.Now;
            state.SetPatchResults(WingetParser.ToEvents(read.Apps, DateTime.Now), DateTime.Now);
            return;
        }
        if (DateTime.Now < _next) return;
        _next = EdrConfig.ScanSlots(state.Config.ScanTimes, DateTime.Now).Next;
        _task = Task.Run(Run);
    }

    private static string? Run() => Winget(300_000, "upgrade", "--accept-source-agreements", "--disable-interactivity");

    public static string? Show(string id) =>
        ActionBuilder.IsValidWingetId(id) ? Winget(60_000, "show", "--id", id, "-e", "--accept-source-agreements", "--disable-interactivity") : null;

    private static string? Winget(int timeoutMs, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo("winget.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, StandardOutputEncoding = System.Text.Encoding.UTF8 };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) return null;
            var o = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs)) { Edr.Core.Native.ProcessKill.Tree(p); return null; }
            return o.Wait(TimeSpan.FromSeconds(10)) ? o.Result : null;
        }
        catch (System.ComponentModel.Win32Exception) { return null; }
    }
}
