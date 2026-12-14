using System.ComponentModel;
using System.Diagnostics;
using Avalonia.Threading;
using Edr.Core;

namespace Edr.Tray.Services;

public enum UpdatePhase { Idle, Checking, UpToDate, Available, Downloading, Ready, Installing, Failed }

public sealed class AppUpdater
{
    private static readonly TimeSpan Every = TimeSpan.FromHours(24);
    private readonly AppRelease _release;
    private readonly Preferences _prefs;
    private DateTime _next;
    private DateTime _purgeAt = DateTime.Now.AddMinutes(2);
    private bool _interruptedChecked;
    private CancellationTokenSource? _cts;

    public static string DownloadProblem(Exception e) => e switch
    {
        HttpRequestException => "GitHub could not be reached",
        UnauthorizedAccessException => "FreeEDR may not write to its download folder",
        InvalidDataException => "the downloaded file was damaged",
        _ => "the download stopped or the disk is full",
    };

    public AppUpdater(EdrPaths paths, Preferences prefs)
    {
        _release = new AppRelease(paths);
        _prefs = prefs;
        var last = Ps.ToDate(prefs.LastUpdateCheck);
        _next = last is { } l && DateTime.Now - l < Every ? l + Every : DateTime.Now.AddMinutes(3);
        Installed = _release.InstalledText();
        var marker = _release.PendingUpgrade();
        if (marker is not null)
            Interrupted = $"An update of FreeEDR{(marker.Str("to").Length > 0 ? " to " + marker.Str("to") : "")} did not finish (for example the PC restarted while Setup ran). " +
                          "Run FreeEDR Setup again: it finishes the update, or puts your previous version back from the backup it made.";
        Task.Run(_release.PurgeInstalled).Observe();
    }

    public string? Interrupted { get; private set; }

    public string Installed { get; private set; }
    public bool DevInstall => Installed.Length == 0 || AppVersion.IsDev(Installed);
    public UpdatePhase Phase { get; private set; } = UpdatePhase.Idle;
    public AppUpdateInfo? Info { get; private set; }
    public string Message { get; private set; } = "";
    public long Done { get; private set; }
    public long Total { get; private set; }
    public DateTime? LastCheck => Ps.ToDate(_prefs.LastUpdateCheck);
    public bool Busy => Phase is UpdatePhase.Checking or UpdatePhase.Downloading or UpdatePhase.Installing;
    public bool Skipped => Info is { } i && _prefs.SkippedVersion == i.Latest.ToString();

    public event Action? Changed;
    public Action<AppUpdateInfo>? Found { get; set; }

    private void Set(UpdatePhase phase, string message)
    {
        Phase = phase;
        Message = message;
        Dispatcher.UIThread.Post(() => Changed?.Invoke());
    }

    public void Tick()
    {
        if (!Busy && DateTime.Now >= _purgeAt)
        {
            _purgeAt = DateTime.Now.AddHours(6);
            Task.Run(_release.PurgeInstalled).Observe();
        }
        if (Interrupted is not null && !_interruptedChecked && !Busy)
        {
            _interruptedChecked = true;
            if (_prefs.UpdateCheck && !DevInstall)
            {
                Check(manual: true).Observe();
                return;
            }
        }
        if (Busy || DateTime.Now < _next) return;
        _next = DateTime.Now + Every;
        if (!_prefs.UpdateCheck || DevInstall) return;
        Check(manual: false).Observe();
    }

    public async Task Check(bool manual)
    {
        if (Busy) return;
        Installed = _release.InstalledText();
        Set(UpdatePhase.Checking, "Checking GitHub for a new FreeEDR release...");
        var reinstall = Interrupted is not null;
        var (info, msg, reached) = await Task.Run(() => _release.Check(reinstall: reinstall));
        _prefs.LastUpdateCheck = DateTime.Now.ToString("s");
        if (info is null)
        {
            Info = null;
            Set(reached ? UpdatePhase.UpToDate : UpdatePhase.Failed, msg);
            if (!reached) _next = DateTime.Now + TimeSpan.FromHours(2);
            return;
        }
        Info = info;
        var path = _release.SetupPath(info);
        if (File.Exists(path)) Set(UpdatePhase.Ready, $"FreeEDR {info.Latest} is downloaded and ready to install.");
        else Set(UpdatePhase.Available, msg);
        if (!manual && !Skipped && _prefs.NotifiedVersion != info.Latest.ToString())
        {
            _prefs.NotifiedVersion = info.Latest.ToString();
            Dispatcher.UIThread.Post(() => Found?.Invoke(info));
        }
    }

    public void Skip()
    {
        if (Info is null) return;
        _prefs.SkippedVersion = Info.Latest.ToString();
        Set(Phase, $"FreeEDR {Info.Latest} is skipped: you are not reminded of it again. A later version is offered as usual.");
    }

    public void Unskip()
    {
        _prefs.SkippedVersion = "";
        Set(Phase, Message);
    }

    public void Cancel() => _cts?.Cancel();

    public async Task<bool> DownloadAndInstall()
    {
        if (Busy || Info is not { } info) return false;
        if (await Task.Run(() => _release.AutoInstallBlocker(info)) is { } blocked)
        {
            Set(UpdatePhase.Failed, $"{blocked} Nothing was changed.");
            return false;
        }
        var cts = _cts = new CancellationTokenSource();
        string setup;
        try
        {
            Done = 0; Total = info.Size;
            Set(UpdatePhase.Downloading, $"Downloading FreeEDR {info.Latest} ({AppRelease.Describe(info.Size)})...");
            var shown = DateTime.MinValue;
            var progress = new Progress<(long Done, long Total)>(p =>
            {
                Done = p.Done; Total = p.Total;
                if (DateTime.Now - shown < TimeSpan.FromMilliseconds(300) && p.Done < p.Total) return;
                shown = DateTime.Now;
                Changed?.Invoke();
            });
            setup = await Task.Run(() => _release.Download(info, progress, cts.Token));
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            Set(UpdatePhase.Available, "Download stopped. What was downloaded is kept: the next try continues from there.");
            return false;
        }
        catch (OperationCanceledException)
        {
            Set(UpdatePhase.Failed, "The update was not downloaded: the connection to GitHub timed out. What was downloaded is kept: try again later and it continues from there.");
            return false;
        }
        catch (Exception e) when (e is IOException or HttpRequestException or InvalidDataException or UnauthorizedAccessException)
        {
            Set(UpdatePhase.Failed, $"The update was not downloaded: {DownloadProblem(e)}. Nothing was changed; try again later.");
            return false;
        }
        finally { _cts = null; cts.Dispose(); }

        if (await Task.Run(() => _release.SignatureMissing(info, setup)))
        {
            Set(UpdatePhase.Ready, $"FreeEDR {info.Latest} is downloaded, but its update signature could not be fetched from GitHub (offline, or a proxy blocks it). " +
                                   "The download is kept and nothing was changed: try Install again later.");
            return false;
        }
        var (ok, verdict, lockHandle) = await Task.Run(() => _release.Verify(info, setup));
        if (!ok || lockHandle is null)
        {
            JsonFile.TryDelete(setup);
            Set(UpdatePhase.Failed, $"{verdict} Nothing was changed.");
            return false;
        }
        lockHandle.Dispose();
        Set(UpdatePhase.Installing, $"{verdict} Confirm the administrator prompt: FreeEDR's helper copies the installer to an administrator-only folder, checks it again and starts Setup. The dashboard closes while Setup runs and comes back by itself.");
        var cmd = new System.Text.Json.Nodes.JsonObject
        {
            ["action"] = UpdateStage.Action, ["file"] = setup, ["tag"] = info.Tag, ["asset"] = info.Asset, ["sha256"] = info.Sha256, ["user"] = Environment.UserName,
        };
        var exit = await RunHelper(cmd);
        if (exit is null)
        {
            Set(UpdatePhase.Ready, $"Installation cancelled at the administrator prompt. Nothing was changed: FreeEDR {info.Latest} stays ready to install.");
            return false;
        }
        if (exit == 4)
        {
            Set(UpdatePhase.Ready, $"Installation cancelled in FreeEDR's confirmation window. Nothing was changed: FreeEDR {info.Latest} stays ready to install.");
            return false;
        }
        if (exit != 0)
        {
            Set(UpdatePhase.Failed, "FreeEDR's helper did not start Setup (the installer did not pass its checks again, or it could not be started). engine.log has the details. Nothing was changed.");
            return false;
        }
        var setupName = Path.GetFileNameWithoutExtension(setup);
        Task.Run(async () =>
        {
            var until = DateTime.Now.AddHours(3);
            while (DateTime.Now < until && Process.GetProcessesByName(setupName).Length > 0) await Task.Delay(3000);
            Installed = _release.InstalledText();
            if (AppVersion.Parse(Installed) is { } now && now >= info.Latest && _release.PendingUpgrade() is null)
            {
                JsonFile.TryDelete(setup);
                JsonFile.TryDelete(AppRelease.SignaturePath(setup));
                Interrupted = null;
                Set(UpdatePhase.UpToDate, $"FreeEDR {Installed} is installed.");
            }
            else Set(UpdatePhase.Ready, $"Setup ended without installing {info.Latest} (cancelled, or it did not pass its checks and the previous version was kept). install.log has the details; you can try again.");
        }).Observe();
        return true;
    }

    private async Task<int?> RunHelper(System.Text.Json.Nodes.JsonObject cmd)
    {
        var exe = _release.ControlPath;
        var b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(JsonFile.ToText(cmd, indented: false)));
        try
        {
            var psi = new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" };
            psi.ArgumentList.Add("--payload");
            psi.ArgumentList.Add(b64);
            using var p = Process.Start(psi);
            if (p is null) return 3;
            await p.WaitForExitAsync();
            return p.ExitCode;
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return null; }
        catch (Win32Exception) { return 3; }
    }

    public string? InstalledNotes() => _release.InstalledNotes();

    public string? NotesSince(Version? since) => _release.NotesSinceInstalled(since);
}
