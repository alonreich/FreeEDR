using System.Diagnostics;
using Edr.Core;

namespace Edr.Tray.Services;

public enum JobState { Queued, Running, Done, Failed, Cancelled }

public sealed class UpdateJob
{
    private readonly object _lock = new();
    private readonly List<string> _lines = [];
    public const int MaxLines = 400;

    public required string Name { get; init; }
    public required string Kind { get; init; }
    public required string File { get; init; }
    public required string[] Args { get; init; }
    public bool Elevated { get; init; }
    public string Display => $"{ActionBuilder.Quote(File)} {string.Join(' ', Args.Select(ActionBuilder.Quote))}";
    public JobState State { get; set; } = JobState.Queued;
    public string Result { get; set; } = "";
    public int ExitCode { get; set; } = -1;
    public DateTime Queued { get; } = DateTime.Now;
    public DateTime? Started { get; set; }
    public DateTime? Ended { get; set; }
    public Func<UpdateJob, Task>? After { get; init; }
    internal Process? Process { get; set; }

    public void Add(string line)
    {
        var clean = line.Replace("\r", "").TrimEnd();
        if (clean.Trim().Length == 0 || clean.All(c => c is '-' or '\\' or '|' or '/' or ' ' or '█' or '▒')) return;
        lock (_lock)
        {
            _lines.Add(clean);
            if (_lines.Count > MaxLines) _lines.RemoveRange(0, _lines.Count - MaxLines);
        }
    }

    public IReadOnlyList<string> Lines { get { lock (_lock) return _lines.ToList(); } }

    public string LastLine
    {
        get
        {
            lock (_lock)
                return _lines.LastOrDefault(l => !l.StartsWith("  ", StringComparison.Ordinal)) ?? _lines.LastOrDefault() ?? "";
        }
    }

    public string StatusText => State switch
    {
        JobState.Queued => "Waiting for its turn",
        JobState.Running => LastLine.Length > 0 ? ModelBuilder.Short(LastLine, 140) : "Starting...",
        JobState.Done => Result.Length > 0 ? Result : "Done",
        JobState.Failed => Result.Length > 0 ? Result : "Failed",
        _ => "Cancelled",
    };
}

public sealed class UpdateJobs
{
    private readonly List<UpdateJob> _jobs = [];
    private readonly object _lock = new();
    private bool _pumping;

    public event Action? Changed;

    public IReadOnlyList<UpdateJob> All { get { lock (_lock) return _jobs.ToList(); } }

    public bool Busy => All.Any(j => j.State is JobState.Queued or JobState.Running);

    public bool IsQueued(string name) => All.Any(j => j.State is JobState.Queued or JobState.Running && Ps.Eq(j.Name, name));

    public void Enqueue(UpdateJob job)
    {
        lock (_lock) _jobs.Add(job);
        Changed?.Invoke();
        Pump().Observe();
    }

    public void ClearFinished()
    {
        lock (_lock) _jobs.RemoveAll(j => j.State is JobState.Done or JobState.Failed or JobState.Cancelled);
        Changed?.Invoke();
    }

    public void Cancel(UpdateJob job)
    {
        if (job.State != JobState.Queued) return;
        job.State = JobState.Cancelled;
        job.Ended = DateTime.Now;
        Changed?.Invoke();
    }

    private async Task Pump()
    {
        lock (_lock)
        {
            if (_pumping) return;
            _pumping = true;
        }
        try
        {
            while (true)
            {
                UpdateJob? next;
                lock (_lock) next = _jobs.FirstOrDefault(j => j.State == JobState.Queued);
                if (next is null) return;
                await RunOne(next);
                if (next.After is { } after)
                {
                    try { await after(next); }
                    catch (Exception e) when (e is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
                    {
                        next.Add($"Checking the result failed: {e.Message}");
                    }
                }
                Changed?.Invoke();
            }
        }
        finally { lock (_lock) _pumping = false; }
    }

    private async Task RunOne(UpdateJob job)
    {
        job.State = JobState.Running;
        job.Started = DateTime.Now;
        job.Add($"> {job.Display}");
        Changed?.Invoke();
        try
        {
            ProcessStartInfo psi;
            if (job.Elevated) psi = new ProcessStartInfo(job.File) { UseShellExecute = true, Verb = "runas" };
            else
            {
                psi = new ProcessStartInfo(job.File)
                {
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                    StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8,
                };
                psi.Environment["PYTHONIOENCODING"] = "utf-8";
                psi.Environment["PIP_NO_INPUT"] = "1";
            }
            foreach (var a in job.Args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) throw new InvalidOperationException("the program did not start");
            job.Process = p;
            Task pumpOut = Task.CompletedTask, pumpErr = Task.CompletedTask;
            if (!job.Elevated)
            {
                pumpOut = ReadAll(p.StandardOutput, job);
                pumpErr = ReadAll(p.StandardError, job);
            }
            else job.Add("Running as administrator in its own window: its output is shown there.");
            await p.WaitForExitAsync();
            await Task.WhenAll(pumpOut, pumpErr);
            job.ExitCode = p.ExitCode;
            job.State = p.ExitCode == 0 ? JobState.Done : JobState.Failed;
            if (job.State == JobState.Failed && job.Result.Length == 0) job.Result = FailureReason(job);
        }
        catch (System.ComponentModel.Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            job.State = JobState.Failed;
            job.Result = "The administrator approval was declined, so nothing was changed.";
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            job.State = JobState.Failed;
            job.Result = job.Kind == "pip"
                ? $"Python could not be started ({ActionBuilder.Quote(job.File)}): {e.Message}. Install Python from python.org or the Microsoft Store, then try again."
                : $"{Path.GetFileName(job.File)} could not be started: {e.Message}.";
            job.Add(job.Result);
        }
        finally
        {
            job.Process = null;
            job.Ended = DateTime.Now;
        }
    }

    private async Task ReadAll(StreamReader r, UpdateJob job)
    {
        var buf = new char[2048];
        var sb = new System.Text.StringBuilder();
        var last = DateTime.MinValue;
        while (true)
        {
            int n;
            try { n = await r.ReadAsync(buf); }
            catch (IOException) { break; }
            if (n <= 0) break;
            for (var i = 0; i < n; i++)
            {
                var c = buf[i];
                if (c is '\n' or '\r')
                {
                    if (sb.Length > 0) { job.Add(sb.ToString()); sb.Clear(); }
                    continue;
                }
                sb.Append(c);
            }
            if (DateTime.Now - last > TimeSpan.FromMilliseconds(400)) { last = DateTime.Now; Changed?.Invoke(); }
        }
        if (sb.Length > 0) job.Add(sb.ToString());
    }

    public static string FailureReason(UpdateJob job)
    {
        var lines = job.Lines;
        var err = lines.LastOrDefault(l => l.StartsWith("ERROR:", StringComparison.OrdinalIgnoreCase))
                  ?? lines.LastOrDefault(l => l.Contains("error", StringComparison.OrdinalIgnoreCase) && !l.StartsWith('>'));
        if (job.Kind == "pip")
        {
            if (lines.Any(l => l.Contains("No module named pip", StringComparison.OrdinalIgnoreCase)))
                return "This Python has no pip. Run \"python -m ensurepip --upgrade\" once, then try again.";
            if (lines.Any(l => l.Contains("Access is denied", StringComparison.OrdinalIgnoreCase) || l.Contains("WinError 5", StringComparison.Ordinal)))
                return "A file is in use or protected: close programs that use this Python (editors, notebooks, servers) and try again.";
            if (lines.Any(l => l.Contains("No matching distribution", StringComparison.OrdinalIgnoreCase)))
                return "pip found no fixed version for this Python version (the fix may need a newer Python).";
            if (lines.Any(l => l.Contains("No suitable Python runtime", StringComparison.OrdinalIgnoreCase) || l.Contains("Python was not found", StringComparison.OrdinalIgnoreCase)))
                return "That Python version is no longer installed. The next scan updates the list.";
        }
        return err is not null ? ModelBuilder.Short(err, 200) : $"It stopped with exit code {job.ExitCode}.";
    }
}
