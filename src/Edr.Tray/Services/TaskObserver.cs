using System.Runtime.CompilerServices;

namespace Edr.Tray.Services;

public static class TaskObserver
{
    private static volatile Action<string> _log = _ => { };
    private static volatile Action<string>? _notify;

    public static void Configure(Action<string> log, Action<string>? notify = null)
    {
        ArgumentNullException.ThrowIfNull(log);
        _log = log;
        _notify = notify;
    }

    public static void ShowFailuresWith(Action<string>? notify) => _notify = notify;

    public static void Observe(this Task task, [CallerArgumentExpression(nameof(task))] string what = "")
    {
        ArgumentNullException.ThrowIfNull(task);
        if (task.IsCompletedSuccessfully || task.IsCanceled) return;
        task.ContinueWith(static (t, state) => Report((string)state!, t.Exception!), what, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    public static void ReportUnobserved(AggregateException e) => Report("background task", e);

    private static void Report(string what, AggregateException e)
    {
        var inner = e.Flatten().InnerExceptions;
        if (inner.All(x => x is OperationCanceledException)) return;
        var first = inner.FirstOrDefault() ?? e;
        _log($"Background work failed ({what}): {first.GetType().Name}: {first.Message}{Environment.NewLine}{first.StackTrace}");
        try { _notify?.Invoke("Something went wrong. Try again; if it keeps failing, Settings > Troubleshoot > Open logs shows the details."); }
        catch (InvalidOperationException n) { _log($"Could not show the failure of {what}: {n.Message}"); }
    }
}
