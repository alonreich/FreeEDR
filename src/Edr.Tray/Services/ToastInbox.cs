using Edr.Core;

namespace Edr.Tray.Services;

public static class ToastInbox
{
    public const int MaxLines = 20;

    public static string FileOf(EdrPaths paths) => Path.Combine(paths.LocalDir, ToastLink.ActivationFileName);

    public static void Add(EdrPaths paths, string link, Action<string> log)
    {
        if (link.Length > ToastLink.MaxArgs * 4) return;
        try
        {
            Directory.CreateDirectory(paths.LocalDir);
            File.AppendAllText(FileOf(paths), link.Replace("\r", " ").Replace("\n", " ") + Environment.NewLine);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { log($"Notification click could not be passed to the dashboard: {e.Message}"); }
    }

    public static List<string> Take(EdrPaths paths, Action<string> log)
    {
        var f = FileOf(paths);
        try
        {
            if (!File.Exists(f)) return [];
            var lines = File.ReadAllLines(f).Where(l => l.Trim().Length > 0).TakeLast(MaxLines).ToList();
            File.Delete(f);
            return lines;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { log($"Notification clicks could not be read: {e.Message}"); return []; }
    }
}
