using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace Edr.Core;

public static class DefenderFileScan
{
    public sealed record Result(bool Started, bool TimedOut, int Exit, string Output);

    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(10);

    public static string Exe => Path.Combine(EdrPaths.ProgramFiles, "Windows Defender", "MpCmdRun.exe");

    public static ProcessStartInfo StartInfo(string mp, string file)
    {
        var psi = new ProcessStartInfo(mp)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in new[] { "-Scan", "-ScanType", "3", "-File", file }) psi.ArgumentList.Add(a);
        return psi;
    }

    public static async Task<Result> Run(string file)
    {
        var mp = Exe;
        if (!File.Exists(mp) || !File.Exists(file) || !Path.IsPathFullyQualified(file)) return new(false, false, -1, "");
        try
        {
            using var p = Process.Start(StartInfo(mp, file));
            if (p is null) return new(false, false, -1, "");
            var outTask = p.StandardOutput.ReadToEndAsync();
            var errTask = p.StandardError.ReadToEndAsync();
            using var cts = new CancellationTokenSource(Timeout);
            try { await p.WaitForExitAsync(cts.Token); }
            catch (OperationCanceledException)
            {
                Native.ProcessKill.Tree(p);
                return new(true, true, -1, "");
            }
            return new(true, false, p.ExitCode, ((await outTask) + "\n" + (await errTask)).Trim());
        }
        catch (Win32Exception) { return new(false, false, -1, ""); }
    }

    public static string Describe(Result r, string file)
    {
        if (!r.Started) return "Microsoft Defender's scanner (MpCmdRun.exe) could not be started, or the file no longer exists.";
        if (r.TimedOut) return $"Microsoft Defender did not finish scanning {Path.GetFileName(file)} within {Timeout.TotalMinutes:0} minutes; the scan was stopped.";
        var lines = r.Output.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
        if (r.Exit == 2)
            return $"Microsoft Defender found a threat in {Path.GetFileName(file)}. Open Windows Security > Virus & threat protection to see what it did." +
                   (lines.Count > 0 ? $" ({ModelBuilder.Short(string.Join(" ", lines.TakeLast(3)), 300)})" : "");
        if (r.Exit == 0) return $"Microsoft Defender scanned {Path.GetFileName(file)} and found no threats.";
        return $"Microsoft Defender could not scan {Path.GetFileName(file)} (code {r.Exit})." + (lines.Count > 0 ? $" {ModelBuilder.Short(lines[^1], 300)}" : "");
    }
}
