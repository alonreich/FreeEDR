using System.Security.Principal;
using System.Text.Json.Nodes;
using Edr.Core.Native;
using Xunit;

namespace Edr.Core.Tests;

internal static class TestAccount
{
    public static bool Elevated { get; } = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    public static bool IsSystem { get; } = WindowsIdentity.GetCurrent().User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;

    public static Func<SecurityIdentifier, bool> OwnsTestPipes(WindowsIdentity me) =>
        o => o == me.User || (Elevated && o.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));

    public static void SkipIfSandboxCannotStartHere(Sandbox.Result r)
    {
        if (IsSystem) return;
        if (r.Started && r.Output.Length == 0 && r.Exit != 0)
            Assert.Skip($"the sandboxed program did not start (exit 0x{r.Exit:X8}); FreeEDR runs the sandbox as SYSTEM or unelevated interactive desktop");
    }
}

internal sealed class FixtureSigners : ISignerLookup
{
    private readonly Dictionary<string, string?> _map = new(StringComparer.OrdinalIgnoreCase);
    private readonly ISignerLookup? _live;
    private readonly string _file;

    public FixtureSigners(string fixtureDir, bool record)
    {
        _file = Path.Combine(fixtureDir, "signers.json");
        _live = record ? new AuthenticodeSigners() : null;
        if (!record && File.Exists(_file) && JsonNode.Parse(File.ReadAllText(_file)) is JsonObject o)
            foreach (var (k, v) in o) _map[k] = v?.GetValue<string>();
    }

    public string? SignerOf(string path)
    {
        if (_live is null) return _map.TryGetValue(path, out var s) ? s : null;
        var got = _live.SignerOf(path);
        if (got is not null) _map[path] = got;
        return got;
    }

    public void Save(string sourceDir)
    {
        var o = new JsonObject();
        foreach (var (k, v) in _map.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)) o[k] = v;
        File.WriteAllText(Path.Combine(sourceDir, "signers.json"), o.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }) + "\n");
    }
}

internal sealed class ClipboardManagers : IDisposable
{
    public static readonly string[] Names = ["Ditto"];

    private readonly List<string> _stopped = [];

    public static ClipboardManagers Pause()
    {
        var m = new ClipboardManagers();
        var session = System.Diagnostics.Process.GetCurrentProcess().SessionId;
        foreach (var p in Names.SelectMany(System.Diagnostics.Process.GetProcessesByName).Where(p => p.SessionId == session))
        {
            using (p)
            {
                string? exe;
                try { exe = p.MainModule?.FileName; }
                catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { continue; }
                if (exe is null) continue;
                try
                {
                    if (!(p.CloseMainWindow() && p.WaitForExit(3000))) { p.Kill(); p.WaitForExit(5000); }
                    m._stopped.Add(exe);
                }
                catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { }
            }
        }
        return m;
    }

    public void Dispose()
    {
        foreach (var exe in _stopped.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (System.Diagnostics.Process.GetProcessesByName(Path.GetFileNameWithoutExtension(exe)).Length > 0) continue;
            try { using var _ = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(exe)! }); }
            catch (System.ComponentModel.Win32Exception) { }
        }
    }
}
