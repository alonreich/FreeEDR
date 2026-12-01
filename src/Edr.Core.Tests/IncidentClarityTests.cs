using System.Text.Json.Nodes;
using Edr.Core;
using Edr.Core.Native;
using Xunit;

namespace Edr.Core.Tests;

public class IncidentClarityTests
{
    private static Rec R(JsonObject o) => new(o);

    [Fact]
    public void An_alert_shows_when_it_happened_and_says_when_it_was_read_late()
    {
        var e = R(new JsonObject { ["time"] = "2026-11-30 12:07:35", ["eventTime"] = "2026-11-28 09:15:02" });
        Assert.Equal("2026-11-28 09:15:02", ModelBuilder.WhenOf(e));
        Assert.Contains("read it later", ModelBuilder.NoticedLate(e));
        var sigma = R(new JsonObject { ["time"] = "2026-11-30 12:00:00", ["eventTime"] = "2026-11-30 11:58:00.123 +02:00" });
        Assert.Equal("2026-11-30 11:58:00", ModelBuilder.WhenOf(sigma));
        Assert.Equal("", ModelBuilder.NoticedLate(sigma));
        Assert.Equal("2026-11-30 12:00:00", ModelBuilder.WhenOf(R(new JsonObject { ["time"] = "2026-11-30 12:00:00" })));
    }

    [Fact]
    public void An_unknown_parent_is_named_from_an_earlier_alert_or_shown_as_closed()
    {
        var earlier = R(new JsonObject { ["blade"] = "realtime", ["sysmonId"] = 1, ["pid"] = "10648", ["process"] = @"C:\Tools\launcher.exe", ["eventTime"] = "2026-11-28 09:00:00", ["time"] = "2026-11-28 09:00:01" });
        var later = R(new JsonObject { ["blade"] = "realtime", ["sysmonId"] = 1, ["pid"] = "10648", ["process"] = @"C:\Tools\other.exe", ["eventTime"] = "2026-11-28 10:00:00", ["time"] = "2026-11-28 10:00:01" });
        var e = R(new JsonObject { ["blade"] = "realtime", ["sysmonId"] = 1, ["pid"] = "23624", ["parentPid"] = "10648", ["process"] = @"C:\x\pwsh.exe", ["parent"] = "", ["eventTime"] = "2026-11-28 09:30:00", ["time"] = "2026-11-30 12:07:35" });
        Assert.Equal(@"C:\Tools\launcher.exe", ModelBuilder.ParentGuess(e, [earlier, later]));
        Assert.Equal("", ModelBuilder.ParentGuess(e, [later]));
        var nodes = IncidentChain.Build(e);
        Assert.Contains(nodes, n => n.Kind == "process" && n.Title == "Process 10648" && n.Note.Contains("not record"));
        Assert.Contains(IncidentChain.Build(e, @"C:\Tools\launcher.exe"), n => n.Title == "launcher.exe");
    }

    [Fact]
    public void Words_in_a_Git_bash_command_line_or_a_text_search_are_not_tampering()
    {
        const string bash = @"C:\Program Files\Git\usr\bin\bash.exe";
        Assert.NotNull(Detection.BuiltInBenign("FreeEDR or Sysmon tampering", 1, bash, "bash -c \"python edit.py 'stop FreeEDR'\"", ""));
        Assert.NotNull(Detection.BuiltInBenign("Defender tampering", 1, bash, "bash -c \"echo Add-MpPreference -ExclusionPath\"", ""));
        Assert.Null(Detection.BuiltInBenign("Defender tampering", 1, $@"{EdrPaths.System32}\WindowsPowerShell\v1.0\powershell.exe", "Add-MpPreference -ExclusionPath C:\\x", ""));
        Assert.Null(Detection.BuiltInBenign("FreeEDR or Sysmon tampering", 1, $@"{EdrPaths.System32}\sc.exe", "sc stop FreeEDR", ""));
        Assert.Null(Detection.BuiltInBenign("FreeEDR or Sysmon tampering", 1, $@"{EdrPaths.System32}\bash.exe", "bash -c 'stop FreeEDR'", ""));
    }

    [Fact]
    public void Only_FreeEDRs_own_engine_exclusion_written_by_Defender_is_quiet()
    {
        var engine = Path.Combine(EdrPaths.DefaultRoot, "bin", EdrPaths.EngineExe);
        var msmpeng = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe";
        var own = $@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes\{engine} = DWORD (0x00000000)";
        Assert.NotNull(Detection.BuiltInBenign("Defender exclusion added", 13, msmpeng, own, "SetValue"));
        Assert.Null(Detection.BuiltInBenign("Defender exclusion added", 13, msmpeng, @"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\u\Downloads = DWORD (0x00000000)", "SetValue"));
        Assert.Null(Detection.BuiltInBenign("Defender exclusion added", 13, @"C:\Users\u\evil.exe", own, "SetValue"));
        Assert.Null(Detection.BuiltInBenign("Defender exclusion added", 13, msmpeng, own.Replace("FreeEDR-Engine.exe", "FreeEDR-Engine.exe.evil.exe"), "SetValue"));
    }

    [Fact]
    public void Windows_rundll32_as_SYSTEM_talking_to_Microsoft_is_information()
    {
        var rundll = $@"{EdrPaths.System32}\rundll32.exe";
        JsonObject Ev(string user) => new() { ["blade"] = "realtime", ["sysmonId"] = 3, ["process"] = rundll, ["user"] = user, ["destIp"] = "203.0.113.20" };
        Assert.True(ModelBuilder.IsWindowsTalkingToMicrosoft(R(Ev(@"NT AUTHORITY\SYSTEM")), "Microsoft Corporation, US", _ => "Microsoft Windows"));
        Assert.False(ModelBuilder.IsWindowsTalkingToMicrosoft(R(Ev(@"PC\someone")), "Microsoft Corporation, US", _ => "Microsoft Windows"));
        Assert.False(ModelBuilder.IsWindowsTalkingToMicrosoft(R(Ev(@"NT AUTHORITY\SYSTEM")), "Example Hosting, NL", _ => "Microsoft Windows"));
        Assert.False(ModelBuilder.IsWindowsTalkingToMicrosoft(R(Ev(@"NT AUTHORITY\SYSTEM")), "Microsoft Corporation, US", _ => null));
        var x = new EdrInputs { Owners = Rec.Parse("""{"203.0.113.20":{"name":"Microsoft Corporation","country":"US"}}""") };
        Assert.Equal("Microsoft Corporation, US", x.OwnerOf("203.0.113.20"));
        Assert.Equal("", x.OwnerOf("203.0.113.21"));
    }

    [Fact]
    public void Windows_files_signed_through_a_catalog_count_as_signed()
    {
        var rundll = $@"{EdrPaths.System32}\rundll32.exe";
        Assert.True(File.Exists(rundll));
        Assert.StartsWith("Microsoft", new AuthenticodeSigners().SignerOf(rundll));
        var tmp = Path.Combine(Path.GetTempPath(), $"freeedr-unsigned-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(tmp, [0x4D, 0x5A, 1, 2, 3]);
        try { Assert.Null(new AuthenticodeSigners().SignerOf(tmp)); }
        finally { File.Delete(tmp); }
    }
}
