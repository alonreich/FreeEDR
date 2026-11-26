using System.Text.Json.Nodes;
using Xunit;

namespace Edr.Core.Tests;

public class QaRound11Tests
{
    private sealed class NoSigners : ISignerLookup { public string? SignerOf(string path) => null; }

    private static JsonObject Op(string json) => (JsonObject)JsonNode.Parse(json)!;

    [Theory]
    [InlineData(@"C:\Users\*")]
    [InlineData(@"C:\Windows\*")]
    [InlineData(@"C:\Users\*\*.exe")]
    public void An_allow_for_every_user_profile_or_the_Windows_folder_is_not_specific(string pattern)
    {
        Assert.False(PatternRules.IsSpecific(pattern, "image"), $"'{pattern}' was accepted as a specific program pattern");
        Assert.False(PatternRules.IsValidOp(Op($$"""{"action":"exclude","blade":"realtime","rule":"*","image":{{JsonValue.Create(pattern).ToJsonString()}}}""")),
                     $"an every-rule realtime allow for '{pattern}' passed the engine's validation");
    }

    [Fact]
    public void An_every_rule_allow_for_all_user_profiles_does_not_hide_malware_in_Downloads()
    {
        var allow = Op("""{"id":"x","rule":"*","image":"C:\\Users\\*"}""");
        var hit = Detection.RealtimeExcluded([], [allow], "Startup entry added or changed (Run key)",
                                             @"C:\Users\bob\Downloads\invoice.exe", @"C:\Windows\explorer.exe", "invoice.exe", null, new NoSigners());
        Assert.Null(hit);
    }

    [Fact]
    public void A_folder_allow_does_not_cover_a_sibling_folder_with_the_same_prefix()
    {
        var folder = Op("""{"id":"f","prefix":"C:\\Tools"}""");
        Assert.NotNull(Detection.RealtimeExcluded([folder], [], "Startup entry added or changed (Run key)",
                                                  @"C:\Tools\a.exe", @"C:\Windows\explorer.exe", "a.exe", null, new NoSigners()));
        Assert.Null(Detection.RealtimeExcluded([folder], [], "Startup entry added or changed (Run key)",
                                               @"C:\ToolsEvil\stealer.exe", @"C:\Windows\explorer.exe", "stealer.exe", null, new NoSigners()));
    }

    [Theory]
    [InlineData(@"C:\Users\bob\*", "image")]
    [InlineData(@"C:\Users\*\Downloads\*", "image")]
    [InlineData(@"C:\Users\*\AppData\Local\Temp\*", "image")]
    [InlineData(@"C:\Windows\System32\*", "image")]
    [InlineData(@"C:\Program Files\*", "image")]
    [InlineData(@"C:\ProgramData\*", "parent")]
    [InlineData(@"C:\Users\*", "asr")]
    [InlineData(@"C:\Windows\*", "asr")]
    public void Generic_Windows_and_profile_folders_alone_are_not_specific(string pattern, string kind) =>
        Assert.False(PatternRules.IsSpecific(pattern, kind), $"'{pattern}' ({kind}) was accepted as specific");

    [Theory]
    [InlineData(@"C:\Users\me\source\repos\*", "image")]
    [InlineData(@"C:\Users\*\AppData\Local\Discord\*", "image")]
    [InlineData(@"C:\Program Files\Razer\*", "image")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "image")]
    [InlineData(@"C:\Windows\*\powershell.exe", "image")]
    [InlineData(@"C:\Program Files\Vendor\", "image")]
    [InlineData(@"C:\Program Files\Vendor\*", "asr")]
    public void Vendor_and_project_folders_stay_specific(string pattern, string kind) =>
        Assert.True(PatternRules.IsSpecific(pattern, kind), $"'{pattern}' ({kind}) was refused");

    [Theory]
    [InlineData(@"C:\Tools\a.exe", @"C:\Tools", true)]
    [InlineData(@"C:\Tools\sub\a.exe", @"C:\Tools\", true)]
    [InlineData(@"c:\tools\A.EXE", @"C:\Tools", true)]
    [InlineData(@"C:\ToolsEvil\a.exe", @"C:\Tools", false)]
    [InlineData(@"C:\Tools", @"C:\Tools", false)]
    [InlineData(@"C:\Other\a.exe", @"C:\Tools", false)]
    [InlineData(@"C:\Tools\a.exe", "", false)]
    public void UnderFolder_respects_the_folder_boundary(string path, string folder, bool expected) =>
        Assert.Equal(expected, PatternRules.UnderFolder(path, folder));

    [Fact]
    public void A_batch_with_one_bad_op_is_refused_whole()
    {
        var good = """{"action":"unban","ip":"203.0.113.7"}""";
        var bad = """{"action":"exclude","blade":"realtime","rule":"*","image":"C:\\*.exe"}""";
        Assert.True(PatternRules.IsValidCommand(Op($$"""{"action":"batch","ops":[{{good}}]}"""), out _));
        Assert.False(PatternRules.IsValidCommand(Op($$"""{"action":"batch","ops":[{{good}},{{bad}}]}"""), out var reason));
        Assert.Contains("invalid batch op", reason);
        var many = string.Join(',', Enumerable.Repeat(good, PatternRules.MaxBatch + 1));
        Assert.False(PatternRules.IsValidCommand(Op($$"""{"action":"batch","ops":[{{many}}]}"""), out _));
        Assert.False(PatternRules.IsValidCommand(Op("""{"action":"batch","ops":[{"action":"pause","blade":"edr","minutes":5}]}"""), out _));
    }

    [Theory]
    [InlineData(@"C:\Games\[Beta]\run.exe")]
    [InlineData(@"C:\a`b\*x?.exe")]
    public void Escaped_wildcards_round_trip_and_match_only_the_literal_path(string path)
    {
        var esc = PatternRules.EscapeWildcards(path);
        Assert.Equal(path, PatternRules.UnescapeWildcards(esc));
        Assert.False(PatternRules.HasWildcards(esc));
        Assert.True(Ps.Like(path, esc));
    }
}
