using System.Text.RegularExpressions;

namespace Edr.Core;

public static partial class ToolOutput
{
    public static string Clean(string? text) => AnsiRx().Replace(text ?? "", "").Replace("\r\n", "\n").Trim();

    public static string RuleUpdateFailure(string? output)
    {
        var lines = Clean(output).Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
        var errors = lines.Where(l => l.StartsWith("[ERROR]", StringComparison.OrdinalIgnoreCase)).Select(l => l[7..].Trim()).Where(l => l.Length > 0).ToList();
        if (errors.Count == 0) return "";
        var detail = errors.FirstOrDefault(l => !l.StartsWith("Failed to update rules", StringComparison.OrdinalIgnoreCase)) ?? errors[0];
        return detail.Length > 200 ? detail[..197] + "..." : detail;
    }

    [GeneratedRegex(@"\x1B\[[0-9;?]*[A-Za-z]")] private static partial Regex AnsiRx();
}
