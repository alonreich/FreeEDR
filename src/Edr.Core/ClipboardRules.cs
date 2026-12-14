using System.Globalization;
using System.Text.RegularExpressions;

namespace Edr.Core;

public sealed record ClipFinding(string Rule, string Severity, string Excerpt);

public static class OwnClipboard
{
    public static readonly TimeSpan Keep = TimeSpan.FromHours(1);
    private static readonly Lock Gate = new();
    private static readonly Dictionary<string, DateTime> Recent = new(StringComparer.Ordinal);

    public static void Remember(string text, DateTime? now = null)
    {
        if (string.IsNullOrEmpty(text)) return;
        var t = now ?? DateTime.Now;
        lock (Gate)
        {
            foreach (var k in Recent.Where(kv => t - kv.Value > Keep).Select(kv => kv.Key).ToList()) Recent.Remove(k);
            if (Recent.Count >= 50) Recent.Remove(Recent.MinBy(kv => kv.Value).Key);
            Recent[Hash(text)] = t;
        }
    }

    public static bool IsOwn(string text, DateTime? now = null)
    {
        if (string.IsNullOrEmpty(text)) return false;
        if (text.TrimStart().StartsWith(ExplainPrompt.Header, StringComparison.Ordinal)) return true;
        var t = now ?? DateTime.Now;
        lock (Gate) return Recent.TryGetValue(Hash(text), out var at) && t - at <= Keep;
    }

    private static string Hash(string s) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(s.Trim())));
}

public static partial class ClipboardRules
{
    public const string FakeVerification = "Copied command fakes a verification step (ClickFix)";
    public const string DownloadAndRun = "Copied command downloads and runs code";
    public const string HiddenPowerShell = "Copied command runs hidden or encoded PowerShell";
    public const string ScriptHost = "Copied command runs a web script with a Windows tool";
    public const string AddressSwap = "Crypto address on the clipboard was replaced";

    public static readonly Dictionary<string, string> Severity = new(StringComparer.Ordinal)
    {
        [FakeVerification] = "Critical", [DownloadAndRun] = "High", [HiddenPowerShell] = "High", [ScriptHost] = "High", [AddressSwap] = "High",
    };

    public static readonly Dictionary<string, (string What, string Do)> Hints = new(StringComparer.Ordinal)
    {
        [FakeVerification] = ("You copied (or a web page copied for you) a command dressed up as a robot or CAPTCHA check. Fake verification pages ask you to press Win+R or open PowerShell and paste it; it installs malware.",
            "Do not paste it anywhere. Close the web page. If you already ran it: disconnect from the network, run a full Microsoft Defender scan and change your passwords from another device."),
        [DownloadAndRun] = ("The copied text is a command that downloads something from the internet and runs it straight away. Web pages that tell you to paste such a command into Win+R, a terminal or PowerShell are a common way to install malware.",
            "Only run it if you copied it yourself from a source you trust (for example an official installer page). If a web page put it on your clipboard or asked you to paste it, do not run it."),
        [HiddenPowerShell] = ("The copied text starts PowerShell hidden or with an encoded (unreadable) command. Malware uses this so you cannot see what you are running.",
            "Do not run it. Legitimate instructions rarely ask you to paste hidden or encoded commands."),
        [ScriptHost] = ("The copied text uses a built-in Windows tool (mshta, rundll32, regsvr32, certutil, bitsadmin, msiexec) to fetch and run something from the internet - a well-known malware trick.",
            "Do not run it unless you know exactly what it does and where it comes from."),
        [AddressSwap] = ("A payment address you copied (a crypto wallet or a bank account IBAN) was replaced on the clipboard by a different one, by a program other than the window you were using. Clipboard-hijacking malware does this so your payment goes to the attacker.",
            "Do not paste or send to the address. Check the address character by character against the original, run a full Microsoft Defender scan, and look at the program named below."),
    };

    public static readonly string[] RuleNames = [.. Severity.Keys];

    public const int MaxText = 8 * 1024;
    public const int ExcerptLength = 300;

    public static bool IsRule(string? rule) => rule is not null && Severity.ContainsKey(rule);

    public static ClipFinding? Inspect(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var t = text.Length > MaxText ? text[..MaxText] : text;
        var flat = Flatten(t);
        if (!Shell().IsMatch(flat)) return null;
        var bait = Bait().IsMatch(flat);
        string? rule;
        if (flat.Length <= ShortText && !IsProse(flat)) rule = RuleOf(flat, bait);
        else rule = t.Split('\n').Select(Flatten).Where(l => l.Length is > 0 and <= MaxLine && !IsProse(l)).Select(l => RuleOf(l, bait))
            .Where(r => r is not null).OrderBy(r => Array.IndexOf(RuleNames, r)).FirstOrDefault();
        return rule is null ? null : new ClipFinding(rule, Severity[rule], Excerpt(t));
    }

    public const int ShortText = 600;
    public const int MaxLine = 1000;

    private static string? RuleOf(string flat, bool bait)
    {
        if (!Shell().IsMatch(flat)) return null;
        if (bait && (Download().IsMatch(flat) || Hidden().IsMatch(flat) || HostTool().IsMatch(flat))) return FakeVerification;
        if (HostTool().IsMatch(flat)) return ScriptHost;
        if (Hidden().IsMatch(flat)) return HiddenPowerShell;
        if (Download().IsMatch(flat) && Execute().IsMatch(flat)) return DownloadAndRun;
        return null;
    }

    public static bool IsProse(string line)
    {
        var words = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length < 15) return false;
        var plain = words.Count(w => Ps.Rx(@"^[(""']?[A-Za-z][a-z'&]*[)""']?[,.;:!?)]*$").IsMatch(w));
        return plain >= words.Length * 0.7;
    }

    public static string Flatten(string text)
    {
        var s = text.Replace("^", "", StringComparison.Ordinal).Replace("`", "", StringComparison.Ordinal)
            .Replace('–', '-').Replace('—', '-').Replace('―', '-');
        return Spaces().Replace(s, " ").Trim();
    }

    public static string Excerpt(string text)
    {
        var one = new string(text.Select(c => char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c) is UnicodeCategory.Format
            or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator ? ' ' : c).ToArray());
        one = Spaces().Replace(one, " ").Trim();
        one = SecretScrub.Text(one);
        return one.Length > ExcerptLength ? one[..(ExcerptLength - 3)] + "..." : one;
    }

    public static string? Iban(string? text)
    {
        var t = Ps.Rx(@"\s+").Replace((text ?? "").Trim(), "").ToUpperInvariant();
        if (t.Length is < 15 or > 34 || !Ps.Rx(@"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$").IsMatch(t)) return null;
        var moved = t[4..] + t[..4];
        var rem = 0;
        foreach (var c in moved)
        {
            var v = char.IsDigit(c) ? c - '0' : c - 'A' + 10;
            rem = v >= 10 ? (rem * 100 + v) % 97 : (rem * 10 + v) % 97;
        }
        return rem == 1 ? t : null;
    }

    public static string? CryptoKind(string? text)
    {
        if (Iban(text) is not null) return "Bank account (IBAN)";
        var t = (text ?? "").Trim();
        if (t.Length is < 26 or > 110 || t.Any(char.IsWhiteSpace)) return null;
        if (Btc().IsMatch(t)) return "Bitcoin";
        if (Eth().IsMatch(t)) return "Ethereum (or another EVM chain)";
        if (Tron().IsMatch(t)) return "Tron";
        if (Ltc().IsMatch(t)) return "Litecoin";
        if (Xmr().IsMatch(t)) return "Monero";
        return null;
    }

    public static ClipFinding? Swap(string? previous, DateTime previousAt, string current, DateTime now, bool ownerIsForeground)
    {
        if (ownerIsForeground) return null;
        var kind = CryptoKind(current);
        if (kind is null || CryptoKind(previous) != kind) return null;
        var before = previous!.Trim();
        if (Iban(before) is { } a && Iban(current) is { } b && a == b) return null;
        if (string.Equals(before, current.Trim(), StringComparison.Ordinal) || now < previousAt || now - previousAt > TimeSpan.FromSeconds(3)) return null;
        return new ClipFinding(AddressSwap, Severity[AddressSwap], $"{kind}: {before} -> {current.Trim()}");
    }

    [GeneratedRegex(@"\b(powershell|pwsh|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|cmd(\.exe)?\s*/[ck]|mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec|wscript|cscript|curl(\.exe)?|wget|conhost|start\s+/min)\b|\bexplorer(\.exe)?\s+""?https?://",RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Shell();

    [GeneratedRegex(@"#.*\b(robot|captcha|recaptcha|verif\w*|human|cloudflare|ray\s*id|security\s*check)\b|\b(i\s*am\s*not\s*a\s*robot|verification\s*id|captcha\s*verification)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Bait();

    [GeneratedRegex(@"\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|downloaddata|net\.webclient|start-bitstransfer|wget|curl(\.exe)?)\b|https?://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Download();

    [GeneratedRegex(@"\b(iex|invoke-expression|start-process|saps|invoke-item)\b|&\s*\(|\|\s*(iex|invoke-expression|cmd|powershell|pwsh|bash|sh)\b|\|\s*&|\.(exe|msi|bat|cmd|ps1|vbs|js|hta|scr)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Execute();

    [GeneratedRegex(@"\b(powershell|pwsh)(\.exe)?\b.*(\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[A-Za-z0-9+/=]{16,}|\s[-/]w(i(n(d(o(w(s(t(y(le?)?)?)?)?)?)?)?)?)?\s+(h(i(d(d(en?)?)?)?)?|1)\b|frombase64string)",RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Hidden();

    [GeneratedRegex(@"\bmshta(\.exe)?\s+""?(https?|vbscript|javascript):|\b(rundll32|regsvr32)(\.exe)?\b.*(https?://|javascript:|/i:\s*https?)|\bcertutil(\.exe)?\b.*-(urlcache|decode)|\bbitsadmin(\.exe)?\b.*/transfer|\bmsiexec(\.exe)?\b.*\s/(i|package)\s+""?https?://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HostTool();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Spaces();


    [GeneratedRegex(@"^(bc1[ac-hj-np-z02-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")]
    private static partial Regex Btc();

    [GeneratedRegex(@"^0x[a-fA-F0-9]{40}$")]
    private static partial Regex Eth();

    [GeneratedRegex(@"^T[1-9A-HJ-NP-Za-km-z]{33}$")]
    private static partial Regex Tron();

    [GeneratedRegex(@"^(ltc1[ac-hj-np-z02-9]{25,87}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33})$")]
    private static partial Regex Ltc();

    [GeneratedRegex(@"^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}$")]
    private static partial Regex Xmr();
}
