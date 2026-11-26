using System.Text;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static partial class SecretScan
{
    public sealed record Hit(string Kind, long Offset);

    private static readonly (string Kind, Regex Rx)[] Shapes =
    [
        ("GitHub token", new(@"\bgh[pousr]_[A-Za-z0-9]{30,}", RegexOptions.CultureInvariant)),
        ("GitHub fine-grained token", new(@"\bgithub_pat_[A-Za-z0-9_]{30,}", RegexOptions.CultureInvariant)),
        ("private key (PEM)", new(@"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.CultureInvariant)),
        ("AWS access key", new(@"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", RegexOptions.CultureInvariant)),
        ("Google API key", new(@"\bAIza[0-9A-Za-z_\-]{35}", RegexOptions.CultureInvariant)),
        ("Slack token", new(@"\bxox[abprs]-[A-Za-z0-9\-]{10,}", RegexOptions.CultureInvariant)),
        ("GitLab token", new(@"\bglpat-[A-Za-z0-9_\-]{20,}", RegexOptions.CultureInvariant)),
        ("AI provider API key", new(@"\bsk-(?:ant-|proj-)[A-Za-z0-9_\-]{20,}|\bsk-[A-Za-z0-9]{32,}", RegexOptions.CultureInvariant)),
        ("JSON web token", new(@"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", RegexOptions.CultureInvariant)),
        ("Azure storage key", new(@"\b(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/]{30,}={0,2}", RegexOptions.CultureInvariant)),
        ("service-account private key", new(@"""private_key""\s*:\s*""-----BEGIN", RegexOptions.CultureInvariant)),
        ("abuse.ch Auth-Key", new(@"(?i:auth-key)[""']?\s*[:=]\s*[""']?[0-9a-f]{40,}", RegexOptions.CultureInvariant)),
    ];

    private static readonly string[] Placeholders = ["ABCDEFGH", "abcdefgh", "0123456789", "EXAMPLE", "XXXXXXXX", "xxxxxxxx", "REDACTED", "[hidden]", "(hidden)"];

    public static bool IsPlaceholder(string value) =>
        Placeholders.Any(p => value.Contains(p, StringComparison.Ordinal)) || value.Length > 8 && value[^8..].Distinct().Count() == 1;

    public static List<Hit> InText(string text)
    {
        var hits = new List<Hit>();
        foreach (var (kind, rx) in Shapes)
            foreach (Match m in rx.Matches(text))
                if (!IsPlaceholder(m.Value)) hits.Add(new(kind, m.Index));
        return hits;
    }

    public static List<Hit> InBytes(byte[] data)
    {
        var hits = InText(Encoding.Latin1.GetString(data));
        for (var shift = 0; shift < 2; shift++)
        {
            var wide = new StringBuilder(data.Length / 2);
            for (var i = shift; i + 1 < data.Length; i += 2)
            {
                var c = (char)(data[i] | data[i + 1] << 8);
                wide.Append(c is >= ' ' and <= '~' ? c : '\n');
            }
            hits.AddRange(InText(wide.ToString()).Select(h => h with { Offset = h.Offset * 2 + shift }));
        }
        return hits;
    }

    public static List<Hit> InFile(string file) => InBytes(File.ReadAllBytes(file));
}
