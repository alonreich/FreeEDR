using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static partial class SecretScrub
{
    public const string Mask = "[hidden]";

    private const string Value = @"(?:""[^""]*""|'[^']*'|[^\s""']+)";

    private static readonly Regex[] Rules =
    [
        new($@"(?<p>(?:^|[\s""'])(?:--?|/)(?:password|passwd|pass|pwd|pw|secret|client-?secret|token|access-?token|api-?key|apikey|auth-?token|sas)(?:[:=]|\s+))(?<v>{Value})",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new($@"(?<p>(?:^|\s)/p:)(?<v>{Value})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new($@"(?<p>ConvertTo-SecureString\s+(?:-String\s+)?)(?<v>{Value})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new(@"(?<p>\bnet1?(?:\.exe)?""?\s+user\s+(?:/\S+\s+)*(?:""[^""]+""|[^\s/""]\S*)\s+)(?<v>""[^""]+""|(?![/*])[^\s""]+)",RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new(@"(?<p>\bnet1?(?:\.exe)?""?\s+use\s+(?:(?:[a-z]:|\*)\s+)?(?:""[^""]+""|\\\\\S+)\s+(?:/u(?:ser)?:(?:""[^""]+""|\S+)\s+)?)(?<v>""[^""]+""|(?![/*])[^\s""]+)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new($@"(?<p>\bpsexec(?:64)?(?:\.exe)?""?\s(?:.*?\s)?-p\s+)(?<v>(?!\*(?:\s|$)){Value})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new($@"(?<p>\b(?:sqlcmd|osql|bcp)(?:\.exe)?""?\s(?:.*?\s)?(?-i:-P)\s*)(?<v>{Value})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new($@"(?<p>\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlshow|mysqlcheck|mysqlpump|mysqlslap|mariadb|mariadb-dump|mariadb-admin)(?:\.exe)?""?\s(?:.*?\s)?(?-i:-p))(?<v>{Value})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new($@"(?<p>\bschtasks(?:\.exe)?""?\s(?:.*?\s)?/r?p\s+)(?<v>(?!\*(?:\s|$))(?!/){Value})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new(@"(?<p>\b[a-z][a-z0-9+.\-]*://[^/\s:@""']+:)(?<v>[^/\s@""']+)(?=@)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new(@"(?<p>[?&](?:access_token|refresh_token|id_token|token|key|apikey|api_key|sig|signature|password|pwd|secret|client_secret|code|auth)=)(?<v>[^&\s""'#]+)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new(@"(?<p>\b(?:Proxy-)?Authorization\s*[:=]\s*(?:Bearer|Basic|Token|Digest|Negotiate)?\s*)(?<v>[^\s""',;]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new(@"(?<p>(?:^|\s)(?:-u|--user)\s+[""']?[^:\s""']+:)(?<v>[^\s""']+)", RegexOptions.CultureInvariant),
        new(@"(?<p>\b(?:Password|Pwd|AccountKey|SharedAccessKey|SharedAccessSignature|ClientSecret)\s*=\s*)(?<v>[^;""'\s]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
        new($@"(?<p>(?:\$env:|\bset\s+)[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|APIKEY|API_KEY)[A-Za-z0-9_]*\s*=\s*)(?<v>{Value})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
    ];

    [GeneratedRegex(@"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}|xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|glpat-[A-Za-z0-9_\-]{20,}|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
        RegexOptions.CultureInvariant)]
    private static partial Regex TokenShapes();

    public static string Text(string? s)
    {
        if (string.IsNullOrEmpty(s)) return s ?? "";
        var r = s;
        foreach (var rx in Rules)
            r = rx.Replace(r, m => m.Groups["v"].Value == Mask || m.Groups["v"].Value.Trim('"', '\'') == Mask ? m.Value : m.Groups["p"].Value + Quote(m.Groups["v"].Value));
        return TokenShapes().Replace(r, Mask);
    }

    private static string Quote(string v) =>
        v.Length >= 2 && (v[0] == '"' || v[0] == '\'') && v[^1] == v[0] ? $"{v[0]}{Mask}{v[0]}" : Mask;

    public static JsonObject Event(JsonObject o)
    {
        foreach (var key in o.Select(kv => kv.Key).ToList())
        {
            if (key is "id" or "time" or "sha256" or "blade" or "severity") continue;
            switch (o[key])
            {
                case JsonValue v when v.TryGetValue<string>(out var s):
                    var t = Text(s);
                    if (!ReferenceEquals(t, s) && t != s) o[key] = t;
                    break;
                case JsonArray a:
                    for (var i = 0; i < a.Count; i++)
                        if (a[i] is JsonValue av && av.TryGetValue<string>(out var x) && Text(x) is var y && y != x) a[i] = y;
                    break;
            }
        }
        return o;
    }
}
