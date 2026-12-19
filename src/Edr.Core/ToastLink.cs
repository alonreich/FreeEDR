using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Edr.Core;

public static partial class ToastLink
{
    public const string Scheme = "freeedr-tray";
    public const string ActivationFileName = "toast-activation.txt";
    public const int MaxArgs = 300;

    public static string NewToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

    public static string Make(string args, string token) => $"{Scheme}:{token}/{Uri.EscapeDataString(args)}";

    public static string? Parse(string? uri, string token)
    {
        if (string.IsNullOrWhiteSpace(uri)) return null;
        var u = uri.Trim().Trim('"');
        if (!u.StartsWith(Scheme + ":", StringComparison.OrdinalIgnoreCase)) return null;
        var rest = u[(Scheme.Length + 1)..].TrimStart('/').TrimEnd('/');
        var slash = rest.IndexOf('/');
        if (slash < 0) return null;
        string args;
        try { args = Uri.UnescapeDataString(rest[(slash + 1)..]); }
        catch (UriFormatException) { return null; }
        if (args.Length is 0 or > MaxArgs || args.Any(char.IsControl)) return null;
        var parts = args.Split('|', 2);
        var verb = parts[0];
        var arg = parts.Length > 1 ? parts[1] : "";
        if (!VerbRx().IsMatch(verb) || (arg.Length > 0 && !ArgRx().IsMatch(arg))) return null;
        var given = rest[..slash];
        var trusted = token.Length > 0 && given.Length == token.Length &&
                      CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(given), Encoding.ASCII.GetBytes(token));
        if (trusted) return args;
        return verb switch
        {
            "open" or "page" => args,
            "explain" or "review" or "me" or "trust" or "block" or "later" when arg.Length > 0 => $"open|{arg}",
            _ => "page|home",
        };
    }

    [GeneratedRegex(@"^[a-z]{2,16}$")] private static partial Regex VerbRx();
    [GeneratedRegex(@"^[A-Za-z0-9._\- ]{1,200}$")] private static partial Regex ArgRx();
}
