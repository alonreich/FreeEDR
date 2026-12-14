using System.Net;

namespace Edr.Core;

public static class RdpScope
{
    public const int Port = 3389;
    public const string RulePrefix = "FreeEDR limited door:";
    public const int MaxKeep = 20;
    public const string BlockedV6 = "2000::/3";

    private static readonly string[] AlwaysKept = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"];

    public static string RuleName(string protocol) => $"{RulePrefix} {protocol} {Port}";

    public static bool IsValidKeep(string? cidr) =>
        cidr is { Length: > 0 } && Ip.IsValidCidr(cidr) && !cidr.Contains(':') && Ip.PrefixBits(cidr) >= 16 && !Ip.IsPrivate(cidr.Split('/')[0]);

    private static (uint Lo, uint Hi) Range(string cidr)
    {
        var parts = cidr.Split('/');
        var b = IPAddress.Parse(parts[0]).GetAddressBytes();
        var start = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        var bits = parts.Length == 2 ? int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture) : 32;
        var mask = bits == 0 ? 0u : uint.MaxValue << (32 - bits);
        var lo = start & mask;
        return (lo, lo | ~mask);
    }

    private static string Text(uint v) => $"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}";

    public static IReadOnlyList<string> BlockedV4(IEnumerable<string> keep)
    {
        var holes = AlwaysKept.Concat(keep.Where(IsValidKeep)).Select(Range).OrderBy(r => r.Lo).ToList();
        var result = new List<string>();
        ulong next = 0;
        foreach (var (lo, hi) in holes)
        {
            if (lo > next) result.Add($"{Text((uint)next)}-{Text(lo - 1)}");
            next = Math.Max(next, (ulong)hi + 1);
        }
        if (next <= uint.MaxValue) result.Add($"{Text((uint)next)}-{Text(uint.MaxValue)}");
        return result;
    }

    public static string WarningText(IReadOnlyList<string> keep) =>
        "FreeEDR adds a Windows Firewall rule that blocks Remote Desktop (port 3389) from the internet.\n\n" +
        "Still allowed:\n  •  Computers on your own network (home or office LAN)\n  •  Connections through a VPN that gives you a local address" +
        (keep.Count > 0 ? "\n" + string.Join("\n", keep.Select(k => $"  •  {k} (a network you said was you, or your VPN gateway)")) : "") +
        "\n\nBlocked: everyone else on the internet, including you from a hotel, phone or another home without the VPN.\n\n" +
        "You can undo it at any time: Settings > Closed ports.";
}
