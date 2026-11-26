using System.Net.NetworkInformation;
using System.Text.Json.Nodes;

namespace Edr.Core;

public static class NetIdentity
{
    public sealed record Owner(string Name, string Network, string Country, string Range)
    {
        public string Text => string.Join(", ", new[] { Name.Length > 0 ? Name : Network, Country }.Where(s => s.Length > 0));
    }

    public static string RdapUrl(string ip) => $"https://rdap.org/ip/{Uri.EscapeDataString(ip)}";

    public static Owner? ParseRdap(JsonObject? o)
    {
        if (o is null) return null;
        var network = Clean(o.Str("name"));
        var country = Clean(o.Str("country"));
        var range = o.Str("startAddress").Length > 0 ? $"{o.Str("startAddress")} - {o.Str("endAddress")}" : "";
        var name = "";
        foreach (var role in new[] { "registrant", "administrative", "abuse" })
        {
            name = EntityName(o["entities"] as JsonArray, role, 0);
            if (name.Length > 0) break;
        }
        if (name.Length == 0 && network.Length == 0) return null;
        return new Owner(name, network, country, range);
    }

    private static string EntityName(JsonArray? entities, string role, int depth)
    {
        if (entities is null || depth > 2) return "";
        foreach (var e in entities.OfType<JsonObject>())
        {
            var roles = (e["roles"] as JsonArray)?.Select(Ps.Str) ?? [];
            if (roles.Any(r => Ps.Eq(r, role)) && VcardName(e["vcardArray"] as JsonArray) is { Length: > 0 } n) return n;
            var inner = EntityName(e["entities"] as JsonArray, role, depth + 1);
            if (inner.Length > 0) return inner;
        }
        return "";
    }

    private static string VcardName(JsonArray? vcard)
    {
        if (vcard is null || vcard.Count < 2 || vcard[1] is not JsonArray props) return "";
        foreach (var p in props.OfType<JsonArray>())
            if (p.Count >= 4 && Ps.Eq(Ps.Str(p[0]), "fn")) return Clean(Ps.Str(p[3]));
        return "";
    }

    private static string Clean(string s)
    {
        var t = new string(s.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return t.Length > 120 ? t[..117] + "..." : t;
    }

    private static readonly string[] VpnWords =
    [
        "vpn", "check point virtual network", "checkpoint", "anyconnect", "cisco", "fortinet", "forticlient", "pangp", "globalprotect", "palo alto",
        "sonicwall", "juniper", "pulse secure", "ivanti", "wireguard", "wintun", "tap-windows", "tap-win32", "openvpn", "nordlynx", "expressvpn",
        "protonvpn", "mullvad", "zscaler", "netskope", "f5 networks", "big-ip", "watchguard", "sophos", "shrew soft", "zerotier", "tailscale",
        "wan miniport", "ras async", "ipsec", "l2tp", "sstp", "ikev2",
    ];

    private static readonly (string Word, string Kind)[] Kinds =
    [
        ("check point", "Check Point Endpoint VPN (IPsec / Office Mode)"), ("checkpoint", "Check Point Endpoint VPN (IPsec / Office Mode)"),
        ("anyconnect", "Cisco AnyConnect / Secure Client"), ("cisco", "Cisco VPN"), ("forti", "FortiClient VPN"), ("pangp", "Palo Alto GlobalProtect"),
        ("globalprotect", "Palo Alto GlobalProtect"), ("sonicwall", "SonicWall VPN"), ("juniper", "Juniper / Pulse VPN"), ("pulse", "Pulse Secure / Ivanti VPN"),
        ("ivanti", "Ivanti Secure Access"), ("wireguard", "WireGuard"), ("nordlynx", "NordVPN (WireGuard)"), ("wintun", "WireGuard / Wintun tunnel"),
        ("tap-win", "OpenVPN (TAP)"), ("openvpn", "OpenVPN"), ("zscaler", "Zscaler"), ("tailscale", "Tailscale"), ("zerotier", "ZeroTier"),
        ("ikev2", "Windows VPN (IKEv2 / IPsec)"), ("l2tp", "Windows VPN (L2TP / IPsec)"), ("sstp", "Windows VPN (SSTP)"), ("ras async", "Windows VPN"),
        ("wan miniport", "Windows VPN"),
    ];

    private static readonly string[] FilterWords =
        ["-wfp ", "lightweight filter", "packet scheduler", "native mac layer", "802.3 mac layer", "filter-0000", "-npcap", "-virtualbox ndis"];

    public static bool IsFilterDriver(string name) => FilterWords.Any(w => name.Contains(w, StringComparison.OrdinalIgnoreCase));

    public static string CleanAdapter(string names)
    {
        var parts = names.Split(", ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                         .Where(n => !IsFilterDriver(n) && !n.StartsWith("Local Area Connection*", StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return parts.Count > 0 ? string.Join(", ", parts) : names.Split(", ")[0];
    }

    public static bool IsVpnAdapter(string description, string name, NetworkInterfaceType type)
    {
        if (IsFilterDriver(name) || IsFilterDriver(description)) return false;
        var text = $"{description} {name}".ToLowerInvariant();
        if (type is NetworkInterfaceType.Ppp) return true;
        if (text.Contains("hyper-v", StringComparison.Ordinal) || text.Contains("virtualbox", StringComparison.Ordinal) || text.Contains("vmware", StringComparison.Ordinal) ||
            text.Contains("loopback", StringComparison.Ordinal) || text.Contains("teredo", StringComparison.Ordinal) || text.Contains("6to4", StringComparison.Ordinal) ||
            text.Contains("isatap", StringComparison.Ordinal) || text.Contains("bluetooth", StringComparison.Ordinal)) return false;
        return VpnWords.Any(w => text.Contains(w, StringComparison.Ordinal));
    }

    public static string VpnKind(string description, string name)
    {
        var text = $"{description} {name}".ToLowerInvariant();
        foreach (var (w, k) in Kinds) if (text.Contains(w, StringComparison.Ordinal)) return k;
        return "VPN / tunnel";
    }

    public static readonly string[] VpnPrograms =
    [
        "trac.exe", "tracsrvwrapper.exe", "vpnagent.exe", "vpnui.exe", "csc_ui.exe", "pangps.exe", "pangpa.exe", "fortisslvpndaemon.exe", "fortitray.exe",
        "openvpn.exe", "openvpnserv.exe", "openvpn-gui.exe", "swgvpnclient.exe", "pulsesecureservice.exe", "dsaccessservice.exe", "zsatunnel.exe",
        "nordvpn-service.exe", "expressvpnd.exe", "protonvpnservice.exe", "netextender.exe", "neservice.exe", "wireguard.exe", "tailscaled.exe",
    ];
}
