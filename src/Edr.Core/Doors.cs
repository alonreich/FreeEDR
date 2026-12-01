namespace Edr.Core;

public sealed record DoorWarning(string Title, string Loses, string[] Examples, string Keeps);

public static class Doors
{
    public static readonly (int Port, string Service)[] Watched =
    [
        (3389, "Remote Desktop"), (445, "File sharing (SMB)"), (139, "File sharing (NetBIOS)"), (5985, "Windows Remote Management"),
        (5986, "Windows Remote Management (HTTPS)"), (22, "SSH"), (23, "Telnet"), (21, "FTP"), (5900, "VNC remote control"),
        (3306, "MySQL database"), (1433, "SQL Server database"), (5432, "PostgreSQL database"),
        (5901, "VNC remote control"), (7070, "AnyDesk remote control"), (5938, "TeamViewer remote control"), (21118, "RustDesk remote control"),
    ];

    public const string RulePrefix = "FreeEDR closed door:";

    public static bool IsClosable(int port) => Watched.Any(w => w.Port == port);

    public static string ServiceOf(int port) => Watched.FirstOrDefault(w => w.Port == port).Service ?? $"port {port}";

    public static string[] Protocols(int port) => port == 3389 ? ["TCP", "UDP"] : ["TCP"];

    public static string RuleName(int port, string protocol) => $"{RulePrefix} {protocol} {port}";

    public static int? PortOfRule(string? name)
    {
        if (name is null || !name.StartsWith(RulePrefix + " ", StringComparison.Ordinal)) return null;
        var parts = name[(RulePrefix.Length + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length == 2 && parts[0] is "TCP" or "UDP" && int.TryParse(parts[1], out var p) && IsClosable(p) ? p : null;
    }

    public static int? ClosesPort(IReadOnlyDictionary<string, string> rule) =>
        PortOfRule(rule.GetValueOrDefault("Name")) is { } p && Ps.Eq(rule.GetValueOrDefault("Active") ?? "", "TRUE")
        && Ps.Eq(rule.GetValueOrDefault("Action") ?? "", "Block") && Ps.Eq(rule.GetValueOrDefault("Dir") ?? "", "In") ? p : null;

    public static DoorWarning Warning(int port) => port switch
    {
        3389 => new("Close Remote Desktop (port 3389)?",
            "Nobody can connect to this PC with Remote Desktop any more - not from the internet, and not from your own other computers.",
            ["You use Remote Desktop to reach this PC from home, from work or from a laptop.",
             "Your IT helpdesk connects to this PC to fix things.",
             "You use this PC as a server you reach over the network."],
            "This PC can still connect OUT to other computers with Remote Desktop."),
        445 => new("Close file sharing (port 445)?",
            "Other computers can no longer open this PC's shared folders and printers, and no one can sign in to this PC over the network.",
            ["Another PC, a laptop or a TV opens folders or movies shared from this PC.",
             "Someone prints through a printer shared from this PC.",
             "Your work network (domain, IT tools, backups) manages this PC over the network."],
            "This PC can still open shared folders and printers on OTHER computers."),
        139 => new("Close old-style file sharing (port 139)?",
            "Very old devices can no longer open this PC's shared folders and printers.",
            ["An old NAS, printer, scanner or Windows XP-era device reads files from this PC.",
             "An old program finds this PC by its name on the local network."],
            "Modern file sharing (port 445) is not changed by this."),
        _ => new($"Close {ServiceOf(port)} (port {port})?",
            $"Other computers can no longer connect to {ServiceOf(port)} on this PC.",
            [$"You or a program on another computer uses {ServiceOf(port)} on this PC."],
            "Programs on this PC can still connect OUT."),
    };

    public static string WarningText(int port)
    {
        var w = Warning(port);
        return $"FreeEDR adds a Windows Firewall rule that blocks port {port} on every network (home, work and public).\n\n" +
               $"What stops working:\n{w.Loses}\n\n" +
               "This is a problem if:\n" + string.Join("\n", w.Examples.Select(e => "  •  " + e)) + "\n\n" +
               $"{w.Keeps}\n\nYou can open it again at any time: Settings > Closed ports.";
    }
}
