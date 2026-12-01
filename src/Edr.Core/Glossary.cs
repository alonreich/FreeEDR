namespace Edr.Core;

public static class Glossary
{
    public static readonly IReadOnlyDictionary<string, string> Terms = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["PID"] = "Process ID: the number Windows gives a running program. The same program started twice gets two different numbers.",
        ["Port"] = "A numbered entry point a program listens on for network connections. Example: Remote Desktop uses port 3389.",
        ["CVE"] = "A public ID for a known security hole in a program, like CVE-2024-1234. Updating the program usually closes it.",
        ["Hash"] = "A fingerprint of a file (SHA256). Two files with the same fingerprint are the same file, byte for byte.",
        ["IP address"] = "The number that identifies a computer on a network, like a phone number. \"Private\" means inside your home or office network.",
        ["Path"] = "Where a file lives on the disk, folder by folder, like C:\\Program Files\\App\\app.exe.",
        ["Parent"] = "The program that started this program.",
        ["Sigma rule"] = "A shared, public recipe for spotting a known attack trick in the Windows logs.",
        ["winget"] = "Windows' own app installer and updater (Windows Package Manager).",
        ["Python"] = "A programming language. Many tools install their own Python and packages that can have security holes.",
        ["Score"] = "How dangerous the security hole is, from 0 (harmless) to 10 (critical).",
        ["Event time"] = "When it really happened on this PC (it may be earlier than when FreeEDR noticed it).",
    };

    private static readonly (string Fact, string Term)[] FactTerms =
    [
        ("Running now", "PID"), ("SHA256", "Hash"), ("Address", "IP address"), ("Network", "IP address"), ("Gateway", "IP address"),
        ("Vulnerability", "CVE"), ("Known problems", "CVE"), ("winget id", "winget"), ("Program path", "Path"), ("Parent path", "Path"),
        ("Program", "Path"), ("Folder", "Path"), ("Started by", "Parent"), ("Sigma rule ID", "Sigma rule"), ("Python program", "Python"),
        ("Score", "Score"), ("Event time", "Event time"), ("Port", "Port"),
    ];

    public static string? ForFact(string factKey) =>
        FactTerms.FirstOrDefault(f => string.Equals(f.Fact, factKey, StringComparison.OrdinalIgnoreCase)).Term is { } t && Terms.TryGetValue(t, out var text) ? $"{t}: {text}" : null;
}
