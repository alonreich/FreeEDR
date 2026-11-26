namespace Edr.Core;

public sealed record SigmaProcess(string Image, string Parent, string CmdLine = "")
{
    private const char Sep = '¦';

    public static SigmaProcess FromDetails(string? details)
    {
        var f = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in (details ?? "").Split(Sep))
        {
            var m = Ps.Rx(@":\s").Match(part);
            if (!m.Success) continue;
            var key = part[..m.Index].Trim();
            var value = part[(m.Index + m.Length)..].Trim().TrimEnd('Â').Trim();
            f.TryAdd(key, value);
        }
        var img = new[] { "Proc", "Image", "SrcProc", "Process" }
            .Select(k => f.GetValueOrDefault(k)).FirstOrDefault(v => v is not null && Ps.Match(v, @"\.exe$")) ?? "";
        var par = f.GetValueOrDefault("ParentImage") ?? f.GetValueOrDefault("ParentProcessName") ?? "";
        if (par.Length == 0 && f.TryGetValue("ParentCmdline", out var pc) && pc.Length > 0)
        {
            var q = Ps.Rx("^\"([^\"]+\\.exe)\"").Match(pc);
            var u = Ps.Rx(@"^([^\s""]+\.exe)(\s|$)").Match(pc);
            par = q.Success ? q.Groups[1].Value : u.Success ? u.Groups[1].Value : "";
        }
        var cmd = f.GetValueOrDefault("Cmdline") ?? f.GetValueOrDefault("CommandLine") ?? "";
        return new SigmaProcess(img, par, cmd);
    }

    public static string SourceIp(string? details)
    {
        foreach (var part in (details ?? "").Split(Sep))
        {
            var m = Ps.Rx(@"^\s*(?:SrcIP|IpAddress|SourceAddress|SourceIp)\s*:\s*(\S+)\s*$").Match(part.TrimEnd('Â'));
            if (m.Success && System.Net.IPAddress.TryParse(m.Groups[1].Value, out _)) return m.Groups[1].Value;
        }
        return "";
    }

    public static SigmaProcess Of(Rec e)
    {
        if (e.SigmaCache is { } c) return c;
        var sp = FromDetails(e.S("detail"));
        if (sp.Image.Length == 0 && Ps.Match(e.S("process"), @"\.exe$")) sp = sp with { Image = e.S("process") };
        if (e.T("parent") && (Ps.Match(e.S("parent"), "^\"[^\"]+\\.exe\"$") || Ps.Match(e.S("parent"), @"^[^\s""]+\.exe$")))
            sp = sp with { Parent = e.S("parent") };
        e.SigmaCache = sp;
        return sp;
    }
}
