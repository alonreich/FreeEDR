namespace Edr.Core;

public static class AllowRisk
{
    public static readonly HashSet<string> WindowsTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
        "certutil.exe", "bitsadmin.exe", "msiexec.exe", "wmic.exe", "schtasks.exe", "reg.exe", "conhost.exe", "svchost.exe", "explorer.exe",
        "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "forfiles.exe", "curl.exe", "bash.exe", "wsl.exe", "python.exe",
        "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "sc.exe", "net.exe", "net1.exe", "vssadmin.exe", "wevtutil.exe", "odbcconf.exe",
        "cmstp.exe", "msdt.exe", "hh.exe", "dllhost.exe", "runonce.exe", "taskeng.exe", "taskhostw.exe", "winrm.cmd", "wsmprovhost.exe",
    };

    public static bool IsWindowsTool(string path) => WindowsTools.Contains(Ps.Leaf(PatternRules.UnescapeWildcards(path)));

    public static bool InProtectedFolder(string path)
    {
        var p = PatternRules.UnescapeWildcards(path);
        foreach (var root in new[] { EdrPaths.ProgramFiles, EdrPaths.ProgramFilesX86, EdrPaths.SystemRoot })
            if (root.Length > 0 && PatternRules.UnderFolder(p, root)) return true;
        return false;
    }

    public static bool IsFolder(string pattern) => pattern.EndsWith(@"\*", StringComparison.Ordinal);

    public static string? Of(string list, Rec x)
    {
        if (x.T("profile")) return null;
        var anyRule = !x.T("rule") || x.S("rule") == "*";
        switch (list)
        {
            case "realtime":
            {
                var narrowed = x.T("detail") || x.T("chain");
                if (x.T("image") && anyRule && !x.T("parent") && !narrowed && IsWindowsTool(x.S("image")))
                    return $"Every alert from {Ps.Leaf(PatternRules.UnescapeWildcards(x.S("image")))} is hidden, whatever program starts it. It is a built-in Windows tool that attackers use too, so their use of it is hidden as well.";
                if (!x.T("image") && x.T("parent") && anyRule && !x.T("parentSigner") && !narrowed && IsWindowsTool(x.S("parent")))
                    return $"Everything {Ps.Leaf(PatternRules.UnescapeWildcards(x.S("parent")))} starts is hidden. It is a built-in Windows tool that attackers use too.";
                if (anyRule && !narrowed && !x.T("signer") && (IsFolder(x.S("image")) || (!x.T("parentSigner") && IsFolder(x.S("parent")))))
                    return "This hides ALL activity of every program in this folder, malware included.";
                if (!x.T("image") && !x.T("parent") && !x.T("signer") && !x.T("chain") && x.T("detail"))
                    return "This hides this alert for EVERY program on the PC, malware included.";
                if (x.T("image") && anyRule && !x.T("parent") && !narrowed && !x.T("signer") && !InProtectedFolder(x.S("image")))
                    return "Every alert from this program is hidden, and it lives in a folder any program can write to without a digital-signature check: a different file put in its place would be trusted too.";
                return null;
            }
            case "sigma":
                if ((!x.T("title") || x.S("title") == "*") && !x.T("detail") && (IsFolder(x.S("image")) || (!x.T("parentSigner") && IsFolder(x.S("parent")))))
                    return "This hides ALL Windows log alerts of every program in this folder, malware included.";
                if (x.T("title") && x.S("title") != "*" && !x.T("parent") && !x.T("image") && !x.T("detail"))
                    return "This Windows log rule is trusted for every program on this PC, not only the one you saw.";
                if (x.T("image") && !x.T("parent") && !x.T("detail") && IsWindowsTool(x.S("image")))
                    return $"{Ps.Leaf(PatternRules.UnescapeWildcards(x.S("image")))} is trusted for this rule whatever starts it. It is a built-in Windows tool that attackers use too.";
                return null;
            case "realtimePath":
                return x.T("prefix") && !InProtectedFolder(x.S("prefix")) ? "Everything in a folder any program can write to is hidden." : null;
        }
        return null;
    }

    public static string Key(string list, System.Text.Json.Nodes.JsonObject x) =>
        list.ToLowerInvariant() + "|" + string.Join("|", x
            .Where(kv => kv.Key is not ("id" or "added" or "hits" or "action" or "blade") && kv.Value is System.Text.Json.Nodes.JsonValue v && v.ToString().Length > 0)
            .OrderBy(kv => kv.Key, StringComparer.Ordinal)
            .Select(kv => $"{kv.Key}={kv.Value!.ToString().ToLowerInvariant()}"));

    public static string Short(string why) => why.Split(". ", 2)[0].TrimEnd('.') + ".";
}
