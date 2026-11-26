using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static partial class LocalGroups
{
    public static HashSet<string> Administrators()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string group;
        try { group = new SecurityIdentifier(EdrPaths.AdminsSid).Translate(typeof(NTAccount)).Value.Split('\\')[^1]; }
        catch (Exception e) when (e is IdentityNotMappedException or SystemException) { return set; }
        nint resume = 0;
        while (true)
        {
            var rc = NetLocalGroupGetMembers(null, group, 0, out var buf, -1, out var read, out _, ref resume);
            try
            {
                if (rc != 0 && rc != 234) return set;
                for (var i = 0; i < read; i++)
                {
                    var sid = Marshal.ReadIntPtr(buf, i * nint.Size);
                    if (sid != 0) set.Add(new SecurityIdentifier(sid).Value);
                }
            }
            finally { if (buf != 0) NetApiBufferFree(buf); }
            if (rc != 234) return set;
        }
    }

    public static List<string> NamesOf(string sid)
    {
        var names = new List<string>();
        try
        {
            var full = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
            names.Add(full);
            if (full.Contains('\\')) names.Add(full.Split('\\')[^1]);
        }
        catch (Exception e) when (e is IdentityNotMappedException or SystemException) { }
        return names;
    }

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetLocalGroupGetMembers(string? server, string group, int level, out nint buf, int prefMaxLen, out int read, out int total, ref nint resume);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(nint buf);
}
