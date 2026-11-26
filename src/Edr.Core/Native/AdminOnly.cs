using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Edr.Core.Native;

[SupportedOSPlatform("windows")]
public static class AdminOnly
{
    private static readonly SecurityIdentifier Sys = new(EdrPaths.SystemSid);
    private static readonly SecurityIdentifier Adm = new(EdrPaths.AdminsSid);

    public static DirectorySecurity DirectoryRules()
    {
        var s = new DirectorySecurity();
        s.SetAccessRuleProtection(true, false);
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        s.AddAccessRule(new FileSystemAccessRule(Sys, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        s.AddAccessRule(new FileSystemAccessRule(Adm, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }

    public static void Directory(string dir)
    {
        var info = new DirectoryInfo(dir);
        if (!info.Exists) { FileSystemAclExtensions.Create(info, DirectoryRules()); return; }
        if (!IsAdminOnly(dir)) info.SetAccessControl(DirectoryRules());
    }

    public static FileSecurity FileRules()
    {
        var s = new FileSecurity();
        s.SetAccessRuleProtection(true, false);
        s.AddAccessRule(new FileSystemAccessRule(Sys, FileSystemRights.FullControl, AccessControlType.Allow));
        s.AddAccessRule(new FileSystemAccessRule(Adm, FileSystemRights.FullControl, AccessControlType.Allow));
        return s;
    }

    public static void File(string file)
    {
        if (!System.IO.File.Exists(file)) return;
        if (!IsAdminOnly(file)) new FileInfo(file).SetAccessControl(FileRules());
    }

    public static void WriteAllBytes(string file, byte[] data)
    {
        System.IO.File.Delete(file);
        using var fs = FileSystemAclExtensions.Create(new FileInfo(file), FileMode.CreateNew, FileSystemRights.Write | FileSystemRights.Synchronize, FileShare.None, 4096, FileOptions.None, FileRules());
        fs.Write(data);
    }

    public static bool IsAdminOnly(string path)
    {
        FileSystemSecurity sec = System.IO.Directory.Exists(path) ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
        foreach (FileSystemAccessRule r in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (r.AccessControlType == AccessControlType.Allow && r.IdentityReference is SecurityIdentifier sid && sid != Sys && sid != Adm) return false;
        return true;
    }
}
