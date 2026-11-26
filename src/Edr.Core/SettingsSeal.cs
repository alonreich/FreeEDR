using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace Edr.Core;

public static class SettingsSeal
{
    public const string KeyName = "integrity.key";
    public const string SealsName = "integrity.json";
    public const string AcceptName = "settings-accept.json";

    public static string KeyFile(EdrPaths p) => Path.Combine(p.ConfigDir, KeyName);
    public static string SealsFile(EdrPaths p) => Path.Combine(p.DataDir, SealsName);
    public static string AcceptFile(EdrPaths p) => Path.Combine(p.DataDir, AcceptName);

    public static string[] Guarded(EdrPaths p) => [p.ConfigFile, p.ExclusionsFile, p.BlocklistFile];

    public static byte[] NewKey() => RandomNumberGenerator.GetBytes(32);

    public static byte[] Content(string file)
    {
        if (!File.Exists(file)) return [];
        using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var ms = new MemoryStream();
        fs.CopyTo(ms);
        return ms.ToArray();
    }

    public static string Tag(byte[] key, string name, byte[] content)
    {
        using var h = new HMACSHA256(key);
        var label = System.Text.Encoding.UTF8.GetBytes($"FreeEDR-settings-v1\n{name.ToLowerInvariant()}\n");
        h.TransformBlock(label, 0, label.Length, null, 0);
        h.TransformFinalBlock(content, 0, content.Length);
        return Convert.ToHexString(h.Hash!);
    }

    public static void RequestAccept(EdrPaths p, string by, string reason)
    {
        Directory.CreateDirectory(p.DataDir);
        var o = new JsonObject
        {
            ["by"] = by, ["reason"] = reason, ["at"] = DateTime.Now.ToString("s", CultureInfo.InvariantCulture), ["pid"] = Environment.ProcessId,
        };
        Native.AdminOnly.WriteAllBytes(AcceptFile(p), JsonFile.Utf8NoBom.GetBytes(JsonFile.ToText(o)));
    }

    public static List<string> ChangedKeys(JsonObject? before, JsonObject? after, string prefix = "")
    {
        var keys = new List<string>();
        before ??= [];
        after ??= [];
        foreach (var k in before.Select(kv => kv.Key).Union(after.Select(kv => kv.Key)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            var a = before[k];
            var b = after[k];
            if (a is JsonObject oa && b is JsonObject ob) { keys.AddRange(ChangedKeys(oa, ob, prefix + k + ".")); continue; }
            if (JsonFile.ToText(a, false) != JsonFile.ToText(b, false)) keys.Add(prefix + k);
        }
        return keys;
    }

    public static List<string> AddedAllows(JsonObject? before, JsonObject? after)
    {
        var had = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (_, v) in before ?? []) if (v is JsonArray a) foreach (var e in a.OfType<JsonObject>()) had.Add(JsonFile.ToText(e, false));
        var added = new List<string>();
        foreach (var (list, v) in after ?? [])
            if (v is JsonArray a)
                foreach (var e in a.OfType<JsonObject>())
                    if (!had.Contains(JsonFile.ToText(e, false)))
                        added.Add($"{list}: {string.Join(", ", e.Where(kv => kv.Key is not ("id" or "added") && Ps.Truthy(kv.Value)).Select(kv => $"{kv.Key}={Ps.Str(kv.Value)}"))}");
        return added;
    }

    public static string? InvalidAllow(string list, JsonObject entry)
    {
        if (entry.Str("profile").Length > 0 && Profiles.Retired.Contains(entry.Str("profile"))) return "it belongs to a retired trusted-app profile";
        if (list == "realtimePath")
            return PatternRules.IsSpecific(entry.Str("prefix"), "image") ? null : "its folder is too broad";
        var op = (JsonObject)entry.DeepClone();
        op["action"] = "exclude";
        op["blade"] = list;
        return PatternRules.IsValidOp(op) ? null : "it does not pass FreeEDR's allow rules (too broad or malformed)";
    }
}
