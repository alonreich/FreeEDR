using System.Globalization;
using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed class AllowHits
{
    public const int Keep = 5000;
    public const int UnusedDays = 30;
    private readonly Dictionary<string, DateTime> _hits = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _gate = new();
    private bool _dirty;

    public DateTime Since { get; private set; } = DateTime.Now;

    public void Hit(JsonObject? allow, DateTime? when = null)
    {
        if (allow?.Str("id") is not { Length: > 0 } id) return;
        lock (_gate)
        {
            _hits[id] = when ?? DateTime.Now;
            _dirty = true;
            if (_hits.Count > Keep)
                foreach (var old in _hits.OrderBy(kv => kv.Value).Take(_hits.Count - Keep).Select(kv => kv.Key).ToList()) _hits.Remove(old);
        }
    }

    public DateTime? LastHitOf(string id)
    {
        lock (_gate) return _hits.TryGetValue(id, out var t) ? t : null;
    }

    public bool TakeDirty()
    {
        lock (_gate)
        {
            var d = _dirty;
            _dirty = false;
            return d;
        }
    }

    public JsonObject ToJson()
    {
        lock (_gate)
        {
            var hits = new JsonObject();
            foreach (var (k, v) in _hits) hits[k] = v.ToString("s", CultureInfo.InvariantCulture);
            return new JsonObject { ["since"] = Since.ToString("s", CultureInfo.InvariantCulture), ["hits"] = hits };
        }
    }

    public void Load(JsonObject? o)
    {
        if (o is null) return;
        lock (_gate)
        {
            if (DateTime.TryParse(o.Str("since"), CultureInfo.InvariantCulture, DateTimeStyles.None, out var since)) Since = since;
            if (o["hits"] is JsonObject hits)
                foreach (var (k, v) in hits)
                    if (DateTime.TryParse(Ps.Str(v), CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)) _hits[k] = t;
        }
    }

    public static DateTime? LastHit(Rec? status, string id) =>
        status?.Child("allowHits")?.Child("hits")?.S(id) is { Length: > 0 } s && DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t) ? t : null;

    public static DateTime? LastUsed(Rec? status, Row r)
    {
        var a = LastHit(status, r.Key);
        var b = r.Group.Select(e => Ps.ToDate(e.S("time"))).Where(t => t is not null).Max();
        return a is null ? b : b is null ? a : a > b ? a : b;
    }

    public static bool IsUnused(Rec? status, Row r, DateTime now) =>
        r.Kind == "excl" && r.Entry is { } x && !x.T("profile") &&
        TrackedSince(status) is { } since && (now - since).TotalDays >= UnusedDays &&
        (LastUsed(status, r) is not { } t || (now - t).TotalDays >= UnusedDays);

    public static string UseText(Rec? status, Row r, DateTime now)
    {
        if (r.Kind != "excl") return "";
        if (LastUsed(status, r) is { } t)
        {
            var days = (int)(now.Date - t.Date).TotalDays;
            return days <= 0 ? "Last used today" : days == 1 ? "Last used yesterday" : $"Last used {days} days ago";
        }
        return IsUnused(status, r, now) ? $"Not used in {UnusedDays}+ days" : "";
    }

    public static string GroupOf(Row r)
    {
        if (r.Entry is not { } x) return "";
        if (x.T("profile")) return Catalog.ProfileNames.TryGetValue(x.S("profile"), out var pn) ? pn : x.S("profile");
        var program = new[] { "image", "parent", "prefix" }.Select(x.S).FirstOrDefault(v => v.Length > 0 && v != "*") ?? "";
        if (program.Length > 0) return Ps.Leaf(program.TrimEnd('\\', '*'));
        if (x.T("signer")) return x.S("signer");
        if (x.T("domain")) return x.S("domain");
        if (x.T("cidr")) return x.S("cidr");
        if (x.T("title")) return x.S("title");
        return r.ExclList;
    }

    public static DateTime? TrackedSince(Rec? status) =>
        status?.Child("allowHits")?.S("since") is { Length: > 0 } s && DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t) ? t : null;
}
