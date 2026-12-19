using System.Runtime.CompilerServices;

namespace Edr.Core;

public sealed record Row
{
    public required string Kind { get; init; }
    public string Sec { get; init; } = "";
    public int List { get; init; }
    public string Time { get; init; } = "";
    public string Sev { get; init; } = "";
    public required string[] Cols { get; init; }
    public string Key { get; init; } = "";
    public Rec? Ev { get; init; }
    public IReadOnlyList<Rec> Group { get; init; } = [];
    public Rec? Entry { get; init; }
    public string? EntryId { get; init; }
    public string ExclList { get; init; } = "";
    public Rec? Ban { get; init; }
    public bool Muted { get; init; }
    public string Note { get; init; } = "";
    public bool Pinned { get; init; }
    public string PlainTitle { get; init; } = "";
    public string Verdict { get; init; } = "";
    public string VerdictWhy { get; init; } = "";
    public IReadOnlyList<Rec> Related { get; init; } = [];
    public IReadOnlyList<string> SeenBy { get; init; } = [];
    public string Risk { get; init; } = "";
    public bool Learned { get; init; }
    public bool AutoClosed { get; init; }
    public bool LaterBefore { get; init; }
    public bool NeedsYou => Verdict == Verdicts.NeedsYou && !Muted;

    public bool Equals(Row? other) => ReferenceEquals(this, other);
    public override int GetHashCode() => RuntimeHelpers.GetHashCode(this);
}

public sealed record SectionModel(SectionInfo Info, IReadOnlyList<IReadOnlyList<Row>> Rows, int Count, bool Alert, int Attention)
{
    public static SectionModel Empty(SectionInfo info) => new(info, [[], [], []], 0, false, 0);
}

public sealed record Overall(string Key, string Text, string Sub);

public sealed record TrayModel(IReadOnlyDictionary<string, SectionModel> Sec, IReadOnlyList<Row> Messages, int Attention, int Pinned, string? Claude,
                               IReadOnlyList<Row> NeedsYou)
{
    public int Learned { get; init; }

    public static TrayModel Empty() => new(Catalog.Sections.ToDictionary(s => s.Key, SectionModel.Empty), [], 0, 0, null, []);
}
