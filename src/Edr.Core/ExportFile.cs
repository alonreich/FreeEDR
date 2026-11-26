using System.Text;

namespace Edr.Core;

public static class ExportFile
{
    public static readonly Encoding Utf8Bom = new UTF8Encoding(true);

    public static async Task WriteAsync(Stream to, string text, Encoding encoding, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(to);
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(encoding);
        if (!to.CanWrite) throw new IOException("the file cannot be written");
        if (to.CanSeek) to.SetLength(0);
        await using var w = new StreamWriter(to, encoding, leaveOpen: true);
        await w.WriteAsync(text.AsMemory(), ct);
        await w.FlushAsync(ct);
    }
}
