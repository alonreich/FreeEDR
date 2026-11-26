using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Edr.Core;

public sealed record ToolSpec(string Name, string Repo, string Tag, string AssetPattern, string Exe, string Sha256, string VersionArgs, string VersionLinePattern, string Publisher = "",
                             string AssetSha256 = "", string CompilerSha256 = "", string PublisherSubject = "")
{
    public bool Updatable => Publisher.Length > 0;
}

public sealed partial class Tools(EdrPaths paths, Action<string>? log = null)
{
    public static readonly ToolSpec[] Pinned =
    [
        new("Hayabusa", "Yamato-Security/hayabusa", "v4.3.1", @"-win-x64\.zip$", @"hayabusa\hayabusa.exe", "411CE8749115C85B359ADE15B9824B38650B06274DC816D1D4B9035859C8C573", "help", "",
            AssetSha256: "E4196A5E9C9BF46265A45D5272EFB2DAA489871F2F8AD0C2485A72A0FD0C8DDB"),
        new("YARA", "VirusTotal/yara", "v4.6.0", @"win64\.zip$", "yara64.exe", "6B4897B945F408080645EC06E2D2540F067A57A68D5E5830781CDC1D88FC41E2", "-v", "",
            AssetSha256: "5E7124F173ED442458429AC0F79A4DB2C024CC183C595737D477A7575D81E6DC", CompilerSha256: "1E9FF85A0D866501B86879F32032573AFE8F49C2B6714DF8678A89E9B4458178"),
        new("OSV-Scanner", "google/osv-scanner", "v2.7.0", @"windows_amd64\.exe$", "osv-scanner.exe", "9964ED64EC9A387391EB4CC006AD5C531154821AEF29B793E02C448DE4686438", "--version", "",
            AssetSha256: "9964ED64EC9A387391EB4CC006AD5C531154821AEF29B793E02C448DE4686438"),
        new("Velociraptor", "Velocidex/velociraptor", "v0.77.3", @"windows-amd64\.exe(\.gz)?$", "velociraptor.exe", "3D20A5A2D272E3EB2BCCAE4A80EBE469FC1A6F63EB4A8F8A586DBAE356437D32", "version", "^version:", Publisher: "Rapid7 LLC",
            AssetSha256: "0B9CD957E5605DA74994A6C29934DA9AF0E3AF9C9B808F2274C826FBA32DC3AE", PublisherSubject: "C=US, CN=Rapid7 LLC, L=Boston, O=Rapid7 LLC, S=Massachusetts"),
    ];

    public static ToolSpec? Spec(string name) => Pinned.FirstOrDefault(t => Ps.Eq(t.Name, name));

    private static readonly Lazy<HttpClient> Client = new(() =>
    {
        var h = new HttpClientHandler { AutomaticDecompression = DecompressionMethods.All, UseProxy = true, DefaultProxyCredentials = ProxyCredentials(Native.Win32.IsSystem()) };
        var c = new HttpClient(h) { Timeout = TimeSpan.FromMinutes(10), MaxResponseContentBufferSize = MaxBufferedResponse };
        c.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("FreeEDR", "2"));
        return c;
    });

    public static HttpClient Http => Client.Value;

    public static ICredentials? ProxyCredentials(bool runningAsSystem) => runningAsSystem ? null : CredentialCache.DefaultCredentials;

    public const int MaxBufferedResponse = 16 * 1024 * 1024;
    public const long MaxFeedBytes = 64L * 1024 * 1024;

    public sealed class LimitedStream(Stream inner, long maxBytes) : Stream
    {
        private long _read;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _read; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) => Count(inner.Read(buffer, offset, count));

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => Count(await inner.ReadAsync(buffer, ct));

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

        private int Count(int n)
        {
            _read += n;
            if (_read > maxBytes) throw new IOException($"the download is larger than {maxBytes / 1048576} MB, FreeEDR's limit");
            return n;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
    }

    public static async Task<string> ReadTextBounded(HttpContent content, long maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength > maxBytes) throw new IOException($"the answer is larger than {maxBytes} bytes");
        await using var input = await content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        int n;
        while ((n = await input.ReadAsync(buffer, ct)) > 0)
        {
            if (ms.Length + n > maxBytes) throw new IOException($"the answer is larger than {maxBytes} bytes");
            ms.Write(buffer, 0, n);
        }
        return System.Text.Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private void Log(string s) => log?.Invoke(s);

    public string ExePath(ToolSpec t) => Path.Combine(paths.BinDir, t.Exe);

    public string? InstalledVersion(ToolSpec t) => VersionOfExe(t, ExePath(t));

    private static string? VersionOfExe(ToolSpec t, string exe)
    {
        if (!File.Exists(exe)) return null;
        var run = Native.Sandbox.RunCapture(exe, t.VersionArgs.Split(' '), timeoutSeconds: 30, memoryMb: 1024, workDir: Path.GetDirectoryName(exe)!);
        if (!run.Started) return VersionOf(FileVersionInfo.GetVersionInfo(exe).ProductVersion);
        var output = run.Output;
        var lines = output.Split('\n');
        var line = t.VersionLinePattern.Length > 0 ? lines.FirstOrDefault(l => Ps.Match(l, t.VersionLinePattern)) : lines.FirstOrDefault(l => l.Trim().Length > 0);
        return VersionOf(line ?? output);
    }

    public static string? VersionOf(string? text)
    {
        var m = VersionRx().Match(text ?? "");
        return m.Success ? m.Groups[1].Value : null;
    }

    public async Task<(string Tag, string Url, List<(string Name, string Url, string? Sha256)> Assets)?> LatestRelease(string repo, string? tag = null, CancellationToken ct = default)
    {
        try
        {
            var api = $"https://api.github.com/repos/{repo}/releases/{(tag is null ? "latest" : "tags/" + tag)}";
            using var req = new HttpRequestMessage(HttpMethod.Get, api);
            if (Environment.GetEnvironmentVariable("EDR_GITHUB_TOKEN") is { Length: > 0 } token) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var resp = await Http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode) return null;
            var j = JsonFile.Parse(await resp.Content.ReadAsStringAsync(ct)) as JsonObject;
            if (j is null) return null;
            var assets = j.Objects("assets").Select(a =>
            {
                var d = a.Str("digest");
                return (a.Str("name"), a.Str("browser_download_url"), d.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ? d[7..].ToUpperInvariant() : null);
            }).ToList();
            return (j.Str("tag_name"), j.Str("html_url").Length > 0 ? j.Str("html_url") : $"https://github.com/{repo}/releases", assets);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException) { return null; }
    }

    public const long MaxToolDownloadBytes = 400L * 1024 * 1024;

    public async Task Download(string url, string file, CancellationToken ct = default, long maxBytes = MaxToolDownloadBytes)
    {
        using var resp = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();
        if (resp.Content.Headers.ContentLength > maxBytes) throw new IOException($"the download is larger than {maxBytes / 1048576} MB, FreeEDR's limit");
        try
        {
            await using var fs = File.Create(file);
            await using var src = new LimitedStream(await resp.Content.ReadAsStreamAsync(ct), maxBytes);
            await src.CopyToAsync(fs, ct);
        }
        catch (IOException)
        {
            JsonFile.TryDelete(file);
            throw;
        }
    }

    public static bool IsPackagedToolFile(string rel) =>
        rel.StartsWith(@"bin\hayabusa\", StringComparison.OrdinalIgnoreCase) || rel.StartsWith(@"seed\", StringComparison.OrdinalIgnoreCase) ||
        Ps.Rx(@"^bin\\(yara64|yarac64|osv-scanner|velociraptor)\.exe$").IsMatch(rel);

    public static string Sha256Of(string file)
    {
        using var fs = File.OpenRead(file);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    public string CompilerPath => paths.YaracExe;

    public bool KeepInstalled(ToolSpec t)
    {
        var target = ExePath(t);
        if (!File.Exists(target)) return false;
        if (t.CompilerSha256.Length > 0 && (!File.Exists(CompilerPath) || !Ps.Eq(Sha256Of(CompilerPath), t.CompilerSha256))) return false;
        if (Ps.Eq(Sha256Of(target), t.Sha256)) return true;
        return t.Updatable && IsNewerSigned(t, PublisherOf(target), InstalledVersion(t));
    }

    public static bool IsNewerSigned(ToolSpec t, string? signer, string? version) =>
        t.Updatable && signer is { Length: > 0 } && Ps.Eq(signer, t.Publisher) &&
        Version.TryParse(version, out var v) && Version.TryParse(VersionOf(t.Tag), out var pin) && v >= pin;

    public async Task<string> EnsurePinned(ToolSpec t, CancellationToken ct = default)
    {
        if (KeepInstalled(t)) return $"OK {t.Name} present";
        var rel = await LatestRelease(t.Repo, t.Tag, ct) ?? throw new IOException($"{t.Name} {t.Tag}: GitHub not reachable");
        var asset = rel.Assets.FirstOrDefault(a => Ps.Match(a.Name, t.AssetPattern) && !Ps.Match(a.Name, "live-response|debug|msi"));
        if (asset.Name is null) throw new IOException($"{t.Name} {t.Tag}: no matching release asset");
        await InstallAsset(t, asset.Name, asset.Url, ct);
        return $"OK {t.Name} {t.Tag} downloaded and verified";
    }

    public async Task<(bool Ok, string Message)> UpdateToLatest(ToolSpec t, CancellationToken ct = default)
    {
        if (!t.Updatable)
            return (false, $"{t.Name}: its releases are not digitally signed by their publisher, so FreeEDR does not install them from GitHub. A checked version comes with the next FreeEDR update.");
        var rel = await LatestRelease(t.Repo, null, ct);
        if (rel is null) return (false, $"{t.Name}: GitHub is not reachable");
        var asset = rel.Value.Assets.FirstOrDefault(a => Ps.Match(a.Name, t.AssetPattern) && !Ps.Match(a.Name, "live-response|debug|msi"));
        if (asset.Name is null) return (false, $"{t.Name} {rel.Value.Tag}: no matching release asset");
        if (asset.Sha256 is null) return (false, $"{t.Name} {rel.Value.Tag}: GitHub publishes no SHA256 digest for {asset.Name}; not updated");
        var current = InstalledVersion(t);
        if (current is not null && VersionOf(rel.Value.Tag) is { } latest && Version.TryParse(latest, out var lv) && Version.TryParse(current, out var cv) && lv <= cv)
            return (true, $"{t.Name} {current} is already the latest version");

        var target = ExePath(t);
        var candidate = Path.Combine(paths.DownloadDir, $"{t.Name}-candidate.exe");
        var backup = target + ".old";
        try
        {
            await FetchExe(t, asset.Name, asset.Url, candidate, asset.Sha256, ct);
            var signer = PublisherOf(candidate);
            var subject = PublisherSubjectOf(candidate);
            if (!Ps.Eq(signer, t.Publisher) || (t.PublisherSubject.Length > 0 && !string.Equals(AppRelease.NormalizeSubject(subject), t.PublisherSubject, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException(signer is null
                    ? $"{t.Name} {rel.Value.Tag} is not validly signed; a signature of {t.Publisher} is required"
                    : $"{t.Name} {rel.Value.Tag} is signed by '{signer}', not by {t.Publisher}");
            if (VersionOfExe(t, candidate) is null) throw new IOException("the new version does not run");
            if (File.Exists(target)) File.Move(target, backup, true);
            File.Move(candidate, target, true);
            if (InstalledVersion(t) is null) throw new IOException("the new version does not run from the install folder");
            JsonFile.TryDelete(backup);
            return (true, $"{t.Name} updated to {rel.Value.Tag} (signed by {t.Publisher}; SHA256 matches GitHub's digest)");
        }
        catch (Exception e) when (e is IOException or HttpRequestException or UnauthorizedAccessException or InvalidDataException or TaskCanceledException)
        {
            if (File.Exists(backup)) { JsonFile.TryDelete(target); File.Move(backup, target, true); }
            return (false, $"{t.Name} update failed, kept the installed version: {e.Message}");
        }
        finally { JsonFile.TryDelete(candidate); }
    }

    internal static Func<string, string?> PublisherOf { get; set; } = f => new Native.AuthenticodeSigners().SignerOf(f);

    internal static Func<string, string?> PublisherSubjectOf { get; set; } = f => new Native.AuthenticodeSigners(checkRevocation: true).SubjectOf(f);

    private async Task FetchExe(ToolSpec t, string assetName, string url, string file, string expectedAssetSha, CancellationToken ct)
    {
        Directory.CreateDirectory(paths.DownloadDir);
        var dl = Path.Combine(paths.DownloadDir, Path.GetFileName(assetName));
        try
        {
            Log($"Downloading {t.Name}: {assetName}");
            await Download(url, dl, ct);
            if (Sha256Of(dl) != expectedAssetSha) throw new InvalidDataException($"{t.Name}: download does not match GitHub's SHA256 digest");
            if (dl.EndsWith(".gz", StringComparison.OrdinalIgnoreCase))
            {
                await using var input = File.OpenRead(dl);
                await using var gz = new GZipStream(input, CompressionMode.Decompress);
                await using var output = File.Create(file);
                await gz.CopyToAsync(output, ct);
            }
            else if (dl.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) File.Copy(dl, file, true);
            else throw new InvalidDataException($"{t.Name}: {assetName} is not an .exe or .exe.gz");
        }
        finally { JsonFile.TryDelete(dl); }
    }

    private async Task InstallAsset(ToolSpec t, string assetName, string url, CancellationToken ct)
    {
        if (t.AssetSha256.Length != 64) throw new InvalidDataException($"{t.Name}: no pinned SHA256 for the release file - refusing to install");
        Directory.CreateDirectory(paths.DownloadDir);
        var dl = Path.Combine(paths.DownloadDir, Path.GetFileName(assetName));
        var stage = Path.Combine(paths.DownloadDir, "x-" + t.Name);
        try
        {
            Log($"Downloading {t.Name}: {assetName}");
            await Download(url, dl, ct);
            if (!Ps.Eq(Sha256Of(dl), t.AssetSha256)) throw new InvalidDataException($"{t.Name}: {assetName} does not match the pinned SHA256 - refusing to install");
            DeleteTree(stage);
            Directory.CreateDirectory(stage);
            var exeName = Path.GetFileName(t.Exe);
            if (dl.EndsWith(".gz", StringComparison.OrdinalIgnoreCase))
            {
                await using var input = File.OpenRead(dl);
                await using var gz = new GZipStream(input, CompressionMode.Decompress);
                await using var output = File.Create(Path.Combine(stage, exeName));
                await gz.CopyToAsync(output, ct);
            }
            else if (dl.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                ZipFile.ExtractToDirectory(dl, stage, true);
                if (t.Name == "Hayabusa")
                {
                    var built = Directory.GetFiles(stage, "hayabusa-*-win-x64.exe").FirstOrDefault() ?? throw new IOException("hayabusa executable not found in the archive");
                    File.Move(built, Path.Combine(stage, exeName), true);
                }
            }
            else File.Copy(dl, Path.Combine(stage, exeName), true);

            var staged = Directory.GetFiles(stage, exeName, SearchOption.AllDirectories).FirstOrDefault() ?? throw new IOException($"{t.Name}: {exeName} not found in {assetName}");
            if (!Ps.Eq(Sha256Of(staged), t.Sha256)) throw new InvalidDataException($"{t.Name}: SHA256 mismatch - refusing to install");
            string? compiler = null;
            if (t.CompilerSha256.Length > 0)
            {
                compiler = Directory.GetFiles(stage, "yarac64.exe", SearchOption.AllDirectories).FirstOrDefault() ?? throw new IOException($"{t.Name}: yarac64.exe not found in {assetName}");
                if (!Ps.Eq(Sha256Of(compiler), t.CompilerSha256)) throw new InvalidDataException($"{t.Name}: yarac64.exe SHA256 mismatch - refusing to install");
            }

            var target = ExePath(t);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            if (t.Name == "Hayabusa") CopyTree(stage, paths.HayabusaDir);
            else File.Copy(staged, target, true);
            if (compiler is not null) File.Copy(compiler, CompilerPath, true);
        }
        finally
        {
            JsonFile.TryDelete(dl);
            try { DeleteTree(stage); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    public static void DeleteTree(string dir)
    {
        var d = new DirectoryInfo(dir);
        if (!d.Exists) return;
        if ((d.Attributes & FileAttributes.ReparsePoint) == 0)
            foreach (var f in d.EnumerateFileSystemInfos("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true }))
                if ((f.Attributes & FileAttributes.ReadOnly) != 0) f.Attributes &= ~FileAttributes.ReadOnly;
        d.Delete(true);
    }

    public static void CopyTree(string from, string to)
    {
        foreach (var d in Directory.GetDirectories(from, "*", SearchOption.AllDirectories)) Directory.CreateDirectory(Path.Combine(to, Path.GetRelativePath(from, d)));
        Directory.CreateDirectory(to);
        foreach (var f in Directory.GetFiles(from, "*", SearchOption.AllDirectories)) File.Copy(f, Path.Combine(to, Path.GetRelativePath(from, f)), true);
    }

    public static (int Exit, string Output) RunCapture(string exe, IEnumerable<string> args, string? workDir = null, int timeoutSeconds = 120, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = workDir ?? Path.GetDirectoryName(exe) ?? "",
        };
        foreach (var a in args) if (a.Length > 0) psi.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEndAsync(ct);
            var e = p.StandardError.ReadToEndAsync(ct);
            using var reg = ct.Register(() => Native.ProcessKill.Tree(p));
            if (!p.WaitForExit(timeoutSeconds * 1000)) { Native.ProcessKill.Tree(p); return (-1, "timeout"); }
            Task.WaitAny(Task.WhenAll(o, e), Task.Delay(TimeSpan.FromSeconds(10)));
            return (p.ExitCode, (o.IsCompletedSuccessfully ? o.Result : "") + (e.IsCompletedSuccessfully ? e.Result : ""));
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return (-1, ex.Message); }
    }

    [GeneratedRegex(@"(\d+\.\d+(\.\d+)?)")]
    private static partial Regex VersionRx();
}
