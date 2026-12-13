using System.Globalization;
using System.Text;
using Laveyana.IPC.Transport;

namespace Laveyana.IPC.Discovery;

/// <summary>Local file-backed endpoint hints. The host must provide a private local directory
/// under its per-user application data root. No record is trusted for authentication.
/// File I/O is intended for background work, never realtime or UI threads.</summary>
public sealed class LocalEndpointCatalog
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private const int MaximumRecordBytes = 256;
    private const int MaximumFiles = 1024;
    private static readonly TimeSpan MaximumLease = TimeSpan.FromMinutes(2);
    private readonly string _directory;
    private readonly TimeProvider _clock;

    public LocalEndpointCatalog(string directory, TimeProvider? clock = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (!Path.IsPathFullyQualified(directory))
            throw new ArgumentException("An absolute local catalog directory is required.", nameof(directory));
        if (OperatingSystem.IsWindows() && directory.StartsWith(@"\\", StringComparison.Ordinal))
            throw new ArgumentException("UNC/device paths are not supported.", nameof(directory));
        _directory = Path.GetFullPath(directory);
        _clock = clock ?? TimeProvider.System;
        Directory.CreateDirectory(_directory);
        EnsureDirectory();
    }

    public async ValueTask<EndpointLease> RegisterAsync(IpcEndpoint endpoint, TimeSpan? leaseDuration = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        var duration = leaseDuration ?? TimeSpan.FromSeconds(30);
        if (duration < TimeSpan.FromSeconds(2) || duration > MaximumLease)
            throw new ArgumentOutOfRangeException(nameof(leaseDuration));
        var lease = new EndpointLease(this, endpoint, duration);
        await lease.RenewAsync(cancellationToken).ConfigureAwait(false);
        return lease;
    }

    /// <summary>Returns a bounded snapshot of nonexpired hints. Fails if the directory exceeds its scan budget.</summary>
    public async ValueTask<IReadOnlyList<IpcDiscoveryEntry>> DiscoverAsync(string? componentId = null,
        CancellationToken cancellationToken = default)
    {
        if (componentId is not null && !Wire.IpcIdentifiers.IsCanonical(componentId, 128))
            throw new ArgumentException("Invalid component ID.", nameof(componentId));
        var result = new Dictionary<IpcEndpoint, IpcDiscoveryEntry>();
        foreach (var path in GetRecordPaths(cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var entry = await TryReadAsync(path, cancellationToken).ConfigureAwait(false);
            if (entry is null || entry.ExpiresAt <= _clock.GetUtcNow() ||
                (componentId is not null && entry.Endpoint.ComponentId != componentId))
                continue;
            if (!result.TryGetValue(entry.Endpoint, out var existing) || existing.ExpiresAt < entry.ExpiresAt)
                result[entry.Endpoint] = entry;
        }
        // A scan can outlast a short lease.
        var now = _clock.GetUtcNow();
        return result.Values.Where(x => x.ExpiresAt > now)
            .OrderBy(x => x.Endpoint.ComponentId, StringComparer.Ordinal).ThenBy(x => x.Endpoint.InstanceId).ToArray();
    }

    /// <summary>Deletes expired valid immutable records only. Malformed files are ignored;
    /// administrators/hosts may quarantine them separately.</summary>
    public async ValueTask<int> RemoveExpiredAsync(CancellationToken cancellationToken = default)
    {
        int removed = 0;
        foreach (var path in GetRecordPaths(cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var entry = await TryReadAsync(path, cancellationToken).ConfigureAwait(false);
            if (entry is null || entry.ExpiresAt > _clock.GetUtcNow()) continue;
            // Each publication has a unique immutable name. Renewal never overwrites it.
            if (TryDelete(path)) removed++;
        }
        return removed;
    }

    internal async ValueTask<string> PublishAsync(IpcEndpoint endpoint, TimeSpan duration, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        EnsureDirectory();
        var expires = _clock.GetUtcNow().Add(duration).ToUnixTimeMilliseconds();
        string id = Guid.NewGuid().ToString("N");
        string temporary = Path.Combine(_directory, id + ".tmp");
        string destination = Path.Combine(_directory, id + ".ipc");
        byte[] bytes = Utf8.GetBytes(string.Join('\n', "1", endpoint.ComponentId, endpoint.InstanceId.ToString("N"),
            expires.ToString(CultureInfo.InvariantCulture)));
        bool created = false;
        try
        {
            await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                4096, FileOptions.Asynchronous))
            {
                created = true;
                await stream.WriteAsync(bytes.AsMemory(), token).ConfigureAwait(false);
                await stream.FlushAsync(token).ConfigureAwait(false);
            }
            token.ThrowIfCancellationRequested();
            File.Move(temporary, destination);
            created = false;
            return destination;
        }
        finally
        {
            if (created) TryDelete(temporary);
        }
    }

    internal static bool TryDelete(string path)
    {
        try
        {
            if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
            File.Delete(path);
            return true;
        }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    private string[] GetRecordPaths(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        EnsureDirectory();
        var paths = new List<string>();
        // Bound all entries, including unrelated or malformed files, not just valid records.
        int count = 0;
        foreach (string path in Directory.EnumerateFileSystemEntries(_directory))
        {
            token.ThrowIfCancellationRequested();
            if (++count > MaximumFiles) throw new IOException("IPC discovery catalog exceeds scan budget.");
            if (Path.GetExtension(path) == ".ipc" && Guid.TryParseExact(Path.GetFileNameWithoutExtension(path), "N", out _))
                paths.Add(path);
        }
        return paths.ToArray();
    }

    private async ValueTask<IpcDiscoveryEntry?> TryReadAsync(string path, CancellationToken token)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0) return null;
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                4096, FileOptions.Asynchronous);
            long length = stream.Length;
            if (length <= 0 || length > MaximumRecordBytes) return null;
            var bytes = new byte[(int)length];
            await stream.ReadExactlyAsync(bytes.AsMemory(), token).ConfigureAwait(false);
            if (stream.ReadByte() != -1) return null;
            string[] parts = Utf8.GetString(bytes).Split('\n');
            if (parts.Length != 4 || parts[0] != "1" ||
                !Wire.IpcIdentifiers.IsCanonical(parts[1], 128) ||
                !Guid.TryParseExact(parts[2], "N", out var instanceId) || instanceId == Guid.Empty ||
                !long.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out long milliseconds))
                return null;
            var expiry = DateTimeOffset.FromUnixTimeMilliseconds(milliseconds);
            // Excessive future leases and malformed dates are not accepted.
            if (expiry > _clock.GetUtcNow().Add(MaximumLease)) return null;
            return new(new IpcEndpoint(parts[1], instanceId), expiry);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    private void EnsureDirectory()
    {
        if ((File.GetAttributes(_directory) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("IPC discovery catalog must not be a reparse point.");
    }
}
