using Laveyana.IPC.Transport;

namespace Laveyana.IPC.Discovery;

/// <summary>Owner-controlled registration. Call RenewAsync periodically (e.g. every 10 s for a
/// 30 s lease) from a host-owned background task. Dispose after stopping that task.</summary>
public sealed class EndpointLease : IAsyncDisposable
{
    private readonly LocalEndpointCatalog _catalog;
    private readonly TimeSpan _duration;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private string? _record;
    private bool _disposed;

    internal EndpointLease(LocalEndpointCatalog catalog, IpcEndpoint endpoint, TimeSpan duration)
    {
        _catalog = catalog;
        Endpoint = endpoint;
        _duration = duration;
    }

    public IpcEndpoint Endpoint { get; }

    public async ValueTask RenewAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var next = await _catalog.PublishAsync(Endpoint, _duration, cancellationToken).ConfigureAwait(false);
            var previous = _record;
            _record = next;
            if (previous is not null) LocalEndpointCatalog.TryDelete(previous);
        }
        finally { _gate.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            _disposed = true;
            if (_record is not null) LocalEndpointCatalog.TryDelete(_record);
            _record = null;
        }
        finally { _gate.Release(); }
    }
}
