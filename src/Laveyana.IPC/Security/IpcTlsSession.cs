using System.Net.Security;
using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Security;

/// <summary>Authenticated transport only; does not authorize or dispatch operations.
/// The underlying transport stream remains owned by the caller.</summary>
public sealed class IpcTlsSession : IAsyncDisposable
{
    private readonly SslStream _stream;
    private readonly bool _server;
    private int _exchangeStarted;
    private int _disposed;
    private IpcCapabilitySet? _localCapabilities;

    internal IpcTlsSession(SslStream stream, IpcTrustedPeer peer, bool server)
    {
        _stream = stream;
        Peer = peer;
        _server = server;
    }

    public IpcTrustedPeer Peer { get; }

    /// <summary>Advanced raw TLS stream. Application frames must not be sent before
    /// capability exchange succeeds; the host must serialize usage.</summary>
    public Stream Stream => _stream;

    /// <summary>One-shot directional advertisement after TLS authentication, before application frames.
    /// Pass only actually registered receiving operations. Failure invalidates this session;
    /// the host must close its underlying transport. Do not call concurrently with raw stream I/O.</summary>
    public async ValueTask<IpcCapabilitySet> ExchangeCapabilitiesAsync(IpcCapabilitySet local,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(local);
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.CompareExchange(ref _exchangeStarted, 1, 0) != 0)
            throw new InvalidOperationException("Capability exchange already started.");
        var codec = new IpcFrameCodec();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            if (_server)
            {
                var remote = await codec.ReadCapabilitiesAsync(_stream, deadline.Token).ConfigureAwait(false);
                await codec.WriteCapabilitiesAsync(_stream, local, deadline.Token).ConfigureAwait(false);
                Volatile.Write(ref _localCapabilities, local);
                return remote;
            }
            await codec.WriteCapabilitiesAsync(_stream, local, deadline.Token).ConfigureAwait(false);
            var received = await codec.ReadCapabilitiesAsync(_stream, deadline.Token).ConfigureAwait(false);
            Volatile.Write(ref _localCapabilities, local);
            return received;
        }
        catch
        {
            await DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal bool HasNegotiatedCapabilities(IpcCapabilitySet local) =>
        Volatile.Read(ref _disposed) == 0 && ReferenceEquals(Volatile.Read(ref _localCapabilities), local);

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        return _stream.DisposeAsync();
    }
}
