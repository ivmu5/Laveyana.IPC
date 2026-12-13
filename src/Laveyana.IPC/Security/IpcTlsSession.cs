using System.Net.Security;

namespace Laveyana.IPC.Security;

/// <summary>Authenticated transport only; does not authorize or dispatch operations.
/// The underlying transport stream remains owned by the caller.</summary>
public sealed class IpcTlsSession : IAsyncDisposable
{
    private readonly SslStream _stream;
    internal IpcTlsSession(SslStream stream, IpcTrustedPeer peer)
    {
        _stream = stream;
        Peer = peer;
    }

    public IpcTrustedPeer Peer { get; }
    public Stream Stream => _stream;
    public ValueTask DisposeAsync() => _stream.DisposeAsync();
}
