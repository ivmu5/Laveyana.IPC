namespace Laveyana.IPC;

/// <summary>Peer metadata supplied by a future verified handshake, never by a claimed request sender.</summary>
public sealed record PeerIdentity(string ComponentId, string KeyId);

/// <summary>Contract for a future authenticated local connection. No implementation is provided.</summary>
public interface IAuthenticatedConnection : IAsyncDisposable
{
    PeerIdentity Peer { get; }
    ValueTask<IpcResponse> InvokeAsync(IpcRequest request, CancellationToken cancellationToken = default);
}
