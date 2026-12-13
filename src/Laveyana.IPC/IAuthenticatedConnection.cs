namespace Laveyana.IPC;

/// <summary>Peer metadata supplied by a verified handshake, never by a claimed request sender.</summary>
public sealed record PeerIdentity(string ComponentId, string KeyId);

/// <summary>Contract for an authenticated local connection.</summary>
public interface IAuthenticatedConnection : IAsyncDisposable
{
    PeerIdentity Peer { get; }
    ValueTask<IpcResponse> InvokeAsync(IpcRequest request, CancellationToken cancellationToken = default);
}
