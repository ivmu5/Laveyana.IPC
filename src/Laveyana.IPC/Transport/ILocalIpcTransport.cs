namespace Laveyana.IPC.Transport;

/// <summary>Raw local transport only. Streams must be authenticated before application use.
/// The listener owns accepted streams; callbacks must not retain or dispose them and must honor cancellation.
/// The caller owns connected client streams.</summary>
public interface ILocalIpcTransport
{
    ValueTask<Stream> ConnectAsync(IpcEndpoint endpoint, CancellationToken cancellationToken = default);
    Task ListenAsync(IpcEndpoint endpoint, Func<Stream, CancellationToken, ValueTask> onConnection,
        CancellationToken cancellationToken = default);
}
