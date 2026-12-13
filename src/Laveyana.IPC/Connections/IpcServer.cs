using System.Security.Authentication;
using Laveyana.IPC.Dispatch;
using Laveyana.IPC.Security;
using Laveyana.IPC.Transport;
using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Connections;

/// <summary>Unary receiver: TLS, negotiated receiving registry, bounded parallel dispatch and
/// a single response writer per connection. The transport owns its accepted streams.</summary>
public sealed class IpcServer
{
    private const int RequestBudget = 4096;
    private readonly ILocalIpcTransport _transport;
    private readonly IpcTlsAuthenticator _authenticator;
    private readonly IpcDispatcher _dispatcher;
    private readonly int _maximumPending;

    public IpcServer(ILocalIpcTransport transport, IpcTlsAuthenticator authenticator,
        IpcDispatcher dispatcher, int maximumPendingPerConnection = 8)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(authenticator);
        ArgumentNullException.ThrowIfNull(dispatcher);
        if (maximumPendingPerConnection is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(maximumPendingPerConnection));
        _transport = transport;
        _authenticator = authenticator;
        _dispatcher = dispatcher;
        _maximumPending = maximumPendingPerConnection;
    }

    public Task ListenAsync(IpcEndpoint endpoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (endpoint.ComponentId != _dispatcher.RecipientComponentId)
            throw new ArgumentException("Endpoint differs from local recipient.", nameof(endpoint));
        return _transport.ListenAsync(endpoint, ServeAsync, cancellationToken);
    }

    private async ValueTask ServeAsync(Stream transport, CancellationToken cancellationToken)
    {
        try
        {
            await using var session = await _authenticator.AcceptAsync(transport, cancellationToken).ConfigureAwait(false);
            await session.ExchangeCapabilitiesAsync(_dispatcher.Capabilities, cancellationToken).ConfigureAwait(false);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            using var writer = new SemaphoreSlim(1, 1);
            var codec = new IpcFrameCodec(frameTimeout: TimeSpan.FromSeconds(30));
            var used = new HashSet<Guid>();
            var workers = new List<Task>(_maximumPending);
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    var request = await codec.ReadRequestAsync(session.Stream, stop.Token).ConfigureAwait(false);
                    if (request is null) break;
                    workers.RemoveAll(static task => task.IsCompletedSuccessfully);
                    // Do not wait on a saturated receive loop or allow an unbounded replay cache.
                    if (workers.Count >= _maximumPending || used.Count >= RequestBudget || !used.Add(request.RequestId))
                        throw new InvalidDataException("Session capacity or request correlation violated.");
                    workers.Add(Task.Run(() => ProcessAsync(request)));
                }
            }
            finally
            {
                stop.Cancel();
                await Task.WhenAll(workers).ConfigureAwait(false);
            }

            async Task ProcessAsync(IpcRequest request)
            {
                try
                {
                    var response = await _dispatcher.DispatchAsync(session, request, stop.Token).ConfigureAwait(false);
                    await writer.WaitAsync(stop.Token).ConfigureAwait(false);
                    try { await codec.WriteResponseAsync(session.Stream, response, stop.Token).ConfigureAwait(false); }
                    finally { writer.Release(); }
                }
                catch
                {
                    stop.Cancel();
                    throw;
                }
            }
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or InvalidDataException or
            OperationCanceledException or ObjectDisposedException or UnauthorizedAccessException)
        {
            // Ordinary peer failures end only this connection. The raw listener releases its slot.
            // No peer-controlled exception text is emitted.
        }
    }
}
