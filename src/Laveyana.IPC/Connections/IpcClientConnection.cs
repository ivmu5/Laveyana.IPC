using Laveyana.IPC.Dispatch;
using Laveyana.IPC.Security;
using Laveyana.IPC.Transport;
using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Connections;

/// <summary>Multiplexed unary client. Owns the transport, authenticates the expected peer and
/// correlates responses. Cancelling an admitted invocation closes the entire connection;
/// its execution outcome may be unknown. Never retries automatically.</summary>
public sealed class IpcClientConnection : IAuthenticatedConnection
{
    private const int RequestBudget = 4096;
    private readonly Stream _transport;
    private readonly IpcTlsSession _session;
    private readonly IpcFrameCodec _codec = new(frameTimeout: TimeSpan.FromSeconds(30));
    private readonly object _gate = new();
    private readonly Dictionary<Guid, TaskCompletionSource<IpcResponse>> _pending = new();
    private readonly HashSet<Guid> _used = new();
    private readonly SemaphoreSlim _writer = new(1, 1);
    private readonly CancellationTokenSource _stop = new();
    private readonly int _maximumPending;
    private readonly TimeSpan _timeout;
    private readonly Task _reader;
    private bool _closed;

    private IpcClientConnection(Stream transport, IpcTlsSession session, IpcCapabilitySet capabilities,
        int maximumPending, TimeSpan timeout)
    {
        _transport = transport;
        _session = session;
        RemoteCapabilities = capabilities;
        _maximumPending = maximumPending;
        _timeout = timeout;
        _reader = ReadLoopAsync();
    }

    public PeerIdentity Peer => new(_session.Peer.ComponentId, _session.Peer.KeyId);
    public IpcTrustedPeer TrustedPeer => _session.Peer;
    public IpcCapabilitySet RemoteCapabilities { get; }

    public static async ValueTask<IpcClientConnection> ConnectAsync(ILocalIpcTransport transport,
        IpcEndpoint endpoint, IpcTlsAuthenticator authenticator, IpcTrustedPeer expectedPeer,
        int maximumPending = 8, TimeSpan? callTimeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(authenticator);
        ArgumentNullException.ThrowIfNull(expectedPeer);
        if (endpoint.ComponentId != expectedPeer.ComponentId)
            throw new ArgumentException("Endpoint and expected component differ.", nameof(expectedPeer));
        if (maximumPending is < 1 or > 64) throw new ArgumentOutOfRangeException(nameof(maximumPending));
        var timeout = callTimeout ?? TimeSpan.FromSeconds(30);
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(2))
            throw new ArgumentOutOfRangeException(nameof(callTimeout));

        var stream = await transport.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
        IpcTlsSession? session = null;
        try
        {
            session = await authenticator.ConnectAsync(stream, expectedPeer, cancellationToken).ConfigureAwait(false);
            // This client is outbound-only; it does not advertise any receiving handlers.
            var remote = await session.ExchangeCapabilitiesAsync(new IpcCapabilitySet([]), cancellationToken)
                .ConfigureAwait(false);
            return new IpcClientConnection(stream, session, remote, maximumPending, timeout);
        }
        catch
        {
            try { if (session is not null) await session.DisposeAsync().ConfigureAwait(false); }
            finally { await stream.DisposeAsync().ConfigureAwait(false); }
            throw;
        }
    }

    public async ValueTask<IpcResponse> InvokeAsync(IpcRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.RequestId == Guid.Empty || !IpcIdentifiers.IsCanonical(request.OperationId, 160) ||
            request.ContractVersion <= 0 || request.Payload.Length > IpcDispatcher.MaximumPayloadBytes)
            throw new ArgumentException("Invalid request.", nameof(request));
        if (!RemoteCapabilities.Supports(new(request.OperationId, request.ContractVersion, IpcCapabilityKind.Command)) &&
            !RemoteCapabilities.Supports(new(request.OperationId, request.ContractVersion, IpcCapabilityKind.Query)))
            return new(request.RequestId, IpcStatus.Unsupported, ReadOnlyMemory<byte>.Empty);

        // Validate and snapshot before admitting the call. Invalid local data need not break a session.
        var payload = request.Payload.ToArray();
        if (payload.Length != 0)
            using (IpcFrameCodec.ParsePayload(payload)) { }
        request = request with { Payload = payload };
        var completion = new TaskCompletionSource<IpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken stopToken;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            if (_used.Contains(request.RequestId)) throw new InvalidOperationException("Request ID already used.");
            if (_used.Count >= RequestBudget) throw new InvalidOperationException("Session request budget exhausted; reconnect.");
            if (_pending.Count >= _maximumPending)
                return new(request.RequestId, IpcStatus.Rejected, ReadOnlyMemory<byte>.Empty);
            _used.Add(request.RequestId);
            _pending.Add(request.RequestId, completion);
            stopToken = _stop.Token;
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stopToken);
        deadline.CancelAfter(_timeout);
        try
        {
            await _writer.WaitAsync(deadline.Token).ConfigureAwait(false);
            try { await _codec.WriteRequestAsync(_session.Stream, request, deadline.Token).ConfigureAwait(false); }
            finally { _writer.Release(); }
            return await completion.Task.WaitAsync(deadline.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
        {
            Close();
            // The individual caller receives its cancellation, not a fabricated remote status.
            if (cancellationToken.IsCancellationRequested)
                cancellationToken.ThrowIfCancellationRequested();
            throw new IOException("IPC invocation interrupted; execution outcome may be unknown.", ex);
        }
        finally
        {
            lock (_gate) _pending.Remove(request.RequestId);
            // Close may have faulted this completion before it was awaited (e.g. write failure).
            if (completion.Task.IsFaulted) _ = completion.Task.Exception;
        }
    }

    private async Task ReadLoopAsync()
    {
        try
        {
            while (true)
            {
                var response = await _codec.ReadResponseAsync(_session.Stream, _stop.Token).ConfigureAwait(false);
                if (response is null || response.Payload.Length > IpcDispatcher.MaximumPayloadBytes)
                    throw new InvalidDataException("Invalid or missing response.");
                lock (_gate)
                {
                    if (!_pending.TryGetValue(response.RequestId, out var completion) ||
                        !completion.TrySetResult(response))
                        throw new InvalidDataException("Unexpected response correlation.");
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
        {
            Close();
        }
    }

    private void Close()
    {
        lock (_gate)
        {
            if (_closed) return;
            _closed = true;
            foreach (var completion in _pending.Values)
                completion.TrySetException(new IOException("IPC connection closed; execution outcome may be unknown."));
        }
        try { _stop.Cancel(); }
        finally
        {
            try { _transport.Dispose(); }
            catch (IOException) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            Close();
            await _reader.ConfigureAwait(false);
        }
        finally
        {
            // Close intentionally aborts the underlying transport before waiting for the reader.
            // TLS cleanup may attempt a close notification on that already closed pipe.
            try { await _session.DisposeAsync().ConfigureAwait(false); }
            catch (Exception ex) when (ex is ObjectDisposedException or IOException) { }
        }
        // Calls already admitted can still be unwinding; do not dispose their shared semaphore/CTS.
        // Neither creates a native wait handle here, and both are reclaimed with this connection.
    }
}
