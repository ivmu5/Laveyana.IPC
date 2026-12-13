using System.Security.Authentication;
using Laveyana.IPC.Dispatch;
using Laveyana.IPC.Security;
using Laveyana.IPC.Transport;
using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Subscriptions;

/// <summary>Dedicated, authenticated pull-based subscriptions. One subscription per
/// connection and one item per credit; no internal event queue or automatic retry.</summary>
public sealed class IpcSubscriptionServer
{
    private readonly ILocalIpcTransport _transport;
    private readonly IpcTlsAuthenticator _authenticator;
    private readonly IpcSubscriptionRegistry _registry;
    private readonly IIpcPeerTrust _trust;
    private readonly IIpcCallAuthorization _authorization;
    private readonly string _recipient;
    private readonly SemaphoreSlim _slots;
    private readonly TimeSpan _itemTimeout;

    public IpcSubscriptionServer(ILocalIpcTransport transport, IpcTlsAuthenticator authenticator,
        string recipientComponentId, IpcSubscriptionRegistry registry, IIpcPeerTrust trust,
        IIpcCallAuthorization authorization, int maximumSubscriptions = 4, TimeSpan? itemTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(authenticator);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(authorization);
        if (!IpcIdentifiers.IsCanonical(recipientComponentId, 128))
            throw new ArgumentException("Invalid recipient.", nameof(recipientComponentId));
        if (maximumSubscriptions is < 1 or > 32)
            throw new ArgumentOutOfRangeException(nameof(maximumSubscriptions));
        _itemTimeout = itemTimeout ?? TimeSpan.FromSeconds(15);
        if (_itemTimeout <= TimeSpan.Zero || _itemTimeout > TimeSpan.FromSeconds(20))
            throw new ArgumentOutOfRangeException(nameof(itemTimeout));
        _transport = transport;
        _authenticator = authenticator;
        _registry = registry;
        _trust = trust;
        _authorization = authorization;
        _recipient = recipientComponentId;
        _slots = new(maximumSubscriptions, maximumSubscriptions);
    }

    public Task ListenAsync(IpcEndpoint endpoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (endpoint.ComponentId != _recipient)
            throw new ArgumentException("Endpoint differs from local recipient.", nameof(endpoint));
        return _transport.ListenAsync(endpoint, ServeAsync, cancellationToken);
    }

    private async ValueTask ServeAsync(Stream transport, CancellationToken token)
    {
        if (!_slots.Wait(0)) return;
        try
        {
            await using var session = await _authenticator.AcceptAsync(transport, token).ConfigureAwait(false);
            await session.ExchangeCapabilitiesAsync(_registry.Capabilities, token).ConfigureAwait(false);
            var codec = new IpcFrameCodec(frameTimeout: TimeSpan.FromSeconds(30));
            var request = await codec.ReadSubscriptionAsync(session.Stream, token).ConfigureAwait(false);
            if (request is null) return;
            var id = request.RequestId;
            async ValueTask AckAsync(IpcStatus status) =>
                await codec.WriteResponseAsync(session.Stream, new(id, status, ReadOnlyMemory<byte>.Empty), token)
                    .ConfigureAwait(false);
            async ValueTask EndAsync(IpcStatus status) =>
                await codec.WriteSubscriptionFrameAsync(session.Stream,
                    new(id, IpcSubscriptionFrameKind.End, status, ReadOnlyMemory<byte>.Empty), token).ConfigureAwait(false);

            if (!IsTrusted(session.Peer)) { await AckAsync(IpcStatus.Rejected); return; }
            if (!_registry.TryGet(request.OperationId, request.ContractVersion, out var registration))
            { await AckAsync(IpcStatus.Unsupported); return; }
            if (request.Payload.Length > IpcDispatcher.MaximumPayloadBytes)
            { await AckAsync(IpcStatus.Rejected); return; }
            var context = new IpcCallContext(session.Peer, _recipient, registration.Capability, id, request.Payload.ToArray());
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
            lifetime.CancelAfter(_itemTimeout);
            bool allowed;
            try
            {
                allowed = registration.Validate(context.Payload) &&
                    await IsAllowedAsync(context, lifetime.Token).ConfigureAwait(false);
                lifetime.Token.ThrowIfCancellationRequested();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
            { allowed = false; }
            if (!allowed) { await AckAsync(IpcStatus.Rejected); return; }

            // The producer sees one lifetime token, including per-item deadlines and shutdown.
            // A timed-out producer ends the whole subscription, never leaves an orphaned MoveNext.
            lifetime.CancelAfter(Timeout.InfiniteTimeSpan);
            IAsyncEnumerator<ReadOnlyMemory<byte>>? source = null;
            try
            {
                await AckAsync(IpcStatus.Succeeded);
                while (!token.IsCancellationRequested)
                {
                    var credit = await codec.ReadSubscriptionFrameAsync(session.Stream, token).ConfigureAwait(false);
                    if (credit is null) return;
                    if (credit.RequestId != id || credit.Kind != IpcSubscriptionFrameKind.Next)
                        throw new InvalidDataException("Invalid subscription credit.");

                    lifetime.CancelAfter(_itemTimeout);
                    IpcStatus terminal = IpcStatus.Unknown;
                    ReadOnlyMemory<byte> item = default;
                    try
                    {
                        if (!await IsAllowedAsync(context, lifetime.Token).ConfigureAwait(false))
                            terminal = IpcStatus.Rejected;
                        else
                        {
                            lifetime.Token.ThrowIfCancellationRequested();
                            source ??= registration.Open(context, lifetime.Token).GetAsyncEnumerator(lifetime.Token);
                            bool more = await source.MoveNextAsync().ConfigureAwait(false);
                            lifetime.Token.ThrowIfCancellationRequested();
                            if (!await IsAllowedAsync(context, lifetime.Token).ConfigureAwait(false))
                                terminal = IpcStatus.Rejected;
                            else if (!more) terminal = IpcStatus.Succeeded;
                            else
                            {
                                if (source.Current.Length > IpcDispatcher.MaximumPayloadBytes)
                                    terminal = IpcStatus.Failed;
                                else
                                {
                                    item = source.Current.ToArray();
                                    if (!item.IsEmpty)
                                        using (IpcFrameCodec.ParsePayload(item)) { }
                                    if (!registration.ValidateItem(item)) terminal = IpcStatus.Failed;
                                }
                            }
                            lifetime.Token.ThrowIfCancellationRequested();
                        }
                    }
                    catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
                    { terminal = IpcStatus.Cancelled; }
                    catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
                    { terminal = IpcStatus.Failed; }
                    finally { lifetime.CancelAfter(Timeout.InfiniteTimeSpan); }

                    if (terminal != IpcStatus.Unknown)
                    { await EndAsync(terminal); return; }
                    // Check key once more immediately before sending. Already transmitted data
                    // cannot be revoked. Policy implementations must be cooperative and bounded.
                    if (!IsTrusted(context.Sender))
                    { await EndAsync(IpcStatus.Rejected); return; }
                    await codec.WriteSubscriptionFrameAsync(session.Stream,
                        new(id, IpcSubscriptionFrameKind.Item, IpcStatus.Unknown, item), token).ConfigureAwait(false);
                }
            }
            finally
            {
                lifetime.Cancel();
                if (source is not null)
                {
                    try { await source.DisposeAsync().ConfigureAwait(false); }
                    catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
                    { /* Host source cleanup failure must not stop unrelated subscriptions. */ }
                }
            }
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or
            OperationCanceledException or ObjectDisposedException or UnauthorizedAccessException)
        { /* Peer failure terminates only this subscription. */ }
        finally { _slots.Release(); }
    }

    private bool IsTrusted(IpcTrustedPeer peer)
    {
        try { return _trust.Resolve(peer.KeyId) == peer; }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException) { return false; }
    }

    private async ValueTask<bool> IsAllowedAsync(IpcCallContext context, CancellationToken token)
    {
        try
        {
            return IsTrusted(context.Sender) &&
                await _authorization.EvaluateAsync(context, token).ConfigureAwait(false) == IpcAccessDecision.Allow &&
                !token.IsCancellationRequested && IsTrusted(context.Sender);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException) { return false; }
    }
}
