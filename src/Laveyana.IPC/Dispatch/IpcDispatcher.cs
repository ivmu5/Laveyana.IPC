using System.Text.Json;
using Laveyana.IPC.Security;
using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Dispatch;

/// <summary>Bounded unary receiving dispatcher. No implicit authorization, reflection, retries
/// or exactly-once guarantees. Host must serialize the wire stream independently.</summary>
public sealed class IpcDispatcher
{
    public const int MaximumPayloadBytes = 32 * 1024;
    private readonly string _recipient;
    private readonly IpcHandlerRegistry _registry;
    private readonly IIpcPeerTrust _trust;
    private readonly IIpcCallAuthorization _authorization;
    private readonly SemaphoreSlim _slots;
    private readonly TimeSpan _timeout;

    public IpcDispatcher(string recipientComponentId, IpcHandlerRegistry registry, IIpcPeerTrust trust,
        IIpcCallAuthorization authorization, int maximumConcurrentCalls = 8, TimeSpan? callTimeout = null)
    {
        if (!IpcIdentifiers.IsCanonical(recipientComponentId, 128))
            throw new ArgumentException("Invalid local recipient.", nameof(recipientComponentId));
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(authorization);
        if (maximumConcurrentCalls is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(maximumConcurrentCalls));
        _timeout = callTimeout ?? TimeSpan.FromSeconds(15);
        if (_timeout <= TimeSpan.Zero || _timeout > TimeSpan.FromMinutes(2))
            throw new ArgumentOutOfRangeException(nameof(callTimeout));
        _recipient = recipientComponentId;
        _registry = registry;
        _trust = trust;
        _authorization = authorization;
        _slots = new SemaphoreSlim(maximumConcurrentCalls, maximumConcurrentCalls);
    }

    public string RecipientComponentId => _recipient;

    public IpcCapabilitySet Capabilities => _registry.Capabilities;

    public async ValueTask<IpcResponse> DispatchAsync(IpcTlsSession session, IpcRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestId == Guid.Empty)
            throw new InvalidDataException("A valid request identifier is required.");
        IpcResponse Status(IpcStatus status) => new(request.RequestId, status, ReadOnlyMemory<byte>.Empty);
        if (cancellationToken.IsCancellationRequested) return Status(IpcStatus.Cancelled);
        if (!session.HasNegotiatedCapabilities(_registry.Capabilities)) return Status(IpcStatus.Rejected);
        if (request.Payload.Length > MaximumPayloadBytes ||
            !IpcIdentifiers.IsCanonical(request.OperationId, 160) || request.ContractVersion <= 0)
            return Status(IpcStatus.Rejected);
        if (!_slots.Wait(0)) return Status(IpcStatus.Rejected);

        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(_timeout);
            var token = deadline.Token;
            // Keep the slot occupied until cooperative adapters really finish; never abandon
            // an uncooperative handler and permit unbounded orphaned work.
            try
            {
                if (!IsTrusted(session.Peer)) return Status(IpcStatus.Rejected);
                if (!_registry.TryGet(request.OperationId, request.ContractVersion, out var registration))
                    return Status(IpcStatus.Unsupported);

                var payload = request.Payload.ToArray();
                if (!IsJson(payload)) return Status(IpcStatus.Rejected);
                var context = new IpcCallContext(session.Peer, _recipient, registration.Capability,
                    request.RequestId, payload);
                if (!registration.Validate(context.Payload)) return Status(IpcStatus.Rejected);
                token.ThrowIfCancellationRequested();
                IpcAccessDecision decision;
                try { decision = await _authorization.EvaluateAsync(context, token).ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException and not StackOverflowException)
                {
                    return Status(IpcStatus.Rejected);
                }
                if (decision != IpcAccessDecision.Allow) return Status(IpcStatus.Rejected);
                token.ThrowIfCancellationRequested();
                // Recheck identity after potentially asynchronous policy work.
                if (!IsTrusted(session.Peer) || !session.HasNegotiatedCapabilities(_registry.Capabilities))
                    return Status(IpcStatus.Rejected);
                token.ThrowIfCancellationRequested();

                var result = await registration.HandleAsync(context, token).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
                if (result.Length > MaximumPayloadBytes) return Status(IpcStatus.Failed);
                var snapshot = result.ToArray();
                if (!IsJson(snapshot)) return Status(IpcStatus.Failed);
                if (!IsTrusted(session.Peer)) return Status(IpcStatus.Rejected);
                return new IpcResponse(request.RequestId, IpcStatus.Succeeded, snapshot);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return Status(IpcStatus.Cancelled);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
            {
                // No exception text or stack trace crosses the peer boundary.
                return Status(IpcStatus.Failed);
            }
        }
        finally { _slots.Release(); }
    }

    private bool IsTrusted(IpcTrustedPeer peer)
    {
        try { return _trust.Resolve(peer.KeyId) == peer; }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException) { return false; }
    }

    private static bool IsJson(ReadOnlyMemory<byte> payload)
    {
        if (payload.IsEmpty) return true;
        try
        {
            using var document = IpcFrameCodec.ParsePayload(payload);
            return true;
        }
        catch (InvalidDataException) { return false; }
    }
}
