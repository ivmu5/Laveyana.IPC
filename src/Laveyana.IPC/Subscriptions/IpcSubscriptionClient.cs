using System.Runtime.CompilerServices;
using Laveyana.IPC.Dispatch;
using Laveyana.IPC.Security;
using Laveyana.IPC.Transport;
using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Subscriptions;

public sealed class IpcSubscriptionException : IOException
{
    public IpcSubscriptionException(IpcStatus status) : base("IPC subscription ended: " + status) => Status = status;
    public IpcStatus Status { get; }
}

/// <summary>Each enumeration owns a dedicated authenticated connection. Consumer demand
/// grants one credit at a time; disposing enumeration closes the subscription.</summary>
public static class IpcSubscriptionClient
{
    public static async IAsyncEnumerable<ReadOnlyMemory<byte>> SubscribeAsync(ILocalIpcTransport transport,
        IpcEndpoint endpoint, IpcTlsAuthenticator authenticator, IpcTrustedPeer expectedPeer,
        IpcCapability capability, ReadOnlyMemory<byte> parameters,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(authenticator);
        ArgumentNullException.ThrowIfNull(expectedPeer);
        ArgumentNullException.ThrowIfNull(capability);
        if (endpoint.ComponentId != expectedPeer.ComponentId ||
            !IpcIdentifiers.IsCanonical(capability.OperationId, 160) || capability.ContractVersion <= 0 ||
            capability.Kind is not (IpcCapabilityKind.Event or IpcCapabilityKind.Stream) ||
            parameters.Length > IpcDispatcher.MaximumPayloadBytes)
            throw new ArgumentException("Invalid subscription.");
        var payload = parameters.ToArray();
        if (payload.Length != 0)
            using (IpcFrameCodec.ParsePayload(payload)) { }
        await using var raw = await transport.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
        var session = await authenticator.ConnectAsync(raw, expectedPeer, cancellationToken).ConfigureAwait(false);
        try
        {
            var remote = await session.ExchangeCapabilitiesAsync(new IpcCapabilitySet([]), cancellationToken)
                .ConfigureAwait(false);
            if (!remote.Supports(capability)) throw new IpcSubscriptionException(IpcStatus.Unsupported);
            var codec = new IpcFrameCodec(frameTimeout: TimeSpan.FromSeconds(30));
            var id = Guid.NewGuid();
            await codec.WriteSubscriptionAsync(session.Stream, new(id, capability.OperationId, capability.ContractVersion,
                payload), cancellationToken).ConfigureAwait(false);
            var ack = await codec.ReadResponseAsync(session.Stream, cancellationToken).ConfigureAwait(false);
            if (ack is null || ack.RequestId != id || !ack.Payload.IsEmpty)
                throw new InvalidDataException("Invalid subscription acknowledgement.");
            if (ack.Status != IpcStatus.Succeeded) throw new IpcSubscriptionException(ack.Status);

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                await codec.WriteSubscriptionFrameAsync(session.Stream,
                    new(id, IpcSubscriptionFrameKind.Next, IpcStatus.Unknown, ReadOnlyMemory<byte>.Empty), cancellationToken)
                    .ConfigureAwait(false);
                var frame = await codec.ReadSubscriptionFrameAsync(session.Stream, cancellationToken).ConfigureAwait(false);
                if (frame is null || frame.RequestId != id || frame.Kind == IpcSubscriptionFrameKind.Next ||
                    frame.Payload.Length > IpcDispatcher.MaximumPayloadBytes)
                    throw new InvalidDataException("Invalid subscription response.");
                if (frame.Kind == IpcSubscriptionFrameKind.End)
                {
                    if (frame.Status != IpcStatus.Succeeded) throw new IpcSubscriptionException(frame.Status);
                    yield break;
                }
                yield return frame.Payload;
            }
        }
        finally
        {
            // Abort raw I/O even when the consumer stops while holding an item.
            try { raw.Dispose(); }
            finally
            {
                try { await session.DisposeAsync().ConfigureAwait(false); }
                catch (Exception ex) when (ex is ObjectDisposedException or IOException) { }
            }
        }
    }
}
