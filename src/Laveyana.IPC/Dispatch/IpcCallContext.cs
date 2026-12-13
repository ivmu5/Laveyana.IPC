using Laveyana.IPC.Security;
using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Dispatch;

/// <summary>Locally constructed context; never deserialize this object from a peer.
/// Request payload is a read-only snapshot for cooperative trusted host adapters.</summary>
public sealed class IpcCallContext
{
    internal IpcCallContext(IpcTrustedPeer sender, string recipientComponentId, IpcCapability operation,
        Guid requestId, ReadOnlyMemory<byte> payload)
    {
        Sender = sender;
        RecipientComponentId = recipientComponentId;
        Operation = operation;
        RequestId = requestId;
        Payload = payload;
    }

    public IpcTrustedPeer Sender { get; }
    public string RecipientComponentId { get; }
    public IpcCapability Operation { get; }
    public Guid RequestId { get; }
    public ReadOnlyMemory<byte> Payload { get; }
}

/// <summary>Wire-independent adapter decisions; only explicit Allow permits execution.</summary>
public enum IpcAccessDecision { Deny = 0, Allow = 1, RequireConfirmation = 2 }

/// <summary>Trusted receiving-side Authorization adapter. Evaluate every invocation including
/// scope and exact parameters; confirmation is not permission. Honor cancellation.</summary>
public interface IIpcCallAuthorization
{
    ValueTask<IpcAccessDecision> EvaluateAsync(IpcCallContext context, CancellationToken cancellationToken);
}
