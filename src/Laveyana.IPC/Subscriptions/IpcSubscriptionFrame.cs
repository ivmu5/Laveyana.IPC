namespace Laveyana.IPC.Subscriptions;

// Subscription-only frames, on dedicated connections. No mixing with unary replies.
internal enum IpcSubscriptionFrameKind { Next, Item, End }

internal sealed record IpcSubscriptionFrame(
    Guid RequestId, IpcSubscriptionFrameKind Kind, IpcStatus Status, ReadOnlyMemory<byte> Payload);
