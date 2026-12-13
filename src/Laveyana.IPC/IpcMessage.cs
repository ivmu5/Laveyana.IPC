namespace Laveyana.IPC;

/// <summary>In-memory envelope; wire framing and serialization are not yet specified.</summary>
public sealed record IpcRequest(Guid RequestId, string OperationId, int ContractVersion, ReadOnlyMemory<byte> Payload);

public enum IpcStatus { Unknown = 0, Succeeded, Rejected, Unsupported, Failed, Cancelled }

public sealed record IpcResponse(Guid RequestId, IpcStatus Status, ReadOnlyMemory<byte> Payload);
