using Laveyana.IPC.Transport;

namespace Laveyana.IPC.Discovery;

/// <summary>Untrusted address hint, never a peer identity or proof of liveness.</summary>
public sealed record IpcDiscoveryEntry(IpcEndpoint Endpoint, DateTimeOffset ExpiresAt);
