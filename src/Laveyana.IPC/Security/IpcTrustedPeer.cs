namespace Laveyana.IPC.Security;

/// <summary>Identity resolved by a trusted local provisioning/key store, not from a message or discovery.</summary>
public sealed record IpcTrustedPeer(string ComponentId, Guid InstallationId, string KeyId);

/// <summary>Trusted host integration port. Return only active, locally provisioned bindings for
/// the exact lowercase SHA-256 SPKI fingerprint. Unknown, revoked, expired or unavailable trust must
/// return null or throw. Implementations must be thread-safe and bounded; no interactive approval here.</summary>
public interface IIpcPeerTrust
{
    IpcTrustedPeer? Resolve(string sha256SpkiFingerprint);
}
