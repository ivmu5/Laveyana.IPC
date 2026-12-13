# IPC handoff — partial first-wave candidate

Baseline master: 341f9f30fac2cefb04f1759c13c9cd5c3963e203.
Feature branch: feature/ipc-bounded-core; use the actual PR head SHA when integrating.
Package version unchanged: 0.26.12.1. No NuGet publication or release.

Preserved scaffold: IpcRequest, IpcResponse, IpcStatus, PeerIdentity, IAuthenticatedConnection.

New ports: Transport.IpcEndpoint(string componentId, Guid instanceId), Transport.ILocalIpcTransport.ConnectAsync/ListenAsync, WindowsPipeTransport(int maximumConnections = 4, TimeSpan? connectTimeout = null). Wire.IpcFrameCodec handles bounded request/response JSON; see docs/API/protocol.md and transport.md.

Mapping: endpoint.ComponentId -> Registry canonical ComponentId; instanceId identifies a process launch and is not an installation ID. OperationId + ContractVersion -> Contracts OperationKey. PeerIdentity remains scaffold metadata, insufficient as a complete verified identity (installation/key binding still required). Security must provide authenticated identity and trust validation; Authorization must evaluate every call against the verified session and local recipient. No production session or dispatcher exists, so raw transport is not a production IPC service.

Tests: existing dependency-free console checks extended with independent golden wire fixture, malformed/oversized/truncated frames, Windows child-process concurrent echo, duplicate listener rejection, cancellation and restart. Child echo intentionally bypasses authentication only in the checks project; it is not an application sample or production authorization path. Linux reports Windows-only checks skipped. CI results must be recorded against the tested head; presence of tests is not proof of success.

Remaining gates: remote and alternate-user negative integration tests, authentication/negotiation, discovery, correlation and multiplexing, typed adapters, policy and revoke checks, subscriptions/streams, rate limits, load measurements, README and integration compatibility. No platform fallback or automatic retries.

IPC-001: Windows CI 49101968849 failed with UnauthorizedAccessException in NamedPipeClientStream.ValidateRemotePipeUser. Client now explicitly compares pipe owner with token User SID; server DACL and remote rejection are unchanged. Re-run Windows child-process checks before marking resolved. Platform test guards updated to address CA1416.

R03 partial: Security.IpcTlsAuthenticator(localCertificate, IIpcPeerTrust, timeout), ConnectAsync(transport, expectedPeer), AcceptAsync(transport), IpcTlsSession (Peer, Stream, DisposeAsync), IpcTrustedPeer(ComponentId, InstallationId, KeyId). KeyId is lowercase SHA-256 SPKI; trust resolves a locally provisioned active binding. TLS 1.2/1.3 and ALPN laveyana-ipc/1. Real Security adapter, negotiated operation capabilities, discovery, revocation of active sessions, and key-store tests still pending. Test certificates and trust doubles are confined to checks. Portable named-pipe TLS tests cover successful exchange, unknown client and wrong expected installation; execution must be verified by CI. See docs/API/authentication.md.

IPC-002: Windows TLS check 49102300162 failed with Schannel SEC_E_NO_CREDENTIALS (ephemeral keys unsupported). Test certificate preparation now imports into a disposable Windows user key container, without PersistKeySet or certificate-store installation. Production key handling is unchanged; Security must validate supported real key storage. Retest pending.

Discovery: Discovery.LocalEndpointCatalog(directory, TimeProvider?), RegisterAsync(endpoint, duration), DiscoverAsync(componentId?), RemoveExpiredAsync(), EndpointLease.RenewAsync/DisposeAsync. Shared local host-provisioned directory; records are untrusted hints. Explicit renewal, bounded scan, immutable publication and expired cleanup. Fake-clock checks exercise visibility, filtering, renewal, expiration, malformed entries, cancellation and disposal. Automatic heartbeat/retry orchestration, cross-process discovery, capability negotiation and directory provisioning remain pending. See docs/API/discovery.md.

Capability negotiation: Wire.IpcCapability, IpcCapabilityKind, IpcCapabilitySet (max 256 unique operation keys, exact Supports); Security.IpcTlsSession.ExchangeCapabilitiesAsync, one-shot post-TLS directional exchange. Wire kind numeric mapping is explicit and must be reconciled with Contracts. Host currently supplies the snapshot and must respect negotiation ordering; actual handler registry and authorization enforcement remain R05 gates. TLS positive test now verifies asymmetric capabilities and rejects fallback/repeated exchange. See docs/API/capabilities.md.

IPC-002 follow-up: CI 49102539816 confirmed Windows discovery checks passed and Schannel progressed past the ephemeral-key error, but positive TLS handshake reached its deadline. Added offline certificate context/chain policy, explicit client certificate selection and disabled TLS resumption; improved two-sided test diagnostics and test pipe buffer sizing. These changes are a candidate, not a confirmed resolution. Latest Windows TLS remains a release gate.
