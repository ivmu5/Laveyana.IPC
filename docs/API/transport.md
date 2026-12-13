# Raw local transport (Windows-first)

The transport is not an authenticated session. Never dispatch application operations directly from its callback. The host must authenticate, negotiate, enforce receiving-side policy and bound its session before dispatch. No production session or authorization adapter exists yet.

- IpcEndpoint uses a validated component ID (max 128 ASCII lowercase alphanumeric/dot) and nonempty random instance GUID. Its name is not an identity or trust assertion.
- ILocalIpcTransport exposes ConnectAsync and ListenAsync. The client owns its stream; the listener owns accepted streams and may reuse the underlying native instance after disconnect. A callback must not retain or dispose the stream; wrappers must leave it open. It must honor cancellation and handle ordinary per-peer failures without throwing. Unexpected callback failure stops the listener and propagates to the host.
- WindowsPipeTransport creates a bounded pool (1–32 slots, default 4), with byte-mode overlapped Win32 handles, explicit current-user owner/DACL and PIPE_REJECT_REMOTE_CLIENTS. FIRST_PIPE_INSTANCE makes duplicate startup fail rather than join an existing endpoint. The connector uses only "." and verifies the connected pipe owner against WindowsIdentity.User before returning the stream. This avoids the .NET 10 CurrentUserOnly owner-token mismatch (dotnet/runtime#123903) without dropping the owner check; server user-only DACL and remote rejection remain. Client impersonation level is Identification. No TCP, HTTP or remote endpoint argument.
- Connect timeout defaults to 5 seconds (positive, at most 2 minutes). Cancellation closes listener handles and unblocks transport I/O; callbacks must cooperate. Each slot permits one active client; hosts must enforce a handshake deadline so idle peers cannot permanently occupy slots.
- Local same-user malware is not isolated by a DACL. No trust in PID, pipe name, or ACL alone. No automatic retry, discovery, handshake, rate limiter, or cross-platform implementation.
- Non-Windows: the transport interface and framing are portable, WindowsPipeTransport is unsupported.
- Remote/different-user rejection needs a real alternate-user/remote test; configuration flags alone are not end-to-end verification.

References: https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew and https://learn.microsoft.com/dotnet/api/system.io.pipes.namedpipeserverstream.-ctor
