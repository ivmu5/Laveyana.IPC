# Laveyana.IPC

English | [Русский](README.ru.md)

Windows-first local interprocess communication foundations for .NET 10. No MAUI or external network services.

## Status

Experimental, not production-ready. Bounded JSON framing and a current-user Windows Named Pipes transport are implemented. The transport does not authenticate applications. An explicit mutual TLS adapter supports provisioned SPKI trust bindings; real Security, Contracts, Registry and Authorization integration, real integrated providers remain pending. Dedicated Event/Stream subscription endpoints support pull-based bounded JSON items. A unary receiving dispatcher supports explicit registry-based handlers and mandatory authorization adapters; a bounded unary client and server connect the transport, TLS and dispatcher. Unified endpoint routing, proactive revocation and real cross-library providers remain pending. A bounded post-TLS capability exchange is available; automatic derivation from registered handlers is pending. A local file-backed endpoint catalog provides renewable untrusted discovery hints; host heartbeat orchestration is pending. Do not expose application handlers directly to raw connections.

## Build and checks

```sh
dotnet restore Laveyana.IPC.slnx
dotnet build Laveyana.IPC.slnx -c Release --no-restore
dotnet run --project tests/Laveyana.IPC.Checks -c Release --no-build
dotnet pack src/Laveyana.IPC -c Release --no-build -o artifacts/packages
```

The dependency-free checks include wire fixtures and, on Windows, two child processes, concurrent transport connections, duplicate listener rejection, cancellation and restart. Windows-only tests are explicitly skipped on other systems. Test echo is deliberately unauthenticated and is not an application example. Check CI for the exact commit before relying on results. NuGet publication is not enabled.

## API example

```csharp
using Laveyana.IPC.Transport;

// Generate a process instance address; not a trust assertion.
var endpoint = new IpcEndpoint("com.laveyana.lavpulse", Guid.NewGuid());
Console.WriteLine(endpoint.PipeName);
```

See [transport contract](docs/API/transport.md), [wire specification](docs/API/protocol.md) [authentication](docs/API/authentication.md), [discovery](docs/API/discovery.md), [capabilities](docs/API/capabilities.md), [dispatch](docs/API/dispatch.md), [connections](docs/API/connections.md), [subscriptions](docs/API/subscriptions.md) and [integration handoff](docs/integration/HANDOFF.md). Raw pipes require an authenticated and authorized session adapter before use for application operations. No TCP or automatic network fallback.

## License

[MIT](LICENSE).
