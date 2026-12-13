# Laveyana.IPC

English | [Русский](README.ru.md)

Transport-neutral contracts for offline, authenticated interprocess communication.

## Status

Initial scaffold, not production-ready. No MAUI, network services or other Laveyana packages required. Cross-library dependencies will be added after API agreement. Build and execution of checks are not yet verified.

Request/response envelopes and an authenticated connection interface. No listening endpoints, transport, serialization, authentication, encryption or command execution is implemented.

## Build and checks

Requires the .NET 10 SDK. Checks are a dependency-free console project; a nonzero exit code indicates failure. GitHub Actions builds on Windows and Linux, runs checks and retains NuGet packages as artifacts. Publishing to NuGet.org is not enabled.

```sh
dotnet restore Laveyana.IPC.slnx
dotnet build Laveyana.IPC.slnx -c Release --no-restore
dotnet run --project tests/Laveyana.IPC.Checks -c Release --no-build
dotnet pack src/Laveyana.IPC -c Release --no-build -o artifacts/packages
```

## API example

```csharp
using Laveyana.IPC;

var request = new IpcRequest(Guid.NewGuid(),
    "lavpulse.playback.volume.set", 1, ReadOnlyMemory<byte>.Empty);
// Envelope example only; no connection or serialization is implemented.
```

## Structure

```text
src/Laveyana.IPC/
tests/Laveyana.IPC.Checks/
.github/workflows/verify.yml
Directory.Build.props
Laveyana.IPC.slnx
```

## Next steps

Integrate Registry, Contracts, Security and Authorization. Start with current-user Windows Named Pipes and standard mutually authenticated TLS via SslStream after threat-model review. Add discovery, framing, bounded queues, request correlation, cancellation, compatibility negotiation and receiving-side permission checks. No external network or mandatory coordinator.

## License

[MIT](LICENSE). This license applies to this library, not the end-user applications.
