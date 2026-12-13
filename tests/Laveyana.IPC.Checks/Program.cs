using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Text;
using Laveyana.IPC;
using Laveyana.IPC.Transport;
using Laveyana.IPC.Wire;

if (args.Length != 0)
{
    if (args.Length != 2 || args[0] != "--pipe-child" || !OperatingSystem.IsWindows())
        throw new ArgumentException("Unsupported test arguments.");
    await RunChildAsync(Guid.Parse(args[1]));
    return;
}

var id = Guid.NewGuid();
var request = new IpcRequest(id, "laveyana.common.ping", 1, ReadOnlyMemory<byte>.Empty);
var response = new IpcResponse(id, IpcStatus.Rejected, ReadOnlyMemory<byte>.Empty);
Check(request.RequestId == response.RequestId, "Request correlation mismatch");
Check(default(IpcStatus) != IpcStatus.Succeeded, "Unsafe response default");
Check(typeof(IAsyncDisposable).IsAssignableFrom(typeof(IAuthenticatedConnection)), "Connection lifetime contract missing");
await ExpectAsync<ArgumentException>(() => Task.FromResult(new IpcEndpoint("bad/name", id)));
await ExpectAsync<ArgumentException>(() => Task.FromResult(new IpcEndpoint("com.laveyana.test", Guid.Empty)));

var codec = new IpcFrameCodec(maximumFrameBytes: 512);
const string golden = """{"kind":"request","requestId":"00000000-0000-0000-0000-000000000001","operationId":"laveyana.common.ping","contractVersion":1,"payload":null}""";
using var output = new MemoryStream();
await codec.WriteRequestAsync(output, new(Guid.Parse("00000000-0000-0000-0000-000000000001"),
    "laveyana.common.ping", 1, ReadOnlyMemory<byte>.Empty));
Check(output.ToArray().SequenceEqual(Frame(golden)), "Golden request mismatch");
using var fixture = new MemoryStream(Frame(golden));
var decoded = await codec.ReadRequestAsync(fixture);
Check(decoded?.OperationId == "laveyana.common.ping" && decoded.ContractVersion == 1, "Golden fixture decode");
Check(await codec.ReadRequestAsync(fixture) is null, "EOF at frame boundary");
foreach (string invalid in new[]
{
    golden.Replace("request", "unknown", StringComparison.Ordinal),
    golden.Replace("\"payload\":null", "\"payload\":{\"x\":1,\"x\":2}"),
    golden.Replace("\"payload\":null", "\"payload\":{\"$type\":\"System.Object\"}"),
    golden.Replace("\"contractVersion\":1", "\"contractVersion\":0")
})
{
    using var malformed = new MemoryStream(Frame(invalid));
    await ExpectAsync<InvalidDataException>(() => codec.ReadRequestAsync(malformed).AsTask());
}
using var oversized = new MemoryStream(new byte[] { 0, 0, 2, 1 });
await ExpectAsync<InvalidDataException>(() => codec.ReadRequestAsync(oversized).AsTask());
using var truncated = new MemoryStream(Frame(golden)[..^1]);
await ExpectAsync<EndOfStreamException>(() => codec.ReadRequestAsync(truncated).AsTask());

var capability = new IpcCapability("laveyana.common.ping", 1, IpcCapabilityKind.Query);
await ExpectAsync<ArgumentException>(() => Task.FromResult(new IpcCapabilitySet([capability, capability])));
await ExpectAsync<ArgumentException>(() => Task.FromResult(new IpcCapabilitySet([capability with { ContractVersion = 0 }])));
await ExpectAsync<ArgumentException>(() => Task.FromResult(new IpcCapabilitySet([capability with { Kind = (IpcCapabilityKind)99 }])));
await ExpectAsync<ArgumentException>(() => Task.FromResult(new IpcCapabilitySet(
    Enumerable.Range(1, IpcCapabilitySet.MaximumCapabilities + 1).Select(v => capability with { ContractVersion = v }))));
await DiscoveryChecks.RunAsync();
await TlsChecks.RunAsync();

if (OperatingSystem.IsWindows())
{
    await CheckWindowsAsync();
    Console.WriteLine("Windows local transport and child-process checks passed.");
}
else
{
    Console.WriteLine("SKIPPED: Windows-only local transport and child-process checks.");
}
Console.WriteLine("IPC portable contract and wire checks passed.");

static void Check(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}

static async Task ExpectAsync<TException>(Func<Task> action) where TException : Exception
{
    try { await action(); }
    catch (TException) { return; }
    throw new Exception($"Expected {typeof(TException).Name}");
}

static byte[] Frame(string body)
{
    byte[] data = Encoding.UTF8.GetBytes(body);
    byte[] frame = new byte[data.Length + 4];
    BinaryPrimitives.WriteInt32BigEndian(frame, data.Length);
    data.CopyTo(frame, 4);
    return frame;
}

static async Task CheckWindowsAsync()
{
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
    using var stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
    var endpoint = new IpcEndpoint("com.laveyana.ipccheck", Guid.NewGuid());
    ILocalIpcTransport transport = new WindowsPipeTransport(maximumConnections: 2);
    var codec = new IpcFrameCodec();
    int completed = 0;
    var bothConnected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    int entered = 0;
    async ValueTask Echo(Stream stream, CancellationToken token)
    {
        if (Interlocked.Increment(ref entered) == 2) bothConnected.TrySetResult();
        await bothConnected.Task.WaitAsync(token);
        var req = await codec.ReadRequestAsync(stream, token) ?? throw new Exception("Missing request");
        await codec.WriteResponseAsync(stream, new(req.RequestId, IpcStatus.Succeeded, req.Payload), token);
        // Test-only receipt acknowledgement: do not disconnect before the client consumes its response.
        var ack = new byte[1];
        await stream.ReadExactlyAsync(ack.AsMemory(), token);
        Check(ack[0] == 1, "Missing receipt acknowledgement");
        Interlocked.Increment(ref completed);
    }

    var listening = transport.ListenAsync(endpoint, Echo, stop.Token);
    try
    {
        await ExpectAsync<Win32Exception>(() => transport.ListenAsync(endpoint, Echo, timeout.Token));
        using var first = StartChild(endpoint.InstanceId);
        using var second = StartChild(endpoint.InstanceId);
        try
        {
            await Task.WhenAll(first.WaitForExitAsync(timeout.Token), second.WaitForExitAsync(timeout.Token));
            Check(first.ExitCode == 0 && second.ExitCode == 0, "Child IPC process failed");
            while (Volatile.Read(ref completed) < 2)
                await Task.Delay(10, timeout.Token);
        }
        finally
        {
            foreach (var process in new[] { first, second })
                if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
    }
    finally
    {
        stop.Cancel();
        await ExpectAsync<OperationCanceledException>(() => listening);
    }

    // Same endpoint may be restarted after its owner has released all instances.
    using var restartStop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
    var restarted = transport.ListenAsync(endpoint, (_, _) => ValueTask.CompletedTask, restartStop.Token);
    Check(!restarted.IsCompleted, "Restart did not create an active listener");
    restartStop.Cancel();
    await ExpectAsync<OperationCanceledException>(() => restarted);

    var absent = new IpcEndpoint(endpoint.ComponentId, Guid.NewGuid());
    using var cancelled = new CancellationTokenSource();
    cancelled.Cancel();
    await ExpectAsync<OperationCanceledException>(() => transport.ConnectAsync(absent, cancelled.Token).AsTask());
}

static Process StartChild(Guid instanceId)
{
    string executable = Environment.ProcessPath ?? throw new InvalidOperationException("No process path");
    var info = new ProcessStartInfo(executable) { UseShellExecute = false };
    if (string.Equals(Path.GetFileNameWithoutExtension(executable), "dotnet", StringComparison.OrdinalIgnoreCase))
        info.ArgumentList.Add(Assembly.GetEntryAssembly()!.Location);
    info.ArgumentList.Add("--pipe-child");
    info.ArgumentList.Add(instanceId.ToString("D"));
    return Process.Start(info) ?? throw new InvalidOperationException("Could not start child");
}

static async Task RunChildAsync(Guid instanceId)
{
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    ILocalIpcTransport transport = new WindowsPipeTransport();
    await using var stream = await transport.ConnectAsync(new("com.laveyana.ipccheck", instanceId), timeout.Token);
    var codec = new IpcFrameCodec();
    var id = Guid.NewGuid();
    await codec.WriteRequestAsync(stream, new(id, "laveyana.common.ping", 1, Encoding.UTF8.GetBytes("42")), timeout.Token);
    var result = await codec.ReadResponseAsync(stream, timeout.Token);
    Check(result is not null && result.RequestId == id && result.Status == IpcStatus.Succeeded &&
        result.Payload.Span.SequenceEqual("42"u8), "Unexpected echo result");
    await stream.WriteAsync(new byte[] { 1 }, timeout.Token);
}
