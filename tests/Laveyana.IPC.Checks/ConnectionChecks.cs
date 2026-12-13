using Laveyana.IPC;
using Laveyana.IPC.Connections;
using Laveyana.IPC.Dispatch;
using Laveyana.IPC.Security;
using Laveyana.IPC.Transport;
using Laveyana.IPC.Wire;

internal static class ConnectionChecks
{
    internal static async Task RunAsync(Stream serverPipe, Stream clientPipe,
        IpcTlsAuthenticator serverAuth, IpcTlsAuthenticator clientAuth,
        IpcTrustedPeer serverPeer, IpcTrustedPeer clientPeer, CancellationToken token)
    {
        var endpoint = new IpcEndpoint(serverPeer.ComponentId, Guid.NewGuid());
        var transport = new ConnectedTestTransport(serverPipe, clientPipe);
        var slowEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var slowRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelObserved = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int handled = 0;
        var operation = new IpcCapability("laveyana.common.ping", 1, IpcCapabilityKind.Query);
        var registration = new IpcHandlerRegistration(operation,
            payload => payload.Span.SequenceEqual("1"u8) || payload.Span.SequenceEqual("2"u8) ||
                payload.Span.SequenceEqual("3"u8),
            async (context, cancellation) =>
            {
                Interlocked.Increment(ref handled);
                if (context.Payload.Span.SequenceEqual("1"u8))
                {
                    slowEntered.TrySetResult();
                    await slowRelease.Task.WaitAsync(cancellation);
                }
                else if (context.Payload.Span.SequenceEqual("3"u8))
                {
                    cancelEntered.TrySetResult();
                    try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellation); }
                    catch (OperationCanceledException)
                    {
                        cancelObserved.TrySetResult();
                        throw;
                    }
                }
                return context.Payload;
            });
        var dispatcher = new IpcDispatcher(serverPeer.ComponentId, new IpcHandlerRegistry([registration]),
            new KnownPeer(clientPeer), new CheckPolicy(), maximumConcurrentCalls: 2);
        var server = new IpcServer(transport, serverAuth, dispatcher, maximumPendingPerConnection: 4);
        var listening = server.ListenAsync(endpoint, token);
        try
        {
            await using var connection = await IpcClientConnection.ConnectAsync(transport, endpoint, clientAuth,
                serverPeer, maximumPending: 2, cancellationToken: token);
            Check(connection.TrustedPeer == serverPeer && connection.RemoteCapabilities.Supports(operation), "Peer/capabilities");
            var slow = Request("1"u8.ToArray());
            var slowTask = connection.InvokeAsync(slow, token).AsTask();
            try
            {
                await slowEntered.Task.WaitAsync(token);
                var fast = Request("2"u8.ToArray());
                var fastResult = await connection.InvokeAsync(fast, token);
                Check(fastResult.RequestId == fast.RequestId && fastResult.Status == IpcStatus.Succeeded &&
                    fastResult.Payload.Span.SequenceEqual("2"u8) && !slowTask.IsCompleted, "Out-of-order correlation");
                slowRelease.TrySetResult();
                var slowResult = await slowTask;
                Check(slowResult.RequestId == slow.RequestId && slowResult.Status == IpcStatus.Succeeded &&
                    slowResult.Payload.Span.SequenceEqual("1"u8), "Slow response correlation");
                var unsupported = await connection.InvokeAsync(Request("2"u8.ToArray()) with { ContractVersion = 2 }, token);
                Check(unsupported.Status == IpcStatus.Unsupported && Volatile.Read(ref handled) == 2, "Unsupported contract sent");
                try
                {
                    await connection.InvokeAsync(fast, token);
                    throw new Exception("Duplicate request ID accepted");
                }
                catch (InvalidOperationException) { }
                var denied = await connection.InvokeAsync(Request("0"u8.ToArray()), token);
                Check(denied.Status == IpcStatus.Rejected && Volatile.Read(ref handled) == 2, "Invalid payload dispatched");

                using var cancel = CancellationTokenSource.CreateLinkedTokenSource(token);
                var interrupted = connection.InvokeAsync(Request("3"u8.ToArray()), cancel.Token).AsTask();
                await cancelEntered.Task.WaitAsync(token);
                cancel.Cancel();
                try
                {
                    await interrupted;
                    throw new Exception("Cancelled call returned normally");
                }
                catch (OperationCanceledException) { }
                await cancelObserved.Task.WaitAsync(token);
            }
            finally
            {
                slowRelease.TrySetResult();
                // Observe the admitted task even if another assertion failed.
                if (!slowTask.IsCompleted) await slowTask.WaitAsync(token);
            }
        }
        finally
        {
            // The test transport owns the accepted stream. Closing the client unblocks its receiver.
            clientPipe.Dispose();
            await listening.WaitAsync(token);
        }
        Console.WriteLine("End-to-end unary IPC correlation, cancellation and authorization checks passed.");

        IpcRequest Request(byte[] payload) => new(Guid.NewGuid(), operation.OperationId, operation.ContractVersion, payload);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private sealed class KnownPeer(IpcTrustedPeer peer) : IIpcPeerTrust
    {
        public IpcTrustedPeer? Resolve(string key) => peer.KeyId == key ? peer : null;
    }

    private sealed class CheckPolicy : IIpcCallAuthorization
    {
        public ValueTask<IpcAccessDecision> EvaluateAsync(IpcCallContext context, CancellationToken token) =>
            ValueTask.FromResult(IpcAccessDecision.Allow);
    }

    // Already-connected test-only duplex pipe pair; production Windows transport has separate checks.
    private sealed class ConnectedTestTransport(Stream server, Stream client) : ILocalIpcTransport
    {
        public ValueTask<Stream> ConnectAsync(IpcEndpoint endpoint, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(client);
        public async Task ListenAsync(IpcEndpoint endpoint, Func<Stream, CancellationToken, ValueTask> onConnection,
            CancellationToken cancellationToken = default)
            => await onConnection(server, cancellationToken);
    }
}
