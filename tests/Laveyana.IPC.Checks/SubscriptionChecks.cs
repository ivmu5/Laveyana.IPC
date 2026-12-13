using System.Runtime.CompilerServices;
using Laveyana.IPC;
using Laveyana.IPC.Dispatch;
using Laveyana.IPC.Security;
using Laveyana.IPC.Subscriptions;
using Laveyana.IPC.Transport;
using Laveyana.IPC.Wire;

internal static class SubscriptionChecks
{
    internal enum Scenario { Complete, Denied, Revoked, Unsubscribe, Oversized }

    internal static async Task RunAsync(Stream serverPipe, Stream clientPipe,
        IpcTlsAuthenticator serverAuth, IpcTlsAuthenticator clientAuth,
        IpcTrustedPeer serverPeer, IpcTrustedPeer clientPeer, Scenario scenario, CancellationToken token)
    {
        var endpoint = new IpcEndpoint(serverPeer.ComponentId, Guid.NewGuid());
        var transport = new ConnectedTransport(serverPipe, clientPipe);
        var trust = new KnownPeer(clientPeer);
        var policy = new CheckPolicy { Allow = scenario != Scenario.Denied };
        var capability = new IpcCapability("laveyana.common.teststream", 1,
            scenario == Scenario.Unsubscribe ? IpcCapabilityKind.Event : IpcCapabilityKind.Stream);
        int produced = 0;
        int disposed = 0;
        async IAsyncEnumerable<ReadOnlyMemory<byte>> Produce(
            [EnumeratorCancellation] CancellationToken cancellation)
        {
            try
            {
                cancellation.ThrowIfCancellationRequested();
                Interlocked.Increment(ref produced);
                yield return scenario == Scenario.Oversized
                    ? new byte[IpcDispatcher.MaximumPayloadBytes + 1] : "1"u8.ToArray();
                await Task.Yield();
                cancellation.ThrowIfCancellationRequested();
                Interlocked.Increment(ref produced);
                yield return "2"u8.ToArray();
            }
            finally { Interlocked.Increment(ref disposed); }
        }

        var registration = new IpcSubscriptionRegistration(capability, p => p.IsEmpty,
            (_, cancellation) => Produce(cancellation),
            item => item.Span.SequenceEqual("1"u8) || item.Span.SequenceEqual("2"u8));
        var registry = new IpcSubscriptionRegistry([registration]);
        var server = new IpcSubscriptionServer(transport, serverAuth, serverPeer.ComponentId,
            registry, trust, policy, maximumSubscriptions: 1);
        var listening = server.ListenAsync(endpoint, token);
        try
        {
            await using var enumeration = IpcSubscriptionClient.SubscribeAsync(transport, endpoint,
                clientAuth, serverPeer, capability, ReadOnlyMemory<byte>.Empty, token).GetAsyncEnumerator();
            if (scenario == Scenario.Denied)
            {
                await ExpectStatusAsync(IpcStatus.Rejected);
                Check(Volatile.Read(ref produced) == 0, "Denied source opened.");
            }
            else if (scenario == Scenario.Oversized)
            {
                await ExpectStatusAsync(IpcStatus.Failed);
                Check(Volatile.Read(ref produced) == 1, "Oversized item handling.");
            }
            else
            {
                Check(await enumeration.MoveNextAsync() && enumeration.Current.Span.SequenceEqual("1"u8),
                    "Missing first item.");
                Check(Volatile.Read(ref produced) == 1, "Producer advanced without credit.");
                if (scenario == Scenario.Revoked)
                {
                    trust.Revoke();
                    await ExpectStatusAsync(IpcStatus.Rejected);
                    Check(Volatile.Read(ref produced) == 1, "Revoked source advanced.");
                }
                else if (scenario == Scenario.Complete)
                {
                    Check(await enumeration.MoveNextAsync() && enumeration.Current.Span.SequenceEqual("2"u8),
                        "Missing second item.");
                    Check(!await enumeration.MoveNextAsync(), "Unexpected extra item.");
                    Check(Volatile.Read(ref produced) == 2, "Incorrect item count.");
                }
                // Unsubscribe deliberately leaves the enumeration before requesting item two.
            }

            async Task ExpectStatusAsync(IpcStatus status)
            {
                try { await enumeration.MoveNextAsync(); }
                catch (IpcSubscriptionException ex) when (ex.Status == status) { return; }
                throw new Exception("Expected subscription status " + status);
            }
        }
        finally
        {
            clientPipe.Dispose();
            await listening.WaitAsync(token);
        }
        Check(Volatile.Read(ref disposed) == (scenario == Scenario.Denied ? 0 : 1), "Source disposal mismatch.");
        if (scenario == Scenario.Unsubscribe)
            Check(Volatile.Read(ref produced) == 1, "Unsubscribe advanced source.");
        Console.WriteLine("Subscription check passed: " + scenario);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private sealed class KnownPeer(IpcTrustedPeer peer) : IIpcPeerTrust
    {
        private int _revoked;
        internal void Revoke() => Volatile.Write(ref _revoked, 1);
        public IpcTrustedPeer? Resolve(string key) =>
            Volatile.Read(ref _revoked) == 0 && peer.KeyId == key ? peer : null;
    }

    private sealed class CheckPolicy : IIpcCallAuthorization
    {
        internal bool Allow { get; init; }
        public ValueTask<IpcAccessDecision> EvaluateAsync(IpcCallContext context, CancellationToken token) =>
            ValueTask.FromResult(Allow ? IpcAccessDecision.Allow : IpcAccessDecision.Deny);
    }

    private sealed class ConnectedTransport(Stream server, Stream client) : ILocalIpcTransport
    {
        public ValueTask<Stream> ConnectAsync(IpcEndpoint endpoint, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(client);
        public async Task ListenAsync(IpcEndpoint endpoint, Func<Stream, CancellationToken, ValueTask> onConnection,
            CancellationToken cancellationToken = default)
            => await onConnection(server, cancellationToken);
    }
}
