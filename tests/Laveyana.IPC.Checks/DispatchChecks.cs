using Laveyana.IPC;
using Laveyana.IPC.Dispatch;
using Laveyana.IPC.Security;
using Laveyana.IPC.Wire;

internal sealed class DispatchChecks
{
    private readonly IpcTrustedPeer _client;
    private readonly IpcTrustedPeer _server;
    private readonly IpcCapability _ping;
    private readonly TestTrust _trust;
    private readonly TestPolicy _policy = new();
    private int _calls;
    private bool _throwHandler;
    private bool _largeResult;
    private TaskCompletionSource? _entered;
    private TaskCompletionSource? _release;

    internal DispatchChecks(IpcTrustedPeer server, IpcTrustedPeer client, IpcCapability ping)
    {
        _server = server;
        _client = client;
        _ping = ping;
        _trust = new TestTrust { Peer = client };
        var registration = new IpcHandlerRegistration(ping,
            payload => payload.Span.SequenceEqual("42"u8), HandleAsync);
        var registry = new IpcHandlerRegistry([registration]);
        Dispatcher = new IpcDispatcher(server.ComponentId, registry, _trust, _policy, maximumConcurrentCalls: 1);

        try
        {
            _ = new IpcHandlerRegistry([registration, registration]);
            throw new Exception("Duplicate handler accepted");
        }
        catch (ArgumentException) { }
        try
        {
            _ = new IpcHandlerRegistry([registration with { Capability = ping with { Kind = IpcCapabilityKind.Event } }]);
            throw new Exception("Unsupported event handler accepted");
        }
        catch (ArgumentException) { }
    }

    internal IpcDispatcher Dispatcher { get; }

    internal async Task CheckBeforeNegotiationAsync(IpcTlsSession session, CancellationToken token)
    {
        _policy.Decision = IpcAccessDecision.Allow;
        Check((await Dispatcher.DispatchAsync(session, Request(), token)).Status == IpcStatus.Rejected &&
            _calls == 0 && _policy.Calls == 0, "Dispatch before negotiation");
    }

    internal async Task RunAsync(IpcTlsSession session, CancellationToken token)
    {
        var request = Request();
        _policy.Decision = IpcAccessDecision.Deny;
        await ExpectAsync(IpcStatus.Rejected, request, 0);
        _policy.Decision = IpcAccessDecision.RequireConfirmation;
        await ExpectAsync(IpcStatus.Rejected, request, 0);
        _policy.Decision = (IpcAccessDecision)99;
        await ExpectAsync(IpcStatus.Rejected, request, 0);
        _policy.Decision = IpcAccessDecision.Allow;
        _policy.Throw = true;
        await ExpectAsync(IpcStatus.Rejected, request, 0);
        _policy.Throw = false;
        int previousPolicyCalls = _policy.Calls;
        await ExpectAsync(IpcStatus.Unsupported, request with { ContractVersion = 2 }, 0);
        await ExpectAsync(IpcStatus.Rejected, request with { Payload = "43"u8.ToArray() }, 0);
        await ExpectAsync(IpcStatus.Rejected, request with { Payload = "{"u8.ToArray() }, 0);
        await ExpectAsync(IpcStatus.Rejected, request with { Payload = new byte[IpcDispatcher.MaximumPayloadBytes + 1] }, 0);
        Check(_policy.Calls == previousPolicyCalls, "Invalid requests reached policy");
        _trust.Peer = null;
        await ExpectAsync(IpcStatus.Rejected, request, 0);
        _trust.Peer = _client;

        var success = await Dispatcher.DispatchAsync(session, request, token);
        Check(success.Status == IpcStatus.Succeeded && success.RequestId == request.RequestId &&
            success.Payload.Span.SequenceEqual("42"u8) && _calls == 1, "Successful dispatch");
        Check(_policy.Last?.Sender == _client && _policy.Last.RecipientComponentId == _server.ComponentId &&
            _policy.Last.Operation == _ping, "Incorrect authorization context");

        _throwHandler = true;
        await ExpectAsync(IpcStatus.Failed, request, 2);
        _throwHandler = false;
        _largeResult = true;
        await ExpectAsync(IpcStatus.Failed, request, 3);
        _largeResult = false;

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        Check((await Dispatcher.DispatchAsync(session, request, cancelled.Token)).Status == IpcStatus.Cancelled &&
            _calls == 3, "Cancelled request executed");

        _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var running = Dispatcher.DispatchAsync(session, Request(), stop.Token).AsTask();
        try
        {
            await _entered.Task.WaitAsync(token);
            await ExpectAsync(IpcStatus.Rejected, Request(), 4);
            stop.Cancel();
            Check((await running).Status == IpcStatus.Cancelled, "Active cancellation ignored");
        }
        finally
        {
            _release.TrySetResult();
            await running;
        }
        _entered = null;
        _release = null;
        await ExpectAsync(IpcStatus.Succeeded, Request(), 5);
        Console.WriteLine("Dispatch authorization, trust, bounds and cancellation checks passed.");

        async Task ExpectAsync(IpcStatus expected, IpcRequest call, int expectedCalls)
        {
            var response = await Dispatcher.DispatchAsync(session, call, token);
            Check(response.RequestId == call.RequestId && response.Status == expected && _calls == expectedCalls,
                $"Expected {expected} and {expectedCalls} handler calls; received {response.Status} and {_calls} calls");
            if (expected != IpcStatus.Succeeded) Check(response.Payload.IsEmpty, "Error leaked payload");
        }
    }

    private IpcRequest Request() => new(Guid.NewGuid(), _ping.OperationId, _ping.ContractVersion, "42"u8.ToArray());

    private async ValueTask<ReadOnlyMemory<byte>> HandleAsync(IpcCallContext context, CancellationToken token)
    {
        Interlocked.Increment(ref _calls);
        if (_throwHandler) throw new InvalidOperationException("test-only confidential exception");
        if (_entered is not null)
        {
            _entered.TrySetResult();
            await _release!.Task.WaitAsync(token);
        }
        return _largeResult ? new byte[IpcDispatcher.MaximumPayloadBytes + 1] : context.Payload;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private sealed class TestTrust : IIpcPeerTrust
    {
        internal IpcTrustedPeer? Peer { get; set; }
        public IpcTrustedPeer? Resolve(string key) => Peer?.KeyId == key ? Peer : null;
    }

    private sealed class TestPolicy : IIpcCallAuthorization
    {
        internal IpcAccessDecision Decision;
        internal bool Throw;
        internal int Calls;
        internal IpcCallContext? Last;

        public ValueTask<IpcAccessDecision> EvaluateAsync(IpcCallContext context, CancellationToken token)
        {
            Calls++;
            Last = context;
            if (Throw) throw new IOException("test policy unavailable");
            return ValueTask.FromResult(Decision);
        }
    }
}
