using System.IO.Pipes;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Laveyana.IPC.Security;
using Laveyana.IPC.Wire;

internal static class TlsChecks
{
    internal static async Task RunAsync()
    {
        using var serverKey = RSA.Create(2048);
        using var clientKey = RSA.Create(2048);
        using var serverCert = CreateCertificate(serverKey, "IPC test server");
        using var clientCert = CreateCertificate(clientKey, "IPC test client");
        var server = new IpcTrustedPeer("com.laveyana.testserver", Guid.NewGuid(), IpcTlsAuthenticator.GetKeyId(serverCert));
        var client = new IpcTrustedPeer("com.laveyana.testclient", Guid.NewGuid(), IpcTlsAuthenticator.GetKeyId(clientCert));
        var serverAuth = new IpcTlsAuthenticator(serverCert, new TestTrust(client));
        var clientAuth = new IpcTlsAuthenticator(clientCert, new TestTrust(server));

        await WithPipesAsync(async (serverPipe, clientPipe, token) =>
        {
            var accept = serverAuth.AcceptAsync(serverPipe, token).AsTask();
            var connect = clientAuth.ConnectAsync(clientPipe, server, token).AsTask();
            try
            {
                var first = await Task.WhenAny(accept, connect);
                if (!first.IsCompletedSuccessfully)
                {
                    serverPipe.Dispose();
                    clientPipe.Dispose();
                }
                try { await Task.WhenAll(accept, connect); }
                catch
                {
                    // Preserve both sides' errors; otherwise the server's cancellation can hide
                    // the actual client-side Schannel error.
                    Console.Error.WriteLine($"TLS accept: {accept.Status}; {accept.Exception}");
                    Console.Error.WriteLine($"TLS connect: {connect.Status}; {connect.Exception}");
                    throw;
                }
                var accepted = await accept;
                var connected = await connect;
                if (accepted.Peer != client || connected.Peer != server)
                    throw new Exception("TLS peer identity mismatch.");
                var ping = new IpcCapability("laveyana.common.ping", 1, IpcCapabilityKind.Query);
                var other = new IpcCapability("laveyana.common.other", 2, IpcCapabilityKind.Event);
                var dispatchChecks = new DispatchChecks(server, client, ping);
                await dispatchChecks.CheckBeforeNegotiationAsync(accepted, token);
                var serverExchange = accepted.ExchangeCapabilitiesAsync(dispatchChecks.Dispatcher.Capabilities, token).AsTask();
                var clientExchange = connected.ExchangeCapabilitiesAsync(new([other]), token).AsTask();
                await Task.WhenAll(serverExchange, clientExchange);
                if (!(await serverExchange).Supports(other) || !(await clientExchange).Supports(ping) ||
                    (await clientExchange).Supports(ping with { ContractVersion = 2 }) ||
                    (await clientExchange).Supports(ping with { Kind = IpcCapabilityKind.Command }))
                    throw new Exception("Capability negotiation mismatch.");
                try
                {
                    await connected.ExchangeCapabilitiesAsync(new([]), token);
                    throw new Exception("Repeated capability exchange succeeded.");
                }
                catch (InvalidOperationException) { }
                await connected.Stream.WriteAsync(new byte[] { 42 }, token);
                var bytes = new byte[1];
                await accepted.Stream.ReadExactlyAsync(bytes.AsMemory(), token);
                if (bytes[0] != 42) throw new Exception("TLS data exchange failed.");
                await dispatchChecks.RunAsync(accepted, token);
            }
            finally
            {
                await DisposeSuccessAsync(accept);
                await DisposeSuccessAsync(connect);
            }
        });

        await WithPipesAsync(async (serverPipe, clientPipe, token) =>
        {
            var accept = serverAuth.AcceptAsync(serverPipe, token).AsTask();
            var connect = clientAuth.ConnectAsync(clientPipe, server with { InstallationId = Guid.NewGuid() }, token).AsTask();
            try
            {
                await RequireRejectionAsync(connect);
            }
            finally
            {
                clientPipe.Dispose();
                await ObservePeerAsync(accept);
            }
        });

        await WithPipesAsync(async (serverPipe, clientPipe, token) =>
        {
            var rejectingServer = new IpcTlsAuthenticator(serverCert, new TestTrust(null));
            var accept = rejectingServer.AcceptAsync(serverPipe, token).AsTask();
            var connect = clientAuth.ConnectAsync(clientPipe, server, token).AsTask();
            try
            {
                await RequireRejectionAsync(accept);
            }
            finally
            {
                serverPipe.Dispose();
                await ObservePeerAsync(connect);
            }
        });

        await WithPipesAsync((serverPipe, clientPipe, token) =>
            ConnectionChecks.RunAsync(serverPipe, clientPipe, serverAuth, clientAuth, server, client, token));

        foreach (var scenario in Enum.GetValues<SubscriptionChecks.Scenario>())
            await WithPipesAsync((serverPipe, clientPipe, token) =>
                SubscriptionChecks.RunAsync(serverPipe, clientPipe, serverAuth, clientAuth, server, client, scenario, token));

        Console.WriteLine("Mutual TLS and rejected trust/identity checks passed.");
    }

    private static X509Certificate2 CreateCertificate(RSA key, string name)
    {
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature |
            X509KeyUsageFlags.KeyEncipherment, true));
        var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        if (!OperatingSystem.IsWindows()) return certificate;

        // Schannel cannot use the ephemeral key from CreateSelfSigned on this runner.
        // Import a disposable test-only user key container (no PersistKeySet, no certificate-store install).
        using (certificate)
        {
            string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            byte[] pfx = certificate.Export(X509ContentType.Pkcs12, password);
            try
            {
                return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.UserKeySet);
            }
            finally { CryptographicOperations.ZeroMemory(pfx); }
        }
    }

    private static async Task WithPipesAsync(Func<Stream, Stream, CancellationToken, Task> test)
    {
        // Test-only local transport. Windows production transport is tested separately in Program.cs.
        string name = "laveyana.ipc.tls.test." + Guid.NewGuid().ToString("N");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, 65536, 65536);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await Task.WhenAll(server.WaitForConnectionAsync(deadline.Token), client.ConnectAsync(deadline.Token));
        await test(server, client, deadline.Token);
    }

    private static async Task RequireRejectionAsync(Task<IpcTlsSession> task)
    {
        try
        {
            await using var session = await task;
        }
        catch (AuthenticationException) { return; }
        throw new Exception("Untrusted TLS handshake was accepted.");
    }

    private static async Task DisposeSuccessAsync(Task<IpcTlsSession> task)
    {
        if (task.IsCompletedSuccessfully)
            await task.Result.DisposeAsync();
    }

    private static async Task ObservePeerAsync(Task<IpcTlsSession> task)
    {
        try { await using var session = await task; }
        catch (Exception ex) when (ex is AuthenticationException or IOException or ObjectDisposedException) { }
    }

    private sealed class TestTrust(IpcTrustedPeer? peer) : IIpcPeerTrust
    {
        public IpcTrustedPeer? Resolve(string sha256SpkiFingerprint) =>
            peer?.KeyId == sha256SpkiFingerprint ? peer : null;
    }
}
