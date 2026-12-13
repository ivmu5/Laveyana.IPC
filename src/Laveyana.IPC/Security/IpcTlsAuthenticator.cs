using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Laveyana.IPC.Security;

/// <summary>Mutual TLS with explicit local SPKI trust bindings. No default trust, TOFU,
/// certificate generation, authorization, key persistence or protocol fallback.</summary>
public sealed class IpcTlsAuthenticator
{
    private static readonly SslApplicationProtocol Protocol = new("laveyana-ipc/1");
    private readonly X509Certificate2 _certificate;
    private readonly IIpcPeerTrust _trust;
    private readonly TimeSpan _timeout;

    /// <param name="localCertificate">Host-owned provisioned certificate with private key;
    /// keep it valid and undisposed for this authenticator's lifetime.</param>
    /// <param name="trust">Trusted local Security adapter. No fallback is provided.</param>
    /// <param name="handshakeTimeout">Bound for cooperative handshake I/O.</param>
    public IpcTlsAuthenticator(X509Certificate2 localCertificate, IIpcPeerTrust trust,
        TimeSpan? handshakeTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(localCertificate);
        ArgumentNullException.ThrowIfNull(trust);
        if (!localCertificate.HasPrivateKey || !IsTimeValid(localCertificate))
            throw new ArgumentException("A currently valid local certificate with private key is required.", nameof(localCertificate));
        _certificate = localCertificate;
        _trust = trust;
        _timeout = handshakeTimeout ?? TimeSpan.FromSeconds(10);
        if (_timeout <= TimeSpan.Zero || _timeout > TimeSpan.FromMinutes(2))
            throw new ArgumentOutOfRangeException(nameof(handshakeTimeout));
    }

    public ValueTask<IpcTlsSession> ConnectAsync(Stream transport, IpcTrustedPeer expectedPeer,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(expectedPeer);
        if (!IsValidPeer(expectedPeer)) throw new ArgumentException("Invalid expected peer.", nameof(expectedPeer));
        return AuthenticateAsync(transport, expectedPeer, false, cancellationToken);
    }

    public ValueTask<IpcTlsSession> AcceptAsync(Stream transport, CancellationToken cancellationToken = default) =>
        AuthenticateAsync(transport, null, true, cancellationToken);

    private async ValueTask<IpcTlsSession> AuthenticateAsync(Stream transport, IpcTrustedPeer? expected,
        bool server, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsTimeValid(_certificate)) throw new AuthenticationException("Local certificate has expired.");
        IpcTrustedPeer? peer = null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeout);
        var ssl = new SslStream(transport, leaveInnerStreamOpen: true,
            (_, remote, _, _) =>
            {
                peer = null;
                if (remote is null) return false;
                try
                {
                    using var certificate = new X509Certificate2(remote);
                    if (!IsTimeValid(certificate)) return false;
                    // Explicit pinned-key trust replaces public Web PKI/hostname validation for local IPC.
                    // TLS itself proves possession of the remote private key.
                    string fingerprint = GetKeyId(certificate);
                    var candidate = _trust.Resolve(fingerprint);
                    if (!IsValidPeer(candidate) || candidate!.KeyId != fingerprint ||
                        (expected is not null && candidate != expected))
                        return false;
                    peer = candidate;
                    return true;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
                {
                    return false; // trust failures are fail-closed
                }
            });
        try
        {
            if (server)
            {
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = SslStreamCertificateContext.Create(_certificate, null, offline: true),
                    CertificateChainPolicy = CreateOfflineChainPolicy(),
                    AllowTlsResume = false,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    EncryptionPolicy = EncryptionPolicy.RequireEncryption,
                    ApplicationProtocols = [Protocol],
                    AllowRenegotiation = false
                }, timeout.Token).ConfigureAwait(false);
            }
            else
            {
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "laveyana.ipc",
                    ClientCertificates = new X509CertificateCollection { _certificate },
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => _certificate,
                    CertificateChainPolicy = CreateOfflineChainPolicy(),
                    AllowTlsResume = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    EncryptionPolicy = EncryptionPolicy.RequireEncryption,
                    ApplicationProtocols = [Protocol],
                    AllowRenegotiation = false
                }, timeout.Token).ConfigureAwait(false);
            }
            timeout.Token.ThrowIfCancellationRequested();
            if (peer is null || !ssl.IsAuthenticated || !ssl.IsEncrypted || !ssl.IsMutuallyAuthenticated ||
                ssl.NegotiatedApplicationProtocol != Protocol)
                throw new AuthenticationException("IPC mutual authentication or protocol negotiation failed.");
            // Recheck the binding after the handshake in case trust changed during negotiation.
            if (_trust.Resolve(peer.KeyId) != peer)
                throw new AuthenticationException("IPC peer trust changed.");
            return new IpcTlsSession(ssl, peer, server);
        }
        catch
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    // The local SPKI trust provider is authoritative; never fetch remote chain material.
    private static X509ChainPolicy CreateOfflineChainPolicy() => new()
    {
        DisableCertificateDownloads = true,
        RevocationMode = X509RevocationMode.NoCheck,
        TrustMode = X509ChainTrustMode.CustomRootTrust
    };

    public static string GetKeyId(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Convert.ToHexStringLower(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    private static bool IsTimeValid(X509Certificate2 certificate)
    {
        var now = DateTime.UtcNow;
        return now >= certificate.NotBefore.ToUniversalTime() && now <= certificate.NotAfter.ToUniversalTime();
    }

    private static bool IsValidPeer(IpcTrustedPeer? peer) =>
        peer is not null && Wire.IpcIdentifiers.IsCanonical(peer.ComponentId, 128) &&
        peer.InstallationId != Guid.Empty && peer.KeyId is { Length: 64 } &&
        peer.KeyId.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
