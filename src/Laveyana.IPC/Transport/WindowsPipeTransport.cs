using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Laveyana.IPC.Transport;

/// <summary>Local Windows byte-mode pipes, explicitly restricted to the current user.
/// This is not application authentication and does not authorize requests.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsPipeTransport : ILocalIpcTransport
{
    private readonly int _maximumConnections;
    private readonly TimeSpan _connectTimeout;

    public WindowsPipeTransport(int maximumConnections = 4, TimeSpan? connectTimeout = null)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (maximumConnections is < 1 or > 32)
            throw new ArgumentOutOfRangeException(nameof(maximumConnections));
        _maximumConnections = maximumConnections;
        _connectTimeout = connectTimeout ?? TimeSpan.FromSeconds(5);
        if (_connectTimeout <= TimeSpan.Zero || _connectTimeout > TimeSpan.FromMinutes(2))
            throw new ArgumentOutOfRangeException(nameof(connectTimeout));
    }

    public async ValueTask<Stream> ConnectAsync(IpcEndpoint endpoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        cancellationToken.ThrowIfCancellationRequested();
        // The server name is deliberately fixed to the local machine.
        var pipe = new NamedPipeClientStream(".", endpoint.PipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync((int)Math.Ceiling(_connectTimeout.TotalMilliseconds), cancellationToken)
                .ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            // .NET 10 CurrentUserOnly compares token Owner, which can be a group.
            // Verify the actual pipe owner against the current user's SID before returning any stream.
            using var identity = WindowsIdentity.GetCurrent();
            var user = identity.User ?? throw new UnauthorizedAccessException("Current user SID unavailable.");
            var owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier));
            if (!user.Equals(owner))
                throw new UnauthorizedAccessException("IPC pipe is not owned by the current user.");
            return pipe;
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task ListenAsync(IpcEndpoint endpoint, Func<Stream, CancellationToken, ValueTask> onConnection,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(onConnection);
        cancellationToken.ThrowIfCancellationRequested();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var pipes = new List<NamedPipeServerStream>(_maximumConnections);
        try
        {
            // Reserve the entire bounded pool before accepting any connections.
            // FIRST_PIPE_INSTANCE rejects competing listener startup rather than joining it.
            for (int i = 0; i < _maximumConnections; i++)
            {
                lifetime.Token.ThrowIfCancellationRequested();
                pipes.Add(CreateServer(endpoint.PipeName, _maximumConnections, i == 0));
            }
            using var closeOnCancel = lifetime.Token.Register(() =>
            {
                foreach (var pipe in pipes) pipe.Dispose();
            });
            var workers = pipes.Select(ServeAsync).ToArray();
            await Task.WhenAll(workers).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
        }
        finally
        {
            foreach (var pipe in pipes) await pipe.DisposeAsync().ConfigureAwait(false);
        }

        async Task ServeAsync(NamedPipeServerStream pipe)
        {
            try
            {
                while (!lifetime.IsCancellationRequested)
                {
                    await pipe.WaitForConnectionAsync(lifetime.Token).ConfigureAwait(false);
                    lifetime.Token.ThrowIfCancellationRequested();
                    // The callback is a trusted host adapter, not an application request handler.
                    // It must authenticate the stream and isolate ordinary peer errors itself.
                    await onConnection(pipe, lifetime.Token).ConfigureAwait(false);
                    if (lifetime.IsCancellationRequested) break;
                    pipe.Disconnect();
                }
            }
            catch (Exception ex) when (lifetime.IsCancellationRequested &&
                ex is OperationCanceledException or ObjectDisposedException or IOException)
            {
                // Cancellation closes all native handles, also interrupting blocked reads.
            }
            catch
            {
                lifetime.Cancel();
                throw;
            }
        }
    }

    private static NamedPipeServerStream CreateServer(string name, int maximumConnections, bool first)
    {
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw new InvalidOperationException("Current user SID unavailable.");
        // Explicit owner and protected DACL; no inherited or broad access entries.
        string sddl = $"O:{sid}D:P(A;;GA;;;{sid})";
        if (!Native.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out nint descriptor, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        try
        {
            var attributes = new Native.SecurityAttributes
            {
                Length = Marshal.SizeOf<Native.SecurityAttributes>(),
                SecurityDescriptor = descriptor,
                InheritHandle = 0
            };
            const uint duplex = 0x00000003;
            const uint overlapped = 0x40000000;
            const uint firstInstance = 0x00080000;
            const uint rejectRemoteClients = 0x00000008;
            SafePipeHandle handle = Native.CreateNamedPipe(@"\\.\pipe\" + name,
                duplex | overlapped | (first ? firstInstance : 0u),
                rejectRemoteClients, (uint)maximumConnections, 4096, 4096, 0, ref attributes);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error, "Unable to create local IPC listener.");
            }
            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            _ = Native.LocalFree(descriptor);
        }
    }

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        internal struct SecurityAttributes
        {
            internal int Length;
            internal nint SecurityDescriptor;
            internal int InheritHandle;
        }

        [DllImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
            string descriptor, uint revision, out nint securityDescriptor, out uint size);

        [DllImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        internal static extern SafePipeHandle CreateNamedPipe(string name, uint openMode, uint pipeMode,
            uint maxInstances, uint outputBufferSize, uint inputBufferSize, uint defaultTimeout,
            ref SecurityAttributes attributes);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        internal static extern nint LocalFree(nint memory);
    }
}
