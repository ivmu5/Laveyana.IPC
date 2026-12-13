using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Dispatch;

/// <summary>Trusted host-supplied schema validation and handler. Only unary commands/queries
/// are supported; adapters must validate the exact Contracts schema without side effects.</summary>
public sealed record IpcHandlerRegistration(
    IpcCapability Capability,
    Func<ReadOnlyMemory<byte>, bool> Validate,
    Func<IpcCallContext, CancellationToken, ValueTask<ReadOnlyMemory<byte>>> HandleAsync);

/// <summary>Immutable receiving registry. Construct a new registry to change registrations.</summary>
public sealed class IpcHandlerRegistry
{
    private readonly Dictionary<(string, int), IpcHandlerRegistration> _handlers = new();

    public IpcHandlerRegistry(IEnumerable<IpcHandlerRegistration> registrations)
    {
        ArgumentNullException.ThrowIfNull(registrations);
        foreach (var registration in registrations)
        {
            ArgumentNullException.ThrowIfNull(registration);
            ArgumentNullException.ThrowIfNull(registration.Capability);
            ArgumentNullException.ThrowIfNull(registration.Validate);
            ArgumentNullException.ThrowIfNull(registration.HandleAsync);
            var capability = registration.Capability;
            if (_handlers.Count >= IpcCapabilitySet.MaximumCapabilities ||
                !IpcIdentifiers.IsCanonical(capability.OperationId, 160) || capability.ContractVersion <= 0 ||
                capability.Kind is not (IpcCapabilityKind.Command or IpcCapabilityKind.Query))
                throw new ArgumentException("Invalid or unsupported unary registration.", nameof(registrations));
            if (!_handlers.TryAdd((capability.OperationId, capability.ContractVersion), registration))
                throw new ArgumentException("Duplicate handler operation key.", nameof(registrations));
        }
        Capabilities = new IpcCapabilitySet(_handlers.Values.Select(x => x.Capability));
    }

    public IpcCapabilitySet Capabilities { get; }

    internal bool TryGet(string operationId, int version, out IpcHandlerRegistration registration) =>
        _handlers.TryGetValue((operationId, version), out registration!);
}
