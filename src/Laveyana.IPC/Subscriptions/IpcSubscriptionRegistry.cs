using Laveyana.IPC.Dispatch;
using Laveyana.IPC.Wire;

namespace Laveyana.IPC.Subscriptions;

/// <summary>Host-provided event or stream source. The source must observe cancellation,
/// bound its own buffering and validate each item against the registered contract.</summary>
public sealed record IpcSubscriptionRegistration(
    IpcCapability Capability,
    Func<ReadOnlyMemory<byte>, bool> Validate,
    Func<IpcCallContext, CancellationToken, IAsyncEnumerable<ReadOnlyMemory<byte>>> Open,
    Func<ReadOnlyMemory<byte>, bool> ValidateItem);

public sealed class IpcSubscriptionRegistry
{
    private readonly Dictionary<(string, int), IpcSubscriptionRegistration> _entries = new();

    public IpcSubscriptionRegistry(IEnumerable<IpcSubscriptionRegistration> registrations)
    {
        ArgumentNullException.ThrowIfNull(registrations);
        foreach (var registration in registrations)
        {
            ArgumentNullException.ThrowIfNull(registration);
            ArgumentNullException.ThrowIfNull(registration.Capability);
            ArgumentNullException.ThrowIfNull(registration.Validate);
            ArgumentNullException.ThrowIfNull(registration.Open);
            ArgumentNullException.ThrowIfNull(registration.ValidateItem);
            var capability = registration.Capability;
            if (_entries.Count >= IpcCapabilitySet.MaximumCapabilities ||
                !IpcIdentifiers.IsCanonical(capability.OperationId, 160) || capability.ContractVersion <= 0 ||
                capability.Kind is not (IpcCapabilityKind.Event or IpcCapabilityKind.Stream) ||
                !_entries.TryAdd((capability.OperationId, capability.ContractVersion), registration))
                throw new ArgumentException("Invalid or duplicate subscription registration.", nameof(registrations));
        }
        Capabilities = new IpcCapabilitySet(_entries.Values.Select(x => x.Capability));
    }

    public IpcCapabilitySet Capabilities { get; }

    internal bool TryGet(string operationId, int version, out IpcSubscriptionRegistration registration) =>
        _entries.TryGetValue((operationId, version), out registration!);
}
