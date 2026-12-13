namespace Laveyana.IPC.Wire;

/// <summary>Wire-only kinds; map explicitly to Contracts, not by CLR enum ordinal.</summary>
public enum IpcCapabilityKind { Command = 1, Query = 2, Event = 3, Stream = 4 }

public sealed record IpcCapability(string OperationId, int ContractVersion, IpcCapabilityKind Kind);

/// <summary>Bounded immutable snapshot of actually registered receiving operations.
/// A peer advertisement is not authorization.</summary>
public sealed class IpcCapabilitySet
{
    public const int MaximumCapabilities = 256;
    private readonly Dictionary<(string, int), IpcCapability> _entries = new();

    public IpcCapabilitySet(IEnumerable<IpcCapability> capabilities)
    {
        ArgumentNullException.ThrowIfNull(capabilities);
        foreach (var capability in capabilities)
        {
            if (_entries.Count >= MaximumCapabilities)
                throw new ArgumentException("Too many capabilities.", nameof(capabilities));
            if (capability is null || !IpcIdentifiers.IsCanonical(capability.OperationId, 160) ||
                capability.ContractVersion <= 0 || !Enum.IsDefined(capability.Kind))
                throw new ArgumentException("Invalid capability.", nameof(capabilities));
            if (!_entries.TryAdd((capability.OperationId, capability.ContractVersion), capability))
                throw new ArgumentException("Duplicate operation key.", nameof(capabilities));
        }
        Entries = Array.AsReadOnly(_entries.Values.OrderBy(x => x.OperationId, StringComparer.Ordinal)
            .ThenBy(x => x.ContractVersion).ToArray());
    }

    public IReadOnlyList<IpcCapability> Entries { get; }

    public bool Supports(IpcCapability capability) =>
        capability is not null && capability.OperationId is not null &&
        _entries.TryGetValue((capability.OperationId, capability.ContractVersion), out var registered) &&
        registered.Kind == capability.Kind;
}
