namespace Laveyana.IPC.Transport;

/// <summary>A local pipe address, not an authenticated identity.</summary>
public sealed record IpcEndpoint
{
    public IpcEndpoint(string componentId, Guid instanceId)
    {
        if (!Wire.IpcIdentifiers.IsCanonical(componentId, 128))
            throw new ArgumentException("Invalid component identifier.", nameof(componentId));
        if (instanceId == Guid.Empty)
            throw new ArgumentException("Instance identifier must not be empty.", nameof(instanceId));
        ComponentId = componentId;
        InstanceId = instanceId;
    }

    public string ComponentId { get; }
    public Guid InstanceId { get; }
    public string PipeName => $"laveyana.ipc.v1.{ComponentId}.{InstanceId:N}";
}
