using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Laveyana.IPC.Subscriptions;

namespace Laveyana.IPC.Wire;

/// <summary>Bounded request/response codec. Use only after authentication and negotiation.
/// The caller must serialize writes and close the stream after any framing error or cancellation.</summary>
public sealed class IpcFrameCodec
{
    public const int DefaultMaximumFrameBytes = 256 * 1024;
    public const int MaximumAllowedFrameBytes = 1024 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly JsonDocumentOptions JsonOptions = new() { MaxDepth = 32 };
    private readonly int _maximum;
    private readonly TimeSpan _timeout;

    public IpcFrameCodec(int maximumFrameBytes = DefaultMaximumFrameBytes, TimeSpan? frameTimeout = null)
    {
        if (maximumFrameBytes is < 128 or > MaximumAllowedFrameBytes)
            throw new ArgumentOutOfRangeException(nameof(maximumFrameBytes));
        _maximum = maximumFrameBytes;
        _timeout = frameTimeout ?? TimeSpan.FromSeconds(10);
        if (_timeout <= TimeSpan.Zero || _timeout > TimeSpan.FromMinutes(2))
            throw new ArgumentOutOfRangeException(nameof(frameTimeout));
    }

    public ValueTask<IpcRequest?> ReadRequestAsync(Stream stream, CancellationToken cancellationToken = default) =>
        ReadRequestCoreAsync(stream, "request", cancellationToken);

    internal ValueTask<IpcRequest?> ReadSubscriptionAsync(Stream stream, CancellationToken token) =>
        ReadRequestCoreAsync(stream, "subscribe", token);

    private async ValueTask<IpcRequest?> ReadRequestCoreAsync(Stream stream, string kind, CancellationToken cancellationToken)
    {
        using var document = await ReadAsync(stream, cancellationToken).ConfigureAwait(false);
        if (document is null) return null;
        var root = document.RootElement;
        RequireShape(root, kind, 5);
        var id = ReadId(root);
        var operation = Property(root, "operationId");
        var version = Property(root, "contractVersion");
        if (operation.ValueKind != JsonValueKind.String ||
            !IpcIdentifiers.IsCanonical(operation.GetString(), 160) ||
            version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int v) || v <= 0)
            throw new InvalidDataException("Invalid operation key.");
        return new IpcRequest(id, operation.GetString()!, v, ReadPayload(root));
    }

    public async ValueTask<IpcResponse?> ReadResponseAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        using var document = await ReadAsync(stream, cancellationToken).ConfigureAwait(false);
        if (document is null) return null;
        var root = document.RootElement;
        RequireShape(root, "response", 4);
        var id = ReadId(root);
        var status = Property(root, "status");
        if (status.ValueKind != JsonValueKind.Number || !status.TryGetInt32(out int s) ||
            s < (int)IpcStatus.Succeeded || s > (int)IpcStatus.Cancelled)
            throw new InvalidDataException("Invalid response status.");
        return new IpcResponse(id, (IpcStatus)s, ReadPayload(root));
    }

    public ValueTask WriteRequestAsync(Stream stream, IpcRequest request, CancellationToken cancellationToken = default) =>
        WriteRequestCoreAsync(stream, request, "request", cancellationToken);

    internal ValueTask WriteSubscriptionAsync(Stream stream, IpcRequest request, CancellationToken token) =>
        WriteRequestCoreAsync(stream, request, "subscribe", token);

    private ValueTask WriteRequestCoreAsync(Stream stream, IpcRequest request, string kind, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestId == Guid.Empty || !IpcIdentifiers.IsCanonical(request.OperationId, 160) ||
            request.ContractVersion <= 0)
            throw new InvalidDataException("Invalid request.");
        return WriteAsync(stream, kind, request.RequestId, request.Payload, writer =>
        {
            writer.WriteString("operationId", request.OperationId);
            writer.WriteNumber("contractVersion", request.ContractVersion);
        }, cancellationToken);
    }

    public ValueTask WriteResponseAsync(Stream stream, IpcResponse response, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.RequestId == Guid.Empty || (int)response.Status < (int)IpcStatus.Succeeded ||
            (int)response.Status > (int)IpcStatus.Cancelled)
            throw new InvalidDataException("Invalid response.");
        return WriteAsync(stream, "response", response.RequestId, response.Payload,
            writer => writer.WriteNumber("status", (int)response.Status), cancellationToken);
    }

    internal async ValueTask<IpcSubscriptionFrame?> ReadSubscriptionFrameAsync(Stream stream, CancellationToken token)
    {
        using var document = await ReadAsync(stream, token).ConfigureAwait(false);
        if (document is null) return null;
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || Property(root, "kind").ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Invalid subscription frame.");
        string? kind = Property(root, "kind").GetString();
        if (kind is not ("next" or "item" or "end"))
            throw new InvalidDataException("Unknown subscription frame.");
        RequireShape(root, kind, kind == "end" ? 4 : 3);
        Guid id = ReadId(root);
        var payload = ReadPayload(root);
        if (kind == "item") return new(id, IpcSubscriptionFrameKind.Item, IpcStatus.Unknown, payload);
        if (!payload.IsEmpty) throw new InvalidDataException("Unexpected subscription payload.");
        if (kind == "next") return new(id, IpcSubscriptionFrameKind.Next, IpcStatus.Unknown, payload);
        var status = Property(root, "status");
        if (status.ValueKind != JsonValueKind.Number || !status.TryGetInt32(out int s) ||
            s < (int)IpcStatus.Succeeded || s > (int)IpcStatus.Cancelled)
            throw new InvalidDataException("Invalid subscription status.");
        return new(id, IpcSubscriptionFrameKind.End, (IpcStatus)s, payload);
    }

    internal ValueTask WriteSubscriptionFrameAsync(Stream stream, IpcSubscriptionFrame frame, CancellationToken token)
    {
        if (frame.RequestId == Guid.Empty) throw new InvalidDataException("Invalid subscription ID.");
        return frame.Kind switch
        {
            IpcSubscriptionFrameKind.Next when frame.Payload.IsEmpty && frame.Status == IpcStatus.Unknown =>
                WriteAsync(stream, "next", frame.RequestId, frame.Payload, _ => { }, token),
            IpcSubscriptionFrameKind.Item when frame.Status == IpcStatus.Unknown =>
                WriteAsync(stream, "item", frame.RequestId, frame.Payload, _ => { }, token),
            IpcSubscriptionFrameKind.End when frame.Payload.IsEmpty && (int)frame.Status >= (int)IpcStatus.Succeeded &&
                (int)frame.Status <= (int)IpcStatus.Cancelled =>
                WriteAsync(stream, "end", frame.RequestId, frame.Payload, writer => writer.WriteNumber("status", (int)frame.Status), token),
            _ => throw new InvalidDataException("Invalid subscription frame.")
        };
    }

    internal async ValueTask<IpcCapabilitySet> ReadCapabilitiesAsync(Stream stream, CancellationToken token)
    {
        using var document = await ReadAsync(stream, token).ConfigureAwait(false)
            ?? throw new EndOfStreamException("Missing capabilities.");
        var root = document.RootElement;
        RequireShape(root, "capabilities", 2);
        var entries = Property(root, "entries");
        if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() > IpcCapabilitySet.MaximumCapabilities)
            throw new InvalidDataException("Invalid capability count.");
        var capabilities = new List<IpcCapability>();
        foreach (var entry in entries.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object || entry.EnumerateObject().Count() != 3)
                throw new InvalidDataException("Invalid capability shape.");
            var operation = Property(entry, "operationId");
            var version = Property(entry, "contractVersion");
            var kind = Property(entry, "kind");
            if (operation.ValueKind != JsonValueKind.String ||
                version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int v) ||
                kind.ValueKind != JsonValueKind.Number || !kind.TryGetInt32(out int k))
                throw new InvalidDataException("Invalid capability.");
            capabilities.Add(new(operation.GetString()!, v, (IpcCapabilityKind)k));
        }
        try { return new IpcCapabilitySet(capabilities); }
        catch (ArgumentException ex) { throw new InvalidDataException("Invalid capability set.", ex); }
    }

    internal async ValueTask WriteCapabilitiesAsync(Stream stream, IpcCapabilitySet capabilities, CancellationToken token)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("kind", "capabilities");
            writer.WriteStartArray("entries");
            foreach (var entry in capabilities.Entries)
            {
                writer.WriteStartObject();
                writer.WriteString("operationId", entry.OperationId);
                writer.WriteNumber("contractVersion", entry.ContractVersion);
                writer.WriteNumber("kind", (int)entry.Kind);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
            writer.Flush();
        }
        await WriteBufferAsync(stream, buffer.WrittenMemory, token).ConfigureAwait(false);
    }

    private async ValueTask<JsonDocument?> ReadAsync(Stream stream, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(stream);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(_timeout);
        var prefix = new byte[4];
        int first = await stream.ReadAsync(prefix.AsMemory(0, 1), timeout.Token).ConfigureAwait(false);
        if (first == 0) return null;
        await stream.ReadExactlyAsync(prefix.AsMemory(1), timeout.Token).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32BigEndian(prefix);
        if (length <= 0 || length > _maximum)
            throw new InvalidDataException("Invalid frame length.");
        var bytes = new byte[length];
        await stream.ReadExactlyAsync(bytes.AsMemory(), timeout.Token).ConfigureAwait(false);
        return Parse(bytes);
    }

    private async ValueTask WriteAsync(Stream stream, string kind, Guid id, ReadOnlyMemory<byte> payload,
        Action<Utf8JsonWriter> fields, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(stream);
        token.ThrowIfCancellationRequested();
        if (payload.Length > _maximum) throw new InvalidDataException("Payload too large.");
        using var document = payload.IsEmpty ? null : Parse(payload.ToArray());
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("kind", kind);
            writer.WriteString("requestId", id);
            fields(writer);
            writer.WritePropertyName("payload");
            if (document is null) writer.WriteNullValue();
            else document.RootElement.WriteTo(writer);
            writer.WriteEndObject();
            writer.Flush();
        }
        await WriteBufferAsync(stream, buffer.WrittenMemory, token).ConfigureAwait(false);
    }

    private async ValueTask WriteBufferAsync(Stream stream, ReadOnlyMemory<byte> bytes, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (bytes.Length > _maximum) throw new InvalidDataException("Frame too large.");
        // Check the outgoing JSON with the same depth and property rules as the decoder.
        using var checkedDocument = Parse(bytes);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(_timeout);
        var prefix = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(prefix, bytes.Length);
        await stream.WriteAsync(prefix.AsMemory(), timeout.Token).ConfigureAwait(false);
        await stream.WriteAsync(bytes, timeout.Token).ConfigureAwait(false);
        await stream.FlushAsync(timeout.Token).ConfigureAwait(false);
    }

    internal static JsonDocument ParsePayload(ReadOnlyMemory<byte> bytes) => Parse(bytes);

    private static JsonDocument Parse(ReadOnlyMemory<byte> bytes)
    {
        JsonDocument? document = null;
        try
        {
            _ = StrictUtf8.GetCharCount(bytes.Span);
            document = JsonDocument.Parse(bytes, JsonOptions);
            ValidateTree(document.RootElement);
            return document;
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException)
        {
            document?.Dispose();
            throw new InvalidDataException("Invalid JSON.", ex);
        }
        catch
        {
            document?.Dispose();
            throw;
        }
    }

    private static void ValidateTree(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name) || property.Name is "$type" or "$id" or "$ref" or "$values")
                    throw new InvalidDataException("Duplicate or reserved JSON property.");
                ValidateTree(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (var item in element.EnumerateArray()) ValidateTree(item);
        else if (element.ValueKind == JsonValueKind.String)
            _ = element.GetString(); // force validation of escaped string values
    }

    private static void RequireShape(JsonElement root, string kind, int count)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            root.EnumerateObject().Count() != count ||
            Property(root, "kind").ValueKind != JsonValueKind.String ||
            Property(root, "kind").GetString() != kind)
            throw new InvalidDataException("Unexpected message shape or kind.");
    }

    private static JsonElement Property(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) ? value : throw new InvalidDataException("Missing message field.");

    private static Guid ReadId(JsonElement root)
    {
        var value = Property(root, "requestId");
        if (value.ValueKind != JsonValueKind.String || !Guid.TryParseExact(value.GetString(), "D", out Guid id) ||
            id == Guid.Empty)
            throw new InvalidDataException("Invalid correlation identifier.");
        return id;
    }

    private static ReadOnlyMemory<byte> ReadPayload(JsonElement root)
    {
        var payload = Property(root, "payload");
        return payload.ValueKind == JsonValueKind.Null ? ReadOnlyMemory<byte>.Empty :
            StrictUtf8.GetBytes(payload.GetRawText());
    }
}
