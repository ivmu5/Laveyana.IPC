# Proposed IPC wire v1 — request/response subset

Not a negotiated production protocol. Authentication and version/capability negotiation must precede application frames; see authentication.md and capabilities.md for the experimental adapters.

Each frame is a four-byte unsigned big-endian byte count followed by that many UTF-8 JSON bytes. Zero, counts above the configured limit, partial EOF and malformed content are fatal to the connection. Default 256 KiB; hard maximum 1 MiB. Default frame read/write deadline: 10 s; a stream must honor cancellation or be closed by its owner. Clean EOF is permitted only at a frame boundary. Serialize all writes; do not reuse a connection after partial write/read failure.

Exact request fields: kind ("request"), requestId (nonempty GUID D format), operationId (lowercase ASCII alphanumeric dot-separated segments, max 160), contractVersion (positive int32), payload (JSON value). Exact response fields: kind ("response"), requestId, status (1 Succeeded, 2 Rejected, 3 Unsupported, 4 Failed, 5 Cancelled), payload. Unknown or duplicate envelope fields are rejected. Status 0 is not a valid wire response. Empty in-memory payload maps to JSON null and vice versa; no binary payload encoding. No sender or recipient claims in envelopes. Duplicate properties and reserved CLR/reference metadata ($type, $id, $ref, $values) are rejected at every depth; maximum JSON depth 32. No compression.

Golden request body: {"kind":"request","requestId":"00000000-0000-0000-0000-000000000001","operationId":"laveyana.common.ping","contractVersion":1,"payload":null}

Individual cancellation control frames, rate limits, retries and correlation lifecycle remain unspecified. The separate post-TLS capability frame is specified in capabilities.md. No automatic retries or exactly-once guarantee.

Dedicated subscription endpoints extend the framing with subscribe, next, item and end messages; see subscriptions.md. Unary message shapes are unchanged.
