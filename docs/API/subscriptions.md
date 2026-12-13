# Dedicated Event / Stream subscriptions (experimental)

IpcSubscriptionServer uses a separate local endpoint (distinct instance GUID from the unary listener), its own immutable IpcSubscriptionRegistry and mandatory Security/Authorization adapters. A subscription endpoint advertises Event/Stream capabilities only. The client must know which endpoint is intended for subscriptions; discovery does not yet label endpoint roles. Both sides authenticate and negotiate capabilities using existing TLS before subscription frames. No unary multiplexing on this endpoint.

IpcSubscriptionClient.SubscribeAsync returns an async enumerable of bounded JSON items. Enumeration opens a dedicated session; disposing it closes the session (unsubscribe). Each MoveNext grants exactly one credit. The receiver pulls at most one item and sends at most one response for each credit; no library event queue. A host-provided asynchronous source must be bounded and cooperative, including DisposeAsync. Event publishers must arrange nonblocking publication themselves. No replay or automatic retries.

Wire frames (same strict UTF-8 length-prefixed codec):
- subscribe: requestId, operationId, contractVersion, payload; same fields as unary request but kind "subscribe".
- response: existing acknowledgement, empty payload, matching ID.
- next: kind, requestId, payload (null).
- item: kind, requestId, payload (one JSON value).
- end: kind, requestId, status, payload (null); Succeeded means normal EOF, other statuses are failures.

Limit 32 KiB parameters/item, default 4 subscription slots (1–32), default cooperative source/policy deadline 15 s per pull (max 20 s), 30 s idle/frame timeout. An event source with no item in the deadline terminates the subscription; long-lived idle events and keepalive are not yet supported. One connection slot per subscription; saturated server closes the connection. Client cancellation/stop closes the connection; a source blocked on MoveNext may not see peer disconnect until its cooperative deadline. No forced abort of uncooperative host code.

Validate subscription arguments before policy. Require explicit Allow before opening the source, re-evaluate trust and policy before and after each pull and check key immediately before sending. Denied/revoked access ends the subscription without emitting the pending item. No atomic revocation guarantee, proactive revocation notification, or per-item scope policy beyond the registered schema validator and subscription parameters; hosts must enforce any data-specific access constraints in the source. Already transmitted data cannot be revoked. No binary/file streaming, typed Contracts adapters or production trust/policy integration yet.
