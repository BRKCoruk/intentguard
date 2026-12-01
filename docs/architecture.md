# Architecture & Transport Layer

[Back to README](../README.md) · [Threat Model & Guards](threat-model-and-guards.md) · [Policy Reference](policy-reference.md) · [Operations & SIEM](operations-and-siem.md)

IntentGuard (`intentguard-mcp`) is a local, deterministic security proxy positioned between MCP clients (such as VS Code, Claude Desktop, or Cursor) and MCP servers. All supported transports—`stdio`, Streamable HTTP (`/mcp`), and Legacy HTTP+SSE (`/sse` + `/messages`)—funnel into the exact same shared interception core (`Interceptor`).

## High-Level Data Flow

```mermaid
flowchart LR
    Client["MCP Client<br/>VS Code / Claude / Cursor"]
    Stdio["intentguard wrap<br/>stdio / NDJSON"]
    Http["intentguard proxy<br/>Streamable HTTP /mcp"]
    Sse["intentguard proxy<br/>Legacy HTTP+SSE"]
    Core["Transport-Agnostic Interceptor"]
    Canon["Canonicalizer"]
    State["Taint State Machine<br/>CLEAN / UNTRUSTED_INPUT / SECRET_TAINT"]
    Policy["Policy Engine"]
    Canary["Canary Scanner"]
    DB[("Provenance & Audit<br/>SQLite")]
    StdioServer["stdio MCP Server"]
    HttpServer["HTTP MCP Upstream"]
    SseServer["Legacy SSE Upstream<br/>/sse + /messages"]
    Dashboard["Local Web HITL Dashboard<br/>127.0.0.1"]

    Client <-->|"MCP stdio"| Stdio
    Stdio <-->|"JSON-RPC"| Core
    Core <-->|"MCP stdio"| StdioServer
    Client <-->|"HTTP /mcp"| Http
    Http <-->|"JSON-RPC"| Core
    Core <-->|"HTTP /mcp"| HttpServer
    Client <-->|"GET /sse · POST /messages"| Sse
    Sse <-->|"JSON-RPC events"| Core
    Core <-->|"HTTP+SSE"| SseServer
    Core --> Canon
    Canon --> Policy
    Core <--> State
    Core --> Canary
    Core <--> DB
    Policy -->|"ALLOW / DENY"| Core
    Policy -->|"ASK_USER"| Dashboard
    Dashboard -->|"Approve / Deny"| Core
```

Before forwarding a client request to the target server, `Interceptor` (`src/intentguard/proxy/interceptor.py`) synchronizes cross-server taint, canonicalizes filesystem paths, evaluates `PolicyEngine`, checks outbound arguments for canary leaks, and—on `ASK_USER`—suspends execution pending Web HITL or TTY approval. Server responses are inspected for `tools/list` schema pinning, untrusted/sensitive taint escalation, secret patterns, and canary extraction, while all policy decisions and hash-based file provenance records are persisted in SQLite (`AuditDB`).

## Supported MCP Transports

### 1. `stdio` NDJSON Proxy (`intentguard wrap`)

Implemented in `src/intentguard/proxy/mcp_stdio.py`:

- Spawns the wrapped MCP server command with piped `stdin` and `stdout` (`stderr` passes through) and assigns a per-process UUID scope.
- Parses newline-delimited JSON-RPC 2.0 messages using `parse_constant=reject_json_constant`, strictly rejecting non-standard `NaN`/`Infinity` constants.
- Emits JSON-RPC `-32700` (`Parse error: expected one JSON-RPC message per line.`) for malformed client lines and `-32600` (`Invalid JSON-RPC 2.0 request.`) for non-compliant JSON-RPC 2.0 client payloads.
- Suppresses invalid, non-JSON-RPC, or unserializable upstream server output and logs diagnostics to `stderr` instead of forwarding malformed frames to the client.
- Derives a readable `--server-name` from the target command when not explicitly supplied.

### 2. Streamable HTTP Proxy (`intentguard proxy`)

Implemented in `src/intentguard/proxy/http_streamable.py` (`POST /mcp` and `DELETE /mcp`):

- Listens on `127.0.0.1:8766` by default (`--listen HOST:PORT`) and enforces loopback-only `Host` headers via the shared `is_allowed_host_header` middleware (`127.0.0.1` or `localhost`, optional valid port; returns HTTP `403` otherwise).
- Validates the `--target` upstream URL as HTTP(S) without embedded credentials or fragments; HTTPS upstream connections keep TLS certificate verification enabled (`verify=True`).
- Supports repeatable `--allowed-upstream HOST` patterns (including globs such as `*.example.com`) to restrict which upstream hostnames the proxy may connect to.
- Strips hop-by-hop request headers (`connection`, `content-length`, `host`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `te`, `trailer`, `transfer-encoding`, `upgrade`) and forwards only allowlisted response headers (`cache-control`, `content-type`, `mcp-protocol-version`, `mcp-session-id`, `x-accel-buffering`).
- Inspects both `application/json` responses and `text/event-stream` SSE response streams from `POST /mcp`, returning JSON-RPC `-32002` (HTTP `502`) on upstream unavailability/interruption and `-32603` (HTTP `502`) on malformed upstream JSON-RPC payloads.
- Handles `DELETE /mcp` by forwarding session teardown upstream and evicting the matching local HTTP session entry (while preserving any taint state—see [Bounded Session Lifecycle](#bounded-http-and-sse-session-lifecycle)).
- When running without `--dashboard` or `--dashboard-connect`, `ASK_USER` decisions fail closed via `_DenyWithoutDashboard`.

### 3. Legacy HTTP+SSE Proxy (`intentguard proxy`)

Implemented in `src/intentguard/proxy/http_streamable.py` (`GET /sse` and `POST /messages`):

- Automatically derives the upstream SSE endpoint from `--target` (converting trailing `/mcp` to `/sse` if needed) when clients connect to `GET /sse`.
- Validates every upstream `event: endpoint` frame via `_rewrite_legacy_endpoint`:
  - Resolves relative endpoints against the SSE URL, forbids embedded credentials or fragments, and verifies **strict origin equality** (`scheme`, `hostname`, `port`) against `--target`.
  - Rejects ambiguous duplicate `sessionId` query parameters and rewrites the endpoint to a local `/messages?sessionId=...` path.
  - Records a `DENY` audit entry (`legacy-sse-endpoint`) and returns HTTP `403` (or `-32003` SSE error event mid-stream) if origin validation fails.
- Inspects all upstream `message` (and unnamed data) SSE frames through `Interceptor.handle_server_message()`.
- Routes client `POST /messages?sessionId=...` requests to the verified upstream endpoint through the session's `Interceptor` (returning `-32004` / HTTP `404` for unknown sessions).

## Extended MCP Method Coverage

Beyond `tools/call` and `resources/read`, `Interceptor` inspects parameters and responses across the broader MCP surface:

| Direction | MCP Method / Category | Inspection Behavior |
|---|---|---|
| Client → Server | `tools/call` | Full `PolicyEngine` evaluation (`no_access_paths`, `protected_paths`, workspace escape, `shell_guard`, `tool_guard`, `allowed_domains`, `tool_annotations`, taint, `canaries`), TOFU schema drift review, and HITL approval. |
| Client → Server | `resources/read` | `file://` URIs undergo path canonicalization, `no_access_paths`, provenance/untrusted tainting, and sensitive-file checks. `http://`/`https://` URIs reject embedded credentials and enforce taint + `allowed_domains` + HITL approval. Other URI schemes fail closed (`DENY`). |
| Client → Server | `tools/list` | Scans `params` for canaries (`DENY` on match); tracks `request_id` in `pending_tool_lists` so the matching server response populates `tool_pinning`. |
| Client → Server | `prompts/get`, `completion/complete`, `resources/subscribe`, `resources/unsubscribe` | Synchronizes shared taint and scans `params` for outbound canaries. `resources/subscribe` on `file://` URIs also enforces `no_access_paths`. |
| Client → Server | `notifications/*` (and any other method with `params`) | Scans `params` for outbound canaries; matching notifications or requests without a JSON-RPC `id` are dropped silently while escalating the session to `SECRET_TAINT` and recording a `DENY` audit event. |
| Server → Client | `sampling/createMessage`, `elicitation/create`, `roots/list` | Server-initiated requests are tracked in an isolated `server_pending` map (separate from client-initiated `pending`) to prevent JSON-RPC request ID collisions. When the client replies with `result` or `error`, `Interceptor` scans both payload and `id` for outbound canaries. |

## Fail-Closed JSON-RPC 2.0 Batch Rejection (`-32600`)

Aligned with MCP 2025-06, IntentGuard does **not** permit JSON-RPC 2.0 batch (array) requests, preventing policy or taint bypasses via mixed arrays:

- **Client → Proxy (`stdio`, `POST /mcp`, `POST /messages`):** Any JSON array payload is deterministically rejected with JSON-RPC error `-32600` and message `"JSON-RPC batch requests are not supported by IntentGuard."`.
- **Upstream → Proxy:** Batch responses from upstream servers are also blocked fail-closed:
  - HTTP/SSE (`POST /mcp`, `POST /messages`): returns HTTP `502` with JSON-RPC error `-32603` (`"JSON-RPC batch responses are not supported by IntentGuard."`).
  - `stdio`: suppresses the batch message and writes a diagnostic warning to `stderr`.

## Synthetic Upstream Error (`-32001`)

When an MCP server issues a server-initiated request (`sampling/createMessage`, `elicitation/create`, or `roots/list`) and the client's response is blocked because it contains an outbound canary:

1. Dropping the response silently would leave the upstream MCP server hanging until its request timeout expires.
2. Instead, `Interceptor.handle_client_message()` stages a synthetic JSON-RPC `-32001` error response (`"Client response to '<method>' was blocked because it contains sensitive data."`) carrying the original `response_id` (provided `response_id` itself does not contain a canary).
3. Both `mcp_stdio` and `http_streamable` (`POST /mcp` and `POST /messages`) retrieve it via `Interceptor.pop_synthetic_upstream_error()` and forward it upstream instead of the sensitive client payload—unblocking the server with zero data leakage.

Standard policy or user denials returned to the MCP client also use JSON-RPC error code `-32001`.

## Bounded HTTP and SSE Session Lifecycle

`create_http_proxy_app()` bounds in-memory session state with two configurable parameters:

- `session_ttl_seconds: float = 3600.0` (must be positive and finite)
- `max_sessions: int = 256` (must be a positive integer)

How eviction and cleanup work:

- **Monotonic LRU + TTL tracking:** Every Streamable HTTP session (`sessions`) and Legacy SSE session (`legacy_interceptors`) updates a monotonic `(timestamp, sequence)` stamp (`last_seen`) on access and on incoming SSE frames.
- **Idle expiration & overflow eviction:** Before creating or accessing sessions, expired entries exceeding `session_ttl_seconds` are purged, and if `len(sessions) + len(legacy_interceptors) > max_sessions`, the least-recently-used session (excluding the currently active session) is evicted.
- **Taint preservation on eviction:** When an HTTP session is evicted from `sessions`, `evict_http_session()` transfers any `UNTRUSTED_INPUT` or `SECRET_TAINT` state from `evicted.scope` onto `session_id` in `engine.state`. Reusing an evicted `mcp-session-id` header later cannot downgrade or reset taint.
- **Per-stream SSE cleanup:** When a Legacy SSE connection drops, is cancelled, or fails mid-stream, its `finally` block cleans up only the `legacy_message_endpoints`, `legacy_interceptors`, and `legacy_last_seen` entries owned by that stream (`owned_sessions`), leaving unrelated active sessions untouched.
