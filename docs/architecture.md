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

Implemented in `src/intentguard/proxy/http_streamable.py` (`POST /mcp`, `GET /mcp`, and `DELETE /mcp`):

- Listens strictly on loopback (`127.0.0.1:8766` by default; non-loopback addresses in `--listen HOST:PORT` fail closed unless `--allow-non-loopback` is passed) and enforces loopback-only `Host` and `Origin` headers via middleware (`is_allowed_host_header` + `_is_allowed_proxy_origin`: `http://127.0.0.1` or `http://localhost`, optional valid port; rejects foreign or `"null"` origins with HTTP `403`, and rejects wildcard `*` session IDs with `400`).
- Isolates per-session `CanaryStore` instances via `PolicyEngine.fork_for_session()`, strips hop-by-hop and unallowlisted custom headers (scanning forwarded headers for canaries), and inspects `GET /mcp` SSE streams with first-frame validation (`502` on oversized frames) and `DELETE /mcp` payloads (evicting local sessions only on upstream `2xx`/`404`).
- Enforces `Content-Type: application/json` on `POST /mcp` (returning HTTP `415` / JSON-RPC `-32600` otherwise) to block CORS simple-request CSRF attempts.
- Validates the `--target` upstream URL as HTTP(S) without embedded credentials, fragments, ASCII control characters, backslashes, or trailing-dot IP literals (`127.0.0.1.`), keeps TLS certificate verification enabled (`verify=True`), disables implicit proxy environment variables (`trust_env=False` on `httpx.AsyncClient` so `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` cannot divert traffic), and rejects upstream `3xx` redirects fail-closed (`502` / `-32002`).
- Supports repeatable `--allowed-upstream HOST` patterns (including globs such as `*.example.com` and normalized bracketed/unbracketed IPv6 literals such as `[::1]` / `::1`) to restrict which upstream hostnames the proxy may connect to.
- Parses all client and upstream JSON payloads with `parse_json_strict()` (`DEFAULT_MAX_JSON_DEPTH = 128`, non-recursive depth check, strict `NaN`/`Infinity` and duplicate JSON object key rejection `-32700`/`502`), forwards canonically re-encoded `encode_message(forward)` JSON instead of raw request bytes, and enforces bounded streaming `max_body_bytes` caps (`10 MiB` default: HTTP `413` on oversized client requests, HTTP `502` / `-32603` on oversized upstream responses or SSE frames).
- Strips hop-by-hop request headers (`connection`, `content-length`, `host`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `te`, `trailer`, `transfer-encoding`, `upgrade`) and forwards only allowlisted response headers (`cache-control`, `content-type`, `mcp-protocol-version`, `mcp-session-id`, `x-accel-buffering`).
- Inspects both `application/json` responses and `text/event-stream` SSE response streams from `POST /mcp`, returning JSON-RPC `-32002` (HTTP `502`) on upstream unavailability/interruption/redirects and `-32603` (HTTP `502`) on malformed or oversized upstream JSON-RPC payloads.
- Handles `DELETE /mcp` by forwarding session teardown upstream and evicting the matching local HTTP session entry (while preserving any taint state—see [Bounded Session Lifecycle](#bounded-http-and-sse-session-lifecycle)).
- When running without `--dashboard` or `--dashboard-connect`, `ASK_USER` decisions fail closed via `_DenyWithoutDashboard`.

### 3. Legacy HTTP+SSE Proxy (`intentguard proxy`)

Implemented in `src/intentguard/proxy/http_streamable.py` (`GET /sse` and `POST /messages`):

- Automatically derives the upstream SSE endpoint from `--target` (converting trailing `/mcp` to `/sse` if needed) when clients connect to `GET /sse`, enforcing `trust_env=False` and fail-closed `3xx` redirect rejection (`502`).
- Validates every upstream `event: endpoint` frame via `_rewrite_legacy_endpoint()`:
  - Rejects `//` / `///` protocol-relative spoofing, `..` / `%2e%2e` path-traversal segments, backslashes, raw and percent-encoded control chars (`%0d`/`%0a`/`%00`/`%5c`), embedded credentials, fragments, whitespace/control `sessionId` values, and ambiguous duplicate `sessionId` parameters.
  - Resolves relative endpoints against the SSE URL, verifies **strict origin equality** (`scheme`, `hostname`, `port`) against `--target`, and canonically re-encodes the local `/messages?sessionId=...` query string.
  - Records a `DENY` audit entry (`legacy-sse-endpoint`) and returns HTTP `403` (or `-32003` SSE error event mid-stream) if validation fails; `_format_sse_event()` also rejects CR/LF frame injection in metadata, event names, and endpoint frames.
- Inspects all upstream `message` (and unnamed data) SSE frames through `parse_json_strict()` and `Interceptor.handle_server_message()`, bounded by `max_body_bytes`.
- Enforces `application/json` `Content-Type` (`415`), `parse_json_strict()`, canonical `encode_message(forward)` re-encoding, and `10 MiB` body limits on `POST /messages?sessionId=...` before routing to the verified upstream endpoint (returning `-32004` / HTTP `404` for unknown sessions).

## Extended MCP Method Coverage

Beyond `tools/call` and `resources/read`, `Interceptor` inspects parameters and responses across the broader MCP surface:

| Direction | MCP Method / Category | Inspection Behavior |
|---|---|---|
| Client → Server | `tools/call` | Full `PolicyEngine` evaluation (`no_access_paths`, `protected_paths`, workspace escape, `shell_guard`, `tool_guard`, `allowed_domains`, `tool_annotations`, taint, `canaries`), TOFU schema drift review, and HITL approval. |
| Client → Server | `resources/read` | `file://` URIs undergo path canonicalization, `no_access_paths`, provenance/untrusted tainting, and sensitive-file checks. `http://`/`https://` URIs reject embedded credentials and enforce taint + `allowed_domains` + HITL approval. Other URI schemes fail closed (`DENY`). |
| Client → Server | `tools/list` | Scans `params` for canaries (`DENY` on match); tracks `request_id` in `pending_tool_lists` so the matching server response populates `tool_pinning`. |
| Client → Server | `prompts/get`, `completion/complete`, `resources/subscribe`, `resources/unsubscribe` | Synchronizes shared taint and scans `params` for outbound canaries. `resources/subscribe` on `file://` URIs also enforces `no_access_paths`. |
| Client → Server | `notifications/*` (and any other method with `params`) | Scans `params` for outbound canaries; matching notifications or requests without a JSON-RPC `id` are dropped silently while escalating the session to `SECRET_TAINT` and recording a `DENY` audit event. |
| Server → Client | `sampling/createMessage`, `elicitation/create`, `roots/list`, `notifications/*` | Server-initiated requests are tracked in an isolated `server_pending` map. `sampling/createMessage` is blocked fail-closed under `UNTRUSTED_INPUT` / `SECRET_TAINT` or `includeContext: "allServers"`; `notifications/*` run `secret_scanner` + canary checks and `notifications/tools/list_changed` invalidates cached `_tool_annotations`; client responses (e.g. `elicitation/create`) run outbound canary and `secret_scanner` checks. |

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

`create_http_proxy_app()` bounds in-memory session state and payload buffering with three configurable parameters:

- `session_ttl_seconds: float = 3600.0` (must be positive and finite)
- `max_sessions: int = 256` (must be a positive integer)
- `max_body_bytes: int = 10 * 1024 * 1024` (`DEFAULT_MAX_HTTP_BODY_BYTES`, 10 MiB positive integer)

How eviction and cleanup work:

- **Monotonic LRU + TTL tracking:** Every Streamable HTTP session (`sessions`) and Legacy SSE session (`legacy_interceptors`) updates a monotonic `(timestamp, sequence)` stamp (`last_seen`) on access and on incoming SSE frames.
- **Idle expiration & overflow eviction:** Before creating or accessing sessions, expired entries exceeding `session_ttl_seconds` are purged, and if `len(sessions) + len(legacy_interceptors) > max_sessions`, the least-recently-used session (excluding the currently active session) is evicted.
- **Bidirectional taint preservation & in-flight mirroring:** When a Streamable HTTP or Legacy SSE session is evicted (via LRU overflow, TTL expiration, or disconnect) or re-assigned, `evict_http_session()` and `evict_legacy_session()` synchronize `UNTRUSTED_INPUT` / `SECRET_TAINT` onto canonical `session_id` / `legacy-sse:<session_id>` scopes, `touch_http_session()` / `touch_legacy_session()` restore any previously evicted taint, and taint is mirrored immediately across `await` boundaries (`handle_client_message()`, `handle_server_message()`, and `_stream_sse()`). Reconnecting or reusing an evicted session ID under concurrent load cannot downgrade or reset `SECRET_TAINT`.
- **Taint preservation on eviction:** See above.
- **Per-stream SSE cleanup:** When a Legacy SSE connection drops, is cancelled, or fails mid-stream, its `finally` block calls `evict_legacy_session()` only for the sessions owned by that stream (`owned_sessions`), preserving taint while leaving unrelated active sessions untouched.

## OS-Level Process Sandboxing (`--sandbox`)

Implemented in `src/intentguard/sandbox.py` and `src/intentguard/sandbox_windows.py` and wired into `intentguard wrap` and `intentguard install` (`intentguard proxy` wraps remote HTTP/SSE endpoints and does not spawn a sandboxed child):

- **Defense-in-depth boundary:** IntentGuard itself remains **outside** the sandbox (preserving write access to `.intentguard/audit.sqlite3`, policies, `dashboard.token`, `canary.salt`, and loopback Web HITL), while the wrapped child `stdio` MCP server runs inside an OS sandbox with reduced filesystem/namespace/network privileges.
- **Modes (`off` / `auto` / `strict`):** Defaults to `--sandbox off` for backward compatibility. Under `--sandbox strict`, launching fails closed before spawning the child (`SandboxError`) if the host OS or sandbox backend is unusable; under `--sandbox auto`, IntentGuard logs a clear warning to `stderr` (`SANDBOX_FALLBACK`) and launches unsandboxed when no native backend is available.
- **Linux (`bubblewrap` / `bwrap`):**
  - Isolates PID and IPC namespaces (`--unshare-pid`, `--unshare-ipc`, `--die-with-parent`, `--new-session`), optionally adds `--unshare-net` (blocking IPv4/IPv6 and abstract Unix domain sockets) under `--sandbox-no-network`, mounts isolated `/proc`, `/dev`, fresh `--tmpfs /tmp` with an isolated `/tmp/intentguard-home`, strips `INTENTGUARD_*` and `XDG_RUNTIME_DIR` environment variables, and binds system libraries + narrow interpreter/virtualenv prefixes read-only.
  - Binds the canonical workspace read-write (`--bind` + `--chdir`), fails closed (`SandboxError`) if `<workspace>/.intentguard` is a symlink or file, overlays `<workspace>/.intentguard` with a private `--tmpfs`, and binds `/dev/null` over any in-workspace active `--policy`, audit DB, JSONL sink, or `policies/*.yaml` matching `no_access_paths` so the child cannot read or tamper with IntentGuard files at the OS level.
  - Never exposes `$HOME` wholesale (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.intentguard`, `$XDG_RUNTIME_DIR/intentguard` are inaccessible).
- **macOS (`sandbox-exec` Seatbelt):**
  - Generates a private `0600` `(version 1) (deny default)` Seatbelt `.sb` profile paired with a private `0700` per-child `HOME`/`TMPDIR` directory (both auto-cleaned on exit, spawn failure, or interrupt), strips `INTENTGUARD_*` and `XDG_RUNTIME_DIR`, avoids wholesale `/private/tmp` or `/private/var/folders` grants, grants system library reads + workspace read/write + optional `(deny network*)`, and appends high-precedence trailing `(deny file-read* file-write* ...)` rules (including `/private/var`, `/private/tmp`, and `/private/etc` aliases) for user credential dirs, `.intentguard`, active policy/DB/JSONL files, `policies/*.yaml`, `dashboard.token`, and `canary.salt`.
  - Rejects quotes, backslashes, NUL bytes, and control characters in all interpolated paths (`_validate_sbpl_path()`) to prevent SBPL injection.
- **Windows (`AppContainer` + Job Object):**
  - Launches the child MCP server via `src/intentguard/sandbox_windows.py` (`CreateAppContainerProfile` without admin privileges + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) inside a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), so the child exits with IntentGuard and cannot access host `$USERPROFILE` credential directories outside granted paths.
  - Redirects `USERPROFILE`/`TEMP`/`TMP` to a dedicated per-child temporary directory, strips `INTENTGUARD_*` and `XDG_RUNTIME_DIR`, grants AppContainer read-write access to the workspace (plus validated `--sandbox-rw`) and read-execute access to narrow runtime/venv prefixes (`--sandbox-ro`), and applies `_PROTECTED_DACL_SECURITY_INFORMATION` on `deny_paths` (`.intentguard`, audit DB, active policy/JSONL files) to break inheritance and strip AppContainer / `ALL APPLICATION PACKAGES` `ALLOW` ACEs while restoring original DACL protection and explicit ACEs on exit.
  - Under `--sandbox-no-network`, sets `CapabilityCount = 0` (`Capabilities = None`), blocking loopback (`127.0.0.1`) and outbound TCP connections via Windows Filtering Platform (`MpsSvc` / `BFE`).
- **Extra binds (`--sandbox-ro` / `--sandbox-rw`) & Unsupported Hosts:** Repeatable `--sandbox-ro PATH` and `--sandbox-rw PATH` flags pass `validate_extra_bind_path()`, which rejects filesystem roots, `$HOME`/`$USERPROFILE`, credential dirs, `dashboard.token`/`canary.salt`, active policy/audit paths, and `no_access_paths` matches. On unsupported operating systems, `--sandbox strict` fails closed (`SandboxError`) while `--sandbox auto` logs a warning (`SANDBOX_FALLBACK`) and launches unsandboxed.
