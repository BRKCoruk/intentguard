# Operations, Web HITL Dashboard & SIEM

[Back to README](../README.md) · [Architecture](architecture.md) · [Threat Model & Guards](threat-model-and-guards.md) · [Policy Reference](policy-reference.md)

## Loopback Web HITL Dashboard Security

Implemented in `src/intentguard/hitl/dashboard.py` with the UI template packaged in `src/intentguard/hitl/static/dashboard.html`:

- **Loopback-only binding:** `DashboardServer` binds exclusively to `127.0.0.1` (default port `8765`), using `SO_EXCLUSIVEADDRUSE` on Windows, `SO_REUSEADDR` on POSIX, and `set_inheritable(False)` on the listening socket.
- **`Host` header validation:** Shared `is_allowed_host_header` middleware (also used by the HTTP/SSE proxy) accepts only `127.0.0.1` or `localhost` (with optional valid port) and rejects any other `Host` header with HTTP `403` (`{"detail": "Forbidden"}`).
- **`Origin` validation:** `_is_allowed_origin` is enforced on all `POST` requests (when an `Origin` header is present) and `/ws` WebSocket connections, requiring `http://`, a loopback host, matching port, and no credentials, query, or fragment. Likewise, the HTTP/SSE proxy (`intentguard proxy`) enforces loopback-only `Origin` validation (`403`) alongside `Host` checks and strict `application/json` `Content-Type` enforcement (`415`) on `POST /mcp` and `POST /messages`.
- **Token isolation, permissions, and lifecycle (`dashboard.token`):**
  - Stored outside the workspace in a user-private runtime directory:
    - **Linux/macOS:** `$XDG_RUNTIME_DIR/intentguard/<workspace-hash>/dashboard.token` (or `~/.intentguard/run/<workspace-hash>/dashboard.token` when `XDG_RUNTIME_DIR` is unset), directory mode `0700`, file mode `0600`.
    - **Windows:** `%USERPROFILE%\.intentguard\run\<workspace-hash>\dashboard.token`.
  - Written atomically using a temporary file (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`) and `os.replace`.
  - Regenerated on every `DashboardServer.start()` via `hub.rotate_token()`.
  - On `DashboardServer.stop()`, the server deletes `dashboard.token` **only if** the file on disk still matches its own token (`hmac.compare_digest`).
- **Full endpoint authentication:**
  - `GET /` requires the token via `?token=`, `X-CSRF-Token`, `Authorization: Bearer`, or `X-IntentGuard-Token`.
  - All `GET`/`POST /api/*` routes (`/api/state`, `/api/events`, `/api/audit`, `/api/audit/export`, `/api/approvals`, `/api/approvals/{id}/wait`, `/api/approvals/{id}/decision`) require `Authorization: Bearer` or `X-IntentGuard-Token` (never query parameters).
  - `/ws` WebSocket upgrades validate `Host`, `Origin`, and token (header or `?token=`).
  - All token checks use constant-time `hmac.compare_digest`. Responses set `Cache-Control: no-store` and `Referrer-Policy: no-referrer`; OpenAPI/ReDoc/Swagger endpoints are disabled.
- **Content-bound approvals (`request_hash`):**
  - Every HITL approval request is bound to `approval_request_digest(session_id, tool_name, arguments)` (canonical SHA-256).
  - Both `POST /api/approvals/{id}/decision` and `GET /api/approvals/{id}/wait` require a matching 64-character `request_hash`, ensuring an approval ID cannot be replayed or redirected to a different call or mutated arguments.
- **Decision support & UI notes:**
  - Displays risk (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) and transport (`STDIO` / `HTTP` / `SSE`) badges, a three-part decision summary, highlighted parameters, and the last 5 session events.
  - High-risk approvals require a two-step confirmation; legacy `approve` values safely map to `Approve Once`; `Approve & Declassify` is locked in both UI and backend under `SECRET_TAINT`.
  - The Audit History tab filters by decision (including `SECRET_DETECTED`) and server name, and exports JSON/CSV via authenticated `Blob` downloads (`X-IntentGuard-Token` header; tokens are never placed in URL query strings).
  - Defaults to English (`<html lang="en">` and English `build_decision_brief()` summaries) with an `EN`/`TR` toggle in the top bar persisted in `localStorage` (`intentguard.dashboard.lang`); `/api/approvals` includes `decision_brief_i18n` for live switching.
- **Opt-in desktop HITL notifications (`--notify` / `INTENTGUARD_NOTIFY=1`):**
  - Implemented in `src/intentguard/hitl/notifier.py` and wired into `intentguard dashboard`, `wrap`, and `proxy`.
  - Dispatches non-blocking background notifications (`notify-send` on Linux, `osascript` on macOS, PowerShell Toast/NotifyIcon fallback on Windows) whenever `DashboardHub` queues a new `ASK_USER` approval, summarizing only the server name, tool name, and risk badge without exposing `dashboard.token`, CSRF tokens, or raw tool arguments.

## Multi-Process Dashboard Sharing (`--dashboard` vs `--dashboard-connect`)

Multiple `intentguard wrap` and `intentguard proxy` processes can share a single local dashboard without port or token conflicts:

- **`--dashboard [PORT]` (default `8765`):** Attempts to start a `DashboardServer` on `127.0.0.1:PORT`. If the port is already bound (`EADDRINUSE` / `10048`), `acquire_dashboard()` verifies the running service and attaches as a client instead.
- **`--dashboard-connect [PORT]` (default `8765`):** Strictly attaches to an already running verified IntentGuard dashboard (fails closed if none is listening). Mutually exclusive with `--dashboard`.
- **Unauthenticated probe safety (`_fetch_dashboard_token`):**
  1. Disables HTTP redirects and system proxies (`_LOOPBACK_OPENER`).
  2. Sends an unauthenticated `GET http://127.0.0.1:<port>/api/state` first and verifies the response is HTTP `403` with `{"detail": "Forbidden"}`—preventing local token leakage to an unrelated service listening on that port.
  3. Only after verification does it read `dashboard.token`, authenticate (`200`), and attach `DashboardApprovalClient` + `POST /api/events`.
  4. Secondary client processes never overwrite or delete the shared `dashboard.token` file on exit.

```console
intentguard wrap --server-name filesystem --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --server-name github --dashboard-connect 8765 -- npx -y @modelcontextprotocol/server-github
```

## Client Config Automation (`install` / `uninstall`)

`intentguard install` and `intentguard uninstall` (`src/intentguard/config_installer.py`) automate wrapping MCP client JSON configurations supporting both Claude Desktop/Cursor (`mcpServers`) and VS Code (`servers`):

- Creates a `<config>.bak` backup before making the first modification (`uninstall` restores original commands and remote URLs from `.bak`).
- Wraps local `command` entries with `intentguard wrap --server-name <name> [--dashboard PORT] [--policy PATH] [--db PATH] [--sandbox MODE ...] -- <command> <args...>`.
- Rewrites remote `/mcp` and `/sse` HTTP(S) `url` entries to unique `http://127.0.0.1:<port>/mcp` or `/sse` addresses starting at `--proxy-port` (default `8766`), automatically skipping ports already in use or assigned to `--dashboard`.
- Prints ready-to-run `intentguard proxy` commands (pre-populated with `--allowed-upstream <host>` and `--dashboard <PORT>` if specified) for every remote server.

```console
intentguard install --config path/to/mcp.json --policy policies/default_policy.yaml --dashboard 8765 --proxy-port 8766
intentguard install --config path/to/mcp.json --profile strict --sandbox strict --sandbox-no-network
intentguard uninstall --config path/to/mcp.json
```

All `install` flags: `--config PATH` (required), `--policy PATH` or `--profile {default,strict}` (mutually exclusive), `--db PATH`, `--workspace PATH`, `--intentguard-bin BIN` (default `intentguard`), `--proxy-port PORT` (default `8766`), `--dashboard [PORT]`, `--sandbox {off,auto,strict}`, `--sandbox-no-network`, `--sandbox-ro PATH` (repeatable), `--sandbox-rw PATH` (repeatable). When `--sandbox` is active (`auto` or `strict`), startup emits `SANDBOX_ACTIVE` or `SANDBOX_FALLBACK` to the audit log / SIEM sink and advertises the active backend (`bwrap`, `seatbelt`, `appcontainer`, or `off`) in the dashboard `session` event.

## Human-Only Session Taint Reset (`session reset` & Dashboard)

While `SECRET_TAINT` can **never** be declassified via `Approve & Declassify` during tool execution, long-running multi-server developer workspaces sometimes need an explicit human recovery step once secrets have been rotated or cleared from context without waiting 30 minutes (`cross_server_taint.ttl_seconds`) or deleting the audit database.

- **Strict non-bypass guarantee:**
  - `Approve & Declassify` remains strictly disabled and rejected (`403` / `PermissionError`) for any `SECRET_TAINT` approval.
  - No MCP `tools/call` or JSON-RPC message can ever invoke or trigger a session reset.
- **CLI recovery (`intentguard session reset`):**
  ```console
  intentguard session reset --db .intentguard/audit.sqlite3 --all --confirm
  intentguard session reset --db .intentguard/audit.sqlite3 --session-id <SESSION_ID> --confirm --audit-jsonl .intentguard/siem.jsonl --reason "Workspace secrets cleared"
  ```
  Requires `--confirm` (exits with status `2` otherwise), clears `shared_taint` back to `CLEAN` and purges `shared_canaries`, records an immutable `SESSION_RESET` row in `audit_logs`, `session_resets`, `tool_activity`, and `--audit-jsonl` (keeping the SHA-256 hash chain valid under `intentguard audit verify`), and signals running `wrap`/`proxy` interceptors to reset their local session state and canary stores on their next request.
- **Web HITL Dashboard recovery (`POST /api/session/reset`):**
  The **Active Sessions** panel exposes a two-step confirmed **Reset Taint Session** button backed by `POST /api/session/reset` (`confirm: true`), enforced by `Host`, `Origin`, and `X-IntentGuard-Token` / `Authorization: Bearer` authentication (`hmac.compare_digest`). Resets are audited identically as `SESSION_RESET` events.

## SQLite WAL Concurrency

File-backed `AuditDB` connections automatically configure:
- `PRAGMA journal_mode = WAL`
- `PRAGMA synchronous = NORMAL`
- `PRAGMA busy_timeout = 5000`

This allows concurrent `intentguard wrap`, `intentguard proxy`, `intentguard dashboard`, and `intentguard session reset` processes sharing `.intentguard/audit.sqlite3` to append hash-chained audit rows and sync cross-server taint safely without `database is locked` errors or excessive per-commit `fsync` overhead.

## Hash-Chained Audit Verification (`audit` & `audit verify`)

Audit decisions are recorded in SQLite (default: `<workspace>/.intentguard/audit.sqlite3`, overridable via `--workspace PATH` or `--db PATH`) with a keyed cryptographic HMAC-SHA256 hash chain (`chain_mode = 'hmac-sha256'` using a `0o600` user-private `audit.hmac.key` for new file-backed DBs, and backward-compatible `sha256` verification for legacy rows; `prev_hash` starting from `"GENESIS"`, chained to `event_hash` per row). Read-only CLI inspection (`intentguard audit`, `audit verify`, `audit export`) and dashboard GET polling open the database with `read_only=True`:

```console
intentguard --version
intentguard audit --db .intentguard/audit.sqlite3 --limit 50
intentguard audit verify --db .intentguard/audit.sqlite3
```

`audit verify` walks the chain, reports the count of verified hash-chained rows and any pre-chain legacy rows, and exits `0` if intact or `1` (identifying `broken_at_id`) if tampering is detected.

## Redacted Audit Export (`audit export` & `/api/audit/export`)

Export filtered audit logs as redacted JSON or RFC 4180 CSV via CLI or Dashboard API:

```console
intentguard audit export --db .intentguard/audit.sqlite3 --format json --decision DENY --limit 100
intentguard audit export --db .intentguard/audit.sqlite3 --format csv --server-name fetch --since 2026-11-30T00:00:00Z --until 2026-12-01T00:00:00Z --output audit.csv
```

- **CLI flags:** `--db PATH`, `--format {json,csv}` (required), `--output PATH` (defaults to stdout), `--limit N`, `--decision VALUE`, `--server-name NAME`, `--since ISO8601_UTC`, `--until ISO8601_UTC`.
- **Dashboard endpoint:** `GET /api/audit/export?format=json|csv&decision=...&server_name=...&since=...&until=...&limit=1000` (`limit` `1..10000`; sets `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`).
- **Exported columns:** `id`, `timestamp`, `session_id`, `server_name`, `transport`, `tool_name`, `decision`, `reason`, `session_state_before`, `session_state_after`, `prev_hash`, `event_hash`.
- **Security guarantees:**
  - Every field passes through `src/intentguard/redaction.py` (`redact_sensitive_data()` — scrubbing `Bearer`/`Basic` auth tokens, inline credentials, `postgres://`/`redis://` credentialed URIs, expanded sensitive key names, and URL query/fragments).
  - CSV uses RFC 4180 formatting (`\r\n` line endings, `QUOTE_MINIMAL`) and formula-injection sanitization: any cell beginning (even after leading whitespace) with `=`, `+`, `-`, `@`, `|`, `\t`, or `\r` is prefixed with `'`.
  - Writing `--output` uses atomic temp-file replacement with `0600` permissions and `O_NOFOLLOW` symlink refusal.

## Structured SIEM JSONL Sink (`--audit-jsonl`)

Pass `--audit-jsonl PATH` to `intentguard wrap`, `intentguard proxy`, or `intentguard dashboard` to append one redacted JSON object per line immediately after each recorded policy decision:

```console
intentguard wrap --audit-jsonl .intentguard/siem.jsonl -- npx -y @modelcontextprotocol/server-filesystem .
intentguard proxy --target https://mcp.example.com/mcp --audit-jsonl /var/log/intentguard/siem.jsonl
intentguard dashboard --port 8765 --audit-jsonl .intentguard/siem.jsonl
```

- **Schema:** `timestamp`, `session_id`, `server_name`, `transport`, `tool_name`, `decision`, `reason`, `session_state_before`, `session_state_after`, `event_hash` (redacted via `redact_sensitive_data()`).
- **Hardening:** Opened with `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW`, verified with `stat.S_ISREG` (refusing symlinks and non-regular files), enforced at `0600` permissions on POSIX, and dynamically added to `no_access_paths` and `protected_paths` so MCP tools cannot read or alter the sink file.

## Optional OpenTelemetry Observability (`--otel`)

IntentGuard supports optional OpenTelemetry OTLP/HTTP tracing and metrics via the `[otel]` extra, with zero mandatory runtime dependencies and zero hot-path overhead when disabled (`NoOpTelemetryRecorder`).

### Installation & CLI Configuration

```console
pip install "intentguard-mcp[otel]"

# Export spans and metrics to a local or remote OTLP/HTTP collector
intentguard wrap --otel --otel-endpoint http://127.0.0.1:4318 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard proxy --target https://mcp.example.com/mcp --otel --otel-endpoint http://127.0.0.1:4318
intentguard dashboard --port 8765 --otel
```

- **CLI flags (on `wrap`, `proxy`, `dashboard`):**
  - `--otel`: enables OTLP/HTTP tracing and metrics (`OTelTelemetryRecorder`, lazy-imported only when enabled). Fails fast with an actionable `pip install "intentguard-mcp[otel]"` error if the optional packages are missing.
  - `--otel-endpoint URL`: optional OTLP/HTTP base URL (e.g. `http://127.0.0.1:4318`, automatically deriving `/v1/traces` and `/v1/metrics`). Validated against control characters, backslashes, embedded credentials, queries, fragments, `..` traversal, and non-HTTP(S) schemes; requires `--otel`.
- **Standard environment variables:**
  - `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` / `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`) when `--otel-endpoint` is omitted.
  - `OTEL_SERVICE_NAME` (defaults to `intentguard`).

### Exported Span & Metrics Schema

- **Span:** `intentguard.intercept` (status `OK` on `ALLOW` / approved decisions, `ERROR` with fixed `intentguard.reason_code` on `DENY` or upstream failure):
  - `mcp.method`: JSON-RPC method (`tools/call`, `resources/read`, `tools/list`, `server/response`, etc.)
  - `mcp.tool`: tool name when applicable (omitted for non-tool methods)
  - `intentguard.server`: sanitized server identifier (query/fragment/credentials stripped)
  - `intentguard.transport`: `stdio`, `http`, or `sse`
  - `intentguard.decision`: `ALLOW`, `DENY`, `ALLOW_ONCE`, `DECLASSIFIED`, `APPROVE_REPIN`, `DENIED`, `TOOL_SCHEMA_DRIFT`, `TOOL_SCHEMA_DRIFT_DENIED`, `SECRET_DETECTED`, or `ERROR`
  - `intentguard.taint_state`: `CLEAN`, `UNTRUSTED_INPUT`, or `SECRET_TAINT`
  - `intentguard.sandbox`: active OS sandbox backend (`off`, `bwrap`, `seatbelt`, `appcontainer`)
  - `intentguard.reason_code`: bounded static reason classification (e.g., `POLICY_ALLOW`, `CANARY_DETECTED`, `NO_ACCESS_PATH`, `TAINTED_EXTERNAL_NETWORK`, `SHELL_GUARD_DENY`, `UPSTREAM_ERROR`)
  - `intentguard.schema_drift`: boolean indicating TOFU schema drift
- **Metrics:**
  - `intentguard.decisions.total` (Counter): labels `decision`, `transport`, `server`, `taint_state`
  - `intentguard.canary.blocks.total` (Counter): labels `transport`, `server`, `taint_state`
  - `intentguard.intercept.duration_ms` (Histogram, `ms`): labels `decision`, `transport`
  - `intentguard.session.resets.total` (Counter): labels `actor` (`dashboard`, `cli`, `interceptor`), `scope` (`all`, `session`)
  - `intentguard.hitl.decisions.total` (Counter): labels `decision`, `transport`, `source` (`dashboard`, `tty`, `interceptor`)

### Redaction & Resilience Guarantees

- **Strict secret redaction:** Span attributes are restricted to `ALLOWED_SPAN_ATTRIBUTES`. Raw secrets, raw tool arguments, file paths/contents, URL queries/fragments/credentials, free-form audit `reason` strings, and canary values are **never** emitted to span attributes, span events, or metric labels.
- **Fail-open telemetry, fail-closed security:** Exporter or collector errors are caught internally and can never crash the proxy or turn a `DENY`/`ASK_USER` verdict into `ALLOW`. Shutdown invokes short-timeout (`2000 ms`) `force_flush()` / `shutdown()` in `finally` blocks across `wrap`, `proxy`, and `dashboard` so unreachable collectors never hang exit.

## Environment Diagnostics (`intentguard doctor`)

Run a fast, strictly read-only health check across runtime, OS sandboxing, policy schema/hygiene, audit database integrity, optional `[otel]` readiness, and optional MCP client configuration coverage:

```console
intentguard doctor
intentguard doctor --profile strict --db .intentguard/audit.sqlite3 --config path/to/mcp.json --json
intentguard doctor --strict
```

- **CLI flags:**
  - `--policy PATH` or `--profile {default,strict}` (mutually exclusive): validates the selected policy with `PolicyConfig` (`extra="forbid"`) and surfaces policy hygiene warnings.
  - `--db PATH` (default `.intentguard/audit.sqlite3`): verifies POSIX permissions (`0600`), SQLite `WAL` mode, and the SHA-256 hash chain using SQLite URI `?mode=ro` (`PRAGMA query_only = ON`) without creating or mutating any database file.
  - `--config PATH`: inspects Claude Desktop/Cursor (`mcpServers`) or VS Code (`servers`) JSON configurations read-only and reports wrapped vs unwrapped server counts without printing `env` values, arguments, or URL credentials/queries.
  - `--json`: outputs structured JSON (`ok`, `strict`, `summary`, `checks`).
  - `--strict`: exits `1` on `WARN` as well as `FAIL` (default exits `1` only on `FAIL`).
- **Checks performed:**
  1. **Runtime & Version:** Python `>=3.11`, IntentGuard version, OS platform.
  2. **OS Sandbox Readiness:** Probes `bwrap` + user namespaces (Linux), `sandbox-exec` (macOS), or `AppContainer` profile creation + `MpsSvc` firewall status (Windows, warning when `MpsSvc` is stopped because `--sandbox-no-network` depends on it).
  3. **Policy Validation & Hygiene:** Strict Pydantic validation and `collect_policy_warnings()`.
  4. **Audit DB & Hash Chain:** Symlink rejection, POSIX permissions, `WAL` mode, and `AuditDB.verify_chain()` (`PASS` if not initialized yet).
  5. **OpenTelemetry (`[otel]`):** Checks `[otel]` package availability via `importlib.util.find_spec` and validates `OTEL_EXPORTER_OTLP_*` endpoints if set (redacting any userinfo/query/fragment in output).
  6. **MCP Client Config (with `--config`):** Reports wrapped vs unwrapped servers read-only.
- **Zero-leakage guarantee:** `intentguard doctor` never reads or prints `dashboard.token`, `canary.salt`, `OTEL_EXPORTER_OTLP_HEADERS`, API keys, or URL credentials/queries.
