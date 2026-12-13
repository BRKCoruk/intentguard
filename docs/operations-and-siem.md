# Operations, Web HITL Dashboard & Audit

[Back to README](../README.md) · [Architecture](architecture.md) · [Threat Model & Guards](threat-model-and-guards.md) · [Policy Reference](policy-reference.md)

## Loopback Web HITL Dashboard Security

Implemented in `src/intentguard/hitl/dashboard.py` with the UI template packaged in `src/intentguard/hitl/static/dashboard.html`:

- **Loopback-only binding:** `DashboardServer` binds exclusively to `127.0.0.1` (default port `8765`), using `SO_EXCLUSIVEADDRUSE` on Windows, `SO_REUSEADDR` on POSIX, and `set_inheritable(False)` on the listening socket.
- **`Host` header validation:** Shared `is_allowed_host_header` middleware (also used by the Streamable HTTP proxy) accepts only `127.0.0.1` or `localhost` (with optional valid port) and rejects any other `Host` header with HTTP `403` (`{"detail": "Forbidden"}`).
- **`Origin` validation:** `_is_allowed_origin` is enforced on all `POST` requests (when an `Origin` header is present) and `/ws` WebSocket connections, requiring `http://`, a loopback host, matching port, and no credentials, query, or fragment. Likewise, the Streamable HTTP proxy (`intentguard proxy`) enforces loopback-only `Origin` validation (`403`) alongside `Host` checks and strict `application/json` `Content-Type` enforcement (`415`) on `POST /mcp`.
- **Token isolation, permissions, and lifecycle (`dashboard.token`):**
  - Stored outside the workspace in a user-private runtime directory:
    - **Linux/macOS:** `$XDG_RUNTIME_DIR/intentguard/<workspace-hash>/dashboard.token` (or `~/.intentguard/run/<workspace-hash>/dashboard.token` when `XDG_RUNTIME_DIR` is unset), directory mode `0700`, file mode `0600`.
    - **Windows:** `%USERPROFILE%\.intentguard\run\<workspace-hash>\dashboard.token`.
  - Written atomically using a temporary file (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`) and `os.replace`.
  - Regenerated on every `DashboardServer.start()` via `hub.rotate_token()`.
  - On `DashboardServer.stop()`, the server deletes `dashboard.token` **only if** the file on disk still matches its own token (`hmac.compare_digest`).
- **Full endpoint authentication:**
  - `GET /` requires the token via `?token=`, `X-CSRF-Token`, `Authorization: Bearer`, or `X-IntentGuard-Token`.
  - All `GET`/`POST /api/*` routes (`/api/state`, `/api/events`, `/api/audit`, `/api/approvals`, `/api/approvals/{id}/wait`, `/api/approvals/{id}/decision`, `/api/session/reset`) require `Authorization: Bearer` or `X-IntentGuard-Token` (never query parameters).
  - `/ws` WebSocket upgrades validate `Host`, `Origin`, and token (header or `?token=`).
  - All token checks use constant-time `hmac.compare_digest`. Responses set `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and CSP headers; OpenAPI/ReDoc/Swagger endpoints are disabled.
- **Content-bound approvals (`request_hash`):**
  - Every HITL approval request is bound to `approval_request_digest(...)` (canonical SHA-256 covering session, server, taint state, reason, tool name, arguments, and candidate schema hash).
  - Both `POST /api/approvals/{id}/decision` and `GET /api/approvals/{id}/wait` require a matching 64-character `request_hash`, ensuring an approval ID cannot be replayed or redirected to a different call or mutated arguments.
- **Decision support & UI notes:**
  - Displays risk (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) and transport (`STDIO` / `HTTP`) badges, a three-part decision summary, highlighted parameters, and the last 5 session events.
  - High-risk approvals require a two-step confirmation; legacy `approve` values safely map to `Approve Once`; `Approve & Declassify` is locked in both UI and backend under `SECRET_TAINT`.
  - The Audit History tab filters by decision (including `SECRET_DETECTED`) and server name directly from `AuditDB`.
  - Defaults to English (`<html lang="en">` and English `build_decision_brief()` summaries) with an `EN`/`TR` toggle in the top bar persisted in `localStorage` (`intentguard.dashboard.lang`); `/api/approvals` includes `decision_brief_i18n` for live switching.

## Multi-Process Dashboard Sharing (`--dashboard` vs `--dashboard-connect`)

Multiple `intentguard wrap` and `intentguard proxy` processes can share a single local dashboard without port or token conflicts:

- **`--dashboard [PORT]` (default `8765`):** Attempts to start a `DashboardServer` on `127.0.0.1:PORT`. If the port is already bound (`EADDRINUSE` / `10048`), `acquire_dashboard()` verifies the running service and attaches as a client instead.
- **`--dashboard-connect [PORT]` (default `8765`):** Strictly attaches to an already running verified IntentGuard dashboard (fails closed if none is listening). Mutually exclusive with `--dashboard`.
- **Unauthenticated probe safety (`_fetch_dashboard_token`):**
  1. Disables HTTP redirects and system proxies (`_LOOPBACK_OPENER`).
  2. Sends an unauthenticated `GET http://127.0.0.1:<port>/api/state` first and verifies the response is HTTP `403` with `{"detail": "Forbidden"}`—preventing local token leakage to an unrelated service listening on that port.
  3. Only after verification does it read `dashboard.token` (and `dashboard.proxy.token` for restricted proxy clients), authenticate (`200`), and attach `DashboardApprovalClient` + `POST /api/events`.
  4. Secondary client processes never overwrite or delete the shared `dashboard.token` file on exit.

```console
intentguard wrap --server-name filesystem --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --server-name github --dashboard-connect 8765 -- npx -y @modelcontextprotocol/server-github
```

## Human-Only Session Taint Reset (`session reset` & Dashboard)

While `SECRET_TAINT` can **never** be declassified via `Approve & Declassify` during tool execution, long-running multi-server developer workspaces sometimes need an explicit human recovery step once secrets have been rotated or cleared from context without waiting 30 minutes (`cross_server_taint.ttl_seconds`) or deleting the audit database.

- **Strict non-bypass guarantee:**
  - `Approve & Declassify` remains strictly disabled and rejected (`403` / `PermissionError`) for any `SECRET_TAINT` approval.
  - No MCP `tools/call` or JSON-RPC message can ever invoke or trigger a session reset.
- **CLI recovery (`intentguard session reset`):**
  ```console
  intentguard session reset --db .intentguard/audit.sqlite3 --all --confirm
  intentguard session reset --db .intentguard/audit.sqlite3 --session-id <SESSION_ID> --confirm --reason "Workspace secrets cleared"
  ```
  Requires `--confirm` (exits with status `2` otherwise), clears `shared_taint` back to `CLEAN` and purges `shared_canaries`, records an immutable `SESSION_RESET` row in `audit_logs`, `session_resets`, and `tool_activity` (keeping the HMAC-SHA256 hash chain valid under `intentguard audit verify`), and signals running `wrap`/`proxy` interceptors to reset their local session state and canary stores on their next request.
- **Web HITL Dashboard recovery (`POST /api/session/reset`):**
  The **Active Sessions** panel exposes a two-step confirmed **Reset Taint Session** button backed by `POST /api/session/reset` (`confirm: true`), enforced by `Host`, `Origin`, and `X-IntentGuard-Token` / `Authorization: Bearer` authentication (`hmac.compare_digest`). Resets are audited identically as `SESSION_RESET` events.

## SQLite WAL Concurrency

File-backed `AuditDB` connections automatically configure:
- `PRAGMA journal_mode = WAL`
- `PRAGMA synchronous = NORMAL`
- `PRAGMA busy_timeout = 5000`

This allows concurrent `intentguard wrap`, `intentguard proxy`, `intentguard dashboard`, and `intentguard session reset` processes sharing `.intentguard/audit.sqlite3` to append hash-chained audit rows and sync cross-server taint safely without `database is locked` errors or excessive per-commit `fsync` overhead.

## Hash-Chained Audit Inspection & Verification (`audit` & `audit verify`)

Audit decisions are recorded in SQLite (default: `<workspace>/.intentguard/audit.sqlite3`, overridable via `--workspace PATH` or `--db PATH`) with a keyed cryptographic HMAC-SHA256 hash chain (`chain_mode = 'hmac-sha256'` using a `0o600` user-private `audit.hmac.key` for new file-backed DBs, and backward-compatible `sha256` verification for legacy rows; `prev_hash` starting from `"GENESIS"`, chained to `event_hash` per row).

Read-only CLI inspection (`intentguard audit`, `intentguard audit --json`, `intentguard audit verify`) and dashboard `GET` polling open the database with `read_only=True` (`?mode=ro` + `PRAGMA query_only = ON`). Every `audit --json` output passes through `src/intentguard/redaction.py` (`redact_sensitive_data()`), scrubbing `Bearer`/`Basic` tokens, inline credentials, `postgres://`/`redis://` credentialed URIs, and URL query/fragments:

```console
intentguard --version
intentguard audit --db .intentguard/audit.sqlite3 --limit 50
intentguard audit --db .intentguard/audit.sqlite3 --limit 50 --json
intentguard audit verify --db .intentguard/audit.sqlite3
```

`audit verify` walks the chain, reports the count of verified hash-chained rows and any pre-chain legacy rows, and exits `0` if intact or `1` (identifying `broken_at_id`) if tampering is detected.
