# IntentGuard Progress

## Phase 1 — Core Security Engine and Test Suite

- Added workspace path canonicalization with symlink escape rejection.
- Added high-entropy secret canaries with raw, reversed, Base64, and hex variants.
- Added token-based shell analysis and a scope-isolated taint state machine.
- Added YAML-backed policy decisions (`ALLOW`, `DENY`, `ASK_USER`).
- Added focused unit tests for normal behavior and bypass attempts.

## Phase 2 — MCP Stdio Proxy, Provenance DB, and HITL CLI

- Added SQLite audit and hash-based file provenance storage with cross-session
  taint propagation when file content is unchanged.
- Added terminal approval through `CONIN$`/`CONOUT$` on Windows and `/dev/tty`
  on POSIX; missing terminals fail closed without reading protocol stdin.
- Added an asynchronous NDJSON JSON-RPC stdio proxy, request-id correlation,
  tool-call policy enforcement, result canary extraction, and stdout filtering.
- Added `intentguard wrap -- ...` and `intentguard audit` CLI commands.
- Added integration tests for secret egress blocking, cross-session provenance,
  rejected approvals, and protocol-only stdout.

## Phase 3 — MCP Resources, Live Dashboard, and Red-Team Demo

- Added `resources/read` URI validation, workspace canonicalization, provenance
  lookups, sensitive-file canaries, and external-resource taint propagation.
- Added a loopback FastAPI dashboard with a dark single-page UI, audit/state
  endpoints, and live WebSocket event delivery.
- Added dashboard integration to `intentguard wrap --dashboard [PORT]` and the
  standalone `intentguard dashboard --port 8765` command.
- Added a local-only end-to-end red-team simulation covering normal reads,
  Base64 secret egress blocking, and prompt-injection source-write rejection.
- Added resource and dashboard HTTP/WebSocket tests.
- Added optional `--dashboard PORT` streaming and browser-driven approvals to
  the red-team demo while preserving its isolated default mode.

## Phase 4 — Interactive Web HITL Approvals

- Bound the dashboard exclusively to `127.0.0.1` and added a per-run
  `secrets.token_urlsafe(24)` CSRF token with same-loopback Origin checks on
  approval POST requests.
- Authenticated WebSocket clients with the dashboard token and Origin check;
  approval actions and wait requests require the CSRF header.
- Added a Future-backed approval queue, durable SQLite request/resolution audit
  events, WebSocket notifications, and timeout-driven automatic denial.
- Added the Pending Approvals panel with argument details, taint state,
  justification, countdown, and one-click approve/deny controls.
- Connected `intentguard wrap --dashboard [PORT]` to the approval workflow;
  approved actions declassify the session before forwarding, while dashboard
  failures fall back to the terminal prompt and unresolved requests fail closed.
- Added dashboard CSRF, Origin, WebSocket, timeout, and end-to-end proxy approval
  tests.

Next: validate against additional MCP server implementations and expand the
dashboard's operational controls.
