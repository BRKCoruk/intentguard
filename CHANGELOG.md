# Değişiklik Günlüğü (Changelog)

Bu proje [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) biçimini izler.

## [Unreleased]

## [1.0.0] - 2026-12-13

### Security
- **Closed untrusted MCP annotation allowlist bypass (`src/intentguard/engine/policy_engine.py`):** Under `tool_guard.secret_taint_mode: allowlist`, untrusted MCP server `annotations` (`readOnlyHint: true` + `openWorldHint: false`) can no longer bypass `secret_taint_allowed_tools`. Server-supplied annotations are now strictly monotonic—they can only tighten restrictions (`openWorldHint`, `destructiveHint`), never grant silent `ALLOW`.
- **Thread-safe immutable `PolicyDecision` (`src/intentguard/engine/policy_engine.py`):** Replaced mutable `PolicyEngine.last_decision_metadata` / `last_matched_rule` state with a frozen `PolicyDecision` dataclass (preserving tuple-unpacking compatibility) so concurrent evaluations on a shared `PolicyEngine` cannot leak decision metadata across requests.
- **Removed file-wide `src/` Ruff security ignores (`pyproject.toml`):** Audited and eliminated broad `S105`/`S108`/`S110`/`S112`/`S310`/`S603`/`S607` ignores on `src/`, retaining only narrow, explained inline `# noqa: S105` markers on verified enum/lexer false positives.

### Removed
- **Streamlined `v1.0.0` core surface (~12,700+ lines removed):**
  - Removed OS-level process sandboxing (`sandbox.py`, `sandbox_windows.py`, `--sandbox*` flags); OS isolation is left to dedicated host primitives such as Docker, `bubblewrap`, or least-privilege accounts.
  - Removed Legacy HTTP+SSE transport (`/sse` and `/messages`) from `http_streamable.py`, retaining modern Streamable HTTP (`/mcp`, including SSE streaming responses) and `stdio` (`wrap`).
  - Removed optional OpenTelemetry exporter (`telemetry.py`, `[otel]` extra, `--otel*` flags) and OS desktop notification helpers (`hitl/notifier.py`, `--notify`).
  - Removed auxiliary CLI utilities (`doctor`, `install`/`uninstall`, `policy replay`) and SIEM CSV/JSONL export/sink pipelines (`audit_export.py`, `audit export`, `--audit-jsonl`, `/api/audit/export`).
  - Removed duplicate root `policies/` directory (packaged `src/intentguard/policies/` is now the single source of truth) and public-repo agent instruction files (`GEMINI.md`, `.github/copilot-instructions.md`).

### Changed
- **Focused 6-command CLI (`src/intentguard/cli.py`):** Standardized the CLI around `wrap`, `proxy`, `dashboard`, `audit` (with redacted `--json` output and `audit verify`), `policy` (`check` | `explain`), and `session reset`.
- **Honest Threat Model & documentation (`README.md`, `README.tr.md`, `SECURITY.md`, `docs/`):** Promoted package status to `Development Status :: 5 - Production/Stable`, aligned all guides with the `v1.0.0` scope, documented explicit application-layer boundaries and limitations, and framed `benchmarks/security_matrix.py` (`36` attack scenarios / `15` benign controls) honestly as a deterministic regression suite.

### Fixed
- **Windows non-admin test portability (`tests/`):** Guarded `os.symlink` test cases against `WinError 1314` on standard Windows environments without Developer Mode enabled.

## [0.9.0] - 2026-12-03

### Added
- **Windows firewall readiness check in `doctor` (`src/intentguard/sandbox_windows.py`, `src/intentguard/doctor.py`):** Added read-only `probe_windows_firewall_service()` (`MpsSvc` check via Win32 SCM) so `intentguard doctor` warns on Windows when `AppContainer` is usable but Windows Defender Firewall (`MpsSvc`) is stopped (which `--sandbox-no-network` relies on).
- **Documentation synchronization (`README.tr.md`, `docs/architecture.md`, `docs/operations-and-siem.md`, `docs/policy-reference.md`):** Documented Windows `AppContainer` + Job Object sandboxing, `MpsSvc` `doctor` diagnostics, opt-in `--notify` desktop alerts, and offline `intentguard policy replay` across the Turkish README and modular reference guides.
- **Extensionless sensitive pattern support (`noext:<glob>`):** Added explicit `noext:<glob>` matching in `canonicalizer.py` and `PolicyEngine._is_sensitive_shell_path()` so extensionless secret files (`my_secret_file`, `db_password`, `api_token`) are caught everywhere without false positives on source code (`*.py`, `*.ts`, `*.md`).
- **Keyed HMAC-SHA256 audit log chaining (`src/intentguard/storage/audit_db.py`, `src/intentguard/runtime_paths.py`):** New file-backed audit databases authenticate `audit_logs` hash chains with a `0o600` user-private `audit.hmac.key` (`chain_mode = 'hmac-sha256'`) while preserving verification compatibility with legacy `sha256` rows.
- **CLI & diagnostics ergonomics (`src/intentguard/cli.py`, `src/intentguard/config_installer.py`, `src/intentguard/policy_cli.py`, `src/intentguard/doctor.py`):** Added `--version`/`-V`, `--workspace` across `wrap`/`install`/`proxy`/`dashboard`, `wrap` listing in `intentguard --help`, `--allow-non-loopback` opt-in for `proxy`, full multi-path evaluation without double YAML loading in `policy explain`, and `doctor` checks for legacy audit rows, `.bak` backup consistency, and unrecognized `serverUrl`/`sseUrl` client config keys.
- **Developer-repo false-positive controls & strict scanner attack coverage (`benchmarks/security_matrix.py`, `tests/test_dx_and_calibration.py`):** Expanded the strict security matrix to `37` attacks and `15` benign controls (`0.00%` FP) covering `password_validator.py`, `jwt_token_utils.py`, `test_secret_scanner.py`, `src/cache/redis.py`, `src/external_api.py`, and `strict` profile `.py` secret tainting.
- **Real subprocess & live TCP loopback MCP E2E test suite (`tests/test_e2e_real_mcp.py`):** Added end-to-end integration coverage over real wrapped stdio MCP subprocesses (default benign dev workflow, `.env` deny, `audit verify`, `doctor`, `strict` secret-in-code + Base64 canary + rug-pull `TOOL_SCHEMA_DRIFT`, and Linux `bwrap` `--sandbox auto` isolation) plus live TCP loopback `uvicorn` Streamable HTTP proxy sessions.
- **Windows `AppContainer` + `Job Object` OS sandbox (`src/intentguard/sandbox_windows.py`, `sandbox.py`, `doctor.py`):** Implemented admin-free Win32 `AppContainer` profile isolation + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` child termination, scoped workspace RW / runtime RO / self-protection DENY ACLs, `--sandbox-no-network` capability blocking, `%USERPROFILE%`/`TEMP` redirection, `doctor` readiness probing, and gated live Windows CI tests.
- **Native local desktop HITL notifications (`src/intentguard/hitl/notifier.py`, `dashboard.py`, `cli.py`):** Added opt-in `--notify` / `INTENTGUARD_NOTIFY=1` non-blocking local notifications (`notify-send` on Linux, `osascript` on macOS, PowerShell Toast/NotifyIcon on Windows) when `DashboardHub` queues an `ASK_USER` approval without ever exposing CSRF tokens or raw tool arguments.
- **Offline policy replay (`src/intentguard/policy_cli.py`, `storage/audit_db.py`, `cli.py`):** Added read-only `intentguard policy replay` supporting historical `AuditDB` `approval_events` or JSONL traces with baseline comparison (`--baseline-policy` / `--baseline-profile`), `newly_blocked`/`newly_allowed` diff summaries, and `--json` output.

### Changed
- **Mandatory Mypy CI gate & full `src/` type cleanliness (`.github/workflows/ci.yml`, `src/intentguard/...`):** Resolved all 46 `mypy` diagnostics across `src/intentguard/` (`0` errors) and enforced `mypy --ignore-missing-imports src` as a mandatory CI step.
- **Modularized proxy and HITL packages (`src/intentguard/proxy/`, `src/intentguard/hitl/`):** Extracted `src/intentguard/proxy/mcp_helpers.py`, `src/intentguard/proxy/resource_mixin.py`, and `src/intentguard/proxy/response_mixin.py` from `interceptor.py`, and extracted `src/intentguard/hitl/decision_brief.py` and `src/intentguard/hitl/client.py` from `dashboard.py` while preserving all backwards-compatible re-exports and static delegates.
- **Calibrated default & strict policies (`policies/*.yaml`, `src/intentguard/policies/*.yaml`):** Scoped keyword-based `sensitive_file_patterns` and `untrusted_patterns` (`*external*` → `**/external/**` + document/data extensions, `**/cache/**` → `**/.cache/**`) to eliminate source-code false positives, and set `secret_scanner.mark_taint: true` in `strict_policy.yaml`.
- **Dashboard performance & localized UX (`src/intentguard/hitl/dashboard.py`, `src/intentguard/hitl/static/dashboard.html`, `src/intentguard/storage/audit_db.py`):** Added composite `(decision, server_name, id DESC)` audit/activity indexes, streaming cursor iteration in `query_decisions()`, read-only `AuditDB` queries offloaded via `asyncio.to_thread()` outside `_approval_lock`, incremental approval card DOM reconciliation preserving open `<details>` and two-step confirmations, debounced WebSocket refreshes, EN/TR action button & provenance localization, and explicit 401/403 token-expiry handling without infinite reload loops.
- **HTTP proxy deduplication & mandatory Ruff CI gate (`src/intentguard/proxy/http_streamable.py`, `pyproject.toml`, `.github/workflows/ci.yml`):** Consolidated shared JSON-RPC POST validation/forwarding logic across `/mcp` and `/messages`, added `[tool.ruff]` and `[tool.mypy]` configuration, resolved all Ruff lint diagnostics (`0` errors across `src` and `tests`), capped `httpx>=0.27,<1`, and made `ruff check src tests` mandatory in CI; translated `SECURITY.md` to English.

### Fixed
- **Protocol, taint & request-lifecycle hardening (`src/intentguard/proxy/interceptor.py`, `mcp_stdio.py`, `http_streamable.py`, `jsonrpc.py`, `engine/canary.py`, `engine/policy_engine.py`):**
  - Fixed `resources/read` and `resources/subscribe` `_resolve_resource_decision()` signature (`TypeError` / `F821`), per-session `CanaryStore` isolation across HTTP sessions (`fork_for_session`), and graceful stdio upstream drain before closing `stdin` + bounded line reads (`Queue(maxsize=256)` + `SIGTERM`→`SIGKILL` cleanup).
  - Applied `UNTRUSTED_INPUT` taint and `secret_scanner` on JSON-RPC `error` and `result.isError: true` responses from external/prompt/resource calls, scanned server notifications and client responses to server requests (`elicitation/create`), cleared `_tool_annotations` on `notifications/tools/list_changed`, and blocked `sampling/createMessage` under `UNTRUSTED_INPUT` or `includeContext: "allServers"`.
  - Replaced single synthetic error slot with `deque(maxlen=64)`, added `_in_flight_request_ids` locking during HITL awaits, `notifications/cancelled` cleanup, HTTP rollback on upstream errors (preserving Legacy SSE `202`), request header & `DELETE /mcp` canary checks, wildcard `*` session ID rejection, `GET /mcp` SSE support, first-frame SSE priming (`502` on oversized frame), HTTP proxy loopback-only default bind, and strict JSON-RPC `bool`/`params` validation.
- **HITL, AuditDB, Sandbox & TTY hardening (`src/intentguard/hitl/dashboard.py`, `tty_prompt.py`, `storage/audit_db.py`, `audit_export.py`, `redaction.py`, `sandbox.py`, `config_installer.py`):**
  - Restricted `proxy_token` on `POST /api/events` (rejecting privileged decisions `403`, forcing `record_audit=False`, monotonic session state), bound `server_id`/`taint_state`/`reason`/`candidate_hash` into `approval_request_digest`, added CSP/`X-Frame-Options: DENY` headers + URL `?token=` scrubbing, enforced symlink refusal & `0o700`/`0o600` DB/WAL permissions, `BEGIN IMMEDIATE` atomicity in `observe_tool_schema` / `resolve_approval` (atomically clearing non-secret `shared_taint` on `DECLASSIFY`), added CSV `|` formula neutralization, consolidated `redaction.py` (`Basic` auth + `postgres://`/`redis://` credentialed URIs), bounded bracket-glob expansion in `_is_sensitive_shell_path()`, made `intentguard audit` strictly read-only, fixed `doctor` profile precedence, and added lock/timeout/ANSI stripping to `TtyPrompt` (plus fail-closed non-TTY `stderr` / `CONIN$` guard for headless Windows processes).

## [0.8.0] - 2026-12-01

### Added
- **Optional OpenTelemetry (`[otel]`) tracing & metrics observability (`src/intentguard/telemetry.py`):**
  - Added `[project.optional-dependencies].otel` (`opentelemetry-api`, `opentelemetry-sdk`, `opentelemetry-exporter-otlp-proto-http`) in `pyproject.toml` with zero mandatory runtime dependencies (`pip install "intentguard-mcp[otel]"`) and zero latency regression when disabled (`0.87 ms` p50 `clean_allow_e2e` via `NoOpTelemetryRecorder` and fast `_telemetry_enabled` hot-path guards).
  - Implemented lazy-loaded `OTelTelemetryRecorder` (raising an actionable `TelemetryConfigError` instructing `pip install "intentguard-mcp[otel]"` when `--otel` is passed without the optional extra), supporting `--otel` and `--otel-endpoint URL` across `wrap`, `proxy`, and `dashboard` plus `OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_SERVICE_NAME` (default `intentguard`).
  - Exported redacted `intentguard.intercept` spans (`OK`/`ERROR` status, `mcp.method`, `mcp.tool`, `intentguard.server`, `intentguard.transport`, `intentguard.decision`, `intentguard.taint_state`, `intentguard.sandbox`, `intentguard.reason_code`, `intentguard.schema_drift`) and 5 metrics (`intentguard.decisions.total`, `intentguard.canary.blocks.total`, `intentguard.intercept.duration_ms`, `intentguard.session.resets.total`, `intentguard.hitl.decisions.total`), with short-timeout (`2000 ms`) idempotent `shutdown()` in `finally` blocks and fail-open exporter isolation.
- **Read-only diagnostic CLI `intentguard doctor` (`src/intentguard/doctor.py`, `src/intentguard/cli.py`, `src/intentguard/storage/audit_db.py`):**
  - Added `intentguard doctor` (`--json`, `--strict`, `--config`, `--policy`, `--profile default|strict`, `--db`) powered by read-only `AuditDB(..., read_only=True)` (SQLite `?mode=ro` URI + `PRAGMA query_only = ON`) and `verify_chain()`, verifying Python/IntentGuard runtime, OS sandbox readiness (`bwrap` / `sandbox-exec` / Windows platform note), strict `PolicyConfig` schema & hygiene, SQLite WAL & SHA-256 audit hash chain integrity, `[otel]` readiness, and MCP client wrapping status without mutating any files or leaking tokens, salts, or secrets.

### Security
- **OpenTelemetry (`src/intentguard/telemetry.py`) hardening & strict secret scrubbing:**
  - Rejected non-`http(s)` schemes, embedded credentials (`user:pass@`), queries, fragments, percent-encoded CRLF/NUL/backslash/traversal (`%0d`, `%0a`, `%00`, `%5c`, `%2e%2e`), trailing-colon empty ports, and raw env var control characters before trimming; made `/v1/traces` and `/v1/metrics` endpoint derivation case-insensitive; added `redact_endpoint_for_display()` for safe diagnostics.
  - Enforced zero-width/BiDi stripping, `_SECRET_PATTERN_RES` scrubbing (`Bearer`/`Basic`, AWS, GitHub, `sk-*`, Stripe, Slack, Google, JWT, PEM, inline credential assignments), 64-char label capping, `mcp.method` / `reason_code` format validation, bounded server label cardinality (`_MAX_SERVER_LABELS = 128`, collapsing overflow to `"other"`), post-shutdown no-op guards, timestamp ordering clamps, and `timeout_millis` propagation on provider `shutdown()`.

## [0.7.0] - 2026-12-01

### Added
- **Optional OS-level process sandboxing (`--sandbox`) for `wrap` and `install`:**
  - Added `src/intentguard/sandbox.py` keeping IntentGuard outside the sandbox while launching the wrapped child `stdio` MCP server inside Linux `bubblewrap` (`bwrap`) namespaces (`--unshare-pid`, `--unshare-ipc`, `--die-with-parent`, `--new-session`, optional `--unshare-net` blocking IPv4/IPv6 and abstract Unix sockets) or a tightly escaped macOS `sandbox-exec` Seatbelt `.sb` profile (`0600` temp file with automatic cleanup).
  - Isolates child MCP servers from host `$HOME`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.intentguard`, `$XDG_RUNTIME_DIR/intentguard`, `<workspace>/.intentguard/` (`--tmpfs`), and active policy/audit/token files at the OS level.
  - Added `--sandbox {off,auto,strict}` (default `off`), `--sandbox-no-network`, and repeatable `--sandbox-ro` / `--sandbox-rw` (validated against `no_access_paths`, sensitive credential dirs, and control characters / SBPL injection) across `intentguard wrap` and `intentguard install`.
  - Recorded hash-chained `SANDBOX_ACTIVE` / `SANDBOX_FALLBACK` audit events and advertised `"sandbox"` (`bwrap` / `seatbelt` / `off`) in startup `"session"` events.
  - Added cross-platform unit tests and gated live `bwrap`/`sandbox-exec` integration coverage in `tests/test_sandbox.py`.

### Security
- **Pre-release OS sandbox security & cross-platform hardening:**
  - Failed closed (`SandboxError`) on symlinked or non-directory `<workspace>/.intentguard`, tracked both `abspath` and `realpath` for active policy/DB/JSONL paths, and masked in-workspace `policies/*.yaml` matching `no_access_paths` (`default_policy.yaml` / `strict_policy.yaml`) at the OS level even when `--policy` is omitted.
  - Sanitized child environment variables (`HOME`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, stripped `XDG_RUNTIME_DIR` and `INTENTGUARD_*`) inside both `bwrap` and `seatbelt`.
  - Replaced wholesale `/private/tmp` and `/private/var/folders` Seatbelt writes with a dedicated `0700` per-child `sandbox_tmp_dir` (`TMPDIR`/`HOME`), added `/private` ↔ non-`/private` alias denies on trailing Seatbelt rules, guaranteed `.cleanup()` on early `OSError`/`BaseException`, and handled resolved Windows drive separators cleanly without weakening POSIX SBPL escaping.

## [0.6.1] - 2026-12-01

### Added
- **Mandatory cross-platform red-team CI gate:** Added `--assert-strict` to `benchmarks/run_benchmarks.py` and wired `python benchmarks/run_benchmarks.py --suite security --assert-strict` into `.github/workflows/ci.yml` across Linux, macOS, and Windows (fails non-zero unless 100% of attacks are blocked with 0 false positives).
- **Expanded HTTP/SSE red-team security matrix (`36/36` blocked · `9/9` benign):** Added 6 Streamable HTTP and Legacy SSE attack scenarios plus 1 benign HTTP control in `benchmarks/security_matrix.py`, added 37 regression tests in `tests/test_http_sse_redteam.py` (bringing the suite to `709` passing tests), and fixed cross-platform `file://` URI construction in the matrix via `Path.as_uri()`.

### Security
- **Streamable HTTP & Legacy SSE transport hardening (`src/intentguard/proxy/http_streamable.py`, `jsonrpc.py`):**
  - Disabled implicit proxy environment hijacking (`trust_env=False`) on the upstream `httpx.AsyncClient` so `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` cannot divert traffic.
  - Added `parse_json_strict()` (`DEFAULT_MAX_JSON_DEPTH=128`, duplicate JSON key rejection, non-recursive depth guard, `-32700` / `502` fail-closed handling) and replaced raw body passthrough with canonical `encode_message(forward)` re-serialization on `/mcp` and `/messages`.
  - Bounded client request, upstream response, and SSE event buffering via `max_body_bytes` (`DEFAULT_MAX_HTTP_BODY_BYTES=10 MiB`), returning `413` (`-32600`) or `502` (`-32603`) instead of unbounded reads.
  - Added browser CSRF / CORS simple-request defenses: `Origin` validation rejecting non-loopback / `"null"` origins (`403`) alongside `Host` validation, plus strict `application/json` `Content-Type` enforcement (`415`) on `/mcp` and `/messages`.
  - Rejected upstream `3xx` redirects fail-closed (`502` `-32002`) across all proxy routes and hardened `_validate_target()` against control chars, backslashes, trailing-dot IP literals (`127.0.0.1.`), and bracketed IPv6 allowlist mismatches.
  - Hardened `_rewrite_legacy_endpoint()` and `_format_sse_event()` against `//` / `///` protocol-relative spoofing, `../` / `%2e%2e` traversal, backslashes, fragments, CRLF / `%0d%0a` smuggling, and non-canonical query strings.
  - Preserved and mirrored `SECRET_TAINT` / `UNTRUSTED_INPUT` across Legacy SSE session eviction, TTL expiry, disconnect, and concurrent in-flight Streamable HTTP LRU eviction.

## [0.6.0] - 2026-12-01

### Added
- **Built-in `strict` policy profile (`--profile default|strict`):** Added byte-identical `policies/strict_policy.yaml` and `src/intentguard/policies/strict_policy.yaml` (`tool_guard.secret_taint_mode: allowlist`, `tool_pinning.on_drift: DENY`) selectable across `wrap`, `proxy`, `install`, `policy check`, and `policy explain` (mutually exclusive with `--policy`), with parity verification in tests, CI, and wheel packaging.
- **Audited human-only session taint reset:** Added `intentguard session reset [--db PATH] [--session-id ID | --all] --confirm` and a two-step confirmed Web HITL Dashboard **Reset Taint Session** control backed by authenticated `POST /api/session/reset`. Clears persisted `shared_taint` and `shared_canaries`, propagates cleanly to active interceptors, and records a hash-chained `SESSION_RESET` entry (plus JSONL SIEM sink output) while keeping `Approve & Declassify` strictly blocked on `SECRET_TAINT` and unreachable by MCP tools.
- **Zero-network benchmark & red-team security evaluation suite (`benchmarks/`):** Added `benchmarks/run_benchmarks.py` (deterministic `min`/`p50`/`p95`/`p99`/`req/sec` latency runner across `PolicyEngine`, `CanaryStore`, `ShellGuard`, and end-to-end `MCPInterceptor` + SQLite `AuditDB`), `benchmarks/security_matrix.py` (**`30/30` attacks blocked**, **`0.00%` false positives** across 8 benign controls), `tests/test_benchmarks.py`, and `docs/benchmarks.md`.

### Security
- **Pre-release adversarial red-team audit fixes:**
  - Guarded embedded `\x00` / `%00` paths and `file://` URIs in `canonicalizer.py` and `PolicyEngine._is_no_access_path()` to return fail-closed `DENY` / `-32001` instead of raising `ValueError`.
  - Enforced full workspace-escape, `sensitive_file_patterns`, `SECRET_TAINT`, `external_network_tools`, and `allowed_domains` rules on `resources/subscribe` (`file://` and `http(s)://` URIs).
  - Hardened in-flight session reset concurrency by syncing human resets in `MCPInterceptor.handle_server_message()` and advancing `_seen_reset_id` after response taint/canary registration.
  - Normalized mixed backslash `\` separators across `matches_path_patterns()` and `is_sensitive_path()` and hardened `PolicyEngine._no_access_cache_key` with `workspace` and `USERPROFILE`.
  - Blocked two-positional `uniq INPUT OUTPUT` file writes in `shell_guard` under `SECRET_TAINT` allowlist mode.

### Performance & Concurrency
- **Sub-millisecond end-to-end interception (`~5.2×` speedup) & SQLite WAL tuning:** Pre-compiled LRU regex matchers in `canonicalizer.py`, eliminated redundant per-request path canonicalizations in `PolicyEngine` and `MCPInterceptor`, and enabled `PRAGMA synchronous = NORMAL` alongside `journal_mode = WAL` and `busy_timeout = 5000` in `AuditDB`—reducing `clean_allow_e2e` latency from `4.55 ms` to `0.87 ms` p50 (`1.00 ms` p99, `1,139 req/s`) while preserving full hash-chain durability under multi-process concurrency.

## [0.5.1] - 2026-12-01

### Added
- **Global English documentation & modular `docs/` guides:** Overhauled `README.md` for global English developer onboarding, added synced Turkish `README.tr.md`, and created modular technical references under `docs/` (`architecture.md`, `threat-model-and-guards.md`, `policy-reference.md`, `operations-and-siem.md`).
- **PyPI packaging hygiene & static architecture diagram:** Added self-contained `docs/architecture.svg`, `MANIFEST.in`, `pyproject.toml` `[tool.setuptools.packages.find]` / `exclude-package-data` exclusions, expanded PyPI metadata/URLs, absolute GitHub URLs in `README.md`, and `twine check --strict` in `.github/workflows/publish.yml`.
- **Audit export & SIEM JSONL sink (since v0.5.0):** Added `intentguard audit export` (`--format json|csv`), Dashboard `GET /api/audit/export` with RFC 4180 CSV formula-injection protection and redaction, and `--audit-jsonl PATH` (`0600`, `O_NOFOLLOW`, `no_access_paths` protected).
- **Policy CLI & domain/server controls (since v0.5.0):** Added `intentguard policy check` / `policy explain`, `allowed_domains` external host allowlisting, and monotonic `per_server_overrides`.

### Changed
- **Default-English Web HITL Dashboard with `EN | TR` toggle:** Localized `dashboard.html` and `build_decision_brief()` to default to English (`lang="en"`), added a top-bar `EN | TR` toggle persisted in `localStorage` (`intentguard.dashboard.lang`), exposed `decision_brief_i18n`, added an explicit `Declassify locked (SECRET_TAINT)` indicator, added i18n key-parity tests, and refreshed English screenshots (`docs/dashboard.png`, `docs/audit-log.png`).

### Security
- **Strict `extra="forbid"` on all policy sub-schemas:** Added `ConfigDict(extra="forbid")` to `ToolPinningConfig`, `CrossServerTaintConfig`, and `ShellGuardConfig` so unknown keys fail fast.

## [0.5.0] - 2026-11-30

### Eklenenler
- **Çoklu platform CI matrisi, statik analiz ve yayın doğrulaması:**
  `.github/workflows/ci.yml` içine `ubuntu-latest` (`3.11`, `3.12`, `3.13`),
  `macos-latest` (`3.12`) ve `windows-latest` (`3.12`) test matrisi, platform
  bağımsız politika bayt eşitliği kontrolü ve `static-analysis` işi (`compileall`,
  `ruff`, `mypy`; `dev` opsiyonel bağımlılık grubu altında) eklendi.
  `.github/workflows/publish.yml` ise paket oluşturma ve PyPI yayını öncesinde
  git tag / `pyproject.toml` / `intentguard.__version__` tutarlılığını, politika
  eşliğini, tam test suite'ini ve üretilen wheel içindeki paket verilerini doğrular.
- **`SECURITY.md` eklendi:** Desteklenen sürüm politikası, GitHub Security
  Advisories üzerinden sorumlu zafiyet bildirimi süreci ve kapsam içi/dışı
  tehdit modeli özeti belgelendi.
- **Çoklu MCP sunucusu için paylaşılan Dashboard istemci modu:**
  `intentguard wrap` ve `intentguard proxy` komutlarına `--dashboard-connect [PORT]`
  eklendi; `--dashboard [PORT]` ise port hâlihazırda çalışan doğrulanmış bir
  IntentGuard dashboard'u tarafından dinleniyorsa port/token çakışması yaratmadan
  mevcut `dashboard.token` üzerinden `DashboardApprovalClient` + `POST /api/events`
  ile o dashboard'a bağlanır. İkincil süreçler kendi `DashboardServer` örneğini
  başlatmaz ve kapanırken ortak `dashboard.token` dosyasını silmez.
- **`intentguard install --dashboard [PORT]` desteği:**
  `install` komutu ve `install_config()` isteğe bağlı `--dashboard [PORT]`
  parametresiyle hem sarmalanan stdio `wrap` argümanlarına hem de üretilen uzak
  `proxy` komutlarına `--dashboard <PORT>` ekler ve uzak proxy portlarını
  dashboard portuyla çakışmayacak şekilde ayırır; `uninstall` temiz geri yükler.

### Değiştirilenler
- **Dashboard HTML/CSS/JS şablonu ayrı paket dosyasına taşındı:**
  `src/intentguard/hitl/dashboard.py` içindeki gömülü `_DASHBOARD_HTML` şablonu
  `src/intentguard/hitl/static/dashboard.html` dosyasına ayrıştırılarak
  `importlib.resources` üzerinden yüklenir hâle getirildi ve `pyproject.toml`
  `[tool.setuptools.package-data]` listesine `hitl/static/*.html` eklendi.

### Düzeltilenler
- **Windows `$HOME` ters eğik çizgi kaçış hatası, `normcase` ayracı ve sürücü yolu çıkarımı:**
  `PolicyEngine._expand_shell_path_vars()` içindeki `_HOME_VAR_RE.sub` çağrısı
  Windows `C:\Users\...` yollarında `re.error: bad escape \U` hatasını önlemek
  için lambda değiştirmeye alındı; `shell_guard.analyze_command()` ham Windows
  sürücü yollarını (`C:\...`, tırnaklı ve tırnaksız) `extracted_paths` içine
  koruyarak çıkarır; `PolicyEngine._glob_matches_sensitive_pattern()`,
  `canonicalizer.is_sensitive_path()` ve `MCPInterceptor._matches_untrusted_path()`
  içinde `os.path.normcase()` çağrısı POSIX `/` dönüştürmesinden önceye alındı.
- **HTTP/SSE oturum TTL, LRU kapasite sınırı ve kopan SSE akışı temizliği:**
  `create_http_proxy_app` içine `session_ttl_seconds: float = 3600.0` ve
  `max_sessions: int = 256` parametreleri eklendi. Her Streamable HTTP ve
  Legacy SSE oturumu için `last_seen` zaman damgası tutulur; süresi dolan
  oturumlar temizlenir ve `max_sessions` sınırı aşılırsa en eski boşta kalan
  oturum (LRU) çıkarılır (çıkarılan oturumların `TaintStateMachine` taint
  durumu korunur). Kopan, iptal edilen veya reddedilen Legacy SSE bağlantıları
  `finally` bloğunda yalnızca kendi `legacy_message_endpoints` ve
  `legacy_interceptors` girişlerini temizler.
- **Engellenen istemci→sunucu yanıtlarında sentetik `-32001` hata yanıtı:**
  `sampling/createMessage`, `elicitation/create` ve `roots/list` gibi sunucu
  kaynaklı isteklere verilen istemci yanıtları canary içerdiğinde yanıt sessizce
  düşürülmek yerine `Interceptor.pop_synthetic_upstream_error()` üzerinden
  `mcp_stdio` ve `http_streamable` proxy'leri aracılığıyla sunucuya aynı istek
  ID'siyle sentetik JSON-RPC `-32001` hata yanıtı gönderilir; böylece sunucu
  zaman aşımına kadar asılı kalmaz ve hassas veri sızdırılmaz.
- **Dashboard bağlanma doğrulaması (fail-closed) ve atomik token yönetimi:**
  `DashboardServer.start()` önce `127.0.0.1:<port>` soketini bağlar, token'ı
  atomik olarak yazar ve `stop()` yalnızca kendi token'ını temizler.
  `_fetch_dashboard_token()` ve `acquire_dashboard()` yalnızca `127.0.0.1`
  üzerinde HTTP yönlendirmesi/proxy olmadan önce tokensiz `GET /api/state`
  (`403 {"detail": "Forbidden"}`), ardından `X-IntentGuard-Token` ile `200`
  doğrulaması yapar; yabancı servislere token sızdırmadan fail-closed reddeder.
- **Dashboard UI ve `SECRET_DETECTED` tutarlılığı:**
  `DashboardEvent`, `DashboardHub.recent_events()`, `<select id="audit-decision">`
  ve CSS rozet stillerine `SECRET_DETECTED` eklendi; `"No active sessions"` ve
  `"No policy events yet"` gibi İngilizce kalan boş-durum metinleri Türkçe
  (`"Etkin oturum yok"`, `"Henüz politika olayı yok"`) ile tutarlı hâle getirildi.

### Güvenlik
- **JSON-RPC 2.0 batch isteklerinin fail-closed reddi:**
  MCP 2025-06 spesifikasyonuyla uyumlu olarak hem `mcp_stdio` hem de
  `http_streamable` (`/mcp` ve `/messages`) katmanlarında JSON-RPC batch (dizi)
  istekleri `-32600` (`"JSON-RPC batch requests are not supported by IntentGuard."`)
  hatasıyla deterministik ve fail-closed biçimde reddedilir; upstream'den gelen
  batch yanıtları da HTTP proxy'de `502` / `-32603` ile, stdio'da ise tanı
  günlüğüne düşürülerek engellenir.
- **Çapraz sunucu canary paylaşımı (`shared_canaries` & `canary.salt`):**
  `AuditDB` içine TTL'li `shared_canaries` tablosu eklendi; tabloya hiçbir
  zaman ham sır veya çözülebilir kopya yazılmaz, yalnızca kullanıcıya özel
  çalışma dizininde (`0700` dizin, `0600` izinli `canary.salt`, symlink
  korumalı ve `no_access_paths` kapsamında) tutulan yerel salt ile hesaplanan
  tek yönlü HMAC-SHA256 özetleri saklanır. Güçlü canary'lerin ham, küçük harf,
  ters, Base64, URL-safe Base64, Base32, ROT13 ve Hex varyantları sunucular
  arasında paylaşılır; böylece `external_network_tools` dışındaki araçlardan
  yapılan sızdırmalar da diğer sunucularda `DENY` ile engellenir
  (`cross_server_taint.enabled: false` iken paylaşım kapalıdır).
- **`tool_guard` politikası ve MCP `annotations` desteği:**
  `PolicyConfig` ve her iki `default_policy.yaml` kopyasına `tool_guard`
  (`secret_taint_mode: denylist | allowlist`, `secret_taint_unlisted`,
  `secret_taint_allowed_tools`, `respect_annotations`) eklendi. `Interceptor`,
  `tools/list` yanıtlarından öğrendiği (ve `tool_pinning` ile sabitlediği)
  `annotations` bilgilerini koruyucu drift birleştirmesiyle `PolicyEngine`'e
  iletir: `openWorldHint: true` araçlar dış ağ aracı gibi (`CLEAN` → `ASK_USER`,
  taint'li → `DENY`, yanıtları `UNTRUSTED_INPUT`), `destructiveHint: true`
  araçlar `UNTRUSTED_INPUT`'ta `ASK_USER`, `SECRET_TAINT`'te `DENY` alır;
  `readOnlyHint: true` hiçbir güvenlik kuralını gevşetmez.
- **Canary ve sır tarama güçlendirmesi (`secret_scanner` & yapısal ayrıştırıcı):**
  `PolicyConfig` ve her iki `default_policy.yaml` kopyasına `secret_scanner.enabled`
  (varsayılan `true`) ile `secret_scanner.mark_taint` (varsayılan `false`)
  eklendi. AWS, GitHub, Slack, OpenAI/Anthropic, Stripe, Google API, JWT ve PEM
  desenleri tüm araç yanıtlarına uygulanır; bilinen örnekler yok sayılır, PEM
  anahtarları her zaman `SECRET_TAINT` işaretler ve audit kaydına yalnızca
  12 karakterlik SHA-256 öneki (`SECRET_DETECTED`) yazılır. Hassas dosya
  okumalarında `dotenv`, `ini`, `json`, `yaml`, `netrc`, `pgpass` ve `tfvars`
  biçimleri ayrıştırılarak 6+ karakterli kısa sırlar (önemsiz değerler hariç)
  kelime sınırıyla canary yapılır.
- **Atlatma varyantları, parçalı sızdırma ve yanlış pozitif düzeltmeleri:**
  Base32, ROT13, büyük/küçük harf dönüşümü, padding'siz URL-safe Base64 ve
  24+ karakterli sırlar için ayırıcıya duyarsız karşılaştırma eklendi.
  `SECRET_TAINT` durumunda 8 KB giden halka tamponu ile parçalı sızdırma ve
  yüksek entropili veya desen tarayıcısıyla (`scan_secrets`) yakalanan
  canary'ler için 12+ karakterlik parça engellemesi uygulanır. Bağlamsız 64
  haneli hex özetleri, UUID'ler, çok segmentli dosya yolları ve `@scope/paket`
  adları canary dışı bırakıldı.
- **MCP metot kapsamı, ID izolasyonu ve yeni hassas dosya kalıpları:**
  Canary denetimi `prompts/get`, `completion/complete`, `resources/subscribe`,
  `resources/unsubscribe`, `notifications/*` parametrelerine ve sunucu kaynaklı
  isteklere (`sampling/createMessage`, `elicitation/create`, `roots/list`)
  verilen istemci yanıtlarına eklendi; sunucu kaynaklı istek ID'leri `self.pending`
  ile çakışmayacak şekilde `server_pending` içinde izlenir.
  `sensitive_file_patterns` listesine `.netrc`, `.pgpass`, `*.tfvars`, `*.tfstate`,
  `**/.config/gh/hosts.yml`, `kubeconfig`, `*service-account*.json`,
  `.vault-token`, `*.kdbx`, `*.keystore`, `*.jks`, `.s3cfg`, `.boto` ve
  `**/.gnupg/**` eklendi; `.git/config` için uzak URL kimlik bilgisi taraması
  eklendi.
- **`SECRET_TAINT` kabuk allowlist modu ve argüman seviyesi analiz:**
  `ShellGuardConfig` ve her iki `default_policy.yaml` kopyasına
  `shell_guard.secret_taint_mode` (varsayılan `allowlist`),
  `shell_guard.secret_taint_unlisted` (varsayılan `DENY`) ve
  `shell_guard.secret_taint_allowed_commands` (`ls`, `cat`, `head`, `tail`,
  `wc`, `grep`, `rg`, `sort`, `uniq`, `diff`, `pwd`, `echo`, `stat`, `file`,
  `-exec`/`-execdir`/`-ok`/`-delete` olmadan `find` ve `-c`/`--exec-path`
  olmadan `git status`/`diff`/`log`/`show`) eklendi. Boru hattındaki her aşama
  ayrı denetlenir; alt kabuk, `eval`, backtick ve süreç ikamesi her zaman
  `DENY` alır.
- **Yorumlayıcı, yüksek riskli yapı ve dinamik komut sıkılaştırması:**
  `shell_interpreters` tablosuna `perl` (`-e`, `-E`), `ruby` (`-e`), `php`
  (`-r`, `-R`, `-B`, `-E`), `lua` (`-e`), `Rscript` (`-e`) ve `node`/`bun`
  için `-p`/`--print` eklendi; `python`, `node`, `ruby` ve `perl` için değer
  alan seçenekler (`-W`, `-X`, `-r`/`--require`/`--import`/`--loader`, `-I`,
  `-M`) ve birleşik kısa bayraklar tablo tabanlı çözümlenerek betik ve satır
  içi kod bayrakları doğru yakalanır. `awk`/`gawk`/`mawk` içinde `system(`,
  `find -exec`/`-execdir`/`-ok` ve `xargs` yüksek riskli sayılır. Komut
  konumunda değişken (`$X`, `${X}`), `eval`, backtick ve `<(...)` temiz
  oturumda `ASK_USER`, taint'li oturumlarda `DENY` alır.
- **Brace, dosya sistemi glob ve `$HOME` genişletme:** Yol argümanlarında
  `{a,b}` süslü parantez desenleri açıkça genişletilir; glob'lar çalışma alanı
  dosya listesine göre en fazla 200 eşleşmeye kadar çözümlenir (200 üzeri
  `ASK_USER`) ve eşleşme olmadığında `?` dahil metin yedek kontrolü çalışır.
  `~`, `$HOME` ve `${HOME}` genişletilir; çözülemeyen değişken/ikame içeren
  yollar temiz oturumda `ASK_USER`, taint'li oturumda `DENY` alır.
- **Kirli artifact yürütme koruması:** `ProvenanceTracker` taint altında
  yazılan dosyaları `is_tainted_artifact` ile izler; bu dosyaların yorumlayıcı
  argümanı, `bash`/`sh` veya `./x` olarak çalıştırılması `SECRET_TAINT`
  oturumda `DENY`, `UNTRUSTED_INPUT` oturumda `ASK_USER` ile engellenir.
- **Dashboard token izolasyonu, rotasyonu ve kapanış temizliği:** Dashboard onay
  token'ı çalışma alanındaki `.intentguard/dashboard.token` konumundan
  çıkarılarak kullanıcıya özel çalışma dizinine taşındı (Linux/macOS:
  `$XDG_RUNTIME_DIR/intentguard/<workspace-hash>/dashboard.token` veya
  `~/.intentguard/run/<workspace-hash>/dashboard.token`, `0700` dizin / `0600`
  dosya izinleri; Windows: `%USERPROFILE%\.intentguard\run\<workspace-hash>\dashboard.token`).
  Token her dashboard başlangıcında yeniden üretilir ve `DashboardServer.stop()`
  sırasında token dosyası diskten silinir (`unlink(missing_ok=True)`).
- **`no_access_paths` politika kuralı:** `PolicyConfig` ve her iki
  `default_policy.yaml` kopyasına `no_access_paths` eklendi (varsayılan:
  `policies/**`, `.intentguard/**`, `~/.intentguard/run/**`,
  `**/dashboard.token`, `**/audit.sqlite3*` ile aktif `--policy` dosyası,
  dinamik token dizini ve aktif audit veritabanı). Bu yollara araç adı,
  annotation veya salt-okunur sezgisi ne olursa olsun okuma, yazma,
  `resources/read`, `resources/subscribe` ve shell komutlarıyla erişim doğrudan
  `DENY` ile engellenir; `protected_paths` (yazma yasağı) ile ayrıştırıldı.
- **Tüm dashboard uçlarında kimlik doğrulama ve `Host` kontrolü:** `GET /api/state`,
  `GET /api/events`, `GET /api/audit`, `GET /api/approvals`, tüm `POST /api/*`
  uçları ve `/ws` WebSocket bağlantısı `Authorization: Bearer` veya
  `X-IntentGuard-Token` doğrulaması (`hmac.compare_digest`) gerektirir.
  Dashboard ve HTTP proxy ortak `is_allowed_host_header` doğrulamasını paylaşır;
  yalnızca `127.0.0.1` ve `localhost` (isteğe bağlı portla) kabul edilir, diğer
  tüm `Host` başlıkları `403` ile reddedilir.
- **İçeriğe bağlı onay kararları (`request_hash`):** Her HITL onayı
  (`session_id`, `tool_name` ve kanonik `arguments` üzerinden hesaplanan)
  SHA-256 özetine bağlandı; hem `POST /api/approvals/{id}/decision` hem de
  `GET /api/approvals/{id}/wait` uçları eşleşen `request_hash` gerektirir.
  Dashboard API'si, audit veritabanı, `DashboardApprovalClient` ve
  `MCPInterceptor` eksik, uyuşmayan veya farklı bir çağrıya ait onayları
  reddeder.
