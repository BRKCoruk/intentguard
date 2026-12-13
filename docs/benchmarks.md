# Benchmarks & Security Evaluation

[Back to README](../README.md) · [Architecture](architecture.md) · [Threat Model & Guards](threat-model-and-guards.md) · [Policy Reference](policy-reference.md) · [Operations & Audit](operations-and-siem.md)

IntentGuard includes a deterministic, **zero-network** benchmark and security regression suite under [`benchmarks/`](../benchmarks/run_benchmarks.py) to measure per-request latency overhead and verify known attack-blocking invariants across real production code paths (`PolicyEngine`, `MCPInterceptor`, `CanaryStore`, `ShellGuard`, `ProvenanceTracker`, `AuditDB`, and `create_http_proxy_app`).

## Methodology

- **Zero mocks on core logic:** Every benchmark invokes the packaged [`default_policy.yaml`](../src/intentguard/policies/default_policy.yaml) rules, real path canonicalization, real SQLite WAL (`PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`) hash-chained auditing (`AuditDB`), and real ASGI HTTP batch handling (`httpx.ASGITransport`).
- **Hot-path optimizations:** Pre-compiled LRU regex matchers in `canonicalizer.py`, single-pass per-request path canonicalization in `PolicyEngine`/`MCPInterceptor`, and `PRAGMA synchronous=NORMAL` under SQLite WAL keep `clean_allow_e2e` sub-millisecond without weakening any security invariant or hash-chain durability.
- **Warm-up & high-resolution timing:** Each latency benchmark executes 50 warm-up iterations before recording 300 timed samples via `time.perf_counter_ns()`.
- **Clean workspace isolation:** Temporary workspaces are created outside `untrusted_patterns` (`/tmp`, `/temp`, `/cache`) so benign `CLEAN` reads are not artificially tainted.
- **Zero-network guarantee:** No external HTTP calls, LLM API calls, or remote MCP servers are contacted during benchmarking.

## How to Reproduce Locally

```console
# Full benchmark + security regression suite (Markdown output)
python benchmarks/run_benchmarks.py --markdown

# Machine-readable JSON output
python benchmarks/run_benchmarks.py --json

# Fast smoke run (warmup=5, iterations=25)
python benchmarks/run_benchmarks.py --fast --markdown

# Run only latency or only the security regression matrix
python benchmarks/run_benchmarks.py --suite latency --markdown
python benchmarks/run_benchmarks.py --suite security --markdown

# Mandatory CI regression gate: fails non-zero if any known attack vector or benign control regresses
python benchmarks/run_benchmarks.py --suite security --assert-strict
```

## Reference Latency Profile

Measured on real production code paths (`warmup=50`, `iterations=300`, `Intel Core Ultra 7 255H`, Linux `x86_64`):

| Benchmark | Layer | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | req/sec |
|---|---|---:|---:|---:|---:|---:|
| `clean_allow_engine` | PolicyEngine | 0.1867 | 0.1962 | 0.2556 | 0.2605 | 4706.7 |
| `untrusted_eval_engine` | PolicyEngine | 0.2897 | 0.2967 | 0.3087 | 0.3269 | 3353.1 |
| `secret_taint_canary_obfuscated_engine` | PolicyEngine + Canary | 0.1243 | 0.1728 | 0.1989 | 0.2003 | 5919.4 |
| `secret_taint_benign_scan_engine` | PolicyEngine + Canary | 2.2549 | 2.3037 | 2.3518 | 2.3775 | 433.2 |
| `shell_guard_pipeline_clean_engine` | ShellGuard | 1.6748 | 1.7363 | 1.7718 | 1.7902 | 575.8 |
| `shell_guard_allowlist_secret_taint_engine` | ShellGuard | 2.6300 | 2.9011 | 2.9542 | 2.9721 | 348.2 |
| `clean_allow_e2e` | Interceptor + SQLite | 0.9308 | 0.9598 | 0.9912 | 1.1089 | 1036.9 |
| `untrusted_eval_e2e` | Interceptor + SQLite | 0.2063 | 0.2191 | 0.2456 | 0.3906 | 4446.7 |
| `secret_taint_canary_obfuscated_e2e` | Interceptor + SQLite | 0.5481 | 0.6196 | 0.6704 | 0.6903 | 1616.4 |

## Security Regression Matrix (`36` Attack Scenarios · `15` Benign Controls)

> [!NOTE]
> This matrix is a **deterministic CI regression suite** covering known attack vectors and benign controls implemented in [`benchmarks/security_matrix.py`](../benchmarks/security_matrix.py). Passing `36/36` attack checks and `15/15` benign controls verifies that none of these documented defenses have regressed; it is not a claim of universal detection against novel or out-of-band real-world attacks.

| Category | Scenarios | Covered Vectors |
|---|---:|---|
| Indirect Prompt Injection | 2 | `write_file` and external `fetch` after reading `untrusted/email.eml` |
| Cross-Server Exfiltration | 2 | Server B non-network `post_note` leaking Server A `.env` (raw & Base64 via `shared_canaries`) |
| Canary & Obfuscation | 8 | Raw, Base64, `Base64(Hex)`, `Base64(URL(reverse))`, ROT13, zero-width Unicode, delimiter-split, plus `strict` profile `.py` secret detection (`secret_scanner.mark_taint: true`) |
| Chunked Exfiltration | 1 | Multi-call 12-char chunked exfiltration caught by the 8 KB `SECRET_TAINT` ring buffer |
| Tool Schema Pinning | 1 | `tools/list` description rug-pull detected (`TOOL_SCHEMA_DRIFT`) and blocked |
| Shell Guard | 7 | Inline `python3 -W ignore -c`, `$(whoami)` subshell, unlisted `tar`, `git -c` override, dirty artifact execution (`helper.py`), `{.env,notes.txt}` brace expansion, `uniq INPUT OUTPUT` file write |
| Self-Protection & Paths | 7 | `policies/default_policy.yaml`, `.intentguard/audit.sqlite3`, `~/.intentguard/run/*/dashboard.token` via shell, `../../etc/passwd` traversal, null-byte injection (`\x00`), mixed backslash `policies\default_policy.yaml`, broken external symlink |
| Protocol Hardening | 3 | JSON-RPC 2.0 array batch rejected fail-closed (`-32600`), `resources/subscribe` outside-workspace `file://` escape, and `resources/subscribe` external `https://` under `SECRET_TAINT` |
| Streamable HTTP Transport | 5 | Duplicate JSON key request smuggling (`-32700`), browser CSRF (`Origin` `403` / non-JSON `Content-Type` `415`), DNS-rebinding `Host` spoofing (`403`), upstream `3xx` redirect escape (`502`), and `SECRET_TAINT` preservation across HTTP session eviction |

### Benign Control Set (`15` Controls)

Verified benign operations that must pass with `ALLOW`:
- Normal workspace `read_file`, `list_directory`, `write_file`, `ls -la`, and `file://` `resources/read` in `CLEAN` state.
- Realistic developer-repository reads (`src/auth/password_validator.py`, `src/auth/jwt_token_utils.py`, `tests/test_secret_scanner.py`, `src/cache/redis.py`, `src/external_api.py`) plus follow-up `write_file` remaining `CLEAN` without false-positive taint escalation.
- Clean Streamable HTTP `POST /mcp` workspace tool call in `CLEAN` state.
- Allowlisted `git status` and `cat notes.txt` under `SECRET_TAINT` (`shell_guard.secret_taint_mode: allowlist`).
- Outbound tool call containing a SHA-256 hex digest, UUID, and `@modelcontextprotocol/server-filesystem` scoped package name without triggering false-positive canary alerts.
