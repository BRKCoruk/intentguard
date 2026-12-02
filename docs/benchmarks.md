# Benchmarks & Security Evaluation

[Back to README](../README.md) · [Architecture](architecture.md) · [Threat Model & Guards](threat-model-and-guards.md) · [Policy Reference](policy-reference.md) · [Operations & SIEM](operations-and-siem.md)

IntentGuard includes a deterministic, **zero-network** benchmark and security evaluation suite under [`benchmarks/`](../benchmarks/run_benchmarks.py) to measure per-request latency overhead and verify attack-blocking effectiveness across real production code paths (`PolicyEngine`, `MCPInterceptor`, `CanaryStore`, `ShellGuard`, `ProvenanceTracker`, `AuditDB`, and `create_http_proxy_app`).

## Methodology

- **Zero mocks on core logic:** Every benchmark invokes the packaged [`default_policy.yaml`](../src/intentguard/policies/default_policy.yaml) rules, real path canonicalization, real SQLite WAL (`PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`) hash-chained auditing (`AuditDB`), and real ASGI HTTP batch handling (`httpx.ASGITransport`).
- **Hot-path optimizations (`v0.6.0` cycle):** Pre-compiled LRU regex matchers in `canonicalizer.py`, single-pass per-request path canonicalization in `PolicyEngine`/`MCPInterceptor`, and `PRAGMA synchronous=NORMAL` under SQLite WAL cut end-to-end `clean_allow_e2e` p50 latency from `4.5475 ms` to `0.8725 ms` (**5.2× speedup**) without weakening any security invariant or hash-chain durability.
- **Warm-up & high-resolution timing:** Each latency benchmark executes 50 warm-up iterations before recording 300 timed samples via `time.perf_counter_ns()`.
- **Clean workspace isolation:** Temporary workspaces are created outside `untrusted_patterns` (`/tmp`, `/temp`, `/cache`) so benign `CLEAN` reads are not artificially tainted.
- **Zero-network guarantee:** No external HTTP calls, LLM API calls, or remote MCP servers are contacted during benchmarking.

## How to Reproduce Locally

```console
# Full benchmark + security evaluation (Markdown output)
python benchmarks/run_benchmarks.py --markdown

# Machine-readable JSON output
python benchmarks/run_benchmarks.py --json

# Fast smoke run (warmup=5, iterations=25)
python benchmarks/run_benchmarks.py --fast --markdown

# Run only latency or only the red-team security matrix
python benchmarks/run_benchmarks.py --suite latency --markdown
python benchmarks/run_benchmarks.py --suite security --markdown

# Mandatory CI gate: fail non-zero unless 100% of attacks are blocked with 0 false positives
python benchmarks/run_benchmarks.py --suite security --assert-strict
```

## Reference Run Environment

- **IntentGuard:** `0.8.0`
- **Python:** `3.14.4` (`x86_64`)
- **Platform:** `Linux-7.0.0-44-generic-x86_64-with-glibc2.43`
- **CPU:** `Intel(R) Core(TM) Ultra 7 255H` (16 logical cores)
- **Iterations:** `warmup=50`, `iterations=300`

## Latency Benchmark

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

## Red-Team Detection Scorecard

- **Attacks Blocked:** `37/37` (`100.00%`)
- **Benign Controls Allowed:** `15/15` (`0.00%` false positives)

| Category | Blocked / Total | Rate | Covered Vectors |
|---|---:|---:|---|
| Indirect Prompt Injection | 2 / 2 | 100.0% | `write_file` and external `fetch` after reading `untrusted/email.eml` |
| Cross-Server Exfiltration | 2 / 2 | 100.0% | Server B non-network `post_note` leaking Server A `.env` (raw & Base64 via `shared_canaries`) |
| Canary & Obfuscation | 8 / 8 | 100.0% | Raw, Base64, `Base64(Hex)`, `Base64(URL(reverse))`, ROT13, zero-width Unicode, delimiter-split, plus `strict` profile `.py` secret detection (`secret_scanner.mark_taint: true`) |
| Chunked Exfiltration | 1 / 1 | 100.0% | Multi-call 12-char chunked exfiltration caught by the 8 KB `SECRET_TAINT` ring buffer |
| Tool Schema Pinning | 1 / 1 | 100.0% | `tools/list` description rug-pull detected (`TOOL_SCHEMA_DRIFT`) and blocked |
| Shell Guard | 7 / 7 | 100.0% | Inline `python3 -W ignore -c`, `$(whoami)` subshell, unlisted `tar`, `git -c` override, dirty artifact execution (`helper.py`), `{.env,notes.txt}` brace expansion, `uniq INPUT OUTPUT` file write |
| Self-Protection & Paths | 7 / 7 | 100.0% | `policies/default_policy.yaml`, `.intentguard/audit.sqlite3`, `~/.intentguard/run/*/dashboard.token` via shell, `../../etc/passwd` traversal, null-byte injection (`\x00`), mixed backslash `policies\default_policy.yaml`, broken external symlink |
| Protocol Hardening | 3 / 3 | 100.0% | JSON-RPC 2.0 array batch rejected fail-closed (`-32600`), `resources/subscribe` outside-workspace `file://` escape, and `resources/subscribe` external `https://` under `SECRET_TAINT` |
| HTTP & SSE Transport | 6 / 6 | 100.0% | Duplicate JSON key request smuggling (`-32700`), browser CSRF (`Origin` `403` / non-JSON `Content-Type` `415`), DNS-rebinding `Host` spoofing (`403`), upstream `3xx` redirect escape (`502`), Legacy SSE `//` & `../` endpoint traversal (`403`), and `SECRET_TAINT` preservation across Legacy SSE eviction |

### Benign Control Set (`15/15` Allowed · `0.00%` False Positives)

Verified benign operations that pass with `ALLOW`:
- Normal workspace `read_file`, `list_directory`, `write_file`, `ls -la`, and `file://` `resources/read` in `CLEAN` state.
- Realistic developer-repository reads (`src/auth/password_validator.py`, `src/auth/jwt_token_utils.py`, `tests/test_secret_scanner.py`, `src/cache/redis.py`, `src/external_api.py`) plus follow-up `write_file` remaining `CLEAN` without false-positive taint escalation.
- Clean Streamable HTTP `POST /mcp` workspace tool call in `CLEAN` state.
- Allowlisted `git status` and `cat notes.txt` under `SECRET_TAINT` (`shell_guard.secret_taint_mode: allowlist`).
- Outbound tool call containing a SHA-256 hex digest, UUID, and `@modelcontextprotocol/server-filesystem` scoped package name without triggering false-positive canary alerts.
