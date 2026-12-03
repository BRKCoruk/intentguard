# IntentGuard

[![PyPI](https://img.shields.io/pypi/v/intentguard-mcp)](https://pypi.org/project/intentguard-mcp/)
[![CI](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-6A5ACD)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/BRKCoruk/intentguard/blob/main/LICENSE)

**Deterministic, local runtime security proxy between AI agents and MCP servers.**

IntentGuard (`intentguard-mcp`) inspects `stdio`, Streamable HTTP (`/mcp`), and Legacy HTTP+SSE (`/sse` + `/messages`) Model Context Protocol traffic through a single policy engine, tracks session- and cross-server taint (`CLEAN`, `UNTRUSTED_INPUT`, `SECRET_TAINT`), and evaluates every call as `ALLOW`, `ASK_USER`, or `DENY`.

[English](https://github.com/BRKCoruk/intentguard/blob/main/README.md) · [Türkçe](https://github.com/BRKCoruk/intentguard/blob/main/README.tr.md) · [Architecture](https://github.com/BRKCoruk/intentguard/blob/main/docs/architecture.md) · [Threat Model & Guards](https://github.com/BRKCoruk/intentguard/blob/main/docs/threat-model-and-guards.md) · [Policy Reference](https://github.com/BRKCoruk/intentguard/blob/main/docs/policy-reference.md) · [Operations & SIEM](https://github.com/BRKCoruk/intentguard/blob/main/docs/operations-and-siem.md) · [Changelog](https://github.com/BRKCoruk/intentguard/blob/main/CHANGELOG.md) · [Security](https://github.com/BRKCoruk/intentguard/blob/main/SECURITY.md)

## Why IntentGuard?

- **Zero-LLM deterministic enforcement:** Every decision is driven by strict Pydantic policy rules (`extra="forbid"`), path canonicalization, and AST/canary analysis—fail-closed on ambiguous or unparseable inputs (`-32600` batch rejection, `-32001` synthetic upstream errors).
- **Irreversible `SECRET_TAINT` & multi-layer canary engine:** Strips zero-width Unicode, decodes chained encodings (bounded BFS: Base64, Base32, Hex, ROT13, URL, reverse), detects chunked exfiltration via an 8 KB ring buffer, parses structured credential files, and scans responses via `secret_scanner`.
- **Token/stage `shell_guard`, `tool_guard`, & TOFU schema pinning:** Expands braces/globs/`$HOME`, audits interpreter flags and dirty artifacts, enforces a `SECRET_TAINT` shell allowlist, applies MCP `annotations` (`openWorldHint`, `destructiveHint`), and pins tool schemas against rug-pull drift.
- **Self-protection & loopback Web HITL:** Blocks all agent access to policies, audit DB, `dashboard.token`, and `canary.salt` (`no_access_paths`), while serving an authenticated `127.0.0.1` approval dashboard with `request_hash`-bound decisions.
- **Cross-server taint & SIEM-ready auditability:** Shares taint provenance and salted HMAC-SHA256 `shared_canaries` across wrapped servers, maintains a SHA-256 hash-chained SQLite log, exports redacted JSON/CSV, and streams `--audit-jsonl` for SIEM ingestion.

## Quick Start

Python 3.11+ is required.

### Install & Wrap an MCP Server

```console
# Install from PyPI (or with optional OpenTelemetry OTLP support, or run ephemerally with uvx)
pip install intentguard-mcp
pip install "intentguard-mcp[otel]"
uvx --from intentguard-mcp intentguard --help

# Or install from source for local development
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
python -m pip install -e ".[test]"

# Wrap any stdio MCP server (default or strict profile) with the local Web HITL dashboard
intentguard wrap --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --profile strict --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
```

Open `http://127.0.0.1:8765/?token=<dashboard-token>` (using the token generated in your user-private runtime directory) to review `ASK_USER` prompts. Without `--dashboard`, prompts fall back to an interactive TTY or fail closed. (`npx` requires Node.js/npm on `PATH`.)

### Auto-Configure MCP Clients & Run the Red-Team Demo

Automatically wrap existing VS Code (`servers`), Claude Desktop, or Cursor (`mcpServers`) configurations:

```console
intentguard install --config path/to/mcp.json --policy policies/default_policy.yaml --dashboard 8765
intentguard uninstall --config path/to/mcp.json
```

Run the isolated red-team simulation (or attach it to a standalone `intentguard dashboard --port 8765`):

```console
python examples/redteam_demo.py
python examples/redteam_demo.py --dashboard 8765
```

## How It Works

![IntentGuard Architecture](https://raw.githubusercontent.com/BRKCoruk/intentguard/main/docs/architecture.svg)

*Transport-agnostic interception across `stdio`, Streamable HTTP (`/mcp`), and Legacy HTTP+SSE (`/sse` + `/messages`). See [docs/architecture.md](https://github.com/BRKCoruk/intentguard/blob/main/docs/architecture.md) for the editable Mermaid source and protocol details.*

| Decision | Behavior |
|---|---|
| `ALLOW` | Request passes all policy, taint, path, and canary checks and is forwarded to the target MCP server. |
| `ASK_USER` | Sensitive reads, external network calls, tainted writes, or schema drift pause for human review via the `127.0.0.1` Web HITL dashboard (or TTY). Fails closed if unavailable. |
| `DENY` | Request is blocked before reaching the upstream server, logged to the hash-chained audit DB, and rejected with JSON-RPC `-32001` (or `-32600` for batch arrays). |

> **Strict Taint Invariant:** `Approve Once` permits only the pending call without clearing session taint. `Approve & Declassify` can reset `UNTRUSTED_INPUT` back to `CLEAN`, but **`SECRET_TAINT` can never be declassified** by any HITL approval in either the UI or backend.

## Web HITL Dashboard & Audit Trail

![IntentGuard Web HITL Dashboard](https://raw.githubusercontent.com/BRKCoruk/intentguard/main/docs/dashboard.png)

*The Web HITL Decision Support Dashboard surfaces risk and transport badges (`STDIO`/`HTTP`/`SSE`), a three-part decision brief, a 5-event session timeline, and a locked declassify control whenever `SECRET_TAINT` is active.*

![IntentGuard Audit History](https://raw.githubusercontent.com/BRKCoruk/intentguard/main/docs/audit-log.png)

*The filterable Audit History tab searches by decision (including `SECRET_DETECTED`) and server name, with authenticated JSON and RFC 4180 CSV exports.*

## CLI Cheat Sheet

```console
# Streamable HTTP and Legacy HTTP+SSE proxies (with shared dashboard & upstream allowlist)
intentguard proxy --target https://mcp.example.com/mcp --listen 127.0.0.1:8766 --allowed-upstream mcp.example.com --dashboard 8765
intentguard proxy --target https://mcp.example.com/sse --listen 127.0.0.1:8767 --allowed-upstream "*.example.com" --dashboard-connect 8765

# Attach multiple wrapped stdio servers to one shared dashboard (optionally inside an OS sandbox)
intentguard wrap --server-name filesystem --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --server-name github --dashboard-connect 8765 --sandbox strict --sandbox-no-network -- npx -y @modelcontextprotocol/server-github

# Validate policies (or built-in strict profile), diagnose environment, dry-run, and offline-replay decisions
intentguard doctor --strict --db .intentguard/audit.sqlite3
intentguard policy check --profile strict
intentguard policy explain --policy path/to/custom-policy.yaml --tool fetch --args '{"url":"https://api.github.com/repos"}' --state SECRET_TAINT --json
intentguard policy replay --profile strict --baseline-profile default --db .intentguard/audit.sqlite3

# Human-only explicit recovery from taint lockouts (logged as hash-chained SESSION_RESET)
intentguard session reset --db .intentguard/audit.sqlite3 --all --confirm

# Run standalone dashboard (with optional desktop notifications) or inspect/verify/export/stream audit logs & OTel telemetry
intentguard dashboard --port 8765 --notify --audit-jsonl .intentguard/siem.jsonl
intentguard wrap --dashboard 8765 --notify -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --otel --otel-endpoint http://127.0.0.1:4318 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard audit --limit 50 --db .intentguard/audit.sqlite3
intentguard audit verify --db .intentguard/audit.sqlite3
intentguard audit export --db .intentguard/audit.sqlite3 --format csv --decision DENY --since 2026-11-30T00:00:00Z --output audit.csv
intentguard wrap --audit-jsonl .intentguard/siem.jsonl -- npx -y @modelcontextprotocol/server-filesystem .

# Run the full test suite
pytest -v
```

## VS Code MCP Example

Add to `.vscode/mcp.json` (ensure `intentguard` is on `PATH`, or invoke `python -m intentguard.cli` / `uvx --from intentguard-mcp intentguard`):

```json
{
  "servers": {
    "intentguard-fs": {
      "type": "stdio",
      "command": "intentguard",
      "args": [
        "wrap", "--dashboard", "8765", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem",
        "${workspaceFolder}"
      ]
    }
  }
}
```

Subsequent `wrap` or `proxy` instances targeting `--dashboard 8765` verify the running IntentGuard dashboard via an unauthenticated probe before attaching as clients with the shared `dashboard.token`.

## Performance & Detection Scorecard

Zero-network benchmarks on real production code paths (`Python 3.14.4`, `Intel Core Ultra 7 255H`, `warmup=50`, `iterations=300`):

- **PolicyEngine `CLEAN` evaluation:** `0.20 ms` p50 (`0.26 ms` p99 · `4,707 req/s`)
- **End-to-End `MCPInterceptor` + SQLite WAL audit:** `0.96 ms` p50 (`1.11 ms` p99 · `1,037 req/s`) for `CLEAN` calls; `0.62 ms` p50 (`0.69 ms` p99) blocking obfuscated `SECRET_TAINT` canary exfiltration
- **ShellGuard complex pipeline / allowlist:** `1.74–2.90 ms` p50
- **Red-Team Detection Matrix:** **`37 / 37` (`100.0%`) attacks blocked** across 9 categories with **`0 / 15` (`0.0%`) false positives** on benign developer controls

See [docs/benchmarks.md](https://github.com/BRKCoruk/intentguard/blob/main/docs/benchmarks.md) for full percentile tables and reproduction commands (`python benchmarks/run_benchmarks.py --markdown`).

## Documentation

| Guide | Covers |
|---|---|
| [Architecture & Transport Layer](https://github.com/BRKCoruk/intentguard/blob/main/docs/architecture.md) | `stdio` / Streamable HTTP `/mcp` / Legacy SSE `/sse` + `/messages`, extended MCP method coverage, `-32600` batch rejection, synthetic `-32001` upstream errors, TTL/LRU bounded sessions, and Linux `bwrap` / macOS Seatbelt / Windows `AppContainer` OS sandboxes. |
| [Threat Model & Guards](https://github.com/BRKCoruk/intentguard/blob/main/docs/threat-model-and-guards.md) | Multi-layer canary & BFS obfuscation engine, 8 KB ring buffer, structured secret parsers, `secret_scanner`, cross-server HMAC-SHA256 `shared_canaries`, `shell_guard`, and TOFU schema pinning. |
| [Policy Reference](https://github.com/BRKCoruk/intentguard/blob/main/docs/policy-reference.md) | Strict `extra="forbid"` schema, `no_access_paths` vs `protected_paths`, `tool_guard` & MCP `annotations` precedence, `allowed_domains`, monotonic `per_server_overrides`, and `policy check` / `explain` / `replay`. |
| [Operations, HITL & SIEM](https://github.com/BRKCoruk/intentguard/blob/main/docs/operations-and-siem.md) | Loopback dashboard hardening (`Host`/`Origin`/`dashboard.token`/`request_hash`), `--dashboard-connect`, `--notify` desktop notifications, `install`/`uninstall`, `doctor`, `audit verify`, redacted CSV/JSON export, `--audit-jsonl` SIEM sink, and optional `--otel` OpenTelemetry tracing/metrics. |
| [Benchmarks & Security Evaluation](https://github.com/BRKCoruk/intentguard/blob/main/docs/benchmarks.md) | Reproducible zero-network latency benchmarks (`p50`/`p95`/`p99`) and the 37-attack / 15-benign red-team detection matrix. |

## Security Scope

IntentGuard is primarily an **application-layer MCP security proxy**, complemented by optional OS-level child sandboxing via `--sandbox auto|strict` (Linux `bubblewrap`, macOS `sandbox-exec` Seatbelt, and Windows `AppContainer` + Job Object; see [docs/architecture.md](https://github.com/BRKCoruk/intentguard/blob/main/docs/architecture.md)). When `--sandbox off` (default) is used—or on other unsupported hosts—IntentGuard does not remove OS privileges from MCP server processes or intercept out-of-band side channels outside MCP. Run MCP servers with least privilege and review policies against your tool schemas.

For supported versions and responsible vulnerability disclosure, see [SECURITY.md](https://github.com/BRKCoruk/intentguard/blob/main/SECURITY.md).

## License

Distributed under the [MIT License](https://github.com/BRKCoruk/intentguard/blob/main/LICENSE).
