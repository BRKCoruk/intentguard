# IntentGuard

[![PyPI](https://img.shields.io/pypi/v/intentguard-mcp)](https://pypi.org/project/intentguard-mcp/)
[![CI](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-6A5ACD)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/BRKCoruk/intentguard/blob/main/LICENSE)

**Deterministic, local runtime security proxy between AI agents and MCP servers.**

IntentGuard (`intentguard-mcp`) inspects `stdio` (`wrap`) and Streamable HTTP (`/mcp`, `proxy`) Model Context Protocol traffic through a single policy engine, tracks session- and cross-server taint (`CLEAN`, `UNTRUSTED_INPUT`, `SECRET_TAINT`), and evaluates every call as `ALLOW`, `ASK_USER`, or `DENY`.

[English](https://github.com/BRKCoruk/intentguard/blob/main/README.md) · [Türkçe](https://github.com/BRKCoruk/intentguard/blob/main/README.tr.md) · [Architecture](https://github.com/BRKCoruk/intentguard/blob/main/docs/architecture.md) · [Threat Model & Guards](https://github.com/BRKCoruk/intentguard/blob/main/docs/threat-model-and-guards.md) · [Policy Reference](https://github.com/BRKCoruk/intentguard/blob/main/docs/policy-reference.md) · [Operations & Audit](https://github.com/BRKCoruk/intentguard/blob/main/docs/operations-and-siem.md) · [Benchmarks](https://github.com/BRKCoruk/intentguard/blob/main/docs/benchmarks.md) · [Changelog](https://github.com/BRKCoruk/intentguard/blob/main/CHANGELOG.md) · [Security](https://github.com/BRKCoruk/intentguard/blob/main/SECURITY.md)

## Why IntentGuard?

- **Zero-LLM deterministic enforcement:** Every decision is driven by strict Pydantic policy rules (`extra="forbid"`), path canonicalization, and AST/canary analysis—fail-closed on ambiguous or unparseable inputs (`-32600` batch rejection, `-32001` synthetic upstream errors).
- **Irreversible `SECRET_TAINT` & multi-layer canary engine:** Strips zero-width Unicode, decodes chained encodings (bounded BFS: Base64, Base32, Hex, ROT13, URL, reverse), detects chunked exfiltration via an 8 KB ring buffer, parses structured credential files, and scans responses via `secret_scanner`.
- **Token/stage `shell_guard`, `tool_guard`, & TOFU schema pinning:** Expands braces/globs/`$HOME`, audits interpreter flags and dirty artifacts, enforces a `SECRET_TAINT` shell allowlist, applies MCP `annotations` monotonically (annotations can only tighten, never relax restrictions), and pins tool schemas against rug-pull drift.
- **Self-protection & loopback Web HITL:** Blocks all agent access to policies, audit DB, `dashboard.token`, and `canary.salt` (`no_access_paths`), while serving an authenticated `127.0.0.1` approval dashboard with `request_hash`-bound decisions.
- **Cross-server taint & verifiable audit chain:** Shares taint provenance and salted HMAC-SHA256 `shared_canaries` across wrapped servers, maintains a keyed HMAC-SHA256 hash-chained SQLite log (`audit.hmac.key`), and provides redacted CLI inspection (`audit --json`) and chain verification (`audit verify`).

## Quick Start

Python 3.11+ is required.

### Install & Wrap an MCP Server

```console
# Install from PyPI (or run ephemerally with uvx)
pip install intentguard-mcp
uvx --from intentguard-mcp intentguard --help

# Or install from source for local development
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"

# Wrap any stdio MCP server (default or strict profile) with the local Web HITL dashboard
intentguard wrap --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --profile strict --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
```

Open `http://127.0.0.1:8765/?token=<dashboard-token>` (using the token generated in your user-private runtime directory) to review `ASK_USER` prompts. Without `--dashboard`, prompts fall back to an interactive TTY or fail closed. (`npx` requires Node.js/npm on `PATH`.)

### Run the Red-Team Simulation

Run the isolated red-team simulation locally (or attach it to a standalone `intentguard dashboard --port 8765`):

```console
python examples/redteam_demo.py
python examples/redteam_demo.py --dashboard 8765
```

## How It Works

```mermaid
flowchart LR
    Client["MCP Client<br/>VS Code / Claude / Cursor"]
    Stdio["intentguard wrap<br/>stdio / NDJSON"]
    Http["intentguard proxy<br/>Streamable HTTP /mcp"]
    Core["Transport-Agnostic Interceptor"]
    Canon["Canonicalizer"]
    State["Taint State Machine<br/>CLEAN / UNTRUSTED_INPUT / SECRET_TAINT"]
    Policy["Policy Engine"]
    Canary["Canary Scanner"]
    DB[("Provenance & Audit<br/>SQLite")]
    Server["Target MCP Server<br/>stdio / HTTP"]
    Dashboard["Loopback Web HITL<br/>127.0.0.1"]

    Client <-->|"stdio / HTTP"| Stdio & Http
    Stdio & Http <-->|"JSON-RPC"| Core
    Core <-->|"MCP"| Server
    Core --> Canon --> Policy
    Core <--> State
    Core --> Canary
    Core <--> DB
    Policy -->|"ALLOW / DENY"| Core
    Policy -->|"ASK_USER"| Dashboard
    Dashboard -->|"Approve / Deny"| Core
```

*Transport-agnostic interception across `stdio` (`wrap`) and Streamable HTTP (`/mcp`, `proxy`). See [docs/architecture.md](https://github.com/BRKCoruk/intentguard/blob/main/docs/architecture.md) for protocol and session lifecycle details.*

| Decision | Behavior |
|---|---|
| `ALLOW` | Request passes all policy, taint, path, and canary checks and is forwarded to the target MCP server. |
| `ASK_USER` | Sensitive reads, external network calls, tainted writes, or schema drift pause for human review via the `127.0.0.1` Web HITL dashboard (or TTY). Fails closed if unavailable. |
| `DENY` | Request is blocked before reaching the upstream server, logged to the hash-chained audit DB, and rejected with JSON-RPC `-32001` (or `-32600` for batch arrays). |

> **Strict Taint Invariant:** `Approve Once` permits only the pending call without clearing session taint. `Approve & Declassify` can reset `UNTRUSTED_INPUT` back to `CLEAN`, but **`SECRET_TAINT` can never be declassified** by any HITL approval in either the UI or backend.

## Web HITL Dashboard & Audit Trail

![IntentGuard Web HITL Dashboard](https://raw.githubusercontent.com/BRKCoruk/intentguard/main/docs/dashboard.png)

*The Web HITL Decision Support Dashboard surfaces risk and transport badges (`STDIO`/`HTTP`), a three-part decision brief, a 5-event session timeline, and a locked declassify control whenever `SECRET_TAINT` is active.*

![IntentGuard Audit History](https://raw.githubusercontent.com/BRKCoruk/intentguard/main/docs/audit-log.png)

*The filterable Audit History tab searches by decision (including `SECRET_DETECTED`) and server name directly from the hash-chained SQLite store.*

## CLI Reference (6 Core Commands)

```console
# 1. Wrap a stdio MCP server (attach multiple servers to one shared dashboard)
intentguard wrap --server-name filesystem --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --server-name github --dashboard-connect 8765 -- npx -y @modelcontextprotocol/server-github

# 2. Proxy a Streamable HTTP (/mcp) MCP server with upstream allowlist & shared dashboard
intentguard proxy --target https://mcp.example.com/mcp --listen 127.0.0.1:8766 --allowed-upstream mcp.example.com --dashboard 8765

# 3. Run the standalone loopback Web HITL dashboard
intentguard dashboard --port 8765

# 4. Validate policies (or built-in strict profile) and dry-run decisions
intentguard policy check --profile strict
intentguard policy explain --policy path/to/custom-policy.yaml --tool fetch --args '{"url":"https://api.github.com/repos"}' --state SECRET_TAINT --json

# 5. Inspect redacted audit logs (table or --json) and verify HMAC-SHA256 hash chain integrity
intentguard audit --limit 50 --db .intentguard/audit.sqlite3
intentguard audit --limit 50 --json --db .intentguard/audit.sqlite3
intentguard audit verify --db .intentguard/audit.sqlite3

# 6. Human-only explicit recovery from taint lockouts (logged as hash-chained SESSION_RESET)
intentguard session reset --db .intentguard/audit.sqlite3 --all --confirm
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

## Performance & Security Regression Suite

Zero-network local benchmarks on production code paths (`warmup=50`, `iterations=300`):

- **PolicyEngine `CLEAN` evaluation:** ~`0.20 ms` p50
- **End-to-End `MCPInterceptor` + SQLite WAL audit:** < `1 ms` p50 for `CLEAN` calls and obfuscated `SECRET_TAINT` canary blocks
- **ShellGuard complex pipeline / allowlist:** ~`1.7–2.9 ms` p50
- **Deterministic Security Regression Suite:** `benchmarks/security_matrix.py` runs **`36` known attack scenarios** across 9 categories plus **`15` benign developer controls** as a mandatory CI regression gate (`python benchmarks/run_benchmarks.py --suite security --assert-strict`). These numbers measure regression coverage against known test vectors—not universal detection of unseen real-world attacks.

See [docs/benchmarks.md](https://github.com/BRKCoruk/intentguard/blob/main/docs/benchmarks.md) for full percentile tables and reproduction commands (`python benchmarks/run_benchmarks.py --markdown`).

## Threat Model & Known Limitations

IntentGuard is an **application-layer MCP security proxy**, not an OS, kernel, or container sandbox. Understand its boundaries before deploying:

- **No OS/kernel process isolation:** IntentGuard does not strip operating-system privileges from wrapped MCP server processes. For filesystem, network, or syscall isolation at the OS level, run MCP servers inside Docker, Linux `bubblewrap`, or least-privilege host accounts.
- **No visibility into out-of-band side channels:** Traffic or file operations performed directly by an MCP server process outside the proxied MCP JSON-RPC channel cannot be intercepted by IntentGuard.
- **Custom/unknown tool semantics:** Tools not explicitly categorized in policy YAML are evaluated via tool names, argument payloads, canonical paths, pinned schemas, and MCP `annotations`. Server-provided `annotations` can only tighten restrictions (`openWorldHint`, `destructiveHint`) and can never relax `SECRET_TAINT` allowlists or `no_access_paths`.
- **Deterministic heuristics have bounded depth:** Canary obfuscation decoding uses bounded BFS (`max_depth=3`, `max_variants=64`) and an 8 KB ring buffer to preserve sub-millisecond latency; custom encryption or multi-step out-of-band transformations remain outside deterministic inspection.

For supported versions and responsible vulnerability disclosure, see [SECURITY.md](https://github.com/BRKCoruk/intentguard/blob/main/SECURITY.md).

## Documentation

| Guide | Covers |
|---|---|
| [Architecture & Transport Layer](https://github.com/BRKCoruk/intentguard/blob/main/docs/architecture.md) | `stdio` (`wrap`) and Streamable HTTP (`/mcp`, `proxy`), extended MCP method coverage, `-32600` batch rejection, synthetic `-32001` upstream errors, and TTL/LRU bounded sessions. |
| [Threat Model & Guards](https://github.com/BRKCoruk/intentguard/blob/main/docs/threat-model-and-guards.md) | Multi-layer canary & BFS obfuscation engine, 8 KB ring buffer, structured secret parsers, `secret_scanner`, cross-server HMAC-SHA256 `shared_canaries`, `shell_guard`, and TOFU schema pinning. |
| [Policy Reference](https://github.com/BRKCoruk/intentguard/blob/main/docs/policy-reference.md) | Strict `extra="forbid"` schema, `no_access_paths` vs `protected_paths`, `tool_guard` & monotonic MCP `annotations`, `allowed_domains`, monotonic `per_server_overrides`, and `policy check` / `explain`. |
| [Operations, HITL & Audit](https://github.com/BRKCoruk/intentguard/blob/main/docs/operations-and-siem.md) | Loopback dashboard hardening (`Host`/`Origin`/`dashboard.token`/`request_hash`), `--dashboard-connect`, `session reset`, SQLite WAL concurrency, `audit --json`, and `audit verify`. |
| [Benchmarks & Security Evaluation](https://github.com/BRKCoruk/intentguard/blob/main/docs/benchmarks.md) | Reproducible zero-network latency benchmarks (`p50`/`p95`/`p99`) and the 36-attack / 15-benign deterministic regression suite. |

## License

Distributed under the [MIT License](https://github.com/BRKCoruk/intentguard/blob/main/LICENSE).
