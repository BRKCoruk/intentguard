# Security Policy

## Supported Versions

Only the following release series receive active security fixes:

| Version | Status |
|---|---|
| `0.9.x` | Supported |
| `< 0.9.0` | Unsupported |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Report vulnerabilities privately via GitHub Security Advisories:
- <https://github.com/BRKCoruk/intentguard/security/advisories/new>

When possible, include:
- The affected IntentGuard version and transport/mode (`wrap` stdio, `proxy` Streamable HTTP / Legacy SSE, `dashboard`, or OS sandbox)
- Minimal policy YAML, client config, or proof-of-concept reproducing the issue
- Expected fail-closed decision vs. observed behavior and security impact

We aim to acknowledge reports within **72 hours (3 business days)** and coordinate disclosure until a fix is released.

## Threat Model Summary

IntentGuard (`intentguard-mcp`) is a local, deterministic security proxy between AI agents and MCP servers.

### In-Scope Risks
- **Policy & decision bypasses:** Any ambiguous, malformed, or failing input producing silent `ALLOW` instead of fail-closed `DENY` or `ASK_USER`.
- **Taint & declassification bypasses:** Relaxing `SECRET_TAINT` via HITL approvals, cross-session resets, error/notification channels, or cross-server taint smuggling.
- **Canary, secret-scanner & obfuscation bypasses:** Exfiltrating sensitive files, `.git/config` credentials, `secret_scanner` hits, encoded/split payloads, or shared cross-server `shared_canaries`.
- **Self-protection violations (`no_access_paths` / `protected_paths`):** Agents reading or modifying policy YAML files, the active SQLite audit database, `dashboard.token`, `dashboard.proxy.token`, `canary.salt`, or `audit.hmac.key`.
- **Shell injection (`shell_guard`):** AST/token parser bypasses, interpreter inline flags, brace/glob expansion, or escaping `SECRET_TAINT` allowlist constraints.
- **Transport, Dashboard HITL & Audit integrity:** Non-loopback accidental exposure, `Host`/`Origin`/token/CSRF bypasses, `request_hash` tampering, `TOOL_SCHEMA_DRIFT`, JSON-RPC smuggling/batching, or audit-chain tampering.

### Out-of-Scope & Known Boundaries
- IntentGuard is primarily an application-layer MCP security proxy (`--sandbox auto|strict` adds optional Linux `bwrap` / macOS `sandbox-exec` isolation for wrapped stdio servers; Windows and `--sandbox off` rely on host process isolation).
- Malicious processes running with the same local user or `root` privileges outside the MCP transport can access host files and processes independently.
- Tool semantics without explicit policy definitions can only be evaluated using tool names, pinned schemas, and MCP `annotations`.

## Security Invariants

1. **Fail-closed:** Ambiguous, unparseable, or erroring security checks resolve to `DENY` or `ASK_USER`—never silent `ALLOW`.
2. **Immutable `SECRET_TAINT`:** No HITL approval (`ALLOW_ONCE`, `DECLASSIFY`, `APPROVE_REPIN`) can declassify a `SECRET_TAINT` session.
3. **Deterministic evaluation:** No LLM is ever placed in the security decision path; every decision follows deterministic policy, AST, and canary rules.
4. **Self-protection:** Policy files, audit DBs, salts, HMAC keys, and dashboard/proxy tokens are unreachable by wrapped agents.
5. **Loopback isolation by default:** Both the HITL dashboard and `intentguard proxy` bind strictly to `127.0.0.1` by default (non-loopback proxy binding requires explicit `--allow-non-loopback`), enforcing `Host`, `Origin`, token separation, and cryptographic `request_hash` binding.
