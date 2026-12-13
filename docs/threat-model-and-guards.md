# Threat Model & Guards

[Back to README](../README.md) · [Architecture](architecture.md) · [Policy Reference](policy-reference.md) · [Operations & Audit](operations-and-siem.md)

## Threat Model & Security Scope

When an AI agent reads external content or sensitive local files, subsequent tool calls can be steered to alter workspace files or exfiltrate secrets. IntentGuard reduces these risks deterministically at the MCP layer:

- **Indirect prompt injection:** Content fetched from external network tools, `http(s)://` resources, `untrusted_patterns` paths, or files previously written while tainted marks the session as `UNTRUSTED_INPUT`. File writes then require explicit approval (`ASK_USER`), and external network calls or risky shell compositions are blocked (`DENY`).
- **Sensitive data exfiltration:** Reading files matching `sensitive_file_patterns` or triggering PEM / `.git/config` credential detection marks the session as `SECRET_TAINT`. Secrets are registered as canary fingerprints and checked across all outbound calls.
- **Encoding & chunking obfuscation:** Outbound payloads are normalized for invisible Unicode and decoded through a bounded multi-layer BFS decoder, delimiter-insensitive matching, and an 8 KB `SECRET_TAINT` ring buffer.
- **Tool schema rug-pull attacks:** First-seen tool definitions (`name`, `description`, `inputSchema`, `annotations`) are SHA-256 pinned in SQLite (TOFU); later mutations trigger `TOOL_SCHEMA_DRIFT`.
- **Shell & command injection:** Token/stage-based shell inspection evaluates pipes, subshells, redirects, `eval`, backticks, process substitution, interpreter flags, brace/glob/`$HOME` expansion, and tainted-artifact execution, with a strict `SECRET_TAINT` allowlist by default.
- **Path traversal & self-protection:** Filesystem paths are canonicalized before policy evaluation. Workspace escapes (when `deny_workspace_escape: true`) and all accesses to `no_access_paths` are denied.

> [!IMPORTANT]
> **Security Scope Boundary:** IntentGuard is an **application-layer MCP proxy**, not an OS, kernel, or container sandbox. It does not strip operating-system privileges from MCP servers, cannot intercept out-of-band side channels outside MCP, and evaluates unknown custom tools only via their tool names, arguments, schemas, and `annotations`. Always run MCP servers with least privilege and review policies against your tools. See [SECURITY.md](../SECURITY.md) for supported versions and vulnerability reporting.

## Taint State Machine

`TaintStateMachine` (`src/intentguard/engine/state.py`) enforces three monotonically ordered taint levels per scope:

```
CLEAN (0)  ──▶  UNTRUSTED_INPUT (1)  ──▶  SECRET_TAINT (2)
```

- **Monotonic escalation:** Taint can escalate from `CLEAN` to `UNTRUSTED_INPUT` or `SECRET_TAINT`, and from `UNTRUSTED_INPUT` to `SECRET_TAINT`. It never downgrades automatically.
- **Irreversible `SECRET_TAINT`:** Once a session (or shared cross-server scope) reaches `SECRET_TAINT`, **no HITL approval can declassify it**. Both the Web HITL UI and backend (`TaintStateMachine.declassify()` and `AuditDB.resolve_approval()`) reject `DECLASSIFY` attempts on `SECRET_TAINT`.
- **Granular HITL choices:**
  - `Approve Once` (`ALLOW_ONCE`): Permits only the pending call and leaves session taint unchanged.
  - `Approve & Declassify` (`DECLASSIFY`): Available **only** under `UNTRUSTED_INPUT`; clears local taint and shared `UNTRUSTED_INPUT` taint (still fails closed if shared state has escalated to `SECRET_TAINT`).
  - `Approve & Re-pin` (`APPROVE_REPIN`): Used for `TOOL_SCHEMA_DRIFT`; updates the pinned schema hash without clearing any active taint.

## Multi-Layer Canary & Obfuscation Engine

Implemented in `src/intentguard/engine/canary.py` (`CanaryStore`):

### Extraction & Normalization

- **Zero-width Unicode stripping:** All ingested secrets and inspected outbound payloads strip `\u200b`, `\u200c`, `\u200d`, `\u2060`, and `\ufeff` before matching.
- **High-entropy extraction (`extract`):** Scans tool responses for `[A-Za-z0-9_+/=-]{20,}` tokens (splitting `key=value` on `=`) with `min_length=20` and Shannon entropy `min_entropy >= 3.5`.
- **Strong canary variants:** Every strong canary registers lowercase, reversed, Base64 (padded and unpadded), URL-safe Base64 (padded and unpadded), Base32 (padded and unpadded), ROT13, and Hex forms.

### Outbound Matching & Bounded BFS Decoder

Outbound inspection inspects full payloads, extracted HTTP(S) URL query parameter values (`parse_qsl`), and embedded Base64, Base32, Hex (`0x` / colon-delimited), and URL-percent-encoded token candidates:

- **Bounded BFS decoder (`_resolve_variants`):** Expands candidates up to **`max_depth = 3`** and **`max_variants = 64`** across chained URL-decoding (`unquote`), Base64 / unpadded URL-safe Base64, Base32, Hex, string reversal, and ROT13 / case variants.
- **Delimiter-insensitive matching:** Secrets of **24+ characters** also generate a separator-stripped lowercase fingerprint (removing whitespace, `.`, `-`, `_`, `:`, `,`, `|`, `/` when at least 16 characters remain), catching secrets split by formatting characters.
- **Chunked exfiltration detection (`SECRET_TAINT`):**
  - Maintains an **8 KB (`8192`-byte)** per-scope outbound ring buffer (`_outbound_buffers`) plus per-field ring buffers (`_outbound_field_buffers`), matching full combined buffers directly and running BFS decoding over the trailing 512 bytes.
  - High-entropy canaries (`entropy >= 3.5`) and `scan_secrets()` detections also index **12-character** lowercase sliding chunks (`_CHUNK_LENGTH = 12`, up to `512` chunks per canary) matched under `SECRET_TAINT`.

### False-Positive Filters

To avoid breaking normal developer workflows, `CanaryStore` filters out common non-secret tokens:

- Contextless 40-char (SHA-1) and 64-char (SHA-256) hex digests and standard UUIDs (unless within ±48 chars of secret keywords like `secret`, `token`, `key`, or `password`).
- Multi-segment file paths and source/config extensions (e.g., `.py`, `.ts`, `.json`, `.yaml`, `.md`).
- Scoped npm-style package names (`@scope/package` or `@scope/package@version`).
- Trivial literals (`true`, `false`, `null`, `yes`, `no`, `localhost`), common placeholders (`pass`, `password`, `passwd`, `changeme`, `example`, `placeholder`, `your_password`, `token`, `secret`), repeated single-character strings (8+ identical chars), and known AWS documentation example keys (`AKIAIOSFODNN7EXAMPLE`, `AKIAI44QH8DHBEXAMPLE`, `ASIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`).

## Format-Aware Secret Parsers (`extract_structured`)

When reading files matching `sensitive_file_patterns`, `CanaryStore.extract_structured()` parses structured credential formats (by filename/extension or content auto-detection) and registers **6+ character** non-trivial values:

| Format | Matched Filenames / Extensions |
|---|---|
| `dotenv` | `.env*`, `.npmrc`, `KEY=VALUE` lines |
| `ini` | `.ini`, `.cfg`, `.conf`, `.boto`, `.s3cfg`, `.pypirc`, `credentials` |
| `json` | `.json`, `.tfstate` |
| `yaml` | `.yaml`, `.yml` |
| `netrc` | `.netrc`, `_netrc` (`login`, `account`, `password`) |
| `pgpass` | `.pgpass`, `pgpass.conf` (`hostname:port:database:username:password`) |
| `tfvars` | `.tfvars` |

Values shorter than 20 characters or below `3.5` entropy are registered with word-boundary regex matching (`exact_only=True`) to avoid false positives; values with length ≥ 20 and entropy ≥ 3.5 are upgraded to full multi-variant strong canaries.

## Pattern-Based Secret Scanner (`secret_scanner`)

Controlled by `secret_scanner.enabled` (default `true`) and `secret_scanner.mark_taint` (`false` in `default_policy.yaml`, `true` in `strict_policy.yaml`), `CanaryStore.scan_secrets()` scans upstream tool responses (including `error` / `isError` responses), server notifications, and client replies to `elicitation/create` for curated high-confidence patterns:

- **AWS access keys:** `AKIA...` / `ASIA...` (ignoring known AWS documentation examples)
- **GitHub tokens:** `ghp_`, `gho_`, `ghs_`, `github_pat_`
- **Slack tokens:** `xox[baprs]-...`
- **Stripe live keys:** `sk_live_...`
- **OpenAI / Anthropic keys:** `sk-ant-...`, `sk-proj-...`, `sk-live-...`, `sk-...`
- **Google API keys:** `AIza...`
- **JWTs:** `eyJ... . eyJ... . ...`
- **PEM private keys:** `-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----` (also registers the normalized key body when ≥ 16 chars)
- **`.git/config` URL credentials:** Extracts embedded `https://user:password@...` passwords from `.git/config` reads (ignoring placeholders like `<token>`, `${TOKEN}`, `{{secret}}`).

Security behavior:

- **Redacted auditing:** Audit records log `SECRET_DETECTED` with the secret kind and a **12-character SHA-256 prefix digest**—never the raw secret.
- **Taint escalation:** Matches become chunk-eligible strong canaries immediately. PEM private keys and `.git/config` URL credentials **always** mark `SECRET_TAINT` even when `secret_scanner.mark_taint: false`; under `--profile strict`, any `secret_scanner` match escalates the session to `SECRET_TAINT`. External tool, prompt, and resource `error` / `isError` responses also mark `UNTRUSTED_INPUT` fail-closed.

## Cross-Server Taint & Salted `shared_canaries`

When multiple `intentguard wrap` or `intentguard proxy` processes share the same SQLite audit database and `cross_server_taint.enabled: true` (default, `ttl_seconds: 1800`):

- **Shared taint provenance:** `UNTRUSTED_INPUT` and `SECRET_TAINT` propagate across servers via `shared_taint` in `AuditDB` before every policy check. The database stores only the taint level, `origin_server`, `origin_tool`, a sanitized path or query/fragment-free URL summary (`origin_resource`), and a human-readable reason—never raw tool responses or raw secrets.
- **One-way salted HMAC-SHA256 `shared_canaries`:** Strong canaries (raw, lowercase, reversed, Base64 padded/unpadded, URL-safe Base64 padded/unpadded, Base32 padded/unpadded, ROT13, and Hex variants) are hashed with a local 32-byte salt (`hmac.new(salt, token, sha256)`) and stored in `shared_canaries` with a TTL.
- **`canary.salt` isolation:** Stored outside the workspace in the user-private runtime directory (`0700` dir, `0600` file, opened/created with `O_NOFOLLOW` symlink refusal) and protected by `no_access_paths`.
- **Cross-server leak prevention:** If Server A reads `.env`, Server B is blocked (`DENY`) even if it tries to exfiltrate that secret through a tool not listed in `external_network_tools` (such as `post_message` or `create_issue`). Setting `cross_server_taint.enabled: false` disables both shared taint and shared canaries.

## Token & Stage-Based Shell Guard

Implemented across `src/intentguard/shell_guard.py` and `src/intentguard/engine/shell_ast.py`, `shell_guard` parses commands for shell-like tools (`bash`, `sh`, `zsh`, `powershell`, `pwsh`, `cmd`, `exec`, `run_command`, `execute_command`, `terminal`) into tokens and pipeline stages:

### Path, Brace, Glob, and Variable Resolution

- **Brace expansion:** Explicit `{a,b}` and range `{1..5}` / `{a..z}` patterns are expanded before path evaluation.
- **Workspace glob resolution:** `*`, `?`, and `[...]` globs are resolved against the workspace filesystem up to a cap of **200 matches** (`_MAX_GLOB_EXPANSIONS = 200`); exceeding 200 matches yields `ASK_USER`. When a glob matches zero files, text-based `no_access_paths`, `protected_paths`, and `sensitive_file_patterns` checks (including `?` wildcards) still run as a fallback.
- **Home & variable handling:** `~`, `$HOME`, and `${HOME}` are expanded safely (including Windows drive paths). Unresolved variables (`$VAR`, `${VAR}`) or command substitutions (`$(...)`) in path positions return `ASK_USER` when `CLEAN` and `DENY` when tainted.

### Dynamic Execution, Interpreters & High-Risk Constructs

- **Dynamic shell execution:** Variable commands (`$X`, `${X}`), `eval`, backticks (`` `...` ``), and process substitution (`<(...)`, `>(...)`) yield `ASK_USER` when `CLEAN` and `DENY` when tainted.
- **Interpreter flag & script parsing:** Table-driven option parsing (`INTERPRETER_OPTIONS_WITH_VALUES` + `_INTERPRETER_INLINE_FLAGS`) skips value-taking flags (such as `-W`, `-X`, `-r`/`--require`/`--import`/`--loader`, `-I`, `-M`, `-d`) and inspects combined short flags to detect both inline execution flags and script file arguments across `python`/`python2`/`python3`/`py`, `node`, `npx`, `deno`, `bun`, `perl`, `ruby`, `php`, `lua`, `Rscript`, `bash`, `sh`, `zsh`, `powershell`/`pwsh`, and `cmd`.
- **High-risk constructs:** `awk`/`gawk`/`mawk`/`nawk` invocations containing `system(`, `find` with `-exec`/`-execdir`/`-ok`/`-okdir`, and `xargs` are flagged as high-risk constructs.

### `SECRET_TAINT` Shell Allowlist Mode (Default)

By default, `shell_guard.secret_taint_mode: allowlist` is active. Every stage in a pipeline is evaluated independently:

- **Default allowed commands:** `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `rg`, `sort`, `uniq`, `diff`, `pwd`, `echo`, `stat`, `file`, `find`, and `git` subcommands `status`, `diff`, `log`, `show`.
- **Strict per-command flag guards:**
  - `find`: blocks `-exec`, `-execdir`, `-ok`, `-okdir`, `-delete`, `-fls`, `-fprint*`, `-l`, `-h`, `-follow`.
  - `git`: blocks `-c`, `--config-env`, `--exec-path`, `--ext-diff`, `--output`, and network/write subcommands (`push`, `remote`, `fetch`, `pull`, `clone`, `submodule`, `ls-remote`, `send-email`).
  - `rg`: blocks `--pre`, `--hostname-bin`, and `-L`/`--follow`.
  - `grep` / `egrep` / `fgrep`: blocks `-R`/`--dereference-recursive`.
  - `sort`: blocks `-o`, `--compress*`, `--out*`.
  - **Environment overrides:** Blocks dangerous environment variables (`LD_*`, `DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`, etc.) in stage prefixes.
- **Unlisted vs hard-deny:** Unlisted binaries, path-qualified executables (`./script`, `/usr/bin/python`), and interpreters follow `shell_guard.secret_taint_unlisted` (`DENY` by default, or `ASK_USER`). Subshells, backticks, `eval`, process substitution, variable commands, `xargs`, high-risk constructs, and unparseable commands are **always hard-denied** under `SECRET_TAINT`.

### Dirty Artifact Execution Blocking

`ProvenanceTracker` records files written while a session is tainted (`is_tainted_artifact`). Attempting to execute a tainted artifact via an interpreter, `bash`/`sh`, `source`/`.`, or direct execution (`./artifact`) is blocked with `DENY` under `SECRET_TAINT` and requires `ASK_USER` approval under `UNTRUSTED_INPUT`.

## TOFU Tool Schema Pinning (`tool_pinning`)

Implemented across `Interceptor` and `AuditDB`:

1. On the first `tools/list` response for a given `server_id`, IntentGuard computes a canonical JSON representation of `{name, description, inputSchema, annotations}` (sorted keys, `allow_nan=False`), hashes it with SHA-256, and stores the pin in SQLite.
2. On subsequent `tools/list` calls (or `tools/call` after drift is recorded), any hash change is logged as `TOOL_SCHEMA_DRIFT`.
3. During drift, conservative pinned unsafe annotations (such as `openWorldHint: true` or `destructiveHint: true`) are preserved rather than silently downgraded.
4. Depending on `tool_pinning.on_drift`:
   - `ASK_USER` (default): Presents old vs. new description/schema diff in Web HITL with `Approve & Re-pin` (updates the pinned hash only; does **not** clear session taint) or `DENY`.
   - `DENY`: Immediately rejects calls to drifted tools.
