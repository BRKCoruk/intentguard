# Policy Reference

[Back to README](../README.md) · [Architecture](architecture.md) · [Threat Model & Guards](threat-model-and-guards.md) · [Operations & SIEM](operations-and-siem.md)

## Default Policy Loading & Built-In Profiles

By default, IntentGuard loads the packaged policy from [`src/intentguard/policies/default_policy.yaml`](../src/intentguard/policies/default_policy.yaml). A file in the working directory is **not** auto-selected; to use a custom policy, pass `--policy PATH` explicitly.

IntentGuard also ships two built-in policy profiles selectable via `--profile {default,strict}` on `wrap`, `proxy`, `install`, `doctor`, `policy check`, `policy explain`, and `policy replay` (mutually exclusive with `--policy`):

| Setting | `default` (`default_policy.yaml`) | `strict` (`strict_policy.yaml`) | Effect |
|---|---|---|---|
| `tool_guard.secret_taint_mode` | `denylist` | `allowlist` | In `strict`, only allowlisted read-only tools (or tools annotated with `readOnlyHint: true`, `openWorldHint: false`, and not `destructiveHint: true`) are allowed during `SECRET_TAINT`; all unlisted third-party tools fail closed with `DENY`. |
| `tool_pinning.on_drift` | `ASK_USER` | `DENY` | In `strict`, any `tools/list` schema/description drift is rejected immediately with `TOOL_SCHEMA_DRIFT_DENIED` instead of prompting for HITL re-pinning. |
| `shell_guard.secret_taint_mode` | `allowlist` | `allowlist` | Enforces read-only shell command allowlisting under `SECRET_TAINT` in both profiles. |
| `no_access_paths` & `protected_paths` | Protected | Protected | Identical self-protection rules across both profiles. |

Both repository root copies ([`policies/default_policy.yaml`](../policies/default_policy.yaml) and [`policies/strict_policy.yaml`](../policies/strict_policy.yaml)) and their packaged equivalents under `src/intentguard/policies/` are kept byte-identical and verified by automated tests and CI.

## Strict Schema Validation (`extra="forbid"`)

`PolicyConfig` (`src/intentguard/engine/policy_engine.py`) and all sub-configuration models (`ToolPinningConfig`, `CrossServerTaintConfig`, `SecretScannerConfig`, `ToolGuardConfig`, `ShellGuardConfig`, `ServerPolicyOverride`, `ToolGuardOverride`, `ShellGuardOverride`) are Pydantic v2 models configured with `ConfigDict(extra="forbid")`:

- Unknown or misspelled policy keys fail fast during policy loading and `intentguard policy check` instead of being silently ignored.
- Older policy files that omit newer optional sections (`tool_guard`, `shell_guard`, `secret_scanner`, `allowed_domains`, `per_server_overrides`, etc.) remain backward-compatible and load with safe defaults.

## Policy Keys & Defaults

### `no_access_paths` vs `protected_paths`

| Key | Default Patterns | Behavior |
|---|---|---|
| `no_access_paths` | `policies/**`, `.intentguard/**`, `~/.intentguard/run/**`, `**/dashboard.token`, `**/canary.salt`, `**/audit.sqlite3*` | Blocks **all** access—reads, writes, `resources/read`, `resources/subscribe`, and shell arguments—with `DENY` regardless of tool name or `readOnlyHint`. |
| `protected_paths` | `policies/**`, `.intentguard/**` | Blocks **write/edit/move/delete** operations with `DENY`, even when the session is `CLEAN`. |

In addition to static YAML patterns, `PolicyEngine` dynamically protects:
- `.intentguard/**` (always appended to both `no_access_paths` and `protected_paths`)
- The active `--policy` file path (read/write denied in `no_access_paths`, write denied in `protected_paths`)
- The active `--db` SQLite path and its `-wal`, `-shm`, and `-journal` sidecars (`no_access_paths`)
- The active `--audit-jsonl` SIEM sink path (`no_access_paths` and `protected_paths`)
- The user-private runtime root (`dashboard_runtime_root()`), per-workspace token directory (`dashboard_token_dir()`), and `~/.intentguard/run/**` (`no_access_paths`)

### `deny_workspace_escape`

- **Default:** `true`
- Canonicalizes filesystem paths (resolving symlinks and `..`) and denies tool or shell access targeting paths outside the workspace.

### `sensitive_file_patterns`

Matches canonicalized paths and triggers `SECRET_TAINT` + structured/high-entropy canary extraction on reads:

- **Env & keys:** `*.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`
- **Extensionless secret files (`noext:<glob>`):** `noext:*secret*`, `noext:*credential*`, `noext:*_token*`, `.token`, `noext:*password*` (matches basenames without extensions like `my_secret_file` or `db_password` while avoiding false-positive tainting on source files such as `password_validator.py` or `test_secret_scanner.py`)
- **Secret/token/credential data & config extensions:** `*secret*.{json,yaml,yml,toml,ini,cfg,conf,txt,env*,xml,properties}`, `*credential*.*`, `*token*.*`, `*password*.*` over config/data extensions
- **SSH, cloud, & developer configs:** `id_rsa*`, `id_ed25519*`, `**/.ssh/**`, `**/.aws/**`, `**/.kube/**`, `**/.docker/config.json`, `**/.git-credentials`, `**/.npmrc`, `**/.pypirc`, `**/.config/gh/hosts.yml`, `kubeconfig`, `*service-account*.json`, `.vault-token`, `.s3cfg`, `.boto`, `**/.gnupg/**`
- **Databases, vaults, & IaC:** `*.sqlite*`, `*.db`, `.netrc`, `.pgpass`, `*.tfvars`, `*.tfstate`, `*.kdbx`, `*.keystore`, `*.jks`

Reads of `.git/config` are also scanned by `secret_scanner` for embedded HTTP(S) remote URL credentials.

### `untrusted_patterns`

Paths matching these patterns escalate the session to `UNTRUSTED_INPUT` on read:

`**/untrusted/**`, `**/downloads/**`, `**/tmp/**`, `**/temp/**`, `**/attachments/**`, `**/.cache/**`, `**/external/**`, `*external*.{txt,json,xml,html,md,csv,eml,msg}`, `*.eml`, `*.msg` (scoped so source files like `src/cache/redis.py` or `src/external_api.py` remain `CLEAN`)

### `external_network_tools`

Case-insensitive `fnmatch` patterns identifying external network tools (`CLEAN` → `ASK_USER`, tainted → `DENY`, responses mark `UNTRUSTED_INPUT`):

`fetch*`, `*http*`, `curl`, `wget`, `*web_search*`, `*browser*`, `*playwright*`, `*puppeteer*`, `*send_email*`, `*slack*`

### `allowed_domains`

- **Default:** `[]`
- When empty (`[]`), legacy external network behavior applies.
- When populated, IntentGuard validates every URL host in external network calls (`external_network_tools` or `openWorldHint: true`) and HTTP(S) `resources/read` requests:
  - Supports case-insensitive exact hostnames, valid IP literals, and `*.example.com` subdomain wildcards (patterns must be bare ASCII hosts or `*.<domain>` without schemes, paths, ports, credentials, or single-label wildcards).
  - Unparseable URLs, non-HTTP(S) schemes, missing/non-ASCII hosts, `user:pass@` or `\` in authority, invalid ports, and unlisted domains are **denied fail-closed** even in `CLEAN` state.
- **Precedence:** `UNTRUSTED_INPUT`, `SECRET_TAINT`, and canary detections are always evaluated **before** `allowed_domains`—an allowlisted domain cannot be used to exfiltrate data from a tainted session.

### `tool_guard` & MCP `annotations`

```yaml
tool_guard:
  secret_taint_mode: denylist   # denylist | allowlist
  secret_taint_unlisted: DENY   # DENY | ASK_USER
  respect_annotations: true
  secret_taint_allowed_tools:
    - "read_file"
    - "read_text_file"
    - "read_multiple_files"
    - "read_media_file"
    - "list_directory"
    - "list_dir"
    - "directory_tree"
    - "search_files"
    - "get_file_info"
```

- **`secret_taint_mode`:** Defaults to `denylist` for backward compatibility. When set to `allowlist`, only tools matching `secret_taint_allowed_tools` (or non-write tools explicitly annotated with `readOnlyHint: true`, `openWorldHint: false`, and not `destructiveHint: true`) are allowed under `SECRET_TAINT`; all other non-shell tools receive `secret_taint_unlisted` (`DENY` or `ASK_USER`).
- **`respect_annotations` (default `true`):** Integrates MCP `annotations` learned and pinned from `tools/list` (preserving conservative pinned unsafe hints if `TOOL_SCHEMA_DRIFT` occurs):
  - `openWorldHint: true` → Treated as an external network tool even if absent from `external_network_tools` (`CLEAN` → `ASK_USER`, tainted → `DENY`, response escalates session to `UNTRUSTED_INPUT`).
  - `destructiveHint: true` → `UNTRUSTED_INPUT` → `ASK_USER`; `SECRET_TAINT` → `DENY`.
  - `readOnlyHint: true` → **NEVER** relaxes `no_access_paths`, `protected_paths`, workspace escape, canary checks, or `shell_guard`; in `tool_guard.secret_taint_mode: allowlist`, it **never** grants silent `ALLOW` on its own without an explicit `openWorldHint: false`.

### `shell_guard`, `risky_commands`, & `shell_interpreters`

- **`shell_guard.enabled`** (`true`): Enables token/stage-based shell command analysis.
- **`shell_guard.tool_names`**: `bash`, `sh`, `zsh`, `powershell`, `pwsh`, `cmd`, `exec`, `run_command`, `execute_command`, `terminal`.
- **`shell_guard.command_keys`**: `command`, `cmd`, `script`, `input`.
- **`shell_guard.high_risk_binaries`**: `curl`, `wget`, `nc`, `ncat`, `netcat`, `scp`, `sftp`, `ssh`, `base64`, `xxd`, `certutil`, `invoke-webrequest`, `iwr`, `irm`, `xargs`.
- **`shell_guard.block_chaining_when_tainted`** (`true`): Blocks chained shell pipelines/operators when tainted (`ASK_USER` under `UNTRUSTED_INPUT`, `DENY` under `SECRET_TAINT`).
- **`shell_guard.secret_taint_mode`** (`allowlist` | `denylist`, default `allowlist`): Restricts `SECRET_TAINT` shell calls to `secret_taint_allowed_commands`.
- **`shell_guard.secret_taint_unlisted`** (`DENY` | `ASK_USER`, default `DENY`).
- **`shell_guard.secret_taint_allowed_commands`**: `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `rg`, `sort`, `uniq`, `diff`, `pwd`, `echo`, `stat`, `file`, `find`, `git status`, `git diff`, `git log`, `git show`.
- **`risky_commands`**: `rm`, `sudo`, `mkfs`, `dd`, `shutdown`, `reboot`, `format`, `del`, `remove-item`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `netcat`, `certutil`, `bitsadmin`, `iwr`, `irm`, `invoke-webrequest`, `invoke-restmethod`.
- **`shell_interpreters`**: Mapping of interpreter binary to inline execution flags (`python`/`python3`/`py`: `[-c, -m]`; `node`: `[-e, --eval, -p, --print]`; `npx`: `[-y, --yes]`; `deno`: `[eval, run]`; `bun`: `[-e, --eval, -p, --print, run]`; `perl`: `[-e, -E]`; `ruby`: `[-e]`; `php`: `[-r, -R, -B, -E]`; `lua`: `[-e]`; `Rscript`: `[-e]`; `bash`/`sh`/`zsh`: `[-c]`; `powershell`/`pwsh`: `[-c, -command, -e, -en, -enc, -encodedcommand]`; `cmd`: `[/c]`).

### `secret_scanner`, `tool_pinning`, & `cross_server_taint`

- **`secret_scanner`**: `enabled: true`, `mark_taint: false` in `default_policy.yaml` (`mark_taint: true` in `strict_policy.yaml`; note PEM private keys and `.git/config` URL credentials always mark `SECRET_TAINT`).
- **`tool_pinning`**: `enabled: true`, `on_drift: ASK_USER` (`ASK_USER` | `DENY`).
- **`cross_server_taint`**: `enabled: true`, `ttl_seconds: 1800` (must be `>= 1`).

### `per_server_overrides`

- **Default:** `{}`
- Keyed by `--server-name` (matched case-insensitively; blank or duplicate case-insensitive keys are rejected).
- Supported override fields: `allowed_domains`, additive `external_network_tools`, additive `sensitive_file_patterns`, `tool_guard`, and `shell_guard`.

**Monotonic tightening guarantees** (enforced at Pydantic validation and in `PolicyEngine.effective_config()`):
- Overrides **cannot** relax `no_access_paths`, `protected_paths`, `deny_workspace_escape`, or `SECRET_TAINT` immutability.
- Overrides **cannot** weaken global `enabled: true` → `false`, `block_chaining_when_tainted: true` → `false`, `respect_annotations: true` → `false`, `secret_taint_mode: allowlist` → `denylist`, or `secret_taint_unlisted: DENY` → `ASK_USER`.
- When global `allowed_domains` is non-empty, **both** the global list and the server's `allowed_domains` list must match (intersection semantics).
- When global `tool_guard` or `shell_guard` is in `allowlist` mode, any server-level `secret_taint_allowed_tools` or `secret_taint_allowed_commands` is intersected with the global allowlist.

Example:

```yaml
allowed_domains:
  - "api.github.com"
  - "*.slack.com"

per_server_overrides:
  github:
    allowed_domains:
      - "api.github.com"
    tool_guard:
      secret_taint_mode: allowlist
      secret_taint_allowed_tools: []
```

## Policy CLI: `policy check`, `policy explain` & `policy replay`

Validate YAML syntax, strict `extra="forbid"` schema compliance, and policy hygiene warnings before starting any server:

```console
intentguard policy check
intentguard policy check --profile strict
intentguard policy check --policy path/to/custom-policy.yaml
```

`policy check` emits non-fatal `WARNING:` diagnostics for:
- Empty `no_access_paths`
- Overly broad `sensitive_file_patterns` (`*`, `**`, `**/*`, `*.*`, `*token*`, `*key*`, `*auth*`, `*pass*`)
- Duplicate, single-label wildcard (`*.com`), or shadowed entries in `allowed_domains`
- Server override `allowed_domains` entries that cannot intersect global `allowed_domains`
- Server override `shell_guard.secret_taint_allowed_commands` entries absent from the global allowlist (which are ignored)

Simulate a deterministic dry-run decision (`--json` supported) without starting an MCP server, writing to `AuditDB`, or making network calls:

```console
intentguard policy explain --policy path/to/custom-policy.yaml --tool fetch --args '{"url":"https://api.github.com/repos"}' --state CLEAN --server-name github
intentguard policy explain --tool bash --action shell --command "cat .env" --state SECRET_TAINT --json
```

Supported `intentguard policy explain` flags:
- `--policy PATH` or `--profile {default,strict}` (mutually exclusive; defaults to packaged `default` policy)
- `--tool NAME` (required)
- `--action {tool_call,read_file,write_file,shell}` (default: `tool_call`)
- `--args JSON` (JSON object of tool arguments)
- `--path PATH` (target path for file actions)
- `--command CMD` (shell command string for shell actions)
- `--state {CLEAN,UNTRUSTED_INPUT,SECRET_TAINT}` (default: `CLEAN`)
- `--server-name NAME` (for `per_server_overrides` lookup)
- `--annotations JSON` (JSON object of MCP tool annotations)
- `--json` (machine-readable output including `matched_rule` and `metadata`)

Replay recorded `approval_events` from a SQLite `AuditDB` (strictly read-only `?mode=ro`) or a JSONL trace offline against a candidate policy, optionally comparing decisions against a baseline policy (`newly_blocked`, `newly_allowed`):

```console
intentguard policy replay --profile strict --baseline-profile default --db .intentguard/audit.sqlite3
intentguard policy replay --policy path/to/candidate.yaml --input trace.jsonl --limit 500 --json
```

Supported `intentguard policy replay` flags:
- `--policy PATH` or `--profile {default,strict}` (candidate policy; mutually exclusive)
- `--baseline-policy PATH` or `--baseline-profile {default,strict}` (optional comparison baseline; mutually exclusive)
- `--db PATH` or `--input PATH` (read-only SQLite `AuditDB` vs JSONL request trace; mutually exclusive, defaults to `<workspace>/.intentguard/audit.sqlite3`)
- `--workspace PATH` (workspace root used for canonical policy evaluation; defaults to current working directory)
- `--limit N` (maximum number of events to replay, default `200`)
- `--json` (structured report with counts, `newly_blocked`, `newly_allowed`, and per-event decision diffs)
