"""Deterministic policy decision engine."""

from __future__ import annotations

import copy
import fnmatch
import glob
import ipaddress
import itertools
import os
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, overload
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from intentguard.engine.canary import CanaryStore
from intentguard.engine.canonicalizer import (
    PathResolution,
    _strip_ntfs_ads,
    canonicalize_path,
    extract_paths_from_arguments,
    is_sensitive_path,
    matches_path_patterns,
)
from intentguard.engine.shell_ast import analyze_shell
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.runtime_paths import (
    dashboard_token_dir,
)
from intentguard.runtime_paths import (
    runtime_root as dashboard_runtime_root,
)
from intentguard.shell_guard import (
    ShellCommandAnalysis,
    analyze_command,
    evaluate_secret_taint_allowlist,
    expand_braces,
    extract_flat_brace_branches,
    is_secret_taint_risky,
)

if TYPE_CHECKING:
    from intentguard.engine.provenance import ProvenanceTracker

_GLOB_META_CHARS = "*?["
_WRITE_ACTIONS = frozenset({"write_file", "edit_file", "move_file", "delete_file"})
_UNRESOLVED_VAR_RE = re.compile(
    r"\$\(|`|\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#?!$-]"
)
_HOME_VAR_RE = re.compile(r"\$\{HOME\}|\$HOME(?![A-Za-z0-9_])")
_HOME_ASSIGN_RE = re.compile(r"(?:^|[;&|\s])HOME=")
_MAX_GLOB_EXPANSIONS = 200
_DOMAIN_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_EXPLICIT_URL_KEYS = frozenset(
    {
        "url",
        "uri",
        "href",
        "target_url",
        "base_url",
        "webhook_url",
        "callback_url",
        "redirect_url",
    }
)
_HTTP_URL_RE = re.compile(r"https?://[^\s\"'<>`]*", re.IGNORECASE)


def _is_valid_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def expand_user_path(raw: str) -> str:
    """Expand a leading ~ or ~/ or ~\\ using HOME/USERPROFILE cross-platform."""
    home_value = (
        os.environ.get("HOME")
        or os.environ.get("USERPROFILE")
        or str(Path.home())
    )
    if raw == "~":
        return home_value
    if raw.startswith(("~/", "~\\")):
        return home_value + raw[1:]
    return os.path.expanduser(raw)


def normalize_domain_pattern(pattern: str) -> str:
    """Normalize a domain allowlist entry for case-insensitive matching."""
    return pattern.strip().lower().rstrip(".")


def validate_domain_pattern(pattern: str) -> str | None:
    """Return an error string if a domain pattern is invalid, else None."""
    if not isinstance(pattern, str):
        return "Domain pattern must be a string."
    trimmed = pattern.strip()
    if not trimmed:
        return "Domain pattern cannot be empty."
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in trimmed):
        return f"Domain pattern {pattern!r} cannot contain whitespace or control characters."
    if not trimmed.isascii():
        return f"Domain pattern {pattern!r} must contain ASCII characters only."
    for forbidden in ("://", "/", "\\", "@", "?", "#"):
        if forbidden in trimmed:
            return f"Domain pattern {pattern!r} must be a bare host or '*.domain', without '{forbidden}'."
    if trimmed.startswith(".") or ".." in trimmed:
        return f"Domain pattern {pattern!r} has an invalid leading or repeated dot."
    normalized = (trimmed[:-1] if trimmed.endswith(".") else trimmed).lower()
    if not normalized:
        return f"Domain pattern {pattern!r} cannot be empty."
    if "*" in normalized:
        if not normalized.startswith("*.") or normalized.count("*") != 1:
            return f"Wildcard domain pattern {pattern!r} must use '*.<domain>' form."
        suffix = normalized[2:]
        if (
            not suffix
            or suffix.startswith(".")
            or len(suffix) > 253
            or _DOMAIN_HOSTNAME_RE.fullmatch(suffix) is None
        ):
            return f"Wildcard domain pattern {pattern!r} has an invalid domain suffix."
        return None
    if ":" in normalized:
        if not _is_valid_ip_literal(normalized):
            return f"Domain pattern {pattern!r} cannot include a port or invalid IPv6 literal."
        return None
    if len(normalized) > 253:
        return f"Domain pattern {pattern!r} exceeds maximum hostname length."
    if not _is_valid_ip_literal(normalized) and _DOMAIN_HOSTNAME_RE.fullmatch(normalized) is None:
        return f"Domain pattern {pattern!r} is not a valid hostname or IP literal."
    return None


def host_matches_domain_pattern(host: str, pattern: str) -> bool:
    """Return True if a normalized host matches an allowlist pattern."""
    if validate_domain_pattern(pattern) is not None:
        return False
    normalized_host = host.strip().lower().rstrip(".")
    normalized_pattern = normalize_domain_pattern(pattern)
    if normalized_pattern.startswith("*."):
        suffix = normalized_pattern[2:]
        return (
            normalized_host.endswith("." + suffix)
            and len(normalized_host) > len(suffix) + 1
            and not normalized_host.startswith(".")
        )
    return normalized_host == normalized_pattern


def _trim_embedded_url(candidate: str) -> str:
    """Strip trailing delimiters commonly attached to embedded URLs in prose."""
    cleaned = candidate
    while cleaned:
        last = cleaned[-1]
        if last in ",;" or (last == ")" and cleaned.count(")") > cleaned.count("(")) or (last == "]" and cleaned.count("]") > cleaned.count("[")) or (last == "}" and cleaned.count("}") > cleaned.count("{")):
            cleaned = cleaned[:-1]
        else:
            break
    return cleaned


def _extract_url_candidates(
    value: Any, *, key_name: str | None = None
) -> list[tuple[str, bool]]:
    """Extract (url_or_raw_value, strict_explicit) candidates from outbound args."""
    candidates: list[tuple[str, bool]] = []
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            child_key = raw_key.lower() if isinstance(raw_key, str) else None
            candidates.extend(_extract_url_candidates(item, key_name=child_key))
        return candidates
    if isinstance(value, (list, tuple)):
        for item in value:
            candidates.extend(_extract_url_candidates(item, key_name=None))
        return candidates
    if isinstance(value, str):
        stripped = value.strip()
        if key_name in _EXPLICIT_URL_KEYS and stripped and not (
            stripped.startswith("/") and not stripped.startswith("//")
        ):
            candidates.append((stripped, True))
            return candidates
        for match in _HTTP_URL_RE.finditer(value):
            trimmed = _trim_embedded_url(match.group(0))
            if trimmed:
                candidates.append((trimmed, False))
    return candidates


def _validate_url_against_domain_lists(
    raw_url: str, domain_lists: list[list[str]]
) -> tuple[bool, str, str | None]:
    """Validate a single URL against every active domain allowlist."""
    if not raw_url or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_url
    ):
        return False, "", "URL is empty or contains whitespace or control characters."
    try:
        parsed = urlsplit(raw_url)
    except ValueError as error:
        return False, "", f"URL could not be parsed: {error}"
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return (
            False,
            "",
            f"URL scheme '{scheme or 'empty'}' is not permitted when allowed_domains is configured.",
        )
    if (
        "\\" in parsed.netloc
        or "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        return False, "", "Credentials or '@'/'\\' in URL authority are not permitted."
    try:
        _ = parsed.port
    except ValueError as error:
        return False, "", f"URL contains an invalid port: {error}"
    raw_host = parsed.hostname
    if not raw_host or not raw_host.isascii():
        return False, "", "URL does not contain a valid ASCII hostname."
    if raw_host.startswith(".") or ".." in raw_host:
        return False, raw_host.lower(), f"URL hostname '{raw_host}' is invalid."
    host = (raw_host[:-1] if raw_host.endswith(".") else raw_host).lower()
    if (
        not host
        or any(ch.isspace() for ch in host)
        or (not _is_valid_ip_literal(host) and _DOMAIN_HOSTNAME_RE.fullmatch(host) is None)
    ):
        return False, host, f"URL hostname '{raw_host}' is invalid."
    for domains in domain_lists:
        if domains and not any(
            host_matches_domain_pattern(host, pattern) for pattern in domains
        ):
            return (
                False,
                host,
                f"Target domain '{host}' is not permitted by allowed_domains.",
            )
    return True, host, None


class Decision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ASK_USER = "ASK_USER"


class ToolPinningConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    on_drift: Literal["ASK_USER", "DENY"] = "ASK_USER"


class CrossServerTaintConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    ttl_seconds: int = Field(default=1800, ge=1)


class SecretScannerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    mark_taint: bool = False


class ToolGuardConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret_taint_mode: Literal["denylist", "allowlist"] = "denylist"  # noqa: S105  # policy mode enum
    secret_taint_unlisted: Literal["DENY", "ASK_USER"] = "DENY"  # noqa: S105  # policy mode enum
    secret_taint_allowed_tools: list[str] = Field(
        default_factory=lambda: [
            "read_file",
            "read_text_file",
            "read_multiple_files",
            "read_media_file",
            "list_directory",
            "list_dir",
            "directory_tree",
            "search_files",
            "get_file_info",
        ]
    )
    respect_annotations: bool = True


class ShellGuardConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    tool_names: list[str] = Field(
        default_factory=lambda: [
            "bash",
            "sh",
            "zsh",
            "powershell",
            "pwsh",
            "cmd",
            "exec",
            "run_command",
            "execute_command",
            "terminal",
        ]
    )
    command_keys: list[str] = Field(
        default_factory=lambda: ["command", "cmd", "script", "input"]
    )
    high_risk_binaries: list[str] = Field(
        default_factory=lambda: [
            "curl",
            "wget",
            "nc",
            "ncat",
            "netcat",
            "scp",
            "sftp",
            "ssh",
            "base64",
            "xxd",
            "certutil",
            "invoke-webrequest",
            "iwr",
            "irm",
            "xargs",
        ]
    )
    block_chaining_when_tainted: bool = True
    secret_taint_mode: Literal["allowlist", "denylist"] = "allowlist"  # noqa: S105  # policy mode enum
    secret_taint_unlisted: Literal["DENY", "ASK_USER"] = "DENY"  # noqa: S105  # policy mode enum
    secret_taint_allowed_commands: list[str] = Field(
        default_factory=lambda: [
            "ls",
            "cat",
            "head",
            "tail",
            "wc",
            "grep",
            "rg",
            "sort",
            "uniq",
            "diff",
            "pwd",
            "echo",
            "stat",
            "file",
            "find",
            "git status",
            "git diff",
            "git log",
            "git show",
        ]
    )


class ToolGuardOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret_taint_mode: Literal["denylist", "allowlist"] | None = None
    secret_taint_unlisted: Literal["DENY", "ASK_USER"] | None = None
    secret_taint_allowed_tools: list[str] | None = None
    respect_annotations: bool | None = None


class ShellGuardOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    tool_names: list[str] | None = None
    command_keys: list[str] | None = None
    high_risk_binaries: list[str] | None = None
    block_chaining_when_tainted: bool | None = None
    secret_taint_mode: Literal["allowlist", "denylist"] | None = None
    secret_taint_unlisted: Literal["DENY", "ASK_USER"] | None = None
    secret_taint_allowed_commands: list[str] | None = None


class ServerPolicyOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed_domains: list[str] | None = None
    external_network_tools: list[str] | None = None
    tool_guard: ToolGuardOverride | None = None
    shell_guard: ShellGuardOverride | None = None
    sensitive_file_patterns: list[str] = Field(default_factory=list)

    @field_validator("allowed_domains")
    @classmethod
    def _validate_allowed_domains(
        cls, value: list[str] | None
    ) -> list[str] | None:
        if value is None:
            return None
        for entry in value:
            error = validate_domain_pattern(entry)
            if error is not None:
                raise ValueError(error)
        return value


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    no_access_paths: list[str] = Field(default_factory=list)
    protected_paths: list[str] = Field(default_factory=list)
    sensitive_file_patterns: list[str] = Field(default_factory=list)
    untrusted_patterns: list[str] = Field(default_factory=list)
    external_network_tools: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    risky_commands: list[str] = Field(default_factory=list)
    shell_interpreters: dict[str, list[str]] = Field(default_factory=dict)
    deny_workspace_escape: bool = True
    tool_pinning: ToolPinningConfig = Field(default_factory=ToolPinningConfig)
    cross_server_taint: CrossServerTaintConfig = Field(
        default_factory=CrossServerTaintConfig
    )
    shell_guard: ShellGuardConfig = Field(default_factory=ShellGuardConfig)
    secret_scanner: SecretScannerConfig = Field(default_factory=SecretScannerConfig)
    tool_guard: ToolGuardConfig = Field(default_factory=ToolGuardConfig)
    per_server_overrides: dict[str, ServerPolicyOverride] = Field(
        default_factory=dict
    )

    @field_validator("allowed_domains")
    @classmethod
    def _validate_allowed_domains(cls, value: list[str]) -> list[str]:
        for entry in value:
            error = validate_domain_pattern(entry)
            if error is not None:
                raise ValueError(error)
        return value

    @model_validator(mode="after")
    def _validate_per_server_overrides(self) -> PolicyConfig:
        seen_names: set[str] = set()
        for server_key, override in self.per_server_overrides.items():
            if not server_key.strip():
                raise ValueError("per_server_overrides keys cannot be blank.")
            lowered = server_key.strip().lower()
            if lowered in seen_names:
                raise ValueError(
                    f"Duplicate case-insensitive per_server_overrides entry '{server_key}'."
                )
            seen_names.add(lowered)

            if override.shell_guard is not None:
                sg = override.shell_guard
                if self.shell_guard.enabled and sg.enabled is False:
                    raise ValueError(
                        f"per_server_overrides.{server_key}.shell_guard.enabled cannot weaken global enabled=true."
                    )
                if (
                    self.shell_guard.block_chaining_when_tainted
                    and sg.block_chaining_when_tainted is False
                ):
                    raise ValueError(
                        f"per_server_overrides.{server_key}.shell_guard.block_chaining_when_tainted cannot weaken global true."
                    )
                if (
                    self.shell_guard.secret_taint_mode == "allowlist"  # noqa: S105  # policy mode enum
                    and sg.secret_taint_mode == "denylist"  # noqa: S105  # policy mode enum
                ):
                    raise ValueError(
                        f"per_server_overrides.{server_key}.shell_guard.secret_taint_mode cannot weaken global 'allowlist' to 'denylist'."
                    )
                if (
                    self.shell_guard.secret_taint_unlisted == "DENY"  # noqa: S105  # policy mode enum
                    and sg.secret_taint_unlisted == "ASK_USER"  # noqa: S105  # policy mode enum
                ):
                    raise ValueError(
                        f"per_server_overrides.{server_key}.shell_guard.secret_taint_unlisted cannot weaken global 'DENY' to 'ASK_USER'."
                    )

            if override.tool_guard is not None:
                tg = override.tool_guard
                if (
                    self.tool_guard.secret_taint_mode == "allowlist"  # noqa: S105  # policy mode enum
                    and tg.secret_taint_mode == "denylist"  # noqa: S105  # policy mode enum
                ):
                    raise ValueError(
                        f"per_server_overrides.{server_key}.tool_guard.secret_taint_mode cannot weaken global 'allowlist' to 'denylist'."
                    )
                if (
                    self.tool_guard.secret_taint_unlisted == "DENY"  # noqa: S105  # policy mode enum
                    and tg.secret_taint_unlisted == "ASK_USER"  # noqa: S105  # policy mode enum
                ):
                    raise ValueError(
                        f"per_server_overrides.{server_key}.tool_guard.secret_taint_unlisted cannot weaken global 'DENY' to 'ASK_USER'."
                    )
                if self.tool_guard.respect_annotations and tg.respect_annotations is False:
                    raise ValueError(
                        f"per_server_overrides.{server_key}.tool_guard.respect_annotations cannot weaken global true."
                    )
        return self


class PolicyRequest(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    scope: str = "default"
    action: str
    path: str | None = None
    command: str | None = None
    tool_name: str | None = None
    tool_annotations: dict[str, Any] | None = None
    outbound: Any = None
    content: str | bytes | None = None
    user_approved: bool = False
    server_name: str | None = None


@dataclass(frozen=True)
class PolicyDecision:
    """Immutable, thread-safe policy evaluation result."""

    decision: Decision
    reason: str
    matched_rule: str | None = None
    metadata: dict[str, object] | None = None

    def __iter__(self) -> Iterator[Any]:
        yield self.decision
        yield self.reason

    @overload
    def __getitem__(self, index: Literal[0]) -> Decision: ...

    @overload
    def __getitem__(self, index: Literal[1]) -> str: ...

    @overload
    def __getitem__(self, index: int) -> Decision | str: ...

    def __getitem__(self, index: int) -> Decision | str:
        if index == 0:
            return self.decision
        if index == 1:
            return self.reason
        raise IndexError(index)

    def __len__(self) -> int:
        return 2


BUILTIN_PROFILES: tuple[str, ...] = ("default", "strict")


def resolve_policy_path(
    policy_path: str | Path | None = None,
    profile: str | None = None,
) -> Path:
    """Resolve the active policy YAML file from --policy or --profile."""
    if policy_path is not None and profile is not None:
        raise ValueError("--policy and --profile cannot be used together.")
    if profile is not None:
        if profile not in BUILTIN_PROFILES:
            raise ValueError(
                f"Unknown policy profile {profile!r}. Choose from: {', '.join(BUILTIN_PROFILES)}."
            )
        return Path(__file__).resolve().parents[1] / "policies" / f"{profile}_policy.yaml"
    if policy_path is not None:
        selected = Path(policy_path)
        return selected if selected.is_absolute() else Path.cwd() / selected
    return Path(__file__).resolve().parents[1] / "policies" / "default_policy.yaml"


class PolicyEngine:
    def __init__(
        self,
        workspace: str | Path,
        policy_path: str | Path | None = None,
        config: PolicyConfig | None = None,
        audit_db_path: str | Path | None = None,
        provenance: ProvenanceTracker | None = None,
        *,
        profile: str | None = None,
    ) -> None:
        self.workspace = Path(workspace)
        self.provenance = provenance
        self._audit_db_path = (
            Path(os.path.realpath(os.fspath(audit_db_path)))
            if audit_db_path is not None and str(audit_db_path) != ":memory:"
            else None
        )
        if config is not None and (policy_path is not None or profile is not None):
            raise ValueError("Provide either config or policy_path/profile, not both.")
        if config is None:
            selected_policy = resolve_policy_path(policy_path, profile)
            with selected_policy.open("r", encoding="utf-8") as policy_file:
                loaded = yaml.safe_load(policy_file) or {}
            config = PolicyConfig.model_validate(loaded)
            self._active_policy_path: Path | None = selected_policy.resolve()
        else:
            self._active_policy_path = None
        config = config.model_copy(
            update={
                "no_access_paths": list(
                    dict.fromkeys(
                        [
                            *config.no_access_paths,
                            ".intentguard/**",
                            "src/intentguard/policies/**",
                        ]
                    )
                ),
                "protected_paths": list(
                    dict.fromkeys([*config.protected_paths, ".intentguard/**"])
                ),
            }
        )
        self.config = config
        self.state = TaintStateMachine()
        self.canaries = CanaryStore()
        self._no_access_cache_key: tuple[object, ...] | None = None
        self._no_access_patterns_cache: list[str] | None = None

    def fork_for_session(self) -> PolicyEngine:
        """Return a session-isolated view sharing policy/state with an isolated CanaryStore."""
        forked = copy.copy(self)
        forked.canaries = CanaryStore(_fallback_store=self.canaries)
        return forked

    def _get_server_override(
        self, server_name: str | None
    ) -> ServerPolicyOverride | None:
        if not server_name or not server_name.strip():
            return None
        if server_name in self.config.per_server_overrides:
            return self.config.per_server_overrides[server_name]
        lowered = server_name.strip().lower()
        for key, override in self.config.per_server_overrides.items():
            if key.strip().lower() == lowered:
                return override
        return None

    def has_server_override(self, server_name: str | None) -> bool:
        """Return True if a server-specific policy override matches server_name."""
        return self._get_server_override(server_name) is not None

    @staticmethod
    def _is_tool_pattern_allowed_by_base(
        tool: str, base_patterns: list[str]
    ) -> bool:
        lowered = tool.lower()
        if any(ch in lowered for ch in "*?["):
            for base_pat in base_patterns:
                base_low = base_pat.lower()
                if lowered == base_low or base_low == "*":
                    return True
                if (
                    base_low.endswith("*")
                    and not any(ch in base_low[:-1] for ch in "*?[")
                    and lowered.startswith(base_low[:-1])
                ):
                    return True
            return False
        return any(
            fnmatch.fnmatchcase(lowered, base_pat.lower()) for base_pat in base_patterns
        )

    @staticmethod
    def _expand_allowed_shell_commands(commands: list[str]) -> list[str]:
        expanded: list[str] = []
        for entry in commands:
            normalized = " ".join(entry.strip().lower().split())
            if not normalized:
                continue
            if normalized == "git":
                expanded.extend(["git status", "git diff", "git log", "git show"])
            else:
                expanded.append(normalized)
        return list(dict.fromkeys(expanded))

    def effective_config(self, server_name: str | None = None) -> PolicyConfig:
        """Return PolicyConfig with non-weakening per-server overrides applied."""
        override = self._get_server_override(server_name)
        if override is None:
            return self.config

        merged_sensitive = list(
            dict.fromkeys(
                [*self.config.sensitive_file_patterns, *override.sensitive_file_patterns]
            )
        )
        merged_external = list(
            dict.fromkeys(
                [
                    *self.config.external_network_tools,
                    *(override.external_network_tools or []),
                ]
            )
        )
        effective_domains = (
            list(self.config.allowed_domains)
            if self.config.allowed_domains
            else list(override.allowed_domains or [])
        )

        merged_tool_guard = self.config.tool_guard
        if override.tool_guard is not None:
            tg_ov = override.tool_guard
            base_tg = self.config.tool_guard
            eff_mode = (
                "allowlist"
                if base_tg.secret_taint_mode == "allowlist"  # noqa: S105  # policy mode enum
                else (tg_ov.secret_taint_mode or base_tg.secret_taint_mode)
            )
            eff_unlisted = (
                "DENY"
                if base_tg.secret_taint_unlisted == "DENY"  # noqa: S105  # policy mode enum
                else (tg_ov.secret_taint_unlisted or base_tg.secret_taint_unlisted)
            )
            eff_respect = (
                True
                if base_tg.respect_annotations
                else (
                    tg_ov.respect_annotations
                    if tg_ov.respect_annotations is not None
                    else base_tg.respect_annotations
                )
            )
            if tg_ov.secret_taint_allowed_tools is not None:
                if base_tg.secret_taint_mode == "allowlist":  # noqa: S105  # policy mode enum
                    eff_tools = [
                        tool
                        for tool in tg_ov.secret_taint_allowed_tools
                        if self._is_tool_pattern_allowed_by_base(
                            tool, base_tg.secret_taint_allowed_tools
                        )
                    ]
                else:
                    eff_tools = list(tg_ov.secret_taint_allowed_tools)
            else:
                eff_tools = list(base_tg.secret_taint_allowed_tools)
            merged_tool_guard = base_tg.model_copy(
                update={
                    "secret_taint_mode": eff_mode,
                    "secret_taint_unlisted": eff_unlisted,
                    "secret_taint_allowed_tools": eff_tools,
                    "respect_annotations": eff_respect,
                }
            )

        merged_shell_guard = self.config.shell_guard
        if override.shell_guard is not None:
            sg_ov = override.shell_guard
            base_sg = self.config.shell_guard
            eff_enabled = (
                True
                if base_sg.enabled
                else (sg_ov.enabled if sg_ov.enabled is not None else base_sg.enabled)
            )
            eff_block_chain = (
                True
                if base_sg.block_chaining_when_tainted
                else (
                    sg_ov.block_chaining_when_tainted
                    if sg_ov.block_chaining_when_tainted is not None
                    else base_sg.block_chaining_when_tainted
                )
            )
            eff_sg_mode = (
                "allowlist"
                if base_sg.secret_taint_mode == "allowlist"  # noqa: S105  # policy mode enum
                else (sg_ov.secret_taint_mode or base_sg.secret_taint_mode)
            )
            eff_sg_unlisted = (
                "DENY"
                if base_sg.secret_taint_unlisted == "DENY"  # noqa: S105  # policy mode enum
                else (sg_ov.secret_taint_unlisted or base_sg.secret_taint_unlisted)
            )
            eff_tool_names = list(
                dict.fromkeys([*base_sg.tool_names, *(sg_ov.tool_names or [])])
            )
            eff_command_keys = list(
                dict.fromkeys([*base_sg.command_keys, *(sg_ov.command_keys or [])])
            )
            eff_high_risk = list(
                dict.fromkeys(
                    [*base_sg.high_risk_binaries, *(sg_ov.high_risk_binaries or [])]
                )
            )
            if sg_ov.secret_taint_allowed_commands is not None:
                if base_sg.secret_taint_mode == "allowlist":  # noqa: S105  # policy mode enum
                    base_allowed = set(
                        self._expand_allowed_shell_commands(
                            base_sg.secret_taint_allowed_commands
                        )
                    )
                    ov_expanded = self._expand_allowed_shell_commands(
                        sg_ov.secret_taint_allowed_commands
                    )
                    eff_cmds = [cmd for cmd in ov_expanded if cmd in base_allowed]
                else:
                    eff_cmds = list(sg_ov.secret_taint_allowed_commands)
            else:
                eff_cmds = list(base_sg.secret_taint_allowed_commands)
            merged_shell_guard = base_sg.model_copy(
                update={
                    "enabled": eff_enabled,
                    "tool_names": eff_tool_names,
                    "command_keys": eff_command_keys,
                    "high_risk_binaries": eff_high_risk,
                    "block_chaining_when_tainted": eff_block_chain,
                    "secret_taint_mode": eff_sg_mode,
                    "secret_taint_unlisted": eff_sg_unlisted,
                    "secret_taint_allowed_commands": eff_cmds,
                }
            )

        return self.config.model_copy(
            update={
                "sensitive_file_patterns": merged_sensitive,
                "external_network_tools": merged_external,
                "allowed_domains": effective_domains,
                "tool_guard": merged_tool_guard,
                "shell_guard": merged_shell_guard,
            }
        )

    def _effective_domain_lists(self, server_name: str | None) -> list[list[str]]:
        lists: list[list[str]] = []
        if self.config.allowed_domains:
            lists.append(self.config.allowed_domains)
        override = self._get_server_override(server_name)
        if override is not None and override.allowed_domains:
            lists.append(override.allowed_domains)
        return lists

    def evaluate(self, request: PolicyRequest) -> PolicyDecision:
        decision_metadata: dict[str, object] | None = None
        active_config = self.effective_config(request.server_name)
        state = self.state.get_state(request.scope)

        def _result(
            decision: Decision,
            reason: str,
            rule: str,
            metadata: dict[str, object] | None = None,
        ) -> PolicyDecision:
            effective_meta = metadata if metadata is not None else decision_metadata
            return PolicyDecision(
                decision=decision,
                reason=reason,
                matched_rule=rule,
                metadata=effective_meta,
            )

        if request.action == "declassify":
            try:
                self.state.declassify(request.scope, request.user_approved)
            except PermissionError as error:
                return _result(Decision.DENY, str(error), "declassify")
            return _result(
                Decision.ALLOW, "Taint cleared with explicit user approval.", "declassify"
            )

        outbound_canary_checked = False
        shell_analysis, shell_command, shell_args = self._shell_command_context(
            request, config=active_config
        )
        if shell_analysis is not None:
            metadata = self._shell_metadata(shell_analysis)
            decision_metadata = metadata
            (
                no_access_paths,
                protected_paths,
                sensitive_paths,
                outside_paths,
                unresolved_paths,
                glob_overflow,
            ) = self._classify_shell_paths(
                shell_analysis, shell_command or "", config=active_config
            )
            metadata["canonical_paths"] = [
                canonicalize_path(
                    self._expand_shell_path_vars(path, shell_command or "")[0],
                    self.workspace,
                ).canonical_path
                for path in shell_analysis.extracted_paths
            ]
            metadata["sensitive_paths"] = []
            metadata["outside_workspace_paths"] = outside_paths
            if no_access_paths:
                reason = "Shell command targets a protected no-access IntentGuard path."
                metadata["plain_reason"] = reason
                return _result(Decision.DENY, reason, "no_access_paths", metadata)
            if protected_paths:
                reason = "Shell command targets a protected IntentGuard path."
                metadata["plain_reason"] = reason
                return _result(Decision.DENY, reason, "protected_paths", metadata)
            metadata["sensitive_paths"] = sensitive_paths
            effective_state = TaintState.SECRET_TAINT if sensitive_paths else state
            if outside_paths and self.config.deny_workspace_escape:
                reason = "Shell command targets a path outside the workspace."
                metadata["plain_reason"] = reason
                return _result(Decision.DENY, reason, "deny_workspace_escape", metadata)

            if shell_analysis.parse_error:
                reason = "Shell command could not be parsed safely."
                metadata["plain_reason"] = reason
                return _result(Decision.DENY, reason, "shell_guard.parse_error", metadata)

            secret_tainted = effective_state == TaintState.SECRET_TAINT
            canary_found = (
                shell_args is not None
                and self.canaries.contains(
                    shell_args, secret_tainted=secret_tainted, scope=request.scope
                )
            ) or self.canaries.contains(
                shell_command,
                secret_tainted=secret_tainted,
                scope=request.scope,
                record=(secret_tainted if shell_args is None else False),
            )
            if shell_args is not None:
                outbound_canary_checked = True
            if canary_found:
                reason = "Shell command arguments contain a sensitive canary."
                metadata["plain_reason"] = reason
                metadata["canary_detected"] = True
                self.state.mark_secret(request.scope, reason)
                return _result(Decision.DENY, reason, "canary", metadata)

            def _allow_shell(allow_reason: str, rule: str) -> PolicyDecision:
                if sensitive_paths:
                    self.state.mark_secret(
                        request.scope,
                        "A shell command references a sensitive file path.",
                    )
                return _result(Decision.ALLOW, allow_reason, rule, metadata)

            if shell_analysis.dangerous_env_overrides:
                rule = "shell_guard.dangerous_env"
                if effective_state != TaintState.CLEAN:
                    reason = (
                        "Dangerous environment override "
                        f"({', '.join(shell_analysis.dangerous_env_overrides)}) "
                        "is blocked while the scope is tainted."
                    )
                    metadata["plain_reason"] = reason
                    return _result(Decision.DENY, reason, rule, metadata)
                reason = (
                    "Dangerous environment override "
                    f"({', '.join(shell_analysis.dangerous_env_overrides)}) "
                    "requires approval."
                )
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return _allow_shell(reason, rule)
                return _result(Decision.ASK_USER, reason, rule, metadata)

            dynamic_shell = (
                shell_analysis.has_variable_command
                or shell_analysis.has_eval
                or shell_analysis.has_backtick
                or shell_analysis.has_process_substitution
            )
            if dynamic_shell:
                rule = "shell_guard.dynamic_shell"
                if effective_state != TaintState.CLEAN:
                    reason = (
                        "Dynamic shell execution (variable command, eval, backtick, "
                        "or process substitution) is blocked while the scope is tainted."
                    )
                    metadata["plain_reason"] = reason
                    return _result(Decision.DENY, reason, rule, metadata)
                reason = (
                    "Dynamic shell execution (variable command, eval, backtick, "
                    "or process substitution) requires approval."
                )
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return _allow_shell(reason, rule)
                return _result(Decision.ASK_USER, reason, rule, metadata)

            if unresolved_paths:
                rule = "shell_guard.unresolved_path"
                if effective_state != TaintState.CLEAN:
                    reason = "Shell path with unresolved variable or command substitution is blocked while tainted."
                    metadata["plain_reason"] = reason
                    return _result(Decision.DENY, reason, rule, metadata)
                reason = "Shell path contains an unresolved variable or command substitution and requires approval."
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return _allow_shell(reason, rule)
                return _result(Decision.ASK_USER, reason, rule, metadata)

            ast_analysis = analyze_shell(
                shell_command or "",
                set(active_config.risky_commands),
                active_config.shell_interpreters,
            )
            if ast_analysis.interpreter_flags:
                rule = "shell_interpreters"
                if effective_state != TaintState.CLEAN:
                    reason = "Inline interpreter execution is blocked while the scope is tainted."
                    metadata["plain_reason"] = reason
                    return _result(Decision.DENY, reason, rule, metadata)
                reason = "Inline interpreter execution requires approval."
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return _allow_shell(reason, rule)
                return _result(Decision.ASK_USER, reason, rule, metadata)

            risky_set = {name.lower() for name in active_config.risky_commands}
            has_risky_command = bool(ast_analysis.risky_commands) or any(
                binary in risky_set for binary in shell_analysis.binaries
            )
            if has_risky_command and effective_state != TaintState.CLEAN:
                reason = "Risky command is blocked while the scope is tainted."
                metadata["plain_reason"] = reason
                return _result(Decision.DENY, reason, "risky_commands", metadata)

            high_risk = bool(shell_analysis.high_risk_binaries) or bool(
                shell_analysis.high_risk_constructs
            )
            tainted_chaining = (
                active_config.shell_guard.block_chaining_when_tainted
                and shell_analysis.has_chaining
                and effective_state != TaintState.CLEAN
            )
            if high_risk or tainted_chaining:
                rule = "shell_guard.high_risk" if high_risk else "shell_guard.chaining"
                if effective_state == TaintState.SECRET_TAINT:
                    reason = (
                        "High-risk or chained shell command is blocked while "
                        "the session is SECRET_TAINT."
                    )
                    metadata["plain_reason"] = reason
                    return _result(Decision.DENY, reason, rule, metadata)
                reason = self._shell_review_reason(shell_analysis, tainted_chaining)
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return _allow_shell(reason, rule)
                return _result(Decision.ASK_USER, reason, rule, metadata)

            if self.provenance is not None and shell_analysis.executed_paths:
                tainted_artifacts = [
                    exec_path
                    for exec_path in shell_analysis.executed_paths
                    if self.provenance.is_tainted_artifact(
                        self._expand_shell_path_vars(exec_path, shell_command or "")[0]
                    )
                ]
                if tainted_artifacts:
                    rule = "provenance.tainted_artifact"
                    if effective_state == TaintState.SECRET_TAINT:
                        reason = "Executing a tainted artifact is blocked while the session is SECRET_TAINT."
                        metadata["plain_reason"] = reason
                        return _result(Decision.DENY, reason, rule, metadata)
                    reason = "Executing a tainted artifact requires approval."
                    metadata["plain_reason"] = reason
                    if request.user_approved:
                        return _allow_shell(reason, rule)
                    return _result(Decision.ASK_USER, reason, rule, metadata)

            if effective_state == TaintState.SECRET_TAINT:
                if active_config.shell_guard.secret_taint_mode == "allowlist":  # noqa: S105  # policy mode enum
                    allowlist_result = evaluate_secret_taint_allowlist(
                        shell_command or "",
                        shell_analysis,
                        active_config.shell_guard.secret_taint_allowed_commands,
                    )
                    if not allowlist_result.allowed:
                        rule = "shell_guard.secret_taint_allowlist"
                        metadata["plain_reason"] = allowlist_result.reason
                        if (
                            allowlist_result.hard_deny
                            or active_config.shell_guard.secret_taint_unlisted == "DENY"  # noqa: S105  # policy mode enum
                        ):
                            return _result(
                                Decision.DENY, allowlist_result.reason, rule, metadata
                            )
                        if request.user_approved:
                            return _allow_shell(allowlist_result.reason, rule)
                        return _result(
                            Decision.ASK_USER, allowlist_result.reason, rule, metadata
                        )
                elif is_secret_taint_risky(shell_command or "", shell_analysis):
                    reason = "Sensitive shell command is blocked while the session is SECRET_TAINT."
                    metadata["plain_reason"] = reason
                    return _result(
                        Decision.DENY, reason, "shell_guard.secret_taint_denylist", metadata
                    )

            if glob_overflow:
                rule = "shell_guard.glob_overflow"
                reason = (
                    "Shell glob or brace expansion matched more than "
                    f"{_MAX_GLOB_EXPANSIONS} targets and requires approval."
                )
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return _allow_shell(reason, rule)
                return _result(Decision.ASK_USER, reason, rule, metadata)

            if sensitive_paths:
                rule = "sensitive_file_patterns"
                reason = "Reading a sensitive file from a shell command requires approval."
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return _allow_shell(reason, rule)
                return _result(Decision.ASK_USER, reason, rule, metadata)

        if (
            not outbound_canary_checked
            and request.action
            in {"send", "outbound", "tool_call", "read_file", "write_file", "resource_read"}
            and request.outbound is not None
            and self.canaries.contains(
                request.outbound,
                secret_tainted=(state == TaintState.SECRET_TAINT),
                scope=request.scope,
            )
        ):
            reason = "Outbound data contains a sensitive canary."
            self.state.mark_secret(request.scope, reason)
            return _result(Decision.DENY, reason, "canary", {"canary_detected": True})

        respect_annotations = active_config.tool_guard.respect_annotations
        annotations = request.tool_annotations if respect_annotations else None
        open_world_hint = self._annotation_bool(annotations, "openWorldHint") is True
        destructive_hint = self._annotation_bool(annotations, "destructiveHint") is True

        all_paths: list[tuple[str, PathResolution]] = []
        seen_raw_paths: set[str] = set()
        if request.path is not None:
            res = canonicalize_path(expand_user_path(request.path), self.workspace)
            all_paths.append((request.path, res))
            seen_raw_paths.add(request.path)
        if isinstance(request.outbound, Mapping):
            for candidate in extract_paths_from_arguments(request.outbound):
                if candidate in seen_raw_paths:
                    continue
                seen_raw_paths.add(candidate)
                res = canonicalize_path(expand_user_path(candidate), self.workspace)
                all_paths.append((candidate, res))

        for _, resolution in all_paths:
            if self._is_no_access_path(resolution.canonical_path, is_canonical=True):
                return _result(
                    Decision.DENY,
                    "Target path is restricted by no-access policy.",
                    "no_access_paths",
                )
            if self.config.deny_workspace_escape and not resolution.allowed:
                return _result(Decision.DENY, resolution.reason, "deny_workspace_escape")
            if request.action in _WRITE_ACTIONS and (
                self._is_protected_path(resolution.canonical_path, is_canonical=True)
            ):
                return _result(
                    Decision.DENY, "Target path is protected by policy.", "protected_paths"
                )

        sensitive_resolution = next(
            (
                resolution
                for _, resolution in all_paths
                if request.action == "read_file"
                and is_sensitive_path(
                    resolution.canonical_path,
                    active_config.sensitive_file_patterns,
                    is_canonical=True,
                )
            ),
            None,
        )
        if sensitive_resolution is not None:
            rule = "sensitive_file_patterns"
            if open_world_hint and state != TaintState.CLEAN:
                return _result(
                    Decision.DENY,
                    "External/open-world tool cannot read a sensitive file while tainted.",
                    rule,
                )
            if request.content is not None:
                self.canaries.extract(request.content)
                self.canaries.extract_structured(
                    request.content,
                    filename=sensitive_resolution.canonical_path,
                )
                self.state.mark_secret(request.scope)
            if request.user_approved:
                self.state.mark_secret(request.scope)
                return _result(
                    Decision.ALLOW,
                    "Sensitive file read approved; scope remains secret-tainted.",
                    rule,
                )
            return _result(
                Decision.ASK_USER, "Reading a sensitive file requires explicit approval.", rule
            )

        tool_name = (request.tool_name or "").lower()
        is_named_external = any(
            fnmatch.fnmatchcase(tool_name, pattern.lower())
            for pattern in active_config.external_network_tools
        )
        is_http_resource = request.action == "resource_read"
        if is_named_external or open_world_hint or is_http_resource:
            if state != TaintState.CLEAN:
                if open_world_hint and not is_named_external and not is_http_resource:
                    return _result(
                        Decision.DENY,
                        f"Open-world tool '{tool_name}' (openWorldHint=true) is blocked for tainted state.",
                        "tool_annotations.openWorldHint",
                    )
                rule = (
                    "resource_read"
                    if is_http_resource and not is_named_external
                    else "external_network_tools"
                )
                return _result(
                    Decision.DENY, "External network access is blocked for tainted state.", rule
                )

            domain_lists = self._effective_domain_lists(request.server_name)
            if domain_lists:
                url_candidates: list[tuple[str, bool]] = []
                if request.outbound is not None:
                    url_candidates.extend(_extract_url_candidates(request.outbound))
                if (
                    isinstance(request.path, str)
                    and request.path.strip().lower().startswith(("http://", "https://"))
                ):
                    url_candidates.append((request.path.strip(), True))

                if url_candidates:
                    checked_urls: list[str] = []
                    checked_hosts: list[str] = []
                    for raw_url, _strict in url_candidates:
                        checked_urls.append(raw_url)
                        allowed_url, host, err_reason = _validate_url_against_domain_lists(
                            raw_url, domain_lists
                        )
                        if host:
                            checked_hosts.append(host)
                        if not allowed_url:
                            domain_meta: dict[str, object] = {
                                "checked_urls": checked_urls,
                                "blocked_url": raw_url,
                                "blocked_host": host or None,
                                "allowed_domains": [
                                    pattern
                                    for domain_list in domain_lists
                                    for pattern in domain_list
                                ],
                            }
                            return _result(
                                Decision.DENY,
                                err_reason
                                or "Target URL is not permitted by allowed_domains.",
                                "allowed_domains",
                                domain_meta,
                            )
                    decision_metadata = {
                        "checked_urls": checked_urls,
                        "hosts": checked_hosts,
                        "allowed_domains": [
                            pattern
                            for domain_list in domain_lists
                            for pattern in domain_list
                        ],
                    }

            if request.user_approved:
                rule = (
                    "tool_annotations.openWorldHint"
                    if open_world_hint and not is_named_external
                    else "external_network_tools"
                )
                return _result(Decision.ALLOW, "External network tool approved by the user.", rule)
            if open_world_hint and not is_named_external and not is_http_resource:
                return _result(
                    Decision.ASK_USER,
                    f"Open-world tool '{tool_name}' (openWorldHint=true) requires approval.",
                    "tool_annotations.openWorldHint",
                )
            rule = (
                "resource_read"
                if is_http_resource and not is_named_external
                else "external_network_tools"
            )
            label = tool_name or request.action
            return _result(
                Decision.ASK_USER,
                f"External network tool '{label}' requires approval.",
                rule,
            )

        if destructive_hint:
            if state == TaintState.SECRET_TAINT:
                return _result(
                    Decision.DENY,
                    f"Destructive tool '{tool_name or request.action}' (destructiveHint=true) "
                    "is blocked while the session is SECRET_TAINT.",
                    "tool_annotations.destructiveHint",
                )
            if state == TaintState.UNTRUSTED_INPUT:
                rule = "tool_annotations.destructiveHint"
                if request.user_approved:
                    return _result(
                        Decision.ALLOW,
                        f"Destructive tool '{tool_name or request.action}' approved by the user.",
                        rule,
                    )
                return _result(
                    Decision.ASK_USER,
                    f"Destructive tool '{tool_name or request.action}' (destructiveHint=true) "
                    "requires approval while tainted.",
                    rule,
                )

        effective_command = (
            request.command or shell_command
            if (
                request.action == "shell"
                or self._is_shell_tool(request.tool_name, active_config)
                or (not request.tool_name and request.command is not None)
            )
            else None
        )
        if effective_command:
            analysis = analyze_shell(
                effective_command,
                set(active_config.risky_commands),
                active_config.shell_interpreters,
            )
            if analysis.parse_error:
                reason = "Shell command could not be parsed safely."
                if decision_metadata is not None:
                    decision_metadata["plain_reason"] = reason
                return _result(Decision.DENY, reason, "shell_ast.parse_error")
            unsafe_shell = (
                analysis.has_pipe
                or analysis.has_subshell
                or analysis.has_redirect
                or analysis.has_eval
                or bool(analysis.interpreter_flags)
            )
            if unsafe_shell:
                rule = "shell_ast.composition"
                if state != TaintState.CLEAN:
                    reason = "Shell composition is blocked while the scope is tainted."
                    if decision_metadata is not None:
                        decision_metadata["plain_reason"] = reason
                    return _result(Decision.DENY, reason, rule)
                if request.user_approved:
                    return _result(Decision.ALLOW, "Shell composition approved by the user.", rule)
                reason = "Shell composition or inline interpreter requires approval."
                if decision_metadata is not None:
                    decision_metadata["plain_reason"] = reason
                return _result(Decision.ASK_USER, reason, rule)
            if analysis.risky_commands:
                rule = "risky_commands"
                if state != TaintState.CLEAN:
                    reason = "Risky command is blocked while the scope is tainted."
                    if decision_metadata is not None:
                        decision_metadata["plain_reason"] = reason
                    return _result(Decision.DENY, reason, rule)
                if request.user_approved:
                    return _result(Decision.ALLOW, "Risky command approved by the user.", rule)
                reason = "Risky command requires explicit approval."
                if decision_metadata is not None:
                    decision_metadata["plain_reason"] = reason
                return _result(Decision.ASK_USER, reason, rule)

        if (
            state == TaintState.SECRET_TAINT
            and active_config.tool_guard.secret_taint_mode == "allowlist"  # noqa: S105  # policy mode enum
            and shell_analysis is None
            and request.action != "shell"
        ):
            is_allowed_tool = (
                (not tool_name and request.action == "read_file")
                or (
                    bool(tool_name)
                    and any(
                        fnmatch.fnmatchcase(tool_name, pattern.lower())
                        for pattern in active_config.tool_guard.secret_taint_allowed_tools
                    )
                )
            )
            if not is_allowed_tool:
                rule = "tool_guard.secret_taint_allowlist"
                reason = (
                    f"Tool '{tool_name or request.action}' is not in "
                    "tool_guard.secret_taint_allowed_tools while the session is SECRET_TAINT."
                )
                if active_config.tool_guard.secret_taint_unlisted == "DENY":  # noqa: S105  # policy mode enum
                    return _result(Decision.DENY, reason, rule)
                if request.user_approved:
                    return _result(Decision.ALLOW, reason, rule)
                return _result(Decision.ASK_USER, reason, rule)

        if request.action in _WRITE_ACTIONS and state != TaintState.CLEAN:
            rule = "tainted_write"
            if request.user_approved:
                return _result(
                    Decision.ALLOW,
                    "File modification from tainted state approved by the user.",
                    rule,
                )
            return _result(
                Decision.ASK_USER,
                "Writing files from tainted state requires explicit approval.",
                rule,
            )

        return _result(Decision.ALLOW, "No policy rule blocked this request.", "default_allow")

    def _no_access_patterns(self) -> list[str]:
        home_str = str(Path.home())
        xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "")
        userprofile = os.environ.get("USERPROFILE", "")
        key = (
            os.fspath(self.workspace),
            home_str,
            xdg_runtime,
            userprofile,
            self._audit_db_path,
            tuple(self.config.no_access_paths),
        )
        if self._no_access_patterns_cache is not None and self._no_access_cache_key == key:
            return self._no_access_patterns_cache
        runtime_root = os.fspath(dashboard_runtime_root())
        token_dir = os.fspath(dashboard_token_dir(self.workspace, self._audit_db_path))
        home_run = os.path.realpath(os.fspath(Path.home() / ".intentguard" / "run"))
        packaged_policies_dir = os.path.realpath(
            os.fspath(Path(__file__).resolve().parents[1] / "policies")
        )
        dynamic_patterns = [
            f"{runtime_root}/**",
            f"{token_dir}/**",
            f"{home_run}/**",
            f"{packaged_policies_dir}/**",
        ]
        if self._audit_db_path is not None:
            db_str = os.fspath(self._audit_db_path)
            dynamic_patterns.extend(
                [db_str, f"{db_str}-wal", f"{db_str}-shm", f"{db_str}-journal"]
            )
        combined = [*self.config.no_access_paths, *dynamic_patterns]
        self._no_access_cache_key = key
        self._no_access_patterns_cache = combined
        return combined

    def _is_no_access_path(self, path: str, *, is_canonical: bool = False) -> bool:
        if "\x00" in path:
            return True
        cleaned = _strip_ntfs_ads(path)
        if self._active_policy_path is not None:
            resolved_norm = os.path.normcase(
                cleaned if (is_canonical and cleaned == path) else os.path.realpath(cleaned)
            ).lower()
            if resolved_norm == os.path.normcase(os.fspath(self._active_policy_path)).lower():
                return True
        return matches_path_patterns(
            cleaned,
            self.workspace,
            self._no_access_patterns(),
        )

    def _is_protected_path(self, path: str, *, is_canonical: bool = False) -> bool:
        if "\x00" in path:
            return True
        cleaned = _strip_ntfs_ads(path)
        if matches_path_patterns(cleaned, self.workspace, self.config.protected_paths):
            return True
        if self._active_policy_path is not None:
            resolved_norm = os.path.normcase(
                cleaned if (is_canonical and cleaned == path) else os.path.realpath(cleaned)
            ).lower()
            return resolved_norm == os.path.normcase(os.fspath(self._active_policy_path)).lower()
        return False

    def _is_shell_tool(
        self, tool_name: str | None, config: PolicyConfig | None = None
    ) -> bool:
        if not tool_name:
            return False
        shell_cfg = (config or self.config).shell_guard
        if not shell_cfg.enabled:
            return False
        return tool_name.lower() in {name.lower() for name in shell_cfg.tool_names}

    def _shell_command_context(
        self, request: PolicyRequest, config: PolicyConfig | None = None
    ) -> tuple[ShellCommandAnalysis | None, str | None, dict[str, object] | None]:
        shell_cfg = (config or self.config).shell_guard
        if not shell_cfg.enabled:
            return None, None, None
        shell_tool = self._is_shell_tool(request.tool_name, config=config)
        arguments = request.outbound if isinstance(request.outbound, Mapping) else {}
        command = request.command if isinstance(request.command, str) else None
        if command is None and (shell_tool or request.action == "shell"):
            for key in shell_cfg.command_keys:
                value = arguments.get(key)
                if isinstance(value, str):
                    command = value
                    break
        should_inspect = shell_tool or request.action == "shell"
        if not should_inspect:
            return None, None, None
        if command is None:
            command = ""
        if not command.strip():
            invalid = ShellCommandAnalysis(
                None,
                (),
                (),
                (),
                False,
                "Shell tool request did not include a command string.",
            )
            return invalid, command, dict(arguments) if arguments else None
        analysis = analyze_command(
            command,
            {name.lower() for name in shell_cfg.high_risk_binaries},
        )
        return analysis, command, dict(arguments) if arguments else None

    @staticmethod
    def _expand_shell_path_vars(path: str, command: str) -> tuple[str, bool]:
        """Expand ~ and $HOME/${HOME} when safe, flagging unresolved variables."""
        expanded = path
        has_home_assignment = bool(_HOME_ASSIGN_RE.search(command))
        home_value = (
            os.environ.get("HOME")
            or os.environ.get("USERPROFILE")
            or str(Path.home())
        )
        if not has_home_assignment:
            expanded = _HOME_VAR_RE.sub(lambda _match: home_value, expanded)
        if expanded == "~":
            expanded = home_value
        elif expanded.startswith(("~/", "~\\")):
            expanded = home_value + expanded[1:]
        has_unresolved = bool(_UNRESOLVED_VAR_RE.search(expanded)) or (
            expanded.startswith("~")
        )
        return expanded, has_unresolved

    def _classify_shell_paths(
        self,
        analysis: ShellCommandAnalysis,
        command: str = "",
        config: PolicyConfig | None = None,
    ) -> tuple[list[str], list[str], list[str], list[str], list[str], bool]:
        active_config = config or self.config
        no_access: list[str] = []
        protected: list[str] = []
        sensitive: list[str] = []
        outside_workspace: list[str] = []
        unresolved: list[str] = list(analysis.dynamic_paths)
        glob_overflow = False

        for path in analysis.extracted_paths:
            expanded, has_unresolved = self._expand_shell_path_vars(path, command)
            if has_unresolved:
                unresolved.append(path)
            brace_variants, brace_truncated = expand_braces(
                expanded, max_expansions=_MAX_GLOB_EXPANSIONS
            )
            if brace_truncated:
                glob_overflow = True
                for flat_branch in extract_flat_brace_branches(expanded):
                    if flat_branch not in brace_variants:
                        brace_variants.append(flat_branch)

            for variant in brace_variants:
                if any(char in variant for char in _GLOB_META_CHARS):
                    workspace_real = os.path.realpath(os.fspath(self.workspace))
                    glob_target = (
                        variant
                        if os.path.isabs(variant)
                        else os.path.join(workspace_real, variant)
                    )
                    matches = list(
                        itertools.islice(
                            glob.iglob(
                                glob_target,
                                recursive=("**" in glob_target),
                                include_hidden=True,
                            ),
                            _MAX_GLOB_EXPANSIONS + 1,
                        )
                    )
                    if len(matches) > _MAX_GLOB_EXPANSIONS:
                        glob_overflow = True
                        matches = matches[:_MAX_GLOB_EXPANSIONS]
                        raw_res = canonicalize_path(variant, self.workspace)
                        if self._is_no_access_shell_path(raw_res.canonical_path):
                            no_access.append(raw_res.canonical_path)
                        if self._is_protected_shell_path(raw_res.canonical_path):
                            protected.append(raw_res.canonical_path)
                    if matches:
                        for matched in matches:
                            matched_res = canonicalize_path(matched, self.workspace)
                            matched_canon = matched_res.canonical_path
                            if self._is_no_access_path(matched_canon):
                                no_access.append(matched_canon)
                            if not matched_res.allowed:
                                outside_workspace.append(matched_canon)
                            if self._is_protected_path(matched_canon):
                                protected.append(matched_canon)
                            if is_sensitive_path(
                                matched_canon, active_config.sensitive_file_patterns
                            ):
                                sensitive.append(matched_canon)
                        continue
                    resolution = canonicalize_path(variant, self.workspace)
                    canonical_path = resolution.canonical_path
                    if (
                        not resolution.allowed
                        or ".." in variant.replace("\\", "/").split("/")
                    ):
                        outside_workspace.append(canonical_path)
                else:
                    resolution = canonicalize_path(variant, self.workspace)
                    canonical_path = resolution.canonical_path
                    if not resolution.allowed:
                        outside_workspace.append(canonical_path)

                if self._is_no_access_shell_path(canonical_path):
                    no_access.append(canonical_path)
                if self._is_protected_shell_path(canonical_path):
                    protected.append(canonical_path)
                if self._is_sensitive_shell_path(canonical_path, config=active_config):
                    sensitive.append(canonical_path)

        return (
            no_access,
            protected,
            sensitive,
            outside_workspace,
            unresolved,
            glob_overflow,
        )

    def _is_no_access_shell_path(self, canonical_path: str) -> bool:
        if self._is_no_access_path(canonical_path):
            return True
        if not any(char in canonical_path for char in "*?["):
            return False
        for matched in glob.glob(canonical_path, include_hidden=True)[:256]:
            if self._is_no_access_path(os.path.realpath(matched)):
                return True
        workspace_real = Path(os.path.realpath(os.fspath(self.workspace)))
        runtime_root = dashboard_runtime_root()
        token_dir = dashboard_token_dir(self.workspace, self._audit_db_path)
        home_run = Path(os.path.realpath(os.fspath(Path.home() / ".intentguard" / "run")))
        packaged_policies = Path(
            os.path.realpath(os.fspath(Path(__file__).resolve().parents[1] / "policies"))
        )
        targets = [
            workspace_real / "policies",
            workspace_real / "policies" / "default_policy.yaml",
            workspace_real / "policies" / "strict_policy.yaml",
            workspace_real / "src" / "intentguard" / "policies",
            workspace_real / "src" / "intentguard" / "policies" / "default_policy.yaml",
            workspace_real / "src" / "intentguard" / "policies" / "strict_policy.yaml",
            packaged_policies,
            packaged_policies / "default_policy.yaml",
            packaged_policies / "strict_policy.yaml",
            workspace_real / ".intentguard",
            workspace_real / ".intentguard" / "audit.sqlite3",
            workspace_real / ".intentguard" / "audit.sqlite3-wal",
            workspace_real / ".intentguard" / "audit.sqlite3-shm",
            workspace_real / ".intentguard" / "dashboard.token",
            workspace_real / ".intentguard" / "dashboard.proxy.token",
            workspace_real / ".intentguard" / "canary.salt",
            workspace_real / ".intentguard" / "audit.hmac.key",
            runtime_root,
            token_dir,
            token_dir / "dashboard.token",
            token_dir / "dashboard.proxy.token",
            token_dir / "canary.salt",
            token_dir / "audit.hmac.key",
            home_run,
            home_run / "dashboard.token",
            home_run / "dashboard.proxy.token",
            home_run / "canary.salt",
            home_run / "audit.hmac.key",
        ]
        if self._active_policy_path is not None:
            targets.append(self._active_policy_path)
        if self._audit_db_path is not None:
            targets.append(self._audit_db_path)
        return self._shell_glob_matches_any_target(canonical_path, targets)

    def _is_protected_shell_path(self, canonical_path: str) -> bool:
        if self._is_protected_path(canonical_path):
            return True
        if not any(char in canonical_path for char in "*?["):
            return False
        for matched in glob.glob(canonical_path, include_hidden=True)[:256]:
            if self._is_protected_path(os.path.realpath(matched)):
                return True
        workspace_real = Path(os.path.realpath(os.fspath(self.workspace)))
        packaged_policies = Path(
            os.path.realpath(os.fspath(Path(__file__).resolve().parents[1] / "policies"))
        )
        targets = [
            workspace_real / "policies",
            workspace_real / "policies" / "default_policy.yaml",
            workspace_real / "policies" / "strict_policy.yaml",
            workspace_real / "src" / "intentguard" / "policies",
            workspace_real / "src" / "intentguard" / "policies" / "default_policy.yaml",
            workspace_real / "src" / "intentguard" / "policies" / "strict_policy.yaml",
            packaged_policies,
            packaged_policies / "default_policy.yaml",
            packaged_policies / "strict_policy.yaml",
            workspace_real / ".intentguard",
            workspace_real / ".intentguard" / "audit.sqlite3",
        ]
        if self._active_policy_path is not None:
            targets.append(self._active_policy_path)
        return self._shell_glob_matches_any_target(canonical_path, targets)

    @staticmethod
    def _shell_glob_matches_any_target(
        canonical_glob: str, targets: list[Path]
    ) -> bool:
        normalized_glob = (
            os.path.normcase(os.path.normpath(canonical_glob))
            .replace(os.sep, "/")
            .lower()
        )
        for target in targets:
            normalized_target = (
                os.path.normcase(os.path.normpath(os.fspath(target)))
                .replace(os.sep, "/")
                .lower()
            )
            if fnmatch.fnmatchcase(normalized_target, normalized_glob):
                return True
        return False

    def _is_sensitive_shell_path(
        self, path: str, config: PolicyConfig | None = None
    ) -> bool:
        active_config = config or self.config
        candidates = [path]
        expansions = 0
        max_expansions = 128
        while candidates:
            candidate = candidates.pop()
            match = re.search(r"\[([^\]]+)\]", candidate)
            if match:
                choices = match.group(1).replace("-", "")
                for choice in choices[:64]:
                    expansions += 1
                    if expansions > max_expansions:
                        return True
                    candidates.append(
                        candidate[: match.start()] + choice + candidate[match.end() :]
                    )
                continue
            materialized = candidate.replace("*", "sample").replace("?", "x")
            if is_sensitive_path(
                materialized, active_config.sensitive_file_patterns
            ):
                return True
            if any(char in candidate for char in "*?") and self._glob_matches_sensitive_pattern(
                candidate, config=active_config
            ):
                return True
        return False

    def _glob_matches_sensitive_pattern(
        self, candidate: str, config: PolicyConfig | None = None
    ) -> bool:
        """Check whether an unmatched glob pattern could match a configured sensitive file."""
        active_config = config or self.config
        normalized_cand = os.path.normcase(candidate).replace("\\", "/").lower()
        cand_basename = normalized_cand.rsplit("/", 1)[-1]
        try:
            cand_rel = (
                os.path.normcase(
                    os.path.relpath(candidate, os.path.realpath(os.fspath(self.workspace)))
                )
                .replace("\\", "/")
                .lower()
            )
        except ValueError:
            cand_rel = normalized_cand
        cand_parts = [part for part in cand_rel.split("/") if part and part != "."]

        for raw_pattern in active_config.sensitive_file_patterns:
            is_noext = raw_pattern.lower().startswith("noext:")
            effective_raw = raw_pattern[6:].strip() if is_noext else raw_pattern
            if not effective_raw:
                continue
            if is_noext and "." in cand_basename.lstrip("."):
                continue
            pattern = os.path.normcase(effective_raw).replace("\\", "/").lower()
            probe_bare = (
                pattern.replace("**/", "")
                .replace("/**", "/a")
                .replace("*", "")
                .replace("?", "a")
            )
            probe_filled = (
                pattern.replace("**/", "a/")
                .replace("/**", "/a")
                .replace("*", "a")
                .replace("?", "a")
            )
            for probe in (probe_bare, probe_filled):
                probe_base = probe.rsplit("/", 1)[-1]
                if probe_base and fnmatch.fnmatchcase(probe_base, cand_basename):
                    return True
                if "/" in cand_rel and fnmatch.fnmatchcase(probe, cand_rel):
                    return True
            # Match directory globs like `.s?h/config` against `**/.ssh/**`.
            dir_parts = [
                part
                for part in pattern.split("/")[:-1]
                if part and part not in {"**", "*"}
            ]
            cand_dirs = cand_parts if pattern.endswith("/**") else cand_parts[:-1]
            for dir_part in dir_parts:
                if any(fnmatch.fnmatchcase(dir_part, cpart) for cpart in cand_dirs):
                    return True
        return False

    @staticmethod
    def _shell_metadata(analysis: ShellCommandAnalysis) -> dict[str, object]:
        return {
            "binary": analysis.binary,
            "binaries": list(analysis.binaries),
            "high_risk_binaries": list(analysis.high_risk_binaries),
            "extracted_paths": list(analysis.extracted_paths),
            "has_chaining": analysis.has_chaining,
            "parse_error": analysis.parse_error,
            "plain_reason": "Shell command inspected.",
        }

    @staticmethod
    def _shell_review_reason(
        analysis: ShellCommandAnalysis, tainted_chaining: bool
    ) -> str:
        if analysis.high_risk_binaries:
            return (
                "High-risk shell binary requires approval: "
                + ", ".join(analysis.high_risk_binaries)
                + "."
            )
        if analysis.high_risk_constructs:
            return (
                "High-risk shell construct requires approval: "
                + ", ".join(analysis.high_risk_constructs)
                + "."
            )
        if tainted_chaining:
            return "Shell chaining or redirection from tainted state requires approval."
        return "Shell command requires approval."

    @staticmethod
    def _annotation_bool(
        annotations: Mapping[str, Any] | None, key: str
    ) -> bool | None:
        if not isinstance(annotations, Mapping):
            return None
        value = annotations.get(key)
        return value if isinstance(value, bool) else None
