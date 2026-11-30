"""Deterministic policy decision engine."""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
import itertools
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import fnmatch
import glob
import os
import re
import yaml
from pydantic import BaseModel, ConfigDict, Field

from intentguard.engine.canary import CanaryStore
from intentguard.engine.canonicalizer import (
    canonicalize_path,
    extract_paths_from_arguments,
    is_sensitive_path,
    matches_path_patterns,
)
from intentguard.engine.shell_ast import analyze_shell
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.hitl.dashboard import dashboard_runtime_root, dashboard_token_dir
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
_UNRESOLVED_VAR_RE = re.compile(
    r"\$\(|`|\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#?!$-]"
)
_HOME_VAR_RE = re.compile(r"\$\{HOME\}|\$HOME(?![A-Za-z0-9_])")
_HOME_ASSIGN_RE = re.compile(r"(?:^|[;&|\s])HOME=")
_MAX_GLOB_EXPANSIONS = 200


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ASK_USER = "ASK_USER"


class ToolPinningConfig(BaseModel):
    enabled: bool = True
    on_drift: Literal["ASK_USER", "DENY"] = "ASK_USER"


class CrossServerTaintConfig(BaseModel):
    enabled: bool = True
    ttl_seconds: int = Field(default=1800, ge=1)


class SecretScannerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    mark_taint: bool = False


class ToolGuardConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret_taint_mode: Literal["denylist", "allowlist"] = "denylist"
    secret_taint_unlisted: Literal["DENY", "ASK_USER"] = "DENY"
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
    secret_taint_mode: Literal["allowlist", "denylist"] = "allowlist"
    secret_taint_unlisted: Literal["DENY", "ASK_USER"] = "DENY"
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


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    no_access_paths: list[str] = Field(default_factory=list)
    protected_paths: list[str] = Field(default_factory=list)
    sensitive_file_patterns: list[str] = Field(default_factory=list)
    untrusted_patterns: list[str] = Field(default_factory=list)
    external_network_tools: list[str] = Field(default_factory=list)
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


class PolicyEngine:
    def __init__(
        self,
        workspace: str | Path,
        policy_path: str | Path | None = None,
        config: PolicyConfig | None = None,
        audit_db_path: str | Path | None = None,
        provenance: ProvenanceTracker | None = None,
    ) -> None:
        self.workspace = Path(workspace)
        self.provenance = provenance
        self._audit_db_path = (
            Path(os.path.realpath(os.fspath(audit_db_path)))
            if audit_db_path is not None and str(audit_db_path) != ":memory:"
            else None
        )
        if config is not None and policy_path is not None:
            raise ValueError("Provide either config or policy_path, not both.")
        if config is None:
            if policy_path is not None:
                selected_policy = Path(policy_path)
                if not selected_policy.is_absolute():
                    selected_policy = Path.cwd() / selected_policy
            else:
                selected_policy = (
                    Path(__file__).resolve().parents[1]
                    / "policies"
                    / "default_policy.yaml"
                )
            with selected_policy.open("r", encoding="utf-8") as policy_file:
                loaded = yaml.safe_load(policy_file) or {}
            config = PolicyConfig.model_validate(loaded)
            self._active_policy_path = selected_policy.resolve()
        else:
            self._active_policy_path = None
        config = config.model_copy(
            update={
                "no_access_paths": list(
                    dict.fromkeys([*config.no_access_paths, ".intentguard/**"])
                ),
                "protected_paths": list(
                    dict.fromkeys([*config.protected_paths, ".intentguard/**"])
                ),
            }
        )
        self.config = config
        self.state = TaintStateMachine()
        self.canaries = CanaryStore()
        self.last_decision_metadata: dict[str, object] | None = None

    def evaluate(self, request: PolicyRequest) -> tuple[Decision, str]:
        self.last_decision_metadata = None
        state = self.state.get_state(request.scope)
        if request.action == "declassify":
            try:
                self.state.declassify(request.scope, request.user_approved)
            except PermissionError as error:
                return Decision.DENY, str(error)
            return Decision.ALLOW, "Taint cleared with explicit user approval."

        outbound_canary_checked = False
        shell_analysis, shell_command, shell_args = self._shell_command_context(request)
        if shell_analysis is not None:
            metadata = self._shell_metadata(shell_analysis)
            self.last_decision_metadata = metadata
            (
                no_access_paths,
                protected_paths,
                sensitive_paths,
                outside_paths,
                unresolved_paths,
                glob_overflow,
            ) = self._classify_shell_paths(shell_analysis, shell_command or "")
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
                return Decision.DENY, reason
            if protected_paths:
                reason = "Shell command targets a protected IntentGuard path."
                metadata["plain_reason"] = reason
                return Decision.DENY, reason
            metadata["sensitive_paths"] = sensitive_paths
            if sensitive_paths:
                self.state.mark_secret(
                    request.scope,
                    "A shell command references a sensitive file path.",
                )
                state = self.state.get_state(request.scope)
            if outside_paths and self.config.deny_workspace_escape:
                reason = "Shell command targets a path outside the workspace."
                metadata["plain_reason"] = reason
                return Decision.DENY, reason

            if shell_analysis.parse_error:
                reason = "Shell command could not be parsed safely."
                metadata["plain_reason"] = reason
                return Decision.DENY, reason

            secret_tainted = state == TaintState.SECRET_TAINT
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
                return Decision.DENY, reason

            dynamic_shell = (
                shell_analysis.has_variable_command
                or shell_analysis.has_eval
                or shell_analysis.has_backtick
                or shell_analysis.has_process_substitution
            )
            if dynamic_shell:
                if state != TaintState.CLEAN:
                    reason = (
                        "Dynamic shell execution (variable command, eval, backtick, "
                        "or process substitution) is blocked while the scope is tainted."
                    )
                    metadata["plain_reason"] = reason
                    return Decision.DENY, reason
                reason = (
                    "Dynamic shell execution (variable command, eval, backtick, "
                    "or process substitution) requires approval."
                )
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return Decision.ALLOW, reason
                return Decision.ASK_USER, reason

            if unresolved_paths:
                if state != TaintState.CLEAN:
                    reason = "Shell path with unresolved variable or command substitution is blocked while tainted."
                    metadata["plain_reason"] = reason
                    return Decision.DENY, reason
                reason = "Shell path contains an unresolved variable or command substitution and requires approval."
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return Decision.ALLOW, reason
                return Decision.ASK_USER, reason

            ast_analysis = analyze_shell(
                shell_command or "",
                set(self.config.risky_commands),
                self.config.shell_interpreters,
            )
            if ast_analysis.interpreter_flags:
                if state != TaintState.CLEAN:
                    reason = "Inline interpreter execution is blocked while the scope is tainted."
                    metadata["plain_reason"] = reason
                    return Decision.DENY, reason
                reason = "Inline interpreter execution requires approval."
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return Decision.ALLOW, reason
                return Decision.ASK_USER, reason

            high_risk = bool(shell_analysis.high_risk_binaries) or bool(
                shell_analysis.high_risk_constructs
            )
            tainted_chaining = (
                self.config.shell_guard.block_chaining_when_tainted
                and shell_analysis.has_chaining
                and state != TaintState.CLEAN
            )
            if high_risk or tainted_chaining:
                if state == TaintState.SECRET_TAINT:
                    reason = (
                        "High-risk or chained shell command is blocked while "
                        "the session is SECRET_TAINT."
                    )
                    metadata["plain_reason"] = reason
                    return Decision.DENY, reason
                reason = self._shell_review_reason(shell_analysis, tainted_chaining)
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return Decision.ALLOW, reason
                return Decision.ASK_USER, reason

            if self.provenance is not None and shell_analysis.executed_paths:
                tainted_artifacts = [
                    exec_path
                    for exec_path in shell_analysis.executed_paths
                    if self.provenance.is_tainted_artifact(
                        self._expand_shell_path_vars(exec_path, shell_command or "")[0]
                    )
                ]
                if tainted_artifacts:
                    if state == TaintState.SECRET_TAINT:
                        reason = "Executing a tainted artifact is blocked while the session is SECRET_TAINT."
                        metadata["plain_reason"] = reason
                        return Decision.DENY, reason
                    reason = "Executing a tainted artifact requires approval."
                    metadata["plain_reason"] = reason
                    if request.user_approved:
                        return Decision.ALLOW, reason
                    return Decision.ASK_USER, reason

            if state == TaintState.SECRET_TAINT:
                if self.config.shell_guard.secret_taint_mode == "allowlist":
                    allowlist_result = evaluate_secret_taint_allowlist(
                        shell_command or "",
                        shell_analysis,
                        self.config.shell_guard.secret_taint_allowed_commands,
                    )
                    if not allowlist_result.allowed:
                        metadata["plain_reason"] = allowlist_result.reason
                        if (
                            allowlist_result.hard_deny
                            or self.config.shell_guard.secret_taint_unlisted == "DENY"
                        ):
                            return Decision.DENY, allowlist_result.reason
                        if request.user_approved:
                            return Decision.ALLOW, allowlist_result.reason
                        return Decision.ASK_USER, allowlist_result.reason
                elif is_secret_taint_risky(shell_command or "", shell_analysis):
                    reason = "Sensitive shell command is blocked while the session is SECRET_TAINT."
                    metadata["plain_reason"] = reason
                    return Decision.DENY, reason

            if glob_overflow:
                reason = (
                    "Shell glob or brace expansion matched more than "
                    f"{_MAX_GLOB_EXPANSIONS} targets and requires approval."
                )
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return Decision.ALLOW, reason
                return Decision.ASK_USER, reason

            if sensitive_paths:
                reason = "Reading a sensitive file from a shell command requires approval."
                metadata["plain_reason"] = reason
                if request.user_approved:
                    return Decision.ALLOW, reason
                return Decision.ASK_USER, reason

        if (
            not outbound_canary_checked
            and request.action in {"send", "outbound", "tool_call", "read_file", "write_file"}
            and request.outbound is not None
            and self.canaries.contains(
                request.outbound,
                secret_tainted=(state == TaintState.SECRET_TAINT),
                scope=request.scope,
            )
        ):
            reason = "Outbound data contains a sensitive canary."
            self.last_decision_metadata = {"canary_detected": True}
            self.state.mark_secret(request.scope, reason)
            return Decision.DENY, reason

        respect_annotations = self.config.tool_guard.respect_annotations
        annotations = request.tool_annotations if respect_annotations else None
        open_world_hint = self._annotation_bool(annotations, "openWorldHint") is True
        open_world_explicit_false = (
            self._annotation_bool(annotations, "openWorldHint") is False
        )
        destructive_hint = self._annotation_bool(annotations, "destructiveHint") is True
        read_only_hint = self._annotation_bool(annotations, "readOnlyHint") is True

        if request.path is not None:
            path_result = canonicalize_path(
                os.path.expanduser(request.path), self.workspace
            )
            if self._is_no_access_path(path_result.canonical_path):
                return Decision.DENY, "Target path is restricted by no-access policy."
            if self.config.deny_workspace_escape and not path_result.allowed:
                return Decision.DENY, path_result.reason
            if request.action in {"write_file", "edit_file", "move_file", "delete_file"} and (
                self._is_protected_path(path_result.canonical_path)
            ):
                return Decision.DENY, "Target path is protected by policy."

        if isinstance(request.outbound, Mapping):
            for candidate in extract_paths_from_arguments(request.outbound):
                candidate_result = canonicalize_path(
                    os.path.expanduser(candidate), self.workspace
                )
                if self._is_no_access_path(candidate_result.canonical_path):
                    return Decision.DENY, "Target path is restricted by no-access policy."

        if request.path is not None and request.action == "read_file" and is_sensitive_path(
            canonicalize_path(os.path.expanduser(request.path), self.workspace).canonical_path,
            self.config.sensitive_file_patterns,
        ):
            if request.content is not None:
                self.canaries.extract(request.content)
                self.canaries.extract_structured(
                    request.content,
                    filename=canonicalize_path(
                        os.path.expanduser(request.path), self.workspace
                    ).canonical_path,
                )
            self.state.mark_secret(request.scope)
            if open_world_hint and state != TaintState.CLEAN:
                return (
                    Decision.DENY,
                    "External/open-world tool cannot read a sensitive file while tainted.",
                )
            if request.user_approved:
                return Decision.ALLOW, "Sensitive file read approved; scope remains secret-tainted."
            return Decision.ASK_USER, "Reading a sensitive file requires explicit approval."

        tool_name = (request.tool_name or "").lower()
        is_named_external = any(
            fnmatch.fnmatchcase(tool_name, pattern.lower())
            for pattern in self.config.external_network_tools
        )
        if is_named_external or open_world_hint:
            if state != TaintState.CLEAN:
                if open_world_hint and not is_named_external:
                    return (
                        Decision.DENY,
                        f"Open-world tool '{tool_name}' (openWorldHint=true) is blocked for tainted state.",
                    )
                return Decision.DENY, "External network access is blocked for tainted state."
            if request.user_approved:
                return Decision.ALLOW, "External network tool approved by the user."
            if open_world_hint and not is_named_external:
                return (
                    Decision.ASK_USER,
                    f"Open-world tool '{tool_name}' (openWorldHint=true) requires approval.",
                )
            return Decision.ASK_USER, f"External network tool '{tool_name}' requires approval."

        if destructive_hint:
            if state == TaintState.SECRET_TAINT:
                return (
                    Decision.DENY,
                    f"Destructive tool '{tool_name or request.action}' (destructiveHint=true) "
                    "is blocked while the session is SECRET_TAINT.",
                )
            if state == TaintState.UNTRUSTED_INPUT:
                if request.user_approved:
                    return (
                        Decision.ALLOW,
                        f"Destructive tool '{tool_name or request.action}' approved by the user.",
                    )
                return (
                    Decision.ASK_USER,
                    f"Destructive tool '{tool_name or request.action}' (destructiveHint=true) "
                    "requires approval while tainted.",
                )

        effective_command = request.command or shell_command
        if effective_command:
            analysis = analyze_shell(
                effective_command,
                set(self.config.risky_commands),
                self.config.shell_interpreters,
            )
            if analysis.parse_error:
                self._update_shell_plain_reason("Shell command could not be parsed safely.")
                return Decision.DENY, "Shell command could not be parsed safely."
            unsafe_shell = (
                analysis.has_pipe
                or analysis.has_subshell
                or analysis.has_redirect
                or analysis.has_eval
                or bool(analysis.interpreter_flags)
            )
            if unsafe_shell:
                if state != TaintState.CLEAN:
                    self._update_shell_plain_reason(
                        "Shell composition is blocked while the scope is tainted."
                    )
                    return Decision.DENY, "Shell composition is blocked while the scope is tainted."
                if request.user_approved:
                    return Decision.ALLOW, "Shell composition approved by the user."
                self._update_shell_plain_reason(
                    "Shell composition or inline interpreter requires approval."
                )
                return Decision.ASK_USER, "Shell composition or inline interpreter requires approval."
            if analysis.risky_commands:
                if state != TaintState.CLEAN:
                    self._update_shell_plain_reason(
                        "Risky command is blocked while the scope is tainted."
                    )
                    return Decision.DENY, "Risky command is blocked while the scope is tainted."
                if request.user_approved:
                    return Decision.ALLOW, "Risky command approved by the user."
                self._update_shell_plain_reason("Risky command requires explicit approval.")
                return Decision.ASK_USER, "Risky command requires explicit approval."

        if (
            state == TaintState.SECRET_TAINT
            and self.config.tool_guard.secret_taint_mode == "allowlist"
            and shell_analysis is None
            and request.action != "shell"
        ):
            is_write_action = request.action in {
                "write_file",
                "edit_file",
                "move_file",
                "delete_file",
            }
            is_allowed_tool = (
                (not tool_name and request.action == "read_file")
                or (
                    bool(tool_name)
                    and any(
                        fnmatch.fnmatchcase(tool_name, pattern.lower())
                        for pattern in self.config.tool_guard.secret_taint_allowed_tools
                    )
                )
                or (
                    not is_write_action
                    and respect_annotations
                    and read_only_hint
                    and open_world_explicit_false
                    and not destructive_hint
                )
            )
            if not is_allowed_tool:
                reason = (
                    f"Tool '{tool_name or request.action}' is not in "
                    "tool_guard.secret_taint_allowed_tools while the session is SECRET_TAINT."
                )
                if self.config.tool_guard.secret_taint_unlisted == "DENY":
                    return Decision.DENY, reason
                if request.user_approved:
                    return Decision.ALLOW, reason
                return Decision.ASK_USER, reason

        if request.path is not None and request.action == "write_file" and state != TaintState.CLEAN:
            return Decision.ASK_USER, "Writing files from tainted state requires explicit approval."

        return Decision.ALLOW, "No policy rule blocked this request."

    def _is_no_access_path(self, path: str) -> bool:
        if (
            self._active_policy_path is not None
            and os.path.normcase(os.path.realpath(path))
            == os.path.normcase(os.fspath(self._active_policy_path))
        ):
            return True
        runtime_root = os.fspath(dashboard_runtime_root())
        token_dir = os.fspath(dashboard_token_dir(self.workspace, self._audit_db_path))
        home_run = os.path.realpath(os.fspath(Path.home() / ".intentguard" / "run"))
        dynamic_patterns = [
            f"{runtime_root}/**",
            f"{token_dir}/**",
            f"{home_run}/**",
        ]
        if self._audit_db_path is not None:
            db_str = os.fspath(self._audit_db_path)
            dynamic_patterns.extend(
                [db_str, f"{db_str}-wal", f"{db_str}-shm", f"{db_str}-journal"]
            )
        return matches_path_patterns(
            path,
            self.workspace,
            [*self.config.no_access_paths, *dynamic_patterns],
        )

    def _is_protected_path(self, path: str) -> bool:
        if matches_path_patterns(path, self.workspace, self.config.protected_paths):
            return True
        return (
            self._active_policy_path is not None
            and os.path.normcase(os.path.realpath(path))
            == os.path.normcase(os.fspath(self._active_policy_path))
        )

    def _shell_command_context(
        self, request: PolicyRequest
    ) -> tuple[ShellCommandAnalysis | None, str | None, dict[str, object] | None]:
        config = self.config.shell_guard
        if not config.enabled:
            return None, None, None
        tool_name = (request.tool_name or "").lower()
        shell_tool = tool_name in {name.lower() for name in config.tool_names}
        arguments = request.outbound if isinstance(request.outbound, Mapping) else {}
        command = request.command if isinstance(request.command, str) else None
        if command is None:
            for key in config.command_keys:
                value = arguments.get(key)
                if isinstance(value, str):
                    command = value
                    break
        has_command_key = any(key in arguments for key in config.command_keys)
        should_inspect = (
            shell_tool
            or request.action == "shell"
            or command is not None and has_command_key
        )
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
            {name.lower() for name in config.high_risk_binaries},
        )
        return analysis, command, dict(arguments) if arguments else None

    @staticmethod
    def _expand_shell_path_vars(path: str, command: str) -> tuple[str, bool]:
        """Expand ~ and $HOME/${HOME} when safe, flagging unresolved variables."""
        expanded = path
        has_home_assignment = bool(_HOME_ASSIGN_RE.search(command))
        home_value = os.environ.get("HOME") or str(Path.home())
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
        self, analysis: ShellCommandAnalysis, command: str = ""
    ) -> tuple[list[str], list[str], list[str], list[str], list[str], bool]:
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
                                matched_canon, self.config.sensitive_file_patterns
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
                if self._is_sensitive_shell_path(canonical_path):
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
        targets = [
            workspace_real / "policies",
            workspace_real / "policies" / "default_policy.yaml",
            workspace_real / ".intentguard",
            workspace_real / ".intentguard" / "audit.sqlite3",
            workspace_real / ".intentguard" / "audit.sqlite3-wal",
            workspace_real / ".intentguard" / "audit.sqlite3-shm",
            workspace_real / ".intentguard" / "dashboard.token",
            workspace_real / ".intentguard" / "canary.salt",
            runtime_root,
            token_dir,
            token_dir / "dashboard.token",
            token_dir / "canary.salt",
            home_run,
            home_run / "dashboard.token",
            home_run / "canary.salt",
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
        targets = [
            workspace_real / "policies",
            workspace_real / "policies" / "default_policy.yaml",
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
        normalized_glob = os.path.normcase(os.path.normpath(canonical_glob)).replace(
            os.sep, "/"
        )
        for target in targets:
            normalized_target = os.path.normcase(
                os.path.normpath(os.fspath(target))
            ).replace(os.sep, "/")
            if fnmatch.fnmatchcase(normalized_target, normalized_glob):
                return True
        return False

    def _is_sensitive_shell_path(self, path: str) -> bool:
        candidates = [path]
        while candidates:
            candidate = candidates.pop()
            match = re.search(r"\[([^\]]+)\]", candidate)
            if match:
                choices = match.group(1).replace("-", "")
                candidates.extend(
                    candidate[: match.start()] + choice + candidate[match.end() :]
                    for choice in choices[:64]
                )
                continue
            materialized = candidate.replace("*", "sample").replace("?", "x")
            if is_sensitive_path(
                materialized, self.config.sensitive_file_patterns
            ):
                return True
            if any(char in candidate for char in "*?") and self._glob_matches_sensitive_pattern(
                candidate
            ):
                return True
        return False

    def _glob_matches_sensitive_pattern(self, candidate: str) -> bool:
        """Check whether an unmatched glob pattern could match a configured sensitive file."""
        normalized_cand = os.path.normcase(candidate.replace("\\", "/"))
        cand_basename = normalized_cand.rsplit("/", 1)[-1]
        try:
            cand_rel = os.path.normcase(
                os.path.relpath(candidate, os.path.realpath(os.fspath(self.workspace)))
            ).replace("\\", "/")
        except ValueError:
            cand_rel = normalized_cand
        cand_parts = [part for part in cand_rel.split("/") if part and part != "."]

        for raw_pattern in self.config.sensitive_file_patterns:
            pattern = os.path.normcase(raw_pattern.replace("\\", "/"))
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

    def _update_shell_plain_reason(self, reason: str) -> None:
        if self.last_decision_metadata is not None:
            self.last_decision_metadata["plain_reason"] = reason

    @staticmethod
    def _annotation_bool(
        annotations: Mapping[str, Any] | None, key: str
    ) -> bool | None:
        if not isinstance(annotations, Mapping):
            return None
        value = annotations.get(key)
        return value if isinstance(value, bool) else None
