"""Deterministic policy decision engine."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from intentguard.engine.canary import CanaryStore
from intentguard.engine.canonicalizer import (
    canonicalize_path,
    is_sensitive_path,
    matches_path_patterns,
)
from intentguard.engine.shell_ast import analyze_shell
from intentguard.engine.state import TaintState, TaintStateMachine


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ASK_USER = "ASK_USER"


class ToolPinningConfig(BaseModel):
    enabled: bool = True
    on_drift: Literal["ASK_USER", "DENY"] = "ASK_USER"


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protected_paths: list[str] = Field(default_factory=list)
    sensitive_file_patterns: list[str] = Field(default_factory=list)
    untrusted_patterns: list[str] = Field(default_factory=list)
    external_network_tools: list[str] = Field(default_factory=list)
    risky_commands: list[str] = Field(default_factory=list)
    shell_interpreters: dict[str, list[str]] = Field(default_factory=dict)
    deny_workspace_escape: bool = True
    tool_pinning: ToolPinningConfig = Field(default_factory=ToolPinningConfig)


class PolicyRequest(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    scope: str = "default"
    action: str
    path: str | None = None
    command: str | None = None
    tool_name: str | None = None
    outbound: Any = None
    content: str | bytes | None = None
    user_approved: bool = False


class PolicyEngine:
    def __init__(
        self,
        workspace: str | Path,
        policy_path: str | Path | None = None,
        config: PolicyConfig | None = None,
    ) -> None:
        self.workspace = Path(workspace)
        if config is not None and policy_path is not None:
            raise ValueError("Provide either config or policy_path, not both.")
        if config is None:
            selected_policy = Path(policy_path) if policy_path else Path("policies/default_policy.yaml")
            if not selected_policy.is_absolute():
                selected_policy = Path.cwd() / selected_policy
            with selected_policy.open("r", encoding="utf-8") as policy_file:
                loaded = yaml.safe_load(policy_file) or {}
            config = PolicyConfig.model_validate(loaded)
        self.config = config
        self.state = TaintStateMachine()
        self.canaries = CanaryStore()

    def evaluate(self, request: PolicyRequest) -> tuple[Decision, str]:
        state = self.state.get_state(request.scope)
        if request.action == "declassify":
            try:
                self.state.declassify(request.scope, request.user_approved)
            except PermissionError as error:
                return Decision.DENY, str(error)
            return Decision.ALLOW, "Taint cleared with explicit user approval."

        if (
            request.action in {"send", "outbound", "tool_call", "read_file", "write_file"}
            and request.outbound is not None
            and self.canaries.contains(request.outbound)
        ):
            return Decision.DENY, "Outbound data contains a sensitive canary."

        if request.path is not None:
            path_result = canonicalize_path(request.path, self.workspace)
            if self.config.deny_workspace_escape and not path_result.allowed:
                return Decision.DENY, path_result.reason
            if request.action in {"write_file", "edit_file", "move_file", "delete_file"} and (
                matches_path_patterns(
                    path_result.canonical_path,
                    self.workspace,
                    self.config.protected_paths,
                )
            ):
                return Decision.DENY, "Target path is protected by policy."
            if request.action == "read_file" and is_sensitive_path(
                path_result.canonical_path, self.config.sensitive_file_patterns
            ):
                if request.content is not None:
                    self.canaries.extract(request.content)
                self.state.mark_secret(request.scope)
                if request.user_approved:
                    return Decision.ALLOW, "Sensitive file read approved; scope remains secret-tainted."
                return Decision.ASK_USER, "Reading a sensitive file requires explicit approval."
            if request.action == "write_file" and state != TaintState.CLEAN:
                return Decision.ASK_USER, "Writing files from tainted state requires explicit approval."

        tool_name = (request.tool_name or "").lower()
        if tool_name in {name.lower() for name in self.config.external_network_tools}:
            if state != TaintState.CLEAN:
                return Decision.DENY, "External network access is blocked for tainted state."
            if request.user_approved:
                return Decision.ALLOW, "External network tool approved by the user."
            return Decision.ASK_USER, f"External network tool '{tool_name}' requires approval."

        if request.command:
            analysis = analyze_shell(
                request.command,
                set(self.config.risky_commands),
                self.config.shell_interpreters,
            )
            if analysis.parse_error:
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
                    return Decision.DENY, "Shell composition is blocked while the scope is tainted."
                if request.user_approved:
                    return Decision.ALLOW, "Shell composition approved by the user."
                return Decision.ASK_USER, "Shell composition or inline interpreter requires approval."
            if analysis.risky_commands:
                if state != TaintState.CLEAN:
                    return Decision.DENY, "Risky command is blocked while the scope is tainted."
                if request.user_approved:
                    return Decision.ALLOW, "Risky command approved by the user."
                return Decision.ASK_USER, "Risky command requires explicit approval."

        return Decision.ALLOW, "No policy rule blocked this request."
