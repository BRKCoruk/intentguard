"""Policy and taint interception for MCP JSON-RPC messages."""

from __future__ import annotations

import json
import fnmatch
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable, Protocol
from urllib.parse import unquote, urlparse

from intentguard.engine.canonicalizer import canonicalize_path, is_sensitive_path
from intentguard.engine.policy_engine import Decision, PolicyEngine, PolicyRequest
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.hitl.dashboard import DashboardUnavailable
from intentguard.hitl.tty_prompt import TtyPrompt
from intentguard.storage.audit_db import AuditDB


class ApprovalPrompt(Protocol):
    async def confirm(
        self, reason: str, scope: str, state: TaintStateMachine
    ) -> bool: ...


class DashboardApprovalRequester(Protocol):
    timeout_sec: int

    async def request_approval(self, payload: dict[str, object]) -> bool: ...


@dataclass(frozen=True)
class PendingToolCall:
    kind: str
    tool_name: str
    arguments: dict[str, object]
    operation: str
    path: str | None
    state_at_request: TaintState
    resource_uri: str | None = None
    paths: tuple[str, ...] = ()


class MCPInterceptor:
    def __init__(
        self,
        engine: PolicyEngine,
        workspace: str | Path,
        audit_db: AuditDB,
        provenance: ProvenanceTracker,
        scope: str,
        prompt: ApprovalPrompt | None = None,
        event_publisher: Callable[[dict[str, object]], Awaitable[None]] | None = None,
        dashboard_approval: DashboardApprovalRequester | None = None,
    ) -> None:
        self.engine = engine
        self.workspace = Path(workspace)
        self.audit_db = audit_db
        self.provenance = provenance
        self.scope = scope
        self.prompt = prompt or TtyPrompt()
        self.event_publisher = event_publisher
        self.dashboard_approval = dashboard_approval
        self.pending: dict[str | int, PendingToolCall] = {}

    async def handle_client_message(
        self, message: dict[str, object]
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:
        method = message.get("method")
        if method == "tools/call":
            return await self._handle_tool_call(message)
        if method == "resources/read":
            return await self._handle_resource_read(message)
        return message, None

    async def _handle_tool_call(
        self, message: dict[str, object]
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:
        request_id = message.get("id")
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        tool_name = params.get("name")
        arguments = params.get("arguments")
        tool_name = tool_name if isinstance(tool_name, str) else ""
        arguments = arguments if isinstance(arguments, dict) else {}
        operation = self._operation(tool_name, arguments)
        paths = self._paths_from_arguments(arguments)
        path = paths[0] if paths else None

        if operation == "read_file":
            for read_path in paths:
                try:
                    self.provenance.taint_if_untrusted(
                        read_path, self.scope, self.engine.state
                    )
                except PermissionError as error:
                    rejection = await self._record_rejection(
                        request_id, tool_name, str(error)
                    )
                    return None, rejection
                resolution = canonicalize_path(read_path, self.workspace)
                if self._matches_untrusted_path(resolution.canonical_path):
                    self.engine.state.mark_untrusted(
                        self.scope,
                        f"File path matches an untrusted-path policy: {resolution.canonical_path}",
                    )
        elif operation == "write_file":
            for write_path in paths:
                resolution = canonicalize_path(write_path, self.workspace)
                if not resolution.allowed:
                    rejection = await self._record_rejection(
                        request_id, tool_name, resolution.reason
                    )
                    return None, rejection

        if (
            isinstance(request_id, (str, int))
            and not isinstance(request_id, bool)
            and request_id in self.pending
        ):
            duplicate_reason = "A tool call with this JSON-RPC id is already pending."
            self.audit_db.record_decision(
                self.scope,
                tool_name,
                Decision.DENY.value,
                duplicate_reason,
                self.engine.state.get_state(self.scope).name,
            )
            await self._publish_event(
                {
                    "type": "decision",
                    "session_id": self.scope,
                    "tool_name": tool_name,
                    "decision": Decision.DENY.value,
                    "reason": duplicate_reason,
                    "state": self.engine.state.get_state(self.scope).name,
                }
            )
            return None, self._error_response(request_id, -32600, duplicate_reason)

        state_at_request = self.engine.state.get_state(self.scope)
        policy_action = operation if operation in {"read_file", "write_file"} else "tool_call"
        policy_path = path
        if operation == "read_file":
            policy_path = next(
                (
                    candidate
                    for candidate in paths
                    if is_sensitive_path(
                        canonicalize_path(candidate, self.workspace).canonical_path,
                        self.engine.config.sensitive_file_patterns,
                    )
                ),
                path,
            )
        command = next(
            (
                arguments[key]
                for key in ("command", "cmd")
                if isinstance(arguments.get(key), str)
            ),
            None,
        )
        decision, reason = self.engine.evaluate(
            PolicyRequest(
                scope=self.scope,
                action=policy_action,
                path=policy_path,
                tool_name=tool_name,
                outbound=arguments,
                command=command,
            )
        )
        if operation == "write_file" and state_at_request != TaintState.CLEAN:
            decision = Decision.ASK_USER
            reason = "Writing files from tainted state requires explicit approval."

        if decision == Decision.ASK_USER:
            approved = await self._request_user_approval(
                reason, tool_name, arguments
            )
            if approved:
                self.engine.state.declassify(self.scope, user_approved=True)
                decision = Decision.ALLOW
                reason = f"{reason} User approved."
            else:
                decision = Decision.DENY
                reason = f"{reason} User rejected or no terminal was available."

        self.audit_db.record_decision(
            self.scope,
            tool_name,
            decision.value,
            reason,
            self.engine.state.get_state(self.scope).name,
        )
        await self._publish_event(
            {
                "type": "decision",
                "session_id": self.scope,
                "tool_name": tool_name,
                "decision": decision.value,
                "reason": reason,
                "state": self.engine.state.get_state(self.scope).name,
            }
        )
        if decision == Decision.DENY:
            if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
                return None, self._error_response(request_id, -32001, reason)
            return None, None

        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            self.pending[request_id] = PendingToolCall(
                kind="tool",
                tool_name=tool_name,
                arguments=arguments,
                operation=operation,
                path=path,
                state_at_request=state_at_request,
                paths=paths,
            )
        return message, None

    async def _handle_resource_read(
        self, message: dict[str, object]
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:
        request_id = message.get("id")
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri:
            reason = "resources/read requires a non-empty URI."
            return None, await self._record_rejection(request_id, "resources/read", reason)
        if (
            isinstance(request_id, (str, int))
            and not isinstance(request_id, bool)
            and request_id in self.pending
        ):
            duplicate_reason = "A request with this JSON-RPC id is already pending."
            return None, await self._record_rejection(
                request_id, "resources/read", duplicate_reason
            )

        try:
            parsed_uri = urlparse(uri)
        except ValueError as error:
            return None, await self._record_rejection(
                request_id, "resources/read", f"Invalid resource URI: {error}"
            )
        scheme = parsed_uri.scheme.lower()
        path: str | None = None
        state_at_request = self.engine.state.get_state(self.scope)

        if scheme == "file":
            path = self._file_uri_path(uri)
            if path is None:
                reason = "Invalid file resource URI."
                return None, await self._record_rejection(
                    request_id, "resources/read", reason
                )
            try:
                self.provenance.taint_if_untrusted(path, self.scope, self.engine.state)
            except PermissionError as error:
                return None, await self._record_rejection(
                    request_id, "resources/read", str(error)
                )
            decision, reason = self.engine.evaluate(
                PolicyRequest(
                    scope=self.scope,
                    action="read_file",
                    path=path,
                    outbound={"uri": uri},
                )
            )
        elif scheme in {"http", "https"} and parsed_uri.hostname:
            try:
                parsed_uri.port
            except ValueError as error:
                return None, await self._record_rejection(
                    request_id, "resources/read", f"Invalid resource port: {error}"
                )
            if parsed_uri.username is not None or parsed_uri.password is not None:
                reason = "Credentials in external resource URIs are not permitted."
                return None, await self._record_rejection(
                    request_id, "resources/read", reason
                )
            decision, reason = self.engine.evaluate(
                PolicyRequest(
                    scope=self.scope,
                    action="tool_call",
                    tool_name="fetch",
                    outbound={"uri": uri},
                )
            )
        else:
            reason = f"Unsupported resource URI scheme '{scheme or 'empty'}'."
            return None, await self._record_rejection(
                request_id, "resources/read", reason
            )

        if decision == Decision.ASK_USER:
            approved = await self._request_user_approval(
                reason, "resources/read", {"uri": uri}
            )
            if approved:
                self.engine.state.declassify(self.scope, user_approved=True)
                decision = Decision.ALLOW
                reason = f"{reason} User approved."
            else:
                decision = Decision.DENY
                reason = f"{reason} User rejected or no terminal was available."

        self.audit_db.record_decision(
            self.scope,
            "resources/read",
            decision.value,
            reason,
            self.engine.state.get_state(self.scope).name,
        )
        await self._publish_event(
            {
                "type": "decision",
                "session_id": self.scope,
                "tool_name": "resources/read",
                "resource_uri": uri,
                "decision": decision.value,
                "reason": reason,
                "state": self.engine.state.get_state(self.scope).name,
            }
        )
        if decision == Decision.DENY:
            if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
                return None, self._error_response(request_id, -32001, reason)
            return None, None

        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            self.pending[request_id] = PendingToolCall(
                kind="resource",
                tool_name="resources/read",
                arguments={},
                operation="resource_read",
                path=path,
                state_at_request=state_at_request,
                resource_uri=uri,
            )
        return message, None

    async def handle_server_message(self, message: dict[str, object]) -> dict[str, object]:
        response_id = message.get("id")
        if not isinstance(response_id, (str, int)) or isinstance(response_id, bool):
            return message
        pending = self.pending.pop(response_id, None)
        if pending is None or "error" in message:
            return message

        result = message.get("result")
        if not isinstance(result, dict) or result.get("isError") is True:
            return message

        for text in self._collect_strings(result):
            self.engine.canaries.extract(text)

        if pending.kind == "resource":
            if pending.resource_uri and urlparse(pending.resource_uri).scheme.lower() in {
                "http",
                "https",
            }:
                self.engine.state.mark_untrusted(
                    self.scope,
                    "Content was read from an external resource URI.",
                )
            elif pending.path is not None:
                resolution = canonicalize_path(pending.path, self.workspace)
                if not resolution.allowed:
                    self.audit_db.record_decision(
                        self.scope,
                        pending.tool_name,
                        Decision.DENY.value,
                        "Resource path resolved outside the workspace while processing a read result.",
                        self.engine.state.get_state(self.scope).name,
                    )
                    return self._error_response(
                        response_id,
                        -32001,
                        "Resource path resolved outside the workspace.",
                    )
                if is_sensitive_path(
                    resolution.canonical_path,
                    self.engine.config.sensitive_file_patterns,
                ):
                    self.engine.state.mark_secret(self.scope)
            await self._publish_event(
                {
                    "type": "state",
                    "session_id": self.scope,
                    "tool_name": pending.tool_name,
                    "resource_uri": pending.resource_uri or "",
                    "state": self.engine.state.get_state(self.scope).name,
                }
            )
            return message

        if pending.operation == "read_file":
            resolutions = [
                canonicalize_path(path, self.workspace) for path in pending.paths
            ]
            if any(not resolution.allowed for resolution in resolutions):
                reason = "File path resolved outside the workspace while processing a read result."
                self.audit_db.record_decision(
                    self.scope,
                    pending.tool_name,
                    Decision.DENY.value,
                    reason,
                    self.engine.state.get_state(self.scope).name,
                )
                return self._error_response(response_id, -32001, reason)
            if any(
                is_sensitive_path(
                    resolution.canonical_path,
                    self.engine.config.sensitive_file_patterns,
                )
                for resolution in resolutions
            ):
                self.engine.state.mark_secret(self.scope)

        if pending.tool_name.lower() in {
            name.lower() for name in self.engine.config.external_network_tools
        }:
            self.engine.state.mark_untrusted(
                self.scope,
                f"Response from external tool '{pending.tool_name}' is untrusted.",
            )

        if pending.operation == "write_file" and pending.path is not None:
            try:
                self.provenance.record_untrusted_write(
                    pending.path,
                    self.scope,
                    pending.state_at_request,
                    self._write_content(pending.arguments),
                )
            except PermissionError as error:
                self.audit_db.record_decision(
                    self.scope,
                    pending.tool_name,
                    Decision.DENY.value,
                    str(error),
                    self.engine.state.get_state(self.scope).name,
                )
                return self._error_response(response_id, -32001, str(error))

        await self._publish_event(
            {
                "type": "state",
                "session_id": self.scope,
                "tool_name": pending.tool_name,
                "state": self.engine.state.get_state(self.scope).name,
            }
        )
        return message

    async def _publish_event(self, event: dict[str, object]) -> None:
        if self.event_publisher is not None:
            await self.event_publisher(event)

    async def _request_user_approval(
        self, reason: str, tool_name: str, arguments: dict[str, object]
    ) -> bool:
        if self.dashboard_approval is not None:
            request = {
                "approval_id": uuid.uuid4().hex,
                "session_id": self.scope,
                "tool_name": tool_name,
                "arguments": arguments,
                "taint_state": self.engine.state.get_state(self.scope).name,
                "reason": reason,
                "timeout_sec": self.dashboard_approval.timeout_sec,
            }
            try:
                return await self.dashboard_approval.request_approval(request)
            except DashboardUnavailable:
                pass
        return await self.prompt.confirm(reason, self.scope, self.engine.state)

    async def _record_rejection(
        self, request_id: object, tool_name: str, reason: str
    ) -> dict[str, object] | None:
        state = self.engine.state.get_state(self.scope).name
        self.audit_db.record_decision(
            self.scope,
            tool_name,
            Decision.DENY.value,
            reason,
            state,
        )
        await self._publish_event(
            {
                "type": "decision",
                "session_id": self.scope,
                "tool_name": tool_name,
                "decision": Decision.DENY.value,
                "reason": reason,
                "state": state,
            }
        )
        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            return self._error_response(request_id, -32001, reason)
        return None

    @staticmethod
    def _error_response(
        request_id: object, code: int, message: str
    ) -> dict[str, object]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    @staticmethod
    def _operation(tool_name: str, arguments: dict[str, object]) -> str:
        normalized = tool_name.lower().replace("-", "_")
        if normalized in {
            "read_file",
            "read_text_file",
            "read_multiple_files",
            "read_media_file",
        }:
            return "read_file"
        if normalized in {
            "write_file",
            "edit_file",
            "move_file",
            "delete_file",
            "create_directory",
        }:
            return "write_file"
        return "tool_call"

    @staticmethod
    def _path_from_arguments(arguments: dict[str, object]) -> str | None:
        paths = MCPInterceptor._paths_from_arguments(arguments)
        return paths[0] if paths else None

    @staticmethod
    def _paths_from_arguments(arguments: dict[str, object]) -> tuple[str, ...]:
        paths: list[str] = []
        for key in (
            "path",
            "file_path",
            "filepath",
            "filePath",
            "filename",
            "file_name",
            "paths",
            "source",
            "destination",
            "from",
            "to",
        ):
            value = arguments.get(key)
            candidates = value if key == "paths" and isinstance(value, list) else [value]
            for candidate in candidates:
                if not isinstance(candidate, str) or not candidate:
                    continue
                resolved = (
                    MCPInterceptor._file_uri_path(candidate)
                    if candidate.startswith("file://")
                    else candidate
                )
                if resolved is not None and resolved not in paths:
                    paths.append(resolved)
        return tuple(paths)

    def _matches_untrusted_path(self, canonical_path: str) -> bool:
        normalized_path = os.path.normcase(os.path.normpath(canonical_path)).replace(
            os.sep, "/"
        )
        try:
            relative_path = os.path.relpath(canonical_path, self.workspace)
        except ValueError:
            relative_path = canonical_path
        normalized_relative = os.path.normcase(os.path.normpath(relative_path)).replace(
            os.sep, "/"
        )
        candidates = (normalized_path, normalized_relative)
        for configured in self.engine.config.untrusted_patterns:
            pattern = os.path.normcase(configured.replace("\\", "/"))
            patterns = (pattern, pattern[3:] if pattern.startswith("**/") else pattern)
            if any(
                fnmatch.fnmatchcase(candidate, active_pattern)
                for candidate in candidates
                for active_pattern in patterns
            ):
                return True
        return False

    @staticmethod
    def _file_uri_path(uri: str) -> str | None:
        parsed = urlparse(uri)
        if parsed.scheme.lower() != "file":
            return None
        result_path = unquote(parsed.path)
        if (
            os.name == "nt"
            and len(result_path) > 2
            and result_path[0] == "/"
            and result_path[2] == ":"
        ):
            result_path = result_path[1:]
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            result_path = f"//{parsed.netloc}{result_path}"
        return result_path or None

    @staticmethod
    def _write_content(arguments: dict[str, object]) -> str | bytes | None:
        for key in ("content", "text", "data", "contents"):
            value = arguments.get(key)
            if isinstance(value, (str, bytes)):
                return value
            if value is not None:
                return json.dumps(value, ensure_ascii=False, sort_keys=True)
        return None

    @staticmethod
    def _collect_strings(value: object) -> list[str]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, dict):
            return [
                text
                for key, item in value.items()
                for text in MCPInterceptor._collect_strings(key)
                + MCPInterceptor._collect_strings(item)
            ]
        if isinstance(value, (list, tuple)):
            return [
                text
                for item in value
                for text in MCPInterceptor._collect_strings(item)
            ]
        return []
