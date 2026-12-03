"""Upstream server response, notification, pinning, and secret-scanning logic."""

from __future__ import annotations

import contextlib
import fnmatch
import os
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from intentguard.engine.canary import SecretMatch
from intentguard.engine.canonicalizer import (
    PathResolution,
    canonicalize_path,
    is_sensitive_path,
)
from intentguard.engine.policy_engine import Decision, PolicyEngine, expand_user_path
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState
from intentguard.proxy import mcp_helpers
from intentguard.proxy.mcp_helpers import PendingServerRequest, PendingToolCall
from intentguard.shell_guard import analyze_command, is_secret_source_command
from intentguard.storage.audit_db import AuditDB, AuditRecord, canonical_tool_schema
from intentguard.telemetry import TelemetryRecorder, classify_reason_code


class _ResponseInterceptionMixin:
    """Mixin implementing upstream MCP response/notification inspection and tool pinning."""

    if TYPE_CHECKING:
        engine: PolicyEngine
        workspace: Path
        audit_db: AuditDB
        provenance: ProvenanceTracker
        scope: str
        server_id: str
        server_name: str
        transport: str
        telemetry: TelemetryRecorder
        sandbox_backend: str
        _telemetry_enabled: bool
        pending: dict[str | int, PendingToolCall]
        server_pending: dict[str | int, PendingServerRequest]
        pending_tool_lists: set[str | int]
        _max_pending_requests: int
        _tool_annotations: dict[str, dict[str, object]]
        _seen_reset_id: int

        def _effective_config(self): ...
        def _sync_shared_taint(self) -> None: ...
        def _persist_shared_taint(
            self, level: TaintState, tool_name: str, origin_resource: str | None
        ) -> None: ...
        def _persist_shared_canaries(self) -> None: ...
        def _is_secret_tainted(self) -> bool: ...
        def _origin_resource_summary(self, value: str | None) -> str | None: ...
        def _tool_origin_resource(
            self, arguments: dict[str, object], paths: tuple[str, ...]
        ) -> str | None: ...
        def _push_synthetic_upstream_error(self, payload: dict[str, object]) -> None: ...
        def _record_decision(
            self,
            session_id: str,
            tool_name: str,
            decision: str,
            reason: str,
            session_state: str,
            session_state_before: str | None = None,
            session_state_after: str | None = None,
            server_name: str | None = None,
        ) -> AuditRecord: ...
        def _record_tool_activity(
            self, tool_name: str, decision: str, reason: str
        ) -> None: ...
        def _emit_telemetry_intercept(
            self,
            *,
            method: str,
            tool_name: str | None = None,
            decision: str = "ALLOW",
            taint_state: str | None = None,
            reason_code: str = "POLICY_ALLOW",
            schema_drift: bool = False,
            duration_ms: float = 0.0,
            start_time_ns: int | None = None,
            end_time_ns: int | None = None,
            upstream_error: bool = False,
            record_decision_metric: bool = True,
        ) -> None: ...
        async def _publish_event(self, event: dict[str, object]) -> None: ...
        async def _record_rejection(
            self,
            request_id: object,
            tool_name: str,
            reason: str,
            audit_decision: str = Decision.DENY.value,
            *,
            error_code: int = -32001,
        ) -> dict[str, object] | None: ...

    async def _handle_server_request_or_notification(
        self, message: dict[str, object], method: str
    ) -> dict[str, object]:
        request_id = message.get("id")
        has_request_id = (
            isinstance(request_id, (str, int)) and not isinstance(request_id, bool)
        )
        params = message.get("params")
        if method == "notifications/tools/list_changed":
            self._tool_annotations.clear()
        elif method == "notifications/cancelled" and isinstance(params, dict):
            cancelled_id = params.get("requestId")
            if isinstance(cancelled_id, (str, int)) and not isinstance(cancelled_id, bool):
                self.server_pending.pop(cancelled_id, None)

        if method == "sampling/createMessage":
            self._sync_shared_taint()
            current_taint = self.engine.state.get_state(self.scope)
            include_context = (
                params.get("includeContext") if isinstance(params, dict) else None
            )
            blocked_reason: str | None = None
            if current_taint == TaintState.SECRET_TAINT:
                blocked_reason = "Sampling is blocked while the session is SECRET_TAINT."
            elif current_taint == TaintState.UNTRUSTED_INPUT:
                blocked_reason = "Sampling is blocked while the session is UNTRUSTED_INPUT."
            elif include_context == "allServers":
                blocked_reason = (
                    "Sampling with includeContext='allServers' is blocked to prevent "
                    "cross-server context leakage."
                )
            if blocked_reason is not None:
                rejection = await self._record_rejection(
                    request_id, "sampling/createMessage", blocked_reason
                )
                self._emit_telemetry_intercept(
                    method="sampling/createMessage",
                    decision=Decision.DENY.value,
                    taint_state=current_taint.name,
                    reason_code="SAMPLING_BLOCKED",
                )
                err = rejection or mcp_helpers.error_response(
                    request_id, -32001, blocked_reason
                )
                if has_request_id:
                    self._push_synthetic_upstream_error(err)
                return err
            if self.engine.canaries.contains(
                params,
                secret_tainted=self._is_secret_tainted(),
                scope=self.scope,
                record=False,
            ):
                if self._telemetry_enabled:
                    with contextlib.suppress(Exception):
                        self.telemetry.record_canary_block(
                            transport=self.transport,
                            server=self.server_name,
                            taint_state=current_taint.name,
                        )
                rejection = await self._record_rejection(
                    request_id,
                    "sampling/createMessage",
                    "Sampling request contains a sensitive canary.",
                )
                self._emit_telemetry_intercept(
                    method="sampling/createMessage",
                    decision=Decision.DENY.value,
                    reason_code="CANARY_DETECTED",
                )
                err = rejection or mcp_helpers.error_response(
                    request_id,
                    -32001,
                    "Sampling request contains a sensitive canary.",
                )
                if has_request_id:
                    self._push_synthetic_upstream_error(err)
                return err
            if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
                if len(self.server_pending) >= self._max_pending_requests:
                    oldest_key = next(iter(self.server_pending))
                    self.server_pending.pop(oldest_key, None)
                self.server_pending[request_id] = PendingServerRequest(method=method)
            return message

        if self.engine.canaries.contains(
            params,
            secret_tainted=self._is_secret_tainted(),
            scope=self.scope,
            record=False,
        ):
            if self._telemetry_enabled:
                with contextlib.suppress(Exception):
                    self.telemetry.record_canary_block(
                        transport=self.transport,
                        server=self.server_name,
                        taint_state=self.engine.state.get_state(self.scope).name,
                    )
            reason = (
                f"Server request '{method}' contains a sensitive canary."
                if has_request_id
                else f"Server notification '{method}' contains a sensitive canary."
            )
            rejection = await self._record_rejection(request_id, method, reason)
            self._emit_telemetry_intercept(
                method=method,
                decision=Decision.DENY.value,
                reason_code="CANARY_DETECTED",
            )
            err = rejection or mcp_helpers.error_response(request_id, -32001, reason)
            if has_request_id:
                self._push_synthetic_upstream_error(err)
            return err

        if self.engine.config.secret_scanner.enabled and params is not None:
            notif_strings = mcp_helpers.collect_strings(params)
            if notif_strings:
                await self._scan_and_record_response_secrets(
                    notif_strings,
                    tool_name=method,
                    origin_resource=None,
                    include_url_credentials=False,
                    only_url_credentials=False,
                )
                self._persist_shared_canaries()

        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            if len(self.server_pending) >= self._max_pending_requests:
                oldest_key = next(iter(self.server_pending))
                self.server_pending.pop(oldest_key, None)
            self.server_pending[request_id] = PendingServerRequest(method=method)
        return message

    async def handle_server_message(
        self, message: dict[str, object]
    ) -> dict[str, object]:
        method = message.get("method")
        if isinstance(method, str):
            return await self._handle_server_request_or_notification(message, method)

        response_id = message.get("id")
        if not isinstance(response_id, (str, int)) or isinstance(response_id, bool):
            return message

        pending = self.pending.get(response_id)
        if pending is not None:
            # Apply any human-initiated reset that occurred while this call was in-flight
            # BEFORE registering new canaries or escalating taint from the response.
            self._sync_shared_taint()
        response_payload = message.get("result", message.get("error"))
        decoded_blobs = mcp_helpers.extract_decoded_blob_strings(response_payload)
        if self.engine.canaries.contains(message) or (
            decoded_blobs and self.engine.canaries.contains(decoded_blobs)
        ):
            self.pending.pop(response_id, None)
            self.pending_tool_lists.discard(response_id)
            tool_name = pending.tool_name if pending is not None else "server/response"
            origin_resource = None
            if pending is not None:
                origin_resource = pending.resource_uri or self._tool_origin_resource(
                    pending.arguments, pending.paths
                )
            return await self._block_canary_response(
                response_id, tool_name, origin_resource
            )

        response_resolutions: dict[str, PathResolution] = {}

        def resolve_response_path(raw_path: str) -> PathResolution:
            expanded = expand_user_path(raw_path)
            cached = response_resolutions.get(expanded)
            if cached is None:
                cached = canonicalize_path(expanded, self.workspace)
                response_resolutions[expanded] = cached
            return cached

        strings = mcp_helpers.collect_strings(response_payload)
        if decoded_blobs:
            strings.extend(decoded_blobs)
        sensitive_file = (
            self._sensitive_source_file(pending, resolver=resolve_response_path)
            if pending is not None
            else None
        )
        is_git_config = (
            self._is_git_config_source(pending, resolver=resolve_response_path)
            if pending is not None
            else False
        )
        if pending is not None and self._is_secret_response_source(
            pending, resolver=resolve_response_path
        ):
            for text in strings:
                self.engine.canaries.extract(text)
                if sensitive_file is not None:
                    self.engine.canaries.extract_structured(
                        text, filename=sensitive_file
                    )
            self._persist_shared_canaries()
            self._seen_reset_id = max(
                self._seen_reset_id,
                self.audit_db.latest_session_reset_id(self.scope),
            )
        if self.engine.config.secret_scanner.enabled or is_git_config:
            only_url_creds = not self.engine.config.secret_scanner.enabled
            tool_name = (
                pending.tool_name if pending is not None else "server/response"
            )
            origin_resource = (
                pending.resource_uri
                or self._tool_origin_resource(pending.arguments, pending.paths)
                if pending is not None
                else None
            )
            await self._scan_and_record_response_secrets(
                strings,
                tool_name=tool_name,
                origin_resource=origin_resource,
                include_url_credentials=is_git_config,
                only_url_credentials=only_url_creds,
            )
            self._persist_shared_canaries()
            self._seen_reset_id = max(
                self._seen_reset_id,
                self.audit_db.latest_session_reset_id(self.scope),
            )

        if response_id in self.pending_tool_lists:
            self.pending_tool_lists.discard(response_id)
            if "error" not in message:
                result = message.get("result")
                tools = result.get("tools") if isinstance(result, dict) else None
                if isinstance(tools, list):
                    await self._observe_tool_list(tools)
            return message
        pending = self.pending.pop(response_id, None)
        if pending is None:
            return message
        effective_config = self._effective_config()
        result = message.get("result")
        if "error" in message or not isinstance(result, dict) or result.get("isError") is True:
            self._mark_external_untrusted_if_applicable(pending, effective_config)
            self._record_tool_activity(
                pending.tool_name, pending.decision, pending.reason
            )
            return message

        if pending.kind in {"prompt", "subscription"}:
            if (
                pending.kind == "subscription"
                and pending.path is not None
                and is_sensitive_path(
                    canonicalize_path(pending.path, self.workspace).canonical_path,
                    effective_config.sensitive_file_patterns,
                    is_canonical=True,
                )
            ):
                self.engine.state.mark_secret(self.scope)
                self._persist_shared_taint(
                    TaintState.SECRET_TAINT,
                    pending.tool_name,
                    pending.path,
                )
                self._seen_reset_id = max(
                    self._seen_reset_id,
                    self.audit_db.latest_session_reset_id(self.scope),
                )
            elif mcp_helpers.collect_strings(result):
                self.engine.state.mark_untrusted(
                    self.scope,
                    f"Content was received from {pending.tool_name}.",
                )
                self._persist_shared_taint(
                    TaintState.UNTRUSTED_INPUT,
                    pending.tool_name,
                    pending.resource_uri,
                )
                self._seen_reset_id = max(
                    self._seen_reset_id,
                    self.audit_db.latest_session_reset_id(self.scope),
                )
            return message
        if pending.kind == "resource":
            if pending.resource_uri and urlparse(pending.resource_uri).scheme.lower() in {
                "http",
                "https",
            }:
                self.engine.state.mark_untrusted(
                    self.scope,
                    "Content was read from an external resource URI.",
                )
                self._persist_shared_taint(
                    TaintState.UNTRUSTED_INPUT,
                    pending.tool_name,
                    self._origin_resource_summary(pending.resource_uri),
                )
                self._seen_reset_id = max(
                    self._seen_reset_id,
                    self.audit_db.latest_session_reset_id(self.scope),
                )
            elif pending.path is not None:
                resolution = canonicalize_path(pending.path, self.workspace)
                if not resolution.allowed:
                    current_state = self.engine.state.get_state(self.scope).name
                    self._record_decision(
                        self.scope,
                        pending.tool_name,
                        Decision.DENY.value,
                        "Resource path resolved outside the workspace while processing a read result.",
                        current_state,
                        server_name=self.server_name,
                    )
                    self._emit_telemetry_intercept(
                        method="server/response",
                        tool_name=None
                        if "/" in pending.tool_name
                        else pending.tool_name,
                        decision=Decision.DENY.value,
                        taint_state=current_state,
                        reason_code="WORKSPACE_ESCAPE",
                    )
                    return mcp_helpers.error_response(
                        response_id,
                        -32001,
                        "Resource path resolved outside the workspace.",
                    )
                if is_sensitive_path(
                    resolution.canonical_path,
                    effective_config.sensitive_file_patterns,
                    is_canonical=True,
                ):
                    self.engine.state.mark_secret(self.scope)
                    self._persist_shared_taint(
                        TaintState.SECRET_TAINT,
                        pending.tool_name,
                        resolution.canonical_path,
                    )
                    self._seen_reset_id = max(
                        self._seen_reset_id,
                        self.audit_db.latest_session_reset_id(self.scope),
                    )
            await self._publish_event(
                {
                    "type": "state",
                    "session_id": self.scope,
                    "tool_name": pending.tool_name,
                    "resource_uri": pending.resource_uri or "",
                    "state": self.engine.state.get_state(self.scope).name,
                }
            )
            self._record_tool_activity(
                pending.tool_name,
                pending.decision,
                pending.reason,
            )
            return message

        if pending.operation == "read_file":
            resolutions = [
                resolve_response_path(path) for path in pending.paths
            ]
            if any(not resolution.allowed for resolution in resolutions):
                reason = "File path resolved outside the workspace while processing a read result."
                current_state = self.engine.state.get_state(self.scope).name
                self._record_decision(
                    self.scope,
                    pending.tool_name,
                    Decision.DENY.value,
                    reason,
                    current_state,
                    server_name=self.server_name,
                )
                self._record_tool_activity(
                    pending.tool_name, Decision.DENY.value, reason
                )
                self._emit_telemetry_intercept(
                    method="server/response",
                    tool_name=pending.tool_name,
                    decision=Decision.DENY.value,
                    taint_state=current_state,
                    reason_code="WORKSPACE_ESCAPE",
                )
                return mcp_helpers.error_response(response_id, -32001, reason)
            secret_path = next(
                (
                    resolution.canonical_path
                    for resolution in resolutions
                    if is_sensitive_path(
                        resolution.canonical_path,
                        effective_config.sensitive_file_patterns,
                        is_canonical=True,
                    )
                ),
                None,
            )
            if secret_path is not None:
                self.engine.state.mark_secret(self.scope)
                self._persist_shared_taint(
                    TaintState.SECRET_TAINT,
                    pending.tool_name,
                    secret_path,
                )
                self._seen_reset_id = max(
                    self._seen_reset_id,
                    self.audit_db.latest_session_reset_id(self.scope),
                )

        if pending.open_world or any(
            fnmatch.fnmatchcase(pending.tool_name.lower(), pattern.lower())
            for pattern in effective_config.external_network_tools
        ):
            self.engine.state.mark_untrusted(
                self.scope,
                f"Response from external tool '{pending.tool_name}' is untrusted.",
            )
            self._persist_shared_taint(
                TaintState.UNTRUSTED_INPUT,
                pending.tool_name,
                self._tool_origin_resource(pending.arguments, pending.paths),
            )
            self._seen_reset_id = max(
                self._seen_reset_id,
                self.audit_db.latest_session_reset_id(self.scope),
            )

        if pending.operation == "write_file" and pending.path is not None:
            try:
                self.provenance.record_untrusted_write(
                    pending.path,
                    self.scope,
                    pending.state_at_request,
                    mcp_helpers.write_content(pending.arguments),
                )
            except PermissionError as error:
                current_state = self.engine.state.get_state(self.scope).name
                self._record_decision(
                    self.scope,
                    pending.tool_name,
                    Decision.DENY.value,
                    str(error),
                    current_state,
                    server_name=self.server_name,
                )
                self._record_tool_activity(
                    pending.tool_name, Decision.DENY.value, str(error)
                )
                self._emit_telemetry_intercept(
                    method="server/response",
                    tool_name=pending.tool_name,
                    decision=Decision.DENY.value,
                    taint_state=current_state,
                    reason_code=classify_reason_code(str(error), Decision.DENY.value),
                )
                return mcp_helpers.error_response(response_id, -32001, str(error))

        await self._publish_event(
            {
                "type": "state",
                "session_id": self.scope,
                "tool_name": pending.tool_name,
                "state": self.engine.state.get_state(self.scope).name,
            }
        )
        self._record_tool_activity(
            pending.tool_name,
            pending.decision,
            pending.reason,
        )
        return message

    async def _block_canary_response(
        self,
        response_id: str | int,
        tool_name: str,
        origin_resource: str | None,
    ) -> dict[str, object]:
        reason = "Upstream response contains a previously observed sensitive canary."
        state_before = self.engine.state.get_state(self.scope)
        self.engine.state.mark_secret(self.scope, reason)
        state_after = self.engine.state.get_state(self.scope)
        self._persist_shared_taint(
            TaintState.SECRET_TAINT,
            tool_name,
            origin_resource,
        )
        self._record_decision(
            self.scope,
            tool_name,
            Decision.DENY.value,
            reason,
            state_after.name,
            state_before.name,
            state_after.name,
            server_name=self.server_name,
        )
        await self._publish_event(
            {
                "type": "decision",
                "session_id": self.scope,
                "tool_name": tool_name,
                "decision": Decision.DENY.value,
                "reason": reason,
                "state": state_after.name,
                "state_before": state_before.name,
                "state_after": state_after.name,
            }
        )
        self._record_tool_activity(tool_name, Decision.DENY.value, reason)
        if self._telemetry_enabled:
            with contextlib.suppress(Exception):
                self.telemetry.record_canary_block(
                    transport=self.transport,
                    server=self.server_name,
                    taint_state=state_after.name,
                )
            self._emit_telemetry_intercept(
                method="server/response",
                tool_name=None if "/" in tool_name else tool_name,
                decision=Decision.DENY.value,
                taint_state=state_after.name,
                reason_code="CANARY_DETECTED",
            )
        return mcp_helpers.error_response(
            response_id,
            -32001,
            "The upstream response was blocked because it contains sensitive data.",
        )

    def _get_tool_annotations(self, tool_name: str) -> dict[str, object] | None:
        if self.engine.config.tool_pinning.enabled:
            pin = self.audit_db.get_tool_pin(self.server_id, tool_name)
            if pin is not None:
                pinned = mcp_helpers.annotations_from_schema_json(pin.pinned_schema_json)
                if pin.status == "DRIFT_DETECTED" and pin.candidate_schema_json:
                    cand = (
                        mcp_helpers.annotations_from_schema_json(
                            pin.candidate_schema_json
                        )
                        or {}
                    )
                    merged: dict[str, object] = {}
                    if (pinned or {}).get("openWorldHint") is True or cand.get("openWorldHint") is True:
                        merged["openWorldHint"] = True
                    if (pinned or {}).get("destructiveHint") is True or cand.get("destructiveHint") is True:
                        merged["destructiveHint"] = True
                    if (pinned or {}).get("readOnlyHint") is False or cand.get("readOnlyHint") is False:
                        merged["readOnlyHint"] = False
                    return merged or None
                return pinned
        cached = self._tool_annotations.get(tool_name)
        return dict(cached) if cached is not None else None

    async def _observe_tool_list(self, tools: list[object]) -> None:
        pinning_enabled = self.engine.config.tool_pinning.enabled
        for tool in tools:
            if (
                not isinstance(tool, dict)
                or not isinstance(tool.get("name"), str)
                or not tool["name"]
            ):
                continue
            tool_name = tool["name"]
            raw_annotations = tool.get("annotations")
            if not pinning_enabled:
                if isinstance(raw_annotations, dict):
                    self._tool_annotations[tool_name] = dict(raw_annotations)
                else:
                    self._tool_annotations.pop(tool_name, None)
                continue
            tool_hash, schema_json = canonical_tool_schema(tool)
            pin, drift_started = self.audit_db.observe_tool_schema(
                self.server_id, tool_name, tool_hash, schema_json
            )
            if pin.status == "PINNED":
                if isinstance(raw_annotations, dict):
                    self._tool_annotations[tool_name] = dict(raw_annotations)
                else:
                    self._tool_annotations.pop(tool_name, None)
                continue
            if not drift_started:
                continue
            state = self.engine.state.get_state(self.scope).name
            reason = f"Tool schema drift detected for '{tool_name}'."
            self._record_decision(
                self.scope,
                tool_name,
                "TOOL_SCHEMA_DRIFT",
                reason,
                state,
                state,
                state,
                server_name=self.server_name,
            )
            await self._publish_event(
                {
                    "type": "decision",
                    "session_id": self.scope,
                    "tool_name": tool_name,
                    "decision": "TOOL_SCHEMA_DRIFT",
                    "reason": reason,
                    "state": state,
                    "state_before": state,
                    "state_after": state,
                }
            )
            self._emit_telemetry_intercept(
                method="tools/list",
                tool_name=tool_name,
                decision="TOOL_SCHEMA_DRIFT",
                taint_state=state,
                reason_code="TOOL_SCHEMA_DRIFT",
                schema_drift=True,
            )

    def _mark_external_untrusted_if_applicable(
        self,
        pending: PendingToolCall,
        effective_config: object,
    ) -> None:
        """Mark UNTRUSTED_INPUT for external/prompt/resource responses including errors."""
        if pending.kind == "prompt":
            self.engine.state.mark_untrusted(
                self.scope,
                f"Error or output received from {pending.tool_name}.",
            )
            self._persist_shared_taint(
                TaintState.UNTRUSTED_INPUT,
                pending.tool_name,
                pending.resource_uri,
            )
        elif (
            pending.kind == "resource"
            and pending.resource_uri
            and urlparse(pending.resource_uri).scheme.lower() in {"http", "https"}
        ):
            self.engine.state.mark_untrusted(
                self.scope,
                "Response or error was read from an external resource URI.",
            )
            self._persist_shared_taint(
                TaintState.UNTRUSTED_INPUT,
                pending.tool_name,
                self._origin_resource_summary(pending.resource_uri),
            )
        elif pending.kind == "tool" and (
            pending.open_world
            or any(
                fnmatch.fnmatchcase(pending.tool_name.lower(), pattern.lower())
                for pattern in getattr(effective_config, "external_network_tools", ())
            )
        ):
            self.engine.state.mark_untrusted(
                self.scope,
                f"Response from external tool '{pending.tool_name}' is untrusted.",
            )
            self._persist_shared_taint(
                TaintState.UNTRUSTED_INPUT,
                pending.tool_name,
                self._tool_origin_resource(pending.arguments, pending.paths),
            )
        else:
            return
        self._seen_reset_id = max(
            self._seen_reset_id,
            self.audit_db.latest_session_reset_id(self.scope),
        )

    def _pending_candidate_paths(self, pending: PendingToolCall) -> list[str]:
        effective_config = self._effective_config()
        candidates: list[str] = []
        if pending.path is not None:
            candidates.append(pending.path)
        candidates.extend(pending.paths)
        if pending.kind == "tool" and self.engine._is_shell_tool(
            pending.tool_name, effective_config
        ):
            command = ""
            for key in effective_config.shell_guard.command_keys:
                raw_cmd = pending.arguments.get(key)
                if isinstance(raw_cmd, str):
                    command = raw_cmd
                    break
            if command:
                analysis = analyze_command(
                    command,
                    {
                        name.lower()
                        for name in effective_config.shell_guard.high_risk_binaries
                    },
                )
                candidates.extend(analysis.extracted_paths)
        return candidates

    def _sensitive_source_file(
        self,
        pending: PendingToolCall,
        *,
        resolver: Callable[[str], PathResolution] | None = None,
    ) -> str | None:
        effective_config = self._effective_config()
        resolve = resolver or (lambda candidate: canonicalize_path(candidate, self.workspace))
        for candidate in self._pending_candidate_paths(pending):
            canon = resolve(candidate).canonical_path
            if is_sensitive_path(
                canon, effective_config.sensitive_file_patterns, is_canonical=True
            ):
                return canon
        return None

    def _is_git_config_source(
        self,
        pending: PendingToolCall,
        *,
        resolver: Callable[[str], PathResolution] | None = None,
    ) -> bool:
        resolve = resolver or (lambda candidate: canonicalize_path(candidate, self.workspace))
        for candidate in self._pending_candidate_paths(pending):
            canon = resolve(candidate).canonical_path
            normalized = canon.replace("\\", "/")
            if normalized.endswith("/.git/config") or normalized == ".git/config":
                return True
        return False

    async def _scan_and_record_response_secrets(
        self,
        strings: list[str],
        *,
        tool_name: str,
        origin_resource: str | None,
        include_url_credentials: bool,
        only_url_credentials: bool,
    ) -> None:
        matches: list[SecretMatch] = []
        seen: set[tuple[str, str]] = set()
        for text in strings:
            for match in self.engine.canaries.scan_secrets(
                text,
                include_url_credentials=include_url_credentials,
                only_url_credentials=only_url_credentials,
            ):
                key = (match.kind, match.digest)
                if key not in seen:
                    seen.add(key)
                    matches.append(match)

        for match in matches:
            state_before = self.engine.state.get_state(self.scope)
            if match.marks_taint or self.engine.config.secret_scanner.mark_taint:
                self.engine.state.mark_secret(
                    self.scope,
                    f"Secret pattern '{match.kind}' detected in response.",
                )
                self._persist_shared_taint(
                    TaintState.SECRET_TAINT, tool_name, origin_resource
                )
            state_after = self.engine.state.get_state(self.scope)
            reason = (
                f"Secret pattern '{match.kind}' detected in response "
                f"(sha256:{match.digest}); registered as canary."
            )
            self._record_decision(
                self.scope,
                tool_name,
                "SECRET_DETECTED",
                reason,
                state_after.name,
                state_before.name,
                state_after.name,
                server_name=self.server_name,
            )
            await self._publish_event(
                {
                    "type": "decision",
                    "session_id": self.scope,
                    "tool_name": tool_name,
                    "decision": "SECRET_DETECTED",
                    "reason": reason,
                    "state": state_after.name,
                    "state_before": state_before.name,
                    "state_after": state_after.name,
                }
            )
            self._emit_telemetry_intercept(
                method="server/response",
                tool_name=None if "/" in tool_name else tool_name,
                decision="SECRET_DETECTED",
                taint_state=state_after.name,
                reason_code="SECRET_DETECTED",
            )

    def _is_secret_response_source(
        self,
        pending: PendingToolCall,
        *,
        resolver: Callable[[str], PathResolution] | None = None,
    ) -> bool:
        effective_config = self._effective_config()
        resolve = resolver or (lambda candidate: canonicalize_path(candidate, self.workspace))
        if pending.kind == "resource" and pending.path is not None:
            path = resolve(pending.path).canonical_path
            if is_sensitive_path(
                path, effective_config.sensitive_file_patterns, is_canonical=True
            ):
                return True
        if pending.operation == "read_file" and any(
            is_sensitive_path(
                resolve(path).canonical_path,
                effective_config.sensitive_file_patterns,
                is_canonical=True,
            )
            for path in pending.paths
        ):
            return True
        if pending.kind == "tool" and self.engine._is_shell_tool(
            pending.tool_name, effective_config
        ):
            command = ""
            for key in effective_config.shell_guard.command_keys:
                raw_cmd = pending.arguments.get(key)
                if isinstance(raw_cmd, str):
                    command = raw_cmd
                    break
            if is_secret_source_command(command):
                self.engine.state.mark_secret(self.scope)
                self._persist_shared_taint(
                    TaintState.SECRET_TAINT, pending.tool_name, None
                )
                return True
            if command:
                analysis = analyze_command(
                    command,
                    {name.lower() for name in effective_config.shell_guard.high_risk_binaries},
                )
                if any(
                    is_sensitive_path(
                        resolve(path).canonical_path,
                        effective_config.sensitive_file_patterns,
                        is_canonical=True,
                    )
                    for path in analysis.extracted_paths
                ):
                    return True
        return False

    def _matches_untrusted_path(self, canonical_path: str) -> bool:
        normalized_path = os.path.normcase(os.path.normpath(canonical_path)).replace(
            os.sep, "/"
        )
        try:
            relative_path = os.path.relpath(
                canonical_path, os.path.realpath(os.fspath(self.workspace))
            )
        except ValueError:
            relative_path = canonical_path
        normalized_relative = os.path.normcase(os.path.normpath(relative_path)).replace(
            os.sep, "/"
        )
        candidates = (normalized_path, normalized_relative)
        for configured in self.engine.config.untrusted_patterns:
            pattern = os.path.normcase(configured).replace("\\", "/")
            patterns = (pattern, pattern[3:] if pattern.startswith("**/") else pattern)
            if any(
                fnmatch.fnmatchcase(candidate, active_pattern)
                for candidate in candidates
                for active_pattern in patterns
            ):
                return True
        return False
