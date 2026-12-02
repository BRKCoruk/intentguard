"""Policy and taint interception for MCP JSON-RPC messages."""

from __future__ import annotations

import base64
import contextlib
import contextvars
import fnmatch
import hmac
import json
import os
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import unquote, urlparse, urlsplit, urlunsplit

from intentguard.engine.canary import SecretMatch
from intentguard.engine.canonicalizer import (
    canonicalize_path,
    extract_paths_from_arguments,
    is_sensitive_path,
    matches_path_patterns,
)
from intentguard.engine.policy_engine import (
    Decision,
    PolicyEngine,
    PolicyRequest,
    expand_user_path,
)
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.hitl.dashboard import ApprovalResult, DashboardUnavailable
from intentguard.hitl.tty_prompt import TtyPrompt
from intentguard.shell_guard import analyze_command, is_secret_source_command
from intentguard.storage.audit_db import (
    AuditDB,
    AuditRecord,
    ToolPinRecord,
    approval_request_digest,
    canonical_tool_schema,
    server_id_for_command,
    server_name_for_command,
)
from intentguard.telemetry import (
    NOOP_TELEMETRY,
    TelemetryRecorder,
    classify_reason_code,
)


@dataclass
class _InterceptTelemetryState:
    method: str = "unknown"
    tool_name: str | None = None
    decision: str = "ALLOW"
    taint_state: str = "CLEAN"
    reason_code: str = "POLICY_ALLOW"
    schema_drift: bool = False
    record_decision_metric: bool = True


_ACTIVE_INTERCEPT_TRACE: contextvars.ContextVar[_InterceptTelemetryState | None] = (
    contextvars.ContextVar("intentguard_active_intercept_trace", default=None)
)


class ApprovalPrompt(Protocol):
    async def confirm(
        self, reason: str, scope: str, state: TaintStateMachine
    ) -> bool | str: ...


class DashboardApprovalRequester(Protocol):
    timeout_sec: int

    async def request_approval(
        self, payload: dict[str, object]
    ) -> ApprovalResult | bool | str: ...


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
    decision: str = "ALLOW"
    reason: str = ""
    open_world: bool = False


@dataclass(frozen=True)
class PendingServerRequest:
    method: str


_STANDARD_ENVELOPE_KEYS = frozenset({"jsonrpc", "id", "method", "params"})
_STANDARD_TOOL_PARAM_KEYS = frozenset({"name", "arguments"})


class Interceptor:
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
        server_id: str | None = None,
        server_name: str | None = None,
        transport: str = "stdio",
        telemetry: TelemetryRecorder | None = None,
        sandbox_backend: str = "off",
        dashboard_records_hitl: bool = False,
    ) -> None:
        if transport not in {"stdio", "http", "sse"}:
            raise ValueError(f"Unknown MCP transport: {transport}")
        self.engine = engine
        self.workspace = Path(workspace)
        self.audit_db = audit_db
        if (
            self.engine._audit_db_path is None
            and self.audit_db.database_path is not None
            and str(self.audit_db.database_path) != ":memory:"
        ):
            self.engine._audit_db_path = Path(
                os.path.realpath(os.fspath(self.audit_db.database_path))
            )
        if (
            self.engine._audit_jsonl_path is None
            and self.audit_db.jsonl_sink_path is not None
        ):
            resolved_jsonl = Path(self.audit_db.jsonl_sink_path).expanduser()
            if not resolved_jsonl.is_absolute():
                resolved_jsonl = self.workspace / resolved_jsonl
            self.engine._audit_jsonl_path = Path(
                os.path.realpath(os.fspath(resolved_jsonl))
            )
        if self.engine.provenance is None:
            self.engine.provenance = provenance
        self.provenance = provenance
        self.scope = scope
        self.prompt = prompt or TtyPrompt()
        self.event_publisher = event_publisher
        self.dashboard_approval = dashboard_approval
        self.server_id = server_id or server_id_for_command()
        self.server_name = server_name or server_name_for_command()
        self.transport = transport
        self.telemetry: TelemetryRecorder = (
            telemetry if telemetry is not None else NOOP_TELEMETRY
        )
        self._telemetry_enabled: bool = bool(self.telemetry.enabled)
        self.sandbox_backend = sandbox_backend
        self._dashboard_records_hitl = dashboard_records_hitl
        self.pending: dict[str | int, PendingToolCall] = {}
        self.server_pending: dict[str | int, PendingServerRequest] = {}
        self.pending_tool_lists: set[str | int] = set()
        self._in_flight_request_ids: set[str | int] = set()
        self._max_pending_requests = 4096
        self._synthetic_upstream_errors: deque[dict[str, object]] = deque(maxlen=64)
        self._tool_annotations: dict[str, dict[str, object]] = {}
        self._local_taint_floor = self.engine.state.get_state(scope)
        self._last_shared_taint_level = TaintState.CLEAN
        self._seen_reset_id = self.audit_db.latest_session_reset_id(scope)

    def _effective_config(self):
        return self.engine.effective_config(self.server_name)

    def _set_active_trace(
        self,
        *,
        method: str | None = None,
        tool_name: str | None = None,
        decision: str | None = None,
        taint_state: str | None = None,
        reason_code: str | None = None,
        schema_drift: bool | None = None,
    ) -> None:
        if not self._telemetry_enabled:
            return
        trace = _ACTIVE_INTERCEPT_TRACE.get()
        if trace is None:
            return
        if method is not None:
            trace.method = method
        if tool_name is not None:
            trace.tool_name = tool_name
        if decision is not None:
            trace.decision = decision
        if taint_state is not None:
            trace.taint_state = taint_state
        if reason_code is not None:
            trace.reason_code = reason_code
        if schema_drift is not None:
            trace.schema_drift = schema_drift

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
    ) -> None:
        if not self._telemetry_enabled:
            return
        with contextlib.suppress(Exception):
            self.telemetry.record_intercept(
                method=method,
                tool_name=tool_name,
                server=self.server_name,
                transport=self.transport,
                decision=decision,
                taint_state=taint_state or self.engine.state.get_state(self.scope).name,
                sandbox=self.sandbox_backend,
                reason_code=reason_code,
                schema_drift=schema_drift,
                duration_ms=duration_ms,
                start_time_ns=start_time_ns,
                end_time_ns=end_time_ns,
                upstream_error=upstream_error,
                record_decision_metric=record_decision_metric,
            )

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
    ) -> AuditRecord:
        return self.audit_db.record_decision(
            session_id,
            tool_name,
            decision,
            reason,
            session_state,
            session_state_before,
            session_state_after,
            server_name or self.server_name,
            transport=self.transport,
        )

    def _cross_server_taint_enabled(self) -> bool:
        return self.engine.config.cross_server_taint.enabled

    def _sync_shared_canaries(self) -> None:
        if not self._cross_server_taint_enabled():
            self.engine.canaries.load_shared_hashes((), None)
            return
        hashes = self.audit_db.get_active_shared_canary_hashes()
        if hashes:
            self.engine.canaries.load_shared_hashes(
                hashes, self.audit_db.get_canary_salt()
            )
        else:
            self.engine.canaries.load_shared_hashes((), None)

    def _persist_shared_canaries(self) -> None:
        if not self._cross_server_taint_enabled():
            return
        if not self.engine.canaries.has_strong_entries():
            return
        salt = self.audit_db.get_canary_salt()
        hashes = self.engine.canaries.export_strong_hashes(salt)
        if hashes:
            self.audit_db.upsert_shared_canaries(
                hashes,
                origin_server=self.server_name,
                ttl_seconds=self.engine.config.cross_server_taint.ttl_seconds,
            )

    def _sync_shared_taint(self) -> None:
        latest_reset_id = self.audit_db.latest_session_reset_id(self.scope)
        if latest_reset_id > self._seen_reset_id:
            self._seen_reset_id = latest_reset_id
            self.engine.state.reset_session(
                self.scope, "Taint session reset by human operator."
            )
            self.engine.canaries.clear()
            self._local_taint_floor = TaintState.CLEAN
            self._last_shared_taint_level = TaintState.CLEAN
            if self._telemetry_enabled:
                with contextlib.suppress(Exception):
                    self.telemetry.record_session_reset(
                        actor="interceptor", reset_all=False
                    )
        self._sync_shared_canaries()
        if not self._cross_server_taint_enabled():
            return
        shared = self.audit_db.get_active_shared_taint()
        if shared is not None and shared.taint_level != TaintState.CLEAN.name:
            shared_level = TaintState[shared.taint_level]
            local_level = self.engine.state.get_state(self.scope)
            if shared_level > local_level:
                reason = (
                    f"Shared {shared_level.name} taint originated from "
                    f"'{shared.origin_server or 'another MCP server'}'."
                )
                if shared_level == TaintState.SECRET_TAINT:
                    self.engine.state.mark_secret(self.scope, reason)
                else:
                    self.engine.state.mark_untrusted(self.scope, reason)
            self._last_shared_taint_level = max(
                self._last_shared_taint_level, shared_level
            )
            return

        if (
            self._last_shared_taint_level == TaintState.UNTRUSTED_INPUT
            and self._local_taint_floor < TaintState.UNTRUSTED_INPUT
            and self.engine.state.get_state(self.scope) == TaintState.UNTRUSTED_INPUT
        ):
            self.engine.state.declassify(self.scope, user_approved=True)
        if self._last_shared_taint_level != TaintState.SECRET_TAINT:
            self._last_shared_taint_level = TaintState.CLEAN

    def _record_local_taint_source(self, level: TaintState) -> None:
        self._local_taint_floor = max(self._local_taint_floor, level)

    def _persist_shared_taint(
        self,
        level: TaintState,
        tool_name: str,
        origin_resource: str | None,
    ) -> None:
        if not self._cross_server_taint_enabled() or level == TaintState.CLEAN:
            return
        self._record_local_taint_source(level)
        if (
            level == TaintState.SECRET_TAINT
            and origin_resource
            and not urlsplit(origin_resource).scheme
        ):
            resource_name = Path(origin_resource).name
            reason = (
                f"'{self.server_name}' read sensitive file "
                f"'{resource_name or origin_resource}'."
            )
        elif level == TaintState.SECRET_TAINT:
            reason = (
                f"'{self.server_name}' received secret-tainted data from "
                f"'{tool_name}'."
            )
        else:
            reason = (
                f"'{self.server_name}' received untrusted output from "
                f"'{tool_name}'."
            )
        shared = self.audit_db.upsert_shared_taint(
            level.name,
            self.server_name,
            tool_name,
            origin_resource,
            reason,
            ttl_seconds=self.engine.config.cross_server_taint.ttl_seconds,
        )
        shared_level = TaintState[shared.taint_level]
        local_level = self.engine.state.get_state(self.scope)
        if shared_level > local_level:
            if shared_level == TaintState.SECRET_TAINT:
                self.engine.state.mark_secret(self.scope, shared.reason)
            else:
                self.engine.state.mark_untrusted(self.scope, shared.reason)
        self._last_shared_taint_level = max(
            self._last_shared_taint_level, shared_level
        )

    def _origin_resource_summary(self, value: str | None) -> str | None:
        if not value:
            return None
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme == "file":
            path = self._file_uri_path(value)
            if path is None:
                return None
            return canonicalize_path(path, self.workspace).canonical_path
        if scheme in {"http", "https"} and parsed.hostname:
            try:
                port = parsed.port
            except ValueError:
                return None
            host = parsed.hostname
            netloc = f"{host}:{port}" if port is not None else host
            return urlunsplit((scheme, netloc, parsed.path or "/", "", ""))
        if scheme:
            return None
        return canonicalize_path(value, self.workspace).canonical_path

    def _tool_origin_resource(
        self, arguments: dict[str, object], paths: tuple[str, ...]
    ) -> str | None:
        if paths:
            return self._origin_resource_summary(paths[0])
        for key in ("url", "uri", "resource_uri", "path", "file_path"):
            value = arguments.get(key)
            if isinstance(value, str):
                summary = self._origin_resource_summary(value)
                if summary is not None:
                    return summary
        return None

    def _shared_taint_provenance(self) -> dict[str, str] | None:
        if not self._cross_server_taint_enabled():
            return None
        shared = self.audit_db.get_active_shared_taint()
        if shared is None or shared.taint_level == TaintState.CLEAN.name:
            return None
        provenance = {
            "origin_server": shared.origin_server or "",
            "origin_tool": shared.origin_tool or "",
            "origin_resource": shared.origin_resource or "",
            "reason": shared.reason,
        }
        return provenance

    def _clear_shared_taint_after_declassify(self) -> bool:
        if not self._cross_server_taint_enabled():
            self._local_taint_floor = TaintState.CLEAN
            return True
        if self.audit_db.clear_shared_taint():
            self._local_taint_floor = TaintState.CLEAN
            self._last_shared_taint_level = TaintState.CLEAN
            return True
        shared = self.audit_db.get_active_shared_taint()
        if shared is not None and shared.taint_level == TaintState.SECRET_TAINT.name:
            self.engine.state.mark_secret(self.scope, shared.reason)
            self._record_local_taint_source(TaintState.SECRET_TAINT)
            self._last_shared_taint_level = TaintState.SECRET_TAINT
        return False

    def _is_secret_tainted(self) -> bool:
        return self.engine.state.get_state(self.scope) == TaintState.SECRET_TAINT

    async def _reject_outbound_canary(
        self,
        request_id: object,
        method_label: str,
        reason: str,
        *,
        drop: bool = False,
    ) -> tuple[None, dict[str, object] | None]:
        self.engine.state.mark_secret(self.scope, reason)
        self._persist_shared_taint(TaintState.SECRET_TAINT, method_label, None)
        if self._telemetry_enabled:
            with contextlib.suppress(Exception):
                self.telemetry.record_canary_block(
                    transport=self.transport,
                    server=self.server_name,
                    taint_state=TaintState.SECRET_TAINT.name,
                )
            trace = _ACTIVE_INTERCEPT_TRACE.get()
            if trace is not None and trace.method == "unknown":
                trace.method = method_label
        rejection = await self._record_rejection(
            None if drop else request_id, method_label, reason
        )
        return None, (None if drop else rejection)

    def _push_synthetic_upstream_error(self, payload: dict[str, object]) -> None:
        self._synthetic_upstream_errors.append(payload)

    def pop_synthetic_upstream_error(self) -> dict[str, object] | None:
        if not self._synthetic_upstream_errors:
            return None
        return self._synthetic_upstream_errors.popleft()

    def rollback_pending_request(self, request_id: object) -> None:
        """Release in-flight tracking for a cancelled or transport-failed request."""
        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            self.pending.pop(request_id, None)
            self.pending_tool_lists.discard(request_id)
            self._in_flight_request_ids.discard(request_id)

    async def handle_client_message(
        self, message: dict[str, object]
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:
        if not self._telemetry_enabled:
            return await self._handle_client_message_core(message)
        raw_method = message.get("method")
        initial_method = (
            raw_method
            if isinstance(raw_method, str) and raw_method
            else (
                "client/response"
                if "id" in message and ("result" in message or "error" in message)
                else "unknown"
            )
        )
        trace_state = _InterceptTelemetryState(
            method=initial_method,
            taint_state=self.engine.state.get_state(self.scope).name,
        )
        token = _ACTIVE_INTERCEPT_TRACE.set(trace_state)
        start_ns = time.time_ns()
        start_perf = time.perf_counter()
        try:
            return await self._handle_client_message_core(message)
        finally:
            end_ns = time.time_ns()
            duration_ms = (time.perf_counter() - start_perf) * 1000.0
            _ACTIVE_INTERCEPT_TRACE.reset(token)
            if trace_state.taint_state == "CLEAN":
                trace_state.taint_state = self.engine.state.get_state(self.scope).name
            self._emit_telemetry_intercept(
                method=trace_state.method,
                tool_name=trace_state.tool_name,
                decision=trace_state.decision,
                taint_state=trace_state.taint_state,
                reason_code=trace_state.reason_code,
                schema_drift=trace_state.schema_drift,
                duration_ms=duration_ms,
                start_time_ns=start_ns,
                end_time_ns=end_ns,
                record_decision_metric=trace_state.record_decision_metric,
            )

    async def _handle_client_message_core(
        self, message: dict[str, object]
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:
        method = message.get("method")
        if not isinstance(method, str):
            if "id" in message and ("result" in message or "error" in message):
                self._sync_shared_taint()
                response_id = message.get("id")
                server_req = (
                    self.server_pending.pop(response_id, None)
                    if isinstance(response_id, (str, int))
                    and not isinstance(response_id, bool)
                    else None
                )
                method_label = (
                    server_req.method if server_req is not None else "client/response"
                )
                self._set_active_trace(method=method_label)
                payload_candidates = [
                    message[key] for key in ("result", "error") if key in message
                ]
                extra_top = {
                    k: v
                    for k, v in message.items()
                    if k not in {"jsonrpc", "id", "result", "error"}
                }
                if extra_top:
                    payload_candidates.append(extra_top)
                payload_has_canary = any(
                    self.engine.canaries.contains(
                        candidate,
                        secret_tainted=self._is_secret_tainted(),
                        scope=self.scope,
                    )
                    for candidate in payload_candidates
                )
                id_has_canary = (
                    not payload_has_canary
                    and server_req is None
                    and self.engine.canaries.contains(
                        response_id,
                        secret_tainted=self._is_secret_tainted(),
                        scope=self.scope,
                    )
                )
                if payload_has_canary or id_has_canary:
                    if (
                        server_req is not None
                        and isinstance(response_id, (str, int))
                        and not isinstance(response_id, bool)
                        and not self.engine.canaries.contains(
                            response_id,
                            secret_tainted=self._is_secret_tainted(),
                            scope=self.scope,
                            record=False,
                        )
                    ):
                        self._push_synthetic_upstream_error(
                            self._error_response(
                                response_id,
                                -32001,
                                (
                                    f"Client response to '{method_label}' was blocked "
                                    "because it contains sensitive data."
                                ),
                            )
                        )
                    return await self._reject_outbound_canary(
                        None,
                        method_label,
                        f"Client response to '{method_label}' contains a sensitive canary.",
                        drop=True,
                    )
                if self.engine.config.secret_scanner.enabled:
                    response_strings = self._collect_strings(payload_candidates)
                    if response_strings:
                        await self._scan_and_record_response_secrets(
                            response_strings,
                            tool_name=method_label,
                            origin_resource=None,
                            include_url_credentials=False,
                            only_url_credentials=False,
                        )
                        self._persist_shared_canaries()
            return message, None
        if method == "tools/list":
            request_id = message.get("id")
            self._sync_shared_taint()
            outbound_payload = self._envelope_canary_payload(message)
            if outbound_payload is not None and self.engine.canaries.contains(
                outbound_payload,
                secret_tainted=self._is_secret_tainted(),
                scope=self.scope,
            ):
                return await self._reject_outbound_canary(
                    request_id,
                    "tools/list",
                    "tools/list parameters contain a sensitive canary.",
                    drop=False,
                )
            if self._is_request_id_in_flight(request_id):
                return None, await self._record_rejection(
                    request_id,
                    "tools/list",
                    "A request with this JSON-RPC id is already pending.",
                    error_code=-32600,
                )
            if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
                self.pending_tool_lists.add(request_id)
            return message, None
        if method == "tools/call":
            return await self._handle_tool_call(message)
        if method == "resources/read":
            return await self._handle_resource_read(message)
        if method == "completion/complete":
            request_id = message.get("id")
            self._sync_shared_taint()
            outbound_payload = self._envelope_canary_payload(message)
            if outbound_payload is not None and self.engine.canaries.contains(
                outbound_payload,
                secret_tainted=self._is_secret_tainted(),
                scope=self.scope,
            ):
                return await self._reject_outbound_canary(
                    request_id,
                    "completion/complete",
                    "Completion request parameters contain a sensitive canary.",
                    drop=False,
                )
            return message, None
        if method.startswith("notifications/"):
            self._sync_shared_taint()
            outbound_payload = self._envelope_canary_payload(message)
            if outbound_payload is not None and self.engine.canaries.contains(
                outbound_payload,
                secret_tainted=self._is_secret_tainted(),
                scope=self.scope,
            ):
                return await self._reject_outbound_canary(
                    None,
                    method,
                    f"Notification '{method}' parameters contain a sensitive canary.",
                    drop=True,
                )
            if method == "notifications/cancelled":
                params = message.get("params")
                if isinstance(params, dict):
                    self.rollback_pending_request(params.get("requestId"))
            return message, None
        if method == "resources/subscribe":
            return await self._handle_resource_subscribe(message)
        if method in {"prompts/get", "resources/unsubscribe"}:
            request_id = message.get("id")
            self._sync_shared_taint()
            outbound_payload = self._envelope_canary_payload(message)
            if outbound_payload is not None and self.engine.canaries.contains(
                outbound_payload,
                secret_tainted=self._is_secret_tainted(),
                scope=self.scope,
            ):
                return await self._reject_outbound_canary(
                    request_id,
                    method,
                    f"{method} parameters contain a sensitive canary.",
                    drop=False,
                )
            if (
                method == "prompts/get"
                and isinstance(request_id, (str, int))
                and not isinstance(request_id, bool)
            ):
                if self._is_request_id_in_flight(request_id):
                    reason = "A request with this JSON-RPC id is already pending."
                    rejection = await self._record_rejection(
                        request_id, str(method), reason, error_code=-32600
                    )
                    return None, rejection
                if not self._reserve_request_id(request_id):
                    rejection = await self._record_rejection(
                        request_id, str(method), "Too many pending in-flight requests.", error_code=-32600
                    )
                    return None, rejection
                self._release_reserved_request_id(request_id)
                self.pending[request_id] = PendingToolCall(
                    kind="prompt",
                    tool_name=method,
                    arguments={},
                    operation=method,
                    path=None,
                    state_at_request=self.engine.state.get_state(self.scope),
                )
            return message, None
        outbound_payload = self._envelope_canary_payload(message)
        if outbound_payload is not None:
            request_id = message.get("id")
            self._sync_shared_taint()
            if self.engine.canaries.contains(
                outbound_payload,
                secret_tainted=self._is_secret_tainted(),
                scope=self.scope,
            ):
                has_id = (
                    isinstance(request_id, (str, int))
                    and not isinstance(request_id, bool)
                )
                return await self._reject_outbound_canary(
                    request_id if has_id else None,
                    method,
                    f"{method} parameters contain a sensitive canary.",
                    drop=not has_id,
                )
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
        self._sync_shared_taint()
        operation = self._operation(tool_name, arguments)
        paths = self._paths_from_arguments(arguments)
        path = paths[0] if paths else None
        read_only_tool = self._is_read_only_tool(tool_name)
        file_read_tool = self._is_file_read_tool(tool_name)
        resolved_cache: dict[str, object] = {}

        def resolve_once(raw_path: str):
            expanded = expand_user_path(raw_path)
            cached = resolved_cache.get(expanded)
            if cached is None:
                cached = canonicalize_path(expanded, self.workspace)
                resolved_cache[expanded] = cached
            return cached

        for candidate in paths:
            resolution = resolve_once(candidate)
            if self.engine._is_no_access_path(resolution.canonical_path, is_canonical=True):
                rejection = await self._record_rejection(
                    request_id,
                    tool_name,
                    "Target path is restricted by no-access policy.",
                )
                return None, rejection

        if not read_only_tool:
            for candidate in paths:
                resolution = resolve_once(candidate)
                if self.engine._is_protected_path(resolution.canonical_path, is_canonical=True):
                    rejection = await self._record_rejection(
                        request_id, tool_name, "Target path is protected by policy."
                    )
                    return None, rejection

        if operation == "read_file" or file_read_tool:
            for read_path in paths:
                resolution = resolve_once(read_path)
                if self.engine.config.deny_workspace_escape and not resolution.allowed:
                    rejection = await self._record_rejection(
                        request_id, tool_name, resolution.reason
                    )
                    return None, rejection
            for read_path in paths:
                state_before_read = self.engine.state.get_state(self.scope)
                try:
                    self.provenance.taint_if_untrusted(
                        expand_user_path(read_path), self.scope, self.engine.state
                    )
                except PermissionError as error:
                    rejection = await self._record_rejection(
                        request_id, tool_name, str(error)
                    )
                    return None, rejection
                if self.engine.state.get_state(self.scope) > state_before_read:
                    self._persist_shared_taint(
                        TaintState.UNTRUSTED_INPUT,
                        tool_name,
                        self._origin_resource_summary(read_path),
                    )
                resolution = resolve_once(read_path)
                if self._matches_untrusted_path(resolution.canonical_path):
                    self.engine.state.mark_untrusted(
                        self.scope,
                        f"File path matches an untrusted-path policy: {resolution.canonical_path}",
                    )
                    self._persist_shared_taint(
                        TaintState.UNTRUSTED_INPUT,
                        tool_name,
                        resolution.canonical_path,
                    )
        elif operation == "write_file":
            for write_path in paths:
                resolution = resolve_once(write_path)
                if not resolution.allowed:
                    rejection = await self._record_rejection(
                        request_id, tool_name, resolution.reason
                    )
                    return None, rejection
                if matches_path_patterns(
                    resolution.canonical_path,
                    self.workspace,
                    self.engine.config.protected_paths,
                ):
                    rejection = await self._record_rejection(
                        request_id, tool_name, "Target path is protected by policy."
                    )
                    return None, rejection

        if self._is_request_id_in_flight(request_id):
            duplicate_reason = "A tool call with this JSON-RPC id is already pending."
            current_state = self.engine.state.get_state(self.scope).name
            self._record_decision(
                self.scope,
                tool_name,
                Decision.DENY.value,
                duplicate_reason,
                current_state,
                server_name=self.server_name,
            )
            await self._publish_event(
                {
                    "type": "decision",
                    "session_id": self.scope,
                    "tool_name": tool_name,
                    "decision": Decision.DENY.value,
                    "reason": duplicate_reason,
                    "state": current_state,
                }
            )
            self._record_tool_activity(
                tool_name, Decision.DENY.value, duplicate_reason
            )
            self._set_active_trace(
                tool_name=tool_name,
                decision=Decision.DENY.value,
                taint_state=current_state,
                reason_code="DUPLICATE_REQUEST_ID",
            )
            return None, self._error_response(request_id, -32600, duplicate_reason)
        if not self._reserve_request_id(request_id):
            rejection = await self._record_rejection(
                request_id,
                tool_name,
                "Too many pending in-flight requests.",
                error_code=-32600,
            )
            return None, rejection
        try:
            return await self._handle_tool_call_reserved(
                message,
                params,
                request_id,
                tool_name,
                arguments,
                paths,
                resolve_once,
                file_read_tool,
                operation,
                path,
            )
        finally:
            self._release_reserved_request_id(request_id)

    async def _handle_tool_call_reserved(
        self,
        message: dict[str, object],
        params: dict[str, object],
        request_id: object,
        tool_name: str,
        arguments: dict[str, object],
        paths: tuple[str, ...],
        resolve_once: Callable[[str], object],
        file_read_tool: bool,
        operation: str,
        path: str | None,
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:

        drift_pin: ToolPinRecord | None = None
        if self.engine.config.tool_pinning.enabled:
            observed_pin = self.audit_db.get_tool_pin(self.server_id, tool_name)
            if observed_pin is not None and observed_pin.status == "DRIFT_DETECTED":
                if self.engine.config.tool_pinning.on_drift == "DENY":
                    rejection = await self._record_rejection(
                        request_id,
                        tool_name,
                        "Tool schema drift detected; blocked by policy.",
                        audit_decision="TOOL_SCHEMA_DRIFT_DENIED",
                    )
                    return None, rejection
                drift_pin = observed_pin

        state_at_request = self.engine.state.get_state(self.scope)
        state_before_decision = state_at_request
        approval_choice: str | None = None
        approval_audited = False
        effective_config = self._effective_config()
        sensitive_read_path = next(
            (
                candidate
                for candidate in paths
                if file_read_tool
                and is_sensitive_path(
                    resolve_once(candidate).canonical_path,
                    effective_config.sensitive_file_patterns,
                    is_canonical=True,
                )
            ),
            None,
        )
        policy_action = (
            "read_file"
            if operation == "read_file" or sensitive_read_path is not None
            else operation
            if operation == "write_file"
            else "tool_call"
        )
        policy_path = (
            sensitive_read_path
            if sensitive_read_path is not None
            else (
                next(
                    (
                        candidate
                        for candidate in paths
                        if is_sensitive_path(
                            resolve_once(candidate).canonical_path,
                            effective_config.sensitive_file_patterns,
                            is_canonical=True,
                        )
                    ),
                    path,
                )
                if operation == "read_file"
                else path
            )
        )
        command = (
            next(
                (
                    arguments[key]
                    for key in effective_config.shell_guard.command_keys
                    if isinstance(arguments.get(key), str)
                ),
                None,
            )
            if self.engine._is_shell_tool(tool_name, effective_config)
            else None
        )
        tool_annotations = self._get_tool_annotations(tool_name)
        open_world = bool(
            effective_config.tool_guard.respect_annotations
            and isinstance(tool_annotations, dict)
            and tool_annotations.get("openWorldHint") is True
        )
        outbound_payload = self._tool_outbound_canary_payload(message, params, arguments)
        policy_req = PolicyRequest(
            scope=self.scope,
            action=policy_action,
            path=policy_path,
            tool_name=tool_name,
            tool_annotations=tool_annotations,
            outbound=outbound_payload,
            command=command,
            server_name=self.server_name,
        )
        decision, reason = self.engine.evaluate(policy_req)
        command_metadata = self.engine.last_decision_metadata
        canary_hit = bool(
            command_metadata is not None
            and command_metadata.get("canary_detected") is True
        )
        if canary_hit:
            self._persist_shared_taint(
                TaintState.SECRET_TAINT,
                tool_name,
                self._tool_origin_resource(arguments, paths),
            )
            if self._telemetry_enabled:
                with contextlib.suppress(Exception):
                    self.telemetry.record_canary_block(
                        transport=self.transport,
                        server=self.server_name,
                        taint_state=TaintState.SECRET_TAINT.name,
                    )
        if drift_pin is not None and decision != Decision.DENY:
            drift_reason = "TOOL_SCHEMA_DRIFT"
            drift_info = self._tool_schema_drift(drift_pin)
            drift_choice, drift_audited = await self._request_user_approval(
                drift_reason,
                tool_name,
                arguments,
                schema_drift=drift_info,
                command_metadata=command_metadata,
            )
            if drift_choice not in {"ALLOW_ONCE", "APPROVE_REPIN", "DENY"}:
                drift_choice = "DENY"
            if drift_choice == "DENY":
                decision = Decision.DENY
                reason = "User denied the tool schema drift."
                approval_choice = drift_choice
                approval_audited = drift_audited
            else:
                if drift_choice == "APPROVE_REPIN" and not drift_audited:
                    repinned = self.audit_db.repin_tool_schema(
                        self.server_id,
                        tool_name,
                        drift_pin.candidate_hash or "",
                        self.scope,
                        state_at_request.name,
                        self.server_name,
                        self.transport,
                    )
                    if not repinned:
                        decision = Decision.DENY
                        reason = "Tool schema candidate changed before it could be re-pinned."
                        approval_choice = "DENY"
                        approval_audited = False
                    else:
                        await self._record_approval_choice(
                            drift_choice,
                            tool_name,
                            drift_reason,
                            state_at_request.name,
                        )
                        drift_audited = True
                if decision != Decision.DENY and decision == Decision.ASK_USER:
                    if not drift_audited:
                        await self._record_approval_choice(
                            drift_choice,
                            tool_name,
                            drift_reason,
                            state_at_request.name,
                        )
                    approval_choice = None
                    approval_audited = False
                    state_before_decision = self.engine.state.get_state(self.scope)
                elif decision != Decision.DENY:
                    approval_choice = drift_choice
                    approval_audited = drift_audited
        if decision == Decision.ASK_USER:
            state_before_decision = self.engine.state.get_state(self.scope)
            approval_choice, approval_audited = await self._request_user_approval(
                reason,
                tool_name,
                arguments,
                command_metadata=command_metadata,
            )
            if approval_choice == "ALLOW_ONCE":
                self._sync_shared_taint()
                recheck_decision, recheck_reason = self.engine.evaluate(
                    PolicyRequest(
                        scope=policy_req.scope,
                        action=policy_req.action,
                        path=policy_req.path,
                        tool_name=policy_req.tool_name,
                        tool_annotations=policy_req.tool_annotations,
                        outbound=policy_req.outbound,
                        command=policy_req.command,
                        user_approved=True,
                        server_name=policy_req.server_name,
                    )
                )
                if recheck_decision == Decision.DENY:
                    decision = Decision.DENY
                    approval_choice = "DENY"
                    approval_audited = False
                    reason = (
                        "Approval invalidated by concurrent state escalation: "
                        f"{recheck_reason}"
                    )
                else:
                    decision = Decision.ALLOW
                    reason = f"{reason} User approved this request once."
            elif approval_choice == "DECLASSIFY":
                self._sync_shared_taint()
                try:
                    self.engine.state.declassify(self.scope, user_approved=True)
                except PermissionError as error:
                    approval_choice = "DENY"
                    decision = Decision.DENY
                    reason = str(error)
                else:
                    if self._clear_shared_taint_after_declassify():
                        decision = Decision.ALLOW
                        reason = f"{reason} User approved and declassified the session."
                    else:
                        approval_choice = "DENY"
                        decision = Decision.DENY
                        approval_audited = False
                        reason = (
                            "Shared SECRET_TAINT cannot be cleared by declassification."
                        )
            else:
                decision = Decision.DENY
                approval_choice = "DENY"
                reason = f"{reason} User denied the request or approval was unavailable."

        if decision == Decision.ALLOW:
            if sensitive_read_path is not None:
                self.engine.state.mark_secret(self.scope)
                self._persist_shared_taint(
                    TaintState.SECRET_TAINT,
                    tool_name,
                    self._origin_resource_summary(sensitive_read_path),
                )
            elif command_metadata is not None:
                sensitive_paths = command_metadata.get("sensitive_paths")
                if isinstance(sensitive_paths, list) and sensitive_paths:
                    first_sensitive_path = sensitive_paths[0]
                    if isinstance(first_sensitive_path, str):
                        self.engine.state.mark_secret(
                            self.scope,
                            "A shell command references a sensitive file path.",
                        )
                        self._persist_shared_taint(
                            TaintState.SECRET_TAINT,
                            tool_name,
                            first_sensitive_path,
                        )

        state_after_decision = self.engine.state.get_state(self.scope)
        audit_decision = {
            "ALLOW_ONCE": "ALLOW_ONCE",
            "DECLASSIFY": "DECLASSIFIED",
            "APPROVE_REPIN": "APPROVE_REPIN",
            "DENY": "DENIED",
        }.get(approval_choice, decision.value)
        if not approval_audited:
            self._record_decision(
                self.scope,
                tool_name,
                audit_decision,
                reason,
                state_after_decision.name,
                state_before_decision.name,
                state_after_decision.name,
                server_name=self.server_name,
            )
        await self._publish_event(
            {
                "type": "decision",
                "session_id": self.scope,
                "tool_name": tool_name,
                "decision": audit_decision,
                "reason": reason,
                "state": state_after_decision.name,
                "state_before": state_before_decision.name,
                "state_after": state_after_decision.name,
                "command_metadata": command_metadata,
            }
        )
        if self._telemetry_enabled:
            self._set_active_trace(
                tool_name=tool_name,
                decision=audit_decision,
                taint_state=state_after_decision.name,
                reason_code=classify_reason_code(
                    reason,
                    audit_decision,
                    canary_detected=canary_hit,
                    schema_drift=(drift_pin is not None),
                ),
                schema_drift=(drift_pin is not None),
            )
        if decision == Decision.DENY:
            self._record_tool_activity(tool_name, audit_decision, reason)
            if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
                return None, self._error_response(request_id, -32001, reason)
            return None, None

        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            self.pending[request_id] = PendingToolCall(
                kind="tool",
                tool_name=tool_name,
                arguments=arguments,
                # Normalize generic read-tool responses through the same checks.
                operation="read_file"
                if operation == "read_file" or sensitive_read_path is not None
                else operation,
                path=path,
                state_at_request=state_at_request,
                paths=paths,
                decision=audit_decision,
                reason=reason,
                open_world=open_world,
            )
        else:
            self._record_tool_activity(tool_name, audit_decision, reason)
        return message, None

    async def _handle_resource_read(
        self, message: dict[str, object]
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:
        self._sync_shared_taint()
        request_id = message.get("id")
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri:
            reason = "resources/read requires a non-empty URI."
            return None, await self._record_rejection(request_id, "resources/read", reason)
        extra_envelope = self._envelope_canary_payload(message, ignore_param_keys={"uri"})
        if extra_envelope is not None and self.engine.canaries.contains(
            extra_envelope,
            secret_tainted=self._is_secret_tainted(),
            scope=self.scope,
        ):
            return await self._reject_outbound_canary(
                request_id,
                "resources/read",
                "resources/read parameters contain a sensitive canary.",
                drop=False,
            )
        if self._is_request_id_in_flight(request_id):
            duplicate_reason = "A request with this JSON-RPC id is already pending."
            return None, await self._record_rejection(
                request_id, "resources/read", duplicate_reason, error_code=-32600
            )
        if not self._reserve_request_id(request_id):
            return None, await self._record_rejection(
                request_id,
                "resources/read",
                "Too many pending in-flight requests.",
                error_code=-32600,
            )
        try:
            return await self._handle_resource_read_reserved(
                message, request_id, uri
            )
        finally:
            self._release_reserved_request_id(request_id)

    async def _handle_resource_read_reserved(
        self,
        message: dict[str, object],
        request_id: object,
        uri: str,
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:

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
            resolution = canonicalize_path(os.path.expanduser(path), self.workspace)
            if self.engine._is_no_access_path(resolution.canonical_path):
                return None, await self._record_rejection(
                    request_id,
                    "resources/read",
                    "Target path is restricted by no-access policy.",
                )
            try:
                state_before_read = self.engine.state.get_state(self.scope)
                self.provenance.taint_if_untrusted(path, self.scope, self.engine.state)
            except PermissionError as error:
                return None, await self._record_rejection(
                    request_id, "resources/read", str(error)
                )
            if self.engine.state.get_state(self.scope) > state_before_read:
                self._persist_shared_taint(
                    TaintState.UNTRUSTED_INPUT,
                    "resources/read",
                    self._origin_resource_summary(path),
                )
            if self._matches_untrusted_path(resolution.canonical_path):
                self.engine.state.mark_untrusted(
                    self.scope,
                    f"File path matches an untrusted-path policy: {resolution.canonical_path}",
                )
                self._persist_shared_taint(
                    TaintState.UNTRUSTED_INPUT,
                    "resources/read",
                    resolution.canonical_path,
                )
            effective_config = self._effective_config()
            policy_req = PolicyRequest(
                scope=self.scope,
                action="read_file",
                path=path,
                outbound={"uri": uri},
                server_name=self.server_name,
            )
            decision, reason = self.engine.evaluate(policy_req)
            sensitive_file_path = (
                resolution.canonical_path
                if is_sensitive_path(
                    resolution.canonical_path,
                    effective_config.sensitive_file_patterns,
                    is_canonical=True,
                )
                else None
            )
        elif scheme in {"http", "https"} and parsed_uri.hostname:
            sensitive_file_path = None
            try:
                _ = parsed_uri.port
            except ValueError as error:
                return None, await self._record_rejection(
                    request_id, "resources/read", f"Invalid resource port: {error}"
                )
            if parsed_uri.username is not None or parsed_uri.password is not None:
                reason = "Credentials in external resource URIs are not permitted."
                return None, await self._record_rejection(
                    request_id, "resources/read", reason
                )
            policy_req = PolicyRequest(
                scope=self.scope,
                action="resource_read",
                tool_name="fetch",
                outbound={"uri": uri},
                server_name=self.server_name,
            )
            decision, reason = self.engine.evaluate(policy_req)
        else:
            reason = f"Unsupported resource URI scheme '{scheme or 'empty'}'."
            return None, await self._record_rejection(
                request_id, "resources/read", reason
            )

        decision, reason, audit_decision, rejection = await self._resolve_resource_decision(
            request_id,
            "resources/read",
            uri,
            decision,
            reason,
            sensitive_path=sensitive_file_path,
            policy_request=policy_req,
        )
        if rejection is not None:
            return None, rejection
        if decision == Decision.DENY:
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
                decision=audit_decision,
                reason=reason,
            )
        else:
            self._record_tool_activity(
                "resources/read", audit_decision, reason
            )
        return message, None

    async def _resolve_resource_decision(
        self,
        request_id: object,
        method_name: str,
        uri: str,
        decision: Decision,
        reason: str,
        *,
        sensitive_path: str | None = None,
        policy_request: PolicyRequest | None = None,
    ) -> tuple[Decision, str, str, dict[str, object] | None]:
        """Resolve HITL approval (if ASK_USER), record audit, and return rejection payload on DENY."""
        state_before_decision = self.engine.state.get_state(self.scope)
        approval_choice: str | None = None
        approval_audited = False
        if decision == Decision.ASK_USER:
            approval_choice, approval_audited = await self._request_user_approval(
                reason, method_name, {"uri": uri}
            )
            if approval_choice == "ALLOW_ONCE":
                self._sync_shared_taint()
                if policy_request is not None:
                    recheck_decision, recheck_reason = self.engine.evaluate(
                        PolicyRequest(
                            scope=policy_request.scope,
                            action=policy_request.action,
                            path=policy_request.path,
                            tool_name=policy_request.tool_name,
                            tool_annotations=policy_request.tool_annotations,
                            outbound=policy_request.outbound,
                            command=policy_request.command,
                            user_approved=True,
                            server_name=policy_request.server_name,
                        )
                    )
                else:
                    recheck_decision, recheck_reason = Decision.ALLOW, ""
                if recheck_decision == Decision.DENY:
                    decision = Decision.DENY
                    approval_choice = "DENY"
                    approval_audited = False
                    reason = (
                        "Approval invalidated by concurrent state escalation: "
                        f"{recheck_reason}"
                    )
                else:
                    decision = Decision.ALLOW
                    reason = f"{reason} User approved this request once."
            elif approval_choice == "DECLASSIFY":
                self._sync_shared_taint()
                try:
                    self.engine.state.declassify(self.scope, user_approved=True)
                except PermissionError as error:
                    approval_choice = "DENY"
                    decision = Decision.DENY
                    reason = str(error)
                else:
                    if self._clear_shared_taint_after_declassify():
                        decision = Decision.ALLOW
                        reason = f"{reason} User approved and declassified the session."
                    else:
                        approval_choice = "DENY"
                        decision = Decision.DENY
                        approval_audited = False
                        reason = (
                            "Shared SECRET_TAINT cannot be cleared by declassification."
                        )
            else:
                decision = Decision.DENY
                approval_choice = "DENY"
                reason = f"{reason} User denied the request or approval was unavailable."

        if decision == Decision.ALLOW and sensitive_path is not None:
            self.engine.state.mark_secret(self.scope)
            self._persist_shared_taint(
                TaintState.SECRET_TAINT,
                method_name,
                sensitive_path,
            )

        state_after_decision = self.engine.state.get_state(self.scope)
        audit_decision = {
            "ALLOW_ONCE": "ALLOW_ONCE",
            "DECLASSIFY": "DECLASSIFIED",
            "DENY": "DENIED",
        }.get(approval_choice, decision.value)
        if not approval_audited:
            self._record_decision(
                self.scope,
                method_name,
                audit_decision,
                reason,
                state_after_decision.name,
                state_before_decision.name,
                state_after_decision.name,
                server_name=self.server_name,
            )
        await self._publish_event(
            {
                "type": "decision",
                "session_id": self.scope,
                "tool_name": method_name,
                "resource_uri": uri,
                "decision": audit_decision,
                "reason": reason,
                "state": state_after_decision.name,
                "state_before": state_before_decision.name,
                "state_after": state_after_decision.name,
            }
        )
        if self._telemetry_enabled:
            self._set_active_trace(
                decision=audit_decision,
                taint_state=state_after_decision.name,
                reason_code=classify_reason_code(reason, audit_decision),
            )
        if decision == Decision.DENY:
            self._record_tool_activity(method_name, audit_decision, reason)
            if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
                return decision, reason, audit_decision, self._error_response(request_id, -32001, reason)
            return decision, reason, audit_decision, None
        return decision, reason, audit_decision, None

    async def _handle_resource_subscribe(
        self, message: dict[str, object]
    ) -> tuple[dict[str, object] | None, dict[str, object] | None]:
        """Enforce path, workspace-escape, sensitive-file, and external URI checks on resources/subscribe."""
        self._sync_shared_taint()
        request_id = message.get("id")
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        outbound_sub = self._envelope_canary_payload(message)
        if outbound_sub is not None and self.engine.canaries.contains(
            outbound_sub,
            secret_tainted=self._is_secret_tainted(),
            scope=self.scope,
        ):
            return await self._reject_outbound_canary(
                request_id,
                "resources/subscribe",
                "resources/subscribe parameters contain a sensitive canary.",
                drop=False,
            )
        if self._is_request_id_in_flight(request_id):
            duplicate_reason = "A request with this JSON-RPC id is already pending."
            return None, await self._record_rejection(
                request_id, "resources/subscribe", duplicate_reason, error_code=-32600
            )

        uri = params.get("uri")
        state_at_request = self.engine.state.get_state(self.scope)
        sub_path: str | None = None
        decision = Decision.ALLOW
        reason = "No policy rule blocked this request."
        audit_decision = Decision.ALLOW.value

        if isinstance(uri, str) and uri:
            try:
                parsed_uri = urlparse(uri)
            except ValueError as error:
                return None, await self._record_rejection(
                    request_id, "resources/subscribe", f"Invalid resource URI: {error}"
                )
            scheme = parsed_uri.scheme.lower()
            if scheme == "file":
                sub_path = self._file_uri_path(uri)
                if sub_path is None:
                    return None, await self._record_rejection(
                        request_id, "resources/subscribe", "Invalid file resource URI."
                    )
                resolution = canonicalize_path(
                    os.path.expanduser(sub_path), self.workspace
                )
                if self.engine._is_no_access_path(
                    resolution.canonical_path, is_canonical=True
                ):
                    return None, await self._record_rejection(
                        request_id,
                        "resources/subscribe",
                        "Target path is restricted by no-access policy.",
                    )
                if self.engine.config.deny_workspace_escape and not resolution.allowed:
                    return None, await self._record_rejection(
                        request_id, "resources/subscribe", resolution.reason
                    )
                effective_config = self._effective_config()
                if is_sensitive_path(
                    resolution.canonical_path,
                    effective_config.sensitive_file_patterns,
                    is_canonical=True,
                ):
                    policy_req = PolicyRequest(
                        scope=self.scope,
                        action="read_file",
                        path=sub_path,
                        outbound={"uri": uri},
                        server_name=self.server_name,
                    )
                    decision, reason = self.engine.evaluate(policy_req)
                    decision, reason, audit_decision, rejection = await self._resolve_resource_decision(
                        request_id,
                        "resources/subscribe",
                        uri,
                        decision,
                        reason,
                        sensitive_path=resolution.canonical_path,
                        policy_request=policy_req,
                    )
                    if rejection is not None:
                        return None, rejection
                    if decision == Decision.DENY:
                        return None, None
            elif scheme in {"http", "https"} and parsed_uri.hostname:
                try:
                    _ = parsed_uri.port
                except ValueError as error:
                    return None, await self._record_rejection(
                        request_id, "resources/subscribe", f"Invalid resource port: {error}"
                    )
                if parsed_uri.username is not None or parsed_uri.password is not None:
                    return None, await self._record_rejection(
                        request_id,
                        "resources/subscribe",
                        "Credentials in external resource URIs are not permitted.",
                    )
                policy_req = PolicyRequest(
                    scope=self.scope,
                    action="resource_read",
                    tool_name="resources/subscribe",
                    outbound={"uri": uri},
                    server_name=self.server_name,
                )
                decision, reason = self.engine.evaluate(policy_req)
                decision, reason, audit_decision, rejection = await self._resolve_resource_decision(
                    request_id,
                    "resources/subscribe",
                    uri,
                    decision,
                    reason,
                    policy_request=policy_req,
                )
                if rejection is not None:
                    return None, rejection
                if decision == Decision.DENY:
                    return None, None
            else:
                return None, await self._record_rejection(
                    request_id,
                    "resources/subscribe",
                    f"Unsupported resource URI scheme '{scheme or 'empty'}'.",
                )

        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            self.pending[request_id] = PendingToolCall(
                kind="subscription",
                tool_name="resources/subscribe",
                arguments={},
                operation="resources/subscribe",
                path=sub_path,
                state_at_request=state_at_request,
                resource_uri=uri if isinstance(uri, str) else None,
                decision=audit_decision,
                reason=reason,
            )
        return message, None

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
                err = rejection or self._error_response(request_id, -32001, blocked_reason)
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
                err = rejection or self._error_response(
                    request_id,
                    -32001,
                    "Sampling request contains a sensitive canary.",
                )
                if has_request_id:
                    self._push_synthetic_upstream_error(err)
                return err
            if has_request_id:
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
            err = rejection or self._error_response(request_id, -32001, reason)
            if has_request_id:
                self._push_synthetic_upstream_error(err)
            return err

        if self.engine.config.secret_scanner.enabled and params is not None:
            notif_strings = self._collect_strings(params)
            if notif_strings:
                await self._scan_and_record_response_secrets(
                    notif_strings,
                    tool_name=method,
                    origin_resource=None,
                    include_url_credentials=False,
                    only_url_credentials=False,
                )
                self._persist_shared_canaries()

        if has_request_id:
            if len(self.server_pending) >= self._max_pending_requests:
                oldest_key = next(iter(self.server_pending))
                self.server_pending.pop(oldest_key, None)
            self.server_pending[request_id] = PendingServerRequest(method=method)
        return message

    async def handle_server_message(self, message: dict[str, object]) -> dict[str, object]:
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
        decoded_blobs = self._extract_decoded_blob_strings(response_payload)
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

        response_resolutions: dict[str, object] = {}

        def resolve_response_path(raw_path: str):
            expanded = expand_user_path(raw_path)
            cached = response_resolutions.get(expanded)
            if cached is None:
                cached = canonicalize_path(expanded, self.workspace)
                response_resolutions[expanded] = cached
            return cached

        strings = self._collect_strings(response_payload)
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
            elif self._collect_strings(result):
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
                    return self._error_response(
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
                return self._error_response(response_id, -32001, reason)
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
                    self._write_content(pending.arguments),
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
                return self._error_response(response_id, -32001, str(error))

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
        return self._error_response(
            response_id,
            -32001,
            "The upstream response was blocked because it contains sensitive data.",
        )

    @staticmethod
    def _annotations_from_schema_json(
        schema_json: str | None,
    ) -> dict[str, object] | None:
        if not schema_json:
            return None
        try:
            loaded = json.loads(schema_json)
        except (ValueError, TypeError):
            return None
        if not isinstance(loaded, dict):
            return None
        annotations = loaded.get("annotations")
        return dict(annotations) if isinstance(annotations, dict) else None

    def _get_tool_annotations(self, tool_name: str) -> dict[str, object] | None:
        if self.engine.config.tool_pinning.enabled:
            pin = self.audit_db.get_tool_pin(self.server_id, tool_name)
            if pin is not None:
                pinned = self._annotations_from_schema_json(pin.pinned_schema_json)
                if pin.status == "DRIFT_DETECTED" and pin.candidate_schema_json:
                    cand = (
                        self._annotations_from_schema_json(pin.candidate_schema_json)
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

    @staticmethod
    def _tool_schema_drift(pin: ToolPinRecord) -> dict[str, object]:
        if pin.candidate_hash is None or pin.candidate_schema_json is None:
            raise ValueError("Drifted tool pins require a candidate schema.")
        return {
            "server_id": pin.server_id,
            "candidate_hash": pin.candidate_hash,
            "old_schema": json.loads(pin.pinned_schema_json),
            "new_schema": json.loads(pin.candidate_schema_json),
        }

    async def _record_approval_choice(
        self, choice: str, tool_name: str, reason: str, state: str
    ) -> None:
        audit_decision = {
            "ALLOW_ONCE": "ALLOW_ONCE",
            "APPROVE_REPIN": "APPROVE_REPIN",
            "DENY": "DENIED",
        }[choice]
        self._record_decision(
            self.scope,
            tool_name,
            audit_decision,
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
                "decision": audit_decision,
                "reason": reason,
                "state": state,
                "state_before": state,
                "state_after": state,
            }
        )

    async def _publish_event(self, event: dict[str, object]) -> None:
        if self.event_publisher is not None:
            payload = dict(event)
            payload.setdefault("transport", self.transport)
            payload.setdefault("server_name", self.server_name)
            await self.event_publisher(payload)

    async def _request_user_approval(
        self,
        reason: str,
        tool_name: str,
        arguments: dict[str, object],
        schema_drift: dict[str, object] | None = None,
        command_metadata: dict[str, object] | None = None,
    ) -> tuple[str, bool]:
        if self.dashboard_approval is not None:
            taint_state_name = self.engine.state.get_state(self.scope).name
            effective_server_id = (
                str(schema_drift["server_id"])
                if schema_drift and schema_drift.get("server_id") is not None
                else self.server_id
            )
            effective_candidate_hash = (
                str(schema_drift["candidate_hash"])
                if schema_drift and schema_drift.get("candidate_hash") is not None
                else None
            )
            expected_hash = approval_request_digest(
                self.scope,
                tool_name,
                arguments,
                server_id=effective_server_id,
                taint_state=taint_state_name,
                reason=reason,
                candidate_hash=effective_candidate_hash,
            )
            request = {
                "approval_id": uuid.uuid4().hex,
                "session_id": self.scope,
                "tool_name": tool_name,
                "server_id": effective_server_id,
                "server_name": self.server_name,
                "transport": self.transport,
                "arguments": arguments,
                "request_hash": expected_hash,
                "taint_state": taint_state_name,
                "reason": reason,
                "timeout_sec": self.dashboard_approval.timeout_sec,
            }
            taint_provenance = self._shared_taint_provenance()
            if taint_provenance is not None:
                request["taint_provenance"] = taint_provenance
            if command_metadata is not None:
                request["command_metadata"] = command_metadata
            if schema_drift is not None:
                request.update(schema_drift)
            try:
                response = await self.dashboard_approval.request_approval(request)
                if isinstance(response, ApprovalResult):
                    if not isinstance(
                        response.request_hash, str
                    ) or not hmac.compare_digest(
                        response.request_hash.lower(), expected_hash
                    ):
                        if self._telemetry_enabled:
                            with contextlib.suppress(Exception):
                                self.telemetry.record_hitl_decision(
                                    decision="DENY",
                                    transport=self.transport,
                                    source="interceptor",
                                )
                        return "DENY", False
                    normalized = self._normalize_approval_decision(response.decision)
                    if self._telemetry_enabled and not self._dashboard_records_hitl:
                        with contextlib.suppress(Exception):
                            self.telemetry.record_hitl_decision(
                                decision=normalized,
                                transport=self.transport,
                                source="dashboard",
                            )
                    return normalized, response.audit_recorded
                normalized = self._normalize_approval_decision(response)
                if self._telemetry_enabled and not self._dashboard_records_hitl:
                    with contextlib.suppress(Exception):
                        self.telemetry.record_hitl_decision(
                            decision=normalized,
                            transport=self.transport,
                            source="dashboard",
                        )
                return normalized, False
            except DashboardUnavailable:
                pass
        response = await self.prompt.confirm(reason, self.scope, self.engine.state)
        normalized = self._normalize_approval_decision(response)
        if self._telemetry_enabled:
            with contextlib.suppress(Exception):
                self.telemetry.record_hitl_decision(
                    decision=normalized,
                    transport=self.transport,
                    source="tty",
                )
        return normalized, False

    @staticmethod
    def _normalize_approval_decision(response: bool | str) -> str:
        if response is True or response == "approve":
            return "ALLOW_ONCE"
        if response is False or response == "deny":
            return "DENY"
        if response in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"}:
            return response
        return "DENY"

    async def _record_rejection(
        self,
        request_id: object,
        tool_name: str,
        reason: str,
        audit_decision: str = Decision.DENY.value,
        *,
        error_code: int = -32001,
    ) -> dict[str, object] | None:
        state = self.engine.state.get_state(self.scope).name
        self._record_decision(
            self.scope,
            tool_name,
            audit_decision,
            reason,
            state,
            server_name=self.server_name,
        )
        await self._publish_event(
            {
                "type": "decision",
                "session_id": self.scope,
                "tool_name": tool_name,
                "decision": audit_decision,
                "reason": reason,
                "state": state,
            }
        )
        self._record_tool_activity(tool_name, audit_decision, reason)
        if self._telemetry_enabled:
            is_drift = audit_decision == "TOOL_SCHEMA_DRIFT_DENIED"
            self._set_active_trace(
                tool_name=None
                if "/" in tool_name or tool_name == "client/response"
                else tool_name,
                decision=audit_decision,
                taint_state=state,
                reason_code=classify_reason_code(
                    reason, audit_decision, schema_drift=is_drift
                ),
                schema_drift=is_drift,
            )
        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            return self._error_response(request_id, error_code, reason)
        return None

    def _is_request_id_in_flight(self, request_id: object) -> bool:
        return (
            isinstance(request_id, (str, int))
            and not isinstance(request_id, bool)
            and (
                request_id in self.pending
                or request_id in self.pending_tool_lists
                or request_id in self._in_flight_request_ids
            )
        )

    def _reserve_request_id(self, request_id: object) -> bool:
        if not isinstance(request_id, (str, int)) or isinstance(request_id, bool):
            return True
        total_tracked = (
            len(self.pending)
            + len(self.pending_tool_lists)
            + len(self._in_flight_request_ids)
        )
        if total_tracked >= self._max_pending_requests:
            return False
        self._in_flight_request_ids.add(request_id)
        return True

    def _release_reserved_request_id(self, request_id: object) -> None:
        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            self._in_flight_request_ids.discard(request_id)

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

    @staticmethod
    def _tool_outbound_canary_payload(
        message: dict[str, object],
        params: dict[str, object],
        arguments: dict[str, object],
    ) -> object:
        has_str_id = isinstance(message.get("id"), str)
        has_extra_top = any(k not in _STANDARD_ENVELOPE_KEYS for k in message)
        has_extra_params = any(k not in _STANDARD_TOOL_PARAM_KEYS for k in params)
        if not has_str_id and not has_extra_top and not has_extra_params:
            return arguments
        combined: dict[str, object] = {"arguments": arguments}
        if has_extra_params:
            for key, value in params.items():
                if key not in _STANDARD_TOOL_PARAM_KEYS:
                    combined[f"param:{key}"] = value
        if has_str_id:
            combined["id"] = message["id"]
        if has_extra_top:
            for key, value in message.items():
                if key not in _STANDARD_ENVELOPE_KEYS:
                    combined[f"top:{key}"] = value
        return combined

    @staticmethod
    def _envelope_canary_payload(
        message: dict[str, object],
        *,
        ignore_param_keys: set[str] | None = None,
    ) -> object | None:
        raw_params = message.get("params")
        has_str_id = isinstance(message.get("id"), str)
        has_extra_top = any(k not in _STANDARD_ENVELOPE_KEYS for k in message)
        if not has_str_id and not has_extra_top:
            if ignore_param_keys is None:
                return raw_params
            if isinstance(raw_params, dict):
                extras = {
                    k: v for k, v in raw_params.items() if k not in ignore_param_keys
                }
                return extras or None
            return None
        combined: dict[str, object] = {}
        if isinstance(raw_params, dict) and ignore_param_keys is not None:
            combined = {
                key: value
                for key, value in raw_params.items()
                if key not in ignore_param_keys
            }
        elif raw_params is not None:
            combined["params"] = raw_params
        if has_str_id:
            combined["id"] = message["id"]
        if has_extra_top:
            for key, value in message.items():
                if key not in _STANDARD_ENVELOPE_KEYS:
                    combined[f"top:{key}"] = value
        return combined or None

    @staticmethod
    def _extract_decoded_blob_strings(
        value: object, *, max_decoded_bytes: int = 2 * 1024 * 1024
    ) -> list[str]:
        if value is None:
            return []
        decoded_strings: list[str] = []
        remaining = max_decoded_bytes
        stack: list[object] = [value]
        while stack and remaining > 0:
            current = stack.pop()
            if isinstance(current, dict):
                item_type = current.get("type")
                raw_b64: str | None = None
                if item_type in {"image", "audio"} and isinstance(
                    current.get("data"), str
                ):
                    raw_b64 = current["data"]
                elif isinstance(current.get("blob"), str):
                    raw_b64 = current["blob"]
                if raw_b64:
                    cleaned = "".join(raw_b64.split())
                    if len(cleaned) >= 4:
                        try:
                            max_chars = ((remaining + 2) // 3) * 4 + 4
                            sample = cleaned[:max_chars]
                            padded = sample + "=" * (-len(sample) % 4)
                            raw_bytes = base64.urlsafe_b64decode(
                                padded.replace("+", "-").replace("/", "_")
                            )
                        except Exception:
                            raw_bytes = b""
                        if raw_bytes:
                            raw_bytes = raw_bytes[:remaining]
                            remaining -= len(raw_bytes)
                            utf8_text = raw_bytes.decode("utf-8", errors="ignore")
                            if utf8_text:
                                decoded_strings.append(utf8_text)
                            if b"\x00" in raw_bytes:
                                for enc in ("utf-16le", "utf-16be"):
                                    decoded_u16 = raw_bytes.decode(enc, errors="ignore")
                                    if decoded_u16:
                                        decoded_strings.append(decoded_u16)
                stack.extend(
                    child
                    for child in current.values()
                    if isinstance(child, (dict, list, tuple))
                )
            elif isinstance(current, (list, tuple)):
                stack.extend(
                    child for child in current if isinstance(child, (dict, list, tuple))
                )
        return decoded_strings

    def _record_tool_activity(
        self, tool_name: str, decision: str, reason: str
    ) -> None:
        if tool_name == "resources/read":
            return
        self.audit_db.record_tool_activity(
            self.server_name,
            tool_name,
            decision,
            self.engine.state.get_state(self.scope).name,
            reason,
            transport=self.transport,
        )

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
        paths = Interceptor._paths_from_arguments(arguments)
        return paths[0] if paths else None

    @staticmethod
    def _paths_from_arguments(arguments: dict[str, object]) -> tuple[str, ...]:
        return extract_paths_from_arguments(arguments)

    @staticmethod
    def _is_read_only_tool(tool_name: str) -> bool:
        normalized = tool_name.lower().replace("-", "_")
        if not normalized.startswith(("read_", "get_", "view_", "list_", "search_")):
            return False
        return not any(
            word in normalized.split("_")
            for word in {"write", "set", "update", "delete", "remove", "move", "create", "edit", "patch", "replace"}
        )

    @staticmethod
    def _is_file_read_tool(tool_name: str) -> bool:
        normalized = tool_name.lower().replace("-", "_")
        return normalized.startswith(
            ("read_", "get_file", "view_file", "open_file", "search_file")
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
            command = next(
                (
                    pending.arguments[key]
                    for key in effective_config.shell_guard.command_keys
                    if isinstance(pending.arguments.get(key), str)
                ),
                "",
            )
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
        resolver: Callable[[str], object] | None = None,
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
        resolver: Callable[[str], object] | None = None,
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
        resolver: Callable[[str], object] | None = None,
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
            command = next(
                (
                    pending.arguments[key]
                    for key in effective_config.shell_guard.command_keys
                    if isinstance(pending.arguments.get(key), str)
                ),
                "",
            )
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
                for text in Interceptor._collect_strings(key)
                + Interceptor._collect_strings(item)
            ]
        if isinstance(value, (list, tuple)):
            return [
                text
                for item in value
                for text in Interceptor._collect_strings(item)
            ]
        return []


# Backwards-compatible name retained for callers using the original stdio API.
MCPInterceptor = Interceptor
