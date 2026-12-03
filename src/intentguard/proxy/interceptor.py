"""Policy and taint interception for MCP JSON-RPC messages."""

from __future__ import annotations

import contextlib
import hmac
import os
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from intentguard.engine.canonicalizer import (
    PathResolution,
    canonicalize_path,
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
from intentguard.engine.state import TaintState
from intentguard.hitl.dashboard import ApprovalResult, DashboardUnavailable
from intentguard.hitl.tty_prompt import TtyPrompt
from intentguard.proxy import mcp_helpers
from intentguard.proxy.mcp_helpers import (
    _ACTIVE_INTERCEPT_TRACE,
    ApprovalPrompt,
    DashboardApprovalRequester,
    PendingServerRequest,
    PendingToolCall,
    _InterceptTelemetryState,
)
from intentguard.proxy.mcp_helpers import (
    STANDARD_ENVELOPE_KEYS as _STANDARD_ENVELOPE_KEYS,  # noqa: F401
)
from intentguard.proxy.mcp_helpers import (
    STANDARD_TOOL_PARAM_KEYS as _STANDARD_TOOL_PARAM_KEYS,  # noqa: F401
)
from intentguard.proxy.resource_mixin import _ResourceInterceptionMixin
from intentguard.proxy.response_mixin import _ResponseInterceptionMixin
from intentguard.storage.audit_db import (
    AuditDB,
    AuditRecord,
    ToolPinRecord,
    approval_request_digest,
    server_id_for_command,
    server_name_for_command,
)
from intentguard.telemetry import (
    NOOP_TELEMETRY,
    TelemetryRecorder,
    classify_reason_code,
)


class Interceptor(_ResourceInterceptionMixin, _ResponseInterceptionMixin):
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
        resolve_once: Callable[[str], PathResolution],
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
        command: str | None = None
        if self.engine._is_shell_tool(tool_name, effective_config):
            for key in effective_config.shell_guard.command_keys:
                raw_cmd = arguments.get(key)
                if isinstance(raw_cmd, str):
                    command = raw_cmd
                    break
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
        }.get(approval_choice or "", decision.value)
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

    @staticmethod
    def _annotations_from_schema_json(
        schema_json: str | None,
    ) -> dict[str, object] | None:
        return mcp_helpers.annotations_from_schema_json(schema_json)

    @staticmethod
    def _tool_schema_drift(pin: ToolPinRecord) -> dict[str, object]:
        return mcp_helpers.tool_schema_drift(pin)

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
        return mcp_helpers.normalize_approval_decision(response)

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

    @staticmethod
    def _tool_outbound_canary_payload(
        message: dict[str, object],
        params: dict[str, object],
        arguments: dict[str, object],
    ) -> object:
        return mcp_helpers.tool_outbound_canary_payload(message, params, arguments)

    @staticmethod
    def _envelope_canary_payload(
        message: dict[str, object],
        *,
        ignore_param_keys: set[str] | None = None,
    ) -> object | None:
        return mcp_helpers.envelope_canary_payload(
            message, ignore_param_keys=ignore_param_keys
        )

    @staticmethod
    def _extract_decoded_blob_strings(
        value: object, *, max_decoded_bytes: int = 2 * 1024 * 1024
    ) -> list[str]:
        return mcp_helpers.extract_decoded_blob_strings(
            value, max_decoded_bytes=max_decoded_bytes
        )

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
        return mcp_helpers.error_response(request_id, code, message)

    @staticmethod
    def _operation(tool_name: str, arguments: dict[str, object]) -> str:
        return mcp_helpers.operation_for_tool(tool_name, arguments)

    @staticmethod
    def _path_from_arguments(arguments: dict[str, object]) -> str | None:
        return mcp_helpers.path_from_arguments(arguments)

    @staticmethod
    def _paths_from_arguments(arguments: dict[str, object]) -> tuple[str, ...]:
        return mcp_helpers.paths_from_arguments(arguments)

    @staticmethod
    def _is_read_only_tool(tool_name: str) -> bool:
        return mcp_helpers.is_read_only_tool(tool_name)

    @staticmethod
    def _is_file_read_tool(tool_name: str) -> bool:
        return mcp_helpers.is_file_read_tool(tool_name)

    @staticmethod
    def _file_uri_path(uri: str) -> str | None:
        return mcp_helpers.file_uri_path(uri)

    @staticmethod
    def _write_content(arguments: dict[str, object]) -> str | bytes | None:
        return mcp_helpers.write_content(arguments)

    @staticmethod
    def _collect_strings(value: object) -> list[str]:
        return mcp_helpers.collect_strings(value)


# Backwards-compatible name retained for callers using the original stdio API.
MCPInterceptor = Interceptor
