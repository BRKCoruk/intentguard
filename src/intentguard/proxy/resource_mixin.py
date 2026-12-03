"""Resource read and subscription interception logic for IntentGuard MCP Interceptor."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from intentguard.engine.canonicalizer import canonicalize_path, is_sensitive_path
from intentguard.engine.policy_engine import Decision, PolicyEngine, PolicyRequest
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState
from intentguard.proxy import mcp_helpers
from intentguard.proxy.mcp_helpers import PendingToolCall
from intentguard.storage.audit_db import AuditDB, AuditRecord
from intentguard.telemetry import classify_reason_code


class _ResourceInterceptionMixin:
    """Mixin implementing resources/read and resources/subscribe checks."""

    if TYPE_CHECKING:
        engine: PolicyEngine
        workspace: Path
        audit_db: AuditDB
        provenance: ProvenanceTracker
        scope: str
        server_name: str
        _telemetry_enabled: bool
        pending: dict[str | int, PendingToolCall]

        def _effective_config(self): ...
        def _sync_shared_taint(self) -> None: ...
        def _is_secret_tainted(self) -> bool: ...
        def _is_request_id_in_flight(self, request_id: object) -> bool: ...
        def _reserve_request_id(self, request_id: object) -> bool: ...
        def _release_reserved_request_id(self, request_id: object) -> None: ...
        def _persist_shared_taint(
            self, level: TaintState, tool_name: str, origin_resource: str | None
        ) -> None: ...
        def _origin_resource_summary(self, value: str | None) -> str | None: ...
        def _matches_untrusted_path(self, canonical_path: str) -> bool: ...
        def _clear_shared_taint_after_declassify(self) -> bool: ...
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
        def _set_active_trace(
            self,
            *,
            method: str | None = None,
            tool_name: str | None = None,
            decision: str | None = None,
            taint_state: str | None = None,
            reason_code: str | None = None,
            schema_drift: bool | None = None,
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
        async def _reject_outbound_canary(
            self,
            request_id: object,
            method_label: str,
            reason: str,
            *,
            drop: bool = False,
        ) -> tuple[None, dict[str, object] | None]: ...
        async def _request_user_approval(
            self,
            reason: str,
            tool_name: str,
            arguments: dict[str, object],
            schema_drift: dict[str, object] | None = None,
            command_metadata: dict[str, object] | None = None,
        ) -> tuple[str, bool]: ...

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
            return None, await self._record_rejection(
                request_id, "resources/read", reason
            )
        extra_envelope = mcp_helpers.envelope_canary_payload(
            message, ignore_param_keys={"uri"}
        )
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
            path = mcp_helpers.file_uri_path(uri)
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
            self._record_tool_activity("resources/read", audit_decision, reason)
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
        }.get(approval_choice or "", decision.value)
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
                return (
                    decision,
                    reason,
                    audit_decision,
                    mcp_helpers.error_response(request_id, -32001, reason),
                )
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
        outbound_sub = mcp_helpers.envelope_canary_payload(message)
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
                sub_path = mcp_helpers.file_uri_path(uri)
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
                        request_id,
                        "resources/subscribe",
                        f"Invalid resource port: {error}",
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
