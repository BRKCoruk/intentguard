"""Loopback HTTP approval client and verification helpers for the HITL dashboard."""

from __future__ import annotations

import asyncio
import hmac
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from http.client import HTTPException as HTTPClientException
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    build_opener,
)
from urllib.request import (
    Request as URLRequest,
)

from intentguard.runtime_paths import dashboard_proxy_token_path
from intentguard.storage.audit_db import approval_request_digest, redact_sensitive_data


class DashboardUnavailable(ConnectionError):
    """The dashboard approval API could not be reached."""


class _DashboardVerificationError(ValueError):
    """Target endpoint on 127.0.0.1 did not verify as an IntentGuard dashboard."""


class _DashboardAuthRejectedError(ValueError):
    """Target IntentGuard dashboard rejected the local dashboard token."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise _DashboardVerificationError(
            "Dashboard HTTP redirects are not allowed."
        )


_LOOPBACK_OPENER = build_opener(ProxyHandler({}), _NoRedirectHandler())


def _validate_loopback_url(url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.port is None
        or not 0 < parsed.port < 65536
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("Dashboard requests are restricted to http://127.0.0.1:<port>.")


@dataclass(frozen=True)
class ApprovalResult:
    decision: str
    audit_recorded: bool
    request_hash: str | None = None


class DashboardApprovalClient:
    def __init__(
        self,
        port: int,
        csrf_token: str,
        timeout_sec: int = 60,
        *,
        record_audit: bool = True,
    ) -> None:
        if not 0 < port < 65536:
            raise ValueError("Dashboard port must be between 1 and 65535.")
        self.base_url = f"http://127.0.0.1:{port}"
        self.csrf_token = csrf_token
        self.timeout_sec = timeout_sec
        self.record_audit = record_audit
        self._approval_decisions: dict[tuple[str, str, str], int] = {}

    @classmethod
    async def connect(
        cls,
        port: int,
        timeout_sec: int = 60,
        token_path: str | Path | None = None,
        workspace: str | Path | None = None,
        database_path: str | Path | None = None,
        record_audit: bool = True,
    ) -> DashboardApprovalClient:
        try:
            token = await asyncio.to_thread(
                _fetch_dashboard_token, port, token_path, workspace, database_path
            )
        except (OSError, ValueError, HTTPClientException) as error:
            raise DashboardUnavailable("Could not connect to the dashboard.") from error
        return cls(port, token, timeout_sec, record_audit=record_audit)

    async def publish_event(self, event: dict[str, object]) -> None:
        payload = {
            str(key): redact_sensitive_data(value)
            for key, value in event.items()
        }
        key = self._decision_key(payload)
        if key is not None and self._approval_decisions.get(key, 0) > 0:
            payload["record_audit"] = False
            remaining = self._approval_decisions[key] - 1
            if remaining:
                self._approval_decisions[key] = remaining
            else:
                del self._approval_decisions[key]
        elif not self.record_audit and payload.get("type") == "decision":
            payload.setdefault("record_audit", False)
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/events",
                payload,
                5,
            )
        except (OSError, ValueError, HTTPClientException) as error:
            raise DashboardUnavailable("Could not publish an event to the dashboard.") from error

    async def request_approval(self, payload: dict[str, object]) -> ApprovalResult:
        approval_id = str(payload["approval_id"])
        session_id = str(payload["session_id"])
        tool_name = str(payload["tool_name"])
        raw_arguments = payload.get("arguments")
        arguments = raw_arguments if isinstance(raw_arguments, Mapping) else {}
        expected_hash = approval_request_digest(
            session_id,
            tool_name,
            arguments,
            server_id=str(payload.get("server_id") or "") or None,
            taint_state=str(payload.get("taint_state") or "") or None,
            reason=str(payload.get("reason") or "") or None,
            candidate_hash=str(payload.get("candidate_hash") or "") or None,
        )
        provided_hash = payload.get("request_hash")
        if provided_hash is not None and not (
            isinstance(provided_hash, str)
            and hmac.compare_digest(provided_hash.lower(), expected_hash)
        ):
            raise ValueError("Approval payload request_hash does not match arguments.")
        submission = {**payload, "request_hash": expected_hash}
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/approvals",
                submission,
                5,
            )
        except (OSError, ValueError, HTTPClientException) as error:
            await self._best_effort_deny(approval_id, expected_hash)
            raise DashboardUnavailable("Dashboard approval API is unavailable.") from error

        try:
            result = await asyncio.to_thread(
                self._request_json,
                "GET",
                (
                    f"{self.base_url}/api/approvals/"
                    f"{quote(approval_id, safe='')}/wait"
                    f"?request_hash={quote(expected_hash, safe='')}"
                ),
                None,
                self.timeout_sec + 5,
            )
        except (OSError, ValueError, HTTPClientException):
            audited = await self._best_effort_deny(approval_id, expected_hash)
            return ApprovalResult("DENY", audited, request_hash=expected_hash)
        decision = result.get("decision")
        returned_hash = result.get("request_hash")
        audit_recorded = result.get("audit_recorded") == "true"
        if not isinstance(returned_hash, str) or not hmac.compare_digest(
            returned_hash.lower(), expected_hash
        ):
            return ApprovalResult("DENY", False, request_hash=None)
        if audit_recorded:
            decision_key = decision if isinstance(decision, str) else ""
            audit_decision = {
                "ALLOW_ONCE": "ALLOW_ONCE",
                "DECLASSIFY": "DECLASSIFIED",
                "APPROVE_REPIN": "APPROVE_REPIN",
                "DENY": "DENIED",
            }.get(decision_key, "DENIED")
            key = (session_id, tool_name, audit_decision)
            self._approval_decisions[key] = self._approval_decisions.get(key, 0) + 1
        if decision in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"}:
            return ApprovalResult(decision, audit_recorded, request_hash=expected_hash)
        return ApprovalResult("DENY", audit_recorded, request_hash=expected_hash)

    @staticmethod
    def _decision_key(
        event: dict[str, object],
    ) -> tuple[str, str, str] | None:
        if event.get("type") != "decision":
            return None
        session_id = event.get("session_id")
        tool_name = event.get("tool_name")
        decision = event.get("decision")
        if (
            not isinstance(session_id, str)
            or not isinstance(tool_name, str)
            or not isinstance(decision, str)
        ):
            return None
        return session_id, tool_name, decision

    async def _best_effort_deny(
        self, approval_id: str, request_hash: str | None = None
    ) -> bool:
        body: dict[str, object] = {}
        if request_hash is not None:
            body["request_hash"] = request_hash
        else:
            return False
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/approvals/{quote(approval_id, safe='')}/cancel",
                body,
                2,
            )
            return True
        except (OSError, ValueError, HTTPClientException):
            sys.stderr.write(
                "IntentGuard dashboard: could not submit fail-closed approval cancellation.\n"
            )
            sys.stderr.flush()
            return False

    def _request_json(
        self,
        method: str,
        url: str,
        payload: dict[str, object] | None,
        timeout: int,
    ) -> dict[str, object]:
        return _dashboard_request_json(
            method, url, self.csrf_token, payload, timeout
        )


def _fetch_dashboard_token(
    port: int,
    token_path: str | Path | None = None,
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> str:
    if not 0 < port < 65536:
        raise ValueError("Dashboard port must be between 1 and 65535.")
    health_url = f"http://127.0.0.1:{port}/api/proxy/health"
    _validate_loopback_url(health_url)

    # Probe unauthenticated first so we never send the local token to a foreign service.
    probe_request = URLRequest(
        health_url,
        headers={"Accept": "application/json"},
        method="GET",
    )
    try:
        with _LOOPBACK_OPENER.open(probe_request, timeout=2):
            raise _DashboardVerificationError(
                "Target service on 127.0.0.1 did not require IntentGuard authentication."
            )
    except HTTPError as error:
        body = error.read(4096)
        if error.code != 403:
            raise _DashboardVerificationError(
                f"Target service on 127.0.0.1 returned HTTP {error.code} instead of 403."
            ) from error
        try:
            detail = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as parse_error:
            raise _DashboardVerificationError(
                "Target service on 127.0.0.1 did not return an IntentGuard JSON error."
            ) from parse_error
        if detail != {"detail": "Forbidden"}:
            raise _DashboardVerificationError(
                "Target service on 127.0.0.1 did not match IntentGuard dashboard."
            ) from None
    except HTTPClientException as error:
        raise _DashboardVerificationError(
            "Target service on 127.0.0.1 did not return a valid HTTP response."
        ) from error

    token_file = (
        Path(token_path)
        if token_path is not None
        else dashboard_proxy_token_path(workspace=workspace, database_path=database_path)
    )
    token = token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError("Dashboard token file is empty.")

    auth_request = URLRequest(
        health_url,
        headers={"Accept": "application/json", "X-IntentGuard-Token": token},
        method="GET",
    )
    try:
        with _LOOPBACK_OPENER.open(auth_request, timeout=5) as response:
            if response.status != 200:
                raise _DashboardVerificationError(
                    f"Dashboard /api/proxy/health verification returned status {response.status}."
                )
            payload = json.loads(response.read(1_000_000).decode("utf-8"))
    except HTTPError as error:
        if error.code in {401, 403}:
            raise _DashboardAuthRejectedError(
                "Dashboard rejected the local authentication token."
            ) from error
        raise _DashboardVerificationError(
            f"Dashboard /api/proxy/health verification failed with HTTP {error.code}."
        ) from error
    except HTTPClientException as error:
        raise _DashboardVerificationError(
            "Dashboard /api/proxy/health returned an incomplete HTTP response."
        ) from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _DashboardVerificationError(
            "Dashboard /api/proxy/health returned invalid JSON."
        ) from error
    if not isinstance(payload, dict) or payload.get("status") != "ok":
        raise _DashboardVerificationError(
            "Dashboard /api/proxy/health returned an unexpected payload."
        )
    return token


def _read_bounded_http_body(response: Any, max_bytes: int = 2 * 1024 * 1024) -> bytes:
    chunks = bytearray()
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        chunks.extend(chunk)
        if len(chunks) > max_bytes:
            raise ValueError("Dashboard response exceeded maximum allowed size.")
    return bytes(chunks)


def _dashboard_request_json(
    method: str,
    url: str,
    csrf_token: str,
    payload: dict[str, object] | None,
    timeout: int,
) -> dict[str, object]:
    _validate_loopback_url(url)
    body = (
        json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if payload is not None
        else None
    )
    request = URLRequest(  # noqa: S310  # Loopback URL validated above
        url,
        data=body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-IntentGuard-Token": csrf_token,
        },
        method=method,
    )
    with _LOOPBACK_OPENER.open(request, timeout=timeout) as response:
        raw = _read_bounded_http_body(response)
        result = json.loads(raw.decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("Dashboard returned an invalid approval response.")
    return result
