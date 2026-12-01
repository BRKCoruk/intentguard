"""Local FastAPI dashboard and live WebSocket event hub."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
import errno
import hashlib
import hmac
from http.client import HTTPException as HTTPClientException
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from importlib import resources
from pathlib import Path
from typing import Literal
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request as URLRequest,
    build_opener,
)

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field, field_validator

from intentguard.storage.audit_db import (
    AuditDB,
    approval_request_digest,
    redact_sensitive_data,
)
from intentguard.storage.audit_export import export_audit
from intentguard.telemetry import NOOP_TELEMETRY, TelemetryRecorder

def _load_dashboard_html() -> str:
    """Load the Web HITL dashboard HTML template from package resources."""
    return (
        resources.files("intentguard.hitl")
        .joinpath("static", "dashboard.html")
        .read_text(encoding="utf-8")
    )


_DASHBOARD_HTML = _load_dashboard_html()


def build_decision_brief(
    approval: dict[str, object], lang: str = "en"
) -> dict[str, object]:
    """Build a deterministic, human-readable summary from an approval request."""
    locale = "tr" if lang == "tr" else "en"
    arguments = approval.get("arguments")
    arguments = arguments if isinstance(arguments, dict) else {}
    command = approval.get("command_metadata")
    command = command if isinstance(command, dict) else {}
    provenance = approval.get("taint_provenance")
    provenance = provenance if isinstance(provenance, dict) else {}
    tool_name = str(approval.get("tool_name") or "tool")
    server_name = str(approval.get("server_name") or "mcp-server")
    reason = str(approval.get("reason") or "")
    taint_state = str(approval.get("taint_state") or "CLEAN")
    binary = str(command.get("binary") or "")
    is_drift = reason == "TOOL_SCHEMA_DRIFT"
    is_shell = bool(command) or tool_name.lower() in {
        "bash", "sh", "zsh", "powershell", "pwsh", "cmd", "exec",
        "run_command", "execute_command", "terminal",
    }

    url = _approval_target_url(arguments)
    hostname = urlsplit(url).hostname if url else None
    network_tool = tool_name.lower() in {
        "fetch", "fetch_web", "http_get", "http_post", "web_search",
        "request", "send_request",
    } or tool_name.lower().startswith(("http_", "fetch_"))
    is_network = bool(url and _is_external_host(hostname)) or network_tool
    high_risk_binaries = {
        "curl", "wget", "nc", "ncat", "netcat", "scp", "sftp", "ssh",
        "base64", "xxd", "certutil", "invoke-webrequest", "iwr", "irm",
    }
    is_high_risk_binary = binary.lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1] in high_risk_binaries
    is_shell = is_shell or is_high_risk_binary
    file_paths = _approval_file_paths(arguments, command)
    file_path = file_paths[0] if file_paths else None
    tool_lower = tool_name.lower()
    write_tool = any(
        word in tool_lower
        for word in ("write", "edit", "move", "rename", "delete", "remove", "create", "upload")
    )
    write_binary = binary.lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1] in {
        "cp", "mv", "rm", "rmdir", "tee", "touch", "install",
    }
    is_file_write = write_tool or write_binary

    if taint_state == "SECRET_TAINT" and (is_network or is_shell or is_drift):
        risk = "CRITICAL"
    elif taint_state == "SECRET_TAINT" and is_file_write:
        risk = "HIGH"
    elif is_high_risk_binary or (
        taint_state == "UNTRUSTED_INPUT" and (is_network or is_shell)
    ):
        risk = "HIGH"
    elif (
        taint_state == "UNTRUSTED_INPUT" and is_file_write
    ) or (taint_state == "CLEAN" and is_network):
        risk = "MEDIUM"
    else:
        risk = "LOW"

    is_send_action = any(
        word in tool_lower for word in ("post", "send", "upload")
    )
    available = approval.get("available_decisions")
    available = available if isinstance(available, list) else []
    origin_server = provenance.get("origin_server")
    origin_tool = provenance.get("origin_tool")
    origin_resource = provenance.get("origin_resource")
    provenance_reason = provenance.get("reason")

    if locale == "tr":
        if is_drift:
            what_it_wants = (
                f"'{tool_name}' aracının değişen şemasını kullanarak bekleyen çağrıyı "
                "çalıştırmak istiyor"
            )
        elif is_shell:
            what_it_wants = (
                f"Sistemde '{binary or tool_name}' kabuk komutunu çalıştırmak istiyor"
            )
        elif is_network and url:
            action = "veri göndermeye" if is_send_action else "erişmeye"
            what_it_wants = f"Harici '{hostname}' adresine {action} çalışıyor"
        elif is_network:
            what_it_wants = f"Harici ağ aracı '{tool_name}' ile iletişim kurmak istiyor"
        elif is_file_write and file_path:
            what_it_wants = f"Yerel '{file_path}' dosyasına yazmak istiyor"
        elif file_path:
            what_it_wants = f"Yerel '{file_path}' dosyasına erişmek istiyor"
        else:
            what_it_wants = f"'{tool_name}' aracını çalıştırmak istiyor"

        if is_drift:
            why_stopped = "Araç açıklaması veya parametre şeması sabitlenen sürümden değişti."
        elif "protected" in reason.lower():
            why_stopped = "İşlem IntentGuard tarafından korunan bir dosya veya yolu hedefliyor."
        elif "sensitive" in reason.lower() or command.get("sensitive_paths"):
            why_stopped = "İşlem hassas bir dosyaya erişim içerdiği için durduruldu."
        elif command.get("plain_reason"):
            why_stopped = (
                "Kabuk komutu güvenlik politikası incelemesine takıldı: "
                f"{command['plain_reason']}"
            )
        elif is_network:
            why_stopped = "Dış ağ erişimi güvenlik politikası gereği kullanıcı onayı bekliyor."
        else:
            why_stopped = "İşlem mevcut güvenlik politikası gereği kullanıcı onayı bekliyor."
        if taint_state != "CLEAN":
            why_stopped = f"Oturum {taint_state} seviyesinde. {why_stopped}"
        if origin_server or origin_tool or origin_resource:
            source = f"'{origin_server}' sunucusu" if origin_server else "Önceki bir araç çağrısı"
            if origin_tool:
                source += f" '{origin_tool}' aracını kullandı"
            resource = f" ve '{origin_resource}' kaynağına erişti" if origin_resource else ""
            why_stopped += f" Taint kaynağı: {source}{resource}."
            if provenance_reason:
                why_stopped += f" Kaynak açıklaması: {provenance_reason}"

        if is_drift:
            impact_summary = (
                "Approve & Re-pin yeni şemayı sabitler ve yalnızca bekleyen çağrıyı sürdürür."
            )
        elif "DECLASSIFY" in available:
            impact_summary = (
                "Approve Once yalnızca bu çağrıya izin verir; Approve & Declassify "
                "oturum taint'ini CLEAN yapar."
            )
        elif taint_state == "SECRET_TAINT":
            impact_summary = (
                "Approve Once yalnızca bu çağrıya izin verir; oturum SECRET_TAINT kalır."
            )
        else:
            impact_summary = "Approve Once yalnızca bu çağrıya izin verir; oturum durumu değişmez."

        labels = {
            "url": "Hedef URL",
            "path": "Dosya Yolu",
            "binary": "Kabuk İkilisi",
            "chaining": "Zincirleme Durumu",
            "server": "Sunucu Adı",
        }
    else:
        if is_drift:
            what_it_wants = (
                f"Wants to run the pending call using the changed schema of '{tool_name}'"
            )
        elif is_shell:
            what_it_wants = (
                f"Wants to run the shell command '{binary or tool_name}' on the system"
            )
        elif is_network and url:
            action = "send data to" if is_send_action else "access"
            what_it_wants = f"Attempting to {action} external host '{hostname}'"
        elif is_network:
            what_it_wants = f"Wants to communicate using external network tool '{tool_name}'"
        elif is_file_write and file_path:
            what_it_wants = f"Wants to write to local file '{file_path}'"
        elif file_path:
            what_it_wants = f"Wants to access local file '{file_path}'"
        else:
            what_it_wants = f"Wants to run tool '{tool_name}'"

        if is_drift:
            why_stopped = "The tool description or parameter schema changed from the pinned version."
        elif "protected" in reason.lower():
            why_stopped = "The operation targets a file or path protected by IntentGuard."
        elif "sensitive" in reason.lower() or command.get("sensitive_paths"):
            why_stopped = "Stopped because the operation accesses a sensitive file."
        elif command.get("plain_reason"):
            why_stopped = (
                f"Shell command flagged by security policy: {command['plain_reason']}"
            )
        elif is_network:
            why_stopped = "External network access requires user approval under the active security policy."
        else:
            why_stopped = "This action requires user approval under the active security policy."
        if taint_state != "CLEAN":
            why_stopped = f"Session is in {taint_state} state. {why_stopped}"
        if origin_server or origin_tool or origin_resource:
            source = f"server '{origin_server}'" if origin_server else "A previous tool call"
            if origin_tool:
                source += f" used tool '{origin_tool}'"
            resource = f" and accessed '{origin_resource}'" if origin_resource else ""
            why_stopped += f" Taint origin: {source}{resource}."
            if provenance_reason:
                why_stopped += f" Origin detail: {provenance_reason}"

        if is_drift:
            impact_summary = (
                "Approve & Re-pin pins the new schema and allows only the pending call to continue."
            )
        elif "DECLASSIFY" in available:
            impact_summary = (
                "Approve Once allows only this call; Approve & Declassify resets session taint to CLEAN."
            )
        elif taint_state == "SECRET_TAINT":
            impact_summary = (
                "Approve Once allows only this call; the session remains SECRET_TAINT."
            )
        else:
            impact_summary = "Approve Once allows only this call; session state does not change."

        labels = {
            "url": "Target URL",
            "path": "File Path",
            "binary": "Shell Binary",
            "chaining": "Chaining",
            "server": "Server Name",
        }

    highlighted: list[dict[str, str]] = []
    if url:
        highlighted.append({"label": labels["url"], "value": url})
    for path in file_paths[:5]:
        highlighted.append({"label": labels["path"], "value": path})
    if binary:
        highlighted.append({"label": labels["binary"], "value": binary})
    if "has_chaining" in command:
        highlighted.append(
            {"label": labels["chaining"], "value": str(bool(command["has_chaining"]))}
        )
    highlighted.append({"label": labels["server"], "value": server_name})
    return {
        "risk_level": risk,
        "what_it_wants": what_it_wants,
        "why_stopped": why_stopped,
        "impact_summary": impact_summary,
        "highlighted_params": highlighted,
    }


def _approval_target_url(arguments: dict[str, object]) -> str | None:
    candidates: list[str] = []

    def collect(value: object, key: str = "") -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                collect(child, str(child_key).lower())
        elif isinstance(value, list):
            for child in value:
                collect(child, key)
        elif isinstance(value, str):
            if key in {"url", "uri", "endpoint", "target"}:
                candidates.append(value)
            candidates.extend(re.findall(r"https?://[^\s\"'<>]+", value))

    collect(arguments)
    for candidate in candidates:
        try:
            parsed = urlsplit(candidate.strip())
            hostname = parsed.hostname
            if parsed.scheme not in {"http", "https"} or not hostname:
                continue
            host = f"[{hostname}]" if ":" in hostname else hostname
            port = f":{parsed.port}" if parsed.port else ""
            return f"{parsed.scheme}://{host}{port}{parsed.path}"
        except ValueError:
            continue
    return None


def _approval_file_paths(
    arguments: dict[str, object], command_metadata: dict[str, object]
) -> list[str]:
    paths: list[str] = []
    extracted = command_metadata.get("extracted_paths")
    if isinstance(extracted, list):
        for path in extracted:
            if isinstance(path, str) and path and path not in paths:
                paths.append(path)
    if paths:
        return paths
    for key, value in arguments.items():
        if str(key).lower() in {
            "path", "filepath", "file_path", "filename", "destination", "source",
        } and isinstance(value, str) and value and value not in paths:
            paths.append(value)
    return paths


def _is_external_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    host = hostname.lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return True


class ApprovalSubmission(BaseModel):
    approval_id: str = Field(min_length=8, max_length=128)
    session_id: str = Field(min_length=1, max_length=256)
    tool_name: str = Field(min_length=1, max_length=256)
    arguments: dict[str, object]
    taint_state: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"]
    reason: str = Field(min_length=1, max_length=4096)
    timeout_sec: int = Field(ge=1, le=3600)
    server_id: str | None = None
    server_name: str | None = Field(default=None, max_length=256)
    transport: Literal["stdio", "http", "sse"] = "stdio"
    candidate_hash: str | None = None
    old_schema: dict[str, object] | None = None
    new_schema: dict[str, object] | None = None
    taint_provenance: dict[str, str] | None = None
    command_metadata: dict[str, object] | None = None
    request_hash: str | None = Field(default=None, min_length=64, max_length=64)


class ApprovalDecision(BaseModel):
    decision: Literal["ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"]
    request_hash: str = Field(..., min_length=64, max_length=64)

    @field_validator("decision", mode="before")
    @classmethod
    def support_legacy_decisions(cls, value: object) -> object:
        if value == "approve":
            return "ALLOW_ONCE"
        if value == "deny":
            return "DENY"
        return value


class SessionResetRequest(BaseModel):
    confirm: bool = False
    session_id: str | None = Field(default=None, min_length=1, max_length=256)
    reset_all: bool = False
    reason: str | None = Field(default=None, max_length=1024)


class DashboardEvent(BaseModel):
    type: Literal["session", "session_closed", "session_reset", "state", "decision"]
    session_id: str = Field(min_length=1, max_length=256)
    server_name: str | None = Field(default=None, max_length=256)
    transport: Literal["stdio", "http", "sse"] = "stdio"
    state: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"] | None = None
    tool_name: str | None = Field(default=None, max_length=256)
    decision: Literal[
        "ALLOW",
        "DENY",
        "ASK_USER",
        "ALLOW_ONCE",
        "DECLASSIFIED",
        "DENIED",
        "SECRET_DETECTED",
        "APPROVE_REPIN",
        "TOOL_SCHEMA_DRIFT",
        "TOOL_SCHEMA_DRIFT_DENIED",
        "TOOL_SCHEMA_REPINNED",
        "SESSION_RESET",
    ] | None = None
    reason: str | None = Field(default=None, max_length=4096)
    resource_uri: str | None = Field(default=None, max_length=4096)
    command_metadata: dict[str, object] | None = None
    record_audit: bool = True
    state_before: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"] | None = None
    state_after: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"] | None = None


@dataclass
class PendingApproval:
    approval_id: str
    session_id: str
    tool_name: str
    arguments: dict[str, object]
    taint_state: str
    reason: str
    timeout_sec: int
    created_at: datetime
    expires_at: datetime
    future: asyncio.Future[str]
    timeout_task: asyncio.Task[None] | None = None
    waiters: int = 0
    audit_recorded: bool = False
    server_id: str | None = None
    server_name: str | None = None
    transport: str = "stdio"
    candidate_hash: str | None = None
    old_schema: dict[str, object] | None = None
    new_schema: dict[str, object] | None = None
    taint_provenance: dict[str, str] | None = None
    command_metadata: dict[str, object] | None = None
    request_hash: str = ""

    def public_data(self) -> dict[str, object]:
        if self.reason == "TOOL_SCHEMA_DRIFT":
            decisions = ["ALLOW_ONCE", "APPROVE_REPIN", "DENY"]
        else:
            decisions = ["ALLOW_ONCE", "DENY"]
            if self.taint_state == "UNTRUSTED_INPUT":
                decisions.insert(1, "DECLASSIFY")
        data: dict[str, object] = {
            "approval_id": self.approval_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "arguments": redact_sensitive_data(self.arguments),
            "taint_state": self.taint_state,
            "available_decisions": decisions,
            "reason": redact_sensitive_data(self.reason),
            "timeout_sec": self.timeout_sec,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "server_name": redact_sensitive_data(self.server_name or "mcp-server"),
            "transport": self.transport,
            "request_hash": self.request_hash,
        }
        if self.server_id is not None:
            data["server_id"] = self.server_id
        if self.candidate_hash is not None:
            data["candidate_hash"] = self.candidate_hash
        if self.old_schema is not None:
            data["old_schema"] = self.old_schema
        if self.new_schema is not None:
            data["new_schema"] = self.new_schema
        if self.taint_provenance is not None:
            data["taint_provenance"] = redact_sensitive_data(self.taint_provenance)
        if self.command_metadata is not None:
            data["command_metadata"] = redact_sensitive_data(self.command_metadata)
        return data


class DashboardUnavailable(ConnectionError):
    """The dashboard approval API could not be reached."""


class _DashboardVerificationError(ValueError):
    """Target endpoint on 127.0.0.1 did not verify as an IntentGuard dashboard."""


class _DashboardAuthRejectedError(ValueError):
    """Target IntentGuard dashboard rejected the local dashboard token."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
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
        expected_hash = approval_request_digest(session_id, tool_name, arguments)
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
            audit_decision = {
                "ALLOW_ONCE": "ALLOW_ONCE",
                "DECLASSIFY": "DECLASSIFIED",
                "APPROVE_REPIN": "APPROVE_REPIN",
                "DENY": "DENIED",
            }.get(decision, "DENIED")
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
        body: dict[str, object] = {"decision": "deny"}
        if request_hash is not None:
            body["request_hash"] = request_hash
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/approvals/{quote(approval_id, safe='')}/decision",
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


def _workspace_from_inputs(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    if workspace is not None:
        return Path(workspace).expanduser().resolve()
    if database_path is not None and str(database_path) != ":memory:":
        resolved_db = Path(database_path).expanduser().resolve()
        if resolved_db.parent.name == ".intentguard":
            return resolved_db.parent.parent
        return resolved_db.parent
    return Path.cwd().resolve()


def dashboard_runtime_root() -> Path:
    """Return the user-private runtime base directory for dashboard tokens."""
    if sys.platform == "win32":
        base = (
            Path(os.environ.get("USERPROFILE") or Path.home())
            / ".intentguard"
            / "run"
        )
    else:
        xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        xdg_path = Path(xdg_runtime).expanduser() if xdg_runtime else None
        if xdg_path is not None and xdg_path.is_absolute():
            base = xdg_path / "intentguard"
        else:
            base = Path.home() / ".intentguard" / "run"
    return Path(os.path.realpath(os.fspath(base)))


def dashboard_token_dir(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the per-workspace runtime directory for dashboard tokens."""
    resolved_workspace = _workspace_from_inputs(workspace, database_path)
    canonical_workspace = os.path.normcase(
        os.path.realpath(os.fspath(resolved_workspace))
    )
    workspace_hash = hashlib.sha256(
        canonical_workspace.encode("utf-8")
    ).hexdigest()[:16]
    return dashboard_runtime_root() / workspace_hash


def dashboard_token_path(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the default dashboard token file path outside the workspace."""
    return dashboard_token_dir(workspace, database_path) / "dashboard.token"


def _fetch_dashboard_token(
    port: int,
    token_path: str | Path | None = None,
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> str:
    if not 0 < port < 65536:
        raise ValueError("Dashboard port must be between 1 and 65535.")
    state_url = f"http://127.0.0.1:{port}/api/state"
    _validate_loopback_url(state_url)

    # Probe unauthenticated first so we never send the local token to a foreign service.
    probe_request = URLRequest(
        state_url,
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
            )
    except HTTPClientException as error:
        raise _DashboardVerificationError(
            "Target service on 127.0.0.1 did not return a valid HTTP response."
        ) from error

    token_file = (
        Path(token_path)
        if token_path is not None
        else dashboard_token_path(workspace=workspace, database_path=database_path)
    )
    token = token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError("Dashboard token file is empty.")

    auth_request = URLRequest(
        state_url,
        headers={"Accept": "application/json", "X-IntentGuard-Token": token},
        method="GET",
    )
    try:
        with _LOOPBACK_OPENER.open(auth_request, timeout=5) as response:
            if response.status != 200:
                raise _DashboardVerificationError(
                    f"Dashboard /api/state verification returned status {response.status}."
                )
            payload = json.loads(response.read(1_000_000).decode("utf-8"))
    except HTTPError as error:
        if error.code in {401, 403}:
            raise _DashboardAuthRejectedError(
                "Dashboard rejected the local authentication token."
            ) from error
        raise _DashboardVerificationError(
            f"Dashboard /api/state verification failed with HTTP {error.code}."
        ) from error
    except HTTPClientException as error:
        raise _DashboardVerificationError(
            "Dashboard /api/state returned an incomplete HTTP response."
        ) from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _DashboardVerificationError(
            "Dashboard /api/state returned invalid JSON."
        ) from error
    if not isinstance(payload, dict) or not isinstance(payload.get("sessions"), list):
        raise _DashboardVerificationError(
            "Dashboard /api/state returned an unexpected payload."
        )
    return token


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
    request = URLRequest(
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
        result = json.loads(response.read().decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("Dashboard returned an invalid approval response.")
    return result


class DashboardHub:
    def __init__(
        self,
        database_path: str | Path,
        port: int = 8765,
        *,
        jsonl_sink_path: str | Path | None = None,
        telemetry: TelemetryRecorder | None = None,
    ) -> None:
        self.database_path = Path(database_path)
        self.jsonl_sink_path = (
            Path(jsonl_sink_path) if jsonl_sink_path is not None else None
        )
        self.port = port
        self.csrf_token = secrets.token_urlsafe(24)
        self._sessions: dict[str, str] = {}
        self._clients: set[WebSocket] = set()
        self._approvals: dict[str, PendingApproval] = {}
        self._used_approval_ids: set[str] = set()
        self._approval_lock = asyncio.Lock()
        self.telemetry: TelemetryRecorder = (
            telemetry if telemetry is not None else NOOP_TELEMETRY
        )
        self._telemetry_enabled: bool = bool(self.telemetry.enabled)

    def rotate_token(self) -> str:
        """Generate a fresh dashboard authentication token."""
        self.csrf_token = secrets.token_urlsafe(24)
        return self.csrf_token

    def active_sessions(self) -> list[dict[str, str]]:
        return [
            {"session_id": session_id, "state": state}
            for session_id, state in sorted(self._sessions.items())
        ]

    _RECENT_EVENT_DECISIONS = (
        "DENY",
        "ALLOW",
        "ASK_USER",
        "ALLOW_ONCE",
        "DECLASSIFIED",
        "DENIED",
        "SECRET_DETECTED",
        "APPROVE_REPIN",
        "TOOL_SCHEMA_DRIFT",
        "TOOL_SCHEMA_DRIFT_DENIED",
        "TOOL_SCHEMA_REPINNED",
        "SESSION_RESET",
    )

    def recent_events(self, limit: int = 50) -> list[dict[str, object]]:
        with AuditDB(self.database_path) as database:
            records = database.recent_decisions(
                limit, decisions=self._RECENT_EVENT_DECISIONS
            )
        return [
            {
                "id": record.id,
                "timestamp": record.timestamp,
                "session_id": record.session_id,
                "tool_name": record.tool_name,
                "decision": record.decision,
                "reason": record.reason,
                "session_state": record.session_state,
                "session_state_before": record.session_state_before,
                "session_state_after": record.session_state_after,
                "server_name": record.server_name,
                "transport": record.transport,
            }
            for record in records
        ]

    async def publish_event(self, event: dict[str, object]) -> None:
        payload = dict(event)
        payload.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        session_id = payload.get("session_id")
        state = payload.get("state")
        if payload.get("type") == "session_closed" and isinstance(session_id, str):
            self._sessions.pop(session_id, None)
        elif (
            isinstance(session_id, str)
            and session_id != "*"
            and isinstance(state, str)
        ):
            self._sessions[session_id] = state
        disconnected: list[WebSocket] = []
        for client in tuple(self._clients):
            try:
                await client.send_json(payload)
            except (OSError, RuntimeError, WebSocketDisconnect):
                disconnected.append(client)
        for client in disconnected:
            self._clients.discard(client)

    def pending_approvals(self) -> list[dict[str, object]]:
        approvals = [
            approval.public_data()
            for approval in self._approvals.values()
            if not approval.future.done()
        ]
        if not approvals:
            return approvals
        with AuditDB(self.database_path) as database:
            shared = database.get_active_shared_taint()
            recent_activity = [
                {
                    "server_name": record.server_name,
                    "tool_name": record.tool_name,
                    "decision": record.decision,
                    "taint_after": record.taint_after,
                    "reason": record.reason,
                    "timestamp": record.timestamp,
                    "transport": record.transport,
                }
                for record in database.get_recent_activity(5)
            ]
        levels = {"CLEAN": 0, "UNTRUSTED_INPUT": 1, "SECRET_TAINT": 2}
        for approval in approvals:
            current_state = str(approval["taint_state"])
            effective_state = current_state
            if shared is not None:
                effective_state = max(
                    (current_state, shared.taint_level), key=levels.__getitem__
                )
            approval["taint_state"] = effective_state
            decisions = ["ALLOW_ONCE", "DENY"]
            if approval["reason"] == "TOOL_SCHEMA_DRIFT":
                decisions = ["ALLOW_ONCE", "APPROVE_REPIN", "DENY"]
            elif effective_state == "UNTRUSTED_INPUT":
                decisions.insert(1, "DECLASSIFY")
            approval["available_decisions"] = decisions
            approval["recent_activity"] = recent_activity
            brief = build_decision_brief(approval, lang="en")
            brief_tr = build_decision_brief(approval, lang="tr")
            approval["highlighted_params"] = brief["highlighted_params"]
            approval["decision_brief"] = {
                key: value for key, value in brief.items()
                if key != "highlighted_params"
            }
            approval["decision_brief_i18n"] = {
                "en": brief,
                "tr": brief_tr,
            }
        return approvals

    async def enqueue_approval(self, submission: ApprovalSubmission) -> bool:
        expected_hash = approval_request_digest(
            submission.session_id, submission.tool_name, submission.arguments
        )
        if submission.request_hash is not None and not hmac.compare_digest(
            submission.request_hash.lower(), expected_hash
        ):
            raise ValueError("Approval request_hash does not match call payload.")
        async with self._approval_lock:
            if submission.approval_id in self._used_approval_ids:
                return False
            cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
            for old_id, old_approval in tuple(self._approvals.items()):
                if (
                    old_approval.future.done()
                    and old_approval.waiters == 0
                    and old_approval.expires_at < cutoff
                ):
                    self._approvals.pop(old_id, None)
            now = datetime.now(timezone.utc)
            future = asyncio.get_running_loop().create_future()
            approval = PendingApproval(
                approval_id=submission.approval_id,
                session_id=submission.session_id,
                tool_name=submission.tool_name,
                arguments=submission.arguments,
                taint_state=submission.taint_state,
                reason=submission.reason,
                timeout_sec=submission.timeout_sec,
                created_at=now,
                expires_at=now + timedelta(seconds=submission.timeout_sec),
                future=future,
                server_id=submission.server_id,
                server_name=submission.server_name,
                transport=submission.transport,
                candidate_hash=submission.candidate_hash,
                old_schema=submission.old_schema,
                new_schema=submission.new_schema,
                taint_provenance=submission.taint_provenance,
                command_metadata=submission.command_metadata,
                request_hash=expected_hash,
            )
            with AuditDB(
                self.database_path, jsonl_sink_path=self.jsonl_sink_path
            ) as database:
                database.record_approval_request(
                    submission.approval_id,
                    submission.session_id,
                    submission.tool_name,
                    submission.arguments,
                    submission.taint_state,
                    submission.reason,
                    submission.timeout_sec,
                    submission.server_name,
                    submission.transport,
                    request_hash=expected_hash,
                )
            self._approvals[submission.approval_id] = approval
            self._used_approval_ids.add(submission.approval_id)
            approval.timeout_task = asyncio.create_task(
                self._expire_approval(submission.approval_id, submission.timeout_sec)
            )
        enriched = next(
            item
            for item in self.pending_approvals()
            if item["approval_id"] == submission.approval_id
        )
        await self.publish_event({"type": "approval_requested", **enriched})
        return True

    async def resolve_approval(
        self,
        approval_id: str,
        decision: str,
        reason: str | None = None,
        expected_request_hash: str | None = None,
    ) -> bool | None:
        decision = {"approve": "ALLOW_ONCE", "deny": "DENY"}.get(decision, decision)
        if decision not in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"}:
            raise ValueError(
                "Approval decision must be ALLOW_ONCE, DECLASSIFY, APPROVE_REPIN, or DENY."
            )
        async with self._approval_lock:
            approval = self._approvals.get(approval_id)
            if approval is None:
                return None
            if decision != "DENY" and expected_request_hash is None:
                raise PermissionError(
                    "Approval decision requires a matching request_hash."
                )
            if (
                expected_request_hash is not None
                and not hmac.compare_digest(
                    expected_request_hash.lower(), approval.request_hash
                )
            ):
                raise PermissionError("Approval request binding mismatch.")
            if approval.future.done():
                return False
            if decision == "DECLASSIFY" and approval.reason == "TOOL_SCHEMA_DRIFT":
                raise ValueError(
                    "Schema drift approvals cannot declassify the session."
                )
            if decision == "APPROVE_REPIN" and (
                approval.reason != "TOOL_SCHEMA_DRIFT"
                or approval.server_id is None
                or approval.candidate_hash is None
            ):
                raise ValueError("Re-pinning is only valid for a pending schema drift.")
            requested_decision = decision
            resolution_reason = reason or (
                "Approved through the local dashboard."
                if decision in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN"}
                else "Rejected through the local dashboard."
            )
            try:
                with AuditDB(
                    self.database_path, jsonl_sink_path=self.jsonl_sink_path
                ) as database:
                    persisted = database.resolve_approval(
                        approval_id,
                        decision,
                        resolution_reason,
                        server_id=approval.server_id,
                        candidate_hash=approval.candidate_hash,
                        expected_request_hash=approval.request_hash,
                    )
            except PermissionError:
                raise
            except (sqlite3.Error, OSError) as error:
                persisted = False
                decision = "DENY"
                resolution_reason = "Audit storage failed; approval denied."
                sys.stderr.write(
                    f"IntentGuard dashboard: could not persist approval decision: {error}\n"
                )
                sys.stderr.flush()
            if not persisted:
                decision = "DENY"
                if requested_decision != "DENY":
                    resolution_reason = (
                        "Approval could not be durably recorded; request denied."
                    )
            approval.audit_recorded = persisted
            approval.future.set_result(decision)
            resolved_state = (
                "CLEAN"
                if decision == "DECLASSIFY" and persisted
                else approval.taint_state
            )
            self._sessions[approval.session_id] = resolved_state
            timeout_task = approval.timeout_task
            if timeout_task is not None and timeout_task is not asyncio.current_task():
                timeout_task.cancel()
        await self.publish_event(
            {
                "type": "approval_resolved",
                "approval_id": approval_id,
                "session_id": approval.session_id,
                "tool_name": approval.tool_name,
                "transport": approval.transport,
                "decision": decision,
                "reason": resolution_reason,
                "state": resolved_state,
            }
        )
        if self._telemetry_enabled:
            try:
                self.telemetry.record_hitl_decision(
                    decision=decision,
                    transport=approval.transport,
                    source="dashboard",
                )
            except Exception:
                pass
        return persisted

    async def wait_for_approval(
        self,
        approval_id: str,
        expected_request_hash: str | None = None,
    ) -> dict[str, str] | None:
        async with self._approval_lock:
            approval = self._approvals.get(approval_id)
            if approval is None:
                return None
            if expected_request_hash is None:
                raise PermissionError(
                    "Waiting for an approval requires a matching request_hash."
                )
            if not hmac.compare_digest(
                expected_request_hash.lower(), approval.request_hash
            ):
                raise PermissionError("Approval request binding mismatch.")
            approval.waiters += 1
        try:
            decision = await asyncio.shield(approval.future)
            return {
                "approval_id": approval_id,
                "decision": decision,
                "audit_recorded": str(approval.audit_recorded).lower(),
                "request_hash": approval.request_hash,
            }
        finally:
            async with self._approval_lock:
                approval.waiters -= 1
                if approval.future.done() and approval.waiters == 0:
                    self._approvals.pop(approval_id, None)

    async def _expire_approval(self, approval_id: str, timeout_sec: int) -> None:
        await asyncio.sleep(timeout_sec)
        await self.resolve_approval(
            approval_id, "DENY", "Approval timed out; request denied."
        )

    def snapshot(self) -> dict[str, object]:
        return {
            "type": "snapshot",
            "sessions": self.active_sessions(),
            "events": self.recent_events(),
            "approvals": self.pending_approvals(),
        }

    async def reset_taint_session(
        self,
        *,
        session_id: str | None = None,
        reset_all: bool = False,
        reason: str | None = None,
    ) -> dict[str, object]:
        effective_reason = (
            reason.strip()
            if isinstance(reason, str) and reason.strip()
            else "Human-initiated dashboard session reset."
        )
        with AuditDB(
            self.database_path, jsonl_sink_path=self.jsonl_sink_path
        ) as database:
            result = database.reset_taint_session(
                session_id=session_id,
                reset_all=reset_all,
                reason=effective_reason,
                actor="dashboard",
            )
        if result["reset_all"]:
            for tracked_id in list(self._sessions):
                self._sessions[tracked_id] = "CLEAN"
        elif isinstance(session_id, str) and session_id in self._sessions:
            self._sessions[session_id] = "CLEAN"
        await self.publish_event(
            {
                "type": "session_reset",
                "session_id": result["session_id"],
                "reset_all": result["reset_all"],
                "state": "CLEAN",
                "decision": "SESSION_RESET",
                "reason": effective_reason,
            }
        )
        if self._telemetry_enabled:
            try:
                self.telemetry.record_session_reset(
                    actor="dashboard",
                    reset_all=bool(result["reset_all"]),
                )
            except Exception:
                pass
        return result


def _extract_api_token(headers: Mapping[str, str]) -> str:
    header_token = headers.get("X-IntentGuard-Token", "")
    if header_token:
        return header_token
    authorization = headers.get("Authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() == "bearer" and token:
        return token
    return ""


def create_dashboard_app(hub: DashboardHub) -> FastAPI:
    app = FastAPI(
        title="IntentGuard local dashboard",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def protect_approval_routes(request: Request, call_next):
        if not is_allowed_host_header(request.headers.get("host")):
            return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        if request.url.path == "/":
            provided_token = (
                request.query_params.get("token", "")
                or request.headers.get("X-CSRF-Token", "")
                or _extract_api_token(request.headers)
            )
            if not hmac.compare_digest(provided_token, hub.csrf_token):
                return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        else:
            provided_token = _extract_api_token(request.headers)
            if not hmac.compare_digest(provided_token, hub.csrf_token):
                return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin is not None and not _is_allowed_origin(origin, hub.port):
                return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/", response_class=HTMLResponse)
    async def dashboard_page() -> str:
        return _DASHBOARD_HTML.replace("__CSRF_TOKEN__", hub.csrf_token)

    @app.get("/api/state")
    async def session_state() -> dict[str, object]:
        return {"sessions": hub.active_sessions()}

    @app.get("/api/events")
    async def audit_events() -> dict[str, object]:
        return {"events": hub.recent_events()}

    @app.get("/api/audit")
    async def audit_history(
        decision: str | None = Query(default=None, max_length=64),
        server_name: str | None = Query(default=None, max_length=256),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, object]:
        with AuditDB(hub.database_path) as database:
            records = database.get_recent_activity(
                limit, decision=decision, server_name=server_name
            )
        return {
            "events": [
                {
                    "server_name": record.server_name,
                    "tool_name": record.tool_name,
                    "decision": record.decision,
                    "taint_after": record.taint_after,
                    "reason": record.reason,
                    "timestamp": record.timestamp,
                    "transport": record.transport,
                }
                for record in records
            ]
        }

    @app.get("/api/audit/export")
    async def audit_export(
        format: Literal["json", "csv"] = Query(default="json"),
        decision: str | None = Query(default=None, max_length=64),
        server_name: str | None = Query(default=None, max_length=256),
        since: str | None = Query(default=None, max_length=64),
        until: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=1000, ge=1, le=10000),
    ) -> Response:
        try:
            with AuditDB(hub.database_path) as database:
                payload = export_audit(
                    database,
                    format,
                    limit=limit,
                    decision=decision,
                    server_name=server_name,
                    since=since,
                    until=until,
                )
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        media_type = (
            "application/json; charset=utf-8"
            if format == "json"
            else "text/csv; charset=utf-8"
        )
        filename = f"intentguard-audit.{format}"
        return Response(
            content=payload.encode("utf-8"),
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/api/approvals")
    async def pending_approvals() -> dict[str, object]:
        return {"approvals": hub.pending_approvals()}

    @app.post("/api/events", status_code=202)
    async def publish_event(event: DashboardEvent) -> dict[str, str]:
        payload = event.model_dump(exclude_none=True)
        if event.type == "decision":
            if (
                event.tool_name is None
                or event.decision is None
                or event.reason is None
                or event.state is None
            ):
                raise HTTPException(
                    status_code=422,
                    detail="Decision events require tool_name, decision, reason, and state.",
                )
            if event.record_audit:
                with AuditDB(
                    hub.database_path, jsonl_sink_path=hub.jsonl_sink_path
                ) as database:
                    database.record_decision(
                        event.session_id,
                        event.tool_name,
                        event.decision,
                        event.reason,
                        event.state_after or event.state,
                        event.state_before or event.state,
                        event.state_after or event.state,
                        event.server_name,
                        event.transport,
                    )
                    database.record_tool_activity(
                        event.server_name or "mcp-server",
                        event.tool_name,
                        event.decision,
                        event.state_after or event.state,
                        event.reason,
                        transport=event.transport,
                    )
        await hub.publish_event(payload)
        return {"status": "accepted"}

    @app.post("/api/approvals", status_code=202)
    async def create_approval(submission: ApprovalSubmission) -> dict[str, str]:
        try:
            created = await hub.enqueue_approval(submission)
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        except sqlite3.IntegrityError as error:
            raise HTTPException(status_code=409, detail="Approval id already exists.") from error
        if not created:
            raise HTTPException(status_code=409, detail="Approval id already exists.")
        return {"approval_id": submission.approval_id, "status": "pending"}

    @app.get("/api/approvals/{approval_id}/wait")
    async def wait_for_approval(
        approval_id: str,
        request_hash: str = Query(..., min_length=64, max_length=64),
    ) -> dict[str, str]:
        try:
            result = await hub.wait_for_approval(
                approval_id, expected_request_hash=request_hash
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        if result is None:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        return result

    @app.post("/api/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str, decision: ApprovalDecision
    ) -> dict[str, str]:
        try:
            resolved = await hub.resolve_approval(
                approval_id,
                decision.decision,
                expected_request_hash=decision.request_hash,
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        if resolved is None:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        if not resolved:
            raise HTTPException(status_code=409, detail="Approval request already resolved.")
        return {"approval_id": approval_id, "decision": decision.decision}

    @app.post("/api/session/reset")
    async def reset_session(payload: SessionResetRequest) -> dict[str, object]:
        if not payload.confirm:
            raise HTTPException(
                status_code=400,
                detail="Explicit confirmation (confirm=true) is required to reset taint session.",
            )
        if payload.session_id is not None and payload.reset_all:
            raise HTTPException(
                status_code=400,
                detail="Provide either session_id or reset_all, not both.",
            )
        try:
            result = await hub.reset_taint_session(
                session_id=payload.session_id,
                reset_all=(payload.reset_all or payload.session_id is None),
                reason=payload.reason,
            )
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        return {"status": "reset", **result}

    @app.websocket("/ws")
    async def event_stream(websocket: WebSocket) -> None:
        token = _extract_api_token(websocket.headers) or websocket.query_params.get(
            "token", ""
        )
        origin = websocket.headers.get("origin")
        if (
            not is_allowed_host_header(websocket.headers.get("host"))
            or not hmac.compare_digest(token, hub.csrf_token)
            or (origin is not None and not _is_allowed_origin(origin, hub.port))
        ):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        hub._clients.add(websocket)
        try:
            await websocket.send_json(hub.snapshot())
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            hub._clients.discard(websocket)

    return app


def is_allowed_host_header(value: str | None) -> bool:
    """Allow only loopback Host headers (127.0.0.1 or localhost) with optional port."""
    if not value or value.endswith(":") or any(ch.isspace() for ch in value):
        return False
    try:
        parsed = urlsplit("//" + value)
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return False
    return (
        hostname in {"127.0.0.1", "localhost"}
        and parsed.username is None
        and parsed.password is None
        and not parsed.path
        and not parsed.query
        and not parsed.fragment
        and (port is None or 0 < port < 65536)
    )


def _is_allowed_origin(origin: str, port: int) -> bool:
    try:
        parsed = urlsplit(origin)
        origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    try:
        loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
    except ValueError:
        loopback = (parsed.hostname or "").lower() == "localhost"
    return (
        parsed.scheme == "http"
        and loopback
        and origin_port == port
        and parsed.username is None
        and parsed.password is None
        and parsed.path in {"", "/"}
        and not parsed.query
        and not parsed.fragment
    )


class DashboardServer:
    def __init__(
        self,
        database_path: str | Path,
        port: int = 8765,
        workspace: str | Path | None = None,
        token_path: str | Path | None = None,
        *,
        jsonl_sink_path: str | Path | None = None,
        telemetry: TelemetryRecorder | None = None,
    ) -> None:
        if not 0 < port < 65536:
            raise ValueError("Dashboard port must be between 1 and 65535.")
        self.port = port
        self._workspace = Path(workspace) if workspace is not None else None
        self._explicit_token_path = Path(token_path) if token_path is not None else None
        self.hub = DashboardHub(
            database_path,
            port,
            jsonl_sink_path=jsonl_sink_path,
            telemetry=telemetry,
        )
        config = uvicorn.Config(
            create_dashboard_app(self.hub),
            host="127.0.0.1",
            port=port,
            log_level="warning",
            log_config=None,
            access_log=False,
            ws="websockets-sansio",
        )
        self._server = uvicorn.Server(config)
        self._task: asyncio.Task[None] | None = None
        self._owns_token = False

    @property
    def token_path(self) -> Path:
        if self._explicit_token_path is not None:
            return self._explicit_token_path
        return dashboard_token_path(
            workspace=self._workspace,
            database_path=self.hub.database_path,
        )

    def _bind_loopback_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            if sys.platform == "win32":
                exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if exclusive is not None:
                    sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", self.port))
            sock.set_inheritable(False)
        except OSError:
            sock.close()
            raise
        return sock

    def _write_token_atomically(self) -> None:
        token_path = self.token_path
        token_directory = token_path.parent
        token_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if sys.platform != "win32":
            os.chmod(token_directory, 0o700)
        temp_path = token_directory / f".dashboard.token.{os.getpid()}.{secrets.token_hex(8)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(temp_path, flags, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as token_file:
                token_file.write(self.hub.csrf_token)
            if sys.platform != "win32":
                os.chmod(temp_path, 0o600)
            os.replace(temp_path, token_path)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
        self._owns_token = True

    def _cleanup_owned_token(self) -> None:
        if not self._owns_token:
            return
        self._owns_token = False
        token_path = self.token_path
        try:
            current = token_path.read_text(encoding="utf-8").strip()
        except OSError:
            return
        if hmac.compare_digest(current, self.hub.csrf_token):
            token_path.unlink(missing_ok=True)

    async def start(self) -> None:
        if self._task is not None:
            raise RuntimeError("Dashboard server has already been started.")
        sock = self._bind_loopback_socket()
        self._server.should_exit = False
        self.hub.rotate_token()
        try:
            self._write_token_atomically()
            self._task = asyncio.create_task(self._server.serve(sockets=[sock]))
        except BaseException:
            sock.close()
            self._cleanup_owned_token()
            raise
        try:
            for _ in range(200):
                if self._server.started:
                    return
                if self._task.done():
                    await self._task
                    break
                await asyncio.sleep(0.025)
            raise RuntimeError("Dashboard server did not start.")
        except BaseException:
            await self.stop()
            raise

    async def stop(self) -> None:
        if self._task is not None:
            self._server.should_exit = True
            try:
                await self._task
            finally:
                self._task = None
                self._cleanup_owned_token()
        else:
            self._cleanup_owned_token()

    async def serve(self) -> None:
        await self.start()
        try:
            if self._task is not None:
                await self._task
        finally:
            await self.stop()


@dataclass
class DashboardConnection:
    """Connection to either an owned local DashboardServer or an existing shared dashboard."""

    port: int
    approval_client: DashboardApprovalClient
    event_publisher: Callable[[dict[str, object]], Awaitable[None]]
    server: DashboardServer | None = None

    @property
    def owns_server(self) -> bool:
        return self.server is not None

    async def close(self) -> None:
        if self.server is not None:
            await self.server.stop()


def _best_effort_event_publisher(
    client: DashboardApprovalClient,
) -> Callable[[dict[str, object]], Awaitable[None]]:
    async def publish(event: dict[str, object]) -> None:
        try:
            await client.publish_event(event)
        except DashboardUnavailable as error:
            sys.stderr.write(
                f"IntentGuard dashboard warning: could not forward event: {error}\n"
            )
            sys.stderr.flush()

    return publish


async def acquire_dashboard(
    database_path: str | Path,
    port: int,
    *,
    workspace: str | Path | None = None,
    token_path: str | Path | None = None,
    connect_only: bool = False,
    record_audit: bool = False,
    jsonl_sink_path: str | Path | None = None,
    telemetry: TelemetryRecorder | None = None,
) -> DashboardConnection:
    """Acquire an owned dashboard server on 127.0.0.1 or attach to a verified existing one."""
    if not 0 < port < 65536:
        raise ValueError("Dashboard port must be between 1 and 65535.")
    if connect_only:
        client = await DashboardApprovalClient.connect(
            port,
            token_path=token_path,
            workspace=workspace,
            database_path=database_path,
            record_audit=record_audit,
        )
        return DashboardConnection(
            port=port,
            approval_client=client,
            event_publisher=_best_effort_event_publisher(client),
            server=None,
        )

    server = DashboardServer(
        database_path,
        port=port,
        workspace=workspace,
        token_path=token_path,
        jsonl_sink_path=jsonl_sink_path,
        telemetry=telemetry,
    )
    try:
        await server.start()
        return DashboardConnection(
            port=server.port,
            approval_client=DashboardApprovalClient(
                server.port,
                server.hub.csrf_token,
                record_audit=record_audit,
            ),
            event_publisher=server.hub.publish_event,
            server=server,
        )
    except OSError as error:
        if error.errno not in {errno.EADDRINUSE, 10048}:
            raise

    # Port is already bound: verify and attach to the existing IntentGuard dashboard.
    last_error: Exception | None = None
    auth_failures = 0
    for _ in range(20):
        try:
            client = await DashboardApprovalClient.connect(
                port,
                token_path=token_path,
                workspace=workspace,
                database_path=database_path,
                record_audit=record_audit,
            )
            return DashboardConnection(
                port=port,
                approval_client=client,
                event_publisher=_best_effort_event_publisher(client),
                server=None,
            )
        except DashboardUnavailable as connect_error:
            last_error = connect_error
            cause = connect_error.__cause__
            if isinstance(cause, _DashboardVerificationError):
                raise
            if isinstance(cause, _DashboardAuthRejectedError):
                auth_failures += 1
                if auth_failures >= 3:
                    raise
            await asyncio.sleep(0.05)

    raise DashboardUnavailable(
        f"Could not attach to an existing IntentGuard dashboard on 127.0.0.1:{port}."
    ) from last_error
