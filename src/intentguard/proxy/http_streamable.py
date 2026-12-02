"""Streamable HTTP transport for the shared MCP interception core."""

from __future__ import annotations

import contextlib
import fnmatch
import ipaddress
import json
import math
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

import httpx
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from intentguard.engine.policy_engine import PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.hitl.dashboard import is_allowed_host_header as _is_allowed_host_header
from intentguard.proxy.interceptor import DashboardApprovalRequester, Interceptor
from intentguard.proxy.jsonrpc import (
    JSONRPC_BATCH_UNSUPPORTED_MESSAGE,
    encode_message,
    is_jsonrpc_batch,
    is_jsonrpc_message,
    parse_json_strict,
)
from intentguard.storage.audit_db import AuditDB, server_id_for_command
from intentguard.telemetry import NOOP_TELEMETRY, TelemetryRecorder

DEFAULT_MAX_HTTP_BODY_BYTES = 10 * 1024 * 1024


class _PayloadTooLargeError(Exception):
    """Internal sentinel raised when an HTTP or SSE payload exceeds limits."""


_ALLOWED_UPSTREAM_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "authorization",
        "cache-control",
        "content-type",
        "cookie",
        "last-event-id",
        "mcp-protocol-version",
        "mcp-session-id",
        "user-agent",
        "x-api-key",
    }
)
_HOP_BY_HOP_HEADERS = {
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
_RESPONSE_HEADERS = {
    "cache-control",
    "content-type",
    "mcp-protocol-version",
    "mcp-session-id",
    "x-accel-buffering",
}


def _has_control_or_backslash(value: str) -> bool:
    return "\\" in value or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _normalize_host_token(value: str, *, allow_brackets: bool = False) -> str:
    candidate = value.strip().lower()
    if not candidate or candidate.endswith("..") or _has_control_or_backslash(candidate):
        raise ValueError("Invalid host identifier.")
    had_trailing_dot = candidate.endswith(".")
    if had_trailing_dot:
        candidate = candidate[:-1]
    if not candidate:
        raise ValueError("Invalid host identifier.")
    if allow_brackets and candidate.startswith("[") and candidate.endswith("]"):
        inner = candidate[1:-1]
        try:
            return str(ipaddress.IPv6Address(inner))
        except ValueError as error:
            raise ValueError("Invalid IPv6 host identifier.") from error
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return candidate
    if had_trailing_dot:
        raise ValueError("IP literals cannot end with a trailing dot.")
    return str(ip_obj)


def _validate_target(target_url: str, allowed_upstream: Iterable[str] | None) -> str:
    if not target_url or _has_control_or_backslash(target_url):
        raise ValueError("The upstream target URL is invalid.")
    try:
        parsed = urlsplit(target_url)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as error:
        raise ValueError("The upstream target URL is invalid.") from error
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("The upstream target must be an HTTP(S) URL without credentials.")
    try:
        normalized_host = _normalize_host_token(hostname)
    except ValueError as error:
        raise ValueError("The upstream target URL is invalid.") from error
    if allowed_upstream:
        allowed: list[str] = []
        for entry in allowed_upstream:
            if not entry or not entry.strip():
                continue
            try:
                allowed.append(_normalize_host_token(entry, allow_brackets=True))
            except ValueError:
                continue
        if not any(
            fnmatch.fnmatchcase(normalized_host, pattern)
            for pattern in allowed
        ):
            raise ValueError("The upstream host is not in --allowed-upstream.")
    return target_url


def _is_allowed_proxy_origin(value: str) -> bool:
    """Allow only explicit HTTP loopback origins matching Host policy."""
    if not value or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    if value.lower() == "null":
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    hostname = (parsed.hostname or "").lower()
    return (
        parsed.scheme.lower() == "http"
        and hostname in {"127.0.0.1", "localhost"}
        and parsed.username is None
        and parsed.password is None
        and parsed.path in {"", "/"}
        and not parsed.query
        and not parsed.fragment
        and (port is None or 0 < port < 65536)
    )


def _upstream_request_headers(headers: Mapping[str, str]) -> dict[str, str]:
    excluded = set(_HOP_BY_HOP_HEADERS)
    connection = headers.get("connection", "")
    excluded.update(value.strip().lower() for value in connection.split(",") if value.strip())
    return {
        key: value
        for key, value in headers.items()
        if (lower := key.lower()) in _ALLOWED_UPSTREAM_REQUEST_HEADERS
        and lower not in excluded
    }


def _upstream_response_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        key: value
        for key, value in headers.items()
        if key.lower() in _RESPONSE_HEADERS
    }


def _legacy_sse_target(target_url: str) -> str:
    parsed = urlsplit(target_url)
    path = parsed.path.rstrip("/")
    if path.endswith("/sse"):
        return target_url
    if path.endswith("/mcp"):
        path = path[:-4] + "/sse"
    elif not path:
        path = "/sse"
    return urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))


def _origin(url: str) -> tuple[str, str, int | None]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").rstrip(".").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return scheme, hostname, port


def _has_forbidden_endpoint_encoding(raw_endpoint: str) -> bool:
    lowered = raw_endpoint.lower()
    return any(token in lowered for token in ("%0d", "%0a", "%00", "%5c"))


def _has_parent_traversal_or_backslash(path_value: str) -> bool:
    for candidate in (path_value, unquote(path_value)):
        if "\\" in candidate or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
            return True
        if any(segment == ".." for segment in candidate.split("/")):
            return True
    return False


def _rewrite_legacy_endpoint(
    endpoint: str,
    sse_url: str,
    target_url: str,
) -> tuple[str, str, str]:
    raw_trimmed = endpoint.strip()
    if (
        not raw_trimmed
        or _has_control_or_backslash(endpoint)
        or _has_forbidden_endpoint_encoding(endpoint)
        or raw_trimmed.startswith("//")
    ):
        raise ValueError("Upstream endpoint URL is invalid.")
    raw_parsed = urlsplit(raw_trimmed)
    if _has_parent_traversal_or_backslash(raw_parsed.path):
        raise ValueError("Upstream endpoint URL is invalid.")

    resolved = urljoin(sse_url, raw_trimmed)
    parsed = urlsplit(resolved)
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or _has_parent_traversal_or_backslash(parsed.path)
    ):
        raise ValueError("Upstream endpoint URL is invalid.")
    try:
        _ = parsed.port
    except ValueError as error:
        raise ValueError("Upstream endpoint URL is invalid.") from error
    if _origin(resolved) != _origin(target_url):
        raise ValueError("Upstream endpoint origin does not match the configured target.")

    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    session_values = [value for key, value in query_items if key == "sessionId"]
    if len(session_values) > 1:
        raise ValueError("Upstream endpoint has an ambiguous session identifier.")
    if session_values and session_values[0]:
        session_id = session_values[0]
        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in session_id):
            raise ValueError("Upstream endpoint has an invalid session identifier.")
    else:
        session_id = str(uuid.uuid4())
        query_items = [(key, value) for key, value in query_items if key != "sessionId"]
        query_items.append(("sessionId", session_id))
    proxy_query = urlencode(query_items)
    proxy_endpoint = "/messages"
    if proxy_query:
        proxy_endpoint += f"?{proxy_query}"
    return resolved, session_id, proxy_endpoint


async def _read_request_body(request: Request, max_bytes: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise _PayloadTooLargeError("Request body exceeds maximum allowed size.")
        except ValueError:
            pass
    buffer = bytearray()
    async for chunk in request.stream():
        buffer.extend(chunk)
        if len(buffer) > max_bytes:
            raise _PayloadTooLargeError("Request body exceeds maximum allowed size.")
    return bytes(buffer)


async def _read_upstream_body(response: httpx.Response, max_bytes: int) -> bytes:
    content_length = response.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise _PayloadTooLargeError("Upstream response exceeds maximum allowed size.")
        except ValueError:
            pass
    buffer = bytearray()
    async for chunk in response.aiter_bytes():
        buffer.extend(chunk)
        if len(buffer) > max_bytes:
            raise _PayloadTooLargeError("Upstream response exceeds maximum allowed size.")
    return bytes(buffer)


async def _iter_sse_lines_bounded(
    response: httpx.Response,
    max_event_bytes: int,
) -> AsyncIterator[str]:
    """Yield decoded SSE lines from raw byte chunks without unbounded line buffering."""
    buffer = bytearray()
    async for chunk in response.aiter_bytes():
        pos = 0
        chunk_len = len(chunk)
        while pos < chunk_len:
            nl = chunk.find(b"\n", pos)
            if nl == -1:
                segment = chunk[pos:]
                if len(buffer) + len(segment) > max_event_bytes:
                    raise _PayloadTooLargeError("Upstream SSE line exceeds maximum allowed size.")
                buffer.extend(segment)
                break
            segment = chunk[pos:nl]
            if len(buffer) + len(segment) + 1 > max_event_bytes:
                raise _PayloadTooLargeError("Upstream SSE line exceeds maximum allowed size.")
            buffer.extend(segment)
            if buffer.endswith(b"\r"):
                del buffer[-1]
            try:
                line = buffer.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ValueError("Invalid UTF-8 in upstream SSE stream.") from error
            buffer.clear()
            yield line
            pos = nl + 1
    if buffer:
        if len(buffer) > max_event_bytes:
            raise _PayloadTooLargeError("Upstream SSE line exceeds maximum allowed size.")
        if buffer.endswith(b"\r"):
            del buffer[-1]
        try:
            yield buffer.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("Invalid UTF-8 in upstream SSE stream.") from error


async def _iter_sse_events(
    response: httpx.Response,
    max_event_bytes: int = DEFAULT_MAX_HTTP_BODY_BYTES,
) -> AsyncIterator[tuple[str | None, str | None, list[str]]]:
    event_name: str | None = None
    data_lines: list[str] = []
    metadata: list[str] = []
    event_bytes = 0
    async for line in _iter_sse_lines_bounded(response, max_event_bytes):
        if not line:
            yield event_name, "\n".join(data_lines) if data_lines else None, metadata
            event_name = None
            data_lines = []
            metadata = []
            event_bytes = 0
            continue
        event_bytes += len(line.encode("utf-8")) + 1
        if event_bytes > max_event_bytes:
            raise _PayloadTooLargeError("Upstream SSE event exceeds maximum allowed size.")
        if line.startswith("event:"):
            value = line[6:]
            event_name = value[1:] if value.startswith(" ") else value
        elif line == "data":
            data_lines.append("")
        elif line.startswith("data:"):
            value = line[5:]
            data_lines.append(value[1:] if value.startswith(" ") else value)
        else:
            metadata.append(line)
    if event_name is not None or data_lines or metadata:
        yield event_name, "\n".join(data_lines) if data_lines else None, metadata


def _format_sse_event(
    event_name: str | None,
    data: str | None,
    metadata: list[str],
) -> bytes:
    lines: list[str] = []
    for entry in metadata:
        if "\r" in entry or "\n" in entry:
            raise ValueError("Invalid SSE metadata line.")
        lines.append(entry)
    if event_name is not None:
        if "\r" in event_name or "\n" in event_name:
            raise ValueError("Invalid SSE event name.")
        lines.append(f"event: {event_name}")
    if data is not None:
        if event_name == "endpoint" and ("\r" in data or "\n" in data):
            raise ValueError("Invalid SSE endpoint data.")
        normalized_data = data.replace("\r\n", "\n").replace("\r", "\n")
        lines.extend(f"data: {line}" for line in normalized_data.split("\n"))
    return ("\n".join(lines) + "\n\n").encode("utf-8")


def _jsonrpc_error(request_id: object, code: int, message: str) -> dict[str, object]:
    return Interceptor._error_response(request_id, code, message)


class _DenyWithoutDashboard:
    async def confirm(
        self, reason: str, scope: str, state: TaintStateMachine
    ) -> bool:
        return False


def create_http_proxy_app(
    engine: PolicyEngine,
    workspace: str | Path,
    audit_db: AuditDB,
    provenance: ProvenanceTracker,
    target_url: str,
    server_name: str | None = None,
    dashboard_approval: DashboardApprovalRequester | None = None,
    allowed_upstream: Iterable[str] | None = None,
    upstream_client: httpx.AsyncClient | None = None,
    event_publisher: Callable[[dict[str, object]], Awaitable[None]] | None = None,
    session_ttl_seconds: float = 3600.0,
    max_sessions: int = 256,
    max_body_bytes: int = DEFAULT_MAX_HTTP_BODY_BYTES,
    telemetry: TelemetryRecorder | None = None,
    dashboard_records_hitl: bool = False,
) -> Starlette:
    """Create a Streamable HTTP app; an injected client is useful for ASGI tests."""
    if (
        isinstance(session_ttl_seconds, bool)
        or not isinstance(session_ttl_seconds, (int, float))
        or not math.isfinite(session_ttl_seconds)
        or session_ttl_seconds <= 0
    ):
        raise ValueError("session_ttl_seconds must be a positive finite number.")
    if (
        isinstance(max_sessions, bool)
        or not isinstance(max_sessions, int)
        or max_sessions < 1
    ):
        raise ValueError("max_sessions must be a positive integer.")
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or max_body_bytes < 1
    ):
        raise ValueError("max_body_bytes must be a positive integer.")
    target_url = _validate_target(target_url, allowed_upstream)
    parsed_target = urlsplit(target_url)
    derived_name = f"{parsed_target.hostname}{parsed_target.path or '/'}"
    stable_server_name = server_name or derived_name
    server_id = server_id_for_command([target_url])
    sessions: dict[str, Interceptor] = {}
    verified_http_sessions: set[str] = set()
    session_last_seen: dict[str, tuple[float, int]] = {}
    legacy_message_endpoints: dict[str, str] = {}
    legacy_interceptors: dict[str, Interceptor] = {}
    legacy_last_seen: dict[str, tuple[float, int]] = {}
    access_seq = 0
    legacy_sse_url = _legacy_sse_target(target_url)
    active_telemetry: TelemetryRecorder = (
        telemetry if telemetry is not None else NOOP_TELEMETRY
    )
    telemetry_enabled: bool = bool(active_telemetry.enabled)

    def _record_upstream_error(
        interceptor: Interceptor,
        message: Mapping[str, object],
        start_perf: float | None,
    ) -> None:
        if not telemetry_enabled:
            return
        raw_method = message.get("method")
        method_name = (
            raw_method if isinstance(raw_method, str) and raw_method else "unknown"
        )
        tool_name: str | None = None
        if method_name == "tools/call":
            params = message.get("params")
            if isinstance(params, Mapping) and isinstance(params.get("name"), str):
                tool_name = params["name"]
        duration_ms = (
            (time.perf_counter() - start_perf) * 1000.0
            if start_perf is not None
            else 0.0
        )
        with contextlib.suppress(Exception):
            active_telemetry.record_intercept(
                method=method_name,
                tool_name=tool_name,
                server=stable_server_name,
                transport=interceptor.transport,
                decision="ERROR",
                taint_state=interceptor.engine.state.get_state(
                    interceptor.scope
                ).name,
                sandbox="off",
                reason_code="UPSTREAM_ERROR",
                duration_ms=duration_ms,
                upstream_error=True,
            )

    def next_access_stamp() -> tuple[float, int]:
        nonlocal access_seq
        access_seq += 1
        return time.monotonic(), access_seq

    def _legacy_taint_scope(session_id: str) -> str:
        return f"legacy-sse:{session_id}"

    def _sync_taint(source_scope: str, target_scope: str, reason: str) -> None:
        if not source_scope or not target_scope or source_scope == target_scope:
            return
        taint = engine.state.get_state(source_scope)
        if taint == TaintState.SECRET_TAINT:
            engine.state.mark_secret(target_scope, reason)
        elif taint == TaintState.UNTRUSTED_INPUT:
            engine.state.mark_untrusted(target_scope, reason)

    def evict_http_session(session_id: str) -> None:
        evicted = sessions.pop(session_id, None)
        verified_http_sessions.discard(session_id)
        session_last_seen.pop(session_id, None)
        if evicted is not None and evicted.scope != session_id:
            _sync_taint(
                evicted.scope,
                session_id,
                f"Preserved taint from evicted session scope '{evicted.scope}'.",
            )

    def evict_legacy_session(session_id: str) -> None:
        evicted = legacy_interceptors.pop(session_id, None)
        legacy_message_endpoints.pop(session_id, None)
        legacy_last_seen.pop(session_id, None)
        if evicted is not None:
            _sync_taint(
                evicted.scope,
                _legacy_taint_scope(session_id),
                f"Preserved taint from evicted legacy SSE session '{session_id}'.",
            )

    def purge_expired_sessions(now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        expired_http = [
            sid
            for sid in sessions
            if current - session_last_seen.get(sid, (0.0, 0))[0] >= session_ttl_seconds
        ]
        for sid in expired_http:
            evict_http_session(sid)
        expired_legacy = [
            sid
            for sid in legacy_interceptors
            if current - legacy_last_seen.get(sid, (0.0, 0))[0] >= session_ttl_seconds
        ]
        for sid in expired_legacy:
            evict_legacy_session(sid)
        for sid in list(legacy_message_endpoints):
            if sid not in legacy_interceptors:
                legacy_message_endpoints.pop(sid, None)

    def evict_overflow_sessions(
        protected_http: str | None = None,
        protected_legacy: str | None = None,
    ) -> None:
        while len(sessions) + len(legacy_interceptors) > max_sessions:
            unverified_candidates: list[tuple[tuple[float, int], str]] = [
                (session_last_seen.get(sid, (0.0, 0)), sid)
                for sid in sessions
                if sid != protected_http and sid not in verified_http_sessions
            ]
            if unverified_candidates:
                _, victim = min(unverified_candidates, key=lambda item: item[0])
                evict_http_session(victim)
                continue
            candidates: list[tuple[tuple[float, int], str, str]] = [
                (session_last_seen.get(sid, (0.0, 0)), "http", sid)
                for sid in sessions
                if sid != protected_http
            ]
            candidates.extend(
                (legacy_last_seen.get(sid, (0.0, 0)), "sse", sid)
                for sid in legacy_interceptors
                if sid != protected_legacy
            )
            if not candidates:
                break
            _, kind, victim = min(candidates, key=lambda item: item[0])
            if kind == "http":
                evict_http_session(victim)
            else:
                evict_legacy_session(victim)

    def touch_http_session(
        session_id: str, interceptor: Interceptor, *, verified: bool = False
    ) -> None:
        purge_expired_sessions()
        stamp = next_access_stamp()
        sessions[session_id] = interceptor
        if verified:
            verified_http_sessions.add(session_id)
        session_last_seen[session_id] = stamp
        if interceptor.scope != session_id:
            _sync_taint(
                session_id,
                interceptor.scope,
                f"Restored taint for HTTP session '{session_id}'.",
            )
            _sync_taint(
                interceptor.scope,
                session_id,
                f"Mirrored taint for HTTP session '{session_id}'.",
            )
        evict_overflow_sessions(protected_http=session_id)

    def touch_legacy_session(
        session_id: str,
        interceptor: Interceptor,
        endpoint: str | None = None,
    ) -> None:
        purge_expired_sessions()
        stamp = next_access_stamp()
        legacy_interceptors[session_id] = interceptor
        legacy_last_seen[session_id] = stamp
        if endpoint is not None:
            legacy_message_endpoints[session_id] = endpoint
        canonical = _legacy_taint_scope(session_id)
        _sync_taint(
            canonical,
            interceptor.scope,
            f"Restored taint for legacy SSE session '{session_id}'.",
        )
        _sync_taint(
            interceptor.scope,
            canonical,
            f"Mirrored taint for legacy SSE session '{session_id}'.",
        )
        evict_overflow_sessions(protected_legacy=session_id)

    @asynccontextmanager
    async def lifespan(app: Starlette):
        owns_client = upstream_client is None
        app.state.upstream_client = upstream_client or httpx.AsyncClient(
            verify=True,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(60.0),
        )
        try:
            yield
        finally:
            if owns_client:
                await app.state.upstream_client.aclose()

    def interceptor_for(
        session_id: str | None, transport: str = "http"
    ) -> Interceptor:
        purge_expired_sessions()
        active_sessions = legacy_interceptors if transport == "sse" else sessions
        if session_id and session_id in active_sessions:
            interceptor = active_sessions[session_id]
            stamp = next_access_stamp()
            if transport == "sse":
                legacy_last_seen[session_id] = stamp
            else:
                session_last_seen[session_id] = stamp
            return interceptor
        scope = (
            session_id
            if transport != "sse" and session_id
            else str(uuid.uuid4())
        )
        session_engine = engine.fork_for_session()
        interceptor = Interceptor(
            session_engine,
            workspace,
            audit_db,
            provenance,
            scope,
            prompt=_DenyWithoutDashboard(),
            event_publisher=event_publisher,
            dashboard_approval=dashboard_approval,
            server_id=server_id,
            server_name=stable_server_name,
            transport=transport,
            telemetry=telemetry,
            sandbox_backend="off",
            dashboard_records_hitl=dashboard_records_hitl,
        )
        if session_id and transport != "sse":
            touch_http_session(session_id, interceptor)
        elif session_id and transport == "sse":
            canonical = _legacy_taint_scope(session_id)
            _sync_taint(
                canonical,
                interceptor.scope,
                f"Restored taint for legacy SSE session '{session_id}'.",
            )
        return interceptor

    def _forwarded_json_headers(headers: Mapping[str, str]) -> dict[str, str]:
        forwarded_headers = {
            key: value
            for key, value in _upstream_request_headers(headers).items()
            if key.lower() != "content-type"
        }
        forwarded_headers["content-type"] = "application/json"
        return forwarded_headers

    def _has_json_content_type(request: Request) -> bool:
        req_content_type = (
            request.headers.get("content-type", "")
            .split(";", 1)[0]
            .strip()
            .lower()
        )
        return req_content_type == "application/json"

    async def forward_synthetic_error(
        request: Request,
        upstream_url: str,
        synthetic_error: dict[str, object],
        request_id: object,
    ) -> Response:
        client: httpx.AsyncClient = request.app.state.upstream_client
        headers = _forwarded_json_headers(request.headers)
        try:
            upstream_response = await client.send(
                client.build_request(
                    "POST",
                    upstream_url,
                    headers=headers,
                    content=encode_message(synthetic_error).rstrip(b"\n"),
                ),
                stream=True,
            )
        except httpx.RequestError:
            return JSONResponse(
                _jsonrpc_error(
                    request_id, -32002, "The upstream MCP server is unavailable."
                ),
                status_code=502,
            )
        if 300 <= upstream_response.status_code < 400:
            await upstream_response.aclose()
            return JSONResponse(
                _jsonrpc_error(
                    request_id,
                    -32002,
                    "The upstream MCP server returned a disallowed redirect.",
                ),
                status_code=502,
            )
        try:
            await _read_upstream_body(upstream_response, max_body_bytes)
        except _PayloadTooLargeError:
            return JSONResponse(
                _jsonrpc_error(
                    request_id, -32603, "The upstream response exceeds the maximum allowed size."
                ),
                status_code=502,
            )
        except httpx.RequestError:
            return JSONResponse(
                _jsonrpc_error(
                    request_id, -32002, "The upstream response was interrupted."
                ),
                status_code=502,
            )
        finally:
            await upstream_response.aclose()
        return Response(status_code=202)

    def _is_wildcard_session_id(value: str | None) -> bool:
        return value is not None and value.strip() == "*"

    def _wildcard_session_response(request_id: object = None) -> JSONResponse:
        return JSONResponse(
            _jsonrpc_error(
                request_id, -32600, "Wildcard session identifier '*' is not permitted."
            ),
            status_code=400,
        )

    def _header_canary_response(
        request: Request,
        interceptor: Interceptor,
        method_label: str,
        request_id: object = None,
    ) -> JSONResponse | None:
        interceptor._sync_shared_taint()
        header_map = {key: value for key, value in request.headers.items()}
        secret_tainted = (
            interceptor.engine.state.get_state(interceptor.scope)
            == TaintState.SECRET_TAINT
        )
        if interceptor.engine.canaries.contains(
            header_map,
            secret_tainted=secret_tainted,
            scope=interceptor.scope,
            record=False,
        ):
            interceptor.engine.state.mark_secret(
                interceptor.scope, "HTTP request headers contain a sensitive canary."
            )
            interceptor._persist_shared_taint(
                TaintState.SECRET_TAINT, method_label, None
            )
            audit_db.record_decision(
                interceptor.scope,
                method_label,
                "DENY",
                "HTTP request headers contain a sensitive canary.",
                interceptor.engine.state.get_state(interceptor.scope).name,
                server_name=interceptor.server_name,
                transport=interceptor.transport,
            )
            return JSONResponse(
                _jsonrpc_error(
                    request_id,
                    -32001,
                    "HTTP request headers contain a sensitive canary.",
                ),
                status_code=403,
            )
        return None

    async def _open_sse_streaming_response(
        upstream_response: httpx.Response,
        interceptor: Interceptor,
        fallback_id: object,
        *,
        response_headers: dict[str, str],
        on_inspected: Callable[[], None] | None = None,
    ) -> Response:
        sse_iter = _stream_sse_frames(
            upstream_response,
            interceptor,
            fallback_id,
            max_event_bytes=max_body_bytes,
            on_inspected=on_inspected,
        )
        try:
            first_frame = await anext(sse_iter, None)
        except _PayloadTooLargeError:
            await upstream_response.aclose()
            return JSONResponse(
                _jsonrpc_error(
                    fallback_id,
                    -32603,
                    "The upstream SSE event exceeds the maximum allowed size.",
                ),
                status_code=502,
            )
        except ValueError:
            await upstream_response.aclose()
            return JSONResponse(
                _jsonrpc_error(
                    fallback_id,
                    -32603,
                    "The upstream returned an invalid SSE stream.",
                ),
                status_code=502,
            )
        except httpx.RequestError:
            await upstream_response.aclose()
            return JSONResponse(
                _jsonrpc_error(
                    fallback_id,
                    -32002,
                    "The upstream event stream was interrupted.",
                ),
                status_code=502,
            )

        async def body_stream() -> AsyncIterator[bytes]:
            try:
                if first_frame is not None:
                    yield first_frame
                async for frame in sse_iter:
                    yield frame
            except _PayloadTooLargeError:
                message = _jsonrpc_error(
                    fallback_id,
                    -32603,
                    "The upstream SSE event exceeds the maximum allowed size.",
                )
                encoded = encode_message(message).decode("utf-8").rstrip("\n")
                yield f"data: {encoded}\n\n".encode()
            except ValueError:
                message = _jsonrpc_error(
                    fallback_id,
                    -32603,
                    "The upstream returned an invalid SSE stream.",
                )
                encoded = encode_message(message).decode("utf-8").rstrip("\n")
                yield f"data: {encoded}\n\n".encode()
            except httpx.RequestError:
                message = _jsonrpc_error(
                    fallback_id,
                    -32002,
                    "The upstream event stream was interrupted.",
                )
                encoded = encode_message(message).decode("utf-8").rstrip("\n")
                yield f"data: {encoded}\n\n".encode()
            finally:
                await upstream_response.aclose()

        return StreamingResponse(
            body_stream(),
            status_code=upstream_response.status_code,
            headers=response_headers,
            media_type="text/event-stream",
        )

    async def _parse_jsonrpc_post(
        request: Request,
    ) -> tuple[dict[str, object] | None, Response | None]:
        if not _has_json_content_type(request):
            return None, JSONResponse(
                _jsonrpc_error(
                    None, -32600, "Unsupported Content-Type: expected application/json."
                ),
                status_code=415,
            )
        try:
            raw_body = await _read_request_body(request, max_body_bytes)
        except _PayloadTooLargeError:
            return None, JSONResponse(
                _jsonrpc_error(
                    None, -32600, "Request payload exceeds the maximum allowed size."
                ),
                status_code=413,
            )
        request_id: object = None
        try:
            message = parse_json_strict(raw_body)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return None, JSONResponse(
                _jsonrpc_error(None, -32700, "Parse error: expected a JSON-RPC message.")
            )
        if is_jsonrpc_batch(message):
            return None, JSONResponse(
                _jsonrpc_error(None, -32600, JSONRPC_BATCH_UNSUPPORTED_MESSAGE)
            )
        if not is_jsonrpc_message(message):
            if isinstance(message, dict):
                candidate_id = message.get("id")
                if isinstance(candidate_id, (str, int)) and not isinstance(candidate_id, bool):
                    request_id = candidate_id
            return None, JSONResponse(
                _jsonrpc_error(request_id, -32600, "Invalid JSON-RPC 2.0 request.")
            )
        if not isinstance(message, dict):
            return None, JSONResponse(
                _jsonrpc_error(request_id, -32600, "Invalid JSON-RPC 2.0 request.")
            )
        return message, None

    async def _forward_and_inspect_post(
        request: Request,
        interceptor: Interceptor,
        upstream_url: str,
        message: dict[str, object],
        forward: dict[str, object],
        request_id: object,
        *,
        rollback_empty_2xx: bool,
        on_upstream_headers: Callable[[httpx.Response], Callable[[], None]] | None = None,
        on_response_inspected: Callable[[], None] | None = None,
    ) -> Response:
        client: httpx.AsyncClient = request.app.state.upstream_client
        upstream_start = time.perf_counter() if telemetry_enabled else None
        try:
            upstream_request = client.build_request(
                "POST",
                upstream_url,
                headers=_forwarded_json_headers(request.headers),
                content=encode_message(forward).rstrip(b"\n"),
            )
            upstream_response = await client.send(upstream_request, stream=True)
        except httpx.RequestError:
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(request_id, -32002, "The upstream MCP server is unavailable."),
                status_code=502,
            )

        if 300 <= upstream_response.status_code < 400:
            await upstream_response.aclose()
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(
                    request_id,
                    -32002,
                    "The upstream MCP server returned a disallowed redirect.",
                ),
                status_code=502,
            )

        response_headers = _upstream_response_headers(upstream_response.headers)
        mirror_cb = (
            on_upstream_headers(upstream_response)
            if on_upstream_headers is not None
            else on_response_inspected
        )
        content_type = (
            upstream_response.headers.get("content-type", "")
            .split(";", 1)[0]
            .strip()
            .lower()
        )
        if content_type == "text/event-stream":
            sse_response = await _open_sse_streaming_response(
                upstream_response,
                interceptor,
                request_id,
                response_headers=response_headers,
                on_inspected=mirror_cb,
            )
            if sse_response.status_code == 502:
                interceptor.rollback_pending_request(request_id)
                _record_upstream_error(interceptor, message, upstream_start)
            return sse_response

        try:
            body = await _read_upstream_body(upstream_response, max_body_bytes)
        except _PayloadTooLargeError:
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(
                    request_id,
                    -32603,
                    "The upstream response exceeds the maximum allowed size.",
                ),
                status_code=502,
            )
        except httpx.RequestError:
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(
                    request_id,
                    -32002,
                    "The upstream response was interrupted.",
                ),
                status_code=502,
            )
        finally:
            await upstream_response.aclose()
        if not body:
            if rollback_empty_2xx or not (200 <= upstream_response.status_code < 300):
                interceptor.rollback_pending_request(request_id)
            return Response(
                content=body,
                status_code=upstream_response.status_code,
                headers=response_headers,
            )
        if content_type != "application/json":
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(
                    request_id, -32603, "The upstream returned an unsupported response."
                ),
                status_code=502,
            )
        try:
            response_message = parse_json_strict(body)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(request_id, -32603, "The upstream returned invalid JSON."),
                status_code=502,
            )
        if is_jsonrpc_batch(response_message):
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(
                    request_id,
                    -32603,
                    "JSON-RPC batch responses are not supported by IntentGuard.",
                ),
                status_code=502,
            )
        if not is_jsonrpc_message(response_message):
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(
                    request_id, -32603, "The upstream returned an invalid JSON-RPC message."
                ),
                status_code=502,
            )
        if not isinstance(response_message, dict):
            interceptor.rollback_pending_request(request_id)
            _record_upstream_error(interceptor, message, upstream_start)
            return JSONResponse(
                _jsonrpc_error(
                    request_id, -32603, "The upstream returned an invalid JSON-RPC message."
                ),
                status_code=502,
            )
        inspected = await interceptor.handle_server_message(response_message)
        if mirror_cb is not None:
            mirror_cb()
        return Response(
            content=encode_message(inspected).rstrip(b"\n"),
            status_code=upstream_response.status_code,
            headers=response_headers,
            media_type="application/json",
        )

    async def post_mcp(request: Request) -> Response:
        session_id = request.headers.get("mcp-session-id")
        if _is_wildcard_session_id(session_id):
            return _wildcard_session_response()
        message, error_response = await _parse_jsonrpc_post(request)
        if error_response is not None or message is None:
            return error_response or Response(status_code=400)
        request_id = message.get("id")
        interceptor = interceptor_for(session_id)
        header_rejection = _header_canary_response(
            request, interceptor, "http/headers", request_id=request_id
        )
        if header_rejection is not None:
            return header_rejection
        forward, local_response = await interceptor.handle_client_message(message)
        if session_id and interceptor.scope != session_id:
            _sync_taint(
                interceptor.scope,
                session_id,
                f"Mirrored taint from HTTP session scope '{interceptor.scope}'.",
            )
        synthetic_error = interceptor.pop_synthetic_upstream_error()
        if local_response is not None:
            return JSONResponse(local_response)
        if forward is None:
            if synthetic_error is not None:
                return await forward_synthetic_error(
                    request, target_url, synthetic_error, request_id
                )
            return Response(status_code=202)

        def on_http_headers(upstream_response: httpx.Response) -> Callable[[], None]:
            upstream_session_id = upstream_response.headers.get("mcp-session-id")
            if upstream_session_id:
                touch_http_session(upstream_session_id, interceptor, verified=True)
            elif session_id and 200 <= upstream_response.status_code < 300:
                touch_http_session(session_id, interceptor, verified=True)
            elif (
                session_id
                and upstream_response.status_code >= 400
                and session_id not in verified_http_sessions
            ):
                evict_http_session(session_id)

            def mirror_http_taint() -> None:
                for sid in (session_id, upstream_session_id):
                    if sid and sid != interceptor.scope:
                        _sync_taint(
                            interceptor.scope,
                            sid,
                            f"Mirrored taint from HTTP session scope '{interceptor.scope}'.",
                        )

            return mirror_http_taint

        return await _forward_and_inspect_post(
            request,
            interceptor,
            target_url,
            message,
            forward,
            request_id,
            rollback_empty_2xx=True,
            on_upstream_headers=on_http_headers,
        )

    async def get_mcp(request: Request) -> Response:
        purge_expired_sessions()
        session_id = request.headers.get("mcp-session-id")
        if _is_wildcard_session_id(session_id):
            return _wildcard_session_response()
        interceptor = interceptor_for(session_id)
        header_rejection = _header_canary_response(request, interceptor, "http/headers")
        if header_rejection is not None:
            return header_rejection
        client: httpx.AsyncClient = request.app.state.upstream_client
        request_headers = _upstream_request_headers(request.headers)
        request_headers.setdefault("accept", "text/event-stream")
        try:
            upstream_response = await client.send(
                client.build_request(
                    "GET",
                    target_url,
                    headers=request_headers,
                    extensions={
                        "timeout": {
                            "connect": 10.0,
                            "read": None,
                            "write": 30.0,
                            "pool": 10.0,
                        }
                    },
                ),
                stream=True,
            )
        except httpx.RequestError:
            return JSONResponse(
                _jsonrpc_error(None, -32002, "The upstream MCP server is unavailable."),
                status_code=502,
            )
        if 300 <= upstream_response.status_code < 400:
            await upstream_response.aclose()
            return JSONResponse(
                _jsonrpc_error(
                    None,
                    -32002,
                    "The upstream MCP server returned a disallowed redirect.",
                ),
                status_code=502,
            )
        response_headers = _upstream_response_headers(upstream_response.headers)
        upstream_session_id = upstream_response.headers.get("mcp-session-id")
        if upstream_session_id:
            touch_http_session(upstream_session_id, interceptor, verified=True)
        content_type = (
            upstream_response.headers.get("content-type", "")
            .split(";", 1)[0]
            .strip()
            .lower()
        )
        if content_type != "text/event-stream":
            await upstream_response.aclose()
            return JSONResponse(
                _jsonrpc_error(None, -32603, "The upstream returned an unsupported response."),
                status_code=502,
            )

        def mirror_http_taint() -> None:
            for sid in (session_id, upstream_session_id):
                if sid and sid != interceptor.scope:
                    _sync_taint(
                        interceptor.scope,
                        sid,
                        f"Mirrored taint from HTTP session scope '{interceptor.scope}'.",
                    )

        return await _open_sse_streaming_response(
            upstream_response,
            interceptor,
            None,
            response_headers=response_headers,
            on_inspected=mirror_http_taint,
        )

    async def delete_mcp(request: Request) -> Response:
        purge_expired_sessions()
        session_id = request.headers.get("mcp-session-id")
        if _is_wildcard_session_id(session_id):
            return _wildcard_session_response()
        try:
            raw_body = await _read_request_body(request, max_body_bytes)
        except _PayloadTooLargeError:
            return Response(status_code=413)
        interceptor = interceptor_for(session_id)
        header_rejection = _header_canary_response(request, interceptor, "http/delete")
        if header_rejection is not None:
            return header_rejection
        if raw_body:
            interceptor._sync_shared_taint()
            body_text = raw_body.decode("utf-8", errors="ignore")
            secret_tainted = (
                interceptor.engine.state.get_state(interceptor.scope)
                == TaintState.SECRET_TAINT
            )
            if interceptor.engine.canaries.contains(
                body_text,
                secret_tainted=secret_tainted,
                scope=interceptor.scope,
                record=False,
            ):
                interceptor.engine.state.mark_secret(
                    interceptor.scope, "DELETE /mcp body contains a sensitive canary."
                )
                interceptor._persist_shared_taint(
                    TaintState.SECRET_TAINT, "http/delete", None
                )
                audit_db.record_decision(
                    interceptor.scope,
                    "http/delete",
                    "DENY",
                    "DELETE /mcp body contains a sensitive canary.",
                    interceptor.engine.state.get_state(interceptor.scope).name,
                    server_name=interceptor.server_name,
                    transport=interceptor.transport,
                )
                return JSONResponse(
                    _jsonrpc_error(
                        None, -32001, "DELETE request body contains a sensitive canary."
                    ),
                    status_code=403,
                )
            return JSONResponse(
                _jsonrpc_error(None, -32600, "DELETE /mcp requests must not include a body."),
                status_code=400,
            )
        client: httpx.AsyncClient = request.app.state.upstream_client
        try:
            upstream_response = await client.send(
                client.build_request(
                    "DELETE",
                    target_url,
                    headers=_upstream_request_headers(request.headers),
                    content=raw_body,
                ),
                stream=True,
            )
        except httpx.RequestError:
            return Response(status_code=502)
        if 300 <= upstream_response.status_code < 400:
            await upstream_response.aclose()
            return Response(status_code=502)
        try:
            body = await _read_upstream_body(upstream_response, max_body_bytes)
            response_headers = _upstream_response_headers(upstream_response.headers)
            if session_id and (
                200 <= upstream_response.status_code < 300
                or upstream_response.status_code == 404
            ):
                evict_http_session(session_id)
            return Response(
                content=body,
                status_code=upstream_response.status_code,
                headers=response_headers,
            )
        except (_PayloadTooLargeError, httpx.RequestError):
            return Response(status_code=502)
        finally:
            await upstream_response.aclose()

    def record_legacy_endpoint_denial(interceptor: Interceptor) -> None:
        state = interceptor.engine.state.get_state(interceptor.scope).name
        audit_db.record_decision(
            interceptor.scope,
            "legacy-sse-endpoint",
            "DENY",
            "Legacy SSE endpoint origin validation failed.",
            state,
            server_name=interceptor.server_name,
            transport=interceptor.transport,
        )
        if telemetry_enabled:
            with contextlib.suppress(Exception):
                active_telemetry.record_intercept(
                    method="sse/endpoint",
                    server=stable_server_name,
                    transport=interceptor.transport,
                    decision="DENY",
                    taint_state=state,
                    sandbox="off",
                    reason_code="INVALID_RESOURCE_URI",
                )

    def mirror_legacy_taint(
        source_interceptor: Interceptor, session_ids: Iterable[str]
    ) -> None:
        for sid in session_ids:
            if sid:
                _sync_taint(
                    source_interceptor.scope,
                    _legacy_taint_scope(sid),
                    f"Mirrored taint from legacy SSE session '{sid}'.",
                )

    async def get_legacy_sse(request: Request) -> Response:
        client_session_id = request.query_params.get("sessionId")
        if _is_wildcard_session_id(client_session_id):
            return _wildcard_session_response()
        interceptor = interceptor_for(client_session_id, "sse")
        header_rejection = _header_canary_response(request, interceptor, "sse/headers")
        if header_rejection is not None:
            return header_rejection
        client: httpx.AsyncClient = request.app.state.upstream_client
        request_headers = _upstream_request_headers(request.headers)
        request_headers.setdefault("accept", "text/event-stream")
        try:
            upstream_response = await client.send(
                client.build_request(
                    "GET",
                    legacy_sse_url,
                    headers=request_headers,
                    extensions={
                        "timeout": {
                            "connect": 10.0,
                            "read": None,
                            "write": 30.0,
                            "pool": 10.0,
                        }
                    },
                ),
                stream=True,
            )
        except httpx.RequestError:
            return Response(status_code=502)

        if 300 <= upstream_response.status_code < 400:
            await upstream_response.aclose()
            return Response(status_code=502)

        content_type = (
            upstream_response.headers.get("content-type", "")
            .split(";", 1)[0]
            .strip()
            .lower()
        )
        if content_type != "text/event-stream":
            await upstream_response.aclose()
            return Response(status_code=502)

        events = _iter_sse_events(upstream_response, max_event_bytes=max_body_bytes)
        preceding_events: list[tuple[str | None, str | None, list[str]]] = []
        preceding_bytes = 0
        first_endpoint: tuple[str, str, list[str]] | None = None
        try:
            async for event_name, data, metadata in events:
                if event_name != "endpoint":
                    preceding_bytes += len((data or "").encode("utf-8")) + sum(
                        len(line.encode("utf-8")) for line in metadata
                    )
                    if len(preceding_events) >= 64 or preceding_bytes > max_body_bytes:
                        raise _PayloadTooLargeError(
                            "Too many buffered SSE events before endpoint announcement."
                        )
                    preceding_events.append((event_name, data, metadata))
                    continue
                if data is None:
                    raise ValueError("Upstream endpoint event has no URL.")
                resolved, session_id, proxy_endpoint = _rewrite_legacy_endpoint(
                    data,
                    legacy_sse_url,
                    target_url,
                )
                if client_session_id and client_session_id != session_id:
                    raise ValueError("Upstream endpoint session does not match the client session.")
                existing_owner = legacy_interceptors.get(session_id)
                if existing_owner is not None and existing_owner is not interceptor:
                    raise ValueError("Upstream endpoint sessionId is already owned by another stream.")
                touch_legacy_session(session_id, interceptor, resolved)
                first_endpoint = (session_id, proxy_endpoint, metadata)
                break
        except ValueError:
            record_legacy_endpoint_denial(interceptor)
            await upstream_response.aclose()
            return JSONResponse(
                {"error": "The upstream SSE endpoint was rejected."},
                status_code=403,
            )
        except (_PayloadTooLargeError, httpx.RequestError):
            await upstream_response.aclose()
            return Response(status_code=502)
        if first_endpoint is None:
            await upstream_response.aclose()
            return Response(status_code=502)

        async def event_stream() -> AsyncIterator[bytes]:
            owned_sessions: set[str] = {first_endpoint[0]}
            completed_cleanly = False

            async def encode_event(
                event_name: str | None,
                data: str | None,
                metadata: list[str],
            ) -> tuple[bytes, bool]:
                if event_name == "endpoint":
                    try:
                        if data is None:
                            raise ValueError("Upstream endpoint event has no URL.")
                        resolved, session_id, proxy_endpoint = _rewrite_legacy_endpoint(
                            data,
                            legacy_sse_url,
                            target_url,
                        )
                        existing_owner = legacy_interceptors.get(session_id)
                        if existing_owner is not None and existing_owner is not interceptor:
                            raise ValueError("Upstream endpoint sessionId is already owned by another stream.")
                    except ValueError:
                        record_legacy_endpoint_denial(interceptor)
                        error_message = _jsonrpc_error(
                            None,
                            -32003,
                            "The upstream SSE endpoint was rejected.",
                        )
                        return (
                            _format_sse_event(
                                "message",
                                encode_message(error_message).decode("utf-8").rstrip("\n"),
                                [],
                            ),
                            True,
                        )
                    touch_legacy_session(session_id, interceptor, resolved)
                    owned_sessions.add(session_id)
                    data = proxy_endpoint
                elif event_name == "message" or (
                    event_name is None and data is not None
                ):
                    stamp = next_access_stamp()
                    for sid in owned_sessions:
                        if legacy_interceptors.get(sid) is interceptor:
                            legacy_last_seen[sid] = stamp
                    try:
                        message = parse_json_strict(data or "")
                    except (json.JSONDecodeError, ValueError):
                        message = _jsonrpc_error(
                            None,
                            -32603,
                            "The upstream returned an invalid SSE message.",
                        )
                    if not is_jsonrpc_message(message) or not isinstance(message, dict):
                        response_id = (
                            message.get("id")
                            if isinstance(message, dict)
                            else None
                        )
                        message = _jsonrpc_error(
                            response_id,
                            -32603,
                            "The upstream returned an invalid SSE message.",
                        )
                    inspected = await interceptor.handle_server_message(message)
                    interceptor.pop_synthetic_upstream_error()
                    mirror_legacy_taint(interceptor, owned_sessions)
                    data = encode_message(inspected).decode("utf-8").rstrip("\n")
                return _format_sse_event(event_name, data, metadata), False

            try:
                for event_name, data, metadata in preceding_events:
                    frame, stop = await encode_event(event_name, data, metadata)
                    yield frame
                    if stop:
                        return
                _, first_proxy_endpoint, first_metadata = first_endpoint
                yield _format_sse_event(
                    "endpoint",
                    first_proxy_endpoint,
                    first_metadata,
                )
                async for event_name, data, metadata in events:
                    frame, stop = await encode_event(event_name, data, metadata)
                    yield frame
                    if stop:
                        return
                completed_cleanly = True
            except _PayloadTooLargeError:
                error_message = _jsonrpc_error(
                    None,
                    -32603,
                    "The upstream SSE event exceeds the maximum allowed size.",
                )
                yield _format_sse_event(
                    "message",
                    encode_message(error_message).decode("utf-8").rstrip("\n"),
                    [],
                )
            except httpx.RequestError:
                error_message = _jsonrpc_error(
                    None,
                    -32002,
                    "The upstream event stream was interrupted.",
                )
                yield _format_sse_event(
                    "message",
                    encode_message(error_message).decode("utf-8").rstrip("\n"),
                    [],
                )
            finally:
                if not completed_cleanly:
                    for sid in owned_sessions:
                        if legacy_interceptors.get(sid) is interceptor:
                            evict_legacy_session(sid)
                await upstream_response.aclose()

        return StreamingResponse(
            event_stream(),
            status_code=upstream_response.status_code,
            headers=_upstream_response_headers(upstream_response.headers),
            media_type="text/event-stream",
        )

    async def post_legacy_message(request: Request) -> Response:
        session_id = request.query_params.get("sessionId")
        if _is_wildcard_session_id(session_id):
            return _wildcard_session_response()
        message, error_response = await _parse_jsonrpc_post(request)
        if error_response is not None or message is None:
            return error_response or Response(status_code=400)
        request_id = message.get("id")
        purge_expired_sessions()
        endpoint = legacy_message_endpoints.get(session_id or "")
        interceptor = legacy_interceptors.get(session_id or "")
        if endpoint is None or interceptor is None:
            return JSONResponse(
                _jsonrpc_error(request_id, -32004, "Unknown legacy SSE session."),
                status_code=404,
            )
        header_rejection = _header_canary_response(
            request, interceptor, "sse/headers", request_id=request_id
        )
        if header_rejection is not None:
            return header_rejection
        if session_id:
            legacy_last_seen[session_id] = next_access_stamp()

        def mirror_this_legacy_session() -> None:
            if session_id:
                _sync_taint(
                    interceptor.scope,
                    _legacy_taint_scope(session_id),
                    f"Mirrored taint from legacy SSE session '{session_id}'.",
                )

        forward, local_response = await interceptor.handle_client_message(message)
        mirror_this_legacy_session()
        synthetic_error = interceptor.pop_synthetic_upstream_error()
        if local_response is not None:
            return JSONResponse(local_response)
        if forward is None:
            if synthetic_error is not None:
                return await forward_synthetic_error(
                    request, endpoint, synthetic_error, request_id
                )
            return Response(status_code=202)

        return await _forward_and_inspect_post(
            request,
            interceptor,
            endpoint,
            message,
            forward,
            request_id,
            rollback_empty_2xx=False,
            on_response_inspected=mirror_this_legacy_session,
        )

    app = Starlette(
        routes=[
            Route("/sse", get_legacy_sse, methods=["GET"]),
            Route("/messages", post_legacy_message, methods=["POST"]),
            Route("/mcp", get_mcp, methods=["GET"]),
            Route("/mcp", post_mcp, methods=["POST"]),
            Route("/mcp", delete_mcp, methods=["DELETE"]),
        ],
        lifespan=lifespan,
    )
    app.state.sessions = sessions
    app.state.legacy_interceptors = legacy_interceptors
    app.state.legacy_message_endpoints = legacy_message_endpoints

    async def validate_host_and_origin(request: Request, call_next):
        if not _is_allowed_host_header(request.headers.get("host")):
            return Response("Forbidden", status_code=403)
        origin = request.headers.get("origin")
        if origin is not None and not _is_allowed_proxy_origin(origin):
            return Response("Forbidden", status_code=403)
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=validate_host_and_origin)
    return app


async def _stream_sse_frames(
    response: httpx.Response,
    interceptor: Interceptor,
    fallback_id: object,
    *,
    max_event_bytes: int = DEFAULT_MAX_HTTP_BODY_BYTES,
    on_inspected: Callable[[], None] | None = None,
) -> AsyncIterator[bytes]:
    async for event_name, data, metadata in _iter_sse_events(
        response, max_event_bytes=max_event_bytes
    ):
        if data is None:
            if event_name is not None or metadata:
                yield _format_sse_event(event_name, None, metadata)
            continue
        if event_name is not None and event_name != "message":
            yield _format_sse_event(event_name, data, metadata)
            continue
        try:
            message = parse_json_strict(data)
        except (json.JSONDecodeError, ValueError):
            message = _jsonrpc_error(
                fallback_id, -32603, "The upstream returned an invalid SSE event."
            )
        if not is_jsonrpc_message(message) or not isinstance(message, dict):
            message = _jsonrpc_error(
                fallback_id, -32603, "The upstream returned an invalid SSE message."
            )
        inspected = await interceptor.handle_server_message(message)
        interceptor.pop_synthetic_upstream_error()
        if on_inspected is not None:
            on_inspected()
        encoded = encode_message(inspected).decode("utf-8").rstrip("\n")
        yield _format_sse_event(event_name, encoded, metadata)


async def _stream_sse(
    response: httpx.Response,
    interceptor: Interceptor,
    fallback_id: object,
    *,
    max_event_bytes: int = DEFAULT_MAX_HTTP_BODY_BYTES,
    on_inspected: Callable[[], None] | None = None,
) -> AsyncIterator[bytes]:
    try:
        async for frame in _stream_sse_frames(
            response,
            interceptor,
            fallback_id,
            max_event_bytes=max_event_bytes,
            on_inspected=on_inspected,
        ):
            yield frame
    except _PayloadTooLargeError:
        message = _jsonrpc_error(
            fallback_id,
            -32603,
            "The upstream SSE event exceeds the maximum allowed size.",
        )
        encoded = encode_message(message).decode("utf-8").rstrip("\n")
        yield f"data: {encoded}\n\n".encode()
    except (httpx.RequestError, ValueError):
        message = _jsonrpc_error(
            fallback_id,
            -32002,
            "The upstream event stream was interrupted.",
        )
        encoded = encode_message(message).decode("utf-8").rstrip("\n")
        yield f"data: {encoded}\n\n".encode()
    finally:
        await response.aclose()


def _is_loopback_bind_host(host: str) -> bool:
    normalized = host.strip().lower().strip("[]")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def parse_listen_address(
    value: str, *, allow_non_loopback: bool = False
) -> tuple[str, int]:
    parsed = urlsplit(f"//{value}")
    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError("--listen must be an address in HOST:PORT form.") from error
    if not host or port is None or not 0 < port < 65536 or parsed.path:
        raise ValueError("--listen must be an address in HOST:PORT form.")
    if not allow_non_loopback and not _is_loopback_bind_host(host):
        raise ValueError(
            "--listen must bind to a loopback host (127.0.0.1, ::1, or localhost) "
            "unless --allow-non-loopback is explicitly passed."
        )
    return host, port


async def serve_http_proxy(app: Starlette, host: str, port: int) -> None:
    import uvicorn

    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="warning",
        log_config=None,
        access_log=False,
    )
    await uvicorn.Server(config).serve()
