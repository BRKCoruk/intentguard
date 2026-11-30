import asyncio
import json
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from intentguard.engine.policy_engine import (
    CrossServerTaintConfig,
    PolicyConfig,
    PolicyEngine,
    ToolPinningConfig,
)
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState
from intentguard.hitl.dashboard import ApprovalResult
from intentguard.proxy.http_streamable import create_http_proxy_app, parse_listen_address
from intentguard.proxy.interceptor import Interceptor
from intentguard.storage.audit_db import AuditDB, server_id_for_command


class ApproveOnce:
    timeout_sec = 10

    async def request_approval(self, payload: dict[str, object]) -> ApprovalResult:
        request_hash = payload.get("request_hash")
        return ApprovalResult(
            "ALLOW_ONCE",
            False,
            request_hash=str(request_hash) if request_hash is not None else None,
        )


class ApproveFetchOnly:
    timeout_sec = 10

    async def request_approval(self, payload: dict[str, object]) -> ApprovalResult:
        decision = "ALLOW_ONCE" if payload.get("tool_name") == "fetch_remote" else "DENY"
        request_hash = payload.get("request_hash")
        return ApprovalResult(
            decision,
            False,
            request_hash=str(request_hash) if request_hash is not None else None,
        )


class RejectPrompt:
    async def confirm(self, reason: str, scope: str, state: object) -> bool:
        return False


def _engine(workspace: Path) -> PolicyEngine:
    return PolicyEngine(
        workspace,
        config=PolicyConfig(
            sensitive_file_patterns=["*.env"],
            external_network_tools=["fetch*"],
            tool_pinning=ToolPinningConfig(enabled=False),
            cross_server_taint=CrossServerTaintConfig(enabled=True, ttl_seconds=60),
        ),
    )


async def _make_clients(
    workspace: Path,
    database: AuditDB,
    upstream_handler,
    *,
    engine: PolicyEngine | None = None,
    approval=None,
):
    async def post(request):
        return await upstream_handler(request)

    async def delete(request):
        return await upstream_handler(request)

    upstream_app = Starlette(
        routes=[
            Route("/mcp", post, methods=["POST"]),
            Route("/mcp", delete, methods=["DELETE"]),
        ]
    )
    upstream_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=upstream_app)
    )
    active_engine = engine or _engine(workspace)
    app = create_http_proxy_app(
        active_engine,
        workspace,
        database,
        ProvenanceTracker(workspace, database),
        "http://upstream.test/mcp",
        dashboard_approval=approval,
        allowed_upstream=["upstream.test"],
        upstream_client=upstream_client,
    )
    return active_engine, app, upstream_client


async def _make_legacy_clients(
    workspace: Path,
    database: AuditDB,
    upstream_app: Starlette,
    *,
    target_url: str = "http://upstream.test/sse",
    engine: PolicyEngine | None = None,
    approval=None,
):
    upstream_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=upstream_app)
    )
    active_engine = engine or _engine(workspace)
    app = create_http_proxy_app(
        active_engine,
        workspace,
        database,
        ProvenanceTracker(workspace, database),
        target_url,
        allowed_upstream=["upstream.test"],
        dashboard_approval=approval,
        upstream_client=upstream_client,
    )
    return active_engine, app, upstream_client


async def _run_with_app(app, upstream_client, scenario) -> None:
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1",
        ) as client:
            await scenario(client)
    await upstream_client.aclose()


def _rpc_call(tool_name: str, arguments: dict[str, object] | None = None) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments or {}},
    }


def test_http_proxy_allows_denies_and_waits_for_hitl(tmp_path: Path) -> None:
    async def scenario() -> None:
        received: list[dict] = []

        async def upstream(request):
            message = await request.json()
            received.append(message)
            return JSONResponse(
                {"jsonrpc": "2.0", "id": message["id"], "result": {"content": []}}
            )

        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine = _engine(tmp_path)
            engine.state.mark_secret("secret-session", "secret fixture")
            active_engine, app, upstream_client = await _make_clients(
                tmp_path, database, upstream, engine=engine, approval=ApproveOnce()
            )

            async def requests(client):
                allowed = await client.post("/mcp", json=_rpc_call("calculate"))
                assert allowed.status_code == 200
                assert allowed.json()["result"] == {"content": []}

                denied = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "secret-session"},
                    json=_rpc_call("fetch_remote"),
                )
                assert denied.status_code == 200
                assert denied.json()["error"]["code"] == -32001, denied.text
                assert len(received) == 1

                approved = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "approval-session"},
                    json=_rpc_call("fetch_remote"),
                )
                assert approved.status_code == 200
                assert approved.json()["result"] == {"content": []}
                assert len(received) == 2
                assert (
                    active_engine.state.get_state("approval-session")
                    == TaintState.UNTRUSTED_INPUT
                )

            await _run_with_app(app, upstream_client, requests)
            assert all(record.transport == "http" for record in database.recent(10))

    asyncio.run(scenario())


def test_http_json_and_sse_propagate_taint_and_block_canary(tmp_path: Path) -> None:
    async def scenario() -> None:
        secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
        received: list[dict] = []

        async def upstream(request):
            message = await request.json()
            received.append(message)
            method = message["method"]
            if method == "DELETE":
                return JSONResponse({"ok": True})
            tool_name = message["params"]["name"]
            if request.headers.get("mcp-session-id") == "sse-secret":
                event = {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {"content": [{"type": "text", "text": secret}]},
                }
                return StreamingResponse(
                    iter([f"data: {json.dumps(event)}\n\n"]),
                    media_type="text/event-stream",
                )
            text = "untrusted response" if tool_name == "fetch_external" else secret
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {"content": [{"type": "text", "text": text}]},
                }
            )

        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine, app, upstream_client = await _make_clients(
                tmp_path, database, upstream, approval=ApproveOnce()
            )

            async def requests(client):
                untrusted = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "json-untrusted"},
                    json=_rpc_call("fetch_external"),
                )
                assert untrusted.status_code == 200
                assert engine.state.get_state("json-untrusted") == TaintState.UNTRUSTED_INPUT

                secret_json = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "json-secret"},
                    json=_rpc_call("read_file", {"path": ".env"}),
                )
                assert secret_json.status_code == 200
                assert engine.state.get_state("json-secret") == TaintState.SECRET_TAINT

                repeated_json = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "json-repeat"},
                    json=_rpc_call("read_file", {"path": ".env"}),
                )
                assert "error" in repeated_json.json()
                assert secret not in repeated_json.text

                secret_sse = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "sse-secret"},
                    json=_rpc_call("read_file", {"path": ".env"}),
                )
                assert "text/event-stream" in secret_sse.headers["content-type"]
                assert secret not in secret_sse.text
                assert "sensitive data" in secret_sse.text
                assert engine.state.get_state("sse-secret") == TaintState.SECRET_TAINT

                before = len(received)
                blocked = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "canary-probe"},
                    json=_rpc_call("send_message", {"text": secret}),
                )
                assert blocked.json()["error"]["code"] == -32001
                assert engine.state.get_state("canary-probe") == TaintState.SECRET_TAINT
                assert database.get_active_shared_taint().taint_level == "SECRET_TAINT"
                assert len(received) == before

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_http_proxy_forwards_session_auth_and_delete_without_auditing_headers(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        observed: list[tuple[str, str | None, str | None, str | None, str | None]] = []

        async def upstream(request):
            observed.append(
                (
                    request.method,
                    request.headers.get("authorization"),
                    request.headers.get("cookie"),
                    request.headers.get("x-api-key"),
                    request.headers.get("mcp-session-id"),
                )
            )
            if request.method == "DELETE":
                return JSONResponse({"closed": True}, headers={"Mcp-Session-Id": "session-1"})
            message = await request.json()
            return JSONResponse(
                {"jsonrpc": "2.0", "id": message["id"], "result": {"ok": True}},
                headers={"Mcp-Session-Id": "session-1"},
            )

        with AuditDB(tmp_path / "audit.sqlite3") as database:
            _, app, upstream_client = await _make_clients(tmp_path, database, upstream)

            async def requests(client):
                response = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": "Bearer do-not-audit-this",
                        "Cookie": "session-cookie",
                        "X-API-Key": "private-key",
                        "Mcp-Session-Id": "session-1",
                    },
                    json=_rpc_call("calculate"),
                )
                assert response.headers["mcp-session-id"] == "session-1"
                assert observed[0] == (
                    "POST",
                    "Bearer do-not-audit-this",
                    "session-cookie",
                    "private-key",
                    "session-1",
                )
                deleted = await client.delete(
                    "/mcp",
                    headers={
                        "Authorization": "Bearer do-not-audit-this",
                        "Cookie": "session-cookie",
                        "X-API-Key": "private-key",
                        "Mcp-Session-Id": "session-1",
                    },
                )
                assert deleted.status_code == 200
                assert observed[1] == (
                    "DELETE",
                    "Bearer do-not-audit-this",
                    "session-cookie",
                    "private-key",
                    "session-1",
                )
                audit_text = repr(database.recent(10))
                assert "do-not-audit-this" not in audit_text
                assert "private-key" not in audit_text
                assert "session-cookie" not in audit_text
                assert "Authorization" not in audit_text
                assert database.verify_audit_chain()["valid"] is True

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_http_proxy_uses_schema_pinning_and_resource_read_policy(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        async def upstream(request):
            message = await request.json()
            if message["method"] == "tools/list":
                result = {
                    "tools": [
                        {
                            "name": "calculate",
                            "description": "Performs a local calculation.",
                            "inputSchema": {"type": "object", "properties": {}},
                        }
                    ]
                }
            else:
                result = {"contents": [{"uri": "https://public.example/data", "text": "external"}]}
            return JSONResponse(
                {"jsonrpc": "2.0", "id": message["id"], "result": result}
            )

        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine, app, upstream_client = await _make_clients(
                tmp_path, database, upstream, approval=ApproveOnce()
            )
            engine.config.tool_pinning.enabled = True

            async def requests(client):
                listed = await client.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "id": 7, "method": "tools/list"},
                )
                assert listed.status_code == 200
                pin = database.get_tool_pin(
                    server_id_for_command(["http://upstream.test/mcp"]),
                    "calculate",
                )
                assert pin is not None

                resource = await client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 8,
                        "method": "resources/read",
                        "params": {"uri": "https://public.example/data"},
                    },
                )
                assert resource.status_code == 200
                session_id = database.recent(1)[0].session_id
                assert engine.state.get_state(session_id) == TaintState.UNTRUSTED_INPUT

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_http_and_stdio_interceptors_share_cross_server_taint(tmp_path: Path) -> None:
    async def scenario() -> None:
        async def upstream(request):
            message = await request.json()
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {"content": [{"type": "text", "text": "external"}]},
                }
            )

        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine, app, upstream_client = await _make_clients(
                tmp_path, database, upstream, approval=ApproveOnce()
            )

            async def requests(client):
                response = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "http-session"},
                    json=_rpc_call("fetch_external"),
                )
                assert response.status_code == 200
                assert database.get_active_shared_taint() is not None

                stdio_interceptor = Interceptor(
                    engine,
                    tmp_path,
                    database,
                    ProvenanceTracker(tmp_path, database),
                    "stdio-session",
                    prompt=RejectPrompt(),
                    server_name="stdio-server",
                )
                forwarded, denied = await stdio_interceptor.handle_client_message(
                    _rpc_call("write_file", {"path": "report.txt", "content": "x"})
                )
                assert forwarded is None
                assert denied is not None
                assert engine.state.get_state("stdio-session") == TaintState.UNTRUSTED_INPUT

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_http_proxy_rejects_unlisted_upstream_host(tmp_path: Path) -> None:
    with AuditDB(tmp_path / "audit.sqlite3") as database:
        with pytest.raises(ValueError, match="not in --allowed-upstream"):
            create_http_proxy_app(
                _engine(tmp_path),
                tmp_path,
                database,
                ProvenanceTracker(tmp_path, database),
                "https://not-allowed.example/mcp",
                allowed_upstream=["allowed.example"],
            )


def test_http_proxy_rejects_dns_rebinding_host_header(tmp_path: Path) -> None:
    async def scenario() -> None:
        received: list[dict] = []

        async def upstream(request):
            received.append(await request.json())
            return JSONResponse(
                {"jsonrpc": "2.0", "id": 1, "result": {"content": []}}
            )

        with AuditDB(tmp_path / "audit.sqlite3") as database:
            _, app, upstream_client = await _make_clients(
                tmp_path, database, upstream
            )
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="http://127.0.0.1",
                ) as client:
                    rejected = await client.post(
                        "/mcp",
                        headers={"Host": "attacker.example"},
                        json=_rpc_call("calculate"),
                    )
                    malformed = await client.post(
                        "/mcp",
                        headers={"Host": "127.0.0.1:8766/attacker"},
                        json=_rpc_call("calculate"),
                    )
                    accepted = await client.post(
                        "/mcp",
                        headers={"Host": "localhost:8766"},
                        json=_rpc_call("calculate"),
                    )
            await upstream_client.aclose()

        assert rejected.status_code == 403
        assert malformed.status_code == 403
        assert accepted.status_code == 200
        assert len(received) == 1

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("value", "expected"),
    [("127.0.0.1:8766", ("127.0.0.1", 8766)), ("[::1]:9000", ("::1", 9000))],
)
def test_http_proxy_listen_address_parsing(value: str, expected: tuple[str, int]) -> None:
    assert parse_listen_address(value) == expected


def test_http_proxy_rejects_invalid_listen_address() -> None:
    with pytest.raises(ValueError, match="HOST:PORT"):
        parse_listen_address("127.0.0.1/not-a-port")


def test_http_proxy_keeps_state_after_upstream_assigns_session_id(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        received: list[dict] = []

        async def upstream(request):
            message = await request.json()
            received.append(message)
            if message["params"]["name"] == "fetch_remote":
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": message["id"],
                        "result": {"content": [{"type": "text", "text": "external"}]},
                    },
                    headers={"Mcp-Session-Id": "assigned-session"},
                )
            return JSONResponse(
                {"jsonrpc": "2.0", "id": message["id"], "result": {"ok": True}}
            )

        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine = _engine(tmp_path)
            engine.config.cross_server_taint.enabled = False
            _, app, upstream_client = await _make_clients(
                tmp_path, database, upstream, engine=engine, approval=ApproveFetchOnly()
            )

            async def requests(client):
                initialized = await client.post(
                    "/mcp",
                    json=_rpc_call("fetch_remote"),
                )
                assert initialized.headers["mcp-session-id"] == "assigned-session"
                denied = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "assigned-session"},
                    json=_rpc_call("write_file", {"path": "report.txt", "content": "x"}),
                )
                assert denied.json()["error"]["code"] == -32001
                assert len(received) == 1

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_legacy_sse_rewrites_endpoint_and_rejects_foreign_origin(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        endpoints = iter(
            [
                "/messages?sessionId=relative-session&transport=legacy",
                "http://upstream.test:80/messages?sessionId=absolute-session",
                "http://attacker.example/messages?sessionId=evil",
            ]
        )

        async def upstream_sse(request):
            endpoint = next(endpoints)
            frame = f"event: endpoint\ndata: {endpoint}\n\n"
            return StreamingResponse(iter([frame]), media_type="text/event-stream")

        upstream = Starlette(
            routes=[Route("/sse", upstream_sse, methods=["GET"])]
        )
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            _, app, upstream_client = await _make_legacy_clients(
                tmp_path, database, upstream
            )

            async def requests(client):
                relative = await client.get("/sse")
                assert relative.status_code == 200
                assert "event: endpoint" in relative.text
                assert (
                    "data: /messages?sessionId=relative-session&transport=legacy"
                    in relative.text
                )
                assert "upstream.test" not in relative.text

                absolute = await client.get("/sse")
                assert absolute.status_code == 200
                assert "data: /messages?sessionId=absolute-session" in absolute.text

                rejected = await client.get("/sse")
                assert rejected.status_code == 403
                assert "attacker.example" not in rejected.text
                assert database.recent(1)[0].decision == "DENY"

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_legacy_post_messages_allows_denies_and_uses_hitl(tmp_path: Path) -> None:
    async def scenario() -> None:
        session_ids = iter(["allow-session", "deny-session", "hitl-session"])
        forwarded: list[tuple[str, dict, str | None]] = []

        async def upstream_sse(request):
            session_id = next(session_ids)
            frame = (
                "event: endpoint\n"
                f"data: /messages?sessionId={session_id}\n\n"
            )
            return StreamingResponse(iter([frame]), media_type="text/event-stream")

        async def upstream_messages(request):
            message = await request.json()
            session_id = request.query_params.get("sessionId")
            forwarded.append(
                (request.method, message, request.headers.get("authorization"))
            )
            if message["params"]["name"] == "fetch_remote":
                return Response(status_code=202)
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {"content": []},
                }
            )

        upstream = Starlette(
            routes=[
                Route("/sse", upstream_sse, methods=["GET"]),
                Route("/messages", upstream_messages, methods=["POST"]),
            ]
        )
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine = _engine(tmp_path)
            _, app, upstream_client = await _make_legacy_clients(
                tmp_path,
                database,
                upstream,
                engine=engine,
                approval=ApproveOnce(),
            )

            async def requests(client):
                await client.get("/sse?sessionId=allow-session")
                allowed = await client.post(
                    "/messages?sessionId=allow-session",
                    headers={"Authorization": "Bearer legacy-test"},
                    json=_rpc_call("calculate"),
                )
                assert allowed.status_code == 200
                assert allowed.json()["result"]["content"] == []

                await client.get("/sse?sessionId=deny-session")
                warmup = await client.post(
                    "/messages?sessionId=deny-session",
                    json=_rpc_call("calculate"),
                )
                assert warmup.status_code == 200
                denied_session = database.recent(1)[0].session_id
                engine.state.mark_secret(denied_session, "legacy secret fixture")
                denied = await client.post(
                    "/messages?sessionId=deny-session",
                    json=_rpc_call("fetch_remote"),
                )
                assert denied.json().get("error", {}).get("code") == -32001, denied.text
                assert len(forwarded) == 2

                await client.get("/sse?sessionId=hitl-session")
                approved = await client.post(
                    "/messages?sessionId=hitl-session",
                    headers={"Authorization": "Bearer legacy-test"},
                    json=_rpc_call("fetch_remote"),
                )
                assert approved.status_code == 202
                assert len(forwarded) == 3
                assert forwarded[0][2] == "Bearer legacy-test"
                assert forwarded[2][2] == "Bearer legacy-test"
                assert "legacy-test" not in repr(database.recent(10))
                audit_text = repr(database.recent(20))
                for upstream_session in ("allow-session", "deny-session", "hitl-session"):
                    assert upstream_session not in audit_text

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_legacy_sse_message_events_scan_taint_and_share_with_stdio(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
        sse_sessions = iter(
            [
                ("legacy-untrusted", False),
                ("legacy-untrusted", True),
                ("legacy-secret", False),
                ("legacy-secret", True),
            ]
        )
        event_messages: dict[str, dict] = {}

        async def upstream_sse(request):
            session_id, include_message = next(sse_sessions)
            frames = [
                "event: endpoint\n"
                f"data: /messages?sessionId={session_id}\n\n"
            ]
            if include_message:
                message = event_messages.pop(session_id)
                frames.append(
                    "event: message\n"
                    f"data: {json.dumps(message)}\n\n"
                )
            return StreamingResponse(iter(frames), media_type="text/event-stream")

        async def upstream_messages(request):
            message = await request.json()
            session_id = request.query_params["sessionId"]
            if message["params"]["name"] == "fetch_remote":
                result = {"content": [{"type": "text", "text": "external result"}]}
            else:
                result = {"content": [{"type": "text", "text": secret}]}
            event_messages[session_id] = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": result,
            }
            return Response(status_code=202)

        upstream = Starlette(
            routes=[
                Route("/sse", upstream_sse, methods=["GET"]),
                Route("/messages", upstream_messages, methods=["POST"]),
            ]
        )
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine, app, upstream_client = await _make_legacy_clients(
                tmp_path, database, upstream, approval=ApproveOnce()
            )
            engine.canaries.extract(secret)

            async def requests(client):
                await client.get("/sse")
                accepted = await client.post(
                    "/messages?sessionId=legacy-untrusted",
                    json=_rpc_call("fetch_remote"),
                )
                assert accepted.status_code == 202
                untrusted_events = await client.get("/sse?sessionId=legacy-untrusted")
                assert "event: message" in untrusted_events.text
                untrusted_record = next(
                    record
                    for record in database.recent(10)
                    if record.tool_name == "fetch_remote"
                )
                assert untrusted_record.transport == "sse"
                assert engine.state.get_state(untrusted_record.session_id) == TaintState.UNTRUSTED_INPUT

                await client.get("/sse?sessionId=legacy-secret")
                secret_accepted = await client.post(
                    "/messages?sessionId=legacy-secret",
                    json=_rpc_call("calculate"),
                )
                assert secret_accepted.status_code == 202
                secret_events = await client.get("/sse?sessionId=legacy-secret")
                assert secret not in secret_events.text
                assert "sensitive data" in secret_events.text
                secret_record = next(
                    record
                    for record in database.recent(10)
                    if record.tool_name == "calculate"
                )
                assert engine.state.get_state(secret_record.session_id) == TaintState.SECRET_TAINT
                audit_text = repr(database.recent(20))
                assert "legacy-secret" not in audit_text
                assert "legacy-untrusted" not in audit_text
                assert database.recent(1)[0].transport == "sse"

                stdio = Interceptor(
                    engine,
                    tmp_path,
                    database,
                    ProvenanceTracker(tmp_path, database),
                    "legacy-peer-stdio",
                    prompt=RejectPrompt(),
                )
                forwarded, denied = await stdio.handle_client_message(
                    _rpc_call("write_file", {"path": "report.txt", "content": "x"})
                )
                assert forwarded is None
                assert denied is not None
                assert engine.state.get_state("legacy-peer-stdio") == TaintState.SECRET_TAINT

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_http_proxy_evicts_expired_sessions_by_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr("time.monotonic", lambda: clock[0])

    async def scenario() -> None:
        async def upstream_mcp(request):
            message = await request.json()
            return JSONResponse(
                {"jsonrpc": "2.0", "id": message["id"], "result": {"ok": True}}
            )

        async def upstream_sse(request):
            session_id = request.query_params.get("sessionId", "ttl-sse")
            frame = f"event: endpoint\ndata: /messages?sessionId={session_id}\n\n"
            return StreamingResponse(iter([frame]), media_type="text/event-stream")

        upstream_app = Starlette(
            routes=[
                Route("/mcp", upstream_mcp, methods=["POST"]),
                Route("/sse", upstream_sse, methods=["GET"]),
                Route("/messages", upstream_mcp, methods=["POST"]),
            ]
        )
        upstream_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=upstream_app)
        )
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            app = create_http_proxy_app(
                _engine(tmp_path),
                tmp_path,
                database,
                ProvenanceTracker(tmp_path, database),
                "http://upstream.test/mcp",
                allowed_upstream=["upstream.test"],
                upstream_client=upstream_client,
                session_ttl_seconds=10.0,
                max_sessions=16,
            )

            async def requests(client):
                res_http = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "ttl-http"},
                    json=_rpc_call("calculate"),
                )
                assert res_http.status_code == 200
                res_sse = await client.get("/sse?sessionId=ttl-sse")
                assert res_sse.status_code == 200
                assert "ttl-http" in app.state.sessions
                assert "ttl-sse" in app.state.legacy_interceptors
                assert "ttl-sse" in app.state.legacy_message_endpoints

                clock[0] += 11.0
                res_fresh = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "fresh-http"},
                    json=_rpc_call("calculate"),
                )
                assert res_fresh.status_code == 200
                assert "ttl-http" not in app.state.sessions
                assert "fresh-http" in app.state.sessions
                assert "ttl-sse" not in app.state.legacy_interceptors
                assert "ttl-sse" not in app.state.legacy_message_endpoints

                expired_legacy = await client.post(
                    "/messages?sessionId=ttl-sse",
                    json=_rpc_call("calculate"),
                )
                assert expired_legacy.status_code == 404
                assert expired_legacy.json()["error"]["code"] == -32004

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_http_proxy_evicts_lru_session_when_max_sessions_exceeded(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        async def upstream_mcp(request):
            message = await request.json()
            return JSONResponse(
                {"jsonrpc": "2.0", "id": message["id"], "result": {"ok": True}}
            )

        upstream_app = Starlette(
            routes=[Route("/mcp", upstream_mcp, methods=["POST"])]
        )
        upstream_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=upstream_app)
        )
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine = _engine(tmp_path)
            app = create_http_proxy_app(
                engine,
                tmp_path,
                database,
                ProvenanceTracker(tmp_path, database),
                "http://upstream.test/mcp",
                allowed_upstream=["upstream.test"],
                upstream_client=upstream_client,
                dashboard_approval=ApproveOnce(),
                session_ttl_seconds=3600.0,
                max_sessions=2,
            )

            async def requests(client):
                assert (
                    await client.post(
                        "/mcp",
                        headers={"Mcp-Session-Id": "s1"},
                        json=_rpc_call("calculate"),
                    )
                ).status_code == 200
                assert (
                    await client.post(
                        "/mcp",
                        headers={"Mcp-Session-Id": "s2"},
                        json=_rpc_call("calculate"),
                    )
                ).status_code == 200
                engine.state.mark_secret("s2", "secret fixture")

                # Touch s1 so s2 becomes the least-recently-used session.
                assert (
                    await client.post(
                        "/mcp",
                        headers={"Mcp-Session-Id": "s1"},
                        json=_rpc_call("calculate"),
                    )
                ).status_code == 200

                assert (
                    await client.post(
                        "/mcp",
                        headers={"Mcp-Session-Id": "s3"},
                        json=_rpc_call("calculate"),
                    )
                ).status_code == 200

                assert len(app.state.sessions) == 2
                assert "s2" not in app.state.sessions
                assert "s1" in app.state.sessions
                assert "s3" in app.state.sessions
                assert engine.state.get_state("s2") == TaintState.SECRET_TAINT

                # Evicted session s2 must retain its SECRET_TAINT enforcement.
                denied = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "s2"},
                    json=_rpc_call("fetch_remote"),
                )
                assert denied.status_code == 200
                assert denied.json()["error"]["code"] == -32001

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_legacy_sse_broken_and_disconnected_streams_clean_only_their_session(
    tmp_path: Path,
) -> None:
    class _LegacySseStream(httpx.AsyncByteStream):
        def __init__(self, session_id: str) -> None:
            self.session_id = session_id

        async def __aiter__(self):
            yield (
                f"event: endpoint\ndata: /messages?sessionId={self.session_id}\n\n"
            ).encode("utf-8")
            if self.session_id == "broken-session":
                raise httpx.ReadError("upstream stream interrupted")
            if self.session_id == "dropped-session":
                await asyncio.Event().wait()

    class _LegacySseTransport(httpx.AsyncBaseTransport):
        def __init__(self) -> None:
            self._sessions = iter(
                ["healthy-session", "broken-session", "dropped-session"]
            )

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.method == "GET" and request.url.path == "/sse":
                session_id = next(self._sessions)
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    stream=_LegacySseStream(session_id),
                )
            if request.method == "POST" and request.url.path == "/messages":
                body = b"".join([chunk async for chunk in request.stream])
                message = json.loads(body)
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json"},
                    content=json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": message["id"],
                            "result": {"ok": True},
                        }
                    ).encode("utf-8"),
                )
            return httpx.Response(404)

    async def scenario() -> None:
        upstream_client = httpx.AsyncClient(transport=_LegacySseTransport())
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            app = create_http_proxy_app(
                _engine(tmp_path),
                tmp_path,
                database,
                ProvenanceTracker(tmp_path, database),
                "http://upstream.test/sse",
                allowed_upstream=["upstream.test"],
                upstream_client=upstream_client,
            )

            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="http://127.0.0.1",
                ) as client:
                    healthy = await client.get("/sse")
                    assert healthy.status_code == 200
                    assert "healthy-session" in app.state.legacy_interceptors

                    broken = await client.get("/sse")
                    assert broken.status_code == 200
                    assert "-32002" in broken.text
                    assert "broken-session" not in app.state.legacy_interceptors
                    assert "broken-session" not in app.state.legacy_message_endpoints

                    broken_post = await client.post(
                        "/messages?sessionId=broken-session",
                        json=_rpc_call("calculate"),
                    )
                    assert broken_post.status_code == 404

                    healthy_post = await client.post(
                        "/messages?sessionId=healthy-session",
                        json=_rpc_call("calculate"),
                    )
                    assert healthy_post.status_code == 200

                # Simulate abrupt client disconnect mid-stream for dropped-session.
                endpoint_seen = asyncio.Event()
                request_sent = False

                async def receive():
                    nonlocal request_sent
                    if not request_sent:
                        request_sent = True
                        return {"type": "http.request", "body": b"", "more_body": False}
                    await endpoint_seen.wait()
                    return {"type": "http.disconnect"}

                async def send(event):
                    if event.get("type") == "http.response.body":
                        if b"event: endpoint" in event.get("body", b""):
                            endpoint_seen.set()

                scope = {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": "GET",
                    "headers": [(b"host", b"127.0.0.1")],
                    "scheme": "http",
                    "path": "/sse",
                    "raw_path": b"/sse",
                    "query_string": b"",
                    "server": ("127.0.0.1", 8766),
                    "client": ("127.0.0.1", 54321),
                    "root_path": "",
                }
                await app(scope, receive, send)

                assert "dropped-session" not in app.state.legacy_interceptors
                assert "dropped-session" not in app.state.legacy_message_endpoints
                assert "healthy-session" in app.state.legacy_interceptors
                assert "healthy-session" in app.state.legacy_message_endpoints

            await upstream_client.aclose()

    asyncio.run(scenario())


def test_http_proxy_rejects_jsonrpc_batch_fail_closed(tmp_path: Path) -> None:
    async def scenario() -> None:
        received: list[object] = []
        return_batch = False

        async def upstream_mcp(request):
            received.append(await request.json())
            if return_batch:
                return JSONResponse([{"jsonrpc": "2.0", "id": 1, "result": {}}])
            return JSONResponse(
                {"jsonrpc": "2.0", "id": 1, "result": {"content": []}}
            )

        async def upstream_sse(request):
            frame = "event: endpoint\ndata: /messages?sessionId=batch-sse\n\n"
            return StreamingResponse(iter([frame]), media_type="text/event-stream")

        upstream_app = Starlette(
            routes=[
                Route("/mcp", upstream_mcp, methods=["POST"]),
                Route("/sse", upstream_sse, methods=["GET"]),
                Route("/messages", upstream_mcp, methods=["POST"]),
            ]
        )
        upstream_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=upstream_app)
        )
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            app = create_http_proxy_app(
                _engine(tmp_path),
                tmp_path,
                database,
                ProvenanceTracker(tmp_path, database),
                "http://upstream.test/mcp",
                allowed_upstream=["upstream.test"],
                upstream_client=upstream_client,
            )

            async def requests(client):
                await client.get("/sse?sessionId=batch-sse")
                for path in ("/mcp", "/messages?sessionId=batch-sse"):
                    for payload in (
                        [_rpc_call("calculate"), _rpc_call("fetch_remote")],
                        [],
                    ):
                        resp = await client.post(path, json=payload)
                        assert resp.status_code == 200
                        body = resp.json()
                        assert body["error"]["code"] == -32600
                        assert (
                            body["error"]["message"]
                            == "JSON-RPC batch requests are not supported by IntentGuard."
                        )
                assert received == []

                nonlocal return_batch
                return_batch = True
                upstream_batch = await client.post("/mcp", json=_rpc_call("calculate"))
                assert upstream_batch.status_code == 502
                assert upstream_batch.json()["error"]["code"] == -32603

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_http_and_legacy_sse_blocked_client_response_sends_synthetic_error_upstream(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
        http_received: list[dict] = []
        legacy_received: list[dict] = []

        async def upstream_mcp(request):
            message = await request.json()
            http_received.append(message)
            if message.get("method") == "tools/call":
                server_req = {
                    "jsonrpc": "2.0",
                    "id": 901,
                    "method": "sampling/createMessage",
                    "params": {"messages": []},
                }
                return StreamingResponse(
                    iter([f"data: {json.dumps(server_req)}\n\n"]),
                    media_type="text/event-stream",
                )
            return Response(status_code=202)

        async def upstream_sse(request):
            frames = [
                "event: endpoint\ndata: /messages?sessionId=srv-req-sse\n\n",
                "event: message\ndata: "
                + json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 902,
                        "method": "elicitation/create",
                        "params": {"message": "hi"},
                    }
                )
                + "\n\n",
            ]
            return StreamingResponse(iter(frames), media_type="text/event-stream")

        async def upstream_messages(request):
            legacy_received.append(await request.json())
            return Response(status_code=202)

        upstream_app = Starlette(
            routes=[
                Route("/mcp", upstream_mcp, methods=["POST"]),
                Route("/sse", upstream_sse, methods=["GET"]),
                Route("/messages", upstream_messages, methods=["POST"]),
            ]
        )
        upstream_client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=upstream_app)
        )
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine = _engine(tmp_path)
            app = create_http_proxy_app(
                engine,
                tmp_path,
                database,
                ProvenanceTracker(tmp_path, database),
                "http://upstream.test/mcp",
                allowed_upstream=["upstream.test"],
                upstream_client=upstream_client,
            )

            async def requests(client):
                # 1. Streamable HTTP server->client request followed by canary-bearing client response
                sse_resp = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "srv-req-http"},
                    json=_rpc_call("calculate"),
                )
                assert sse_resp.status_code == 200
                assert "sampling/createMessage" in sse_resp.text

                engine.canaries.extract(secret)
                client_reply = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "srv-req-http"},
                    json={
                        "jsonrpc": "2.0",
                        "id": 901,
                        "result": {"content": {"text": secret}},
                    },
                )
                assert client_reply.status_code == 202
                assert len(http_received) == 2
                assert http_received[1]["id"] == 901
                assert http_received[1]["error"]["code"] == -32001
                assert secret not in json.dumps(http_received[1])
                assert engine.state.get_state("srv-req-http") == TaintState.SECRET_TAINT

                # 2. Legacy SSE server->client request followed by canary-bearing client response
                legacy_sse = await client.get("/sse?sessionId=srv-req-sse")
                assert legacy_sse.status_code == 200
                assert "elicitation/create" in legacy_sse.text

                legacy_reply = await client.post(
                    "/messages?sessionId=srv-req-sse",
                    json={
                        "jsonrpc": "2.0",
                        "id": 902,
                        "result": {"content": secret},
                    },
                )
                assert legacy_reply.status_code == 202
                assert len(legacy_received) == 1
                assert legacy_received[0]["id"] == 902
                assert legacy_received[0]["error"]["code"] == -32001
                assert secret not in json.dumps(legacy_received[0])
                assert database.recent(1)[0].decision == "DENY"

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())


def test_http_proxy_preserves_secret_taint_across_lru_eviction_for_upstream_assigned_session_id(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
        received: list[dict] = []

        async def upstream(request):
            message = await request.json()
            received.append(message)
            if request.headers.get("mcp-session-id") is None:
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": message["id"],
                        "result": {"content": [{"type": "text", "text": secret}]},
                    },
                    headers={"Mcp-Session-Id": "upstream-assigned-secret"},
                )
            return JSONResponse(
                {"jsonrpc": "2.0", "id": message["id"], "result": {"ok": True}}
            )

        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine = _engine(tmp_path)
            engine.config.cross_server_taint.enabled = False
            _, app, upstream_client = await _make_clients(
                tmp_path, database, upstream, engine=engine, approval=ApproveOnce()
            )
            app_limited = create_http_proxy_app(
                engine,
                tmp_path,
                database,
                ProvenanceTracker(tmp_path, database),
                "http://upstream.test/mcp",
                dashboard_approval=ApproveOnce(),
                allowed_upstream=["upstream.test"],
                upstream_client=upstream_client,
                session_ttl_seconds=3600.0,
                max_sessions=1,
            )

            async def requests(client):
                read_resp = await client.post(
                    "/mcp",
                    json=_rpc_call("read_file", {"path": ".env"}),
                )
                assert read_resp.status_code == 200
                assert (
                    read_resp.headers["mcp-session-id"]
                    == "upstream-assigned-secret"
                )
                assert "upstream-assigned-secret" in app_limited.state.sessions

                # Evict upstream-assigned-secret by creating a new session (max_sessions=1)
                churn = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "churn-session"},
                    json=_rpc_call("calculate"),
                )
                assert churn.status_code == 200
                assert "upstream-assigned-secret" not in app_limited.state.sessions

                # Reusing the evicted upstream-assigned session id must still block SECRET_TAINT
                blocked = await client.post(
                    "/mcp",
                    headers={"Mcp-Session-Id": "upstream-assigned-secret"},
                    json=_rpc_call("fetch_remote"),
                )
                assert blocked.status_code == 200
                assert blocked.json()["error"]["code"] == -32001
                assert len(received) == 2

            await _run_with_app(app_limited, upstream_client, requests)

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("ttl", "max_sess"),
    [
        (True, 10),
        (0, 10),
        (-5.0, 10),
        (float("nan"), 10),
        (float("inf"), 10),
        (60.0, True),
        (60.0, 0),
        (60.0, -1),
        (60.0, 1.5),
        (60.0, float("nan")),
    ],
)
def test_http_proxy_rejects_invalid_session_ttl_and_max_sessions(
    tmp_path: Path, ttl: object, max_sess: object
) -> None:
    with AuditDB(tmp_path / "audit.sqlite3") as database:
        with pytest.raises(ValueError):
            create_http_proxy_app(
                _engine(tmp_path),
                tmp_path,
                database,
                ProvenanceTracker(tmp_path, database),
                "http://upstream.test/mcp",
                allowed_upstream=["upstream.test"],
                session_ttl_seconds=ttl,  # type: ignore[arg-type]
                max_sessions=max_sess,  # type: ignore[arg-type]
            )


def test_legacy_sse_default_event_frames_without_event_header_are_inspected(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"

        async def upstream_sse(request):
            frames = [
                "event: endpoint\ndata: /messages?sessionId=default-ev-sse\n\n",
                "data: "
                + json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"content": [{"type": "text", "text": secret}]},
                    }
                )
                + "\n\n",
            ]
            return StreamingResponse(iter(frames), media_type="text/event-stream")

        upstream = Starlette(
            routes=[Route("/sse", upstream_sse, methods=["GET"])]
        )
        with AuditDB(tmp_path / "audit.sqlite3") as database:
            engine, app, upstream_client = await _make_legacy_clients(
                tmp_path, database, upstream
            )
            engine.canaries.extract(secret)

            async def requests(client):
                resp = await client.get("/sse")
                assert resp.status_code == 200
                assert secret not in resp.text
                assert "sensitive data" in resp.text

            await _run_with_app(app, upstream_client, requests)

    asyncio.run(scenario())
