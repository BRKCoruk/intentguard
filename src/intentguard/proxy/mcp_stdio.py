"""Asynchronous NDJSON JSON-RPC proxy for MCP stdio servers."""

from __future__ import annotations

import asyncio
import io
import json
import shutil
import sys
import threading
from collections.abc import Awaitable, Callable, Sequence
from typing import BinaryIO, TextIO

from intentguard.engine.policy_engine import PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.proxy.interceptor import (
    ApprovalPrompt,
    DashboardApprovalRequester,
    MCPInterceptor,
)
from intentguard.storage.audit_db import (
    AuditDB,
    server_id_for_command,
    server_name_for_command,
)


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _parse_json(line: bytes) -> object:
    return json.loads(line.decode("utf-8"), parse_constant=_reject_json_constant)


def _is_jsonrpc_message(message: object) -> bool:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return False
    method = message.get("method")
    if isinstance(method, str):
        return "result" not in message and "error" not in message
    if "id" not in message or ("result" in message) == ("error" in message):
        return False
    error = message.get("error")
    if "error" in message and (
        not isinstance(error, dict)
        or not isinstance(error.get("code"), int)
        or not isinstance(error.get("message"), str)
    ):
        return False
    return True


def _encode_message(message: dict[str, object]) -> bytes:
    return (json.dumps(message, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode(
        "utf-8"
    )


def _write_text(stream: BinaryIO | TextIO, data: bytes) -> None:
    if isinstance(stream, io.TextIOBase):
        stream.write(data.decode("utf-8", errors="replace"))
    else:
        stream.write(data)
    stream.flush()


async def run_stdio_proxy(
    command: Sequence[str],
    engine: PolicyEngine,
    workspace: str,
    audit_db: AuditDB,
    provenance: ProvenanceTracker,
    scope: str,
    prompt: ApprovalPrompt | None = None,
    event_publisher: Callable[[dict[str, object]], Awaitable[None]] | None = None,
    dashboard_approval: DashboardApprovalRequester | None = None,
    stdin_stream: BinaryIO | TextIO | None = None,
    stdout_stream: BinaryIO | TextIO | None = None,
    stderr_stream: BinaryIO | TextIO | None = None,
    server_name: str | None = None,
) -> int:
    if not command:
        raise ValueError("A target MCP server command is required.")

    if event_publisher is not None:
        await event_publisher(
            {
                "type": "session",
                "session_id": scope,
                "state": engine.state.get_state(scope).name,
            }
        )

    client_input = stdin_stream or sys.stdin
    client_output = stdout_stream or sys.stdout
    diagnostics = stderr_stream or sys.stderr
    executable = shutil.which(command[0])
    if executable is None:
        _write_text(
            diagnostics,
            f"IntentGuard could not find target executable: {command[0]}\n".encode("utf-8"),
        )
        if event_publisher is not None:
            await event_publisher({"type": "session_closed", "session_id": scope})
        return 1
    try:
        process = await asyncio.create_subprocess_exec(
            executable,
            *command[1:],
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=None,
        )
    except OSError as error:
        _write_text(diagnostics, f"IntentGuard could not start target: {error}\n".encode("utf-8"))
        if event_publisher is not None:
            await event_publisher({"type": "session_closed", "session_id": scope})
        return 1

    assert process.stdin is not None
    assert process.stdout is not None
    interceptor = MCPInterceptor(
        engine,
        workspace,
        audit_db,
        provenance,
        scope,
        prompt=prompt,
        event_publisher=event_publisher,
        dashboard_approval=dashboard_approval,
        server_id=server_id_for_command(command),
        server_name=server_name or server_name_for_command(command),
    )
    queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    loop = asyncio.get_running_loop()
    source = getattr(client_input, "buffer", client_input)

    def pump_input() -> None:
        while True:
            line = source.readline()
            if isinstance(line, str):
                line = line.encode("utf-8")
            try:
                loop.call_soon_threadsafe(queue.put_nowait, line or None)
            except RuntimeError:
                return
            if not line:
                return

    threading.Thread(target=pump_input, name="intentguard-stdin", daemon=True).start()
    write_lock = asyncio.Lock()

    async def emit(message: dict[str, object]) -> None:
        if not _is_jsonrpc_message(message):
            _write_text(diagnostics, b"IntentGuard suppressed an invalid JSON-RPC message.\n")
            return
        try:
            encoded = _encode_message(message)
        except (TypeError, ValueError) as error:
            _write_text(
                diagnostics,
                f"IntentGuard suppressed an unserializable JSON-RPC message: {error}\n".encode(
                    "utf-8"
                ),
            )
            return
        async with write_lock:
            _write_text(client_output, encoded)

    async def client_to_server() -> None:
        while True:
            line = await queue.get()
            if line is None:
                process.stdin.close()
                await process.stdin.wait_closed()
                return
            if not line.strip():
                continue
            try:
                message = _parse_json(line)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                await emit(
                    MCPInterceptor._error_response(
                        None, -32700, "Parse error: expected one JSON-RPC message per line."
                    )
                )
                continue
            if not _is_jsonrpc_message(message):
                request_id = (
                    message.get("id")
                    if isinstance(message, dict)
                    and isinstance(message.get("id"), (str, int))
                    and not isinstance(message.get("id"), bool)
                    else None
                )
                await emit(
                    MCPInterceptor._error_response(
                        request_id, -32600, "Invalid JSON-RPC 2.0 request."
                    )
                )
                continue
            assert isinstance(message, dict)
            forward, local_response = await interceptor.handle_client_message(message)
            if local_response is not None:
                await emit(local_response)
            if forward is not None:
                try:
                    process.stdin.write(_encode_message(forward))
                    await process.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    return

    async def server_to_client() -> None:
        while True:
            line = await process.stdout.readline()
            if not line:
                return
            try:
                message = _parse_json(line)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                _write_text(
                    diagnostics,
                    b"IntentGuard suppressed non-JSON-RPC output from the target server.\n",
                )
                continue
            if not _is_jsonrpc_message(message):
                _write_text(
                    diagnostics,
                    b"IntentGuard suppressed invalid JSON-RPC output from the target server.\n",
                )
                continue
            assert isinstance(message, dict)
            await emit(await interceptor.handle_server_message(message))

    client_task = asyncio.create_task(client_to_server())
    server_task = asyncio.create_task(server_to_client())
    try:
        done, _ = await asyncio.wait(
            {client_task, server_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if server_task in done:
            await server_task
            client_task.cancel()
            await asyncio.gather(client_task, return_exceptions=True)
        else:
            await client_task
            await server_task
        return await process.wait()
    finally:
        for task in (client_task, server_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(client_task, server_task, return_exceptions=True)
        if process.returncode is None:
            process.terminate()
            await process.wait()
        if event_publisher is not None:
            await event_publisher({"type": "session_closed", "session_id": scope})
