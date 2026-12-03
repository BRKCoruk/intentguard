"""Asynchronous NDJSON JSON-RPC proxy for MCP stdio servers."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import shutil
import sys
import threading
from collections.abc import Awaitable, Callable, Sequence
from concurrent.futures import CancelledError as FutureCancelledError
from pathlib import Path
from typing import BinaryIO, TextIO

from intentguard.engine.policy_engine import PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.proxy.interceptor import (
    ApprovalPrompt,
    DashboardApprovalRequester,
    Interceptor,
)
from intentguard.proxy.jsonrpc import (
    JSONRPC_BATCH_UNSUPPORTED_MESSAGE,
    encode_message,
    is_jsonrpc_batch,
    is_jsonrpc_message,
    parse_json_strict,
)
from intentguard.sandbox import SandboxConfig, prepare_sandbox_command
from intentguard.storage.audit_db import (
    AuditDB,
    server_id_for_command,
    server_name_for_command,
)
from intentguard.telemetry import TelemetryRecorder

MAX_STDIO_LINE_BYTES = 16 * 1024 * 1024


def _parse_json(line: bytes) -> object:
    return parse_json_strict(line.decode("utf-8"))


async def _read_line_bounded(reader: asyncio.StreamReader) -> tuple[bytes, bool]:
    """Read one NDJSON line, draining oversized frames cleanly until the next newline."""
    try:
        return await reader.readuntil(b"\n"), False
    except asyncio.IncompleteReadError as error:
        return error.partial, False
    except asyncio.LimitOverrunError as error:
        consumed = error.consumed
        while True:
            try:
                discarded = await reader.readexactly(consumed)
            except asyncio.IncompleteReadError:
                return b"", True
            if discarded.endswith(b"\n"):
                return b"", True
            try:
                await reader.readuntil(b"\n")
                return b"", True
            except asyncio.IncompleteReadError:
                return b"", True
            except asyncio.LimitOverrunError as next_error:
                consumed = next_error.consumed


def _write_text(stream: BinaryIO | TextIO, data: bytes) -> None:
    if isinstance(stream, io.TextIOBase):
        stream.write(data.decode("utf-8", errors="replace"))
    else:
        stream.write(data)  # type: ignore[arg-type]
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
    sandbox_config: SandboxConfig | None = None,
    telemetry: TelemetryRecorder | None = None,
    dashboard_records_hitl: bool = False,
) -> int:
    if not command:
        raise ValueError("A target MCP server command is required.")

    active_sandbox = sandbox_config or SandboxConfig()
    client_input = stdin_stream or sys.stdin
    client_output = stdout_stream or sys.stdout
    diagnostics = stderr_stream or sys.stderr
    executable = shutil.which(command[0])
    if executable is None:
        _write_text(
            diagnostics,
            f"IntentGuard could not find target executable: {command[0]}\n".encode(),
        )
        if event_publisher is not None:
            await event_publisher(
                {"type": "session_closed", "session_id": scope, "transport": "stdio"}
            )
        return 1

    resolved_db_path = (
        Path(audit_db.database_path)
        if audit_db.database_path != ":memory:"
        else None
    )
    prepared = prepare_sandbox_command(
        [executable, *command[1:]],
        workspace,
        active_sandbox,
        engine=engine,
        policy_path=engine._active_policy_path,
        audit_db_path=resolved_db_path,
        audit_jsonl_path=audit_db.jsonl_sink_path,
    )
    try:
        if prepared.warning:
            _write_text(
                diagnostics,
                f"IntentGuard sandbox warning: {prepared.warning}\n".encode(),
            )

        effective_server_name = server_name or server_name_for_command(command)
        if active_sandbox.mode != "off":
            current_state = engine.state.get_state(scope).name
            audit_db.record_decision(
                scope,
                "sandbox",
                "SANDBOX_ACTIVE" if prepared.backend != "off" else "SANDBOX_FALLBACK",
                (
                    f"OS sandbox backend={prepared.backend} mode={active_sandbox.mode} "
                    f"no_network={active_sandbox.no_network}"
                ),
                current_state,
                server_name=effective_server_name,
                transport="stdio",
            )

        if event_publisher is not None:
            await event_publisher(
                {
                    "type": "session",
                    "session_id": scope,
                    "state": engine.state.get_state(scope).name,
                    "transport": "stdio",
                    "sandbox": prepared.backend,
                }
            )

        try:
            process = await asyncio.create_subprocess_exec(
                prepared.argv[0],
                *prepared.argv[1:],
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=None,
                env=prepared.env,
                cwd=prepared.cwd,
                limit=MAX_STDIO_LINE_BYTES,
            )
        except OSError as error:
            prepared.cleanup()
            _write_text(diagnostics, f"IntentGuard could not start target: {error}\n".encode())
            if event_publisher is not None:
                await event_publisher(
                    {"type": "session_closed", "session_id": scope, "transport": "stdio"}
                )
            return 1
    except BaseException:
        prepared.cleanup()
        raise

    if process.stdin is None or process.stdout is None:
        prepared.cleanup()
        raise RuntimeError("Target MCP server process failed to open stdio pipes.")
    stdin_pipe = process.stdin
    stdout_pipe = process.stdout
    interceptor = Interceptor(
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
        telemetry=telemetry,
        sandbox_backend=prepared.backend,
        dashboard_records_hitl=dashboard_records_hitl,
    )
    queue: asyncio.Queue[tuple[bytes, bool] | None] = asyncio.Queue(maxsize=256)
    loop = asyncio.get_running_loop()
    source = getattr(client_input, "buffer", client_input)

    def _read_bounded_stdin_line() -> tuple[bytes, bool] | None:
        chunk = source.readline(MAX_STDIO_LINE_BYTES + 1)
        if not chunk:
            return None
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        if len(chunk) > MAX_STDIO_LINE_BYTES and not chunk.endswith(b"\n"):
            while True:
                extra = source.readline(MAX_STDIO_LINE_BYTES)
                if not extra:
                    break
                if isinstance(extra, str):
                    extra = extra.encode("utf-8")
                if extra.endswith(b"\n"):
                    break
            return b"", True
        if len(chunk) > MAX_STDIO_LINE_BYTES:
            return b"", True
        return chunk, False

    def pump_input() -> None:
        while True:
            item = _read_bounded_stdin_line()
            try:
                fut = asyncio.run_coroutine_threadsafe(queue.put(item), loop)
                fut.result()
            except (RuntimeError, FutureCancelledError, asyncio.CancelledError):
                return
            if item is None:
                return

    threading.Thread(target=pump_input, name="intentguard-stdin", daemon=True).start()
    write_lock = asyncio.Lock()
    upstream_write_lock = asyncio.Lock()
    server_activity = asyncio.Event()
    server_busy = False

    async def write_upstream(payload: dict[str, object]) -> bool:
        encoded = encode_message(payload)
        async with upstream_write_lock:
            try:
                if stdin_pipe.is_closing():
                    return False
                stdin_pipe.write(encoded)
                await stdin_pipe.drain()
                return True
            except (BrokenPipeError, ConnectionResetError, RuntimeError, ValueError, OSError):
                return False

    async def emit(message: dict[str, object]) -> None:
        if not is_jsonrpc_message(message):
            _write_text(diagnostics, b"IntentGuard suppressed an invalid JSON-RPC message.\n")
            return
        try:
            encoded = encode_message(message)
        except (TypeError, ValueError) as error:
            _write_text(
                diagnostics,
                f"IntentGuard suppressed an unserializable JSON-RPC message: {error}\n".encode(),
            )
            return
        async with write_lock:
            _write_text(client_output, encoded)

    async def _wait_for_upstream_drain() -> None:
        deadline = loop.time() + 5.0
        while (
            (interceptor.pending or interceptor.pending_tool_lists or server_busy)
            and process.returncode is None
            and not server_task.done()
        ):
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            server_activity.clear()
            try:
                await asyncio.wait_for(server_activity.wait(), timeout=min(0.1, remaining))
            except TimeoutError:
                continue
        quiet_deadline = loop.time() + 1.0
        while process.returncode is None and not server_task.done():
            remaining = quiet_deadline - loop.time()
            if remaining <= 0:
                break
            server_activity.clear()
            try:
                await asyncio.wait_for(server_activity.wait(), timeout=min(0.1, remaining))
            except TimeoutError:
                if not server_busy and not interceptor.pending and not interceptor.pending_tool_lists:
                    break

    async def client_to_server() -> None:
        while True:
            item = await queue.get()
            if item is None:
                await _wait_for_upstream_drain()
                async with upstream_write_lock:
                    if not stdin_pipe.is_closing():
                        stdin_pipe.close()
                        with contextlib.suppress(
                            BrokenPipeError, ConnectionResetError, RuntimeError, OSError
                        ):
                            await stdin_pipe.wait_closed()
                return
            line, overrun = item
            if overrun:
                await emit(
                    Interceptor._error_response(
                        None, -32600, "Request payload exceeds the maximum stdio line limit."
                    )
                )
                continue
            if not line.strip():
                continue
            try:
                message = _parse_json(line)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                await emit(
                    Interceptor._error_response(
                        None, -32700, "Parse error: expected one JSON-RPC message per line."
                    )
                )
                continue
            if is_jsonrpc_batch(message):
                await emit(
                    Interceptor._error_response(
                        None, -32600, JSONRPC_BATCH_UNSUPPORTED_MESSAGE
                    )
                )
                continue
            if not is_jsonrpc_message(message):
                request_id = (
                    message.get("id")
                    if isinstance(message, dict)
                    and isinstance(message.get("id"), (str, int))
                    and not isinstance(message.get("id"), bool)
                    else None
                )
                await emit(
                    Interceptor._error_response(
                        request_id, -32600, "Invalid JSON-RPC 2.0 request."
                    )
                )
                continue
            if not isinstance(message, dict):
                continue
            forward, local_response = await interceptor.handle_client_message(message)
            synthetic_error = interceptor.pop_synthetic_upstream_error()
            if local_response is not None:
                await emit(local_response)
            outbound = forward if forward is not None else synthetic_error
            if outbound is not None and not await write_upstream(outbound):
                return

    async def server_to_client() -> None:
        nonlocal server_busy
        while True:
            line, overrun = await _read_line_bounded(stdout_pipe)
            if overrun:
                _write_text(
                    diagnostics,
                    b"IntentGuard suppressed an oversized JSON-RPC output exceeding the stdio buffer limit.\n",
                )
                continue
            if not line:
                server_activity.set()
                return
            if not line.strip():
                continue
            server_busy = True
            server_activity.set()
            try:
                try:
                    message = _parse_json(line)
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    _write_text(
                        diagnostics,
                        b"IntentGuard suppressed non-JSON-RPC output from the target server.\n",
                    )
                    continue
                if is_jsonrpc_batch(message):
                    _write_text(
                        diagnostics,
                        b"IntentGuard suppressed unsupported JSON-RPC batch output from the target server.\n",
                    )
                    continue
                if not is_jsonrpc_message(message):
                    _write_text(
                        diagnostics,
                        b"IntentGuard suppressed invalid JSON-RPC output from the target server.\n",
                    )
                    continue
                if not isinstance(message, dict):
                    continue
                handled = await interceptor.handle_server_message(message)
                synthetic_error = interceptor.pop_synthetic_upstream_error()
                if synthetic_error is not None:
                    if not await write_upstream(synthetic_error):
                        return
                    continue
                if handled is not None:
                    await emit(handled)
            finally:
                server_busy = False
                server_activity.set()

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
            try:
                await asyncio.wait_for(process.wait(), timeout=5.0)
            except TimeoutError:
                process.kill()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(process.wait(), timeout=2.0)
        prepared.cleanup()
        if event_publisher is not None:
            await event_publisher(
                {"type": "session_closed", "session_id": scope, "transport": "stdio"}
            )
