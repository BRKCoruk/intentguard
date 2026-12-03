"""Stateless MCP JSON-RPC helper functions and shared proxy data structures."""

from __future__ import annotations

import base64
import contextvars
import json
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol
from urllib.parse import unquote, urlparse

from intentguard.engine.canonicalizer import extract_paths_from_arguments
from intentguard.engine.state import TaintState, TaintStateMachine

if TYPE_CHECKING:
    from intentguard.hitl.dashboard import ApprovalResult
    from intentguard.storage.audit_db import ToolPinRecord


STANDARD_ENVELOPE_KEYS = frozenset({"jsonrpc", "id", "method", "params"})
STANDARD_TOOL_PARAM_KEYS = frozenset({"name", "arguments"})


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


def annotations_from_schema_json(schema_json: str | None) -> dict[str, object] | None:
    """Extract tool annotations dictionary from serialized canonical tool schema JSON."""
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


def tool_schema_drift(pin: ToolPinRecord) -> dict[str, object]:
    """Build schema-drift metadata payload for a drifted tool pin record."""
    if pin.candidate_hash is None or pin.candidate_schema_json is None:
        raise ValueError("Drifted tool pins require a candidate schema.")
    return {
        "server_id": pin.server_id,
        "candidate_hash": pin.candidate_hash,
        "old_schema": json.loads(pin.pinned_schema_json),
        "new_schema": json.loads(pin.candidate_schema_json),
    }


def normalize_approval_decision(response: bool | str) -> str:
    """Normalize TTY/dashboard approval responses into canonical HITL tokens."""
    if response is True or response == "approve":
        return "ALLOW_ONCE"
    if response is False or response == "deny":
        return "DENY"
    if response in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"}:
        return response
    return "DENY"


def tool_outbound_canary_payload(
    message: dict[str, object],
    params: dict[str, object],
    arguments: dict[str, object],
) -> object:
    """Collect tool-call payload segments beyond standard JSON-RPC keys for canary scanning."""
    has_str_id = isinstance(message.get("id"), str)
    has_extra_top = any(k not in STANDARD_ENVELOPE_KEYS for k in message)
    has_extra_params = any(k not in STANDARD_TOOL_PARAM_KEYS for k in params)
    if not has_str_id and not has_extra_top and not has_extra_params:
        return arguments
    combined: dict[str, object] = {"arguments": arguments}
    if has_extra_params:
        for key, value in params.items():
            if key not in STANDARD_TOOL_PARAM_KEYS:
                combined[f"param:{key}"] = value
    if has_str_id:
        combined["id"] = message["id"]
    if has_extra_top:
        for key, value in message.items():
            if key not in STANDARD_ENVELOPE_KEYS:
                combined[f"top:{key}"] = value
    return combined


def envelope_canary_payload(
    message: dict[str, object],
    *,
    ignore_param_keys: set[str] | None = None,
) -> object | None:
    """Extract non-standard envelope or params segments for canary scanning."""
    raw_params = message.get("params")
    has_str_id = isinstance(message.get("id"), str)
    has_extra_top = any(k not in STANDARD_ENVELOPE_KEYS for k in message)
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
            if key not in STANDARD_ENVELOPE_KEYS:
                combined[f"top:{key}"] = value
    return combined or None


def extract_decoded_blob_strings(
    value: object, *, max_decoded_bytes: int = 2 * 1024 * 1024
) -> list[str]:
    """Decode bounded Base64 media/blob fields into text candidates for canary inspection."""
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
            if item_type in {"image", "audio"} and isinstance(current.get("data"), str):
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


def error_response(request_id: object, code: int, message: str) -> dict[str, object]:
    """Build a JSON-RPC 2.0 error object."""
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def operation_for_tool(tool_name: str, arguments: dict[str, object]) -> str:
    """Map an MCP tool name to a high-level IntentGuard policy operation."""
    del arguments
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


def paths_from_arguments(arguments: dict[str, object]) -> tuple[str, ...]:
    """Extract filesystem path arguments using canonicalizer rules."""
    return extract_paths_from_arguments(arguments)


def path_from_arguments(arguments: dict[str, object]) -> str | None:
    """Return the first extracted path argument, if present."""
    paths = paths_from_arguments(arguments)
    return paths[0] if paths else None


def is_read_only_tool(tool_name: str) -> bool:
    """Return True if the tool name matches read/list/search naming without mutation verbs."""
    normalized = tool_name.lower().replace("-", "_")
    if not normalized.startswith(("read_", "get_", "view_", "list_", "search_")):
        return False
    return not any(
        word in normalized.split("_")
        for word in {
            "write",
            "set",
            "update",
            "delete",
            "remove",
            "move",
            "create",
            "edit",
            "patch",
            "replace",
        }
    )


def is_file_read_tool(tool_name: str) -> bool:
    """Return True if the tool name looks like a filesystem read tool."""
    normalized = tool_name.lower().replace("-", "_")
    return normalized.startswith(
        ("read_", "get_file", "view_file", "open_file", "search_file")
    )


def file_uri_path(uri: str) -> str | None:
    """Extract a local filesystem path from a file:// URI."""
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


def write_content(arguments: dict[str, object]) -> str | bytes | None:
    """Extract written payload content from write/edit tool arguments."""
    for key in ("content", "text", "data", "contents"):
        value = arguments.get(key)
        if isinstance(value, (str, bytes)):
            return value
        if value is not None:
            return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return None


def collect_strings(value: object) -> list[str]:
    """Recursively collect all string values from nested JSON structures."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [
            text
            for key, item in value.items()
            for text in collect_strings(key) + collect_strings(item)
        ]
    if isinstance(value, (list, tuple)):
        return [
            text
            for item in value
            for text in collect_strings(item)
        ]
    return []
