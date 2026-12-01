"""Transport-neutral JSON-RPC validation and encoding helpers."""

from __future__ import annotations

import json


JSONRPC_BATCH_UNSUPPORTED_MESSAGE = (
    "JSON-RPC batch requests are not supported by IntentGuard."
)
DEFAULT_MAX_JSON_DEPTH = 128


def reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _verify_json_depth(value: object, max_depth: int) -> None:
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeds maximum allowed.")
            next_depth = depth + 1
            for child in current.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, next_depth))
        elif isinstance(current, list):
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeds maximum allowed.")
            next_depth = depth + 1
            for child in current:
                if isinstance(child, (dict, list)):
                    stack.append((child, next_depth))


def parse_json_strict(
    raw: bytes | str,
    *,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> object:
    """Parse JSON while rejecting NaN/Infinity, duplicate keys, and excessive depth."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError("max_depth must be a positive integer.")
    try:
        parsed = json.loads(
            raw,
            parse_constant=reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except RecursionError as error:
        raise ValueError("JSON nesting depth exceeds maximum allowed.") from error
    _verify_json_depth(parsed, max_depth)
    return parsed


def is_jsonrpc_batch(message: object) -> bool:
    return isinstance(message, list)


def is_jsonrpc_message(message: object) -> bool:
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


def encode_message(message: dict[str, object]) -> bytes:
    return (
        json.dumps(
            message,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")
