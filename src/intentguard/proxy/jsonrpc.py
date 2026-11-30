"""Transport-neutral JSON-RPC validation and encoding helpers."""

from __future__ import annotations

import json


JSONRPC_BATCH_UNSUPPORTED_MESSAGE = (
    "JSON-RPC batch requests are not supported by IntentGuard."
)


def reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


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
