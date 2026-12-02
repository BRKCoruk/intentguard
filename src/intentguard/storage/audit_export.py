"""Structured JSON and RFC 4180 CSV audit export helpers."""

from __future__ import annotations

import csv
import errno
import io
import json
import os
import secrets
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Literal

from intentguard.storage.audit_db import AuditDB, AuditRecord, redact_sensitive_data

EXPORT_COLUMNS: tuple[str, ...] = (
    "id",
    "timestamp",
    "session_id",
    "server_name",
    "transport",
    "tool_name",
    "decision",
    "reason",
    "session_state_before",
    "session_state_after",
    "prev_hash",
    "event_hash",
)

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "|", "\t", "\r")


def sanitize_csv_cell(value: object) -> str:
    """Escape values that spreadsheets could interpret as formulas (CSV injection)."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    trimmed = text.lstrip()
    if text[0] in _CSV_FORMULA_PREFIXES or (
        trimmed and trimmed[0] in _CSV_FORMULA_PREFIXES
    ):
        return "'" + text
    return text


def record_to_export_dict(record: AuditRecord) -> dict[str, object]:
    """Convert an AuditRecord to a redacted dictionary for JSON/CSV export."""
    raw: dict[str, object] = {
        "id": record.id,
        "timestamp": record.timestamp,
        "session_id": record.session_id,
        "server_name": record.server_name,
        "transport": record.transport,
        "tool_name": record.tool_name,
        "decision": record.decision,
        "reason": record.reason,
        "session_state_before": record.session_state_before,
        "session_state_after": record.session_state_after,
        "prev_hash": record.prev_hash,
        "event_hash": record.event_hash,
    }
    redacted = redact_sensitive_data(raw)
    if not isinstance(redacted, dict):
        raise TypeError("Redacted audit record must be a dictionary.")
    return redacted


def export_records_json(records: Sequence[AuditRecord]) -> str:
    """Serialize audit records as a redacted JSON array."""
    payload = [record_to_export_dict(record) for record in records]
    return (
        json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    )


def export_records_csv(records: Sequence[AuditRecord]) -> str:
    """Serialize audit records as RFC 4180 CSV with formula-injection protection."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(
        buffer,
        dialect="excel",
        lineterminator="\r\n",
        quoting=csv.QUOTE_MINIMAL,
    )
    writer.writerow(EXPORT_COLUMNS)
    for record in records:
        row = record_to_export_dict(record)
        writer.writerow([sanitize_csv_cell(row[column]) for column in EXPORT_COLUMNS])
    return buffer.getvalue()


def export_audit(
    database: AuditDB,
    fmt: Literal["json", "csv"],
    *,
    limit: int | None = None,
    decision: str | None = None,
    server_name: str | None = None,
    since: str | datetime | None = None,
    until: str | datetime | None = None,
) -> str:
    """Query filtered audit decisions and format them as JSON or RFC 4180 CSV."""
    records = database.query_decisions(
        limit=limit,
        decision=decision,
        server_name=server_name,
        since=since,
        until=until,
    )
    if fmt == "json":
        return export_records_json(records)
    if fmt == "csv":
        return export_records_csv(records)
    raise ValueError(f"Unsupported export format: {fmt!r}")


def write_export_file(output_path: Path, content: str) -> None:
    """Atomically write exported audit content to a non-symlink file with 0600 mode."""
    if output_path.is_symlink():
        raise PermissionError(
            f"Refusing to write audit export through a symlink: {output_path}"
        )
    parent = output_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    temp_path = parent / f".{output_path.name}.{os.getpid()}.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(temp_path, flags, 0o600)
    except OSError as error:
        if error.errno in {errno.ELOOP, getattr(errno, "EMLINK", -1)}:
            raise PermissionError(
                f"Refusing to write audit export through a symlink: {output_path}"
            ) from error
        raise
    try:
        if sys.platform != "win32":
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            else:
                os.chmod(temp_path, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content.encode("utf-8"))
            handle.flush()
        if output_path.is_symlink():
            raise PermissionError(
                f"Refusing to write audit export through a symlink: {output_path}"
            )
        os.replace(temp_path, output_path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise
