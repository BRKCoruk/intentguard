"""SQLite-backed security audit and file provenance records."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from intentguard.redaction import redact_sensitive_data
from intentguard.runtime_paths import (
    audit_hmac_key_path,
    canary_salt_path,
)

_CANARY_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def server_id_for_command(command: Sequence[str] | None = None) -> str:
    """Return a stable hash for an upstream command, or the test/default identity."""
    identity = ["intentguard-default-mcp-server"] if command is None else list(command)
    encoded = json.dumps(
        identity, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def server_name_for_command(command: Sequence[str] | None = None) -> str:
    """Derive a short display name from a wrapped command."""
    if not command:
        return "mcp-server"
    arguments = list(command)
    if any(argument in {"-c", "-e", "--eval"} for argument in arguments):
        target = arguments[0]
    else:
        target = next(
            (
                argument
                for argument in arguments[1:]
                if not argument.startswith("-") and argument not in {".", ".."}
            ),
            arguments[0],
        )
    normalized_target = target.replace("\\", "/")
    if normalized_target.startswith("@") and "/" in normalized_target:
        return normalized_target
    return normalized_target.rsplit("/", 1)[-1] or "mcp-server"


def canonical_tool_schema(tool: dict[str, object]) -> tuple[str, str]:
    """Return the SHA-256 digest and canonical JSON for the pinned tool fields."""
    if not isinstance(tool.get("name"), str) or not tool["name"]:
        raise ValueError("Tool definitions must include a non-empty name.")
    schema = {
        key: tool[key]
        for key in ("name", "description", "inputSchema", "annotations")
        if key in tool
    }
    schema_json = json.dumps(
        schema,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(schema_json.encode("utf-8")).hexdigest(), schema_json


def approval_request_digest(
    session_id: str,
    tool_name: str,
    arguments: Mapping[str, object],
    *,
    server_id: str | None = None,
    taint_state: str | None = None,
    reason: str | None = None,
    candidate_hash: str | None = None,
) -> str:
    """Return the canonical SHA-256 digest binding an approval to a specific tool call."""
    payload: dict[str, object] = {
        "session_id": session_id,
        "tool_name": tool_name,
        "arguments": dict(arguments),
    }
    if server_id is not None:
        payload["server_id"] = server_id
    if taint_state is not None:
        payload["taint_state"] = taint_state
    if reason is not None:
        payload["reason"] = reason
    if candidate_hash is not None:
        payload["candidate_hash"] = candidate_hash
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditRecord:
    id: int
    timestamp: str
    session_id: str
    tool_name: str
    decision: str
    reason: str
    session_state: str
    session_state_before: str
    session_state_after: str
    server_name: str | None = None
    prev_hash: str | None = None
    event_hash: str | None = None
    transport: str = "stdio"


@dataclass(frozen=True)
class ToolPinRecord:
    server_id: str
    tool_name: str
    pinned_hash: str
    pinned_schema_json: str
    status: str
    candidate_hash: str | None
    candidate_schema_json: str | None
    pinned_at: str
    updated_at: str


@dataclass(frozen=True)
class SharedTaintRecord:
    scope_key: str
    taint_level: str
    origin_server: str | None
    origin_tool: str | None
    origin_resource: str | None
    reason: str
    updated_at: str
    expires_at: str


@dataclass(frozen=True)
class ToolActivityRecord:
    server_name: str
    tool_name: str
    decision: str
    taint_after: str
    reason: str
    timestamp: str
    transport: str = "stdio"


@dataclass(frozen=True)
class ProvenanceRecord:
    id: int
    timestamp: str
    path: str
    sha256: str
    classification: str
    session_id: str


class AuditDB:
    def __init__(
        self,
        path: str | Path,
        *,
        canary_salt_path: str | Path | None = None,
        hmac_key_path: str | Path | None = None,
        jsonl_sink_path: str | Path | None = None,
        read_only: bool = False,
    ) -> None:
        database_path = str(path)
        self.database_path = database_path
        self.read_only = read_only
        self._explicit_canary_salt_path = (
            Path(canary_salt_path) if canary_salt_path is not None else None
        )
        self._explicit_hmac_key_path = (
            Path(hmac_key_path) if hmac_key_path is not None else None
        )
        self.jsonl_sink_path: Path | None = (
            Path(jsonl_sink_path) if jsonl_sink_path is not None else None
        )
        self._canary_salt: bytes | None = None
        self._audit_hmac_key: bytes | None = None
        if database_path != ":memory:":
            db_file = Path(database_path)
            if db_file.is_symlink():
                raise ValueError(f"Audit database path must not be a symlink: {database_path}")
            if db_file.parent.exists() and db_file.parent.is_symlink():
                raise ValueError(
                    f"Audit database directory must not be a symlink: {db_file.parent}"
                )
        if read_only:
            if database_path == ":memory:":
                raise ValueError("Cannot open an in-memory AuditDB in read-only mode.")
            db_file = Path(database_path)
            if not db_file.exists():
                raise FileNotFoundError(
                    f"Audit database does not exist: {database_path}"
                )
            uri = f"{db_file.resolve().as_uri()}?mode=ro"
            self._connection = sqlite3.connect(uri, uri=True)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA query_only = ON")
            self._connection.execute("PRAGMA busy_timeout = 5000")
            return
        if database_path != ":memory:":
            db_file = Path(database_path)
            parent_existed = db_file.parent.exists()
            db_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if sys.platform != "win32" and (not parent_existed or db_file.parent.name == ".intentguard"):
                with contextlib.suppress(OSError):
                    os.chmod(db_file.parent, 0o700)
        self._connection = sqlite3.connect(database_path)
        self._connection.row_factory = sqlite3.Row
        if database_path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute("PRAGMA synchronous = NORMAL")
            self._connection.execute("PRAGMA busy_timeout = 5000")
            if sys.platform != "win32":
                db_file = Path(database_path)
                for candidate in (
                    db_file,
                    Path(f"{database_path}-wal"),
                    Path(f"{database_path}-shm"),
                    Path(f"{database_path}-journal"),
                ):
                    if candidate.exists() and not candidate.is_symlink():
                        with contextlib.suppress(OSError):
                            os.chmod(candidate, 0o600)
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                session_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                session_state TEXT NOT NULL,
                session_state_before TEXT,
                session_state_after TEXT,
                server_name TEXT,
                transport TEXT NOT NULL DEFAULT 'stdio',
                prev_hash TEXT,
                event_hash TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp
                ON audit_logs(timestamp DESC);
            CREATE TABLE IF NOT EXISTS file_provenance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                classification TEXT NOT NULL,
                session_id TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_file_provenance_path_hash
                ON file_provenance(path, sha256, classification);
            CREATE TABLE IF NOT EXISTS approval_events (
                approval_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                taint_state TEXT NOT NULL,
                reason TEXT NOT NULL,
                timeout_sec INTEGER NOT NULL,
                decision TEXT NOT NULL,
                created_at TEXT NOT NULL,
                resolved_at TEXT,
                server_name TEXT,
                transport TEXT NOT NULL DEFAULT 'stdio',
                request_hash TEXT
            );
            CREATE TABLE IF NOT EXISTS tool_pins (
                server_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                pinned_hash TEXT NOT NULL,
                pinned_schema_json TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('PINNED', 'DRIFT_DETECTED')),
                candidate_hash TEXT,
                candidate_schema_json TEXT,
                pinned_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY(server_id, tool_name)
            );
            CREATE TABLE IF NOT EXISTS shared_taint (
                scope_key TEXT PRIMARY KEY DEFAULT 'default',
                taint_level TEXT NOT NULL
                    CHECK(taint_level IN ('CLEAN', 'UNTRUSTED_INPUT', 'SECRET_TAINT')),
                origin_server TEXT,
                origin_tool TEXT,
                origin_resource TEXT,
                reason TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS shared_canaries (
                token_hash TEXT NOT NULL,
                scope_key TEXT NOT NULL DEFAULT 'default',
                origin_server TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                PRIMARY KEY (scope_key, token_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_shared_canaries_expires
                ON shared_canaries(scope_key, expires_at);
            CREATE TABLE IF NOT EXISTS tool_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                taint_after TEXT NOT NULL
                    CHECK(taint_after IN ('CLEAN', 'UNTRUSTED_INPUT', 'SECRET_TAINT')),
                reason TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                transport TEXT NOT NULL DEFAULT 'stdio'
            );
            CREATE INDEX IF NOT EXISTS idx_tool_activity_timestamp
                ON tool_activity(timestamp DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_tool_activity_decision_server
                ON tool_activity(decision, server_name, id DESC);
            CREATE TABLE IF NOT EXISTS audit_chain_state (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                last_event_id INTEGER NOT NULL,
                last_event_hash TEXT NOT NULL,
                chain_mode TEXT NOT NULL DEFAULT 'sha256'
            );
            CREATE TABLE IF NOT EXISTS session_resets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                reason TEXT NOT NULL,
                reset_at TEXT NOT NULL,
                audit_log_id INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_session_resets_session
                ON session_resets(session_id, id DESC);
            """
        )
        audit_columns = {
            row["name"] for row in self._connection.execute("PRAGMA table_info(audit_logs)")
        }
        for column in (
            "session_state_before",
            "session_state_after",
            "server_name",
            "transport",
            "prev_hash",
            "event_hash",
        ):
            if column not in audit_columns:
                definition = (
                    "TEXT NOT NULL DEFAULT 'stdio'"
                    if column == "transport"
                    else "TEXT"
                )
                self._connection.execute(
                    f"ALTER TABLE audit_logs ADD COLUMN {column} {definition}"
                )
        approval_columns = {
            row["name"]
            for row in self._connection.execute("PRAGMA table_info(approval_events)")
        }
        if "server_name" not in approval_columns:
            self._connection.execute(
                "ALTER TABLE approval_events ADD COLUMN server_name TEXT"
            )
        if "transport" not in approval_columns:
            self._connection.execute(
                "ALTER TABLE approval_events ADD COLUMN "
                "transport TEXT NOT NULL DEFAULT 'stdio'"
            )
        if "request_hash" not in approval_columns:
            self._connection.execute(
                "ALTER TABLE approval_events ADD COLUMN request_hash TEXT"
            )
        activity_columns = {
            row["name"] for row in self._connection.execute("PRAGMA table_info(tool_activity)")
        }
        if "transport" not in activity_columns:
            self._connection.execute(
                "ALTER TABLE tool_activity ADD COLUMN "
                "transport TEXT NOT NULL DEFAULT 'stdio'"
            )
        chain_columns = {
            row["name"]
            for row in self._connection.execute("PRAGMA table_info(audit_chain_state)")
        }
        if "chain_mode" not in chain_columns:
            self._connection.execute(
                "ALTER TABLE audit_chain_state ADD COLUMN "
                "chain_mode TEXT NOT NULL DEFAULT 'sha256'"
            )
        self._connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_audit_logs_decision_server
                ON audit_logs(decision, server_name, id DESC)
            """
        )
        self._connection.commit()

    @staticmethod
    def _utc_timestamp(value: datetime | None = None) -> datetime:
        timestamp = value or datetime.now(UTC)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        return timestamp.astimezone(UTC)

    @staticmethod
    def _shared_taint_from_row(row: sqlite3.Row) -> SharedTaintRecord:
        return SharedTaintRecord(**dict(row))

    def get_active_shared_taint(
        self,
        now: datetime | None = None,
        scope_key: str = "default",
    ) -> SharedTaintRecord | None:
        timestamp = self._utc_timestamp(now).isoformat()
        row = self._connection.execute(
            """
            SELECT scope_key, taint_level, origin_server, origin_tool,
                   origin_resource, reason, updated_at, expires_at
            FROM shared_taint
            WHERE scope_key = ? AND expires_at > ?
            """,
            (scope_key, timestamp),
        ).fetchone()
        return self._shared_taint_from_row(row) if row is not None else None

    def upsert_shared_taint(
        self,
        taint_level: str,
        origin_server: str,
        origin_tool: str,
        origin_resource: str | None,
        reason: str,
        ttl_seconds: int = 1800,
        scope_key: str = "default",
        now: datetime | None = None,
    ) -> SharedTaintRecord:
        levels = {"CLEAN": 0, "UNTRUSTED_INPUT": 1, "SECRET_TAINT": 2}
        if taint_level not in levels:
            raise ValueError(f"Unknown shared taint level: {taint_level}")
        if ttl_seconds < 1:
            raise ValueError("Shared taint TTL must be positive.")
        safe_resource = (
            str(redact_sensitive_data(origin_resource))
            if origin_resource is not None
            else None
        )
        safe_origin_server = str(redact_sensitive_data(origin_server))
        safe_origin_tool = str(redact_sensitive_data(origin_tool))
        safe_reason = str(redact_sensitive_data(reason))
        current_time = self._utc_timestamp(now)
        updated_at = current_time.isoformat()
        expires_at = (current_time + timedelta(seconds=ttl_seconds)).isoformat()
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            current = self.get_active_shared_taint(current_time, scope_key)
            if current is not None and levels[taint_level] < levels[current.taint_level]:
                self._connection.commit()
                return current
            self._connection.execute(
                """
                INSERT INTO shared_taint
                    (scope_key, taint_level, origin_server, origin_tool,
                     origin_resource, reason, updated_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope_key) DO UPDATE SET
                    taint_level = excluded.taint_level,
                    origin_server = excluded.origin_server,
                    origin_tool = excluded.origin_tool,
                    origin_resource = excluded.origin_resource,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at
                """,
                (
                    scope_key,
                    taint_level,
                    safe_origin_server,
                    safe_origin_tool,
                    safe_resource,
                    safe_reason,
                    updated_at,
                    expires_at,
                ),
            )
            self._connection.commit()
        except Exception:
            self._connection.rollback()
            raise
        record = self.get_active_shared_taint(current_time, scope_key)
        if record is None:
            raise RuntimeError("Shared taint was not available after upsert.")
        return record

    def clear_shared_taint(
        self,
        scope_key: str = "default",
        now: datetime | None = None,
    ) -> bool:
        current_time = self._utc_timestamp(now)
        updated_at = current_time.isoformat()
        expires_at = (current_time + timedelta(seconds=1800)).isoformat()
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            active = self.get_active_shared_taint(current_time, scope_key)
            if active is not None and active.taint_level == "SECRET_TAINT":
                self._connection.rollback()
                return False
            self._connection.execute(
                """
                INSERT INTO shared_taint
                    (scope_key, taint_level, origin_server, origin_tool,
                     origin_resource, reason, updated_at, expires_at)
                VALUES (?, 'CLEAN', NULL, NULL, NULL, ?, ?, ?)
                ON CONFLICT(scope_key) DO UPDATE SET
                    taint_level = 'CLEAN',
                    origin_server = NULL,
                    origin_tool = NULL,
                    origin_resource = NULL,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at
                """,
                (
                    scope_key,
                    "Shared taint cleared after approved declassification.",
                    updated_at,
                    expires_at,
                ),
            )
            self._connection.commit()
            return True
        except Exception:
            self._connection.rollback()
            raise

    def latest_session_reset_id(self, session_id: str) -> int:
        """Return the highest reset ID affecting the given session (including workspace-wide resets)."""
        row = self._connection.execute(
            """
            SELECT COALESCE(MAX(id), 0)
            FROM session_resets
            WHERE session_id = ? OR session_id = '*'
            """,
            (session_id,),
        ).fetchone()
        return int(row[0]) if row is not None else 0

    def reset_taint_session(
        self,
        *,
        session_id: str | None = None,
        reset_all: bool = False,
        reason: str = "Human-initiated taint session reset.",
        actor: str = "cli",
        scope_key: str = "default",
        now: datetime | None = None,
    ) -> dict[str, object]:
        """Clear persisted taint and canaries for a human-only reset with hash-chained audit."""
        if session_id is not None and reset_all:
            raise ValueError("Provide either session_id or reset_all=True, not both.")
        if session_id is None and not reset_all:
            reset_all = True
        if session_id is not None:
            normalized_session = session_id.strip()
            if not normalized_session or normalized_session == "*":
                raise ValueError("session_id must be a non-empty identifier other than '*'.")
            target_session = normalized_session
        else:
            target_session = "*"

        levels = {"CLEAN": 0, "UNTRUSTED_INPUT": 1, "SECRET_TAINT": 2}
        current_time = self._utc_timestamp(now)
        updated_at = current_time.isoformat()
        expires_at = (current_time + timedelta(seconds=1800)).isoformat()
        safe_reason = str(redact_sensitive_data(reason.strip() or "Human-initiated taint session reset."))
        server_label = f"intentguard-{actor}"

        self._connection.execute("BEGIN IMMEDIATE")
        try:
            if reset_all:
                rows = self._connection.execute(
                    """
                    SELECT taint_level
                    FROM shared_taint
                    WHERE expires_at > ?
                    """,
                    (updated_at,),
                ).fetchall()
                previous_taint = max(
                    (str(row["taint_level"]) for row in rows if str(row["taint_level"]) in levels),
                    key=levels.__getitem__,
                    default="CLEAN",
                )
                self._connection.execute(
                    "DELETE FROM shared_taint WHERE scope_key != ?",
                    (scope_key,),
                )
            else:
                active = self.get_active_shared_taint(current_time, scope_key)
                target_active = (
                    self.get_active_shared_taint(current_time, target_session)
                    if target_session != scope_key
                    else None
                )
                candidates = [
                    item.taint_level
                    for item in (active, target_active)
                    if item is not None and item.taint_level in levels
                ]
                previous_taint = max(candidates, key=levels.__getitem__, default="CLEAN")
                if target_session != scope_key:
                    self._connection.execute(
                        "DELETE FROM shared_taint WHERE scope_key = ?",
                        (target_session,),
                    )

            self._connection.execute(
                """
                INSERT INTO shared_taint
                    (scope_key, taint_level, origin_server, origin_tool,
                     origin_resource, reason, updated_at, expires_at)
                VALUES (?, 'CLEAN', NULL, NULL, NULL, ?, ?, ?)
                ON CONFLICT(scope_key) DO UPDATE SET
                    taint_level = 'CLEAN',
                    origin_server = NULL,
                    origin_tool = NULL,
                    origin_resource = NULL,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at
                """,
                (scope_key, safe_reason, updated_at, expires_at),
            )

            if reset_all:
                canary_cursor = self._connection.execute("DELETE FROM shared_canaries")
            else:
                canary_cursor = self._connection.execute(
                    "DELETE FROM shared_canaries WHERE scope_key IN (?, ?)",
                    (scope_key, target_session),
                )
            cleared_canaries = int(canary_cursor.rowcount or 0)

            full_reason = (
                f"Session taint reset by {actor} "
                f"(scope={'ALL' if reset_all else target_session}, "
                f"previous={previous_taint}, cleared_canaries={cleared_canaries}): {safe_reason}"
            )
            row_id, committed_ts, prev_hash, event_hash = self._insert_audit_log(
                target_session,
                "session_reset",
                "SESSION_RESET",
                full_reason,
                "CLEAN",
                previous_taint,
                "CLEAN",
                server_name=server_label,
                timestamp=updated_at,
                transport="stdio",
            )
            reset_cursor = self._connection.execute(
                """
                INSERT INTO session_resets
                    (session_id, actor, reason, reset_at, audit_log_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                (target_session, actor, safe_reason, committed_ts, row_id),
            )
            reset_id = int(reset_cursor.lastrowid or 0)
            self._connection.execute(
                """
                INSERT INTO tool_activity
                    (server_name, tool_name, decision, taint_after, reason, timestamp, transport)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    server_label,
                    "session_reset",
                    "SESSION_RESET",
                    "CLEAN",
                    str(redact_sensitive_data(full_reason)),
                    committed_ts,
                    "stdio",
                ),
            )
            self._connection.commit()
        except Exception:
            if self._connection.in_transaction:
                self._connection.rollback()
            raise

        self._append_jsonl_sink(
            AuditRecord(
                id=row_id,
                timestamp=committed_ts,
                session_id=target_session,
                tool_name="session_reset",
                decision="SESSION_RESET",
                reason=str(redact_sensitive_data(full_reason)),
                session_state="CLEAN",
                session_state_before=previous_taint,
                session_state_after="CLEAN",
                server_name=server_label,
                prev_hash=prev_hash,
                event_hash=event_hash,
                transport="stdio",
            )
        )
        return {
            "audit_id": row_id,
            "reset_id": reset_id,
            "session_id": target_session,
            "reset_all": reset_all,
            "previous_taint": previous_taint,
            "new_taint": "CLEAN",
            "cleared_canaries": cleared_canaries,
            "timestamp": committed_ts,
            "event_hash": event_hash,
        }

    @staticmethod
    def _read_key_file(key_file: Path, label: str) -> bytes:
        if key_file.is_symlink():
            raise PermissionError(f"Refusing to use symlinked {label} file.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(key_file, flags)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            raw_hex = handle.read(256).strip()
        try:
            key = bytes.fromhex(raw_hex)
        except ValueError as error:
            raise ValueError(f"{label.capitalize()} file is corrupted.") from error
        if len(key) < 32:
            raise ValueError(f"{label.capitalize()} must be at least 32 bytes.")
        return key

    @classmethod
    def _get_or_create_key_file(cls, key_file: Path, label: str) -> bytes:
        try:
            return cls._read_key_file(key_file, label)
        except FileNotFoundError:
            pass

        key_directory = key_file.parent
        key_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if sys.platform != "win32":
            os.chmod(key_directory, 0o700)

        raw_key = secrets.token_bytes(32)
        temp_path = (
            key_directory / f".{key_file.name}.{os.getpid()}.{secrets.token_hex(8)}"
        )
        create_flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(temp_path, create_flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(raw_key.hex())
            if sys.platform != "win32":
                os.chmod(temp_path, 0o600)
            try:
                os.link(temp_path, key_file)
                return raw_key
            except FileExistsError:
                return cls._read_key_file(key_file, label)
            except OSError:
                pass
        finally:
            temp_path.unlink(missing_ok=True)

        try:
            direct_fd = os.open(key_file, create_flags, 0o600)
        except FileExistsError:
            return cls._read_key_file(key_file, label)
        try:
            with os.fdopen(direct_fd, "w", encoding="utf-8") as handle:
                handle.write(raw_key.hex())
            if sys.platform != "win32":
                os.chmod(key_file, 0o600)
        except BaseException:
            key_file.unlink(missing_ok=True)
            raise
        return raw_key

    def get_canary_salt(self) -> bytes:
        """Return the local 32-byte canary HMAC salt, creating it outside the workspace if needed."""
        if self._canary_salt is not None:
            return self._canary_salt
        if self.database_path == ":memory:" and self._explicit_canary_salt_path is None:
            self._canary_salt = secrets.token_bytes(32)
            return self._canary_salt
        salt_file = self._explicit_canary_salt_path or canary_salt_path(
            database_path=self.database_path
        )
        self._canary_salt = self._get_or_create_key_file(salt_file, "canary salt")
        return self._canary_salt

    def get_audit_hmac_key(self, *, create: bool = True) -> bytes | None:
        """Return the local 32-byte audit HMAC key when file-backed, or None for :memory:."""
        if self._audit_hmac_key is not None:
            return self._audit_hmac_key
        if self.database_path == ":memory:" and self._explicit_hmac_key_path is None:
            return None
        key_file = self._explicit_hmac_key_path or audit_hmac_key_path(
            database_path=self.database_path
        )
        if not create:
            try:
                self._audit_hmac_key = self._read_key_file(key_file, "audit HMAC key")
                return self._audit_hmac_key
            except FileNotFoundError:
                return None
        self._audit_hmac_key = self._get_or_create_key_file(key_file, "audit HMAC key")
        return self._audit_hmac_key

    def upsert_shared_canaries(
        self,
        token_hashes: Iterable[str],
        origin_server: str | None = None,
        ttl_seconds: int = 1800,
        scope_key: str = "default",
        now: datetime | None = None,
    ) -> int:
        """Persist one-way salted SHA-256 canary digests with TTL; never accepts raw secrets."""
        if ttl_seconds < 1:
            raise ValueError("Shared canary TTL must be positive.")
        unique_hashes: list[str] = []
        seen: set[str] = set()
        for item in token_hashes:
            if not isinstance(item, str):
                raise ValueError("Shared canary entries must be 64-character hex SHA-256 digests.")
            normalized = item.strip().lower()
            if not _CANARY_HASH_RE.fullmatch(normalized):
                raise ValueError(
                    "Shared canary entries must be 64-character hex SHA-256 digests."
                )
            if normalized not in seen:
                seen.add(normalized)
                unique_hashes.append(normalized)
        if not unique_hashes:
            return 0

        safe_origin_server = (
            str(redact_sensitive_data(origin_server))
            if origin_server is not None
            else None
        )
        current_time = self._utc_timestamp(now)
        created_at = current_time.isoformat()
        expires_at = (current_time + timedelta(seconds=ttl_seconds)).isoformat()
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            self._connection.execute(
                "DELETE FROM shared_canaries WHERE scope_key = ? AND expires_at <= ?",
                (scope_key, created_at),
            )
            self._connection.executemany(
                """
                INSERT INTO shared_canaries
                    (token_hash, scope_key, origin_server, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scope_key, token_hash) DO UPDATE SET
                    origin_server = excluded.origin_server,
                    expires_at = CASE
                        WHEN excluded.expires_at > shared_canaries.expires_at
                        THEN excluded.expires_at
                        ELSE shared_canaries.expires_at
                    END
                """,
                [
                    (token_hash, scope_key, safe_origin_server, created_at, expires_at)
                    for token_hash in unique_hashes
                ],
            )
            self._connection.commit()
        except Exception:
            self._connection.rollback()
            raise
        return len(unique_hashes)

    def get_active_shared_canary_hashes(
        self,
        now: datetime | None = None,
        scope_key: str = "default",
    ) -> frozenset[str]:
        """Return active salted canary digests for the given scope."""
        timestamp = self._utc_timestamp(now).isoformat()
        rows = self._connection.execute(
            """
            SELECT token_hash
            FROM shared_canaries
            WHERE scope_key = ? AND expires_at > ?
            """,
            (scope_key, timestamp),
        ).fetchall()
        return frozenset(str(row["token_hash"]) for row in rows)

    def prune_expired_shared_canaries(
        self,
        now: datetime | None = None,
        scope_key: str | None = None,
    ) -> int:
        """Delete expired shared canary entries and return the number removed."""
        timestamp = self._utc_timestamp(now).isoformat()
        if scope_key is not None:
            cursor = self._connection.execute(
                "DELETE FROM shared_canaries WHERE scope_key = ? AND expires_at <= ?",
                (scope_key, timestamp),
            )
        else:
            cursor = self._connection.execute(
                "DELETE FROM shared_canaries WHERE expires_at <= ?",
                (timestamp,),
            )
        self._connection.commit()
        return int(cursor.rowcount)

    def record_tool_activity(
        self,
        server_name: str,
        tool_name: str,
        decision: str,
        taint_after: str,
        reason: str,
        timestamp: datetime | None = None,
        transport: str = "stdio",
    ) -> None:
        if taint_after not in {"CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"}:
            raise ValueError(f"Unknown activity taint level: {taint_after}")
        if transport not in {"stdio", "http", "sse"}:
            raise ValueError(f"Unknown MCP transport: {transport}")
        self._connection.execute(
            """
            INSERT INTO tool_activity
                (server_name, tool_name, decision, taint_after, reason, timestamp, transport)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(redact_sensitive_data(server_name)),
                tool_name,
                decision,
                taint_after,
                str(redact_sensitive_data(reason)),
                self._utc_timestamp(timestamp).isoformat(),
                transport,
            ),
        )
        self._connection.commit()

    def get_recent_activity(
        self,
        limit: int = 10,
        *,
        decision: str | None = None,
        server_name: str | None = None,
    ) -> list[ToolActivityRecord]:
        if limit < 1:
            raise ValueError("limit must be a positive integer.")
        filters: list[str] = []
        values: list[object] = []
        if decision is not None:
            filters.append("decision = ?")
            values.append(decision)
        if server_name is not None:
            filters.append("server_name = ?")
            values.append(server_name)
        where = f"WHERE {' AND '.join(filters)}" if filters else ""
        values.append(limit)
        rows = self._connection.execute(
            f"""
            SELECT server_name, tool_name, decision, taint_after, reason, timestamp,
                   transport
            FROM (
                SELECT id, server_name, tool_name, decision, taint_after, reason,
                       timestamp, transport
                FROM tool_activity
                {where}
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
            )
            ORDER BY timestamp ASC, id ASC
            """,  # noqa: S608
            values,
        ).fetchall()
        return [ToolActivityRecord(**dict(row)) for row in rows]

    def get_tool_pin(self, server_id: str, tool_name: str) -> ToolPinRecord | None:
        row = self._connection.execute(
            """
            SELECT server_id, tool_name, pinned_hash, pinned_schema_json, status,
                   candidate_hash, candidate_schema_json, pinned_at, updated_at
            FROM tool_pins WHERE server_id = ? AND tool_name = ?
            """,
            (server_id, tool_name),
        ).fetchone()
        return ToolPinRecord(**dict(row)) if row is not None else None

    def observe_tool_schema(
        self, server_id: str, tool_name: str, tool_hash: str, schema_json: str
    ) -> tuple[ToolPinRecord, bool]:
        """Pin the first schema and report whether this observation introduced drift."""
        now = datetime.now(UTC).isoformat()
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            row = self._connection.execute(
                """
                SELECT server_id, tool_name, pinned_hash, pinned_schema_json, status,
                       candidate_hash, candidate_schema_json, pinned_at, updated_at
                FROM tool_pins WHERE server_id = ? AND tool_name = ?
                """,
                (server_id, tool_name),
            ).fetchone()
            if row is None:
                self._connection.execute(
                    """
                    INSERT INTO tool_pins
                        (server_id, tool_name, pinned_hash, pinned_schema_json, status,
                         candidate_hash, candidate_schema_json, pinned_at, updated_at)
                    VALUES (?, ?, ?, ?, 'PINNED', NULL, NULL, ?, ?)
                    """,
                    (server_id, tool_name, tool_hash, schema_json, now, now),
                )
                drift_started = False
            elif tool_hash == row["pinned_hash"]:
                self._connection.execute(
                    """
                    UPDATE tool_pins
                    SET status = 'PINNED', candidate_hash = NULL,
                        candidate_schema_json = NULL, updated_at = ?
                    WHERE server_id = ? AND tool_name = ?
                    """,
                    (now, server_id, tool_name),
                )
                drift_started = False
            else:
                drift_started = (
                    row["status"] != "DRIFT_DETECTED"
                    or row["candidate_hash"] != tool_hash
                )
                self._connection.execute(
                    """
                    UPDATE tool_pins
                    SET status = 'DRIFT_DETECTED', candidate_hash = ?,
                        candidate_schema_json = ?, updated_at = ?
                    WHERE server_id = ? AND tool_name = ?
                    """,
                    (tool_hash, schema_json, now, server_id, tool_name),
                )
            self._connection.commit()
        except Exception:
            if self._connection.in_transaction:
                self._connection.rollback()
            raise
        pin = self.get_tool_pin(server_id, tool_name)
        if pin is None:
            raise RuntimeError("Tool schema pin disappeared after observation.")
        return pin, drift_started

    @classmethod
    def _parse_iso_timestamp(cls, value: str | datetime, field_name: str) -> datetime:
        if isinstance(value, datetime):
            return cls._utc_timestamp(value)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} must be a valid ISO-8601 timestamp.")
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as error:
            raise ValueError(
                f"{field_name} must be a valid ISO-8601 timestamp: {value!r}"
            ) from error
        return cls._utc_timestamp(parsed)

    def _append_jsonl_sink(self, record: AuditRecord) -> None:
        if self.jsonl_sink_path is None:
            return
        sink_path = self.jsonl_sink_path
        if sink_path.is_symlink():
            raise PermissionError(
                f"Refusing to write audit JSONL sink through a symlink: {sink_path}"
            )
        payload = redact_sensitive_data(
            {
                "timestamp": record.timestamp,
                "session_id": record.session_id,
                "server_name": record.server_name,
                "transport": record.transport,
                "tool_name": record.tool_name,
                "decision": record.decision,
                "reason": record.reason,
                "session_state_before": record.session_state_before,
                "session_state_after": record.session_state_after,
                "event_hash": record.event_hash,
            }
        )
        encoded = (
            json.dumps(
                payload,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            )
            + "\n"
        ).encode("utf-8")
        sink_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(sink_path, flags, 0o600)
        except OSError as error:
            if error.errno in {errno.ELOOP, getattr(errno, "EMLINK", -1)}:
                raise PermissionError(
                    f"Refusing to write audit JSONL sink through a symlink: {sink_path}"
                ) from error
            raise
        try:
            file_stat = os.fstat(descriptor)
            if not stat.S_ISREG(file_stat.st_mode):
                raise PermissionError(
                    f"Audit JSONL sink target must be a regular file: {sink_path}"
                )
            if sys.platform != "win32":
                if hasattr(os, "fchmod"):
                    os.fchmod(descriptor, 0o600)
                else:
                    os.chmod(sink_path, 0o600)
        except BaseException:
            os.close(descriptor)
            raise
        with os.fdopen(descriptor, "ab") as handle:
            handle.write(encoded)
            handle.flush()

    def record_decision(
        self,
        session_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        session_state: str,
        session_state_before: str | None = None,
        session_state_after: str | None = None,
        server_name: str | None = None,
        transport: str = "stdio",
        *,
        timestamp: datetime | None = None,
    ) -> AuditRecord:
        if transport not in {"stdio", "http", "sse"}:
            raise ValueError(f"Unknown MCP transport: {transport}")
        safe_reason = str(redact_sensitive_data(reason))
        safe_server_name = (
            str(redact_sensitive_data(server_name))
            if server_name is not None
            else None
        )
        state_before = session_state_before or session_state
        state_after = session_state_after or session_state
        event_timestamp = (
            self._utc_timestamp(timestamp).isoformat()
            if timestamp is not None
            else None
        )
        row_id, committed_timestamp, prev_hash, event_hash = self._insert_audit_log(
            session_id,
            tool_name,
            decision,
            safe_reason,
            state_after,
            state_before,
            state_after,
            server_name=safe_server_name,
            timestamp=event_timestamp,
            transport=transport,
        )
        record = AuditRecord(
            id=row_id,
            timestamp=committed_timestamp,
            session_id=session_id,
            tool_name=tool_name,
            decision=decision,
            reason=safe_reason,
            session_state=state_after,
            session_state_before=state_before,
            session_state_after=state_after,
            server_name=safe_server_name,
            prev_hash=prev_hash,
            event_hash=event_hash,
            transport=transport,
        )
        self._append_jsonl_sink(record)
        return record

    def query_decisions(
        self,
        limit: int | None = None,
        decision: str | None = None,
        server_name: str | None = None,
        since: str | datetime | None = None,
        until: str | datetime | None = None,
    ) -> list[AuditRecord]:
        if limit is not None and limit < 1:
            raise ValueError("limit must be a positive integer.")
        since_dt = (
            self._parse_iso_timestamp(since, "since") if since is not None else None
        )
        until_dt = (
            self._parse_iso_timestamp(until, "until") if until is not None else None
        )
        filters: list[str] = []
        values: list[object] = []
        if decision:
            filters.append("decision = ?")
            values.append(decision)
        if server_name:
            filters.append("server_name = ?")
            values.append(server_name)
        where = f"WHERE {' AND '.join(filters)}" if filters else ""
        if since_dt is None and until_dt is None:
            limit_clause = "LIMIT ?" if limit is not None else ""
            if limit is not None:
                values.append(limit)
            rows = self._connection.execute(
                f"""
                SELECT id, timestamp, session_id, tool_name, decision, reason, session_state,
                       COALESCE(session_state_before, session_state) AS session_state_before,
                       COALESCE(session_state_after, session_state) AS session_state_after,
                       server_name, prev_hash, event_hash, transport
                FROM audit_logs
                {where}
                ORDER BY id DESC
                {limit_clause}
                """,  # noqa: S608
                values,
            ).fetchall()
            records = [AuditRecord(**dict(row)) for row in rows]
            records.reverse()
            return records

        cursor = self._connection.execute(
            f"""
            SELECT id, timestamp, session_id, tool_name, decision, reason, session_state,
                   COALESCE(session_state_before, session_state) AS session_state_before,
                   COALESCE(session_state_after, session_state) AS session_state_after,
                   server_name, prev_hash, event_hash, transport
            FROM audit_logs
            {where}
            ORDER BY id DESC
            """,  # noqa: S608
            values,
        )
        matched: list[AuditRecord] = []
        try:
            for row in cursor:
                record_dt = self._parse_iso_timestamp(str(row["timestamp"]), "timestamp")
                if since_dt is not None and record_dt < since_dt:
                    continue
                if until_dt is not None and record_dt > until_dt:
                    continue
                matched.append(AuditRecord(**dict(row)))
                if limit is not None and len(matched) >= limit:
                    break
        finally:
            cursor.close()
        matched.reverse()
        return matched

    def recent(self, limit: int = 20) -> list[AuditRecord]:
        if limit < 1:
            raise ValueError("limit must be a positive integer.")
        rows = self._connection.execute(
            """
            SELECT id, timestamp, session_id, tool_name, decision, reason, session_state,
                   COALESCE(session_state_before, session_state) AS session_state_before,
                   COALESCE(session_state_after, session_state) AS session_state_after,
                   server_name, prev_hash, event_hash, transport
            FROM audit_logs ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [AuditRecord(**dict(row)) for row in rows]

    def recent_decisions(
        self,
        limit: int = 50,
        decisions: tuple[str, ...] = (
            "DENY",
            "ALLOW",
            "ASK_USER",
            "ALLOW_ONCE",
            "DECLASSIFIED",
            "DENIED",
            "APPROVE_REPIN",
            "TOOL_SCHEMA_DRIFT",
            "TOOL_SCHEMA_DRIFT_DENIED",
            "TOOL_SCHEMA_REPINNED",
            "SESSION_RESET",
        ),
    ) -> list[AuditRecord]:
        if limit < 1:
            raise ValueError("limit must be a positive integer.")
        if not decisions:
            return []
        placeholders = ", ".join("?" for _ in decisions)
        rows = self._connection.execute(
            f"""
            SELECT id, timestamp, session_id, tool_name, decision, reason, session_state,
                   COALESCE(session_state_before, session_state) AS session_state_before,
                   COALESCE(session_state_after, session_state) AS session_state_after,
                   server_name, prev_hash, event_hash, transport
            FROM audit_logs
            WHERE decision IN ({placeholders})
            ORDER BY id DESC LIMIT ?
            """,  # noqa: S608
            (*decisions, limit),
        ).fetchall()
        return [AuditRecord(**dict(row)) for row in rows]

    def record_approval_request(
        self,
        approval_id: str,
        session_id: str,
        tool_name: str,
        arguments: dict[str, object],
        taint_state: str,
        reason: str,
        timeout_sec: int,
        server_name: str | None = None,
        transport: str = "stdio",
        request_hash: str | None = None,
        *,
        server_id: str | None = None,
        candidate_hash: str | None = None,
    ) -> None:
        if transport not in {"stdio", "http", "sse"}:
            raise ValueError(f"Unknown MCP transport: {transport}")
        safe_server_name = (
            str(redact_sensitive_data(server_name))
            if server_name is not None
            else None
        )
        computed_hash = approval_request_digest(
            session_id,
            tool_name,
            arguments,
            server_id=server_id,
            taint_state=taint_state,
            reason=reason,
            candidate_hash=candidate_hash,
        )
        if request_hash is not None and not hmac.compare_digest(
            request_hash.lower(), computed_hash
        ):
            raise ValueError("Approval request_hash does not match call payload.")
        timestamp = datetime.now(UTC).isoformat()
        arguments_json = json.dumps(
            redact_sensitive_data(arguments),
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
        self._connection.execute(
            """
            INSERT INTO approval_events
                (approval_id, session_id, tool_name, arguments_json, taint_state,
                 reason, timeout_sec, decision, created_at, server_name, transport,
                 request_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'ASK_USER', ?, ?, ?, ?)
            """,
            (
                approval_id,
                session_id,
                tool_name,
                arguments_json,
                taint_state,
                str(redact_sensitive_data(reason)),
                timeout_sec,
                timestamp,
                safe_server_name,
                transport,
                computed_hash,
            ),
        )
        ask_reason = f"Approval requested: {reason}"
        row_id, committed_ts, prev_hash, event_hash = self._insert_audit_log(
            session_id,
            tool_name,
            "ASK_USER",
            ask_reason,
            taint_state,
            taint_state,
            taint_state,
            server_name=server_name,
            transport=transport,
            timestamp=timestamp,
        )
        self._connection.commit()
        self._append_jsonl_sink(
            AuditRecord(
                id=row_id,
                timestamp=committed_ts,
                session_id=session_id,
                tool_name=tool_name,
                decision="ASK_USER",
                reason=str(redact_sensitive_data(ask_reason)),
                session_state=taint_state,
                session_state_before=taint_state,
                session_state_after=taint_state,
                server_name=safe_server_name,
                prev_hash=prev_hash,
                event_hash=event_hash,
                transport=transport,
            )
        )

    def resolve_approval(
        self,
        approval_id: str,
        decision: str,
        reason: str,
        server_id: str | None = None,
        candidate_hash: str | None = None,
        expected_request_hash: str | None = None,
    ) -> bool:
        normalized_decision = {
            "approve": "ALLOW_ONCE",
            "ALLOW_ONCE": "ALLOW_ONCE",
            "DECLASSIFY": "DECLASSIFY",
            "APPROVE_REPIN": "APPROVE_REPIN",
            "deny": "DENY",
            "DENY": "DENY",
        }.get(decision)
        if normalized_decision is None:
            raise ValueError(
                "Approval decision must be ALLOW_ONCE, DECLASSIFY, APPROVE_REPIN, or DENY."
            )
        if normalized_decision == "DECLASSIFY":
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    """
                    SELECT session_id, tool_name, taint_state, server_name, transport,
                           request_hash
                    FROM approval_events
                    WHERE approval_id = ? AND decision = 'ASK_USER'
                    """,
                    (approval_id,),
                ).fetchone()
                if row is None:
                    self._connection.rollback()
                    return False
                if (
                    expected_request_hash is not None
                    and row["request_hash"] is not None
                    and not hmac.compare_digest(
                        expected_request_hash.lower(), str(row["request_hash"])
                    )
                ):
                    self._connection.rollback()
                    raise PermissionError("Approval request binding mismatch.")
                state_before = str(row["taint_state"])
                shared = self.get_active_shared_taint()
                levels = {
                    "CLEAN": 0,
                    "UNTRUSTED_INPUT": 1,
                    "SECRET_TAINT": 2,
                }
                if (
                    shared is not None
                    and levels[shared.taint_level] > levels[state_before]
                ):
                    state_before = shared.taint_level
                if state_before == "SECRET_TAINT":
                    deny_reason = "DECLASSIFY rejected because the session is SECRET_TAINT."
                    row_id, committed_ts, prev_hash, event_hash = self._insert_audit_log(
                        str(row["session_id"]),
                        str(row["tool_name"]),
                        "DENIED",
                        deny_reason,
                        state_before,
                        state_before,
                        state_before,
                        server_name=row["server_name"],
                        transport=row["transport"],
                    )
                    self._connection.commit()
                    self._append_jsonl_sink(
                        AuditRecord(
                            id=row_id,
                            timestamp=committed_ts,
                            session_id=str(row["session_id"]),
                            tool_name=str(row["tool_name"]),
                            decision="DENIED",
                            reason=deny_reason,
                            session_state=state_before,
                            session_state_before=state_before,
                            session_state_after=state_before,
                            server_name=row["server_name"],
                            prev_hash=prev_hash,
                            event_hash=event_hash,
                            transport=str(row["transport"]),
                        )
                    )
                    raise PermissionError(
                        "SECRET_TAINT sessions cannot be declassified."
                    )
                resolved_at = datetime.now(UTC).isoformat()
                cursor = self._connection.execute(
                    """
                    UPDATE approval_events SET decision = 'DECLASSIFIED', resolved_at = ?
                    WHERE approval_id = ? AND decision = 'ASK_USER'
                    """,
                    (resolved_at, approval_id),
                )
                if cursor.rowcount != 1:
                    self._connection.rollback()
                    return False
                self._connection.execute(
                    """
                    UPDATE shared_taint
                    SET taint_level = 'CLEAN',
                        origin_server = NULL,
                        origin_tool = NULL,
                        origin_resource = NULL,
                        reason = 'Shared taint cleared after approved declassification.',
                        updated_at = ?
                    WHERE taint_level != 'SECRET_TAINT'
                    """,
                    (resolved_at,),
                )
                row_id, committed_ts, prev_hash, event_hash = self._insert_audit_log(
                    str(row["session_id"]),
                    str(row["tool_name"]),
                    "DECLASSIFIED",
                    reason,
                    "CLEAN",
                    state_before,
                    "CLEAN",
                    server_name=row["server_name"],
                    transport=row["transport"],
                )
                self._connection.commit()
                self._append_jsonl_sink(
                    AuditRecord(
                        id=row_id,
                        timestamp=committed_ts,
                        session_id=str(row["session_id"]),
                        tool_name=str(row["tool_name"]),
                        decision="DECLASSIFIED",
                        reason=str(redact_sensitive_data(reason)),
                        session_state="CLEAN",
                        session_state_before=state_before,
                        session_state_after="CLEAN",
                        server_name=(
                            str(redact_sensitive_data(row["server_name"]))
                            if row["server_name"] is not None
                            else None
                        ),
                        prev_hash=prev_hash,
                        event_hash=event_hash,
                        transport=str(row["transport"]),
                    )
                )
                return True
            except PermissionError:
                if self._connection.in_transaction:
                    self._connection.rollback()
                raise
            except Exception:
                self._connection.rollback()
                raise
        if normalized_decision == "APPROVE_REPIN":
            if server_id is None or candidate_hash is None:
                raise ValueError("Re-pinning requires a server id and candidate hash.")
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    """
                    SELECT session_id, tool_name, taint_state, server_name, transport,
                           request_hash
                    FROM approval_events
                    WHERE approval_id = ? AND decision = 'ASK_USER'
                    """,
                    (approval_id,),
                ).fetchone()
                if row is None:
                    self._connection.rollback()
                    return False
                if (
                    expected_request_hash is not None
                    and row["request_hash"] is not None
                    and not hmac.compare_digest(
                        expected_request_hash.lower(), str(row["request_hash"])
                    )
                ):
                    self._connection.rollback()
                    raise PermissionError("Approval request binding mismatch.")
                state_before = str(row["taint_state"])
                repin_record = self._apply_tool_repin(
                    server_id,
                    str(row["tool_name"]),
                    candidate_hash,
                    str(row["session_id"]),
                    state_before,
                    row["server_name"],
                    row["transport"],
                )
                if repin_record is None:
                    self._connection.rollback()
                    return False
                resolved_at = datetime.now(UTC).isoformat()
                cursor = self._connection.execute(
                    """
                    UPDATE approval_events SET decision = 'APPROVE_REPIN', resolved_at = ?
                    WHERE approval_id = ? AND decision = 'ASK_USER'
                    """,
                    (resolved_at, approval_id),
                )
                if cursor.rowcount != 1:
                    self._connection.rollback()
                    return False
                row_id, committed_ts, prev_hash, event_hash = self._insert_audit_log(
                    str(row["session_id"]),
                    str(row["tool_name"]),
                    "APPROVE_REPIN",
                    reason,
                    state_before,
                    state_before,
                    state_before,
                    server_name=row["server_name"],
                    transport=row["transport"],
                )
                self._connection.commit()
                self._append_jsonl_sink(repin_record)
                self._append_jsonl_sink(
                    AuditRecord(
                        id=row_id,
                        timestamp=committed_ts,
                        session_id=str(row["session_id"]),
                        tool_name=str(row["tool_name"]),
                        decision="APPROVE_REPIN",
                        reason=str(redact_sensitive_data(reason)),
                        session_state=state_before,
                        session_state_before=state_before,
                        session_state_after=state_before,
                        server_name=(
                            str(redact_sensitive_data(row["server_name"]))
                            if row["server_name"] is not None
                            else None
                        ),
                        prev_hash=prev_hash,
                        event_hash=event_hash,
                        transport=str(row["transport"]),
                    )
                )
                return True
            except PermissionError:
                if self._connection.in_transaction:
                    self._connection.rollback()
                raise
            except Exception:
                self._connection.rollback()
                raise
        result = {
            "ALLOW_ONCE": "ALLOW_ONCE",
            "DENY": "DENIED",
        }[normalized_decision]
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            row = self._connection.execute(
                """
                SELECT session_id, tool_name, taint_state, server_name, transport,
                       request_hash
                FROM approval_events
                WHERE approval_id = ? AND decision = 'ASK_USER'
                """,
                (approval_id,),
            ).fetchone()
            if row is None:
                self._connection.rollback()
                return False
            if (
                expected_request_hash is not None
                and row["request_hash"] is not None
                and not hmac.compare_digest(
                    expected_request_hash.lower(), str(row["request_hash"])
                )
            ):
                self._connection.rollback()
                raise PermissionError("Approval request binding mismatch.")
            state_before = str(row["taint_state"])
            state_after = state_before
            resolved_at = datetime.now(UTC).isoformat()
            cursor = self._connection.execute(
                """
                UPDATE approval_events SET decision = ?, resolved_at = ?
                WHERE approval_id = ? AND decision = 'ASK_USER'
                """,
                (result, resolved_at, approval_id),
            )
            if cursor.rowcount != 1:
                self._connection.rollback()
                return False
            row_id, committed_ts, prev_hash, event_hash = self._insert_audit_log(
                str(row["session_id"]),
                str(row["tool_name"]),
                result,
                reason,
                state_after,
                state_before,
                state_after,
                server_name=row["server_name"],
                transport=row["transport"],
            )
            self._connection.commit()
        except PermissionError:
            if self._connection.in_transaction:
                self._connection.rollback()
            raise
        except Exception:
            if self._connection.in_transaction:
                self._connection.rollback()
            raise
        self._append_jsonl_sink(
            AuditRecord(
                id=row_id,
                timestamp=committed_ts,
                session_id=str(row["session_id"]),
                tool_name=str(row["tool_name"]),
                decision=result,
                reason=str(redact_sensitive_data(reason)),
                session_state=state_after,
                session_state_before=state_before,
                session_state_after=state_after,
                server_name=(
                    str(redact_sensitive_data(row["server_name"]))
                    if row["server_name"] is not None
                    else None
                ),
                prev_hash=prev_hash,
                event_hash=event_hash,
                transport=str(row["transport"]),
            )
        )
        return True

    def repin_tool_schema(
        self,
        server_id: str,
        tool_name: str,
        candidate_hash: str,
        session_id: str,
        session_state: str,
        server_name: str | None = None,
        transport: str = "stdio",
    ) -> bool:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            repin_record = self._apply_tool_repin(
                server_id,
                tool_name,
                candidate_hash,
                session_id,
                session_state,
                server_name,
                transport,
            )
            if repin_record is None:
                self._connection.rollback()
                return False
            self._connection.commit()
            self._append_jsonl_sink(repin_record)
            return True
        except Exception:
            self._connection.rollback()
            raise

    def _apply_tool_repin(
        self,
        server_id: str,
        tool_name: str,
        candidate_hash: str,
        session_id: str,
        session_state: str,
        server_name: str | None = None,
        transport: str = "stdio",
    ) -> AuditRecord | None:
        pin = self._connection.execute(
            """
            SELECT candidate_schema_json FROM tool_pins
            WHERE server_id = ? AND tool_name = ?
              AND status = 'DRIFT_DETECTED' AND candidate_hash = ?
            """,
            (server_id, tool_name, candidate_hash),
        ).fetchone()
        if pin is None:
            return None
        now = datetime.now(UTC).isoformat()
        cursor = self._connection.execute(
            """
            UPDATE tool_pins
            SET pinned_hash = candidate_hash,
                pinned_schema_json = candidate_schema_json,
                status = 'PINNED',
                candidate_hash = NULL,
                candidate_schema_json = NULL,
                pinned_at = ?,
                updated_at = ?
            WHERE server_id = ? AND tool_name = ?
              AND status = 'DRIFT_DETECTED' AND candidate_hash = ?
            """,
            (now, now, server_id, tool_name, candidate_hash),
        )
        if cursor.rowcount != 1:
            return None
        repin_reason = f"Tool schema re-pinned for server {server_id}."
        row_id, committed_ts, prev_hash, event_hash = self._insert_audit_log(
            session_id,
            tool_name,
            "TOOL_SCHEMA_REPINNED",
            repin_reason,
            session_state,
            session_state,
            session_state,
            server_name=server_name,
            transport=transport,
        )
        return AuditRecord(
            id=row_id,
            timestamp=committed_ts,
            session_id=session_id,
            tool_name=tool_name,
            decision="TOOL_SCHEMA_REPINNED",
            reason=str(redact_sensitive_data(repin_reason)),
            session_state=session_state,
            session_state_before=session_state,
            session_state_after=session_state,
            server_name=(
                str(redact_sensitive_data(server_name))
                if server_name is not None
                else None
            ),
            prev_hash=prev_hash,
            event_hash=event_hash,
            transport=transport,
        )

    def _insert_audit_log(
        self,
        session_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        session_state: str,
        session_state_before: str,
        session_state_after: str,
        server_name: str | None = None,
        timestamp: str | None = None,
        transport: str = "stdio",
    ) -> tuple[int, str, str, str]:
        owns_transaction = not self._connection.in_transaction
        if owns_transaction:
            self._connection.execute("BEGIN IMMEDIATE")
        event_timestamp = timestamp or datetime.now(UTC).isoformat()
        reason = str(redact_sensitive_data(reason))
        server_name = (
            str(redact_sensitive_data(server_name))
            if server_name is not None
            else None
        )
        try:
            previous = self._connection.execute(
                """
                SELECT event_hash FROM audit_logs
                WHERE event_hash IS NOT NULL
                ORDER BY id DESC LIMIT 1
                """
            ).fetchone()
            prev_hash = str(previous["event_hash"]) if previous else "GENESIS"
            cursor = self._connection.execute(
                """
                INSERT INTO audit_logs
                    (timestamp, session_id, tool_name, decision, reason, session_state,
                     session_state_before, session_state_after, server_name, transport,
                     prev_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_timestamp,
                    session_id,
                    tool_name,
                    decision,
                    reason,
                    session_state,
                    session_state_before,
                    session_state_after,
                    server_name,
                    transport,
                    prev_hash,
                ),
            )
            row_id = int(cursor.lastrowid or 0)
            event_payload = {
                "id": row_id,
                "prev_hash": prev_hash,
                "timestamp": event_timestamp,
                "server_name": server_name,
                "session_id": session_id,
                "tool_name": tool_name,
                "decision": decision,
                "reason": reason,
                "session_state": session_state,
                "taint_before": session_state_before,
                "taint_after": session_state_after,
            }
            if transport != "stdio":
                event_payload["transport"] = transport
            chain_state_row = self._connection.execute(
                "SELECT chain_mode FROM audit_chain_state WHERE singleton = 1"
            ).fetchone()
            if chain_state_row is not None and chain_state_row["chain_mode"] == "sha256":
                chain_mode = "sha256"
                hmac_key = None
            else:
                hmac_key = self.get_audit_hmac_key(create=True)
                chain_mode = "hmac-sha256" if hmac_key is not None else "sha256"
            event_hash = self._calculate_audit_hash(event_payload, hmac_key=hmac_key)
            self._connection.execute(
                "UPDATE audit_logs SET event_hash = ? WHERE id = ?",
                (event_hash, row_id),
            )
            self._connection.execute(
                """
                INSERT INTO audit_chain_state
                    (singleton, last_event_id, last_event_hash, chain_mode)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    last_event_id = excluded.last_event_id,
                    last_event_hash = excluded.last_event_hash,
                    chain_mode = excluded.chain_mode
                """,
                (row_id, event_hash, chain_mode),
            )
            if owns_transaction:
                self._connection.commit()
            return row_id, event_timestamp, prev_hash, event_hash
        except Exception:
            if owns_transaction:
                self._connection.rollback()
            raise

    @staticmethod
    def _calculate_audit_hash(
        event: dict[str, object], *, hmac_key: bytes | None = None
    ) -> str:
        canonical = json.dumps(
            event,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        encoded = canonical.encode("utf-8")
        if hmac_key is not None:
            return hmac.new(hmac_key, encoded, hashlib.sha256).hexdigest()
        return hashlib.sha256(encoded).hexdigest()

    def _read_chain_head(self) -> tuple[int, str, str] | None:
        try:
            head = self._connection.execute(
                """
                SELECT last_event_id, last_event_hash, chain_mode
                FROM audit_chain_state WHERE singleton = 1
                """
            ).fetchone()
            if head is None:
                return None
            return (
                int(head["last_event_id"]),
                str(head["last_event_hash"]),
                str(head["chain_mode"] or "sha256"),
            )
        except sqlite3.OperationalError:
            head = self._connection.execute(
                """
                SELECT last_event_id, last_event_hash
                FROM audit_chain_state WHERE singleton = 1
                """
            ).fetchone()
            if head is None:
                return None
            return int(head["last_event_id"]), str(head["last_event_hash"]), "sha256"

    def verify_audit_chain(self, *, strict: bool = False) -> dict[str, object]:
        head_info = self._read_chain_head()
        chain_mode = head_info[2] if head_info is not None else "sha256"
        hmac_key: bytes | None = None
        if chain_mode == "hmac-sha256":
            hmac_key = self.get_audit_hmac_key(create=False)
            if hmac_key is None:
                return {
                    "valid": False,
                    "verified_rows": 0,
                    "legacy_rows": 0,
                    "broken_at_id": head_info[0] if head_info is not None else None,
                    "error": "Audit HMAC key is missing; cannot verify keyed audit chain.",
                }

        cursor = self._connection.execute(
            """
            SELECT id, prev_hash, event_hash, timestamp, server_name, session_id,
                   tool_name, decision, reason, session_state,
                   COALESCE(session_state_before, session_state) AS taint_before,
                   COALESCE(session_state_after, session_state) AS taint_after,
                   transport
            FROM audit_logs ORDER BY id
            """
        )
        legacy_rows = 0
        first_legacy_id: int | None = None
        verified_rows = 0
        chain_started = False
        expected_prev_hash = "GENESIS"
        last_verified_id: int | None = None
        for row in cursor:
            row_id = int(row["id"])
            event_hash = row["event_hash"]
            if event_hash is None:
                if chain_started:
                    return {
                        "valid": False,
                        "verified_rows": verified_rows,
                        "legacy_rows": legacy_rows,
                        "broken_at_id": row_id,
                        "error": "A hash is missing after the hash chain began.",
                    }
                legacy_rows += 1
                if first_legacy_id is None:
                    first_legacy_id = row_id
                continue
            chain_started = True
            if row["prev_hash"] != expected_prev_hash:
                return {
                    "valid": False,
                    "verified_rows": verified_rows,
                    "legacy_rows": legacy_rows,
                    "broken_at_id": row_id,
                    "error": (
                        f"Previous hash mismatch: expected {expected_prev_hash}, "
                        f"found {row['prev_hash']}."
                    ),
                }
            payload = {
                "id": row_id,
                "prev_hash": row["prev_hash"],
                "timestamp": row["timestamp"],
                "server_name": row["server_name"],
                "session_id": row["session_id"],
                "tool_name": row["tool_name"],
                "decision": row["decision"],
                "reason": row["reason"],
                "session_state": row["session_state"],
                "taint_before": row["taint_before"],
                "taint_after": row["taint_after"],
            }
            if row["transport"] != "stdio":
                payload["transport"] = row["transport"]
            calculated = self._calculate_audit_hash(payload, hmac_key=hmac_key)
            if not hmac.compare_digest(str(event_hash), calculated):
                return {
                    "valid": False,
                    "verified_rows": verified_rows,
                    "legacy_rows": legacy_rows,
                    "broken_at_id": row_id,
                    "error": "Event hash does not match the stored audit record.",
                }
            expected_prev_hash = str(event_hash)
            last_verified_id = row_id
            verified_rows += 1
        if strict and legacy_rows > 0:
            return {
                "valid": False,
                "verified_rows": verified_rows,
                "legacy_rows": legacy_rows,
                "broken_at_id": first_legacy_id,
                "error": "Unchained legacy audit rows are rejected in strict verification mode.",
            }
        if verified_rows == 0 and head_info is not None:
            return {
                "valid": False,
                "verified_rows": verified_rows,
                "legacy_rows": legacy_rows,
                "broken_at_id": head_info[0],
                "error": "The stored chain head points to a missing hash-chained row.",
            }
        if verified_rows and (
            head_info is None
            or head_info[0] != last_verified_id
            or not hmac.compare_digest(head_info[1], expected_prev_hash)
        ):
            broken_id = head_info[0] if head_info is not None else last_verified_id
            return {
                "valid": False,
                "verified_rows": verified_rows,
                "legacy_rows": legacy_rows,
                "broken_at_id": broken_id,
                "error": "The stored chain head does not match the final audit row.",
            }
        return {
            "valid": True,
            "verified_rows": verified_rows,
            "legacy_rows": legacy_rows,
            "broken_at_id": None,
            "error": None,
        }

    def journal_mode(self) -> str:
        """Return the active SQLite journal_mode (e.g. 'wal', 'delete')."""
        row = self._connection.execute("PRAGMA journal_mode").fetchone()
        if row is None:
            return "unknown"
        return str(row[0]).strip().lower()

    def verify_chain(self) -> dict[str, object]:
        """Alias for verify_audit_chain()."""
        return self.verify_audit_chain()

    def record_provenance(
        self,
        path: str,
        sha256: str,
        classification: str,
        session_id: str,
    ) -> ProvenanceRecord:
        timestamp = datetime.now(UTC).isoformat()
        cursor = self._connection.execute(
            """
            INSERT INTO file_provenance
                (timestamp, path, sha256, classification, session_id)
            VALUES (?, ?, ?, ?, ?)
            """,
            (timestamp, path, sha256, classification, session_id),
        )
        self._connection.commit()
        return ProvenanceRecord(
            int(cursor.lastrowid or 0), timestamp, path, sha256, classification, session_id
        )

    def has_provenance(self, path: str, sha256: str, classification: str = "untrusted") -> bool:
        row = self._connection.execute(
            """
            SELECT 1 FROM file_provenance
            WHERE path = ? AND sha256 = ? AND classification = ?
            LIMIT 1
            """,
            (path, sha256, classification),
        ).fetchone()
        return row is not None

    def recent_approval_events(self, limit: int = 200) -> list[dict[str, object]]:
        """Return most recent recorded HITL approval events ordered newest-first."""
        if limit < 1 or limit > 10000:
            raise ValueError("limit must be between 1 and 10000.")
        rows = self._connection.execute(
            """
            SELECT approval_id, session_id, tool_name, arguments_json,
                   taint_state, reason, decision, created_at, server_name, transport
            FROM approval_events
            ORDER BY created_at DESC, rowid DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> AuditDB:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
