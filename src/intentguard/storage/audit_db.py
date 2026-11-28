"""SQLite-backed security audit and file provenance records."""

from __future__ import annotations

import json
import hashlib
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


def server_id_for_command(command: Sequence[str] | None = None) -> str:
    """Return a stable hash for an upstream command, or the test/default identity."""
    identity = ["intentguard-default-mcp-server"] if command is None else list(command)
    encoded = json.dumps(
        identity, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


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
class ProvenanceRecord:
    id: int
    timestamp: str
    path: str
    sha256: str
    classification: str
    session_id: str


class AuditDB:
    def __init__(self, path: str | Path) -> None:
        database_path = str(path)
        if database_path != ":memory:":
            Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(database_path)
        self._connection.row_factory = sqlite3.Row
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
                session_state_after TEXT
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
                resolved_at TEXT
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
            """
        )
        audit_columns = {
            row["name"] for row in self._connection.execute("PRAGMA table_info(audit_logs)")
        }
        if "session_state_before" not in audit_columns:
            self._connection.execute(
                "ALTER TABLE audit_logs ADD COLUMN session_state_before TEXT"
            )
        if "session_state_after" not in audit_columns:
            self._connection.execute(
                "ALTER TABLE audit_logs ADD COLUMN session_state_after TEXT"
            )
        self._connection.commit()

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
        now = datetime.now(timezone.utc).isoformat()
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
        pin = self.get_tool_pin(server_id, tool_name)
        if pin is None:
            raise RuntimeError("Tool schema pin disappeared after observation.")
        return pin, drift_started

    def record_decision(
        self,
        session_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        session_state: str,
        session_state_before: str | None = None,
        session_state_after: str | None = None,
    ) -> AuditRecord:
        timestamp = datetime.now(timezone.utc).isoformat()
        state_before = session_state_before or session_state
        state_after = session_state_after or session_state
        cursor = self._connection.execute(
            """
            INSERT INTO audit_logs
                (timestamp, session_id, tool_name, decision, reason, session_state,
                 session_state_before, session_state_after)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                session_id,
                tool_name,
                decision,
                reason,
                state_after,
                state_before,
                state_after,
            ),
        )
        self._connection.commit()
        row_id = int(cursor.lastrowid)
        return AuditRecord(
            row_id,
            timestamp,
            session_id,
            tool_name,
            decision,
            reason,
            state_after,
            state_before,
            state_after,
        )

    def recent(self, limit: int = 20) -> list[AuditRecord]:
        if limit < 1:
            raise ValueError("limit must be a positive integer.")
        rows = self._connection.execute(
            """
            SELECT id, timestamp, session_id, tool_name, decision, reason, session_state,
                   COALESCE(session_state_before, session_state) AS session_state_before,
                   COALESCE(session_state_after, session_state) AS session_state_after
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
                   COALESCE(session_state_after, session_state) AS session_state_after
            FROM audit_logs
            WHERE decision IN ({placeholders})
            ORDER BY id DESC LIMIT ?
            """,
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
    ) -> None:
        timestamp = datetime.now(timezone.utc).isoformat()
        arguments_json = json.dumps(
            arguments, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        )
        self._connection.execute(
            """
            INSERT INTO approval_events
                (approval_id, session_id, tool_name, arguments_json, taint_state,
                 reason, timeout_sec, decision, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'ASK_USER', ?)
            """,
            (
                approval_id,
                session_id,
                tool_name,
                arguments_json,
                taint_state,
                reason,
                timeout_sec,
                timestamp,
            ),
        )
        self._connection.execute(
            """
            INSERT INTO audit_logs
                (timestamp, session_id, tool_name, decision, reason, session_state,
                 session_state_before, session_state_after)
            VALUES (?, ?, ?, 'ASK_USER', ?, ?, ?, ?)
            """,
            (
                timestamp,
                session_id,
                tool_name,
                f"Approval requested: {reason}",
                taint_state,
                taint_state,
                taint_state,
            ),
        )
        self._connection.commit()

    def resolve_approval(
        self,
        approval_id: str,
        decision: str,
        reason: str,
        server_id: str | None = None,
        candidate_hash: str | None = None,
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
        row = self._connection.execute(
            """
            SELECT session_id, tool_name, taint_state FROM approval_events
            WHERE approval_id = ? AND decision = 'ASK_USER'
            """,
            (approval_id,),
        ).fetchone()
        if row is None:
            return False
        state_before = str(row["taint_state"])
        if normalized_decision == "DECLASSIFY" and state_before == "SECRET_TAINT":
            self.record_decision(
                str(row["session_id"]),
                str(row["tool_name"]),
                "DENIED",
                "DECLASSIFY rejected because the session is SECRET_TAINT.",
                state_before,
                state_before,
                state_before,
            )
            raise PermissionError("SECRET_TAINT sessions cannot be declassified.")
        if normalized_decision == "APPROVE_REPIN":
            if server_id is None or candidate_hash is None:
                raise ValueError("Re-pinning requires a server id and candidate hash.")
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                repinned = self._apply_tool_repin(
                    server_id,
                    str(row["tool_name"]),
                    candidate_hash,
                    str(row["session_id"]),
                    state_before,
                )
                if not repinned:
                    self._connection.rollback()
                    return False
                resolved_at = datetime.now(timezone.utc).isoformat()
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
                self._insert_audit_log(
                    str(row["session_id"]),
                    str(row["tool_name"]),
                    "APPROVE_REPIN",
                    reason,
                    state_before,
                    state_before,
                    state_before,
                )
                self._connection.commit()
                return True
            except Exception:
                self._connection.rollback()
                raise
        result = {
            "ALLOW_ONCE": "ALLOW_ONCE",
            "DECLASSIFY": "DECLASSIFIED",
            "DENY": "DENIED",
        }[normalized_decision]
        state_after = "CLEAN" if normalized_decision == "DECLASSIFY" else state_before
        resolved_at = datetime.now(timezone.utc).isoformat()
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
        timestamp = datetime.now(timezone.utc).isoformat()
        self._connection.execute(
            """
            INSERT INTO audit_logs
                (timestamp, session_id, tool_name, decision, reason, session_state,
                 session_state_before, session_state_after)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                row["session_id"],
                row["tool_name"],
                result,
                reason,
                state_after,
                state_before,
                state_after,
            ),
        )
        self._connection.commit()
        return True

    def repin_tool_schema(
        self,
        server_id: str,
        tool_name: str,
        candidate_hash: str,
        session_id: str,
        session_state: str,
    ) -> bool:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            repinned = self._apply_tool_repin(
                server_id, tool_name, candidate_hash, session_id, session_state
            )
            if not repinned:
                self._connection.rollback()
                return False
            self._connection.commit()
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
    ) -> bool:
        pin = self._connection.execute(
            """
            SELECT candidate_schema_json FROM tool_pins
            WHERE server_id = ? AND tool_name = ?
              AND status = 'DRIFT_DETECTED' AND candidate_hash = ?
            """,
            (server_id, tool_name, candidate_hash),
        ).fetchone()
        if pin is None:
            return False
        now = datetime.now(timezone.utc).isoformat()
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
            return False
        self._insert_audit_log(
            session_id,
            tool_name,
            "TOOL_SCHEMA_REPINNED",
            f"Tool schema re-pinned for server {server_id}.",
            session_state,
            session_state,
            session_state,
        )
        return True

    def _insert_audit_log(
        self,
        session_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        session_state: str,
        session_state_before: str,
        session_state_after: str,
    ) -> None:
        self._connection.execute(
            """
            INSERT INTO audit_logs
                (timestamp, session_id, tool_name, decision, reason, session_state,
                 session_state_before, session_state_after)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                session_id,
                tool_name,
                decision,
                reason,
                session_state,
                session_state_before,
                session_state_after,
            ),
        )

    def record_provenance(
        self,
        path: str,
        sha256: str,
        classification: str,
        session_id: str,
    ) -> ProvenanceRecord:
        timestamp = datetime.now(timezone.utc).isoformat()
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
            int(cursor.lastrowid), timestamp, path, sha256, classification, session_id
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

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> AuditDB:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
