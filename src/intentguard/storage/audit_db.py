"""SQLite-backed security audit and file provenance records."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class AuditRecord:
    id: int
    timestamp: str
    session_id: str
    tool_name: str
    decision: str
    reason: str
    session_state: str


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
                session_state TEXT NOT NULL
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
            """
        )
        self._connection.commit()

    def record_decision(
        self,
        session_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        session_state: str,
    ) -> AuditRecord:
        timestamp = datetime.now(timezone.utc).isoformat()
        cursor = self._connection.execute(
            """
            INSERT INTO audit_logs
                (timestamp, session_id, tool_name, decision, reason, session_state)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (timestamp, session_id, tool_name, decision, reason, session_state),
        )
        self._connection.commit()
        row_id = int(cursor.lastrowid)
        return AuditRecord(row_id, timestamp, session_id, tool_name, decision, reason, session_state)

    def recent(self, limit: int = 20) -> list[AuditRecord]:
        if limit < 1:
            raise ValueError("limit must be a positive integer.")
        rows = self._connection.execute(
            """
            SELECT id, timestamp, session_id, tool_name, decision, reason, session_state
            FROM audit_logs ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [AuditRecord(**dict(row)) for row in rows]

    def recent_decisions(
        self, limit: int = 50, decisions: tuple[str, ...] = ("DENY", "ALLOW", "ASK_USER")
    ) -> list[AuditRecord]:
        if limit < 1:
            raise ValueError("limit must be a positive integer.")
        if not decisions:
            return []
        placeholders = ", ".join("?" for _ in decisions)
        rows = self._connection.execute(
            f"""
            SELECT id, timestamp, session_id, tool_name, decision, reason, session_state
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
                (timestamp, session_id, tool_name, decision, reason, session_state)
            VALUES (?, ?, ?, 'ASK_USER', ?, ?)
            """,
            (
                timestamp,
                session_id,
                tool_name,
                f"Approval requested: {reason}",
                taint_state,
            ),
        )
        self._connection.commit()

    def resolve_approval(
        self, approval_id: str, decision: str, reason: str
    ) -> bool:
        if decision not in {"approve", "deny"}:
            raise ValueError("Approval decision must be 'approve' or 'deny'.")
        row = self._connection.execute(
            """
            SELECT session_id, tool_name, taint_state FROM approval_events
            WHERE approval_id = ? AND decision = 'ASK_USER'
            """,
            (approval_id,),
        ).fetchone()
        if row is None:
            return False
        result = "ALLOW" if decision == "approve" else "DENY"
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
                (timestamp, session_id, tool_name, decision, reason, session_state)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                row["session_id"],
                row["tool_name"],
                result,
                reason,
                row["taint_state"],
            ),
        )
        self._connection.commit()
        return True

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
