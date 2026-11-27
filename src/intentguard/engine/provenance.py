"""Hash-based file provenance and cross-session taint propagation."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from intentguard.engine.canonicalizer import canonicalize_path
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.storage.audit_db import AuditDB, ProvenanceRecord


@dataclass(frozen=True)
class FileFingerprint:
    path: str
    sha256: str


class ProvenanceTracker:
    def __init__(self, workspace: str | Path, database: AuditDB) -> None:
        self.workspace = Path(workspace)
        self.database = database

    def fingerprint(self, path: str | Path) -> FileFingerprint:
        resolution = canonicalize_path(path, self.workspace)
        if not resolution.allowed:
            raise PermissionError(resolution.reason)
        with open(resolution.canonical_path, "rb") as file_handle:
            digest = hashlib.sha256(file_handle.read()).hexdigest()
        return FileFingerprint(os.path.normcase(resolution.canonical_path), digest)

    def record_untrusted_write(
        self,
        path: str | Path,
        session_id: str,
        state: TaintState,
        fallback_content: str | bytes | None = None,
    ) -> ProvenanceRecord | None:
        if state != TaintState.UNTRUSTED_INPUT:
            return None

        resolution = canonicalize_path(path, self.workspace)
        if not resolution.allowed:
            raise PermissionError(resolution.reason)
        canonical_path = os.path.normcase(resolution.canonical_path)
        resolved_file = Path(resolution.canonical_path)
        if resolved_file.is_file():
            fingerprint = self.fingerprint(resolution.canonical_path)
            digest = fingerprint.sha256
        elif fallback_content is not None:
            content = (
                fallback_content.encode("utf-8")
                if isinstance(fallback_content, str)
                else fallback_content
            )
            digest = hashlib.sha256(content).hexdigest()
        else:
            return None
        return self.database.record_provenance(
            canonical_path, digest, "untrusted", session_id
        )

    def taint_if_untrusted(
        self,
        path: str | Path,
        session_id: str,
        state_machine: TaintStateMachine,
    ) -> bool:
        resolution = canonicalize_path(path, self.workspace)
        if not resolution.allowed:
            raise PermissionError(resolution.reason)
        if not Path(resolution.canonical_path).is_file():
            return False
        try:
            fingerprint = self.fingerprint(resolution.canonical_path)
        except FileNotFoundError:
            return False
        if not self.database.has_provenance(
            fingerprint.path, fingerprint.sha256, "untrusted"
        ):
            return False
        state_machine.mark_untrusted(
            session_id,
            "File content matches an untrusted provenance record.",
        )
        return True
