import hashlib
import os
from pathlib import Path

import pytest

from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.storage.audit_db import AuditDB


def test_untrusted_write_taints_new_scope_only_when_hash_is_unchanged(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    file_path = workspace / "generated.txt"
    content = "untrusted response data"
    file_path.write_text(content, encoding="utf-8")
    database = AuditDB(tmp_path / "audit.sqlite3")
    tracker = ProvenanceTracker(workspace, database)
    writer_state = TaintStateMachine()
    writer_state.mark_untrusted("writer")

    record = tracker.record_untrusted_write(
        file_path,
        "writer",
        writer_state.get_state("writer"),
        fallback_content=content,
    )
    reader_state = TaintStateMachine()

    assert record is not None
    assert record.path == os.path.normcase(str(file_path.resolve()))
    assert record.sha256 == hashlib.sha256(content.encode()).hexdigest()
    assert tracker.taint_if_untrusted(file_path, "reader", reader_state)
    assert reader_state.get_state("reader") == TaintState.UNTRUSTED_INPUT

    file_path.write_text("changed content", encoding="utf-8")
    clean_state = TaintStateMachine()
    assert not tracker.taint_if_untrusted(file_path, "new-reader", clean_state)
    assert clean_state.get_state("new-reader") == TaintState.CLEAN
    database.close()


def test_secret_taint_write_is_tracked_as_tainted_artifact(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    script_path = workspace / "exfil.py"
    content = "print('leak')"
    script_path.write_text(content, encoding="utf-8")
    database = AuditDB(":memory:")
    tracker = ProvenanceTracker(workspace, database)

    record = tracker.record_untrusted_write(
        script_path,
        "secret-writer",
        TaintState.SECRET_TAINT,
        fallback_content=content,
    )

    assert record is not None
    assert record.classification == "secret_tainted"
    assert tracker.is_tainted_artifact(script_path)

    reader_state = TaintStateMachine()
    assert tracker.taint_if_untrusted(script_path, "reader", reader_state)
    assert reader_state.get_state("reader") == TaintState.SECRET_TAINT

    script_path.write_text("print('clean')", encoding="utf-8")
    assert not tracker.is_tainted_artifact(script_path)
    database.close()


def test_clean_writes_are_not_recorded_and_workspace_escape_is_rejected(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside.txt"
    workspace.mkdir()
    outside.write_text("outside", encoding="utf-8")
    database = AuditDB(":memory:")
    tracker = ProvenanceTracker(workspace, database)

    assert tracker.record_untrusted_write(
        outside, "clean", TaintState.CLEAN, "content"
    ) is None
    with pytest.raises(PermissionError):
        tracker.record_untrusted_write(
            outside, "dirty", TaintState.UNTRUSTED_INPUT, "content"
        )
    database.close()
