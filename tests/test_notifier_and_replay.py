"""Unit and CLI integration tests for desktop HITL notifications and offline policy replay."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from intentguard import cli
from intentguard.policy_cli import replay_policy
from intentguard.storage.audit_db import AuditDB


@contextmanager
def _clean_workspace_dir(prefix: str) -> Iterator[Path]:
    """Create a temporary directory outside default untrusted_patterns (/tmp, /cache, etc.)."""
    excluded = (
        "/tmp/",
        "/temp/",
        "/cache/",
        "/downloads/",
        "/untrusted/",
        "/attachments/",
        "external",
    )
    candidates: list[Path] = []
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg:
        candidates.append(Path(xdg))
    candidates.append(Path.home() / ".local" / "share")
    candidates.append(Path(__file__).resolve().parents[1])
    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    for base in candidates:
        try:
            base.mkdir(parents=True, exist_ok=True)
            resolved = os.path.realpath(os.fspath(base)).replace("\\", "/").lower() + "/"
            if any(part in resolved for part in excluded):
                continue
            temp_dir = tempfile.TemporaryDirectory(prefix=prefix, dir=base)
            break
        except OSError:
            continue
    if temp_dir is None:
        temp_dir = tempfile.TemporaryDirectory(prefix=prefix)
    with temp_dir as tempdir:
        yield Path(tempdir)


def test_policy_replay_from_audit_db_readonly_and_jsonl_cli(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with _clean_workspace_dir("ig-replay-") as ws:
        (ws / "src" / "auth").mkdir(parents=True)
        (ws / "src" / "auth" / "password_validator.py").write_text("ok = True\n", encoding="utf-8")
        (ws / ".env").write_text("API_KEY=secret\n", encoding="utf-8")

        db_path = ws / "audit.sqlite3"
        with AuditDB(db_path) as database:
            database.record_approval_request(
                "appr-0001",
                "sess-1",
                "read_file",
                {"path": "src/auth/password_validator.py"},
                "CLEAN",
                "historical review",
                30,
                server_name="filesystem",
            )
            database.record_approval_request(
                "appr-0002",
                "sess-1",
                "deploy_preview",
                {"target": "staging"},
                "SECRET_TAINT",
                "historical tool call",
                30,
                server_name="deploy-mcp",
            )

        mtime_before = db_path.stat().st_mtime_ns
        db_report = replay_policy(
            workspace=ws,
            profile="strict",
            baseline_profile="default",
            database_path=db_path,
            limit=50,
        )
        mtime_after = db_path.stat().st_mtime_ns
        assert mtime_before == mtime_after
        assert db_report["total"] == 2
        assert db_report["unchanged"] == 1
        assert db_report["newly_blocked"] == 1
        assert db_report["newly_allowed"] == 0
        assert db_report["diffs"][0]["tool_name"] == "deploy_preview"
        assert db_report["diffs"][0]["baseline_decision"] == "ALLOW"
        assert db_report["diffs"][0]["candidate_decision"] == "DENY"

        trace_path = ws / "trace.jsonl"
        trace_entries = [
            {
                "tool": "read_file",
                "args": {"path": "src/auth/password_validator.py"},
                "state": "CLEAN",
                "decision": "ALLOW",
            },
            {
                "tool": "read_file",
                "args": {"path": ".env"},
                "state": "CLEAN",
                "decision": "ALLOW",
            },
            {
                "tool": "deploy_preview",
                "args": {"target": "prod"},
                "state": "SECRET_TAINT",
                "decision": "ALLOW",
            },
        ]
        trace_path.write_text(
            "\n".join(json.dumps(item) for item in trace_entries) + "\n",
            encoding="utf-8",
        )

        rc_json = cli.main(
            [
                "policy",
                "replay",
                "--profile",
                "strict",
                "--baseline-profile",
                "default",
                "--input",
                str(trace_path),
                "--workspace",
                str(ws),
                "--json",
            ]
        )
        assert rc_json == 0
        cli_report = json.loads(capsys.readouterr().out)
        assert cli_report["total"] == 3
        assert cli_report["unchanged"] == 2
        assert cli_report["newly_blocked"] == 1
        assert cli_report["newly_allowed"] == 0

        rc_human = cli.main(
            [
                "policy",
                "replay",
                "--profile",
                "strict",
                "--input",
                str(trace_path),
                "--workspace",
                str(ws),
            ]
        )
        assert rc_human == 0
        human_out = capsys.readouterr().out
        assert "Replayed 3 event(s):" in human_out
        assert "newly_blocked=" in human_out
