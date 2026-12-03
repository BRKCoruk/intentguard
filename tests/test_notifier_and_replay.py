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
from intentguard.hitl.dashboard import ApprovalSubmission, DashboardHub
from intentguard.hitl.notifier import (
    DesktopNotifier,
    build_notification_command,
    notify_env_enabled,
)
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


def test_build_notification_command_cross_platform_and_sanitization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    linux_cmd = build_notification_command(
        "Intent\x1b[31mGuard\x1b[0m",
        "Run\x00 tool\nnow",
        urgency="critical",
        platform="linux",
        which=lambda name: "/usr/bin/notify-send" if name == "notify-send" else None,
    )
    assert linux_cmd == (
        [
            "/usr/bin/notify-send",
            "--app-name=IntentGuard",
            "--urgency=critical",
            "IntentGuard",
            "Run tool now",
        ],
        None,
    )

    mac_cmd = build_notification_command(
        'Quote "attack"',
        "Details here",
        platform="darwin",
        which=lambda name: "/usr/bin/osascript" if name == "osascript" else None,
    )
    assert mac_cmd is not None
    assert mac_cmd[0][0] == "/usr/bin/osascript"
    assert mac_cmd[0][-2:] == ['Quote "attack"', "Details here"]
    assert mac_cmd[1] is None

    win_cmd = build_notification_command(
        "Alert",
        "$(calc.exe)",
        platform="win32",
        which=lambda name: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        if "powershell" in name
        else None,
    )
    assert win_cmd is not None
    assert win_cmd[1] == {
        "INTENTGUARD_NOTIFY_TITLE": "Alert",
        "INTENTGUARD_NOTIFY_BODY": "$(calc.exe)",
    }

    assert (
        build_notification_command(
            "Title",
            "Body",
            platform="linux",
            which=lambda _: None,
        )
        is None
    )

    monkeypatch.delenv("INTENTGUARD_NOTIFY", raising=False)
    assert notify_env_enabled() is False
    monkeypatch.setenv("INTENTGUARD_NOTIFY", "1")
    assert notify_env_enabled() is True


def test_desktop_notifier_disabled_and_dashboard_hub_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        disabled = DesktopNotifier(enabled=False)
        assert (
            await disabled.notify_approval(
                tool_name="fetch",
                risk_level="HIGH",
                reason="needs approval",
                dashboard_url="http://127.0.0.1:8765",
            )
            is False
        )

        # Missing binary on enabled notifier still fails open cleanly
        monkeypatch.setattr("intentguard.hitl.notifier.shutil.which", lambda _: None)
        missing_bin = DesktopNotifier(enabled=True)
        assert (
            await missing_bin.notify_approval(
                tool_name="fetch",
                risk_level="HIGH",
                reason="needs approval",
                dashboard_url="http://127.0.0.1:8765",
            )
            is False
        )

        # DashboardHub schedules notifier on enqueue_approval without leaking CSRF tokens
        db_path = tmp_path / "notify_hub.sqlite3"
        hub = DashboardHub(db_path, port=8799, notify=True)
        recorded_calls: list[dict[str, str]] = []

        async def fake_notify(**kwargs: str) -> bool:
            recorded_calls.append(kwargs)
            return True

        monkeypatch.setattr(hub.notifier, "notify_approval", fake_notify)
        ok = await hub.enqueue_approval(
            ApprovalSubmission(
                approval_id="notif-approval-1",
                session_id="sess-notif",
                tool_name="fetch",
                arguments={"url": "https://example.com/secret"},
                taint_state="SECRET_TAINT",
                reason="External fetch while tainted",
                timeout_sec=10,
            )
        )
        assert ok is True
        await asyncio.sleep(0)
        assert len(recorded_calls) == 1
        assert recorded_calls[0]["tool_name"] == "fetch"
        assert recorded_calls[0]["risk_level"] == "CRITICAL"
        assert recorded_calls[0]["dashboard_url"] == "http://127.0.0.1:8799"
        assert hub.csrf_token not in recorded_calls[0]["dashboard_url"]
        assert await hub.resolve_approval("notif-approval-1", "DENY") is True

    asyncio.run(scenario())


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
