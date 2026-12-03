"""Regression and verification tests for Phase 3 DX, policy calibration, CLI, and dashboard."""

from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from intentguard import __version__
from intentguard.cli import main as cli_main
from intentguard.config_installer import install_config
from intentguard.doctor import _check_audit_db, _check_mcp_config, _check_policy
from intentguard.engine.policy_engine import Decision, PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.hitl.dashboard import DashboardHub, create_dashboard_app
from intentguard.hitl.tty_prompt import TtyPrompt, sanitize_terminal_text
from intentguard.policy_cli import explain_policy_decision
from intentguard.proxy.interceptor import MCPInterceptor
from intentguard.storage.audit_db import AuditDB


class _DenyPrompt:
    async def confirm(self, reason: str, scope: str, state: object) -> bool:
        return False


class _AllowPrompt:
    async def confirm(self, reason: str, scope: str, state: object) -> bool:
        return True


def test_calibrated_patterns_allow_dev_source_and_strict_marks_code_secrets() -> None:
    async def scenario() -> None:
        # Use a clean non-/tmp workspace path so **/tmp/** does not taint fixtures under pytest tmp_path.
        workspace = Path("/work/intentguard-dx-repo")
        dev_files = (
            "src/auth/password_validator.py",
            "src/auth/jwt_token_utils.py",
            "tests/test_secret_scanner.py",
            "src/cache/redis.py",
            "src/external_api.py",
        )

        with AuditDB(":memory:") as db:
            prov = ProvenanceTracker(workspace, db)
            engine = PolicyEngine(workspace, profile="default")
            ic = MCPInterceptor(
                engine, workspace, db, prov, scope="dev-clean", prompt=_DenyPrompt()
            )
            for idx, rel in enumerate(dev_files):
                fwd, rej = await ic.handle_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": f"r-{idx}",
                        "method": "tools/call",
                        "params": {"name": "read_file", "arguments": {"path": rel}},
                    }
                )
                assert fwd is not None and rej is None
                assert engine.state.get_state("dev-clean") == TaintState.CLEAN

            # Real sensitive & untrusted paths still taint
            for rel, expected in (
                (".env", TaintState.SECRET_TAINT),
                ("secrets.json", TaintState.SECRET_TAINT),
                ("external/feed.txt", TaintState.UNTRUSTED_INPUT),
            ):
                with AuditDB(":memory:") as sub_db:
                    sub_prov = ProvenanceTracker(workspace, sub_db)
                    sc_eng = PolicyEngine(workspace, profile="default")
                    sc_ic = MCPInterceptor(
                        sc_eng,
                        workspace,
                        sub_db,
                        sub_prov,
                        scope=f"t-{rel}",
                        prompt=_AllowPrompt(),
                    )
                    fwd, _ = await sc_ic.handle_client_message(
                        {
                            "jsonrpc": "2.0",
                            "id": "t-1",
                            "method": "tools/call",
                            "params": {"name": "read_file", "arguments": {"path": rel}},
                        }
                    )
                    assert fwd is not None
                    assert sc_eng.state.get_state(f"t-{rel}") == expected

            # Strict policy enables secret_scanner.mark_taint for secrets embedded in code
            strict_eng = PolicyEngine(workspace, profile="strict")
            assert strict_eng.config.secret_scanner.mark_taint is True
            strict_ic = MCPInterceptor(
                strict_eng,
                workspace,
                db,
                prov,
                scope="strict-scan",
                prompt=_DenyPrompt(),
            )
            fwd_s, _ = await strict_ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": "s-1",
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "src/auth/jwt_token_utils.py"},
                    },
                }
            )
            assert fwd_s is not None
            await strict_ic.handle_server_message(
                {
                    "jsonrpc": "2.0",
                    "id": "s-1",
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": "GH_TOKEN='ghp_StrictCodeSecretToken9876543210ab'",
                            }
                        ]
                    },
                }
            )
            assert strict_eng.state.get_state("strict-scan") == TaintState.SECRET_TAINT

    asyncio.run(scenario())


def test_cli_version_help_workspace_and_readonly_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc_ver:
        cli_main(["--version"])
    assert exc_ver.value.code == 0
    assert __version__ in capsys.readouterr().out

    with pytest.raises(SystemExit) as exc_help:
        cli_main(["--help"])
    assert exc_help.value.code == 0
    assert "wrap" in capsys.readouterr().out

    missing_db = tmp_path / "does-not-exist.sqlite3"
    assert cli_main(["audit", "--db", str(missing_db)]) == 1
    assert not missing_db.exists()
    capsys.readouterr()

    db_path = tmp_path / "audit.sqlite3"
    with AuditDB(db_path) as db:
        db.record_decision("s1", "list_files", "ALLOW", "ok", "CLEAN")
    before_ns = db_path.stat().st_mtime_ns
    assert cli_main(["audit", "--db", str(db_path)]) == 0
    assert "list_files" in capsys.readouterr().out
    assert db_path.stat().st_mtime_ns == before_ns

    cfg_path = tmp_path / "mcp.json"
    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fs": {"command": "node", "args": ["srv.js"]},
                    "remote": {"url": "https://mcp.example.com/mcp"},
                }
            }
        ),
        encoding="utf-8",
    )
    proxy_cmds: list[str] = []
    ws = tmp_path / "proj"
    ws.mkdir()
    assert install_config(cfg_path, workspace=ws, proxy_commands=proxy_cmds) == 2
    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "--workspace" in saved["mcpServers"]["fs"]["args"]
    assert str(ws) in saved["mcpServers"]["fs"]["args"]
    assert "--workspace" in proxy_cmds[0]
    assert str(ws) in proxy_cmds[0]


def test_explain_multipath_and_doctor_checks(tmp_path: Path) -> None:
    # Multi-path evaluation catches sensitive secondary argument
    explained = explain_policy_decision(
        workspace=tmp_path,
        policy_path=None,
        profile="default",
        tool_name="copy_file",
        action="read_file",
        args={"source": "notes.txt", "target": ".env"},
        state="CLEAN",
    )
    assert explained["decision"] == Decision.ASK_USER.value
    assert explained.get("extracted_paths") == ["notes.txt", ".env"]

    # Doctor profile label precedence fix
    default_chk = _check_policy(None, profile=None)
    strict_chk = _check_policy(None, profile="strict")
    custom_yaml = tmp_path / "custom.yaml"
    custom_yaml.write_text("{}\n", encoding="utf-8")
    custom_chk = _check_policy(custom_yaml, profile=None)
    assert "profile=default" in default_chk.summary
    assert "profile=strict" in strict_chk.summary
    assert "profile=custom" in custom_chk.summary

    # Doctor warns on legacy_rows > 0 in AuditDB
    legacy_db = tmp_path / "legacy.sqlite3"
    with AuditDB(legacy_db):
        pass
    conn = sqlite3.connect(legacy_db)
    conn.execute(
        "INSERT INTO audit_logs (timestamp, session_id, tool_name, decision, reason, session_state) "
        "VALUES ('2025-01-01T00:00:00+00:00', 'old', 't', 'ALLOW', 'legacy', 'CLEAN')"
    )
    conn.commit()
    conn.close()
    with AuditDB(legacy_db) as db:
        db.record_decision("s1", "list_files", "ALLOW", "signed", "CLEAN")
    audit_chk = _check_audit_db(legacy_db)
    assert audit_chk.status == "WARN"
    assert any("legacy row" in w for w in audit_chk.warnings)

    # Doctor detects unrecognized serverUrl key and missing backup entry
    cfg = tmp_path / "client.json"
    bak = tmp_path / "client.json.bak"
    bak.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "alt": {"serverUrl": "https://remote.example/sse"},
                    "local": {"url": "http://127.0.0.1:8766/mcp"},
                }
            }
        ),
        encoding="utf-8",
    )
    mcp_chk = _check_mcp_config(cfg)
    assert mcp_chk.status == "WARN"
    assert any("serverUrl" in w for w in mcp_chk.warnings)
    assert any("has no original entry in 'client.json.bak'" in w for w in mcp_chk.warnings)


def test_tty_prompt_sanitizes_ansi_times_out_and_serializes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cleaned = sanitize_terminal_text("\x1b[31mEvil\x1b[0m\x1b]0;title\x07\nPrompt\x00")
    assert "\x1b" not in cleaned
    assert "\x00" not in cleaned
    assert cleaned == "Evil Prompt"

    # Timeout returns False fail-closed
    class _SlowPrompt(TtyPrompt):
        def _ask(self, reason: str) -> bool:
            time.sleep(0.2)
            return True

    async def run_timeout_and_lock() -> None:
        slow = _SlowPrompt(timeout_seconds=0.05)
        assert await slow.confirm("check", "s", TaintStateMachine()) is False

        # Concurrent calls are serialized cleanly via _lock
        active = 0
        max_active = 0

        class _CountingPrompt(TtyPrompt):
            def _ask(self, reason: str) -> bool:
                nonlocal active, max_active
                active += 1
                max_active = max(max_active, active)
                time.sleep(0.02)
                active -= 1
                return True

        counting = _CountingPrompt(timeout_seconds=2.0)
        res = await asyncio.gather(
            counting.confirm("r1", "s1", TaintStateMachine()),
            counting.confirm("r2", "s2", TaintStateMachine()),
        )
        assert res == [True, True]
        assert max_active == 1

    asyncio.run(run_timeout_and_lock())

    # Unavailable /dev/tty writes sanitized reason to stderr and returns False
    err_buf = io.StringIO()
    monkeypatch.setattr("sys.stderr", err_buf)

    class _NoTtyPrompt(TtyPrompt):
        def _open_console(self):
            raise OSError("no tty")

    assert asyncio.run(
        _NoTtyPrompt().confirm("Inject\x1b[2JReset", "s", TaintStateMachine())
    ) is False
    assert "\x1b" not in err_buf.getvalue()
    assert "InjectReset" in err_buf.getvalue()


def test_audit_db_indexes_streaming_and_dashboard_readonly_ux(tmp_path: Path) -> None:
    db_path = tmp_path / "dash.sqlite3"
    hub = DashboardHub(db_path, port=0)
    assert db_path.is_file()  # Initialized once during DashboardHub.__init__

    t0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    with AuditDB(db_path) as db:
        indexes = {
            row["name"]
            for row in db._connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        assert "idx_audit_logs_decision_server" in indexes
        assert "idx_tool_activity_decision_server" in indexes

        for idx in range(5):
            db.record_decision(
                "s1",
                f"tool_{idx}",
                "ALLOW",
                "ok",
                "CLEAN",
                timestamp=t0 + timedelta(minutes=idx),
            )
        windowed = db.query_decisions(
            since=(t0 + timedelta(minutes=1)).isoformat(),
            until=(t0 + timedelta(minutes=3)).isoformat(),
            limit=2,
        )
        assert [r.tool_name for r in windowed] == ["tool_2", "tool_3"]

    app = create_dashboard_app(hub)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    headers = {"X-IntentGuard-Token": hub.csrf_token}
    assert client.get("/api/events", headers=headers).status_code == 200
    assert client.get("/api/audit", headers=headers).status_code == 200
    exp = client.get("/api/audit/export?format=json", headers=headers)
    assert exp.status_code == 200
    assert len(exp.json()) == 5

    html = client.get(f"/?token={hub.csrf_token}").text
    assert "markAuthFailed" in html
    assert "scheduleRefresh" in html
    assert "approveDeclassify" in html
    assert "data-approval-id" in html


def test_tty_prompt_windows_non_tty_stderr_fails_closed_immediately(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import intentguard.hitl.tty_prompt as tty_prompt_mod

    err_buf = io.StringIO()
    monkeypatch.setattr("sys.stderr", err_buf)
    monkeypatch.setattr(tty_prompt_mod.os, "name", "nt")

    def forbid_open(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("CONIN$ must not be opened when stderr is not a TTY")

    monkeypatch.setattr(tty_prompt_mod.Path, "open", forbid_open)

    approved = asyncio.run(
        TtyPrompt(timeout_seconds=1.0).confirm(
            "sensitive read", "win-scope", TaintStateMachine()
        )
    )
    assert approved is False
    assert "No interactive terminal is available" in err_buf.getvalue()
