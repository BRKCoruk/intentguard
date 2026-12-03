"""Cross-platform tests for `intentguard doctor` diagnostics."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from intentguard import cli
from intentguard.doctor import (
    _check_audit_db,
    _check_mcp_config,
    _check_otel,
    _check_sandbox,
    collect_doctor_report,
)
from intentguard.storage.audit_db import AuditDB


def _checks_by_id(report: dict[str, object]) -> dict[str, dict[str, object]]:
    checks = report["checks"]
    assert isinstance(checks, list)
    return {item["id"]: item for item in checks}


def test_doctor_cli_human_and_json_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / ".intentguard" / "audit.sqlite3"
    with AuditDB(db_path) as db:
        db.record_decision("sess-1", "read_file", "ALLOW", "ok", "CLEAN")
    if os.name == "posix":
        os.chmod(db_path, 0o600)

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", raising=False)

    rc = cli.main(["doctor", "--db", str(db_path)])
    assert rc in {0, 1}
    out = capsys.readouterr().out
    assert "IntentGuard Doctor" in out
    assert "Runtime & Version" in out
    assert "OS Sandbox Readiness" in out
    assert "Policy Validation & Hygiene" in out
    assert "Audit DB & Hash Chain" in out
    assert "OpenTelemetry ([otel])" in out

    rc_json = cli.main(["doctor", "--db", str(db_path), "--json"])
    assert rc_json == rc
    payload = json.loads(capsys.readouterr().out)
    assert set(payload) == {"ok", "strict", "summary", "checks"}
    assert payload["strict"] is False
    assert set(payload["summary"]) == {"pass", "warn", "fail"}
    by_id = _checks_by_id(payload)
    assert set(by_id) == {"runtime", "sandbox", "policy", "audit_db", "otel"}
    assert by_id["policy"]["status"] == "PASS"
    assert by_id["audit_db"]["status"] == "PASS"
    assert by_id["audit_db"]["details"]["verified_rows"] == 1


def test_doctor_strict_exit_codes_with_warnings_and_all_pass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "audit.sqlite3"
    with AuditDB(db_path) as db:
        db.record_decision("s", "read_file", "ALLOW", "ok", "CLEAN")
    if os.name == "posix":
        os.chmod(db_path, 0o600)

    # All PASS -> strict returns 0
    all_pass = collect_doctor_report(
        database_path=db_path,
        strict=True,
        platform_override="linux",
        which=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
        bwrap_probe=lambda _: (True, ""),
        find_spec=lambda _: object(),
        env={},
    )
    assert all_pass["ok"] is True
    assert all_pass["summary"]["warn"] == 0
    assert all_pass["summary"]["fail"] == 0

    # Inject a policy warning via --policy
    warn_policy = tmp_path / "warn_policy.yaml"
    warn_policy.write_text(
        "no_access_paths: []\nallowed_domains: ['*.com']\n", encoding="utf-8"
    )
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", raising=False)

    assert cli.main(["doctor", "--policy", str(warn_policy), "--db", str(db_path)]) == 0
    capsys.readouterr()
    assert (
        cli.main(
            ["doctor", "--policy", str(warn_policy), "--db", str(db_path), "--strict"]
        )
        == 1
    )
    strict_out = capsys.readouterr().out
    assert "[WARN] Policy Validation & Hygiene" in strict_out


def test_doctor_sandbox_checks_across_platforms() -> None:
    linux_ok = _check_sandbox(
        platform_override="linux",
        which=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
        bwrap_probe=lambda _: (True, ""),
    )
    assert linux_ok.status == "PASS"

    linux_missing = _check_sandbox(
        platform_override="linux",
        which=lambda _: None,
    )
    assert linux_missing.status == "WARN"
    assert "bwrap" in linux_missing.summary

    linux_probe_fail = _check_sandbox(
        platform_override="linux",
        which=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
        bwrap_probe=lambda _: (False, "userns disabled"),
    )
    assert linux_probe_fail.status == "WARN"
    assert "userns disabled" in linux_probe_fail.summary

    mac_ok = _check_sandbox(
        platform_override="darwin",
        which=lambda name: "/usr/bin/sandbox-exec" if name == "sandbox-exec" else None,
        seatbelt_probe=lambda _: (True, ""),
    )
    assert mac_ok.status == "PASS"

    mac_missing = _check_sandbox(
        platform_override="darwin",
        which=lambda _: None,
    )
    assert mac_missing.status == "WARN"

    win_ok = _check_sandbox(
        platform_override="win32",
        appcontainer_probe=lambda: (True, ""),
    )
    assert win_ok.status == "PASS"
    assert win_ok.details["backend"] == "appcontainer"

    win_fw_ok = _check_sandbox(
        platform_override="win32",
        appcontainer_probe=lambda: (True, ""),
        firewall_probe=lambda: (True, ""),
    )
    assert win_fw_ok.status == "PASS"
    assert win_fw_ok.details["backend"] == "appcontainer"
    assert win_fw_ok.details["firewall_running"] is True

    win_fw_stopped = _check_sandbox(
        platform_override="win32",
        appcontainer_probe=lambda: (True, ""),
        firewall_probe=lambda: (False, "MpsSvc service state is 1 (not running)."),
    )
    assert win_fw_stopped.status == "WARN"
    assert win_fw_stopped.details["backend"] == "appcontainer"
    assert win_fw_stopped.details["available"] is True
    assert win_fw_stopped.details["firewall_running"] is False
    assert "mpssvc" in win_fw_stopped.summary.lower()
    assert any("--sandbox-no-network" in warning for warning in win_fw_stopped.warnings)

    win_fail = _check_sandbox(
        platform_override="win32",
        appcontainer_probe=lambda: (False, "access denied"),
    )
    assert win_fail.status == "WARN"
    assert "access denied" in win_fail.summary.lower()

    unsupported = _check_sandbox(platform_override="freebsd14")
    assert unsupported.status == "WARN"
    assert "unsupported" in unsupported.summary.lower()


def test_doctor_policy_profiles_and_validation_failures(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing_db = tmp_path / "nonexistent.sqlite3"
    assert cli.main(["doctor", "--profile", "strict", "--db", str(missing_db), "--json"]) in {0, 1}
    strict_report = json.loads(capsys.readouterr().out)
    policy_check = _checks_by_id(strict_report)["policy"]
    assert policy_check["status"] == "PASS"
    assert policy_check["details"]["secret_taint_tool_mode"] == "allowlist"
    assert policy_check["details"]["tool_pinning_on_drift"] == "DENY"

    bad_policy = tmp_path / "bad.yaml"
    bad_policy.write_text("unknown_extra_key: true\n", encoding="utf-8")
    assert cli.main(["doctor", "--policy", str(bad_policy), "--db", str(missing_db), "--json"]) == 1
    bad_report = json.loads(capsys.readouterr().out)
    assert _checks_by_id(bad_report)["policy"]["status"] == "FAIL"

    with pytest.raises(SystemExit) as mutex_exc:
        cli.main(["doctor", "--policy", str(bad_policy), "--profile", "strict"])
    assert mutex_exc.value.code == 2


def test_doctor_audit_db_is_strictly_read_only_and_detects_tampering(
    tmp_path: Path,
) -> None:
    # 1. Missing DB -> PASS without creating file or parent dir
    missing_dir = tmp_path / "never_created"
    missing_db = missing_dir / "audit.sqlite3"
    missing_res = _check_audit_db(missing_db)
    assert missing_res.status == "PASS"
    assert "not initialized" in missing_res.summary.lower()
    assert not missing_dir.exists()

    # 2. Valid DB -> PASS and mtime/size untouched
    valid_db = tmp_path / "valid.sqlite3"
    with AuditDB(valid_db) as db:
        db.record_decision("s1", "read_file", "ALLOW", "ok", "CLEAN")
    if os.name == "posix":
        os.chmod(valid_db, 0o600)
    stat_before = valid_db.stat()
    valid_res = _check_audit_db(valid_db)
    stat_after = valid_db.stat()
    assert valid_res.status == "PASS"
    assert valid_res.details["chain_valid"] is True
    assert stat_before.st_mtime_ns == stat_after.st_mtime_ns
    assert stat_before.st_size == stat_after.st_size

    # 3. Non-WAL DB -> WARN without converting it to WAL
    nonwal_db = tmp_path / "delete_mode.sqlite3"
    with AuditDB(nonwal_db) as db:
        db.record_decision("s1", "read_file", "ALLOW", "ok", "CLEAN")
    conn = sqlite3.connect(nonwal_db)
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.commit()
    conn.close()
    if os.name == "posix":
        os.chmod(nonwal_db, 0o644)
    nonwal_res = _check_audit_db(nonwal_db)
    assert nonwal_res.status == "WARN"
    assert nonwal_res.details["journal_mode"] == "delete"
    conn = sqlite3.connect(nonwal_db)
    assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"
    conn.close()

    # 4. Tampered row -> FAIL
    tampered_db = tmp_path / "tampered.sqlite3"
    with AuditDB(tampered_db) as db:
        db.record_decision("s1", "read_file", "ALLOW", "ok", "CLEAN")
    conn = sqlite3.connect(tampered_db)
    conn.execute("UPDATE audit_logs SET decision = 'DENY' WHERE id = 1")
    conn.commit()
    conn.close()
    tampered_res = _check_audit_db(tampered_db)
    assert tampered_res.status == "FAIL"
    assert tampered_res.details["broken_at_id"] == 1

    # 5. Corrupt file -> FAIL
    corrupt_db = tmp_path / "corrupt.sqlite3"
    corrupt_db.write_bytes(b"not a sqlite database")
    assert _check_audit_db(corrupt_db).status == "FAIL"

    # 6. Symlink -> FAIL
    if hasattr(os, "symlink"):
        symlink_db = tmp_path / "link.sqlite3"
        try:
            symlink_db.symlink_to(valid_db)
        except OSError:
            pass
        else:
            assert _check_audit_db(symlink_db).status == "FAIL"


def test_doctor_otel_check_states_and_redaction() -> None:
    core_unset = _check_otel(find_spec=lambda _: None, env={})
    assert core_unset.status == "PASS"
    assert core_unset.details["otel_ready"] is False

    endpoint_without_extra = _check_otel(
        find_spec=lambda _: None,
        env={"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318"},
    )
    assert endpoint_without_extra.status == "WARN"
    assert 'pip install "intentguard-mcp[otel]"' in endpoint_without_extra.summary

    ready = _check_otel(
        find_spec=lambda _: object(),
        env={"OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.example.com:4318"},
    )
    assert ready.status == "PASS"
    assert ready.details["otel_ready"] is True

    bad_endpoint = _check_otel(
        find_spec=lambda _: object(),
        env={
            "OTEL_EXPORTER_OTLP_ENDPOINT": (
                "http://admin:TOPSECRET_PASS@otel.example.com:4318?token=QUERY_LEAK#FRAG_LEAK"
            )
        },
    )
    assert bad_endpoint.status == "FAIL"
    serialized = json.dumps(bad_endpoint.__dict__)
    for secret in ("TOPSECRET_PASS", "QUERY_LEAK", "FRAG_LEAK", "admin"):
        assert secret not in serialized
    assert "http://otel.example.com:4318" in serialized


@pytest.mark.parametrize("collection", ["mcpServers", "servers"])
def test_doctor_mcp_config_audit_is_read_only_and_detects_unwrapped(
    tmp_path: Path, collection: str
) -> None:
    cfg_path = tmp_path / "mcp.json"
    secret_env = "sk-live-CONFIG_ENV_SECRET_987654"
    secret_url_tok = "URL_QUERY_SECRET_XYZ"
    mixed = {
        collection: {
            "wrapped-fs": {
                "command": "intentguard",
                "args": ["wrap", "--server-name", "wrapped-fs", "--", "node", "fs.js"],
                "env": {"OPENAI_API_KEY": secret_env},
            },
            "raw-git": {
                "command": "uvx",
                "args": ["mcp-server-git"],
            },
            "wrapped-remote": {"url": "http://127.0.0.1:8766/mcp"},
            "raw-remote": {
                "url": f"https://remote.example.test/mcp?api_key={secret_url_tok}"
            },
        }
    }
    raw_text = json.dumps(mixed, indent=2) + "\n"
    cfg_path.write_text(raw_text, encoding="utf-8")

    res = _check_mcp_config(cfg_path)
    assert res.status == "WARN"
    assert res.details["total_servers"] == 4
    assert res.details["wrapped_count"] == 2
    assert res.details["unwrapped_count"] == 2
    assert set(res.details["wrapped_servers"]) == {"wrapped-fs", "wrapped-remote"}
    assert set(res.details["unwrapped_servers"]) == {"raw-git", "raw-remote"}
    assert cfg_path.read_text(encoding="utf-8") == raw_text

    serialized = json.dumps(res.__dict__)
    assert secret_env not in serialized
    assert secret_url_tok not in serialized
    assert "OPENAI_API_KEY" not in serialized

    fully_wrapped_path = tmp_path / "wrapped.json"
    fully_wrapped_path.write_text(
        json.dumps(
            {
                collection: {
                    "fs": {
                        "command": "intentguard",
                        "args": ["wrap", "--server-name", "fs", "--", "node", "fs.js"],
                    },
                    "remote": {"url": "http://127.0.0.1:8766/sse"},
                }
            }
        ),
        encoding="utf-8",
    )
    ok_res = _check_mcp_config(fully_wrapped_path)
    assert ok_res.status == "PASS"

    assert _check_mcp_config(tmp_path / "missing.json").status == "FAIL"
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert _check_mcp_config(bad_json).status == "FAIL"


def test_doctor_never_leaks_tokens_salts_or_sensitive_env_vars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    runtime_dir = tmp_path / "runtime"
    runtime_dir.mkdir(mode=0o700)
    token_secret = "DASHBOARD_TOKEN_SECRET_VALUE_999"
    salt_secret = "CANARY_SALT_SECRET_VALUE_888"
    api_secret = "sk-proj-ENV_API_SECRET_777777777777"
    otel_header_secret = "Bearer OTEL_HEADER_SECRET_666666"
    url_secret = "OTEL_URL_CRED_SECRET_555"

    (runtime_dir / "dashboard.token").write_text(token_secret, encoding="utf-8")
    (tmp_path / ".intentguard").mkdir()
    (tmp_path / ".intentguard" / "canary.salt").write_text(salt_secret, encoding="utf-8")
    db_path = tmp_path / ".intentguard" / "audit.sqlite3"
    with AuditDB(db_path) as db:
        db.record_decision("s", "read_file", "ALLOW", "ok", "CLEAN")

    cfg_path = tmp_path / "mcp.json"
    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "srv": {
                        "command": "node",
                        "args": ["srv.js", f"--token={token_secret}"],
                        "env": {"OPENAI_API_KEY": api_secret},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))
    monkeypatch.setenv("OPENAI_API_KEY", api_secret)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_HEADERS", f"Authorization={otel_header_secret}")
    monkeypatch.setenv(
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        f"https://user:{url_secret}@otel.example.test:4318?auth={url_secret}",
    )

    cli.main(["doctor", "--db", str(db_path), "--config", str(cfg_path)])
    captured_text = capsys.readouterr()
    cli.main(["doctor", "--db", str(db_path), "--config", str(cfg_path), "--json"])
    captured_json = capsys.readouterr()

    combined = (
        captured_text.out
        + captured_text.err
        + captured_json.out
        + captured_json.err
    )
    for secret in (
        token_secret,
        salt_secret,
        api_secret,
        otel_header_secret,
        url_secret,
    ):
        assert secret not in combined
