import json
import sqlite3
from pathlib import Path

import pytest

from intentguard.cli import main
from intentguard.storage.audit_db import AuditDB


@pytest.mark.parametrize("help_flag", ["-h", "--help"])
def test_wrap_help_does_not_require_separator(help_flag: str, capsys) -> None:
    assert main(["wrap", help_flag]) == 0

    output = capsys.readouterr()
    assert "usage: intentguard wrap" in output.out
    assert output.err == ""


def test_audit_verify_cli_returns_zero_for_valid_and_one_for_tampered_chain(
    tmp_path: Path, capsys
) -> None:
    database_path = tmp_path / "audit.sqlite3"
    with AuditDB(database_path) as database:
        database.record_decision(
            "cli-session", "fetch", "ALLOW", "Valid event.", "CLEAN"
        )

    assert main(["audit", "verify", "--db", str(database_path)]) == 0
    assert "1 hash-chained rows verified" in capsys.readouterr().out

    connection = sqlite3.connect(database_path)
    connection.execute("UPDATE audit_logs SET decision = 'DENY' WHERE id = 1")
    connection.commit()
    connection.close()

    assert main(["audit", "verify", "--db", str(database_path)]) == 1
    output = capsys.readouterr()
    assert "row id 1" in output.err
    assert "Event hash does not match" in output.err


def test_audit_verify_cli_rejects_missing_database(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "missing.sqlite3"

    assert main(["audit", "verify", "--db", str(missing)]) == 1
    assert "Audit database does not exist" in capsys.readouterr().err
    assert not missing.exists()


def test_install_and_uninstall_cli_commands(tmp_path: Path, capsys) -> None:
    config_path = tmp_path / "client.json"
    config_path.write_text(
        json.dumps({"mcpServers": {"files": {"command": "node", "args": ["fs.js"]}}}),
        encoding="utf-8",
    )

    assert main(["install", "--config", str(config_path)]) == 0
    assert "installed for 1" in capsys.readouterr().out
    installed = json.loads(config_path.read_text(encoding="utf-8"))
    assert installed["mcpServers"]["files"]["command"] == "intentguard"

    assert main(["uninstall", "--config", str(config_path)]) == 0
    assert "removed from 1" in capsys.readouterr().out
    restored = json.loads(config_path.read_text(encoding="utf-8"))
    assert restored["mcpServers"]["files"] == {"command": "node", "args": ["fs.js"]}
