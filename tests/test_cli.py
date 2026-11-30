import asyncio
import json
import socket
import sqlite3
import sys
import tomllib
from pathlib import Path

import httpx
import pytest

from intentguard import __version__
from intentguard import cli
from intentguard.cli import main
from intentguard.hitl.dashboard import dashboard_token_path
from intentguard.storage.audit_db import AuditDB


def test_package_version_matches_release_050() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    changelog = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")

    assert __version__ == "0.5.0"
    assert pyproject["project"]["version"] == __version__
    assert "## [0.5.0]" in changelog


@pytest.mark.parametrize("help_flag", ["-h", "--help"])
def test_wrap_help_does_not_require_separator(help_flag: str, capsys) -> None:
    assert main(["wrap", help_flag]) == 0

    output = capsys.readouterr()
    assert "usage: intentguard wrap" in output.out
    assert output.err == ""


def test_proxy_help_exposes_http_transport_options(capsys) -> None:
    with pytest.raises(SystemExit) as result:
        main(["proxy", "--help"])

    assert result.value.code == 0
    output = capsys.readouterr()
    assert "--target" in output.out
    assert "--allowed-upstream" in output.out
    assert "127.0.0.1:8766" in output.out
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


@pytest.mark.parametrize("collection", ["mcpServers", "servers"])
def test_install_and_uninstall_cli_remote_urls(
    tmp_path: Path, capsys, collection: str
) -> None:
    config_path = tmp_path / "remote-client.json"
    original = {
        collection: {
            "remote": {
                "type": "http",
                "url": "https://mcp.example.test/mcp?tenant=private",
            }
        }
    }
    config_path.write_text(json.dumps(original), encoding="utf-8")

    assert main(["install", "--config", str(config_path)]) == 0
    install_output = capsys.readouterr().out
    installed = json.loads(config_path.read_text(encoding="utf-8"))
    assert installed[collection]["remote"]["url"] == "http://127.0.0.1:8766/mcp"
    assert "--target \"https://mcp.example.test/mcp?tenant=private\"" in install_output
    assert "--listen 127.0.0.1:8766" in install_output

    assert main(["install", "--config", str(config_path)]) == 0
    assert "127.0.0.1:8766" in capsys.readouterr().out
    assert main(["uninstall", "--config", str(config_path)]) == 0
    assert json.loads(config_path.read_text(encoding="utf-8")) == original


def test_wrap_and_proxy_help_expose_dashboard_connect(capsys) -> None:
    assert main(["wrap", "--help"]) == 0
    wrap_help = capsys.readouterr().out
    assert "--dashboard-connect" in wrap_help

    with pytest.raises(SystemExit) as result:
        main(["proxy", "--help"])
    assert result.value.code == 0
    proxy_help = capsys.readouterr().out
    assert "--dashboard-connect" in proxy_help

    with pytest.raises(SystemExit) as mutex_wrap:
        main(["wrap", "--dashboard", "8765", "--dashboard-connect", "8765", "--", "echo"])
    assert mutex_wrap.value.code == 2

    with pytest.raises(SystemExit) as mutex_proxy:
        main(
            [
                "proxy",
                "--target",
                "https://mcp.example.test/mcp",
                "--dashboard",
                "8765",
                "--dashboard-connect",
                "8765",
            ]
        )
    assert mutex_proxy.value.code == 2


def test_install_cli_dashboard_flag_and_uninstall(tmp_path: Path, capsys) -> None:
    config_path = tmp_path / "cli-dashboard.json"
    original = {
        "mcpServers": {
            "files": {"command": "node", "args": ["fs.js"]},
            "remote": {"type": "http", "url": "https://mcp.example.test/mcp"},
        }
    }
    config_path.write_text(json.dumps(original), encoding="utf-8")

    assert (
        main(["install", "--config", str(config_path), "--dashboard", "8765"]) == 0
    )
    output = capsys.readouterr().out
    installed = json.loads(config_path.read_text(encoding="utf-8"))
    assert installed["mcpServers"]["files"]["args"] == [
        "wrap",
        "--server-name",
        "files",
        "--dashboard",
        "8765",
        "--",
        "node",
        "fs.js",
    ]
    assert "--dashboard 8765" in output

    assert main(["uninstall", "--config", str(config_path)]) == 0
    assert json.loads(config_path.read_text(encoding="utf-8")) == original


def test_wrap_shared_dashboard_two_processes_and_connect_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    runtime_dir = tmp_path / "runtime"
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))
    monkeypatch.chdir(tmp_path)
    database_path = tmp_path / ".intentguard" / "audit.sqlite3"
    with socket.socket() as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        port = port_socket.getsockname()[1]

    async def scenario() -> None:
        first_ready = asyncio.Event()
        release_first = asyncio.Event()
        seen_clients: list[object] = []

        async def fake_stdio_proxy(
            command,
            engine,
            workspace,
            audit_db,
            provenance,
            scope,
            *,
            event_publisher=None,
            dashboard_approval=None,
            server_name=None,
        ) -> int:
            seen_clients.append(dashboard_approval)
            assert event_publisher is not None
            await event_publisher(
                {
                    "type": "session",
                    "session_id": f"{server_name}-session",
                    "state": "CLEAN",
                }
            )
            if server_name == "primary":
                first_ready.set()
                await release_first.wait()
            return 0

        monkeypatch.setattr(cli, "run_stdio_proxy", fake_stdio_proxy)
        primary_task = asyncio.create_task(
            cli._run_wrap(
                ["echo", "one"],
                tmp_path,
                database_path,
                port,
                server_name="primary",
            )
        )
        await first_ready.wait()
        token_file = dashboard_token_path(workspace=tmp_path, database_path=database_path)
        primary_token = token_file.read_text(encoding="utf-8")

        secondary_code = await cli._run_wrap(
            ["echo", "two"],
            tmp_path,
            database_path,
            port,
            server_name="secondary",
        )
        assert secondary_code == 0
        # Secondary process exiting must not remove primary dashboard's token
        assert token_file.is_file()
        assert token_file.read_text(encoding="utf-8") == primary_token

        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as client:
            state = (
                await client.get(
                    "/api/state", headers={"X-IntentGuard-Token": primary_token}
                )
            ).json()
        assert {item["session_id"] for item in state["sessions"]} == {
            "primary-session",
            "secondary-session",
        }

        release_first.set()
        assert await primary_task == 0
        assert not token_file.exists()
        assert len(seen_clients) == 2

    asyncio.run(scenario())

    # Fail-closed when --dashboard-connect targets an unserved port
    with socket.socket() as unused_sock:
        unused_sock.bind(("127.0.0.1", 0))
        unused_port = unused_sock.getsockname()[1]

    exit_code = main(
        [
            "wrap",
            "--dashboard-connect",
            str(unused_port),
            "--db",
            str(database_path),
            "--",
            sys.executable,
            "-c",
            "pass",
        ]
    )
    assert exit_code == 1
    assert "IntentGuard wrap failed" in capsys.readouterr().err


def test_http_proxy_shared_dashboard_and_connect_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from intentguard.hitl.dashboard import DashboardServer, DashboardUnavailable

    runtime_dir = tmp_path / "runtime"
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))
    database_path = tmp_path / ".intentguard" / "audit.sqlite3"
    with socket.socket() as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        port = port_socket.getsockname()[1]

    async def scenario() -> None:
        server = DashboardServer(database_path, port=port, workspace=tmp_path)
        await server.start()
        token_file = server.token_path
        primary_token = server.hub.csrf_token
        captured: dict[str, object] = {}

        async def fake_serve_http_proxy(app, host: str, listen_port: int) -> None:
            captured["app"] = app
            captured["host"] = host
            captured["port"] = listen_port

        monkeypatch.setattr(cli, "serve_http_proxy", fake_serve_http_proxy)
        try:
            await cli._run_http_proxy(
                "https://mcp.example.test/mcp",
                "127.0.0.1",
                8766,
                tmp_path,
                database_path,
                port,
                None,
                "remote-mcp",
                ["mcp.example.test"],
            )
            assert captured["host"] == "127.0.0.1"
            assert captured["port"] == 8766
            assert token_file.is_file()
            assert token_file.read_text(encoding="utf-8") == primary_token
        finally:
            await server.stop()

        with pytest.raises(DashboardUnavailable):
            await cli._run_http_proxy(
                "https://mcp.example.test/mcp",
                "127.0.0.1",
                8766,
                tmp_path,
                database_path,
                None,
                None,
                "remote-mcp",
                ["mcp.example.test"],
                dashboard_connect_port=port,
            )

    asyncio.run(scenario())


def test_policy_check_cli_validates_schema_and_warnings(tmp_path: Path, capsys) -> None:
    # Default policy passes with 0 and no warnings
    assert main(["policy", "check"]) == 0
    default_out = capsys.readouterr()
    assert "Policy valid" in default_out.out
    assert "WARNING" not in default_out.out
    assert default_out.err == ""

    # Valid custom policy passes
    valid_policy = tmp_path / "valid.yaml"
    valid_policy.write_text(
        "no_access_paths:\n  - '.intentguard/**'\nallowed_domains:\n  - api.github.com\n",
        encoding="utf-8",
    )
    assert main(["policy", "check", "--policy", str(valid_policy)]) == 0
    assert "Policy valid" in capsys.readouterr().out

    # Unknown subkeys fail with exit code 1
    for bad_content in (
        "shell_guard:\n  bogus: 1\n",
        "tool_pinning:\n  bogus: 1\n",
        "cross_server_taint:\n  bogus: 1\n",
        "allowed_domains:\n  - https://api.github.com\n",
    ):
        bad_policy = tmp_path / "bad.yaml"
        bad_policy.write_text(bad_content, encoding="utf-8")
        assert main(["policy", "check", "--policy", str(bad_policy)]) == 1
        err_out = capsys.readouterr()
        assert err_out.err.strip() != ""

    # YAML syntax error and missing file fail with 1
    syntax_err = tmp_path / "syntax.yaml"
    syntax_err.write_text("shell_guard: [\n", encoding="utf-8")
    assert main(["policy", "check", "--policy", str(syntax_err)]) == 1
    assert capsys.readouterr().err.strip() != ""

    assert main(["policy", "check", "--policy", str(tmp_path / "missing.yaml")]) == 1
    assert capsys.readouterr().err.strip() != ""

    # Warnings: overly broad pattern, empty no_access_paths, overlapping domains
    warn_policy = tmp_path / "warn.yaml"
    warn_policy.write_text(
        """
no_access_paths: []
sensitive_file_patterns:
  - "*token*"
allowed_domains:
  - "*.github.com"
  - "api.github.com"
""",
        encoding="utf-8",
    )
    assert main(["policy", "check", "--policy", str(warn_policy)]) == 0
    warn_out = capsys.readouterr()
    assert "WARNING" in warn_out.out
    assert "*token*" in warn_out.out
    assert "no_access_paths" in warn_out.out
    assert "api.github.com" in warn_out.out


def test_policy_explain_cli_matches_engine_evaluate_across_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from intentguard.engine.policy_engine import PolicyEngine, PolicyRequest
    from intentguard.engine.state import TaintState

    monkeypatch.chdir(tmp_path)
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        """
no_access_paths:
  - ".intentguard/**"
sensitive_file_patterns:
  - "*.env*"
external_network_tools:
  - "fetch*"
allowed_domains:
  - "api.github.com"
per_server_overrides:
  github:
    allowed_domains:
      - "api.github.com"
  strict:
    allowed_domains:
      - "docs.python.org"
""",
        encoding="utf-8",
    )

    for state_name in ("CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"):
        engine = PolicyEngine(tmp_path, policy_path=policy_file)
        if state_name == "UNTRUSTED_INPUT":
            engine.state.mark_untrusted("s")
        elif state_name == "SECRET_TAINT":
            engine.state.mark_secret("s")

        expected_decision, expected_reason = engine.evaluate(
            PolicyRequest(
                scope="s",
                action="tool_call",
                tool_name="fetch",
                outbound={"url": "https://api.github.com/repos"},
                server_name="github",
            )
        )

        exit_code = main(
            [
                "policy",
                "explain",
                "--policy",
                str(policy_file),
                "--tool",
                "fetch",
                "--action",
                "tool_call",
                "--args",
                '{"url": "https://api.github.com/repos"}',
                "--state",
                state_name,
                "--server-name",
                "github",
                "--json",
            ]
        )
        assert exit_code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["decision"] == expected_decision.value
        assert payload["reason"] == expected_reason
        assert payload["state"] == state_name
        assert payload["server_name"] == "github"
        assert payload["server_override_applied"] is True

    # Human-readable output + disallowed domain under CLEAN + shell + annotations
    assert (
        main(
            [
                "policy",
                "explain",
                "--policy",
                str(policy_file),
                "--tool",
                "fetch",
                "--args",
                '{"url": "https://evil.example/exfil"}',
                "--state",
                "CLEAN",
                "--server-name",
                "github",
            ]
        )
        == 0
    )
    text_out = capsys.readouterr().out
    assert "DENY" in text_out

    assert (
        main(
            [
                "policy",
                "explain",
                "--policy",
                str(policy_file),
                "--tool",
                "custom_sync",
                "--annotations",
                '{"openWorldHint": true}',
                "--args",
                '{"url": "https://api.github.com/repos"}',
                "--state",
                "CLEAN",
                "--json",
            ]
        )
        == 0
    )
    ann_payload = json.loads(capsys.readouterr().out)
    assert ann_payload["decision"] == "ASK_USER"

    assert (
        main(
            [
                "policy",
                "explain",
                "--policy",
                str(policy_file),
                "--tool",
                "bash",
                "--action",
                "shell",
                "--command",
                "pytest -q",
                "--state",
                "SECRET_TAINT",
                "--json",
            ]
        )
        == 0
    )
    shell_payload = json.loads(capsys.readouterr().out)
    assert shell_payload["decision"] == "DENY"

    # Invalid JSON args/annotations fail with 1
    assert (
        main(["policy", "explain", "--tool", "fetch", "--args", "{bad"])
        == 1
    )
    assert capsys.readouterr().err.strip() != ""
    assert (
        main(["policy", "explain", "--tool", "fetch", "--annotations", "[]"])
        == 1
    )
    assert capsys.readouterr().err.strip() != ""
    assert not (tmp_path / ".intentguard").exists()
