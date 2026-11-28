import json
from pathlib import Path

import pytest

from intentguard.config_installer import install_config, uninstall_config


@pytest.mark.parametrize("collection", ["mcpServers", "servers"])
def test_install_uninstall_preserves_config_and_is_idempotent(
    tmp_path: Path, collection: str
) -> None:
    config_path = tmp_path / "mcp-config.json"
    original = {
        "inputs": [{"id": "workspace", "type": "promptString"}],
        collection: {
            "filesystem": {
                "type": "stdio",
                "command": "node",
                "args": ["server.js", "C:\\workspace"],
                "env": {"MODE": "safe"},
            },
            "minimal": {"command": "python"},
            "remote": {"type": "http", "url": "https://mcp.example.test"},
        },
        "otherSetting": {"kept": True},
    }
    original_text = json.dumps(original, ensure_ascii=False, indent=2) + "\n"
    config_path.write_text(original_text, encoding="utf-8")

    changed = install_config(
        config_path,
        policy_path="policies/custom.yaml",
        database_path=".intentguard/custom.sqlite3",
        intentguard_bin="ig-test",
    )
    installed = json.loads(config_path.read_text(encoding="utf-8"))
    wrapped = installed[collection]["filesystem"]
    assert changed == 3
    assert Path(f"{config_path}.bak").read_text(encoding="utf-8") == original_text
    assert wrapped["command"] == "ig-test"
    assert wrapped["args"] == [
        "wrap",
        "--server-name",
        "filesystem",
        "--policy",
        "policies/custom.yaml",
        "--db",
        ".intentguard/custom.sqlite3",
        "--",
        "node",
        "server.js",
        "C:\\workspace",
    ]
    assert wrapped["env"] == original[collection]["filesystem"]["env"]
    assert installed[collection]["minimal"]["args"] == [
        "wrap",
        "--server-name",
        "minimal",
        "--policy",
        "policies/custom.yaml",
        "--db",
        ".intentguard/custom.sqlite3",
        "--",
        "python",
    ]
    assert installed[collection]["remote"]["url"] == "http://127.0.0.1:8766/mcp"
    assert installed["inputs"] == original["inputs"]
    assert installed["otherSetting"] == original["otherSetting"]

    assert install_config(
        config_path,
        policy_path="policies/custom.yaml",
        database_path=".intentguard/custom.sqlite3",
        intentguard_bin="ig-test",
    ) == 0
    assert json.loads(config_path.read_text(encoding="utf-8")) == installed

    assert uninstall_config(config_path) == 3
    assert json.loads(config_path.read_text(encoding="utf-8")) == original
    assert uninstall_config(config_path) == 0


def test_install_does_not_wrap_existing_intentguard_command(tmp_path: Path) -> None:
    config_path = tmp_path / "already-wrapped.json"
    config = {
        "mcpServers": {
            "files": {
                "command": "intentguard",
                "args": ["wrap", "--server-name", "files", "--", "node", "server.js"],
            }
        }
    }
    config_path.write_text(json.dumps(config), encoding="utf-8")

    assert install_config(config_path) == 0
    assert not Path(f"{config_path}.bak").exists()
    assert json.loads(config_path.read_text(encoding="utf-8")) == config


@pytest.mark.parametrize("collection", ["mcpServers", "servers"])
def test_install_uninstall_routes_remote_transports_idempotently(
    tmp_path: Path, collection: str
) -> None:
    config_path = tmp_path / "remote-config.json"
    original = {
        collection: {
            "streamable": {
                "type": "http",
                "url": "https://mcp.example.test/api/mcp",
                "headers": {"Authorization": "Bearer config-secret"},
            },
            "legacy": {
                "type": "sse",
                "url": "https://events.example.test/sse?channel=private",
            },
        }
    }
    original_text = json.dumps(original, ensure_ascii=False, indent=2) + "\n"
    config_path.write_text(original_text, encoding="utf-8")

    commands: list[str] = []
    assert install_config(
        config_path,
        policy_path="policies/default_policy.yaml",
        database_path=".intentguard/audit.sqlite3",
        proxy_commands=commands,
    ) == 2
    installed = json.loads(config_path.read_text(encoding="utf-8"))
    assert installed[collection]["streamable"]["url"] == "http://127.0.0.1:8766/mcp"
    assert installed[collection]["legacy"]["url"] == "http://127.0.0.1:8767/sse"
    assert installed[collection]["streamable"]["headers"] == {
        "Authorization": "Bearer config-secret"
    }
    assert Path(f"{config_path}.bak").read_text(encoding="utf-8") == original_text
    assert "--target \"https://mcp.example.test/api/mcp\"" in commands[0]
    assert "--listen 127.0.0.1:8766" in commands[0]
    assert "--allowed-upstream mcp.example.test" in commands[0]
    assert "--target \"https://events.example.test/sse?channel=private\"" in commands[1]
    assert "--listen 127.0.0.1:8767" in commands[1]

    repeated_commands: list[str] = []
    assert install_config(config_path, proxy_commands=repeated_commands) == 0
    assert repeated_commands == [
        command.replace(
            ' --policy "policies/default_policy.yaml" --db ".intentguard/audit.sqlite3"',
            "",
        )
        for command in commands
    ]

    assert uninstall_config(config_path) == 2
    assert json.loads(config_path.read_text(encoding="utf-8")) == original
    assert uninstall_config(config_path) == 0
