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
    assert changed == 2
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
    assert installed["inputs"] == original["inputs"]
    assert installed["otherSetting"] == original["otherSetting"]

    assert install_config(
        config_path,
        policy_path="policies/custom.yaml",
        database_path=".intentguard/custom.sqlite3",
        intentguard_bin="ig-test",
    ) == 0
    assert json.loads(config_path.read_text(encoding="utf-8")) == installed

    assert uninstall_config(config_path) == 2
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
