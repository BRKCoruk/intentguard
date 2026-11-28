"""Install and remove IntentGuard wrappers in MCP client JSON configuration."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any


_SERVER_COLLECTIONS = ("mcpServers", "servers")


def install_config(
    config_path: str | Path,
    *,
    policy_path: str | Path | None = None,
    database_path: str | Path | None = None,
    intentguard_bin: str = "intentguard",
) -> int:
    """Wrap configured stdio MCP servers and return the number changed."""
    path = Path(config_path)
    if not intentguard_bin:
        raise ValueError("The IntentGuard executable command cannot be empty.")
    content = path.read_text(encoding="utf-8")
    config = _load_object(content, path)
    changed = 0
    for collection_name, servers in _server_collections(config):
        for server_name, entry in servers.items():
            if not isinstance(entry, dict):
                raise ValueError(
                    f"Server '{server_name}' in '{collection_name}' must be an object."
                )
            command = entry.get("command")
            if command is None:
                continue
            if not isinstance(command, str) or not command:
                raise ValueError(f"Server '{server_name}' has an invalid command.")
            old_args = _string_arguments(entry.get("args", []), server_name)
            if _is_wrapped(command, old_args):
                continue

            wrapper_args = ["wrap", "--server-name", server_name]
            if policy_path is not None:
                wrapper_args.extend(["--policy", str(policy_path)])
            if database_path is not None:
                wrapper_args.extend(["--db", str(database_path)])
            wrapper_args.extend(["--", command, *old_args])
            entry["command"] = intentguard_bin
            entry["args"] = wrapper_args
            changed += 1

    if changed:
        backup_path = Path(f"{path}.bak")
        if not backup_path.exists():
            shutil.copy2(path, backup_path)
        _write_config(path, config)
    return changed


def uninstall_config(config_path: str | Path) -> int:
    """Restore wrapped servers and return the number changed."""
    path = Path(config_path)
    config = _load_object(path.read_text(encoding="utf-8"), path)
    backup_path = Path(f"{path}.bak")
    backup_config: dict[str, Any] | None = None
    if backup_path.exists():
        backup_config = _load_object(
            backup_path.read_text(encoding="utf-8"), backup_path
        )
    backup_servers = (
        {
            collection_name: servers
            for collection_name, servers in _server_collections(backup_config)
        }
        if backup_config is not None
        else {}
    )

    changed = 0
    for collection_name, servers in _server_collections(config):
        original_servers = backup_servers.get(collection_name, {})
        for server_name, entry in servers.items():
            if not isinstance(entry, dict):
                continue
            command = entry.get("command")
            if not isinstance(command, str):
                continue
            args = _string_arguments(entry.get("args", []), server_name)
            original = _unwrap(command, args)
            if original is None:
                continue
            old_command, old_args = original
            backup_entry = original_servers.get(server_name)
            if isinstance(backup_entry, dict) and isinstance(
                backup_entry.get("command"), str
            ):
                old_command = backup_entry["command"]
                had_args = "args" in backup_entry
                old_args = _string_arguments(
                    backup_entry.get("args", []), server_name
                )
            else:
                had_args = True
            entry["command"] = old_command
            if had_args:
                entry["args"] = old_args
            else:
                entry.pop("args", None)
            changed += 1

    if changed:
        _write_config(path, config)
    return changed


def _load_object(content: str, path: Path) -> dict[str, Any]:
    try:
        value = json.loads(content)
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON in '{path}': {error}") from error
    if not isinstance(value, dict):
        raise ValueError(f"Configuration root in '{path}' must be a JSON object.")
    return value


def _server_collections(
    config: dict[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    collections: list[tuple[str, dict[str, Any]]] = []
    for key in _SERVER_COLLECTIONS:
        if key not in config:
            continue
        value = config[key]
        if not isinstance(value, dict):
            raise ValueError(f"'{key}' must contain a JSON object.")
        collections.append((key, value))
    if not collections:
        raise ValueError("Configuration must contain 'mcpServers' or 'servers'.")
    return collections


def _string_arguments(value: object, server_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"Server '{server_name}' args must be a list of strings.")
    return list(value)


def _is_wrapped(command: str, args: list[str]) -> bool:
    executable = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if executable in {"intentguard", "intentguard.exe"} and args[:1] == ["wrap"]:
        return True
    if args[:3] == ["-m", "intentguard.cli", "wrap"]:
        return True
    return (
        args[:1] == ["wrap"]
        and "--server-name" in args
        and "--" in args
    )


def _unwrap(command: str, args: list[str]) -> tuple[str, list[str]] | None:
    executable = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if executable in {"intentguard", "intentguard.exe"}:
        if args[:1] != ["wrap"]:
            return None
        wrapper_args = args[1:]
    elif args[:3] == ["-m", "intentguard.cli", "wrap"]:
        wrapper_args = args[3:]
    elif args[:1] == ["wrap"] and "--server-name" in args:
        wrapper_args = args[1:]
    else:
        return None

    try:
        separator = wrapper_args.index("--")
    except ValueError:
        return None
    target = wrapper_args[separator + 1 :]
    if not target:
        return None
    return target[0], target[1:]


def _write_config(path: Path, config: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
