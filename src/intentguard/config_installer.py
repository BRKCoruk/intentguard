"""Install and remove IntentGuard wrappers in MCP client JSON configuration."""

from __future__ import annotations

import json
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from intentguard.engine.policy_engine import BUILTIN_PROFILES
from intentguard.sandbox import SANDBOX_MODES, SandboxConfig


_SERVER_COLLECTIONS = ("mcpServers", "servers")


def install_config(
    config_path: str | Path,
    *,
    policy_path: str | Path | None = None,
    profile: str | None = None,
    database_path: str | Path | None = None,
    intentguard_bin: str = "intentguard",
    proxy_port: int = 8766,
    proxy_commands: list[str] | None = None,
    dashboard_port: int | None = None,
    sandbox_mode: str = "off",
    sandbox_no_network: bool = False,
    sandbox_ro: Sequence[str | Path] | None = None,
    sandbox_rw: Sequence[str | Path] | None = None,
) -> int:
    """Wrap stdio servers and route remote HTTP servers through local proxies."""
    path = Path(config_path)
    if policy_path is not None and profile is not None:
        raise ValueError("--policy and --profile cannot be used together.")
    if profile is not None and profile not in BUILTIN_PROFILES:
        raise ValueError(
            f"Unknown policy profile {profile!r}. Choose from: {', '.join(BUILTIN_PROFILES)}."
        )
    if sandbox_mode not in SANDBOX_MODES:
        raise ValueError(
            f"Unknown sandbox mode {sandbox_mode!r}. Choose from: {', '.join(SANDBOX_MODES)}."
        )
    ro_tuple = tuple(str(item) for item in (sandbox_ro or ()))
    rw_tuple = tuple(str(item) for item in (sandbox_rw or ()))
    SandboxConfig(
        mode=sandbox_mode,  # type: ignore[arg-type]
        no_network=sandbox_no_network,
        ro_paths=ro_tuple,
        rw_paths=rw_tuple,
    )
    if not intentguard_bin:
        raise ValueError("The IntentGuard executable command cannot be empty.")
    if not 0 < proxy_port < 65536:
        raise ValueError("The proxy starting port must be between 1 and 65535.")
    if dashboard_port is not None and not 0 < dashboard_port < 65536:
        raise ValueError("The dashboard port must be between 1 and 65535.")
    content = path.read_text(encoding="utf-8")
    config = _load_object(content, path)
    backup_path = Path(f"{path}.bak")
    backup_config = (
        _load_object(backup_path.read_text(encoding="utf-8"), backup_path)
        if backup_path.exists()
        else None
    )
    backup_servers = (
        {
            collection_name: servers
            for collection_name, servers in _server_collections(backup_config)
        }
        if backup_config is not None
        else {}
    )
    used_ports = {
        port
        for _, servers in _server_collections(config)
        for entry in servers.values()
        if isinstance(entry, dict)
        and isinstance(entry.get("url"), str)
        and (local_proxy := _local_proxy_url(entry["url"])) is not None
        for port, _ in [local_proxy]
    }
    if dashboard_port is not None:
        used_ports.add(dashboard_port)
    next_port = proxy_port
    changed = 0
    for collection_name, servers in _server_collections(config):
        for server_name, entry in servers.items():
            if not isinstance(entry, dict):
                raise ValueError(
                    f"Server '{server_name}' in '{collection_name}' must be an object."
                )
            command = entry.get("command")
            if command is not None:
                if not isinstance(command, str) or not command:
                    raise ValueError(f"Server '{server_name}' has an invalid command.")
                old_args = _string_arguments(entry.get("args", []), server_name)
                if _is_wrapped(command, old_args):
                    continue

                wrapper_args = ["wrap", "--server-name", server_name]
                if dashboard_port is not None:
                    wrapper_args.extend(["--dashboard", str(dashboard_port)])
                if policy_path is not None:
                    wrapper_args.extend(["--policy", str(policy_path)])
                elif profile is not None:
                    wrapper_args.extend(["--profile", profile])
                if database_path is not None:
                    wrapper_args.extend(["--db", str(database_path)])
                if sandbox_mode != "off":
                    wrapper_args.extend(["--sandbox", sandbox_mode])
                    if sandbox_no_network:
                        wrapper_args.append("--sandbox-no-network")
                    for ro_path in ro_tuple:
                        wrapper_args.extend(["--sandbox-ro", ro_path])
                    for rw_path in rw_tuple:
                        wrapper_args.extend(["--sandbox-rw", rw_path])
                wrapper_args.extend(["--", command, *old_args])
                entry["command"] = intentguard_bin
                entry["args"] = wrapper_args
                changed += 1
                continue

            remote_url = entry.get("url")
            if not isinstance(remote_url, str):
                continue
            backup_entry = backup_servers.get(collection_name, {}).get(server_name)
            existing_proxy = _local_proxy_url(remote_url)
            if existing_proxy is not None:
                port, _ = existing_proxy
                if dashboard_port is not None and port == dashboard_port:
                    raise ValueError(
                        f"Existing local proxy port {port} for '{server_name}' "
                        f"conflicts with --dashboard {dashboard_port}."
                    )
                if (
                    proxy_commands is not None
                    and isinstance(backup_entry, dict)
                    and isinstance(backup_entry.get("url"), str)
                ):
                    original_endpoint = _remote_endpoint(backup_entry["url"])
                    if original_endpoint is not None:
                        proxy_commands.append(
                            _proxy_command(
                                backup_entry["url"],
                                port,
                                policy_path,
                                database_path,
                                original_endpoint[1],
                                dashboard_port=dashboard_port,
                                profile=profile,
                            )
                        )
                continue

            endpoint = _remote_endpoint(remote_url)
            if endpoint is None:
                continue
            while next_port in used_ports and next_port < 65536:
                next_port += 1
            if next_port >= 65536:
                raise ValueError("No available loopback ports remain for MCP proxies.")
            port = next_port
            next_port += 1
            used_ports.add(port)
            local_path, hostname = endpoint
            entry["url"] = f"http://127.0.0.1:{port}{local_path}"
            if proxy_commands is not None:
                proxy_commands.append(
                    _proxy_command(
                        remote_url,
                        port,
                        policy_path,
                        database_path,
                        hostname,
                        dashboard_port=dashboard_port,
                        profile=profile,
                    )
                )
            changed += 1

    if changed:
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
            backup_entry = original_servers.get(server_name)
            current_url = entry.get("url")
            if (
                isinstance(current_url, str)
                and _local_proxy_url(current_url) is not None
                and isinstance(backup_entry, dict)
                and isinstance(backup_entry.get("url"), str)
                and _remote_endpoint(backup_entry["url"]) is not None
            ):
                entry["url"] = backup_entry["url"]
                changed += 1
            command = entry.get("command")
            if not isinstance(command, str):
                continue
            args = _string_arguments(entry.get("args", []), server_name)
            original = _unwrap(command, args)
            if original is None:
                continue
            old_command, old_args = original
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


def _remote_endpoint(url: str) -> tuple[str, str] | None:
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        parsed.port
    except ValueError as error:
        raise ValueError("A remote MCP URL is invalid.") from error
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("Remote MCP URL must be HTTP(S) without credentials or fragments.")
    path = parsed.path.rstrip("/")
    local_path = "/sse" if path.endswith("/sse") else "/mcp"
    return local_path, hostname


def _local_proxy_url(url: str) -> tuple[int, str] | None:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme.lower() != "http"
        or parsed.hostname != "127.0.0.1"
        or port is None
        or parsed.path not in {"/mcp", "/sse"}
        or parsed.query
        or parsed.fragment
    ):
        return None
    return port, parsed.path


def _proxy_command(
    target_url: str,
    port: int,
    policy_path: str | Path | None,
    database_path: str | Path | None,
    allowed_host: str | None = None,
    *,
    dashboard_port: int | None = None,
    profile: str | None = None,
) -> str:
    quoted_target = '"' + target_url.replace('"', '\\"') + '"'
    command = (
        f"intentguard proxy --target {quoted_target} "
        f"--listen 127.0.0.1:{port}"
    )
    if allowed_host is not None:
        command += f" --allowed-upstream {allowed_host}"
    if dashboard_port is not None:
        command += f" --dashboard {dashboard_port}"
    if policy_path is not None:
        command += f' --policy "{policy_path}"'
    elif profile is not None:
        command += f" --profile {profile}"
    if database_path is not None:
        command += f' --db "{database_path}"'
    return command


def _write_config(path: Path, config: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
