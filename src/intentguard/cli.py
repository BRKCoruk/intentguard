"""IntentGuard command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import sqlite3
import sys
import uuid
from pathlib import Path

from intentguard.config_installer import install_config, uninstall_config
from intentguard.engine.policy_engine import PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.hitl.dashboard import DashboardApprovalClient, DashboardServer
from intentguard.proxy.http_streamable import (
    create_http_proxy_app,
    parse_listen_address,
    serve_http_proxy,
)
from intentguard.proxy.mcp_stdio import run_stdio_proxy
from intentguard.storage.audit_db import AuditDB


def _audit_command(database_path: Path, limit: int) -> int:
    try:
        with AuditDB(database_path) as database:
            for record in reversed(database.recent(limit)):
                print(
                    f"{record.timestamp} session={record.session_id} "
                    f"tool={record.tool_name} decision={record.decision} "
                    f"state={record.session_state} reason={record.reason}"
                )
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"IntentGuard audit failed: {error}", file=sys.stderr)
        return 1
    return 0


def _audit_verify_command(database_path: Path) -> int:
    try:
        if not database_path.is_file():
            raise FileNotFoundError(
                f"Audit database does not exist: {database_path}"
            )
        with AuditDB(database_path) as database:
            result = database.verify_audit_chain()
        if result["valid"]:
            print(
                "Audit chain valid: "
                f"{result['verified_rows']} hash-chained rows verified; "
                f"{result['legacy_rows']} legacy rows."
            )
            return 0
        print(
            f"Audit chain invalid at row id {result['broken_at_id']}: "
            f"{result['error']}",
            file=sys.stderr,
        )
        return 1
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"IntentGuard audit verification failed: {error}", file=sys.stderr)
        return 1


async def _run_wrap(
    target: list[str],
    workspace: Path,
    database_path: Path,
    dashboard_port: int | None,
    server_name: str | None = None,
    policy_path: Path | None = None,
) -> int:
    dashboard = (
        DashboardServer(database_path, port=dashboard_port, workspace=workspace)
        if dashboard_port is not None
        else None
    )
    if dashboard is not None:
        await dashboard.start()
    try:
        with AuditDB(database_path) as database:
            engine = PolicyEngine(
                workspace, policy_path=policy_path, audit_db_path=database_path
            )
            provenance = ProvenanceTracker(workspace, database)
            approval_client = (
                DashboardApprovalClient(
                    dashboard.port,
                    dashboard.hub.csrf_token,
                )
                if dashboard is not None
                else None
            )
            return await run_stdio_proxy(
                target,
                engine,
                str(workspace),
                database,
                provenance,
                scope=str(uuid.uuid4()),
                event_publisher=(
                    dashboard.hub.publish_event if dashboard is not None else None
                ),
                dashboard_approval=approval_client,
                server_name=server_name,
            )
    finally:
        if dashboard is not None:
            await dashboard.stop()


async def _run_http_proxy(
    target_url: str,
    host: str,
    port: int,
    workspace: Path,
    database_path: Path,
    dashboard_port: int | None,
    policy_path: Path | None,
    server_name: str | None,
    allowed_upstream: list[str] | None,
) -> None:
    dashboard = (
        DashboardServer(database_path, port=dashboard_port, workspace=workspace)
        if dashboard_port is not None
        else None
    )
    if dashboard is not None:
        await dashboard.start()
    try:
        with AuditDB(database_path) as database:
            engine = PolicyEngine(
                workspace, policy_path=policy_path, audit_db_path=database_path
            )
            provenance = ProvenanceTracker(workspace, database)
            approval_client = (
                DashboardApprovalClient(
                    dashboard.port,
                    dashboard.hub.csrf_token,
                )
                if dashboard is not None
                else None
            )
            app = create_http_proxy_app(
                engine,
                workspace,
                database,
                provenance,
                target_url,
                server_name=server_name,
                dashboard_approval=approval_client,
                allowed_upstream=allowed_upstream,
            )
            await serve_http_proxy(app, host, port)
    finally:
        if dashboard is not None:
            await dashboard.stop()


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "wrap":
        wrap_parser = argparse.ArgumentParser(prog="intentguard wrap")
        wrap_parser.add_argument(
            "--dashboard",
            nargs="?",
            const=8765,
            default=None,
            type=int,
            metavar="PORT",
            help="Run the local monitoring dashboard (default port 8765).",
        )
        wrap_parser.add_argument(
            "--server-name",
            help="Readable name for this wrapped MCP server.",
        )
        wrap_parser.add_argument(
            "--policy",
            type=Path,
            help="Policy YAML file to load instead of the default policy.",
        )
        wrap_parser.add_argument(
            "--db",
            type=Path,
            help="SQLite audit database path.",
        )
        try:
            separator = arguments.index("--")
        except ValueError:
            if any(argument in {"-h", "--help"} for argument in arguments[1:]):
                wrap_parser.print_help()
                return 0
            print(
                "Usage: intentguard wrap [--dashboard [PORT]] "
                "[--server-name NAME] [--policy PATH] [--db PATH] "
                "-- <target_command> [arguments...]",
                file=sys.stderr,
            )
            return 2
        if any(
            argument in {"-h", "--help"}
            for argument in arguments[1:separator]
        ):
            wrap_parser.print_help()
            return 0
        wrap_options = wrap_parser.parse_args(arguments[1:separator])
        target = arguments[separator + 1 :]
        if not target:
            print("A target MCP server command is required after '--'.", file=sys.stderr)
            return 2
        workspace = Path.cwd()
        database_path = (
            wrap_options.db
            if wrap_options.db is not None
            else workspace / ".intentguard" / "audit.sqlite3"
        )
        try:
            run_args = (
                target,
                workspace,
                database_path,
                wrap_options.dashboard,
                wrap_options.server_name,
            )
            if wrap_options.policy is None:
                coroutine = _run_wrap(*run_args)
            else:
                coroutine = _run_wrap(*run_args, policy_path=wrap_options.policy)
            return asyncio.run(
                coroutine
            )
        except (OSError, RuntimeError, sqlite3.Error, ValueError) as error:
            print(f"IntentGuard wrap failed: {error}", file=sys.stderr)
            return 1

    parser = argparse.ArgumentParser(prog="intentguard")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)
    audit_parser = subparsers.add_parser("audit", help="List recent policy decisions.")
    audit_parser.add_argument(
        "--db",
        type=Path,
        default=Path(".intentguard") / "audit.sqlite3",
        help="SQLite audit database path.",
    )
    audit_parser.add_argument("--limit", type=int, default=20)
    audit_actions = audit_parser.add_subparsers(dest="audit_action")
    verify_parser = audit_actions.add_parser(
        "verify", help="Verify the cryptographic audit hash chain."
    )
    verify_parser.add_argument(
        "--db",
        type=Path,
        default=Path(".intentguard") / "audit.sqlite3",
        help="SQLite audit database path.",
    )
    install_parser = subparsers.add_parser(
        "install",
        help="Wrap stdio servers and configure remote MCP proxies.",
    )
    install_parser.add_argument("--config", type=Path, required=True)
    install_parser.add_argument("--policy", type=Path)
    install_parser.add_argument("--db", type=Path)
    install_parser.add_argument("--intentguard-bin", default="intentguard")
    install_parser.add_argument(
        "--proxy-port",
        type=int,
        default=8766,
        help="Starting loopback port for remote MCP proxies (default: 8766).",
    )
    uninstall_parser = subparsers.add_parser(
        "uninstall",
        help="Restore stdio commands and remote URLs in a client configuration.",
    )
    uninstall_parser.add_argument("--config", type=Path, required=True)
    proxy_parser = subparsers.add_parser(
        "proxy", help="Proxy and inspect an upstream Streamable HTTP MCP server."
    )
    proxy_parser.add_argument("--target", required=True, help="Upstream MCP HTTP URL.")
    proxy_parser.add_argument(
        "--listen",
        default="127.0.0.1:8766",
        metavar="HOST:PORT",
        help="Local listening address (default: 127.0.0.1:8766).",
    )
    proxy_parser.add_argument("--policy", type=Path)
    proxy_parser.add_argument(
        "--db",
        type=Path,
        default=Path(".intentguard") / "audit.sqlite3",
        help="SQLite audit database path.",
    )
    proxy_parser.add_argument(
        "--dashboard",
        nargs="?",
        const=8765,
        default=None,
        type=int,
        metavar="PORT",
        help="Run the local HITL dashboard (default port 8765).",
    )
    proxy_parser.add_argument("--server-name", help="Readable upstream server name.")
    proxy_parser.add_argument(
        "--allowed-upstream",
        action="append",
        metavar="HOST",
        help="Allowed upstream hostname pattern; may be supplied more than once.",
    )
    dashboard_parser = subparsers.add_parser(
        "dashboard", help="Run the local security monitoring dashboard."
    )
    dashboard_parser.add_argument("--port", type=int, default=8765)
    dashboard_parser.add_argument(
        "--db",
        type=Path,
        default=Path(".intentguard") / "audit.sqlite3",
        help="SQLite audit database path.",
    )
    parsed = parser.parse_args(arguments)
    if parsed.subcommand == "audit":
        if parsed.audit_action == "verify":
            return _audit_verify_command(parsed.db)
        if parsed.limit < 1:
            parser.error("--limit must be a positive integer.")
        return _audit_command(parsed.db, parsed.limit)
    if parsed.subcommand == "install":
        proxy_commands: list[str] = []
        try:
            changed = install_config(
                parsed.config,
                policy_path=parsed.policy,
                database_path=parsed.db,
                intentguard_bin=parsed.intentguard_bin,
                proxy_port=parsed.proxy_port,
                proxy_commands=proxy_commands,
            )
        except (OSError, ValueError) as error:
            print(f"IntentGuard install failed: {error}", file=sys.stderr)
            return 1
        print(f"IntentGuard installed for {changed} MCP server(s).")
        if proxy_commands:
            print("Run these commands to start the remote MCP proxies:")
            for command in proxy_commands:
                print(f"  {command}")
        return 0
    if parsed.subcommand == "uninstall":
        try:
            changed = uninstall_config(parsed.config)
        except (OSError, ValueError) as error:
            print(f"IntentGuard uninstall failed: {error}", file=sys.stderr)
            return 1
        print(f"IntentGuard removed from {changed} MCP server(s).")
        return 0
    if parsed.subcommand == "proxy":
        try:
            host, port = parse_listen_address(parsed.listen)
            asyncio.run(
                _run_http_proxy(
                    parsed.target,
                    host,
                    port,
                    Path.cwd(),
                    parsed.db,
                    parsed.dashboard,
                    parsed.policy,
                    parsed.server_name,
                    parsed.allowed_upstream,
                )
            )
        except (OSError, RuntimeError, sqlite3.Error, ValueError) as error:
            print(f"IntentGuard HTTP proxy failed: {error}", file=sys.stderr)
            return 1
        return 0
    try:
        asyncio.run(
            DashboardServer(parsed.db, port=parsed.port, workspace=Path.cwd()).serve()
        )
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        print(f"IntentGuard dashboard failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
