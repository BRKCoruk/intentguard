"""IntentGuard command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import sqlite3
import sys
import uuid
from pathlib import Path

from intentguard.engine.policy_engine import PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.hitl.dashboard import DashboardApprovalClient, DashboardServer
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


async def _run_wrap(
    target: list[str],
    workspace: Path,
    database_path: Path,
    dashboard_port: int | None,
) -> int:
    dashboard = (
        DashboardServer(database_path, port=dashboard_port)
        if dashboard_port is not None
        else None
    )
    if dashboard is not None:
        await dashboard.start()
    try:
        with AuditDB(database_path) as database:
            engine = PolicyEngine(workspace)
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
            )
    finally:
        if dashboard is not None:
            await dashboard.stop()


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "wrap":
        try:
            separator = arguments.index("--")
        except ValueError:
            print("Usage: intentguard wrap [--dashboard [PORT]] -- <target_command> [arguments...]", file=sys.stderr)
            return 2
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
        wrap_options = wrap_parser.parse_args(arguments[1:separator])
        target = arguments[separator + 1 :]
        if not target:
            print("A target MCP server command is required after '--'.", file=sys.stderr)
            return 2
        workspace = Path.cwd()
        database_path = workspace / ".intentguard" / "audit.sqlite3"
        try:
            return asyncio.run(
                _run_wrap(target, workspace, database_path, wrap_options.dashboard)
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
        if parsed.limit < 1:
            parser.error("--limit must be a positive integer.")
        return _audit_command(parsed.db, parsed.limit)
    try:
        asyncio.run(DashboardServer(parsed.db, port=parsed.port).serve())
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        print(f"IntentGuard dashboard failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
