"""IntentGuard command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import sys
import uuid
from pathlib import Path
from typing import TypedDict

from intentguard import __version__
from intentguard.engine.policy_engine import BUILTIN_PROFILES, PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.hitl.dashboard import DashboardServer, acquire_dashboard
from intentguard.policy_cli import (
    run_policy_check,
    run_policy_explain,
)
from intentguard.proxy.http_streamable import (
    create_http_proxy_app,
    parse_listen_address,
    serve_http_proxy,
)
from intentguard.proxy.mcp_stdio import run_stdio_proxy
from intentguard.storage.audit_db import AuditDB, redact_sensitive_data


class _RunWrapKwargs(TypedDict, total=False):
    policy_path: Path | None
    profile: str | None
    dashboard_connect_port: int | None


def _open_readonly_audit_db(database_path: Path) -> AuditDB:
    if database_path.is_symlink():
        raise ValueError(f"Audit database path must not be a symlink: {database_path}")
    if not database_path.is_file():
        raise FileNotFoundError(f"Audit database does not exist: {database_path}")
    return AuditDB(database_path, read_only=True)


def _audit_command(database_path: Path, limit: int, *, as_json: bool = False) -> int:
    try:
        with _open_readonly_audit_db(database_path) as database:
            records = list(reversed(database.recent(limit)))
        if as_json:
            payload = [
                redact_sensitive_data(
                    {
                        "id": record.id,
                        "timestamp": record.timestamp,
                        "session_id": record.session_id,
                        "server_name": record.server_name,
                        "transport": record.transport,
                        "tool_name": record.tool_name,
                        "decision": record.decision,
                        "reason": record.reason,
                        "session_state_before": record.session_state_before,
                        "session_state_after": record.session_state_after,
                        "event_hash": record.event_hash,
                    }
                )
                for record in records
            ]
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        for record in records:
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
        with _open_readonly_audit_db(database_path) as database:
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


def _session_reset_command(
    database_path: Path,
    *,
    session_id: str | None = None,
    reset_all: bool = False,
    confirm: bool = False,
    reason: str | None = None,
) -> int:
    if not confirm:
        print(
            "Refusing to reset session taint without --confirm. "
            "Pass --confirm to explicitly acknowledge resetting taint and clearing shared canaries.",
            file=sys.stderr,
        )
        return 2
    try:
        if not database_path.is_file():
            raise FileNotFoundError(
                f"Audit database does not exist: {database_path}"
            )
        with AuditDB(database_path) as database:
            result = database.reset_taint_session(
                session_id=session_id,
                reset_all=(reset_all or session_id is None),
                reason=reason or "Human-initiated CLI session reset.",
                actor="cli",
            )
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"IntentGuard session reset failed: {error}", file=sys.stderr)
        return 1
    print(
        f"Session taint reset to {result['new_taint']} "
        f"(scope={'ALL' if result['reset_all'] else result['session_id']}, "
        f"previous={result['previous_taint']}, "
        f"cleared_canaries={result['cleared_canaries']}, "
        f"audit_id={result['audit_id']})."
    )
    return 0


async def _run_wrap(
    target: list[str],
    workspace: Path,
    database_path: Path,
    dashboard_port: int | None,
    server_name: str | None = None,
    policy_path: Path | None = None,
    dashboard_connect_port: int | None = None,
    profile: str | None = None,
) -> int:
    if policy_path is not None and profile is not None:
        raise ValueError("--policy and --profile cannot be used together.")
    if dashboard_port is not None and dashboard_connect_port is not None:
        raise ValueError("--dashboard and --dashboard-connect cannot be used together.")
    dashboard_conn = None
    try:
        target_dashboard_port = (
            dashboard_connect_port if dashboard_connect_port is not None else dashboard_port
        )
        if target_dashboard_port is not None:
            dashboard_conn = await acquire_dashboard(
                database_path,
                target_dashboard_port,
                workspace=workspace,
                connect_only=(dashboard_connect_port is not None),
                record_audit=False,
            )
        with AuditDB(database_path) as database:
            engine = PolicyEngine(
                workspace,
                policy_path=policy_path,
                profile=profile,
                audit_db_path=database_path,
            )
            provenance = ProvenanceTracker(workspace, database)
            wrap_kwargs: dict[str, object] = {
                "scope": str(uuid.uuid4()),
                "event_publisher": (
                    dashboard_conn.event_publisher
                    if dashboard_conn is not None
                    else None
                ),
                "dashboard_approval": (
                    dashboard_conn.approval_client
                    if dashboard_conn is not None
                    else None
                ),
                "server_name": server_name,
            }
            return await run_stdio_proxy(
                target,
                engine,
                str(workspace),
                database,
                provenance,
                **wrap_kwargs,  # type: ignore[arg-type]
            )
    finally:
        if dashboard_conn is not None:
            await dashboard_conn.close()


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
    dashboard_connect_port: int | None = None,
    profile: str | None = None,
) -> None:
    if policy_path is not None and profile is not None:
        raise ValueError("--policy and --profile cannot be used together.")
    if dashboard_port is not None and dashboard_connect_port is not None:
        raise ValueError("--dashboard and --dashboard-connect cannot be used together.")
    dashboard_conn = None
    try:
        target_dashboard_port = (
            dashboard_connect_port if dashboard_connect_port is not None else dashboard_port
        )
        if target_dashboard_port is not None:
            dashboard_conn = await acquire_dashboard(
                database_path,
                target_dashboard_port,
                workspace=workspace,
                connect_only=(dashboard_connect_port is not None),
                record_audit=False,
            )
        with AuditDB(database_path) as database:
            engine = PolicyEngine(
                workspace,
                policy_path=policy_path,
                profile=profile,
                audit_db_path=database_path,
            )
            provenance = ProvenanceTracker(workspace, database)
            app = create_http_proxy_app(
                engine,
                workspace,
                database,
                provenance,
                target_url,
                server_name=server_name,
                dashboard_approval=(
                    dashboard_conn.approval_client
                    if dashboard_conn is not None
                    else None
                ),
                allowed_upstream=allowed_upstream,
                event_publisher=(
                    dashboard_conn.event_publisher
                    if dashboard_conn is not None
                    else None
                ),
            )
            await serve_http_proxy(app, host, port)
    finally:
        if dashboard_conn is not None:
            await dashboard_conn.close()


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "wrap":
        wrap_parser = argparse.ArgumentParser(prog="intentguard wrap")
        wrap_dashboard = wrap_parser.add_mutually_exclusive_group()
        wrap_dashboard.add_argument(
            "--dashboard",
            nargs="?",
            const=8765,
            default=None,
            type=int,
            metavar="PORT",
            help=(
                "Run or attach to the local monitoring dashboard "
                "(default port 8765)."
            ),
        )
        wrap_dashboard.add_argument(
            "--dashboard-connect",
            nargs="?",
            const=8765,
            default=None,
            type=int,
            metavar="PORT",
            help=(
                "Attach strictly to an already running local dashboard "
                "(default port 8765)."
            ),
        )
        wrap_parser.add_argument(
            "--server-name",
            help="Readable name for this wrapped MCP server.",
        )
        wrap_policy = wrap_parser.add_mutually_exclusive_group()
        wrap_policy.add_argument(
            "--policy",
            type=Path,
            help="Policy YAML file to load instead of the default policy.",
        )
        wrap_policy.add_argument(
            "--profile",
            choices=list(BUILTIN_PROFILES),
            default=None,
            help="Built-in policy profile to load (default or strict).",
        )
        wrap_parser.add_argument(
            "--db",
            type=Path,
            help="SQLite audit database path.",
        )
        wrap_parser.add_argument(
            "--workspace",
            type=Path,
            default=None,
            help="Workspace root directory (defaults to current working directory).",
        )
        try:
            separator = arguments.index("--")
        except ValueError:
            if any(argument in {"-h", "--help"} for argument in arguments[1:]):
                wrap_parser.print_help()
                return 0
            print(
                "Usage: intentguard wrap [--dashboard [PORT] | --dashboard-connect [PORT]] "
                "[--server-name NAME] [--policy PATH | --profile PROFILE] [--db PATH] "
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
        workspace = wrap_options.workspace if wrap_options.workspace is not None else Path.cwd()
        database_path = (
            wrap_options.db
            if wrap_options.db is not None
            else workspace / ".intentguard" / "audit.sqlite3"
        )
        try:
            run_kwargs: _RunWrapKwargs = {}
            if wrap_options.policy is not None:
                run_kwargs["policy_path"] = wrap_options.policy
            if wrap_options.profile is not None:
                run_kwargs["profile"] = wrap_options.profile
            if wrap_options.dashboard_connect is not None:
                run_kwargs["dashboard_connect_port"] = wrap_options.dashboard_connect
            return asyncio.run(
                _run_wrap(
                    target,
                    workspace,
                    database_path,
                    wrap_options.dashboard,
                    wrap_options.server_name,
                    **run_kwargs,
                )
            )
        except (OSError, RuntimeError, sqlite3.Error, ValueError) as error:
            print(f"IntentGuard wrap failed: {error}", file=sys.stderr)
            return 1

    parser = argparse.ArgumentParser(prog="intentguard")
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)
    subparsers.add_parser(
        "wrap",
        help="Run a stdio MCP server behind IntentGuard (`wrap ... -- <cmd>`).",
        add_help=False,
    )
    audit_parser = subparsers.add_parser("audit", help="List recent policy decisions.")
    audit_parser.add_argument(
        "--db",
        type=Path,
        default=Path(".intentguard") / "audit.sqlite3",
        help="SQLite audit database path.",
    )
    audit_parser.add_argument("--limit", type=int, default=20)
    audit_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit redacted audit records as JSON.",
    )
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
    proxy_parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        default=False,
        help="Explicitly allow binding the HTTP proxy to a non-loopback interface.",
    )
    proxy_policy = proxy_parser.add_mutually_exclusive_group()
    proxy_policy.add_argument("--policy", type=Path)
    proxy_policy.add_argument(
        "--profile",
        choices=list(BUILTIN_PROFILES),
        default=None,
        help="Built-in policy profile to load (default or strict).",
    )
    proxy_parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="SQLite audit database path.",
    )
    proxy_parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Workspace root directory (defaults to current working directory).",
    )
    proxy_dashboard = proxy_parser.add_mutually_exclusive_group()
    proxy_dashboard.add_argument(
        "--dashboard",
        nargs="?",
        const=8765,
        default=None,
        type=int,
        metavar="PORT",
        help="Run or attach to the local HITL dashboard (default port 8765).",
    )
    proxy_dashboard.add_argument(
        "--dashboard-connect",
        nargs="?",
        const=8765,
        default=None,
        type=int,
        metavar="PORT",
        help="Attach strictly to an already running local HITL dashboard (default port 8765).",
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
        default=None,
        help="SQLite audit database path.",
    )
    dashboard_parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Workspace root directory (defaults to current working directory).",
    )
    policy_parser = subparsers.add_parser(
        "policy", help="Validate policy YAML files and explain dry-run decisions."
    )
    policy_actions = policy_parser.add_subparsers(dest="policy_action", required=True)
    policy_check_parser = policy_actions.add_parser(
        "check", help="Validate policy YAML syntax, schema, and hygiene warnings."
    )
    policy_check_source = policy_check_parser.add_mutually_exclusive_group()
    policy_check_source.add_argument(
        "--policy",
        type=Path,
        help="Policy YAML file to validate (defaults to packaged policy).",
    )
    policy_check_source.add_argument(
        "--profile",
        choices=list(BUILTIN_PROFILES),
        default=None,
        help="Built-in policy profile to validate (default or strict).",
    )
    policy_explain_parser = policy_actions.add_parser(
        "explain", help="Simulate a policy decision without starting any MCP server."
    )
    policy_explain_source = policy_explain_parser.add_mutually_exclusive_group()
    policy_explain_source.add_argument(
        "--policy",
        type=Path,
        help="Policy YAML file to evaluate (defaults to packaged policy).",
    )
    policy_explain_source.add_argument(
        "--profile",
        choices=list(BUILTIN_PROFILES),
        default=None,
        help="Built-in policy profile to evaluate (default or strict).",
    )
    policy_explain_parser.add_argument(
        "--tool",
        required=True,
        help="Tool name to evaluate.",
    )
    policy_explain_parser.add_argument(
        "--action",
        choices=["tool_call", "read_file", "write_file", "shell"],
        default="tool_call",
        help="Policy action type (default: tool_call).",
    )
    policy_explain_parser.add_argument(
        "--args",
        dest="args_json",
        help="JSON object of tool arguments.",
    )
    policy_explain_parser.add_argument(
        "--path",
        help="Target path for file actions.",
    )
    policy_explain_parser.add_argument(
        "--command",
        help="Shell command string for shell actions.",
    )
    policy_explain_parser.add_argument(
        "--state",
        choices=["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"],
        default="CLEAN",
        help="Simulated session taint state (default: CLEAN).",
    )
    policy_explain_parser.add_argument(
        "--server-name",
        help="Optional MCP server name for per_server_overrides lookup.",
    )
    policy_explain_parser.add_argument(
        "--annotations",
        dest="annotations_json",
        help="JSON object of MCP tool annotations.",
    )
    policy_explain_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    session_parser = subparsers.add_parser(
        "session", help="Manage local IntentGuard taint sessions (human-only)."
    )
    session_actions = session_parser.add_subparsers(dest="session_action", required=True)
    session_reset_parser = session_actions.add_parser(
        "reset",
        help="Explicitly clear active session taint and shared canaries (human-only).",
    )
    session_reset_parser.add_argument(
        "--db",
        type=Path,
        default=Path(".intentguard") / "audit.sqlite3",
        help="SQLite audit database path.",
    )
    session_reset_scope = session_reset_parser.add_mutually_exclusive_group()
    session_reset_scope.add_argument(
        "--session-id",
        default=None,
        help="Specific session ID to mark as reset (shared taint/canaries also cleared).",
    )
    session_reset_scope.add_argument(
        "--all",
        action="store_true",
        dest="reset_all",
        help="Reset taint and clear shared canaries across the workspace (default).",
    )
    session_reset_parser.add_argument(
        "--confirm",
        action="store_true",
        help="Required explicit human confirmation flag to perform the reset.",
    )
    session_reset_parser.add_argument(
        "--reason",
        default=None,
        help="Optional operator reason recorded in the hash-chained audit log.",
    )
    parsed = parser.parse_args(arguments)
    if parsed.subcommand == "session":
        return _session_reset_command(
            parsed.db,
            session_id=parsed.session_id,
            reset_all=parsed.reset_all,
            confirm=parsed.confirm,
            reason=parsed.reason,
        )
    if parsed.subcommand == "policy":
        if parsed.policy_action == "check":
            return run_policy_check(parsed.policy, profile=parsed.profile)
        return run_policy_explain(
            policy_path=parsed.policy,
            profile=parsed.profile,
            tool_name=parsed.tool,
            action=parsed.action,
            args_json=parsed.args_json,
            path=parsed.path,
            command=parsed.command,
            state=parsed.state,
            server_name=parsed.server_name,
            annotations_json=parsed.annotations_json,
            as_json=parsed.as_json,
        )
    if parsed.subcommand == "audit":
        if parsed.audit_action == "verify":
            return _audit_verify_command(parsed.db)
        if parsed.limit < 1:
            parser.error("--limit must be a positive integer.")
        return _audit_command(parsed.db, parsed.limit, as_json=parsed.as_json)
    if parsed.subcommand == "proxy":
        try:
            host, port = parse_listen_address(
                parsed.listen,
                allow_non_loopback=getattr(parsed, "allow_non_loopback", False),
            )
            proxy_workspace = (
                parsed.workspace if parsed.workspace is not None else Path.cwd()
            )
            proxy_db = (
                parsed.db
                if parsed.db is not None
                else proxy_workspace / ".intentguard" / "audit.sqlite3"
            )
            asyncio.run(
                _run_http_proxy(
                    parsed.target,
                    host,
                    port,
                    proxy_workspace,
                    proxy_db,
                    parsed.dashboard,
                    parsed.policy,
                    parsed.server_name,
                    parsed.allowed_upstream,
                    dashboard_connect_port=parsed.dashboard_connect,
                    profile=parsed.profile,
                )
            )
        except (OSError, RuntimeError, sqlite3.Error, ValueError) as error:
            print(f"IntentGuard HTTP proxy failed: {error}", file=sys.stderr)
            return 1
        return 0
    try:
        dash_workspace = parsed.workspace if parsed.workspace is not None else Path.cwd()
        dash_db = (
            parsed.db
            if parsed.db is not None
            else dash_workspace / ".intentguard" / "audit.sqlite3"
        )
        asyncio.run(
            DashboardServer(
                dash_db,
                port=parsed.port,
                workspace=dash_workspace,
            ).serve(announce=True)
        )
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        print(f"IntentGuard dashboard failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
