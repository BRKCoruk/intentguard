"""IntentGuard command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import sqlite3
import sys
import uuid
from pathlib import Path
from typing import Literal, TypedDict

from intentguard import __version__
from intentguard.config_installer import install_config, uninstall_config
from intentguard.doctor import run_doctor
from intentguard.engine.policy_engine import BUILTIN_PROFILES, PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.hitl.dashboard import DashboardServer, acquire_dashboard
from intentguard.hitl.notifier import notify_env_enabled
from intentguard.policy_cli import (
    run_policy_check,
    run_policy_explain,
    run_policy_replay,
)
from intentguard.proxy.http_streamable import (
    create_http_proxy_app,
    parse_listen_address,
    serve_http_proxy,
)
from intentguard.proxy.mcp_stdio import run_stdio_proxy
from intentguard.sandbox import SANDBOX_MODES, SandboxConfig
from intentguard.storage.audit_db import AuditDB
from intentguard.storage.audit_export import export_audit, write_export_file
from intentguard.telemetry import (
    NOOP_TELEMETRY,
    TelemetryConfig,
    TelemetryRecorder,
    create_telemetry_recorder,
)


class _RunWrapKwargs(TypedDict, total=False):
    policy_path: Path | None
    profile: str | None
    dashboard_connect_port: int | None
    jsonl_sink_path: Path | None
    sandbox_config: SandboxConfig | None
    telemetry_config: TelemetryConfig | None
    notify: bool


def _open_readonly_audit_db(database_path: Path) -> AuditDB:
    if database_path.is_symlink():
        raise ValueError(f"Audit database path must not be a symlink: {database_path}")
    if not database_path.is_file():
        raise FileNotFoundError(f"Audit database does not exist: {database_path}")
    return AuditDB(database_path, read_only=True)


def _audit_command(database_path: Path, limit: int) -> int:
    try:
        with _open_readonly_audit_db(database_path) as database:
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


def _audit_export_command(
    database_path: Path,
    fmt: Literal["json", "csv"],
    *,
    output_path: Path | None = None,
    limit: int | None = None,
    decision: str | None = None,
    server_name: str | None = None,
    since: str | None = None,
    until: str | None = None,
) -> int:
    try:
        with _open_readonly_audit_db(database_path) as database:
            payload = export_audit(
                database,
                fmt,
                limit=limit,
                decision=decision,
                server_name=server_name,
                since=since,
                until=until,
            )
        if output_path is None:
            sys.stdout.write(payload)
        else:
            write_export_file(output_path, payload)
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"IntentGuard audit export failed: {error}", file=sys.stderr)
        return 1
    return 0


def _session_reset_command(
    database_path: Path,
    *,
    session_id: str | None = None,
    reset_all: bool = False,
    confirm: bool = False,
    reason: str | None = None,
    jsonl_sink_path: Path | None = None,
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
        with AuditDB(database_path, jsonl_sink_path=jsonl_sink_path) as database:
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
    jsonl_sink_path: Path | None = None,
    profile: str | None = None,
    sandbox_config: SandboxConfig | None = None,
    telemetry_config: TelemetryConfig | None = None,
    notify: bool = False,
) -> int:
    if policy_path is not None and profile is not None:
        raise ValueError("--policy and --profile cannot be used together.")
    if dashboard_port is not None and dashboard_connect_port is not None:
        raise ValueError("--dashboard and --dashboard-connect cannot be used together.")
    telemetry = create_telemetry_recorder(telemetry_config)
    dashboard_conn = None
    try:
        target_dashboard_port = (
            dashboard_connect_port if dashboard_connect_port is not None else dashboard_port
        )
        if target_dashboard_port is not None:
            acquire_kwargs: dict[str, object] = {
                "workspace": workspace,
                "connect_only": (dashboard_connect_port is not None),
                "record_audit": False,
                "jsonl_sink_path": jsonl_sink_path,
            }
            if telemetry.enabled:
                acquire_kwargs["telemetry"] = telemetry
            if notify:
                acquire_kwargs["notify"] = True
            dashboard_conn = await acquire_dashboard(
                database_path,
                target_dashboard_port,
                **acquire_kwargs,  # type: ignore[arg-type]
            )
        with AuditDB(database_path, jsonl_sink_path=jsonl_sink_path) as database:
            engine = PolicyEngine(
                workspace,
                policy_path=policy_path,
                profile=profile,
                audit_db_path=database_path,
                audit_jsonl_path=jsonl_sink_path,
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
            if sandbox_config is not None:
                wrap_kwargs["sandbox_config"] = sandbox_config
            if telemetry.enabled:
                wrap_kwargs["telemetry"] = telemetry
                if dashboard_conn is not None and dashboard_conn.owns_server:
                    wrap_kwargs["dashboard_records_hitl"] = True
            return await run_stdio_proxy(
                target,
                engine,
                str(workspace),
                database,
                provenance,
                **wrap_kwargs,  # type: ignore[arg-type]
            )
    finally:
        try:
            if dashboard_conn is not None:
                await dashboard_conn.close()
        finally:
            telemetry.shutdown()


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
    jsonl_sink_path: Path | None = None,
    profile: str | None = None,
    telemetry_config: TelemetryConfig | None = None,
    notify: bool = False,
) -> None:
    if policy_path is not None and profile is not None:
        raise ValueError("--policy and --profile cannot be used together.")
    if dashboard_port is not None and dashboard_connect_port is not None:
        raise ValueError("--dashboard and --dashboard-connect cannot be used together.")
    telemetry = create_telemetry_recorder(telemetry_config)
    dashboard_conn = None
    try:
        target_dashboard_port = (
            dashboard_connect_port if dashboard_connect_port is not None else dashboard_port
        )
        if target_dashboard_port is not None:
            acquire_kwargs: dict[str, object] = {
                "workspace": workspace,
                "connect_only": (dashboard_connect_port is not None),
                "record_audit": False,
                "jsonl_sink_path": jsonl_sink_path,
            }
            if telemetry.enabled:
                acquire_kwargs["telemetry"] = telemetry
            if notify:
                acquire_kwargs["notify"] = True
            dashboard_conn = await acquire_dashboard(
                database_path,
                target_dashboard_port,
                **acquire_kwargs,  # type: ignore[arg-type]
            )
        with AuditDB(database_path, jsonl_sink_path=jsonl_sink_path) as database:
            engine = PolicyEngine(
                workspace,
                policy_path=policy_path,
                profile=profile,
                audit_db_path=database_path,
                audit_jsonl_path=jsonl_sink_path,
            )
            provenance = ProvenanceTracker(workspace, database)
            proxy_kwargs: dict[str, object] = {
                "server_name": server_name,
                "dashboard_approval": (
                    dashboard_conn.approval_client
                    if dashboard_conn is not None
                    else None
                ),
                "allowed_upstream": allowed_upstream,
                "event_publisher": (
                    dashboard_conn.event_publisher
                    if dashboard_conn is not None
                    else None
                ),
            }
            if telemetry.enabled:
                proxy_kwargs["telemetry"] = telemetry
                if dashboard_conn is not None and dashboard_conn.owns_server:
                    proxy_kwargs["dashboard_records_hitl"] = True
            app = create_http_proxy_app(
                engine,
                workspace,
                database,
                provenance,
                target_url,
                **proxy_kwargs,  # type: ignore[arg-type]
            )
            await serve_http_proxy(app, host, port)
    finally:
        try:
            if dashboard_conn is not None:
                await dashboard_conn.close()
        finally:
            telemetry.shutdown()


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
        wrap_parser.add_argument(
            "--audit-jsonl",
            type=Path,
            help="Optional JSONL file sink for structured audit decisions.",
        )
        wrap_parser.add_argument(
            "--sandbox",
            choices=list(SANDBOX_MODES),
            default="off",
            help=(
                "Launch target MCP server inside an OS sandbox "
                "(off=disabled, auto=use bwrap/seatbelt if usable, strict=fail closed)."
            ),
        )
        wrap_parser.add_argument(
            "--sandbox-no-network",
            action="store_true",
            default=False,
            help="Disable outbound network access inside the OS sandbox (requires --sandbox auto|strict).",
        )
        wrap_parser.add_argument(
            "--sandbox-ro",
            action="append",
            default=[],
            metavar="PATH",
            help="Additional read-only host path inside the OS sandbox; repeatable.",
        )
        wrap_parser.add_argument(
            "--sandbox-rw",
            action="append",
            default=[],
            metavar="PATH",
            help="Additional read-write host path inside the OS sandbox; repeatable.",
        )
        wrap_parser.add_argument(
            "--otel",
            action="store_true",
            default=False,
            help="Enable optional OpenTelemetry OTLP tracing and metrics (requires intentguard-mcp[otel]).",
        )
        wrap_parser.add_argument(
            "--otel-endpoint",
            default=None,
            metavar="URL",
            help="Optional OTLP HTTP collector URL (e.g. http://127.0.0.1:4318).",
        )
        wrap_parser.add_argument(
            "--notify",
            action="store_true",
            default=False,
            help="Emit local desktop notifications when a dashboard HITL approval is queued.",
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
                "[--audit-jsonl PATH] [--sandbox {off,auto,strict}] "
                "[--otel] [--otel-endpoint URL] "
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
            sandbox_cfg = SandboxConfig(
                mode=wrap_options.sandbox,
                no_network=wrap_options.sandbox_no_network,
                ro_paths=tuple(wrap_options.sandbox_ro),
                rw_paths=tuple(wrap_options.sandbox_rw),
            )
            telemetry_cfg = TelemetryConfig(
                enabled=wrap_options.otel,
                endpoint=wrap_options.otel_endpoint,
            )
            run_kwargs: _RunWrapKwargs = {}
            if wrap_options.policy is not None:
                run_kwargs["policy_path"] = wrap_options.policy
            if wrap_options.profile is not None:
                run_kwargs["profile"] = wrap_options.profile
            if wrap_options.dashboard_connect is not None:
                run_kwargs["dashboard_connect_port"] = wrap_options.dashboard_connect
            if wrap_options.audit_jsonl is not None:
                run_kwargs["jsonl_sink_path"] = wrap_options.audit_jsonl
            if sandbox_cfg.mode != "off":
                run_kwargs["sandbox_config"] = sandbox_cfg
            if telemetry_cfg.enabled:
                run_kwargs["telemetry_config"] = telemetry_cfg
            if wrap_options.notify or notify_env_enabled():
                run_kwargs["notify"] = True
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
    export_parser = audit_actions.add_parser(
        "export", help="Export audit decisions as JSON or RFC 4180 CSV."
    )
    export_parser.add_argument(
        "--db",
        type=Path,
        default=Path(".intentguard") / "audit.sqlite3",
        help="SQLite audit database path.",
    )
    export_parser.add_argument(
        "--format",
        choices=["json", "csv"],
        required=True,
        help="Output format (json or csv).",
    )
    export_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Destination file path (defaults to stdout).",
    )
    export_parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum number of most recent matching decisions to export.",
    )
    export_parser.add_argument(
        "--decision",
        default=None,
        help="Filter by exact decision value (e.g. DENY, ALLOW, ASK_USER).",
    )
    export_parser.add_argument(
        "--server-name",
        default=None,
        help="Filter by exact server name.",
    )
    export_parser.add_argument(
        "--since",
        default=None,
        help="Filter decisions at or after this ISO-8601 UTC timestamp.",
    )
    export_parser.add_argument(
        "--until",
        default=None,
        help="Filter decisions at or before this ISO-8601 UTC timestamp.",
    )
    install_parser = subparsers.add_parser(
        "install",
        help="Wrap stdio servers and configure remote MCP proxies.",
    )
    install_parser.add_argument("--config", type=Path, required=True)
    install_policy = install_parser.add_mutually_exclusive_group()
    install_policy.add_argument("--policy", type=Path)
    install_policy.add_argument(
        "--profile",
        choices=list(BUILTIN_PROFILES),
        default=None,
        help="Built-in policy profile to load (default or strict).",
    )
    install_parser.add_argument("--db", type=Path)
    install_parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Workspace root forwarded to wrapped server commands.",
    )
    install_parser.add_argument("--intentguard-bin", default="intentguard")
    install_parser.add_argument(
        "--proxy-port",
        type=int,
        default=8766,
        help="Starting loopback port for remote MCP proxies (default: 8766).",
    )
    install_parser.add_argument(
        "--dashboard",
        nargs="?",
        const=8765,
        default=None,
        type=int,
        metavar="PORT",
        help="Add --dashboard [PORT] to wrapped stdio and remote proxy commands.",
    )
    install_parser.add_argument(
        "--sandbox",
        choices=list(SANDBOX_MODES),
        default="off",
        help="Add OS sandbox mode (off, auto, strict) to wrapped stdio commands.",
    )
    install_parser.add_argument(
        "--sandbox-no-network",
        action="store_true",
        default=False,
        help="Disable outbound network access in wrapped sandboxed stdio servers.",
    )
    install_parser.add_argument(
        "--sandbox-ro",
        action="append",
        default=[],
        metavar="PATH",
        help="Add --sandbox-ro PATH to wrapped stdio commands; repeatable.",
    )
    install_parser.add_argument(
        "--sandbox-rw",
        action="append",
        default=[],
        metavar="PATH",
        help="Add --sandbox-rw PATH to wrapped stdio commands; repeatable.",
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
    proxy_parser.add_argument(
        "--audit-jsonl",
        type=Path,
        help="Optional JSONL file sink for structured audit decisions.",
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
    proxy_parser.add_argument(
        "--otel",
        action="store_true",
        default=False,
        help="Enable optional OpenTelemetry OTLP tracing and metrics (requires intentguard-mcp[otel]).",
    )
    proxy_parser.add_argument(
        "--otel-endpoint",
        default=None,
        metavar="URL",
        help="Optional OTLP HTTP collector URL (e.g. http://127.0.0.1:4318).",
    )
    proxy_parser.add_argument(
        "--notify",
        action="store_true",
        default=False,
        help="Emit local desktop notifications when a dashboard HITL approval is queued.",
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
    dashboard_parser.add_argument(
        "--audit-jsonl",
        type=Path,
        help="Optional JSONL file sink for structured audit decisions.",
    )
    dashboard_parser.add_argument(
        "--otel",
        action="store_true",
        default=False,
        help="Enable optional OpenTelemetry OTLP tracing and metrics (requires intentguard-mcp[otel]).",
    )
    dashboard_parser.add_argument(
        "--otel-endpoint",
        default=None,
        metavar="URL",
        help="Optional OTLP HTTP collector URL (e.g. http://127.0.0.1:4318).",
    )
    dashboard_parser.add_argument(
        "--notify",
        action="store_true",
        default=False,
        help="Emit local desktop notifications when a dashboard HITL approval is queued.",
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
    policy_replay_parser = policy_actions.add_parser(
        "replay",
        help="Replay recorded approval events or a JSONL trace offline against a candidate policy.",
    )
    policy_replay_source = policy_replay_parser.add_mutually_exclusive_group()
    policy_replay_source.add_argument(
        "--policy",
        type=Path,
        help="Candidate policy YAML file to evaluate (defaults to packaged policy).",
    )
    policy_replay_source.add_argument(
        "--profile",
        choices=list(BUILTIN_PROFILES),
        default=None,
        help="Candidate built-in policy profile (default or strict).",
    )
    policy_replay_baseline = policy_replay_parser.add_mutually_exclusive_group()
    policy_replay_baseline.add_argument(
        "--baseline-policy",
        type=Path,
        default=None,
        help="Optional baseline policy YAML to compare against.",
    )
    policy_replay_baseline.add_argument(
        "--baseline-profile",
        choices=list(BUILTIN_PROFILES),
        default=None,
        help="Optional baseline built-in profile (default or strict).",
    )
    policy_replay_input = policy_replay_parser.add_mutually_exclusive_group()
    policy_replay_input.add_argument(
        "--db",
        type=Path,
        default=None,
        help="SQLite audit database path to replay approval events from read-only.",
    )
    policy_replay_input.add_argument(
        "--input",
        dest="input_path",
        type=Path,
        default=None,
        help="JSONL trace file of historical MCP tool requests to replay.",
    )
    policy_replay_parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Workspace root directory (defaults to current working directory).",
    )
    policy_replay_parser.add_argument(
        "--limit",
        type=int,
        default=200,
        help="Maximum number of events to replay (default: 200).",
    )
    policy_replay_parser.add_argument(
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
    session_reset_parser.add_argument(
        "--audit-jsonl",
        type=Path,
        default=None,
        help="Optional JSONL file sink for recording the SESSION_RESET audit event.",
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
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Run read-only environment, sandbox, policy, audit DB, and config diagnostics.",
    )
    doctor_policy = doctor_parser.add_mutually_exclusive_group()
    doctor_policy.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Policy YAML file to validate (defaults to packaged policy).",
    )
    doctor_policy.add_argument(
        "--profile",
        choices=list(BUILTIN_PROFILES),
        default=None,
        help="Built-in policy profile to validate (default or strict).",
    )
    doctor_parser.add_argument(
        "--db",
        type=Path,
        default=Path(".intentguard") / "audit.sqlite3",
        help="SQLite audit database path to verify read-only.",
    )
    doctor_parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional MCP client JSON configuration path to inspect read-only.",
    )
    doctor_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON diagnostics.",
    )
    doctor_parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on warnings as well as failures.",
    )
    parsed = parser.parse_args(arguments)
    if parsed.subcommand == "doctor":
        return run_doctor(
            policy_path=parsed.policy,
            profile=parsed.profile,
            database_path=parsed.db,
            config_path=parsed.config,
            as_json=parsed.as_json,
            strict=parsed.strict,
        )
    if parsed.subcommand == "session":
        return _session_reset_command(
            parsed.db,
            session_id=parsed.session_id,
            reset_all=parsed.reset_all,
            confirm=parsed.confirm,
            reason=parsed.reason,
            jsonl_sink_path=parsed.audit_jsonl,
        )
    if parsed.subcommand == "policy":
        if parsed.policy_action == "check":
            return run_policy_check(parsed.policy, profile=parsed.profile)
        if parsed.policy_action == "replay":
            replay_ws = (
                parsed.workspace if parsed.workspace is not None else Path.cwd()
            )
            replay_db = parsed.db
            if replay_db is None and parsed.input_path is None:
                replay_db = replay_ws / ".intentguard" / "audit.sqlite3"
            return run_policy_replay(
                workspace=replay_ws,
                policy_path=parsed.policy,
                profile=parsed.profile,
                baseline_policy_path=parsed.baseline_policy,
                baseline_profile=parsed.baseline_profile,
                database_path=replay_db,
                input_path=parsed.input_path,
                limit=parsed.limit,
                as_json=parsed.as_json,
            )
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
        if parsed.audit_action == "export":
            if parsed.limit is not None and parsed.limit < 1:
                parser.error("--limit must be a positive integer.")
            return _audit_export_command(
                parsed.db,
                parsed.format,
                output_path=parsed.output,
                limit=parsed.limit,
                decision=parsed.decision,
                server_name=parsed.server_name,
                since=parsed.since,
                until=parsed.until,
            )
        if parsed.limit < 1:
            parser.error("--limit must be a positive integer.")
        return _audit_command(parsed.db, parsed.limit)
    if parsed.subcommand == "install":
        proxy_commands: list[str] = []
        try:
            install_kwargs: dict[str, object] = {
                "policy_path": parsed.policy,
                "profile": parsed.profile,
                "database_path": parsed.db,
                "intentguard_bin": parsed.intentguard_bin,
                "proxy_port": parsed.proxy_port,
                "proxy_commands": proxy_commands,
                "dashboard_port": parsed.dashboard,
            }
            if parsed.workspace is not None:
                install_kwargs["workspace"] = parsed.workspace
            if parsed.sandbox != "off":
                install_kwargs["sandbox_mode"] = parsed.sandbox
                install_kwargs["sandbox_no_network"] = parsed.sandbox_no_network
                install_kwargs["sandbox_ro"] = parsed.sandbox_ro
                install_kwargs["sandbox_rw"] = parsed.sandbox_rw
            else:
                SandboxConfig(
                    mode=parsed.sandbox,
                    no_network=parsed.sandbox_no_network,
                    ro_paths=tuple(parsed.sandbox_ro),
                    rw_paths=tuple(parsed.sandbox_rw),
                )
            changed = install_config(
                parsed.config,
                **install_kwargs,  # type: ignore[arg-type]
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
            host, port = parse_listen_address(
                parsed.listen,
                allow_non_loopback=getattr(parsed, "allow_non_loopback", False),
            )
            telemetry_cfg = TelemetryConfig(
                enabled=parsed.otel,
                endpoint=parsed.otel_endpoint,
            )
            proxy_run_kwargs: dict[str, object] = {
                "dashboard_connect_port": parsed.dashboard_connect,
                "jsonl_sink_path": parsed.audit_jsonl,
                "profile": parsed.profile,
            }
            if telemetry_cfg.enabled:
                proxy_run_kwargs["telemetry_config"] = telemetry_cfg
            if parsed.notify or notify_env_enabled():
                proxy_run_kwargs["notify"] = True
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
                    **proxy_run_kwargs,  # type: ignore[arg-type]
                )
            )
        except (OSError, RuntimeError, sqlite3.Error, ValueError) as error:
            print(f"IntentGuard HTTP proxy failed: {error}", file=sys.stderr)
            return 1
        return 0
    telemetry: TelemetryRecorder = NOOP_TELEMETRY
    try:
        telemetry_cfg = TelemetryConfig(
            enabled=parsed.otel,
            endpoint=parsed.otel_endpoint,
        )
        telemetry = create_telemetry_recorder(telemetry_cfg)
        dash_workspace = parsed.workspace if parsed.workspace is not None else Path.cwd()
        dash_db = (
            parsed.db
            if parsed.db is not None
            else dash_workspace / ".intentguard" / "audit.sqlite3"
        )
        dashboard_kwargs: dict[str, object] = {
            "port": parsed.port,
            "workspace": dash_workspace,
            "jsonl_sink_path": parsed.audit_jsonl,
        }
        if telemetry.enabled:
            dashboard_kwargs["telemetry"] = telemetry
        if parsed.notify or notify_env_enabled():
            dashboard_kwargs["notify"] = True
        asyncio.run(
            DashboardServer(
                dash_db,
                **dashboard_kwargs,  # type: ignore[arg-type]
            ).serve(announce=True)
        )
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        print(f"IntentGuard dashboard failed: {error}", file=sys.stderr)
        return 1
    finally:
        telemetry.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
