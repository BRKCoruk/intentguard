"""Read-only environment, policy, audit DB, and configuration diagnostics (`intentguard doctor`)."""

from __future__ import annotations

import importlib.util
import json
import os
import platform
import shutil
import sqlite3
import stat
import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

import yaml
from pydantic import ValidationError

from intentguard import __version__
from intentguard.config_installer import (
    is_wrapped as _is_wrapped,
)
from intentguard.config_installer import (
    load_config_object as _load_object,
)
from intentguard.config_installer import (
    local_proxy_url as _local_proxy_url,
)
from intentguard.config_installer import (
    remote_endpoint as _remote_endpoint,
)
from intentguard.config_installer import (
    server_collections as _server_collections,
)
from intentguard.config_installer import (
    string_arguments as _string_arguments,
)
from intentguard.policy_cli import (
    _format_validation_error,
    collect_policy_warnings,
    load_policy_config,
)
from intentguard.sandbox import (
    probe_bwrap_available,
    probe_seatbelt_available,
)
from intentguard.sandbox_windows import (
    probe_appcontainer_available,
    probe_windows_firewall_service,
)
from intentguard.storage.audit_db import AuditDB
from intentguard.telemetry import (
    TelemetryConfigError,
    redact_endpoint_for_display,
    sanitize_telemetry_label,
    validate_otel_endpoint,
)

DoctorStatus = Literal["PASS", "WARN", "FAIL"]


@dataclass(frozen=True)
class DoctorCheck:
    """Single read-only diagnostic check result."""

    id: str
    name: str
    status: DoctorStatus
    summary: str
    details: dict[str, object] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def _check_runtime() -> DoctorCheck:
    py_ver = platform.python_version()
    ok = sys.version_info >= (3, 11)
    status: DoctorStatus = "PASS" if ok else "FAIL"
    summary = (
        f"Python {py_ver}, IntentGuard {__version__}, platform {sys.platform}"
        if ok
        else f"Python {py_ver} is unsupported; Python >=3.11 is required."
    )
    return DoctorCheck(
        id="runtime",
        name="Runtime & Version",
        status=status,
        summary=summary,
        details={
            "python_version": py_ver,
            "intentguard_version": __version__,
            "platform": sys.platform,
            "os_release": platform.release(),
            "machine": platform.machine(),
        },
    )


def _check_sandbox(
    *,
    platform_override: str | None = None,
    which: Callable[[str], str | None] | None = None,
    bwrap_probe: Callable[[str], tuple[bool, str]] | None = None,
    seatbelt_probe: Callable[[str], tuple[bool, str]] | None = None,
    appcontainer_probe: Callable[[], tuple[bool, str]] | None = None,
    firewall_probe: Callable[[], tuple[bool, str]] | None = None,
) -> DoctorCheck:
    active_platform = platform_override or sys.platform
    which_fn = which or shutil.which

    if active_platform.startswith("linux"):
        bwrap_bin = which_fn("bwrap")
        if bwrap_bin is None:
            return DoctorCheck(
                id="sandbox",
                name="OS Sandbox Readiness",
                status="WARN",
                summary="bubblewrap ('bwrap') not found on PATH; --sandbox auto|strict unavailable.",
                details={"platform": active_platform, "backend": "bwrap", "available": False},
                warnings=["Install bubblewrap ('bwrap') to enable OS sandboxing on Linux."],
            )
        probe_fn = bwrap_probe or probe_bwrap_available
        ok, detail = probe_fn(bwrap_bin)
        if ok:
            return DoctorCheck(
                id="sandbox",
                name="OS Sandbox Readiness",
                status="PASS",
                summary="Linux bubblewrap ('bwrap') namespaces are available.",
                details={"platform": active_platform, "backend": "bwrap", "available": True},
            )
        reason = f"Linux 'bwrap' namespace probe failed ({detail})." if detail else "Linux 'bwrap' namespace probe failed."
        return DoctorCheck(
            id="sandbox",
            name="OS Sandbox Readiness",
            status="WARN",
            summary=reason,
            details={"platform": active_platform, "backend": "bwrap", "available": False},
            warnings=[reason],
        )

    if active_platform == "darwin":
        seatbelt_bin = which_fn("sandbox-exec") or (
            "/usr/bin/sandbox-exec"
            if platform_override is None and os.path.exists("/usr/bin/sandbox-exec")
            else None
        )
        if seatbelt_bin is None:
            return DoctorCheck(
                id="sandbox",
                name="OS Sandbox Readiness",
                status="WARN",
                summary="macOS 'sandbox-exec' was not found; --sandbox auto|strict unavailable.",
                details={"platform": active_platform, "backend": "seatbelt", "available": False},
                warnings=["macOS sandbox-exec binary is missing from PATH and /usr/bin."],
            )
        probe_fn = seatbelt_probe or probe_seatbelt_available
        ok, detail = probe_fn(seatbelt_bin)
        if ok:
            return DoctorCheck(
                id="sandbox",
                name="OS Sandbox Readiness",
                status="PASS",
                summary="macOS Seatbelt ('sandbox-exec') is available.",
                details={"platform": active_platform, "backend": "seatbelt", "available": True},
            )
        reason = f"macOS 'sandbox-exec' probe failed ({detail})." if detail else "macOS 'sandbox-exec' probe failed."
        return DoctorCheck(
            id="sandbox",
            name="OS Sandbox Readiness",
            status="WARN",
            summary=reason,
            details={"platform": active_platform, "backend": "seatbelt", "available": False},
            warnings=[reason],
        )

    if active_platform == "win32":
        ac_probe_fn = appcontainer_probe or probe_appcontainer_available
        ok, detail = ac_probe_fn()
        if ok:
            details: dict[str, object] = {
                "platform": active_platform,
                "backend": "appcontainer",
                "available": True,
            }
            if platform_override is None or firewall_probe is not None:
                fw_probe_fn = firewall_probe or probe_windows_firewall_service
                fw_ok, fw_detail = fw_probe_fn()
                details["firewall_running"] = fw_ok
                if not fw_ok:
                    warn_msg = (
                        "Windows AppContainer is available, but Windows Defender Firewall "
                        f"(MpsSvc) is not running ({fw_detail}); --sandbox-no-network relies on MpsSvc."
                    )
                    return DoctorCheck(
                        id="sandbox",
                        name="OS Sandbox Readiness",
                        status="WARN",
                        summary=warn_msg,
                        details=details,
                        warnings=[warn_msg],
                    )
            return DoctorCheck(
                id="sandbox",
                name="OS Sandbox Readiness",
                status="PASS",
                summary="Windows AppContainer process sandboxing is available.",
                details=details,
            )
        reason = (
            f"Windows AppContainer probe failed ({detail})."
            if detail
            else "Windows AppContainer probe failed."
        )
        return DoctorCheck(
            id="sandbox",
            name="OS Sandbox Readiness",
            status="WARN",
            summary=reason,
            details={"platform": active_platform, "backend": "appcontainer", "available": False},
            warnings=[reason],
        )

    limitation = (
        f"OS-level process sandboxing (--sandbox) is unsupported on platform {active_platform!r}; "
        "application-layer MCP policy enforcement remains active."
    )
    return DoctorCheck(
        id="sandbox",
        name="OS Sandbox Readiness",
        status="WARN",
        summary=limitation,
        details={"platform": active_platform, "backend": "off", "available": False},
        warnings=[limitation],
    )


def _check_policy(
    policy_path: Path | None,
    *,
    profile: str | None = None,
) -> DoctorCheck:
    try:
        config, resolved_path = load_policy_config(policy_path, profile=profile)
    except ValidationError as error:
        return DoctorCheck(
            id="policy",
            name="Policy Validation & Hygiene",
            status="FAIL",
            summary=_format_validation_error(error).splitlines()[0],
            details={"error": _format_validation_error(error)},
        )
    except (OSError, yaml.YAMLError, ValueError) as error:
        return DoctorCheck(
            id="policy",
            name="Policy Validation & Hygiene",
            status="FAIL",
            summary=f"Policy check failed: {error}",
            details={"error": str(error)},
        )

    warnings = collect_policy_warnings(config)
    status: DoctorStatus = "WARN" if warnings else "PASS"
    active_label = (profile or "default") if policy_path is None else "custom"
    summary = (
        f"Policy valid ({resolved_path.name}, profile={active_label}) with {len(warnings)} warning(s)."
        if warnings
        else f"Policy valid ({resolved_path.name}, profile={active_label})."
    )
    return DoctorCheck(
        id="policy",
        name="Policy Validation & Hygiene",
        status=status,
        summary=summary,
        details={
            "policy_path": str(resolved_path),
            "profile": profile or ("custom" if policy_path is not None else "default"),
            "secret_taint_shell_mode": config.shell_guard.secret_taint_mode,
            "secret_taint_tool_mode": config.tool_guard.secret_taint_mode,
            "tool_pinning_on_drift": config.tool_pinning.on_drift,
            "warning_count": len(warnings),
        },
        warnings=warnings,
    )


def _check_audit_db(database_path: Path) -> DoctorCheck:
    if database_path.is_symlink():
        return DoctorCheck(
            id="audit_db",
            name="Audit DB & Hash Chain",
            status="FAIL",
            summary=f"Audit database path is a symlink (rejected fail-closed): {database_path}",
            details={"path": str(database_path), "exists": True, "symlink": True},
        )
    if not database_path.exists():
        return DoctorCheck(
            id="audit_db",
            name="Audit DB & Hash Chain",
            status="PASS",
            summary=f"Audit database not initialized yet ({database_path}).",
            details={"path": str(database_path), "exists": False},
        )
    if not database_path.is_file():
        return DoctorCheck(
            id="audit_db",
            name="Audit DB & Hash Chain",
            status="FAIL",
            summary=f"Audit database path is not a regular file: {database_path}",
            details={"path": str(database_path), "exists": True, "is_file": False},
        )

    warnings: list[str] = []
    details: dict[str, object] = {"path": str(database_path), "exists": True}
    if os.name == "posix":
        mode = stat.S_IMODE(database_path.stat().st_mode)
        details["permissions"] = oct(mode)
        if mode & 0o077 != 0:
            warnings.append(
                f"Audit database permissions {oct(mode)} are accessible to group/other; recommend 0o600."
            )

    try:
        with AuditDB(database_path, read_only=True) as database:
            jmode = database.journal_mode()
            chain = database.verify_chain()
    except (OSError, sqlite3.Error, ValueError) as error:
        return DoctorCheck(
            id="audit_db",
            name="Audit DB & Hash Chain",
            status="FAIL",
            summary=f"Audit database verification failed: {error}",
            details={**details, "error": str(error)},
            warnings=warnings,
        )

    details["journal_mode"] = jmode
    details["verified_rows"] = chain["verified_rows"]
    details["legacy_rows"] = chain["legacy_rows"]
    details["chain_valid"] = bool(chain["valid"])
    if jmode != "wal":
        warnings.append(f"SQLite journal_mode is {jmode!r}; expected 'wal'.")

    if not chain["valid"]:
        details["broken_at_id"] = chain["broken_at_id"]
        return DoctorCheck(
            id="audit_db",
            name="Audit DB & Hash Chain",
            status="FAIL",
            summary=(
                f"Audit hash chain invalid at row id {chain['broken_at_id']}: "
                f"{chain['error']}"
            ),
            details=details,
            warnings=warnings,
        )

    legacy_rows_obj = chain["legacy_rows"]
    legacy_rows = legacy_rows_obj if isinstance(legacy_rows_obj, int) else int(str(legacy_rows_obj))
    if legacy_rows > 0:
        warnings.append(
            f"Audit database contains {legacy_rows} legacy row(s) without hash-chain protection."
        )

    status: DoctorStatus = "WARN" if warnings else "PASS"
    summary = (
        f"Audit chain valid ({chain['verified_rows']} hash-chained, "
        f"{chain['legacy_rows']} legacy row(s); journal_mode={jmode})."
    )
    return DoctorCheck(
        id="audit_db",
        name="Audit DB & Hash Chain",
        status=status,
        summary=summary,
        details=details,
        warnings=warnings,
    )


def _check_otel(
    *,
    find_spec: Callable[[str], object] | None = None,
    env: Mapping[str, str] | None = None,
) -> DoctorCheck:
    finder = find_spec or importlib.util.find_spec
    env_map = os.environ if env is None else env

    try:
        sdk_installed = finder("opentelemetry.sdk") is not None
        exporter_installed = (
            finder("opentelemetry.exporter.otlp.proto.http") is not None
        )
    except (ImportError, ModuleNotFoundError):
        sdk_installed = False
        exporter_installed = False

    otel_ready = sdk_installed and exporter_installed

    endpoint_vars = (
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    )
    configured_endpoints: dict[str, str] = {}
    endpoint_errors: list[str] = []
    for var_name in endpoint_vars:
        raw_val = env_map.get(var_name, "")
        if not raw_val.strip() and not any(
            ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_val
        ):
            continue
        redacted = redact_endpoint_for_display(raw_val)
        configured_endpoints[var_name] = redacted
        try:
            validate_otel_endpoint(raw_val)
        except TelemetryConfigError as error:
            endpoint_errors.append(f"{var_name} ({redacted}): {error}")

    details: dict[str, object] = {
        "sdk_installed": sdk_installed,
        "otlp_http_exporter_installed": exporter_installed,
        "otel_ready": otel_ready,
        "configured_endpoints": configured_endpoints,
    }

    if endpoint_errors:
        return DoctorCheck(
            id="otel",
            name="OpenTelemetry ([otel])",
            status="FAIL",
            summary="; ".join(endpoint_errors),
            details=details,
        )

    if configured_endpoints and not otel_ready:
        warning = (
            "OTLP endpoint env var is set, but optional [otel] packages are not installed. "
            'Run: pip install "intentguard-mcp[otel]"'
        )
        return DoctorCheck(
            id="otel",
            name="OpenTelemetry ([otel])",
            status="WARN",
            summary=warning,
            details=details,
            warnings=[warning],
        )

    if otel_ready:
        endpoint_note = (
            f"endpoint={next(iter(configured_endpoints.values()))}"
            if configured_endpoints
            else "no OTLP endpoint env var set"
        )
        return DoctorCheck(
            id="otel",
            name="OpenTelemetry ([otel])",
            status="PASS",
            summary=f"OpenTelemetry [otel] packages installed ({endpoint_note}).",
            details=details,
        )

    return DoctorCheck(
        id="otel",
        name="OpenTelemetry ([otel])",
        status="PASS",
        summary="OpenTelemetry [otel] optional extra not installed (core zero-overhead mode).",
        details=details,
    )


def _check_mcp_config(config_path: Path) -> DoctorCheck:
    if config_path.is_symlink():
        return DoctorCheck(
            id="mcp_config",
            name="MCP Client Config",
            status="FAIL",
            summary=f"MCP config path is a symlink (rejected fail-closed): {config_path}",
            details={"path": str(config_path), "symlink": True},
        )
    if not config_path.is_file():
        return DoctorCheck(
            id="mcp_config",
            name="MCP Client Config",
            status="FAIL",
            summary=f"MCP config file does not exist: {config_path}",
            details={"path": str(config_path), "exists": False},
        )

    try:
        content = config_path.read_text(encoding="utf-8")
        parsed = _load_object(content, config_path)
        collections = _server_collections(parsed)
    except (OSError, ValueError) as error:
        return DoctorCheck(
            id="mcp_config",
            name="MCP Client Config",
            status="FAIL",
            summary=f"Invalid MCP config: {error}",
            details={"path": str(config_path), "error": str(error)},
        )

    wrapped_names: list[str] = []
    unwrapped_names: list[str] = []
    unverified_local_proxies: list[str] = []
    warnings: list[str] = []
    backup_path = Path(f"{config_path}.bak")
    backup_servers: dict[str, dict[str, object]] = {}
    has_backup = False
    if backup_path.exists() and not backup_path.is_symlink() and backup_path.is_file():
        try:
            parsed_bak = _load_object(backup_path.read_text(encoding="utf-8"), backup_path)
            backup_servers = {
                col_name: bak_srv for col_name, bak_srv in _server_collections(parsed_bak)
            }
            has_backup = True
        except (OSError, ValueError):
            warnings.append(f"Backup configuration '{backup_path.name}' could not be parsed.")

    for collection_name, servers in collections:
        for server_name, entry in servers.items():
            safe_name = sanitize_telemetry_label(server_name, default="unnamed")
            if not isinstance(entry, dict):
                return DoctorCheck(
                    id="mcp_config",
                    name="MCP Client Config",
                    status="FAIL",
                    summary=f"Server '{safe_name}' in '{collection_name}' must be a JSON object.",
                    details={"path": str(config_path)},
                )
            command = entry.get("command")
            if command is not None:
                if not isinstance(command, str) or not command:
                    return DoctorCheck(
                        id="mcp_config",
                        name="MCP Client Config",
                        status="FAIL",
                        summary=f"Server '{safe_name}' has an invalid command.",
                        details={"path": str(config_path)},
                    )
                try:
                    args = _string_arguments(entry.get("args", []), safe_name)
                except ValueError as error:
                    return DoctorCheck(
                        id="mcp_config",
                        name="MCP Client Config",
                        status="FAIL",
                        summary=str(error),
                        details={"path": str(config_path)},
                    )
                if _is_wrapped(command, args):
                    wrapped_names.append(safe_name)
                else:
                    unwrapped_names.append(safe_name)
                continue

            remote_url = entry.get("url")
            if isinstance(remote_url, str):
                if _local_proxy_url(remote_url) is not None:
                    wrapped_names.append(safe_name)
                    if has_backup and server_name not in backup_servers.get(collection_name, {}):
                        warnings.append(
                            f"Server '{safe_name}' points to a local proxy URL but has no original entry in '{backup_path.name}'."
                        )
                    elif not has_backup:
                        unverified_local_proxies.append(safe_name)
                else:
                    try:
                        _remote_endpoint(remote_url)
                    except ValueError as error:
                        warnings.append(f"Server '{safe_name}': {error}")
                    unwrapped_names.append(safe_name)
                continue

            alt_url = next(
                (
                    (key, entry[key])
                    for key in ("serverUrl", "sseUrl", "httpUrl", "endpoint")
                    if isinstance(entry.get(key), str) and entry.get(key)
                ),
                None,
            )
            if alt_url is not None:
                alt_key, _ = alt_url
                unwrapped_names.append(safe_name)
                warnings.append(
                    f"Server '{safe_name}' uses unrecognized URL key '{alt_key}'; IntentGuard only auto-proxies 'url' entries."
                )

    total = len(wrapped_names) + len(unwrapped_names)
    details: dict[str, object] = {
        "path": str(config_path),
        "total_servers": total,
        "wrapped_count": len(wrapped_names),
        "unwrapped_count": len(unwrapped_names),
        "wrapped_servers": wrapped_names,
        "unwrapped_servers": unwrapped_names,
        "backup_present": has_backup,
        "unverified_local_proxies": unverified_local_proxies,
    }

    if total == 0:
        warnings.append("No MCP servers found in configuration.")
        return DoctorCheck(
            id="mcp_config",
            name="MCP Client Config",
            status="WARN",
            summary=f"No MCP servers found in {config_path}.",
            details=details,
            warnings=warnings,
        )

    if unwrapped_names:
        warnings.append(
            f"{len(unwrapped_names)} of {total} MCP server(s) are not wrapped by IntentGuard: "
            + ", ".join(unwrapped_names)
        )
        return DoctorCheck(
            id="mcp_config",
            name="MCP Client Config",
            status="WARN",
            summary=f"{len(wrapped_names)}/{total} MCP server(s) wrapped ({len(unwrapped_names)} unwrapped).",
            details=details,
            warnings=warnings,
        )

    return DoctorCheck(
        id="mcp_config",
        name="MCP Client Config",
        status="WARN" if warnings else "PASS",
        summary=(
            f"All {total}/{total} MCP server(s) wrapped with {len(warnings)} warning(s)."
            if warnings
            else f"All {total}/{total} MCP server(s) are wrapped by IntentGuard."
        ),
        details=details,
        warnings=warnings,
    )


def collect_doctor_report(
    *,
    policy_path: Path | None = None,
    profile: str | None = None,
    database_path: Path | None = None,
    config_path: Path | None = None,
    strict: bool = False,
    platform_override: str | None = None,
    which: Callable[[str], str | None] | None = None,
    bwrap_probe: Callable[[str], tuple[bool, str]] | None = None,
    seatbelt_probe: Callable[[str], tuple[bool, str]] | None = None,
    find_spec: Callable[[str], object] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Run all read-only doctor checks and return a structured report."""
    if policy_path is not None and profile is not None:
        raise ValueError("--policy and --profile cannot be used together.")

    resolved_db = (
        database_path
        if database_path is not None
        else Path(".intentguard") / "audit.sqlite3"
    )
    checks: list[DoctorCheck] = [
        _check_runtime(),
        _check_sandbox(
            platform_override=platform_override,
            which=which,
            bwrap_probe=bwrap_probe,
            seatbelt_probe=seatbelt_probe,
        ),
        _check_policy(policy_path, profile=profile),
        _check_audit_db(resolved_db),
        _check_otel(find_spec=find_spec, env=env),
    ]
    if config_path is not None:
        checks.append(_check_mcp_config(config_path))

    counts = {
        "pass": sum(1 for item in checks if item.status == "PASS"),
        "warn": sum(1 for item in checks if item.status == "WARN"),
        "fail": sum(1 for item in checks if item.status == "FAIL"),
    }
    ok = counts["fail"] == 0 and (not strict or counts["warn"] == 0)
    return {
        "ok": ok,
        "strict": strict,
        "summary": counts,
        "checks": [asdict(item) for item in checks],
    }


def format_doctor_text(report: Mapping[str, object]) -> str:
    """Format a doctor report as concise human-readable diagnostic lines."""
    lines = ["IntentGuard Doctor"]
    checks = report.get("checks", [])
    if not isinstance(checks, list):
        raise TypeError("Doctor report 'checks' must be a list.")
    for item in checks:
        if not isinstance(item, dict):
            raise TypeError("Each doctor check entry must be a dict.")
        lines.append(f"[{item['status']}] {item['name']}: {item['summary']}")
        lines.extend(
            f"       warning: {warning}"
            for warning in item.get("warnings", [])
            if warning != item["summary"]
        )
    summary = report["summary"]
    if not isinstance(summary, dict):
        raise TypeError("Doctor report 'summary' must be a dict.")
    lines.append(
        f"Summary: {summary['pass']} passed, {summary['warn']} warning(s), "
        f"{summary['fail']} failed (strict={'on' if report.get('strict') else 'off'})."
    )
    return "\n".join(lines)


def run_doctor(
    *,
    policy_path: Path | None = None,
    profile: str | None = None,
    database_path: Path | None = None,
    config_path: Path | None = None,
    as_json: bool = False,
    strict: bool = False,
) -> int:
    """Execute `intentguard doctor`, print report, and return exit code 0 or 1."""
    try:
        report = collect_doctor_report(
            policy_path=policy_path,
            profile=profile,
            database_path=database_path,
            config_path=config_path,
            strict=strict,
        )
    except ValueError as error:
        print(f"IntentGuard doctor failed: {error}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_doctor_text(report))
    return 0 if report["ok"] else 1
