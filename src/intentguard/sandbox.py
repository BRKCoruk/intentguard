"""Optional OS-level process sandboxing (Linux bwrap, macOS Seatbelt, Windows AppContainer)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from intentguard.sandbox_windows import (
    collect_windows_runtime_ro_paths,
    probe_appcontainer_available,
)

if TYPE_CHECKING:
    from intentguard.engine.policy_engine import PolicyEngine


SANDBOX_MODES: tuple[str, ...] = ("off", "auto", "strict")
SandboxMode = Literal["off", "auto", "strict"]
SandboxBackend = Literal["off", "bwrap", "seatbelt", "appcontainer"]

_LINUX_SYSTEM_RO_REQUIRED = ("/usr",)
_LINUX_SYSTEM_RO_OPTIONAL = (
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/alternatives",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/passwd",
    "/etc/group",
)
_LINUX_SYSTEM_PREFIXES = ("/usr", "/bin", "/sbin", "/lib", "/lib64")


class SandboxError(RuntimeError):
    """Raised when --sandbox strict cannot establish an OS sandbox."""


def _assert_safe_path_str(value: str, label: str) -> str:
    if not value or not value.strip():
        raise ValueError(f"{label} must not be empty.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} contains forbidden control characters.")
    return value


def _is_path_within(candidate: str, root: str) -> bool:
    cand_norm = os.path.normcase(os.path.abspath(candidate))
    root_norm = os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([cand_norm, root_norm]) == root_norm
    except ValueError:
        return False


def _paths_overlap(path_a: str, path_b: str) -> bool:
    return _is_path_within(path_a, path_b) or _is_path_within(path_b, path_a)


def _expand_user_path(raw_path: str, home: Path | None) -> str:
    if home is not None:
        if raw_path == "~":
            return os.fspath(home)
        if raw_path.startswith(("~/", "~\\")):
            return os.fspath(home / raw_path[2:])
    return os.path.expanduser(raw_path)


def _is_filesystem_root(path_str: str) -> bool:
    normalized = os.path.normcase(os.path.abspath(path_str))
    drive, tail = os.path.splitdrive(normalized)
    return tail in {"/", "\\", ""} and (bool(drive) or normalized == "/")


@dataclass(frozen=True)
class SandboxConfig:
    """Configuration for child MCP server OS sandboxing."""

    mode: SandboxMode = "off"
    no_network: bool = False
    ro_paths: tuple[str, ...] = ()
    rw_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.mode not in SANDBOX_MODES:
            raise ValueError(
                f"Unknown sandbox mode {self.mode!r}. Choose from: {', '.join(SANDBOX_MODES)}."
            )
        for p in self.ro_paths:
            _assert_safe_path_str(p, "--sandbox-ro path")
        for p in self.rw_paths:
            _assert_safe_path_str(p, "--sandbox-rw path")
        if self.mode == "off" and (self.no_network or self.ro_paths or self.rw_paths):
            raise ValueError(
                "--sandbox-no-network, --sandbox-ro, and --sandbox-rw require "
                "--sandbox auto or --sandbox strict."
            )


@dataclass
class PreparedSandboxCommand:
    """Prepared argv, sanitized env, and cleanup hooks for a sandboxed child."""

    argv: list[str]
    backend: SandboxBackend
    warning: str | None = None
    cleanup_paths: tuple[Path, ...] = ()
    env: dict[str, str] | None = None
    cwd: str | None = None

    def cleanup(self) -> None:
        for path in self.cleanup_paths:
            try:
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    path.unlink(missing_ok=True)
            except OSError:
                pass


def _sanitized_child_env(
    base_env: Mapping[str, str] | None = None,
    *,
    home_override: str | None = None,
    tmpdir_override: str | None = None,
    windows_profile_override: str | None = None,
) -> dict[str, str]:
    """Strip IntentGuard secrets/runtime dirs and isolate child HOME/TMPDIR."""
    source = os.environ if base_env is None else base_env
    cleaned = {
        key: value
        for key, value in source.items()
        if not key.upper().startswith("INTENTGUARD_") and key != "XDG_RUNTIME_DIR"
    }
    if home_override is not None:
        cleaned["HOME"] = home_override
        cleaned["XDG_CACHE_HOME"] = f"{home_override}/.cache"
        cleaned["XDG_CONFIG_HOME"] = f"{home_override}/.config"
    if tmpdir_override is not None:
        cleaned["TMPDIR"] = tmpdir_override
    if windows_profile_override is not None:
        cleaned["HOME"] = windows_profile_override
        cleaned["USERPROFILE"] = windows_profile_override
        cleaned["LOCALAPPDATA"] = windows_profile_override
        cleaned["APPDATA"] = windows_profile_override
        cleaned["TEMP"] = windows_profile_override
        cleaned["TMP"] = windows_profile_override
        cleaned["TMPDIR"] = windows_profile_override
    return cleaned


def _forbidden_sensitive_dirs(home: Path, workspace_real: str) -> list[str]:
    candidates = [
        home / ".ssh",
        home / ".aws",
        home / ".gnupg",
        home / ".config" / "gh",
        home / ".intentguard",
        Path(workspace_real) / ".intentguard",
    ]
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime:
        candidates.append(Path(xdg_runtime) / "intentguard")
    result: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        for variant in (os.path.abspath(os.fspath(item)), os.path.realpath(os.fspath(item))):
            norm = os.path.normcase(variant)
            if norm not in seen:
                seen.add(norm)
                result.append(variant)
    return result


def _protected_explicit_files(
    *,
    workspace_real: str | None = None,
    engine: PolicyEngine | None = None,
    policy_path: Path | None,
    audit_db_path: Path | None,
    audit_jsonl_path: Path | None,
) -> list[str]:
    files: list[str] = []
    seen: set[str] = set()

    def add_path(candidate: str) -> None:
        norm = os.path.normcase(candidate)
        if norm not in seen:
            seen.add(norm)
            files.append(candidate)

    for explicit in (policy_path, audit_jsonl_path):
        if explicit is not None:
            add_path(os.path.abspath(os.fspath(explicit)))
            add_path(os.path.realpath(os.fspath(explicit)))
    if audit_db_path is not None and str(audit_db_path) != ":memory:":
        for db_base in (
            os.path.abspath(os.fspath(audit_db_path)),
            os.path.realpath(os.fspath(audit_db_path)),
        ):
            add_path(db_base)
            add_path(f"{db_base}-wal")
            add_path(f"{db_base}-shm")

    if workspace_real is not None:
        ws_policies_dir = os.path.join(workspace_real, "policies")
        if os.path.isdir(ws_policies_dir) and not os.path.islink(ws_policies_dir):
            try:
                for entry in sorted(os.listdir(ws_policies_dir)):
                    full = os.path.join(ws_policies_dir, entry)
                    if os.path.isdir(full) and not os.path.islink(full):
                        continue
                    if engine is not None:
                        if engine._is_no_access_path(full, is_canonical=False):
                            add_path(full)
                    elif entry in {"default_policy.yaml", "strict_policy.yaml"}:
                        add_path(full)
            except OSError:
                pass
    return files


def validate_extra_bind_path(
    raw_path: str,
    workspace: str | Path,
    *,
    engine: PolicyEngine | None = None,
    policy_path: Path | None = None,
    audit_db_path: Path | None = None,
    audit_jsonl_path: Path | None = None,
    home: Path | None = None,
) -> str:
    """Validate an extra --sandbox-ro/--sandbox-rw path against self-protection rules."""
    _assert_safe_path_str(raw_path, "Sandbox bind path")
    active_home = home or Path.home()
    home_real = os.path.realpath(os.fspath(active_home))
    workspace_real = os.path.realpath(os.fspath(workspace))
    expanded = _expand_user_path(raw_path, active_home)
    candidate = (
        expanded
        if os.path.isabs(expanded)
        else os.path.join(workspace_real, expanded)
    )
    resolved = os.path.realpath(candidate)

    if _is_filesystem_root(resolved):
        raise ValueError("Refusing to expose filesystem root to sandboxed child.")
    if os.path.normcase(resolved) == os.path.normcase(home_real):
        raise ValueError("Refusing to expose the entire home directory ($HOME) in sandbox.")

    for forbidden_dir in _forbidden_sensitive_dirs(active_home, workspace_real):
        if _paths_overlap(resolved, forbidden_dir):
            raise ValueError(
                f"Refusing sandbox bind overlapping protected directory: {raw_path}"
            )

    for protected_file in _protected_explicit_files(
        policy_path=policy_path,
        audit_db_path=audit_db_path,
        audit_jsonl_path=audit_jsonl_path,
    ):
        if _paths_overlap(resolved, protected_file):
            raise ValueError(
                f"Refusing sandbox bind overlapping protected IntentGuard file: {raw_path}"
            )

    base_name = os.path.basename(os.path.normcase(resolved))
    if base_name in {"dashboard.token", "dashboard.proxy.token", "canary.salt", "audit.hmac.key"}:
        raise ValueError(
            f"Refusing sandbox bind for protected IntentGuard secret file: {raw_path}"
        )

    if engine is not None and engine._is_no_access_path(resolved, is_canonical=True):
        raise ValueError(
            f"Refusing sandbox bind matching policy no_access_paths: {raw_path}"
        )
    return resolved


def _discover_runtime_prefixes(
    executable: str,
    workspace_real: str,
    home_real: str,
    *,
    system_prefixes: Sequence[str] = _LINUX_SYSTEM_PREFIXES,
    extra_forbidden: Sequence[str] = (),
) -> list[str]:
    """Identify narrow runtime prefixes (e.g. virtualenv or interpreter prefix)."""
    candidates: list[str] = []
    abs_exec = os.path.abspath(executable)
    exec_parent = os.path.dirname(abs_exec)
    exec_grandparent = os.path.dirname(exec_parent)
    base_name = os.path.basename(abs_exec).lower()

    if exec_parent and os.path.basename(exec_parent).lower() in {"bin", "scripts"}:
        if os.path.isfile(os.path.join(exec_grandparent, "pyvenv.cfg")) or any(
            os.path.isdir(os.path.join(exec_grandparent, sub))
            for sub in ("lib", "lib64", "node_modules")
        ):
            candidates.append(exec_grandparent)
        else:
            candidates.append(exec_parent)
    elif exec_parent:
        candidates.append(exec_parent)

    real_exec_dir = os.path.dirname(os.path.realpath(abs_exec))
    if real_exec_dir:
        candidates.append(real_exec_dir)

    if "python" in base_name or os.path.normcase(abs_exec) == os.path.normcase(
        os.path.abspath(sys.executable)
    ):
        candidates.extend([sys.prefix, sys.base_prefix])

    selected: list[str] = []
    seen: set[str] = set()
    sys_norms = [os.path.normcase(os.path.realpath(p)) for p in system_prefixes]
    for raw_candidate in candidates:
        if not raw_candidate:
            continue
        real_cand = os.path.realpath(raw_candidate)
        cand_norm = os.path.normcase(real_cand)
        if cand_norm in seen:
            continue
        if _is_filesystem_root(real_cand):
            continue
        if cand_norm == os.path.normcase(home_real):
            continue
        if _is_path_within(home_real, real_cand):
            continue
        if _paths_overlap(real_cand, workspace_real):
            continue
        if any(_paths_overlap(real_cand, f) for f in extra_forbidden):
            continue
        if any(_is_path_within(real_cand, sp) for sp in sys_norms):
            continue
        seen.add(cand_norm)
        selected.append(real_cand)
    return selected


def probe_bwrap_available(bwrap_path: str) -> tuple[bool, str]:
    """Verify that bubblewrap can create user/PID/IPC namespaces on this kernel."""
    check_exec = "/bin/true" if os.path.exists("/bin/true") else sys.executable
    probe_cmd = [
        bwrap_path,
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--new-session",
        "--ro-bind-try",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--",
        check_exec,
    ]
    if check_exec == sys.executable:
        exec_prefix = os.path.realpath(sys.prefix)
        probe_cmd[-2:-2] = ["--ro-bind", exec_prefix, exec_prefix]
        probe_cmd.extend(["-c", "pass"])
    try:
        completed = subprocess.run(
            probe_cmd,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return False, str(error)
    if completed.returncode == 0:
        return True, ""
    detail = (completed.stderr or completed.stdout or f"exit code {completed.returncode}").strip()
    return False, detail


def build_bwrap_argv(
    command: Sequence[str],
    workspace: str | Path,
    config: SandboxConfig,
    *,
    bwrap_path: str = "bwrap",
    engine: PolicyEngine | None = None,
    policy_path: Path | None = None,
    audit_db_path: Path | None = None,
    audit_jsonl_path: Path | None = None,
    home: Path | None = None,
    path_exists: Callable[[str], bool] | None = None,
) -> list[str]:
    """Build deterministic bubblewrap argv wrapping ``command``."""
    if not command:
        raise ValueError("A target MCP server command is required.")
    _assert_safe_path_str(command[0], "Target command executable")
    for index, arg in enumerate(command[1:], start=1):
        if "\x00" in arg:
            raise ValueError(f"Target command argument[{index}] contains NUL byte.")

    exists = path_exists or os.path.exists
    active_home = home or Path.home()
    home_real = os.path.realpath(os.fspath(active_home))
    workspace_real = os.path.realpath(os.fspath(workspace))
    forbidden_dirs = _forbidden_sensitive_dirs(active_home, workspace_real)

    validated_ro = [
        validate_extra_bind_path(
            raw,
            workspace_real,
            engine=engine,
            policy_path=policy_path,
            audit_db_path=audit_db_path,
            audit_jsonl_path=audit_jsonl_path,
            home=active_home,
        )
        for raw in config.ro_paths
    ]
    validated_rw = [
        validate_extra_bind_path(
            raw,
            workspace_real,
            engine=engine,
            policy_path=policy_path,
            audit_db_path=audit_db_path,
            audit_jsonl_path=audit_jsonl_path,
            home=active_home,
        )
        for raw in config.rw_paths
    ]

    argv: list[str] = [
        bwrap_path,
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--new-session",
    ]
    if config.no_network:
        argv.append("--unshare-net")

    for sys_path in _LINUX_SYSTEM_RO_REQUIRED:
        if exists(sys_path):
            argv.extend(["--ro-bind", sys_path, sys_path])
    for opt_path in _LINUX_SYSTEM_RO_OPTIONAL:
        argv.extend(["--ro-bind-try", opt_path, opt_path])

    for prefix in _discover_runtime_prefixes(
        command[0],
        workspace_real,
        home_real,
        extra_forbidden=forbidden_dirs,
    ):
        if exists(prefix):
            argv.extend(["--ro-bind", prefix, prefix])

    argv.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/tmp/intentguard-home",
            "--setenv",
            "HOME",
            "/tmp/intentguard-home",
            "--setenv",
            "XDG_CACHE_HOME",
            "/tmp/intentguard-home/.cache",
            "--setenv",
            "XDG_CONFIG_HOME",
            "/tmp/intentguard-home/.config",
            "--unsetenv",
            "XDG_RUNTIME_DIR",
        ]
    )
    for env_key in list(os.environ):
        if env_key.upper().startswith("INTENTGUARD_"):
            argv.extend(["--unsetenv", env_key])

    for ro_path in validated_ro:
        argv.extend(["--ro-bind", ro_path, ro_path])
    for rw_path in validated_rw:
        argv.extend(["--bind", rw_path, rw_path])

    # Bind the workspace RW, then overlay IntentGuard self-protection masks inside it.
    argv.extend(["--bind", workspace_real, workspace_real, "--chdir", workspace_real])

    ws_intentguard = os.path.join(workspace_real, ".intentguard")
    if os.path.islink(ws_intentguard) or (
        os.path.exists(ws_intentguard) and not os.path.isdir(ws_intentguard)
    ):
        raise SandboxError(
            "Workspace '.intentguard' must be a regular directory (symlinks are blocked fail-closed)."
        )
    argv.extend(["--tmpfs", ws_intentguard])

    for protected_file in _protected_explicit_files(
        workspace_real=workspace_real,
        engine=engine,
        policy_path=policy_path,
        audit_db_path=audit_db_path,
        audit_jsonl_path=audit_jsonl_path,
    ):
        if (
            _is_path_within(protected_file, workspace_real)
            and not _is_path_within(protected_file, ws_intentguard)
            and not os.path.isdir(protected_file)
            and (os.path.isfile(protected_file) or os.path.islink(protected_file))
        ):
            argv.extend(["--ro-bind", "/dev/null", protected_file])

    argv.append("--")
    argv.extend(command)
    return argv


def _validate_sbpl_raw_input(value: str, label: str) -> None:
    _assert_safe_path_str(value, label)
    if '"' in value:
        raise ValueError(f"Unsafe Seatbelt path (quotes disallowed): {value!r}")
    if "\\" in value and not (
        os.name == "nt" and len(value) >= 3 and value[1] == ":" and value[2] in {"\\", "/"}
    ):
        raise ValueError(f"Unsafe Seatbelt path (backslashes disallowed): {value!r}")


def _validate_sbpl_path(path: str, label: str) -> str:
    _assert_safe_path_str(path, label)
    if '"' in path:
        raise ValueError(f"Unsafe Seatbelt path (quotes disallowed): {path!r}")
    if os.name == "nt":
        return path.replace("\\", "/")
    if "\\" in path:
        raise ValueError(f"Unsafe Seatbelt path (backslashes disallowed): {path!r}")
    return path


def _macos_alias_variants(path: str) -> list[str]:
    variants = [path]
    for canonical_prefix, alias_prefix in (
        ("/private/var/", "/var/"),
        ("/private/tmp/", "/tmp/"),
        ("/private/etc/", "/etc/"),
    ):
        if path.startswith(canonical_prefix):
            variants.append(alias_prefix + path[len(canonical_prefix) :])
        elif path.startswith(alias_prefix):
            variants.append(canonical_prefix + path[len(alias_prefix) :])
    return variants


def probe_seatbelt_available(seatbelt_path: str) -> tuple[bool, str]:
    """Verify that macOS sandbox-exec can instantiate a minimal Seatbelt profile."""
    check_exec = "/usr/bin/true" if os.path.exists("/usr/bin/true") else "/bin/true"
    try:
        completed = subprocess.run(
            [seatbelt_path, "-p", "(version 1)(allow default)", check_exec],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return False, str(error)
    if completed.returncode == 0:
        return True, ""
    detail = (completed.stderr or completed.stdout or f"exit code {completed.returncode}").strip()
    return False, detail


def build_seatbelt_profile(
    command: Sequence[str],
    workspace: str | Path,
    config: SandboxConfig,
    *,
    engine: PolicyEngine | None = None,
    policy_path: Path | None = None,
    audit_db_path: Path | None = None,
    audit_jsonl_path: Path | None = None,
    home: Path | None = None,
    sandbox_tmp_dir: str | Path | None = None,
) -> str:
    """Build a strictly escaped macOS Seatbelt (.sb) profile."""
    if not command:
        raise ValueError("A target MCP server command is required.")
    _assert_safe_path_str(command[0], "Target command executable")
    for index, arg in enumerate(command[1:], start=1):
        if "\x00" in arg:
            raise ValueError(f"Target command argument[{index}] contains NUL byte.")

    active_home = home or Path.home()
    home_real = os.path.realpath(os.fspath(active_home))
    workspace_raw = os.fspath(workspace)
    _validate_sbpl_raw_input(workspace_raw, "workspace")
    workspace_real = os.path.realpath(workspace_raw)
    ws_sbpl = _validate_sbpl_path(workspace_real, "workspace")

    validated_ro: list[str] = []
    for raw in config.ro_paths:
        _validate_sbpl_raw_input(raw, "--sandbox-ro path")
        validated_ro.append(
            _validate_sbpl_path(
                validate_extra_bind_path(
                    raw,
                    workspace_real,
                    engine=engine,
                    policy_path=policy_path,
                    audit_db_path=audit_db_path,
                    audit_jsonl_path=audit_jsonl_path,
                    home=active_home,
                ),
                "--sandbox-ro path",
            )
        )
    validated_rw: list[str] = []
    for raw in config.rw_paths:
        _validate_sbpl_raw_input(raw, "--sandbox-rw path")
        validated_rw.append(
            _validate_sbpl_path(
                validate_extra_bind_path(
                    raw,
                    workspace_real,
                    engine=engine,
                    policy_path=policy_path,
                    audit_db_path=audit_db_path,
                    audit_jsonl_path=audit_jsonl_path,
                    home=active_home,
                ),
                "--sandbox-rw path",
            )
        )

    forbidden_dirs = _forbidden_sensitive_dirs(active_home, workspace_real)
    runtime_prefixes = _discover_runtime_prefixes(
        command[0],
        workspace_real,
        home_real,
        system_prefixes=(
            "/usr",
            "/bin",
            "/sbin",
            "/System",
            "/Library/Apple",
            "/private/etc",
            "/etc",
        ),
        extra_forbidden=forbidden_dirs,
    )

    lines: list[str] = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec* process-fork sysctl-read mach-lookup)",
        "(allow process-info* (target self))",
        "(allow signal (target self))",
        "(allow file-read-metadata file-map-executable)",
        '(allow file-ioctl (literal "/dev/dtracehelper"))',
        "(allow file-read*",
        '  (literal "/")',
        '  (subpath "/usr")',
        '  (subpath "/bin")',
        '  (subpath "/sbin")',
        '  (subpath "/System")',
        '  (subpath "/Library/Frameworks")',
        '  (subpath "/Library/Apple")',
        '  (subpath "/opt/homebrew")',
        '  (subpath "/usr/local")',
        '  (subpath "/private/etc")',
        '  (subpath "/etc")',
        '  (subpath "/private/var/db/dyld")',
        '  (subpath "/private/var/db/timezone")',
        '  (literal "/dev/null")',
        '  (literal "/dev/urandom")',
        '  (literal "/dev/random")',
        '  (literal "/dev/zero")',
        '  (literal "/dev/dtracehelper")',
    ]
    lines.extend(
        f'  (subpath "{_validate_sbpl_path(prefix, "runtime prefix")}")'
        for prefix in runtime_prefixes
    )
    lines.append(")")
    lines.extend(
        [
            "(allow file-read* file-write*",
            '  (literal "/dev/null")',
            f'  (subpath "{ws_sbpl}")',
        ]
    )
    if sandbox_tmp_dir is not None:
        sb_tmp_real = _validate_sbpl_path(
            os.path.realpath(os.fspath(sandbox_tmp_dir)), "sandbox_tmp_dir"
        )
        lines.append(f'  (subpath "{sb_tmp_real}")')
    lines.append(")")

    lines.extend(f'(allow file-read* (subpath "{ro_path}"))' for ro_path in validated_ro)
    lines.extend(f'(allow file-read* file-write* (subpath "{rw_path}"))' for rw_path in validated_rw)

    if config.no_network:
        lines.append("(deny network*)")
    else:
        lines.append("(allow network*)")

    # High-precedence trailing denies block self-protection and user secret dirs (plus macOS /private aliases).
    deny_subpaths: list[str] = []
    for item in forbidden_dirs:
        norm_item = _validate_sbpl_path(item, "protected directory")
        for variant in _macos_alias_variants(norm_item):
            if variant not in deny_subpaths:
                deny_subpaths.append(variant)

    deny_literals: list[str] = []
    for item in _protected_explicit_files(
        workspace_real=workspace_real,
        engine=engine,
        policy_path=policy_path,
        audit_db_path=audit_db_path,
        audit_jsonl_path=audit_jsonl_path,
    ):
        norm_lit = _validate_sbpl_path(item, "protected file")
        for variant in _macos_alias_variants(norm_lit):
            if variant not in deny_literals:
                deny_literals.append(variant)

    lines.append("(deny file-read* file-write*")
    lines.extend(f'  (subpath "{sp}")' for sp in deny_subpaths)
    lines.extend(f'  (literal "{lit}")' for lit in deny_literals)
    lines.append('  (regex #".*/(dashboard\\.token|dashboard\\.proxy\\.token|canary\\.salt|audit\\.hmac\\.key)$")')
    lines.append(")")
    return "\n".join(lines) + "\n"


def _write_private_temp_file(prefix: str, suffix: str, content: str) -> Path:
    temp_dir = Path(tempfile.gettempdir())
    for _ in range(16):
        candidate = temp_dir / f"{prefix}{uuid.uuid4().hex}{suffix}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(candidate, flags, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        return candidate
    raise OSError(f"Could not create a unique temporary file ({prefix}*{suffix}).")


def _write_private_profile(profile_text: str) -> Path:
    return _write_private_temp_file("intentguard-seatbelt-", ".sb", profile_text)


def _write_private_json_spec(spec: dict[str, Any]) -> Path:
    return _write_private_temp_file(
        "intentguard-ac-spec-",
        ".json",
        json.dumps(spec, ensure_ascii=False),
    )


def build_appcontainer_spec(
    command: Sequence[str],
    workspace: str | Path,
    config: SandboxConfig,
    *,
    engine: PolicyEngine | None = None,
    policy_path: Path | None = None,
    audit_db_path: Path | None = None,
    audit_jsonl_path: Path | None = None,
    sandbox_tmp_dir: str | Path | None = None,
    home: Path | None = None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build a fail-closed Windows AppContainer execution specification."""
    if not command:
        raise ValueError("A target command is required.")

    active_home = home or Path.home()
    workspace_real = os.path.realpath(os.fspath(workspace))
    tmp_path = (
        os.path.realpath(os.fspath(sandbox_tmp_dir))
        if sandbox_tmp_dir is not None
        else os.path.realpath(tempfile.gettempdir())
    )

    rw_paths: list[str] = [workspace_real]
    if not _paths_overlap(tmp_path, workspace_real):
        rw_paths.append(tmp_path)
    for extra_rw in config.rw_paths:
        resolved_rw = validate_extra_bind_path(
            extra_rw,
            workspace_real,
            engine=engine,
            policy_path=policy_path,
            audit_db_path=audit_db_path,
            audit_jsonl_path=audit_jsonl_path,
            home=active_home,
        )
        if resolved_rw not in rw_paths:
            rw_paths.append(resolved_rw)

    explicit_ro: list[str] = []
    ro_paths: list[str] = list(
        collect_windows_runtime_ro_paths(command, workspace_real=workspace_real)
    )
    for extra_ro in config.ro_paths:
        resolved_ro = validate_extra_bind_path(
            extra_ro,
            workspace_real,
            engine=engine,
            policy_path=policy_path,
            audit_db_path=audit_db_path,
            audit_jsonl_path=audit_jsonl_path,
            home=active_home,
        )
        if resolved_ro not in ro_paths:
            ro_paths.append(resolved_ro)
        if resolved_ro not in explicit_ro:
            explicit_ro.append(resolved_ro)

    deny_paths: list[str] = []
    seen_deny: set[str] = set()

    def add_deny(raw: str) -> None:
        norm = os.path.normcase(raw)
        if norm not in seen_deny:
            seen_deny.add(norm)
            deny_paths.append(raw)

    add_deny(os.path.join(workspace_real, ".intentguard"))
    for item in _protected_explicit_files(
        workspace_real=workspace_real,
        engine=engine,
        policy_path=policy_path,
        audit_db_path=audit_db_path,
        audit_jsonl_path=audit_jsonl_path,
    ):
        add_deny(item)
    granted = tuple(rw_paths) + tuple(ro_paths)
    for forbidden in _forbidden_sensitive_dirs(active_home, workspace_real):
        if any(_paths_overlap(forbidden, allowed) for allowed in granted):
            add_deny(forbidden)

    return {
        "command": list(command),
        "cwd": workspace_real,
        "no_network": bool(config.no_network),
        "rw_paths": rw_paths,
        "ro_paths": ro_paths,
        "explicit_ro_paths": explicit_ro,
        "deny_paths": deny_paths,
        "child_env": _sanitized_child_env(
            base_env,
            windows_profile_override=tmp_path,
        ),
    }


def prepare_sandbox_command(
    command: Sequence[str],
    workspace: str | Path,
    config: SandboxConfig,
    *,
    engine: PolicyEngine | None = None,
    policy_path: Path | None = None,
    audit_db_path: Path | None = None,
    audit_jsonl_path: Path | None = None,
    platform_override: str | None = None,
    which: Callable[[str], str | None] | None = None,
    bwrap_probe: Callable[[str], tuple[bool, str]] | None = None,
    seatbelt_probe: Callable[[str], tuple[bool, str]] | None = None,
    appcontainer_probe: Callable[[], tuple[bool, str]] | None = None,
) -> PreparedSandboxCommand:
    """Prepare OS-sandboxed command argv or apply strict/auto policy on unsupported hosts."""
    if config.mode == "off":
        return PreparedSandboxCommand(argv=list(command), backend="off")

    which_fn = which or shutil.which
    platform = platform_override or sys.platform

    def _handle_unavailable(reason: str) -> PreparedSandboxCommand:
        if config.mode == "strict":
            raise SandboxError(reason)
        return PreparedSandboxCommand(
            argv=list(command),
            backend="off",
            warning=f"{reason} Running unsandboxed because --sandbox auto was selected.",
        )

    if platform.startswith("linux"):
        bwrap_bin = which_fn("bwrap")
        if bwrap_bin is None:
            return _handle_unavailable(
                "OS sandbox backend 'bwrap' (bubblewrap) was not found in PATH."
            )
        probe_fn = bwrap_probe or probe_bwrap_available
        ok, detail = probe_fn(bwrap_bin)
        if not ok:
            suffix = f" ({detail})" if detail else ""
            return _handle_unavailable(
                f"OS sandbox backend 'bwrap' cannot initialize namespaces on this host{suffix}."
            )
        argv = build_bwrap_argv(
            command,
            workspace,
            config,
            bwrap_path=bwrap_bin,
            engine=engine,
            policy_path=policy_path,
            audit_db_path=audit_db_path,
            audit_jsonl_path=audit_jsonl_path,
        )
        return PreparedSandboxCommand(
            argv=argv,
            backend="bwrap",
            env=_sanitized_child_env(os.environ),
        )

    if platform == "darwin":
        seatbelt_bin = which_fn("sandbox-exec") or (
            "/usr/bin/sandbox-exec"
            if platform_override is None and os.path.exists("/usr/bin/sandbox-exec")
            else None
        )
        if seatbelt_bin is None:
            return _handle_unavailable(
                "OS sandbox backend 'sandbox-exec' was not found on macOS."
            )
        if platform_override is None or seatbelt_probe is not None:
            sb_probe_fn = seatbelt_probe or probe_seatbelt_available
            ok, detail = sb_probe_fn(seatbelt_bin)
            if not ok:
                suffix = f" ({detail})" if detail else ""
                return _handle_unavailable(
                    f"OS sandbox backend 'sandbox-exec' cannot initialize on this host{suffix}."
                )
        sandbox_tmp_dir = Path(tempfile.mkdtemp(prefix="intentguard-sb-tmp-"))
        if os.name == "posix":
            os.chmod(sandbox_tmp_dir, 0o700)
        profile_path: Path | None = None
        try:
            profile_text = build_seatbelt_profile(
                command,
                workspace,
                config,
                engine=engine,
                policy_path=policy_path,
                audit_db_path=audit_db_path,
                audit_jsonl_path=audit_jsonl_path,
                sandbox_tmp_dir=sandbox_tmp_dir,
            )
            profile_path = _write_private_profile(profile_text)
        except Exception:
            if profile_path is not None:
                profile_path.unlink(missing_ok=True)
            shutil.rmtree(sandbox_tmp_dir, ignore_errors=True)
            raise
        sandbox_tmp_str = os.fspath(sandbox_tmp_dir)
        return PreparedSandboxCommand(
            argv=[seatbelt_bin, "-f", os.fspath(profile_path), "--", *command],
            backend="seatbelt",
            cleanup_paths=(profile_path, sandbox_tmp_dir),
            env=_sanitized_child_env(
                os.environ,
                home_override=sandbox_tmp_str,
                tmpdir_override=sandbox_tmp_str,
            ),
            cwd=os.path.realpath(os.fspath(workspace)),
        )

    if platform == "win32":
        ac_probe_fn = appcontainer_probe or probe_appcontainer_available
        ok, detail = ac_probe_fn()
        if not ok:
            suffix = f" ({detail})" if detail else ""
            return _handle_unavailable(
                f"OS sandbox backend 'appcontainer' cannot initialize on Windows{suffix}."
            )
        sandbox_tmp_dir = Path(tempfile.mkdtemp(prefix="intentguard-ac-tmp-"))
        spec_path: Path | None = None
        try:
            spec = build_appcontainer_spec(
                command,
                workspace,
                config,
                engine=engine,
                policy_path=policy_path,
                audit_db_path=audit_db_path,
                audit_jsonl_path=audit_jsonl_path,
                sandbox_tmp_dir=sandbox_tmp_dir,
            )
            spec_path = _write_private_json_spec(spec)
        except Exception:
            if spec_path is not None:
                spec_path.unlink(missing_ok=True)
            shutil.rmtree(sandbox_tmp_dir, ignore_errors=True)
            raise
        return PreparedSandboxCommand(
            argv=[
                sys.executable,
                "-m",
                "intentguard.sandbox_windows",
                "--spec",
                os.fspath(spec_path),
            ],
            backend="appcontainer",
            cleanup_paths=(spec_path, sandbox_tmp_dir),
            env=None,
            cwd=os.path.realpath(os.fspath(workspace)),
        )

    return _handle_unavailable(
        f"OS-level process sandboxing (--sandbox) is unsupported on platform {platform!r}."
    )
