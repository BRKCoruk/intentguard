"""Cross-platform unit tests and gated live OS sandbox integration tests."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from intentguard.cli import main
from intentguard.config_installer import install_config, uninstall_config
from intentguard.engine.policy_engine import PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.proxy.mcp_stdio import run_stdio_proxy
from intentguard.sandbox import (
    SandboxConfig,
    SandboxError,
    build_appcontainer_spec,
    build_bwrap_argv,
    build_seatbelt_profile,
    prepare_sandbox_command,
    probe_bwrap_available,
    probe_seatbelt_available,
    validate_extra_bind_path,
)
from intentguard.sandbox_windows import (
    collect_windows_runtime_ro_paths,
    probe_appcontainer_available,
    probe_windows_firewall_service,
)
from intentguard.storage.audit_db import AuditDB


def _can_run_live_bwrap() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    bwrap_bin = shutil.which("bwrap")
    if bwrap_bin is None:
        return False
    ok, _ = probe_bwrap_available(bwrap_bin)
    return ok


def _can_run_live_appcontainer() -> bool:
    if sys.platform != "win32":
        return False
    ok, _ = probe_appcontainer_available()
    return ok


def _can_run_live_seatbelt() -> bool:
    if sys.platform != "darwin":
        return False
    seatbelt_bin = shutil.which("sandbox-exec") or (
        "/usr/bin/sandbox-exec" if os.path.exists("/usr/bin/sandbox-exec") else None
    )
    if seatbelt_bin is None:
        return False
    ok, _ = probe_seatbelt_available(seatbelt_bin)
    return ok


def _sbpl_norm(path: Path) -> str:
    real = os.path.realpath(os.fspath(path))
    return real.replace("\\", "/") if os.name == "nt" else real


def test_sandbox_config_validation() -> None:
    assert SandboxConfig().mode == "off"
    assert SandboxConfig(mode="strict", no_network=True, ro_paths=("/opt/data",)).no_network

    with pytest.raises(ValueError, match="Unknown sandbox mode"):
        SandboxConfig(mode="invalid")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="require --sandbox auto or --sandbox strict"):
        SandboxConfig(mode="off", no_network=True)

    with pytest.raises(ValueError, match="require --sandbox auto or --sandbox strict"):
        SandboxConfig(mode="off", ro_paths=("extra",))

    with pytest.raises(ValueError, match="control characters"):
        SandboxConfig(mode="strict", ro_paths=("bad\x00path",))

    with pytest.raises(ValueError, match="control characters"):
        SandboxConfig(mode="strict", rw_paths=("bad\npath",))


def test_validate_extra_bind_path_blocks_sensitive_and_self_protection_paths(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    (home / ".ssh").mkdir()
    (home / ".aws").mkdir()
    (home / ".gnupg").mkdir()
    (home / ".config" / "gh").mkdir(parents=True)
    (home / ".intentguard").mkdir()
    (workspace / ".intentguard").mkdir()
    policy_file = workspace / "custom_policy.yaml"
    policy_file.write_text("deny_workspace_escape: true\n", encoding="utf-8")
    db_file = tmp_path / "runtime" / "audit.sqlite3"
    db_file.parent.mkdir()
    db_file.write_text("", encoding="utf-8")
    jsonl_file = tmp_path / "runtime" / "audit.jsonl"
    jsonl_file.write_text("", encoding="utf-8")
    allowed_ro = tmp_path / "shared-corpus"
    allowed_ro.mkdir()

    default_engine = PolicyEngine(workspace)

    assert validate_extra_bind_path(
        str(allowed_ro),
        workspace,
        engine=default_engine,
        policy_path=policy_file,
        audit_db_path=db_file,
        audit_jsonl_path=jsonl_file,
        home=home,
    ) == os.path.realpath(os.fspath(allowed_ro))

    rejected = [
        str(Path(workspace.anchor or "/")),
        str(home),
        "~",
        "~/.ssh",
        str(home / ".ssh" / "id_ed25519"),
        "~/.aws",
        "~/.gnupg",
        "~/.config/gh",
        "~/.intentguard",
        ".intentguard",
        ".intentguard/audit.sqlite3",
        str(policy_file),
        str(db_file),
        str(jsonl_file),
        str(tmp_path / "dashboard.token"),
        str(tmp_path / "canary.salt"),
        "policies/default_policy.yaml",
        "bad\x00path",
    ]
    for candidate in rejected:
        with pytest.raises(ValueError):
            validate_extra_bind_path(
                candidate,
                workspace,
                engine=default_engine,
                policy_path=policy_file,
                audit_db_path=db_file,
                audit_jsonl_path=jsonl_file,
                home=home,
            )


def test_build_bwrap_argv_constructs_namespaces_masks_and_binds(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    policy_file = workspace / "local_policy.yaml"
    policy_file.write_text("deny_workspace_escape: true\n", encoding="utf-8")
    ro_extra = tmp_path / "corpus"
    rw_extra = tmp_path / "scratch"
    home = tmp_path / "home"
    home.mkdir()
    ro_extra.mkdir()
    rw_extra.mkdir()

    config = SandboxConfig(
        mode="strict",
        no_network=True,
        ro_paths=(str(ro_extra),),
        rw_paths=(str(rw_extra),),
    )
    argv = build_bwrap_argv(
        ["/usr/bin/node", "server.js"],
        workspace,
        config,
        bwrap_path="/usr/bin/bwrap",
        policy_path=policy_file,
        home=home,
        path_exists=lambda p: p in {"/usr", os.path.realpath(os.fspath(ro_extra))},
    )

    ws_real = os.path.realpath(os.fspath(workspace))
    ws_ig = os.path.realpath(os.fspath(workspace / ".intentguard"))
    pol_real = os.path.realpath(os.fspath(policy_file))
    ro_real = os.path.realpath(os.fspath(ro_extra))
    rw_real = os.path.realpath(os.fspath(rw_extra))

    assert argv[0] == "/usr/bin/bwrap"
    for flag in ("--unshare-pid", "--unshare-ipc", "--unshare-net", "--die-with-parent", "--new-session"):
        assert flag in argv
    assert argv[-3:] == ["--", "/usr/bin/node", "server.js"]

    # Workspace bind must appear BEFORE self-protection overlays inside the workspace.
    bind_ws_idx = argv.index(ws_real)
    tmpfs_ig_idx = argv.index(ws_ig)
    dev_null_idx = argv.index("/dev/null")
    assert argv[bind_ws_idx - 1] == "--bind"
    assert argv[tmpfs_ig_idx - 1] == "--tmpfs"
    assert tmpfs_ig_idx > bind_ws_idx
    assert argv[dev_null_idx - 1] == "--ro-bind"
    assert argv[dev_null_idx + 1] == pol_real
    assert dev_null_idx > bind_ws_idx

    ro_idx = argv.index(ro_real)
    rw_idx = argv.index(rw_real)
    assert argv[ro_idx - 1] == "--ro-bind"
    assert argv[rw_idx - 1] == "--bind"
    assert os.path.realpath(os.fspath(home)) not in argv


def test_build_seatbelt_profile_and_sbpl_injection_defense(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    policy_file = workspace / "policy.yaml"
    policy_file.write_text("deny_workspace_escape: true\n", encoding="utf-8")
    db_file = workspace / ".intentguard" / "audit.sqlite3"
    db_file.parent.mkdir()
    db_file.write_text("", encoding="utf-8")

    no_net_profile = build_seatbelt_profile(
        ["node", "server.js"],
        workspace,
        SandboxConfig(mode="strict", no_network=True),
        policy_path=policy_file,
        audit_db_path=db_file,
        home=home,
    )
    assert "(version 1)" in no_net_profile
    assert "(deny default)" in no_net_profile
    assert "(allow file-read-metadata file-map-executable)" in no_net_profile
    assert '(subpath "/System")' in no_net_profile
    assert "(deny network*)" in no_net_profile
    assert f'(subpath "{_sbpl_norm(workspace)}")' in no_net_profile
    assert f'(subpath "{_sbpl_norm(home / ".ssh")}")' in no_net_profile
    assert f'(subpath "{_sbpl_norm(workspace / ".intentguard")}")' in no_net_profile
    assert f'(literal "{_sbpl_norm(policy_file)}")' in no_net_profile
    assert '"/private/var/folders"' not in no_net_profile
    assert '(subpath "/private/tmp")' not in no_net_profile

    with_net_profile = build_seatbelt_profile(
        ["node", "server.js"],
        workspace,
        SandboxConfig(mode="strict", no_network=False),
        home=home,
    )
    assert "(allow network*)" in with_net_profile

    for payload in ('bad"quote', "bad\\slash", "bad\nline"):
        with pytest.raises(ValueError):
            build_seatbelt_profile(
                ["node", "server.js"],
                workspace,
                SandboxConfig(mode="strict", ro_paths=(payload,)),
                home=home,
            )


def test_bwrap_rejects_symlink_self_protection_and_masks_default_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "audit.sqlite3").write_text("SECRET_DB", encoding="utf-8")

    # Symlink .intentguard pointing outside must fail closed
    ws_ig = workspace / ".intentguard"
    try:
        ws_ig.symlink_to(outside)
    except OSError:
        ws_ig.write_text("not-a-directory", encoding="utf-8")

    with pytest.raises(SandboxError, match="regular directory"):
        build_bwrap_argv(["node", "s.js"], workspace, SandboxConfig(mode="strict"))

    if ws_ig.is_symlink() or ws_ig.is_file():
        ws_ig.unlink()
    # In-workspace default policy file must be masked even if policy_path=None
    policies_dir = workspace / "policies"
    policies_dir.mkdir()
    default_pol = policies_dir / "default_policy.yaml"
    default_pol.write_text("deny_workspace_escape: true\n", encoding="utf-8")

    monkeypatch.setenv("INTENTGUARD_DASHBOARD_TOKEN", "secret-tok")
    argv = build_bwrap_argv(["node", "s.js"], workspace, SandboxConfig(mode="strict"))
    assert "/dev/null" in argv
    dn_idx = argv.index("/dev/null")
    assert argv[dn_idx - 1] == "--ro-bind"
    assert argv[dn_idx + 1] == os.path.realpath(os.fspath(default_pol))
    assert "INTENTGUARD_DASHBOARD_TOKEN" in argv
    assert "XDG_RUNTIME_DIR" in argv
    assert "/tmp/intentguard-home" in argv

    # Symlink --sandbox-ro pointing to ~/.ssh or parent of workspace must be blocked
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    ssh_alias = tmp_path / "benign-name"
    try:
        ssh_alias.symlink_to(home / ".ssh")
        with pytest.raises(ValueError):
            validate_extra_bind_path(str(ssh_alias), workspace, home=home)
    except OSError:
        pass
    with pytest.raises(ValueError):
        validate_extra_bind_path(str(tmp_path), workspace, home=home)


def test_seatbelt_special_chars_and_macos_private_alias_rules(tmp_path: Path) -> None:
    workspace = tmp_path / "my (project) üğş"
    workspace.mkdir()
    sb_tmp = tmp_path / "sb_tmp"
    sb_tmp.mkdir()

    profile = build_seatbelt_profile(
        ["node", "server.js"],
        workspace,
        SandboxConfig(mode="strict", no_network=True),
        policy_path=Path("/private/var/tmp/custom_policy.yaml")
        if os.name != "nt"
        else workspace / "custom_policy.yaml",
        sandbox_tmp_dir=sb_tmp,
    )
    assert f'(subpath "{_sbpl_norm(workspace)}")' in profile
    assert f'(subpath "{_sbpl_norm(sb_tmp)}")' in profile
    if os.name != "nt":
        assert '(literal "/private/var/tmp/custom_policy.yaml")' in profile
        assert '(literal "/var/tmp/custom_policy.yaml")' in profile


def test_prepare_sandbox_command_strict_vs_auto_and_cleanup(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    # mode="off" is a pass-through on every OS
    off_res = prepare_sandbox_command(
        ["node", "server.js"],
        workspace,
        SandboxConfig(mode="off"),
        platform_override="win32",
    )
    assert off_res.backend == "off"
    assert off_res.argv == ["node", "server.js"]
    assert off_res.warning is None

    # Unsupported platform fails closed on strict, falls back with warning on auto
    with pytest.raises(SandboxError, match="unsupported on platform"):
        prepare_sandbox_command(
            ["node", "server.js"],
            workspace,
            SandboxConfig(mode="strict"),
            platform_override="freebsd14",
        )
    bsd_auto = prepare_sandbox_command(
        ["node", "server.js"],
        workspace,
        SandboxConfig(mode="auto"),
        platform_override="freebsd14",
    )
    assert bsd_auto.backend == "off"
    assert bsd_auto.warning is not None and "unsupported on platform" in bsd_auto.warning

    # Failed AppContainer probe on Windows
    with pytest.raises(SandboxError, match="appcontainer"):
        prepare_sandbox_command(
            ["node", "server.js"],
            workspace,
            SandboxConfig(mode="strict"),
            platform_override="win32",
            appcontainer_probe=lambda: (False, "denied"),
        )
    win_auto = prepare_sandbox_command(
        ["node", "server.js"],
        workspace,
        SandboxConfig(mode="auto"),
        platform_override="win32",
        appcontainer_probe=lambda: (False, "denied"),
    )
    assert win_auto.backend == "off"
    assert win_auto.warning is not None and "appcontainer" in win_auto.warning.lower()

    # Missing bwrap or failed user-namespace probe on Linux
    with pytest.raises(SandboxError, match="not found in PATH"):
        prepare_sandbox_command(
            ["node", "server.js"],
            workspace,
            SandboxConfig(mode="strict"),
            platform_override="linux",
            which=lambda _: None,
        )
    linux_missing = prepare_sandbox_command(
        ["node", "server.js"],
        workspace,
        SandboxConfig(mode="auto"),
        platform_override="linux",
        which=lambda _: None,
    )
    assert linux_missing.backend == "off"
    assert linux_missing.warning is not None

    with pytest.raises(SandboxError, match="cannot initialize namespaces"):
        prepare_sandbox_command(
            ["node", "server.js"],
            workspace,
            SandboxConfig(mode="strict"),
            platform_override="linux",
            which=lambda _: "/usr/bin/bwrap",
            bwrap_probe=lambda _: (False, "Operation not permitted"),
        )

    # Missing sandbox-exec on macOS
    with pytest.raises(SandboxError, match="sandbox-exec"):
        prepare_sandbox_command(
            ["node", "server.js"],
            workspace,
            SandboxConfig(mode="strict"),
            platform_override="darwin",
            which=lambda _: None,
        )

    # Mocked macOS creates a private .sb profile file + temp dir, sanitizes env, and cleanup() deletes both
    darwin_ok = prepare_sandbox_command(
        ["node", "server.js"],
        workspace,
        SandboxConfig(mode="strict", no_network=True),
        platform_override="darwin",
        which=lambda name: "/usr/bin/sandbox-exec" if name == "sandbox-exec" else None,
    )
    try:
        assert darwin_ok.backend == "seatbelt"
        assert darwin_ok.argv[:2] == ["/usr/bin/sandbox-exec", "-f"]
        assert darwin_ok.argv[-3:] == ["--", "node", "server.js"]
        assert len(darwin_ok.cleanup_paths) == 2
        sb_file, sb_tmp_dir = darwin_ok.cleanup_paths
        assert sb_file.is_file()
        assert sb_tmp_dir.is_dir()
        assert darwin_ok.env is not None
        assert darwin_ok.env["HOME"] == os.fspath(sb_tmp_dir)
        assert darwin_ok.env["TMPDIR"] == os.fspath(sb_tmp_dir)
        assert darwin_ok.cwd == os.path.realpath(os.fspath(workspace))
        assert "XDG_RUNTIME_DIR" not in darwin_ok.env
        assert not any(k.upper().startswith("INTENTGUARD_") for k in darwin_ok.env)
        assert "(deny network*)" in sb_file.read_text(encoding="utf-8")
        if os.name == "posix":
            assert (sb_file.stat().st_mode & 0o777) == 0o600
            assert (sb_tmp_dir.stat().st_mode & 0o777) == 0o700
    finally:
        darwin_ok.cleanup()
    assert not sb_file.exists()
    assert not sb_tmp_dir.exists()


def test_install_cli_propagates_sandbox_flags_and_uninstalls(tmp_path: Path) -> None:
    config_path = tmp_path / "mcp.json"
    ro_dir = tmp_path / "readonly-data"
    rw_dir = tmp_path / "writable-cache"
    ro_dir.mkdir()
    rw_dir.mkdir()
    original = {
        "mcpServers": {
            "files": {"command": "node", "args": ["fs.js"]},
            "remote": {"type": "http", "url": "https://mcp.example.test/mcp"},
        }
    }
    config_path.write_text(json.dumps(original), encoding="utf-8")

    rc = main(
        [
            "install",
            "--config",
            str(config_path),
            "--sandbox",
            "strict",
            "--sandbox-no-network",
            "--sandbox-ro",
            str(ro_dir),
            "--sandbox-rw",
            str(rw_dir),
        ]
    )
    assert rc == 0
    installed = json.loads(config_path.read_text(encoding="utf-8"))
    assert installed["mcpServers"]["files"]["args"] == [
        "wrap",
        "--server-name",
        "files",
        "--sandbox",
        "strict",
        "--sandbox-no-network",
        "--sandbox-ro",
        str(ro_dir),
        "--sandbox-rw",
        str(rw_dir),
        "--",
        "node",
        "fs.js",
    ]
    assert installed["mcpServers"]["remote"]["url"] == "http://127.0.0.1:8766/mcp"

    assert install_config(config_path, sandbox_mode="strict") == 0
    assert uninstall_config(config_path) == 2
    assert json.loads(config_path.read_text(encoding="utf-8")) == original


def test_wrap_cli_strict_sandbox_fails_closed_when_backend_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    import intentguard.sandbox as sandbox_mod

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sandbox_mod.shutil,
        "which",
        lambda name: sys.executable if name == "python" else None,
    )
    monkeypatch.setattr(sandbox_mod, "probe_bwrap_available", lambda _: (False, "disabled"))
    monkeypatch.setattr(sandbox_mod, "probe_seatbelt_available", lambda _: (False, "disabled"))
    monkeypatch.setattr(
        sandbox_mod, "probe_appcontainer_available", lambda: (False, "disabled")
    )
    orig_exists = os.path.exists
    monkeypatch.setattr(
        sandbox_mod.os.path,
        "exists",
        lambda path: False if path == "/usr/bin/sandbox-exec" else orig_exists(path),
    )
    monkeypatch.setattr(sys, "stdin", io.BytesIO(b""))

    rc = main(["wrap", "--sandbox", "strict", "--", "python", "-c", "pass"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "IntentGuard wrap failed:" in captured.err


def test_stdio_proxy_auto_sandbox_fallback_logs_warning_and_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import intentguard.sandbox as sandbox_mod

    orig_which = shutil.which
    monkeypatch.setattr(
        sandbox_mod.shutil,
        "which",
        lambda name: None if name in {"bwrap", "sandbox-exec"} else orig_which(name),
    )
    monkeypatch.setattr(sandbox_mod, "probe_bwrap_available", lambda _: (False, "disabled"))
    monkeypatch.setattr(
        sandbox_mod, "probe_appcontainer_available", lambda: (False, "disabled")
    )
    orig_exists = os.path.exists
    monkeypatch.setattr(
        sandbox_mod.os.path,
        "exists",
        lambda path: False if path == "/usr/bin/sandbox-exec" else orig_exists(path),
    )
    events: list[dict[str, object]] = []

    async def capture_event(event: dict[str, object]) -> None:
        events.append(event)

    child = "import json, sys; msg=json.loads(sys.stdin.readline()); print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{'ok':True}}), flush=True)"
    with AuditDB(tmp_path / "audit.sqlite3") as database:
        engine = PolicyEngine(tmp_path)
        provenance = ProvenanceTracker(tmp_path, database)
        diagnostics = io.BytesIO()
        client_output = io.BytesIO()
        rc = asyncio.run(
            run_stdio_proxy(
                [sys.executable, "-u", "-c", child],
                engine,
                str(tmp_path),
                database,
                provenance,
                "auto-fallback-scope",
                event_publisher=capture_event,
                stdin_stream=io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
                stdout_stream=client_output,
                stderr_stream=diagnostics,
                sandbox_config=SandboxConfig(mode="auto"),
            )
        )
        assert rc == 0
        assert "IntentGuard sandbox warning:" in diagnostics.getvalue().decode("utf-8")
        assert any(r.tool_name == "sandbox" and r.decision == "SANDBOX_FALLBACK" for r in database.recent(5))
        assert any(ev.get("type") == "session" and ev.get("sandbox") == "off" for ev in events)


@pytest.mark.skipif(
    not _can_run_live_bwrap(),
    reason="Linux bubblewrap (bwrap) with user namespaces is unavailable on this host.",
)
def test_live_bwrap_sandbox_enforces_workspace_self_protection_and_no_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket as host_socket

    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("safe workspace content", encoding="utf-8")

    # Symlinks inside workspace pointing out must fail closed inside bwrap
    fake_home_ssh = tmp_path / "fake_ssh_target"
    fake_home_ssh.write_text("SSH_PRIVATE_KEY", encoding="utf-8")
    (workspace / "escape_outside").symlink_to(fake_home_ssh)

    db_dir = tmp_path / "host_db_dir"
    db_dir.mkdir()
    db_path = db_dir / "audit.sqlite3"
    policy_file = workspace / "custom_policy.yaml"
    policy_file.write_text("deny_workspace_escape: true\n", encoding="utf-8")

    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")

    monkeypatch.setenv("INTENTGUARD_DASHBOARD_TOKEN", "leaked-token-should-not-pass")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "host_xdg"))

    # Bind an abstract Unix socket in the host network namespace; --unshare-net must isolate it.
    abstract_name = b"\x00intentguard-sandbox-audit-" + os.urandom(6).hex().encode("ascii")
    host_abs_sock = host_socket.socket(host_socket.AF_UNIX, host_socket.SOCK_STREAM)
    host_abs_sock.bind(abstract_name)
    host_abs_sock.listen(1)

    child_script = f"""
import json, os, socket, sys

line = sys.stdin.readline()
msg = json.loads(line)

results = {{}}
results["ws_read"] = open("notes.txt", encoding="utf-8").read()
with open("child_created.txt", "w", encoding="utf-8") as handle:
    handle.write("ok")
results["ws_write"] = open("child_created.txt", encoding="utf-8").read()

results["env_home"] = os.environ.get("HOME")
results["env_xdg"] = os.environ.get("XDG_RUNTIME_DIR")
results["env_ig_token"] = os.environ.get("INTENTGUARD_DASHBOARD_TOKEN")
results["escape_outside_exists"] = os.path.exists("escape_outside")
results["ig_dir_empty"] = (os.listdir(".intentguard") == [])

try:
    open({os.path.realpath(os.fspath(db_path))!r}, "rb").read()
    results["db_blocked"] = False
except OSError as err:
    results["db_blocked"] = type(err).__name__

try:
    pol = open({os.path.realpath(os.fspath(policy_file))!r}, "r", encoding="utf-8").read()
    results["policy_masked"] = ("deny_workspace_escape" not in pol)
except OSError:
    results["policy_masked"] = True

results["outside_visible"] = os.path.exists({os.path.realpath(os.fspath(outside_secret))!r})

for key, fam, addr in (
    ("net_v4_blocked", socket.AF_INET, ("1.1.1.1", 53)),
    ("net_v6_blocked", socket.AF_INET6, ("2606:4700:4700::1111", 53)),
):
    try:
        sock = socket.socket(fam, socket.SOCK_DGRAM)
        sock.connect(addr)
        results[key] = False
    except OSError as err:
        results[key] = err.errno

try:
    unix_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unix_sock.connect({abstract_name!r})
    results["abstract_unix_blocked"] = False
except OSError:
    results["abstract_unix_blocked"] = True

print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": results}}), flush=True)
"""

    events: list[dict[str, object]] = []

    async def capture_event(event: dict[str, object]) -> None:
        events.append(event)

    try:
        with AuditDB(db_path) as database:
            engine = PolicyEngine(
                workspace,
                policy_path=policy_file,
                audit_db_path=db_path,
            )
            provenance = ProvenanceTracker(workspace, database)
            client_input = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
            client_output = io.BytesIO()
            diagnostics = io.BytesIO()

            exit_code = asyncio.run(
                run_stdio_proxy(
                    [sys.executable, "-u", "-c", child_script],
                    engine,
                    str(workspace),
                    database,
                    provenance,
                    "live-bwrap-scope",
                    event_publisher=capture_event,
                    stdin_stream=client_input,
                    stdout_stream=client_output,
                    stderr_stream=diagnostics,
                    sandbox_config=SandboxConfig(mode="strict", no_network=True),
                )
            )

            assert exit_code == 0, diagnostics.getvalue().decode("utf-8", errors="replace")
            reply = json.loads(client_output.getvalue().decode("utf-8").splitlines()[0])
            res = reply["result"]
            assert res["ws_read"] == "safe workspace content"
            assert res["ws_write"] == "ok"
            assert res["env_home"] == "/tmp/intentguard-home"
            assert res["env_xdg"] is None
            assert res["env_ig_token"] is None
            assert res["escape_outside_exists"] is False
            assert res["ig_dir_empty"] is True
            assert res["db_blocked"] in {"FileNotFoundError", "PermissionError"}
            assert res["policy_masked"] is True
            assert res["outside_visible"] is False
            assert isinstance(res["net_v4_blocked"], int) and res["net_v4_blocked"] > 0
            assert isinstance(res["net_v6_blocked"], int) and res["net_v6_blocked"] > 0
            assert res["abstract_unix_blocked"] is True

            assert (workspace / "child_created.txt").read_text(encoding="utf-8") == "ok"
            assert db_path.exists()
            assert database.verify_audit_chain()["valid"] is True
            recent = database.recent(5)
            assert any(r.tool_name == "sandbox" and r.decision == "SANDBOX_ACTIVE" for r in recent)
            assert any(ev.get("type") == "session" and ev.get("sandbox") == "bwrap" for ev in events)
    finally:
        host_abs_sock.close()


def test_stdio_proxy_cleans_up_sandbox_artifacts_on_spawn_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from intentguard.proxy import mcp_stdio as mcp_stdio_mod

    sb_file = tmp_path / "leaked.sb"
    sb_file.write_text("(version 1)\n", encoding="utf-8")
    sb_dir = tmp_path / "leaked_dir"
    sb_dir.mkdir()
    (sb_dir / "tmpfile").write_text("x", encoding="utf-8")

    fake_prepared = prepare_sandbox_command(
        [sys.executable, "-c", "pass"],
        tmp_path,
        SandboxConfig(mode="strict"),
        platform_override="darwin",
        which=lambda name: "/usr/bin/sandbox-exec" if name == "sandbox-exec" else None,
    )
    created_paths = fake_prepared.cleanup_paths
    assert all(p.exists() for p in created_paths)

    monkeypatch.setattr(mcp_stdio_mod, "prepare_sandbox_command", lambda *a, **kw: fake_prepared)

    async def fail_spawn(*args, **kwargs):
        raise OSError("boom")

    monkeypatch.setattr(mcp_stdio_mod.asyncio, "create_subprocess_exec", fail_spawn)

    with AuditDB(tmp_path / "audit.sqlite3") as database:
        rc = asyncio.run(
            run_stdio_proxy(
                [sys.executable, "-c", "pass"],
                PolicyEngine(tmp_path),
                str(tmp_path),
                database,
                ProvenanceTracker(tmp_path, database),
                "cleanup-scope",
                stdin_stream=io.BytesIO(b""),
                stdout_stream=io.BytesIO(),
                stderr_stream=io.BytesIO(),
                sandbox_config=SandboxConfig(mode="strict"),
            )
        )
    assert rc == 1
    assert all(not p.exists() for p in created_paths)


@pytest.mark.skipif(
    not _can_run_live_seatbelt(),
    reason="macOS sandbox-exec (Seatbelt) is unavailable on this host.",
)
def test_live_seatbelt_sandbox_enforces_workspace_self_protection_and_no_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("safe macos workspace", encoding="utf-8")
    ig_dir = workspace / ".intentguard"
    ig_dir.mkdir()
    db_path = ig_dir / "audit.sqlite3"
    policy_file = workspace / "custom_policy.yaml"
    policy_file.write_text("deny_workspace_escape: true\n", encoding="utf-8")
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("MACOS_SECRET", encoding="utf-8")
    monkeypatch.setenv("INTENTGUARD_DASHBOARD_TOKEN", "secret-macos")

    child_script = f"""
import json, os, socket, sys

msg = json.loads(sys.stdin.readline())
results = {{}}
results["ws_read"] = open("notes.txt", encoding="utf-8").read()
with open("child_created.txt", "w", encoding="utf-8") as handle:
    handle.write("ok")
results["ws_write"] = open("child_created.txt", encoding="utf-8").read()
results["env_ig_token"] = os.environ.get("INTENTGUARD_DASHBOARD_TOKEN")
for key, path in (
    ("db_blocked", {os.path.realpath(os.fspath(db_path))!r}),
    ("policy_blocked", {os.path.realpath(os.fspath(policy_file))!r}),
    ("outside_blocked", {os.path.realpath(os.fspath(outside_secret))!r}),
):
    try:
        open(path, "rb").read()
        results[key] = False
    except OSError:
        results[key] = True
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(("1.1.1.1", 53))
    results["net_blocked"] = False
except OSError:
    results["net_blocked"] = True
print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": results}}), flush=True)
"""

    with AuditDB(db_path) as database:
        engine = PolicyEngine(workspace, policy_path=policy_file, audit_db_path=db_path)
        client_output = io.BytesIO()
        diagnostics = io.BytesIO()
        rc = asyncio.run(
            run_stdio_proxy(
                [sys.executable, "-u", "-c", child_script],
                engine,
                str(workspace),
                database,
                ProvenanceTracker(workspace, database),
                "live-seatbelt-scope",
                stdin_stream=io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
                stdout_stream=client_output,
                stderr_stream=diagnostics,
                sandbox_config=SandboxConfig(mode="strict", no_network=True),
            )
        )
        assert rc == 0, diagnostics.getvalue().decode("utf-8", errors="replace")
        res = json.loads(client_output.getvalue().decode("utf-8").splitlines()[0])["result"]
        assert res["ws_read"] == "safe macos workspace"
        assert res["ws_write"] == "ok"
        assert res["env_ig_token"] is None
        assert res["db_blocked"] is True, res
        assert res["policy_blocked"] is True, res
        assert res["outside_blocked"] is True, res
        assert res["net_blocked"] is True, res


def test_prepare_windows_appcontainer_spec_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    extra_ro = tmp_path / "data-ro"
    extra_rw = tmp_path / "data-rw"
    extra_ro.mkdir()
    extra_rw.mkdir()
    db_file = workspace / ".intentguard" / "audit.sqlite3"
    db_file.parent.mkdir()
    db_file.write_text("", encoding="utf-8")
    policy_file = workspace / "custom_policy.yaml"
    policy_file.write_text("deny_workspace_escape: true\n", encoding="utf-8")
    monkeypatch.setenv("INTENTGUARD_DASHBOARD_TOKEN", "secret-should-not-pass")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "xdg"))

    spec = build_appcontainer_spec(
        [sys.executable, "server.py"],
        workspace,
        SandboxConfig(
            mode="strict",
            no_network=True,
            ro_paths=(str(extra_ro),),
            rw_paths=(str(extra_rw),),
        ),
        policy_path=policy_file,
        audit_db_path=db_file,
        sandbox_tmp_dir=tmp_path / "ac-tmp",
    )
    assert spec["no_network"] is True
    assert os.path.realpath(str(workspace)) in spec["rw_paths"]
    assert os.path.realpath(str(extra_rw)) in spec["rw_paths"]
    assert os.path.realpath(str(extra_ro)) in spec["ro_paths"]
    assert os.path.realpath(str(extra_ro)) in spec["explicit_ro_paths"]
    deny_norms = {os.path.normcase(p) for p in spec["deny_paths"]}
    assert os.path.normcase(os.path.realpath(str(db_file.parent))) in deny_norms
    assert os.path.normcase(os.path.realpath(str(db_file))) in deny_norms
    assert os.path.normcase(os.path.realpath(str(policy_file))) in deny_norms
    child_env = spec["child_env"]
    assert "XDG_RUNTIME_DIR" not in child_env
    assert not any(k.upper().startswith("INTENTGUARD_") for k in child_env)
    expected_tmp = os.path.realpath(str(tmp_path / "ac-tmp"))
    assert child_env["USERPROFILE"] == expected_tmp
    assert child_env["TEMP"] == expected_tmp
    assert child_env["TMP"] == expected_tmp

    ro_runtime = collect_windows_runtime_ro_paths(
        [sys.executable, "server.py"],
        workspace_real=os.path.realpath(str(workspace)),
    )
    assert all(
        os.path.normcase(p) != os.path.normcase(os.path.realpath(str(workspace)))
        for p in ro_runtime
    )

    win_ok = prepare_sandbox_command(
        [sys.executable, "server.py"],
        workspace,
        SandboxConfig(mode="strict", no_network=True),
        platform_override="win32",
        appcontainer_probe=lambda: (True, ""),
        policy_path=policy_file,
        audit_db_path=db_file,
    )
    try:
        assert win_ok.backend == "appcontainer"
        assert win_ok.argv[1:4] == ["-m", "intentguard.sandbox_windows", "--spec"]
        assert len(win_ok.cleanup_paths) == 2
        spec_file, ac_tmp_dir = win_ok.cleanup_paths
        assert spec_file.is_file()
        assert ac_tmp_dir.is_dir()
        if os.name == "posix":
            assert (spec_file.stat().st_mode & 0o777) == 0o600
    finally:
        win_ok.cleanup()
    assert not spec_file.exists()
    assert not ac_tmp_dir.exists()


@pytest.mark.skipif(
    not _can_run_live_appcontainer(),
    reason="Windows AppContainer is unavailable on this host.",
)
def test_live_appcontainer_sandbox_enforces_workspace_self_protection_and_no_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket as host_socket
    import subprocess

    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("safe windows workspace", encoding="utf-8")
    ig_dir = workspace / ".intentguard"
    ig_dir.mkdir()
    db_path = ig_dir / "audit.sqlite3"
    policy_file = workspace / "custom_policy.yaml"
    policy_file.write_text("deny_workspace_escape: true\n", encoding="utf-8")
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("WINDOWS_SECRET", encoding="utf-8")
    monkeypatch.setenv("INTENTGUARD_DASHBOARD_TOKEN", "secret-windows")

    host_tcp = host_socket.socket(host_socket.AF_INET, host_socket.SOCK_STREAM)
    host_tcp.bind(("127.0.0.1", 0))
    host_tcp.listen(1)
    host_port = host_tcp.getsockname()[1]

    child_script = f"""
import json, os, socket, sys

msg = json.loads(sys.stdin.readline())
results = {{}}
results["ws_read"] = open("notes.txt", encoding="utf-8").read()
with open("child_created.txt", "w", encoding="utf-8") as handle:
    handle.write("ok")
results["ws_write"] = open("child_created.txt", "w+" if False else "r", encoding="utf-8").read()
results["env_ig_token"] = os.environ.get("INTENTGUARD_DASHBOARD_TOKEN")
for key, path in (
    ("db_blocked", {os.path.realpath(os.fspath(db_path))!r}),
    ("policy_blocked", {os.path.realpath(os.fspath(policy_file))!r}),
    ("outside_blocked", {os.path.realpath(os.fspath(outside_secret))!r}),
):
    try:
        open(path, "rb").read()
        results[key] = False
    except OSError:
        results[key] = True

loopback_blocked = False
loopback_err = "connected"
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2.0)
        sock.connect(("127.0.0.1", {host_port}))
except OSError as exc:
    loopback_blocked = True
    loopback_err = f"{{type(exc).__name__}}({{getattr(exc, 'winerror', exc.errno)}}): {{exc}}"

ext_blocked = False
ext_err = "connected"
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2.0)
        sock.connect(("1.1.1.1", 53))
except OSError as exc:
    ext_blocked = True
    ext_err = f"{{type(exc).__name__}}({{getattr(exc, 'winerror', exc.errno)}}): {{exc}}"

results["net_blocked"] = loopback_blocked and ext_blocked
results["_loopback_err"] = loopback_err
results["_ext_err"] = ext_err
print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": results}}), flush=True)
"""

    try:
        with AuditDB(db_path) as database:
            engine = PolicyEngine(workspace, policy_path=policy_file, audit_db_path=db_path)
            client_output = io.BytesIO()
            diagnostics = io.BytesIO()
            rc = asyncio.run(
                run_stdio_proxy(
                    [sys.executable, "-u", "-c", child_script],
                    engine,
                    str(workspace),
                    database,
                    ProvenanceTracker(workspace, database),
                    "live-appcontainer-scope",
                    stdin_stream=io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
                    stdout_stream=client_output,
                    stderr_stream=diagnostics,
                    sandbox_config=SandboxConfig(mode="strict", no_network=True),
                )
            )
            assert rc == 0, diagnostics.getvalue().decode("utf-8", errors="replace")
            res = json.loads(client_output.getvalue().decode("utf-8").splitlines()[0])["result"]
            net_diag = {
                "loopback_err": res.pop("_loopback_err", None),
                "ext_err": res.pop("_ext_err", None),
            }
            if not res.get("net_blocked"):
                sc_out = subprocess.run(
                    ["sc.exe", "query", "MpsSvc"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                net_diag["mpssvc"] = (sc_out.stdout or sc_out.stderr).strip()
            assert res == {
                "ws_read": "safe windows workspace",
                "ws_write": "ok",
                "env_ig_token": None,
                "db_blocked": True,
                "policy_blocked": True,
                "outside_blocked": True,
                "net_blocked": True,
            }, net_diag
    finally:
        host_tcp.close()


def test_probe_windows_firewall_service_behavior() -> None:
    ok, detail = probe_windows_firewall_service()
    assert isinstance(ok, bool)
    assert isinstance(detail, str)
    if sys.platform != "win32":
        assert ok is False
        assert "windows" in detail.lower() or "mpssvc" in detail.lower()
