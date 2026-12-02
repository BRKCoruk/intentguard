"""Shared user-private runtime path resolution outside workspace trees."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path


def runtime_root() -> Path:
    """Return the user-private runtime base directory outside workspaces."""
    if sys.platform == "win32":
        base = (
            Path(os.environ.get("USERPROFILE") or Path.home())
            / ".intentguard"
            / "run"
        )
    else:
        xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        xdg_path = Path(xdg_runtime).expanduser() if xdg_runtime else None
        if xdg_path is not None and xdg_path.is_absolute():
            base = xdg_path / "intentguard"
        else:
            base = Path.home() / ".intentguard" / "run"
    return Path(os.path.realpath(os.fspath(base)))


def workspace_dir_for_inputs(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Resolve the workspace anchor directory from explicit workspace or DB path."""
    if workspace is not None:
        return Path(workspace).expanduser().resolve()
    if database_path is not None and str(database_path) != ":memory:":
        resolved_db = Path(database_path).expanduser().resolve()
        if resolved_db.parent.name == ".intentguard":
            return resolved_db.parent.parent
        return resolved_db.parent
    return Path.cwd().resolve()


def workspace_runtime_dir(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the per-workspace user-private runtime directory."""
    resolved_workspace = workspace_dir_for_inputs(workspace, database_path)
    canonical_workspace = os.path.normcase(
        os.path.realpath(os.fspath(resolved_workspace))
    )
    workspace_hash = hashlib.sha256(
        canonical_workspace.encode("utf-8")
    ).hexdigest()[:16]
    return runtime_root() / workspace_hash


def canary_salt_path(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the per-workspace user-private canary salt path outside the workspace."""
    return workspace_runtime_dir(workspace, database_path) / "canary.salt"


def audit_hmac_key_path(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the per-workspace user-private audit HMAC key path outside the workspace."""
    return workspace_runtime_dir(workspace, database_path) / "audit.hmac.key"


def dashboard_token_dir(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the per-workspace runtime directory for dashboard tokens."""
    return workspace_runtime_dir(workspace, database_path)


def dashboard_token_path(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the default dashboard operator token file path outside the workspace."""
    return dashboard_token_dir(workspace, database_path) / "dashboard.token"


def dashboard_proxy_token_path(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the default dashboard proxy ingest token file path outside the workspace."""
    return dashboard_token_dir(workspace, database_path) / "dashboard.proxy.token"
