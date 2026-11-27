"""Workspace path canonicalization and symlink escape detection."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PathResolution:
    original_path: str
    canonical_path: str
    workspace_path: str
    is_symlink: bool
    escapes_workspace: bool
    allowed: bool
    reason: str


def _contains_symlink(path: str) -> bool:
    drive, tail = os.path.splitdrive(os.path.abspath(path))
    current = drive + os.sep if drive else os.sep
    for component in tail.split(os.sep):
        if not component:
            continue
        current = os.path.join(current, component)
        if os.path.islink(current):
            return True
    return False


def canonicalize_path(path: str | os.PathLike[str], workspace: str | os.PathLike[str]) -> PathResolution:
    """Resolve a path and reject targets outside the canonical workspace."""
    original = os.fspath(path)
    workspace_real = os.path.realpath(os.fspath(workspace))
    candidate = original if os.path.isabs(original) else os.path.join(workspace_real, original)
    candidate_real = os.path.realpath(candidate)
    has_symlink = _contains_symlink(os.path.abspath(candidate))

    try:
        inside_workspace = os.path.commonpath(
            (os.path.normcase(workspace_real), os.path.normcase(candidate_real))
        ) == os.path.normcase(workspace_real)
    except ValueError:
        inside_workspace = False

    escapes = not inside_workspace
    allowed = not escapes
    if escapes:
        reason = "Resolved path is outside the workspace."
    elif has_symlink:
        reason = "Path contains a symlink whose resolved target remains in the workspace."
    else:
        reason = "Resolved path is inside the workspace."

    return PathResolution(
        original_path=original,
        canonical_path=candidate_real,
        workspace_path=workspace_real,
        is_symlink=has_symlink,
        escapes_workspace=escapes,
        allowed=allowed,
        reason=reason,
    )


def is_sensitive_path(path: str | os.PathLike[str], patterns: list[str], home: str | None = None) -> bool:
    """Match configured sensitive patterns against a canonical path and its basename."""
    resolved = os.path.normcase(os.path.realpath(os.fspath(path)))
    basename = os.path.basename(resolved)
    home_path = os.path.normcase(os.path.realpath(home or str(Path.home())))

    for pattern in patterns:
        expanded = pattern.replace("~", home_path, 1) if pattern.startswith("~/") else pattern
        normalized_pattern = os.path.normcase(expanded.replace("/", os.sep))
        if Path(resolved).match(normalized_pattern) or Path(basename).match(normalized_pattern):
            return True
        if normalized_pattern.startswith(home_path + os.sep):
            try:
                if Path(resolved).match(normalized_pattern):
                    return True
            except ValueError:
                continue
    return False
