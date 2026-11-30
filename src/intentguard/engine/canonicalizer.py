"""Workspace path canonicalization and symlink escape detection."""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse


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
    resolved_posix = resolved.replace(os.sep, "/")
    basename = os.path.basename(resolved)
    home_path = os.path.normcase(os.path.realpath(home or str(Path.home())))

    for pattern in patterns:
        expanded = pattern.replace("~", home_path, 1) if pattern.startswith("~/") else pattern
        normalized_pattern = os.path.normcase(expanded.replace("/", os.sep))
        if Path(resolved).match(normalized_pattern) or Path(basename).match(normalized_pattern):
            return True
        if "**" in pattern:
            posix_pattern = os.path.normcase(expanded.replace("\\", "/"))
            candidates = [posix_pattern]
            if posix_pattern.startswith("**/"):
                candidates.append(posix_pattern[3:])
            if any(fnmatch.fnmatchcase(resolved_posix, cand) for cand in candidates):
                return True
        if normalized_pattern.startswith(home_path + os.sep):
            try:
                if Path(resolved).match(normalized_pattern):
                    return True
            except ValueError:
                continue
    return False


def matches_path_patterns(
    canonical_path: str | os.PathLike[str],
    workspace: str | os.PathLike[str],
    patterns: list[str],
    home: str | None = None,
) -> bool:
    """Match configured globs against a canonical path or its workspace-relative path."""
    normalized_path = os.path.normcase(os.path.normpath(os.fspath(canonical_path))).replace(
        os.sep, "/"
    )
    workspace_real = os.path.realpath(os.fspath(workspace))
    try:
        relative_path = os.path.relpath(os.fspath(canonical_path), workspace_real)
    except ValueError:
        relative_path = os.fspath(canonical_path)
    normalized_relative = os.path.normcase(os.path.normpath(relative_path)).replace(
        os.sep, "/"
    )
    home_path = os.path.normcase(
        os.path.realpath(home or str(Path.home()))
    ).replace(os.sep, "/")
    candidates = (normalized_path, normalized_relative)
    for configured in patterns:
        expanded = (
            configured.replace("~", home_path, 1)
            if configured == "~" or configured.startswith(("~/", "~\\"))
            else configured
        )
        pattern = os.path.normcase(expanded).replace("\\", "/").rstrip("/")
        active_patterns = [pattern]
        if pattern.startswith("**/"):
            active_patterns.append(pattern[3:])
        for active in list(active_patterns):
            if active.endswith("/**"):
                active_patterns.append(active[:-3])
        if any(
            fnmatch.fnmatchcase(candidate, active_pattern)
            for candidate in candidates
            for active_pattern in active_patterns
            if active_pattern
        ):
            return True
    return False


def file_uri_to_path(uri: str) -> str | None:
    """Convert a file:// URI into a local filesystem path when valid."""
    parsed = urlparse(uri)
    if parsed.scheme.lower() != "file":
        return None
    result_path = unquote(parsed.path)
    if (
        os.name == "nt"
        and len(result_path) > 2
        and result_path[0] == "/"
        and result_path[2] == ":"
    ):
        result_path = result_path[1:]
    if parsed.netloc and parsed.netloc.lower() != "localhost":
        result_path = f"//{parsed.netloc}{result_path}"
    return result_path or None


def extract_paths_from_arguments(arguments: Mapping[str, object]) -> tuple[str, ...]:
    """Extract filesystem path candidates from structured tool arguments."""
    paths: list[str] = []

    def collect(value: object, key: str = "") -> None:
        if isinstance(value, Mapping):
            for child_key, child in value.items():
                collect(child, str(child_key).lower())
            return
        if isinstance(value, (list, tuple)):
            for child in value:
                collect(child, key)
            return
        if not isinstance(value, str) or not value:
            return
        if key in {"command", "cmd", "script", "input", "content", "contents", "text", "body"}:
            return
        if value.lower().startswith(("http://", "https://")):
            return
        path_key = any(
            marker in key
            for marker in (
                "path",
                "file",
                "filename",
                "folder",
                "directory",
                "target",
                "source",
                "destination",
            )
        ) or key in {"dir", "uri", "location"}
        path_value = (
            "/" in value
            or "\\" in value
            or value.startswith((".", "~"))
            or value.lower() == "kubeconfig"
            or bool(
                re.search(
                    r"\.(?:env|pem|key|p12|pfx|json|ya?ml|txt|py|js|ts|md|db|sqlite3?|token|tfvars|tfstate|kdbx|keystore|jks)$",
                    value,
                    re.IGNORECASE,
                )
            )
        )
        if not path_key and not path_value:
            return
        resolved = (
            file_uri_to_path(value)
            if value.lower().startswith("file://")
            else value
        )
        if resolved is not None and resolved not in paths:
            paths.append(resolved)

    collect(arguments)
    return tuple(paths)
