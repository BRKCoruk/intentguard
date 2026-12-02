"""Workspace path canonicalization and symlink escape detection."""

from __future__ import annotations

import fnmatch
import functools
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


def _split_drive_prefix(path: str) -> tuple[str, str]:
    match = re.match(r"^(?:[\\/]{2}\?[\\/][A-Za-z]:|[A-Za-z]:)", path)
    if match:
        return match.group(0), path[match.end() :]
    return "", path


def _has_ntfs_ads(path: str) -> bool:
    """Return True if path references a Windows NTFS Alternate Data Stream."""
    _, rest = _split_drive_prefix(path)
    if ":" not in rest:
        return False
    if re.search(r":(?:\$|[A-Za-z0-9_.-]+:\$)", rest):
        return True
    if os.name == "nt":
        return True
    basename = rest.replace("\\", "/").rsplit("/", 1)[-1]
    return ":" in basename


def _strip_ntfs_ads(path: str) -> str:
    """Strip Windows NTFS Alternate Data Stream suffixes from path components."""
    prefix, rest = _split_drive_prefix(path)
    if ":" not in rest:
        return path
    return prefix + re.sub(r":[^/\\]*", "", rest)


def canonicalize_path(path: str | os.PathLike[str], workspace: str | os.PathLike[str]) -> PathResolution:
    """Resolve a path and reject targets outside the canonical workspace."""
    original = os.fspath(path)
    workspace_real = os.path.realpath(os.fspath(workspace))
    if "\x00" in original:
        return PathResolution(
            original_path=original,
            canonical_path=original,
            workspace_path=workspace_real,
            is_symlink=False,
            escapes_workspace=True,
            allowed=False,
            reason="Path contains an embedded null byte.",
        )
    if _has_ntfs_ads(original):
        stripped = _strip_ntfs_ads(original)
        stripped_candidate = (
            stripped if os.path.isabs(stripped) else os.path.join(workspace_real, stripped)
        )
        stripped_real = os.path.realpath(stripped_candidate)
        return PathResolution(
            original_path=original,
            canonical_path=stripped_real,
            workspace_path=workspace_real,
            is_symlink=False,
            escapes_workspace=True,
            allowed=False,
            reason="Path contains a Windows NTFS Alternate Data Stream.",
        )
    candidate = original if os.path.isabs(original) else os.path.join(workspace_real, original)
    candidate_real = os.path.realpath(candidate)
    abs_candidate = os.path.abspath(candidate)
    has_symlink = False if candidate_real == abs_candidate else _contains_symlink(abs_candidate)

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


@functools.lru_cache(maxsize=64)
def _compile_sensitive_patterns(
    patterns: tuple[str, ...], home_path: str
) -> tuple[
    re.Pattern[str] | None,
    re.Pattern[str] | None,
    re.Pattern[str] | None,
    tuple[tuple[str, tuple[str, ...] | None], ...],
]:
    """Pre-compile basename, extensionless, and **/ glob patterns for fast path matching."""
    basename_regexes: list[str] = []
    noext_regexes: list[str] = []
    doublestar_regexes: list[str] = []
    fallback: list[tuple[str, tuple[str, ...] | None]] = []

    for pattern in patterns:
        if not pattern:
            continue
        if pattern.lower().startswith("noext:"):
            inner = pattern[6:].strip()
            if inner:
                noext_regexes.append(f"(?:{fnmatch.translate(os.path.normcase(inner).lower())})")
            continue
        expanded = (
            pattern.replace("~", home_path, 1)
            if pattern == "~" or pattern.startswith(("~/", "~\\"))
            else pattern
        )
        normalized_pattern = os.path.normcase(expanded.replace("/", os.sep)).lower()
        if (
            "**" not in pattern
            and "/" not in normalized_pattern
            and "\\" not in normalized_pattern
            and not normalized_pattern.startswith(home_path + os.sep)
        ):
            basename_regexes.append(f"(?:{fnmatch.translate(normalized_pattern)})")
            continue

        if "**" in pattern:
            posix_pattern = os.path.normcase(expanded).replace("\\", "/").lower()
            candidates = [posix_pattern]
            if posix_pattern.startswith("**/"):
                candidates.append(posix_pattern[3:])
            inner = posix_pattern[3:] if posix_pattern.startswith("**/") else posix_pattern
            inner = inner[:-3] if inner.endswith("/**") else inner
            if (
                posix_pattern.startswith("**/")
                and "**" not in inner
                and not normalized_pattern.startswith(home_path + os.sep)
            ):
                doublestar_regexes.extend(
                    f"(?:{fnmatch.translate(cand)})" for cand in candidates
                )
                continue
            fallback.append((normalized_pattern, tuple(candidates)))
            continue

        fallback.append((normalized_pattern, None))

    basename_re = re.compile("|".join(basename_regexes)) if basename_regexes else None
    noext_re = re.compile("|".join(noext_regexes)) if noext_regexes else None
    doublestar_re = re.compile("|".join(doublestar_regexes)) if doublestar_regexes else None
    return basename_re, noext_re, doublestar_re, tuple(fallback)


def is_sensitive_path(
    path: str | os.PathLike[str],
    patterns: list[str],
    home: str | None = None,
    *,
    is_canonical: bool = False,
) -> bool:
    """Match configured sensitive patterns against a canonical path and its basename."""
    raw_path = os.fspath(path)
    if "\x00" in raw_path:
        sanitized = _strip_ntfs_ads(raw_path.replace("\x00", ""))
        resolved = os.path.normcase(sanitized).lower()
    else:
        cleaned = _strip_ntfs_ads(raw_path)
        resolved = os.path.normcase(
            cleaned if (is_canonical and cleaned == raw_path) else os.path.realpath(cleaned)
        ).lower()
    resolved_posix = resolved.replace(os.sep, "/").replace("\\", "/").lower()
    basename = resolved_posix.rsplit("/", 1)[-1]
    home_path = os.path.normcase(os.path.realpath(home or str(Path.home()))).lower()

    basename_re, noext_re, doublestar_re, fallback = _compile_sensitive_patterns(
        tuple(patterns), home_path
    )
    if basename and basename_re is not None and basename_re.match(basename) is not None:
        return True
    if (
        basename
        and "." not in basename.lstrip(".")
        and noext_re is not None
        and noext_re.match(basename) is not None
    ):
        return True
    if doublestar_re is not None and doublestar_re.match(resolved_posix) is not None:
        return True
    if not fallback:
        return False

    resolved_path = Path(resolved)
    basename_path = Path(basename)
    home_prefix = home_path + os.sep
    for normalized_pattern, posix_candidates in fallback:
        if resolved_path.match(normalized_pattern) or basename_path.match(normalized_pattern):
            return True
        if posix_candidates is not None and any(
            fnmatch.fnmatchcase(resolved_posix, cand) for cand in posix_candidates
        ):
            return True
        if normalized_pattern.startswith(home_prefix):
            try:
                if resolved_path.match(normalized_pattern):
                    return True
            except ValueError:
                continue
    return False


@functools.lru_cache(maxsize=64)
def _compile_path_patterns(
    patterns: tuple[str, ...], home_path: str
) -> re.Pattern[str] | None:
    """Pre-compile normalized path/workspace glob patterns into one regex."""
    regexes: list[str] = []
    for configured in patterns:
        expanded = (
            configured.replace("~", home_path, 1)
            if configured == "~" or configured.startswith(("~/", "~\\"))
            else configured
        )
        pattern = os.path.normcase(expanded).replace("\\", "/").rstrip("/").lower()
        active_patterns = [pattern]
        if pattern.startswith("**/"):
            active_patterns.append(pattern[3:])
        active_patterns.extend(
            active[:-3] for active in list(active_patterns) if active.endswith("/**")
        )
        regexes.extend(
            f"(?:{fnmatch.translate(active_pattern)})"
            for active_pattern in active_patterns
            if active_pattern
        )
    if not regexes:
        return None
    return re.compile("|".join(regexes))


def matches_path_patterns(
    canonical_path: str | os.PathLike[str],
    workspace: str | os.PathLike[str],
    patterns: list[str],
    home: str | None = None,
) -> bool:
    """Match configured globs against a canonical path or its workspace-relative path."""
    home_path = (
        os.path.normcase(os.path.realpath(home or str(Path.home())))
        .replace(os.sep, "/")
        .lower()
    )
    compiled = _compile_path_patterns(tuple(patterns), home_path)
    if compiled is None:
        return False
    raw_canonical = _strip_ntfs_ads(os.fspath(canonical_path))
    normalized_path = (
        os.path.normcase(os.path.normpath(raw_canonical))
        .replace(os.sep, "/")
        .replace("\\", "/")
        .lower()
    )
    if compiled.match(normalized_path) is not None:
        return True
    workspace_real = os.path.realpath(os.fspath(workspace))
    try:
        relative_path = os.path.relpath(raw_canonical, workspace_real)
    except ValueError:
        relative_path = raw_canonical
    normalized_relative = (
        os.path.normcase(os.path.normpath(relative_path))
        .replace(os.sep, "/")
        .replace("\\", "/")
        .lower()
    )
    return compiled.match(normalized_relative) is not None


def file_uri_to_path(uri: str) -> str | None:
    """Convert a file:// URI into a local filesystem path when valid."""
    parsed = urlparse(uri)
    if parsed.scheme.lower() != "file":
        return None
    result_path = unquote(parsed.path)
    if "\x00" in result_path:
        return None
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
        ) or key in {"dir", "uri", "location", "src", "dst"}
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
