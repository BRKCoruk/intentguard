"""Consolidated secret and credential redaction helpers."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

SENSITIVE_KEY_EXACT: frozenset[str] = frozenset({"auth", "pwd", "jwt", "dsn"})
SENSITIVE_KEY_PARTS: tuple[str, ...] = (
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "private_key",
    "auth_header",
    "connection_string",
)

_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9])(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*",
    re.IGNORECASE,
)

SECRET_PATTERN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"(?<![A-Za-z0-9])pk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    re.compile(
        r"(?:api[_-]?key|access[_-]?token|secret|password|passwd|auth[_-]?token)\s*[:=]\s*\S+",
        re.IGNORECASE,
    ),
)

_HTTP_URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_CREDENTIAL_URI_IN_TEXT = re.compile(
    r"([a-z][a-z0-9+.-]{1,20}://)([^:\s/@\"'<>]*):([^\s/@\"'<>]+)@([^\s\"'<>]+)",
    re.IGNORECASE,
)


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return normalized in SENSITIVE_KEY_EXACT or any(
        part in normalized for part in SENSITIVE_KEY_PARTS
    )


def redact_text_secrets(text: str) -> str:
    """Scrub URL query strings, embedded URI credentials, and common token patterns."""

    def sanitize_http_url(match: re.Match[str]) -> str:
        raw_url = match.group(0)
        suffix = ""
        while raw_url and raw_url[-1] in ".,;:!?)]}":
            suffix = raw_url[-1] + suffix
            raw_url = raw_url[:-1]
        try:
            parsed = urlsplit(raw_url)
            hostname = parsed.hostname or ""
            port = parsed.port
        except ValueError:
            return "[REDACTED_URL]" + suffix
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        netloc = f"{hostname}:{port}" if port is not None else hostname
        safe_url = urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
        return safe_url + suffix

    def sanitize_cred_uri(match: re.Match[str]) -> str:
        scheme, _user, _pwd, rest = match.groups()
        return f"{scheme}[REDACTED]@{rest}"

    cleaned = _HTTP_URL_IN_TEXT.sub(sanitize_http_url, text)
    cleaned = _CREDENTIAL_URI_IN_TEXT.sub(sanitize_cred_uri, cleaned)
    cleaned = _AUTH_SCHEME_RE.sub(r"\1 [REDACTED]", cleaned)
    for pattern in SECRET_PATTERN_RES:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def redact_sensitive_data(value: object) -> object:
    """Recursively redact sensitive dict keys, URL credentials, and embedded secrets."""
    if isinstance(value, dict):
        redacted: dict[str, object] = {}
        for key, item in value.items():
            key_str = str(key)
            if _is_sensitive_key(key_str):
                redacted[key_str] = "[REDACTED]"
            else:
                redacted[key_str] = redact_sensitive_data(item)
        return redacted
    if isinstance(value, (list, tuple)):
        return [redact_sensitive_data(item) for item in value]
    if not isinstance(value, str):
        return value
    return redact_text_secrets(value)
