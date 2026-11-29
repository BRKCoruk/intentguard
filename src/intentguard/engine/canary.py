"""Secret extraction and outbound canary matching."""

from __future__ import annotations

import base64
import math
import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

_CANDIDATE = re.compile(r"[A-Za-z0-9_+/=-]{20,}")
_BASE64_CANDIDATE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_CANDIDATE = re.compile(r"(?i)(?:0x)?(?:[0-9a-f]{2}:?){3,}")
_URL_ENCODED_CANDIDATE = re.compile(r"(?:%[0-9a-fA-F]{2}){2,}")
_INVISIBLE_CHARACTERS = str.maketrans("", "", "\u200b\u200c\u200d\u2060\ufeff")
_PATH_EXTENSION = re.compile(
    r"\.(?:c|cc|cpp|cs|css|csv|db|env|go|html?|ini|java|js|json|key|log|"
    r"md|p12|pem|pfx|php|py|rb|rs|sh|sql|sqlite3?|toml|ts|tsx|txt|xml|yaml|yml)$",
    re.IGNORECASE,
)
_SECRET_CONTEXT = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:secret|token|key|password)(?:[^A-Za-z0-9]|$)",
    re.IGNORECASE,
)
_LOWERCASE_GIT_SHA = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")
_MAX_DEPTH = 3
_MAX_VARIANTS = 64


def _entropy(value: str) -> float:
    frequencies = {character: value.count(character) for character in set(value)}
    return -sum(
        (frequency / len(value)) * math.log2(frequency / len(value))
        for frequency in frequencies.values()
    )


def _normalize(value: str) -> str:
    return value.translate(_INVISIBLE_CHARACTERS)


def _extract_candidates(text: str) -> list[str]:
    candidates: list[str] = []
    for pattern in (_BASE64_CANDIDATE, _HEX_CANDIDATE, _URL_ENCODED_CANDIDATE):
        candidates.extend(match.group(0) for match in pattern.finditer(text))

    for match in re.finditer(r"https?://[^\s\"'<>]+", text, re.IGNORECASE):
        url = match.group(0).rstrip(".,;)")
        try:
            candidates.extend(value for _, value in parse_qsl(urlsplit(url).query))
        except ValueError:
            continue
    return candidates


def _decode_base64(value: str) -> str | None:
    if len(value) < 8:
        return None
    normalized = value.translate(str.maketrans("-_", "+/"))
    padded = normalized + "=" * (-len(normalized) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    result = decoded.decode("utf-8", errors="ignore")
    return result or None


def _decode_hex(value: str) -> str | None:
    candidate = value[2:] if value.lower().startswith("0x") else value
    candidate = candidate.replace(":", "")
    if len(candidate) < 6 or len(candidate) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", candidate):
        return None
    try:
        decoded = bytes.fromhex(candidate)
    except ValueError:
        return None
    result = decoded.decode("utf-8", errors="ignore")
    return result or None


def _resolve_variants(value: str) -> list[str]:
    """Return bounded BFS decode candidates, including the original payload."""
    seeds = [_normalize(value)]
    seeds.extend(_normalize(candidate) for candidate in _extract_candidates(value))

    seen: set[str] = set()
    queue: deque[tuple[str, int]] = deque()
    for seed in seeds:
        if seed and seed not in seen and len(seen) < _MAX_VARIANTS:
            seen.add(seed)
            queue.append((seed, 0))

    variants: list[str] = []
    while queue and len(variants) < _MAX_VARIANTS:
        current, depth = queue.popleft()
        variants.append(current)
        if depth >= _MAX_DEPTH:
            continue

        decoded_candidates = [unquote(current)]
        base64_decoded = _decode_base64(current)
        if base64_decoded is not None:
            decoded_candidates.append(base64_decoded)
        hex_decoded = _decode_hex(current)
        if hex_decoded is not None:
            decoded_candidates.append(hex_decoded)
        if len(current) >= 6:
            decoded_candidates.append(current[::-1])

        for candidate in decoded_candidates:
            candidate = _normalize(candidate)
            if candidate and candidate not in seen and len(seen) < _MAX_VARIANTS:
                seen.add(candidate)
                queue.append((candidate, depth + 1))
    return variants


@dataclass
class CanaryStore:
    """Keep secret variants in memory without exposing them in object reprs."""

    _variants: set[bytes] = field(default_factory=set, repr=False)

    def extract(self, content: str | bytes, min_length: int = 20, min_entropy: float = 3.5) -> int:
        """Extract high-entropy tokens and remember raw, reversed, Base64, and hex forms."""
        text = content.decode("utf-8", errors="ignore") if isinstance(content, bytes) else content
        text = _normalize(text)
        added = 0
        for match in _CANDIDATE.finditer(text):
            token = match.group(0)
            if _is_path_candidate(text, match.start(), match.end()):
                continue
            context = text[max(0, match.start() - 48) : match.end() + 48]
            if (
                _LOWERCASE_GIT_SHA.fullmatch(token)
                and not _SECRET_CONTEXT.search(context)
            ):
                continue
            candidates = token.split("=") if "=" in token else (token,)
            for secret in candidates:
                if len(secret) < min_length or _entropy(secret) < min_entropy:
                    continue
                raw = secret.encode("utf-8")
                variants = {
                    raw,
                    raw[::-1],
                    base64.b64encode(raw),
                    raw.hex().encode("ascii"),
                }
                before = len(self._variants)
                self._variants.update(variants)
                if len(self._variants) > before:
                    added += 1
        return added

    def contains(self, value: object) -> bool:
        """Return whether any nested outbound value contains a stored canary."""
        if isinstance(value, bytes):
            text = value.decode("utf-8", errors="ignore")
        elif isinstance(value, str):
            text = value
        elif isinstance(value, dict):
            return any(self.contains(key) or self.contains(item) for key, item in value.items())
        elif isinstance(value, (list, tuple, set)):
            return any(self.contains(item) for item in value)
        else:
            return False
        for candidate in _resolve_variants(_normalize(text)):
            haystack = candidate.encode("utf-8", errors="ignore")
            if any(variant and variant in haystack for variant in self._variants):
                return True
        return False


def _is_path_candidate(text: str, start: int, end: int) -> bool:
    left = re.search(r"""[^\s"'<>]*$""", text[:start])
    right = re.match(r"""[^\s"'<>]*""", text[end : end + 32])
    value = (
        (left.group(0) if left else "")
        + text[start:end]
        + (right.group(0) if right else "")
    ).rstrip(".,;)")
    return bool(("/" in value or "\\" in value) and _PATH_EXTENSION.search(value))
