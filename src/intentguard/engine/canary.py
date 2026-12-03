"""Secret extraction, pattern scanning, and outbound canary matching."""

from __future__ import annotations

import base64
import binascii
import codecs
import configparser
import hashlib
import hmac
import json
import math
import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import yaml

_CANDIDATE = re.compile(r"[A-Za-z0-9_+/=-]{20,}")
_BASE64_CANDIDATE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_BASE32_CANDIDATE = re.compile(r"(?i)(?<![A-Za-z2-7])[A-Za-z2-7]{8,}={0,6}(?![A-Za-z2-7=])")
_HEX_CANDIDATE = re.compile(r"(?i)(?:0x)?(?:[0-9a-f]{2}:?){3,}")
_URL_ENCODED_CANDIDATE = re.compile(r"(?:%[0-9a-fA-F]{2}){2,}")
_INVISIBLE_CHARACTERS = str.maketrans("", "", "\u200b\u200c\u200d\u2060\ufeff")
_SEPARATOR_CHARS = re.compile(r"[\s.\-_:,|/]+")
_PATH_EXTENSION = re.compile(
    r"\.(?:c|cc|cpp|cs|css|csv|db|env|go|html?|ini|java|js|json|key|log|"
    r"md|p12|pem|pfx|php|py|rb|rs|sh|sql|sqlite3?|toml|ts|tsx|txt|xml|yaml|yml)$",
    re.IGNORECASE,
)
_SECRET_CONTEXT = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:secret|token|key|password)(?:[^A-Za-z0-9]|$)",
    re.IGNORECASE,
)
_HEX_DIGEST = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64}|[0-9A-F]{40}|[0-9A-F]{64})")
_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_SCOPED_PACKAGE = re.compile(
    r"^@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*(?:@[^\s\"'<>]+)?$"
)
_TRIVIAL_VALUES = frozenset({"true", "false", "null", "yes", "no", "localhost"})
_PLACEHOLDER_CREDENTIAL_VALUES = frozenset(
    {
        "pass",
        "password",
        "passwd",
        "parola",
        "sifre",
        "changeme",
        "example",
        "placeholder",
        "your_password",
        "your-password",
        "token",
        "secret",
    }
)
_KNOWN_EXAMPLE_SECRETS = frozenset(
    {
        "AKIAIOSFODNN7EXAMPLE",
        "AKIAI44QH8DHBEXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    }
)
_REPEATED_CHARS_RE = re.compile(r"(.)\1{7,}")

_PEM_BODY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    r"([\s\S]+?)"
    r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
_URL_CREDENTIALS_RE = re.compile(
    r"https?://([^/\s:@\"'<>]+):([^/\s@\"'<>]+)@([^\s\"'<>]+)",
    re.IGNORECASE,
)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], bool], ...] = (
    (
        "aws_access_key",
        re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
        False,
    ),
    (
        "github_token",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:ghp_[A-Za-z0-9]{20,255}|gho_[A-Za-z0-9]{20,255}|"
            r"ghs_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])"
        ),
        False,
    ),
    (
        "slack_token",
        re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{10,255}(?![A-Za-z0-9_-])"),
        False,
    ),
    (
        "stripe_key",
        re.compile(r"(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])"),
        False,
    ),
    (
        "openai_anthropic_key",
        re.compile(
            r"(?<![A-Za-z0-9_-])sk-(?:ant-[A-Za-z0-9_-]{16,}|proj-[A-Za-z0-9_-]{16,}|"
            r"live-[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"
        ),
        False,
    ),
    (
        "google_api_key",
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        False,
    ),
    (
        "jwt",
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\."
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
        ),
        False,
    ),
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
            r"(?:[\s\S]{0,16384}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)?"
        ),
        True,
    ),
)

_MAX_DEPTH = 3
_MAX_VARIANTS = 64
_RING_BUFFER_BYTES = 8192
_CHUNK_LENGTH = 12
_MAX_CHUNKS_PER_CANARY = 512
_HASH_TOKEN_RE = re.compile(r"[A-Za-z0-9_+/=.:-]{8,}")
_OUTER_PUNCT = " \t\r\n'\"`,;()[]{}<>!?"


def _entropy(value: str) -> float:
    frequencies = {character: value.count(character) for character in set(value)}
    return -sum(
        (frequency / len(value)) * math.log2(frequency / len(value))
        for frequency in frequencies.values()
    )


def _normalize(value: str) -> str:
    return value.translate(_INVISIBLE_CHARACTERS)


def _strip_separators(value: str) -> str:
    return _SEPARATOR_CHARS.sub("", value).lower()


def _secret_digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12]


def _is_printable_text(text: str) -> bool:
    normalized = _normalize(text)
    return len(normalized) >= 4 and all(
        ch.isprintable() or ch in "\r\n\t" for ch in normalized
    )


def _is_plain_word(token: str) -> bool:
    if re.fullmatch(r"[A-Za-z]+", token):
        return token.islower() or token.istitle() or token.isupper()
    return bool(re.fullmatch(r"[a-z]+(?:[_-][a-z]+)+", token))


def _extract_candidates(text: str) -> list[str]:
    raw_candidates: list[str] = []
    for pattern in (
        _BASE64_CANDIDATE,
        _BASE32_CANDIDATE,
        _HEX_CANDIDATE,
        _URL_ENCODED_CANDIDATE,
    ):
        raw_candidates.extend(match.group(0) for match in pattern.finditer(text))

    for match in re.finditer(r"https?://[^\s\"'<>]+", text, re.IGNORECASE):
        url = match.group(0).rstrip(".,;)")
        try:
            raw_candidates.extend(value for _, value in parse_qsl(urlsplit(url).query))
        except ValueError:
            continue

    decodable: list[str] = []
    indirect: list[str] = []
    seen: set[str] = set()
    for raw in raw_candidates:
        cand = _normalize(raw)
        if not cand or cand in seen:
            continue
        seen.add(cand)
        if (
            "%" in cand
            or _decode_base64_variants(cand)
            or _decode_base32(cand) is not None
            or _decode_hex(cand) is not None
        ):
            decodable.append(cand)
        elif not _is_plain_word(cand):
            indirect.append(cand)

    decodable.sort(
        key=lambda tok: (
            1 if ("=" in tok or "%" in tok) else 0,
            1 if any(ch in "+/_-" for ch in tok) else 0,
            round(_entropy(tok), 2),
            len(tok),
        ),
        reverse=True,
    )
    return decodable + indirect


def _decode_base64_variants(value: str) -> list[str]:
    if len(value) < 8:
        return []
    normalized = value.translate(str.maketrans("-_", "+/"))
    padded = normalized + "=" * (-len(normalized) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return []

    results: list[str] = []
    if b"\x00" not in decoded:
        try:
            utf8_text = _normalize(decoded.decode("utf-8"))
        except UnicodeDecodeError:
            utf8_text = ""
        if utf8_text and _is_printable_text(utf8_text):
            results.append(utf8_text)

    if len(decoded) >= 8 and len(decoded) % 2 == 0 and (
        b"\x00" in decoded or decoded.startswith((b"\xff\xfe", b"\xfe\xff"))
    ):
        for encoding in ("utf-16-le", "utf-16-be"):
            try:
                utf16_text = decoded.decode(encoding).lstrip("\ufeff")
            except UnicodeDecodeError:
                continue
            utf16_norm = _normalize(utf16_text)
            if utf16_norm and _is_printable_text(utf16_norm) and utf16_norm not in results:
                results.append(utf16_norm)
    return results


def _decode_base64(value: str) -> str | None:
    variants = _decode_base64_variants(value)
    return variants[0] if variants else None


def _decode_base32(value: str) -> str | None:
    if len(value) < 8 or not re.fullmatch(r"[A-Za-z2-7]+={0,6}", value):
        return None
    stripped = value.rstrip("=")
    padded = stripped + "=" * (-len(stripped) % 8)
    try:
        decoded = base64.b32decode(padded, casefold=True)
    except (ValueError, binascii.Error):
        return None
    try:
        result = _normalize(decoded.decode("utf-8"))
    except UnicodeDecodeError:
        return None
    if not _is_printable_text(result):
        return None
    return result


def _decode_hex(value: str) -> str | None:
    candidate = value[2:] if value.lower().startswith("0x") else value
    candidate = candidate.replace(":", "")
    if (
        len(candidate) < 6
        or len(candidate) % 2
        or not any(ch.isdigit() for ch in candidate)
        or not re.fullmatch(r"[0-9a-fA-F]+", candidate)
    ):
        return None
    try:
        decoded = bytes.fromhex(candidate)
    except ValueError:
        return None
    try:
        result = _normalize(decoded.decode("utf-8"))
    except UnicodeDecodeError:
        return None
    if not _is_printable_text(result):
        return None
    return result


def _resolve_variants(value: str) -> list[str]:
    """Return bounded BFS decode candidates, including the original payload."""
    max_seeds = max(1, _MAX_VARIANTS // 3)
    seeds = [_normalize(value)]
    seeds.extend(_extract_candidates(value)[: max_seeds - 1])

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

        decoded_candidates: list[str] = []
        if "%" in current:
            decoded_candidates.append(unquote(current))
        decoded_candidates.extend(_decode_base64_variants(current))
        base32_decoded = _decode_base32(current)
        if base32_decoded is not None:
            decoded_candidates.append(base32_decoded)
        hex_decoded = _decode_hex(current)
        if hex_decoded is not None:
            decoded_candidates.append(hex_decoded)
        if len(current) >= 6:
            decoded_candidates.append(current[::-1])
            if any(ch.isascii() and ch.isalpha() for ch in current):
                decoded_candidates.append(codecs.encode(current, "rot_13"))

        for candidate in decoded_candidates:
            candidate = _normalize(candidate)
            if candidate and candidate not in seen and len(seen) < _MAX_VARIANTS:
                seen.add(candidate)
                queue.append((candidate, depth + 1))
    return variants


def _is_trivial_secret_value(value: str) -> bool:
    if len(value) < 6:
        return True
    if value.lower() in _TRIVIAL_VALUES:
        return True
    return bool(re.fullmatch(r"\d+", value))


def _is_example_secret(kind: str, value: str) -> bool:
    if value in _KNOWN_EXAMPLE_SECRETS:
        return True
    upper = value.upper()
    if upper.endswith(("EXAMPLE", "EXAMPLEKEY")):
        return True
    lower = value.lower()
    if kind != "pem_private_key" and any(
        marker in lower
        for marker in ("placeholder", "dummy", "your_api_key", "your-api-key", "changeme", "replace_me", "example")
    ):
        return True
    return bool(_REPEATED_CHARS_RE.search(value))


def _build_word_boundary_regex(secret: str) -> re.Pattern[str]:
    left = r"(?<!\w)" if (secret[0].isalnum() or secret[0] == "_") else ""
    right = r"(?!\w)" if (secret[-1].isalnum() or secret[-1] == "_") else ""
    return re.compile(left + re.escape(secret) + right, re.IGNORECASE)


def _strong_variants(secret: str) -> set[bytes]:
    raw_bytes = secret.encode("utf-8")
    raw_lower = secret.lower().encode("utf-8")
    rot13_lower = codecs.encode(secret, "rot_13").lower().encode("utf-8")
    b64_lower = base64.b64encode(raw_bytes).lower()
    urlsafe_b64_lower = base64.urlsafe_b64encode(raw_bytes).lower()
    b32_lower = base64.b32encode(raw_bytes).lower()
    return {
        raw_lower,
        raw_lower[::-1],
        rot13_lower,
        b64_lower,
        b64_lower.rstrip(b"="),
        urlsafe_b64_lower,
        urlsafe_b64_lower.rstrip(b"="),
        b32_lower,
        b32_lower.rstrip(b"="),
        raw_bytes.hex().lower().encode("ascii"),
    }


def hash_canary_token(token: str | bytes, salt: bytes) -> str:
    """Return a keyed HMAC-SHA256 hex digest for case-insensitive canary matching."""
    data = (
        _normalize(token).lower().encode("utf-8", errors="ignore")
        if isinstance(token, str)
        else token.lower()
    )
    return hmac.new(salt, data, hashlib.sha256).hexdigest()


def _extract_hash_tokens(text: str, *, max_tokens: int = 512) -> list[str]:
    """Extract candidate token substrings from outbound text for salted hash matching."""
    tokens: list[str] = []
    seen: set[str] = set()

    def add(candidate: str) -> None:
        if not candidate or len(tokens) >= max_tokens:
            return
        if candidate not in seen:
            seen.add(candidate)
            tokens.append(candidate)

    add(text)
    stripped = text.strip()
    add(stripped)
    punct_stripped = stripped.strip(_OUTER_PUNCT)
    add(punct_stripped)
    if punct_stripped.endswith("."):
        add(punct_stripped.rstrip("."))

    if "BEGIN" in text:
        body_match = _PEM_BODY_RE.search(text)
        if body_match is not None:
            body = re.sub(r"\s+", "", body_match.group(1))
            if len(body) >= 16:
                add(body)

    for match in re.finditer(r"https?://[^\s\"'<>]+", text, re.IGNORECASE):
        if len(tokens) >= max_tokens:
            break
        url = match.group(0).rstrip(".,;)")
        try:
            parsed = urlsplit(url)
            for _, value in parse_qsl(parsed.query):
                add(value)
            for segment in parsed.path.split("/"):
                if len(segment) >= 8:
                    add(segment)
        except ValueError:
            continue

    def add_key_value_parts(raw_token: str) -> None:
        if "&" in raw_token:
            for part in raw_token.split("&"):
                add(part)
                add_key_value_parts(part)
            return
        for sep in ("=", ":"):
            if sep in raw_token and (sep != "=" or "=" in raw_token.rstrip("=")):
                rhs = raw_token.split(sep, 1)[1].strip(_OUTER_PUNCT)
                add(rhs)
                if rhs.endswith("."):
                    add(rhs.rstrip("."))

    for word in text.split():
        add(word)
        cleaned = word.strip(_OUTER_PUNCT)
        add(cleaned)
        if cleaned.endswith("."):
            add(cleaned.rstrip("."))
        add_key_value_parts(cleaned)

    for pattern in (
        _HASH_TOKEN_RE,
        _CANDIDATE,
        _BASE64_CANDIDATE,
        _BASE32_CANDIDATE,
        _HEX_CANDIDATE,
        _URL_ENCODED_CANDIDATE,
    ):
        for match in pattern.finditer(text):
            if len(tokens) >= max_tokens:
                break
            token = match.group(0)
            add(token)
            if token.endswith("."):
                add(token.rstrip("."))
            add_key_value_parts(token)

    return tokens


@dataclass(frozen=True)
class SecretMatch:
    """Metadata for a secret pattern detected in an upstream response."""

    kind: str
    digest: str
    marks_taint: bool = False


@dataclass(frozen=True)
class _CanaryEntry:
    raw: str = field(repr=False)
    digest: str
    exact_only: bool
    entropy: float
    chunk_eligible: bool
    separator_stripped: str | None = field(repr=False)
    word_boundary_re: re.Pattern[str] | None = field(default=None, repr=False)
    chunks_lower: tuple[str, ...] = field(default=(), repr=False)


def _make_canary_entry(
    secret: str, *, exact_only: bool, from_pattern_scanner: bool = False
) -> _CanaryEntry:
    entropy = _entropy(secret)
    chunk_eligible = entropy >= 3.5 or from_pattern_scanner
    stripped = _strip_separators(secret) if len(secret) >= 24 else ""
    separator_stripped = stripped if len(stripped) >= 16 else None
    word_boundary_re = _build_word_boundary_regex(secret) if exact_only else None
    chunks_lower: tuple[str, ...] = ()
    if chunk_eligible and len(secret) >= _CHUNK_LENGTH:
        secret_lower = secret.lower()
        limit = min(len(secret_lower) - _CHUNK_LENGTH + 1, _MAX_CHUNKS_PER_CANARY)
        chunks_lower = tuple(
            dict.fromkeys(
                secret_lower[index : index + _CHUNK_LENGTH]
                for index in range(limit)
            )
        )
    return _CanaryEntry(
        raw=secret,
        digest=_secret_digest(secret),
        exact_only=exact_only,
        entropy=entropy,
        chunk_eligible=chunk_eligible,
        separator_stripped=separator_stripped,
        word_boundary_re=word_boundary_re,
        chunks_lower=chunks_lower,
    )


def _collect_leaf_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [
            text
            for item in value
            for text in _collect_leaf_strings(item)
        ]
    if isinstance(value, dict):
        return [
            text
            for item in value.values()
            for text in _collect_leaf_strings(item)
        ]
    return []


def _collect_outbound_parts(
    value: object,
    texts: list[str],
    field_items: list[tuple[str, str]],
    leaf_values: list[str],
    field_key: str = "",
) -> None:
    if isinstance(value, bytes):
        decoded = value.decode("utf-8", errors="ignore")
        texts.append(decoded)
        leaf_values.append(decoded)
        if field_key:
            field_items.append((field_key, decoded))
        return
    if isinstance(value, str):
        texts.append(value)
        leaf_values.append(value)
        if field_key:
            field_items.append((field_key, value))
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                texts.append(key)
            _collect_outbound_parts(item, texts, field_items, leaf_values, str(key))
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            _collect_outbound_parts(item, texts, field_items, leaf_values, field_key)


@dataclass
class CanaryStore:
    """Keep secret variants in memory without exposing them in object reprs."""

    _entries: dict[str, _CanaryEntry] = field(default_factory=dict, repr=False)
    _variants: set[bytes] = field(default_factory=set, repr=False)
    _outbound_buffers: dict[str, str] = field(default_factory=dict, repr=False)
    _outbound_field_buffers: dict[str, dict[str, str]] = field(
        default_factory=dict, repr=False
    )
    _shared_hashes: frozenset[str] = field(default_factory=frozenset, repr=False)
    _shared_salt: bytes | None = field(default=None, repr=False)
    _fallback_store: CanaryStore | None = field(default=None, repr=False)
    _fallback_disabled: bool = field(default=False, repr=False)

    def has_strong_entries(self) -> bool:
        """Return whether at least one strong (non-exact_only) canary is registered."""
        return any(not entry.exact_only for entry in self._entries.values())

    def export_strong_hashes(self, salt: bytes) -> set[str]:
        """Return keyed HMAC-SHA256 digests for all strong canary variants."""
        hashes: set[str] = set()
        for entry in self._entries.values():
            if entry.exact_only:
                continue
            for variant in _strong_variants(entry.raw):
                hashes.add(hash_canary_token(variant, salt))
        return hashes

    def load_shared_hashes(
        self, hashes: Iterable[str], salt: bytes | None
    ) -> None:
        """Load cross-server salted canary digests and salt for outbound matching."""
        hash_set = frozenset(hashes)
        if hash_set and salt is not None:
            self._shared_hashes = hash_set
            self._shared_salt = salt
        else:
            self._shared_hashes = frozenset()
            self._shared_salt = None

    def clear(self) -> None:
        """Clear all tracked local canaries, outbound buffers, and shared hashes."""
        self._entries.clear()
        self._variants.clear()
        self._outbound_buffers.clear()
        self._outbound_field_buffers.clear()
        self._shared_hashes = frozenset()
        self._shared_salt = None
        self._fallback_disabled = True

    def _register_canary(
        self, secret: str, *, exact_only: bool, from_pattern_scanner: bool = False
    ) -> int:
        secret = _normalize(secret)
        if not secret:
            return 0
        digest = _secret_digest(secret)
        existing = self._entries.get(digest)
        if existing is not None:
            needs_strong_upgrade = existing.exact_only and not exact_only
            needs_chunk_upgrade = not existing.chunk_eligible and from_pattern_scanner
            if needs_strong_upgrade or needs_chunk_upgrade:
                upgraded = _make_canary_entry(
                    secret,
                    exact_only=existing.exact_only and exact_only,
                    from_pattern_scanner=from_pattern_scanner or existing.chunk_eligible,
                )
                self._entries[digest] = upgraded
                if not upgraded.exact_only:
                    self._variants.update(_strong_variants(secret))
                return 1
            return 0

        entry = _make_canary_entry(
            secret,
            exact_only=exact_only,
            from_pattern_scanner=from_pattern_scanner,
        )
        self._entries[digest] = entry
        if not exact_only:
            self._variants.update(_strong_variants(secret))
        return 1

    def extract(self, content: str | bytes, min_length: int = 20, min_entropy: float = 3.5) -> int:
        """Extract high-entropy tokens and remember raw, reversed, Base64, Base32, ROT13, and hex forms."""
        text = content.decode("utf-8", errors="ignore") if isinstance(content, bytes) else content
        text = _normalize(text)
        added = 0
        for match in _CANDIDATE.finditer(text):
            token = match.group(0)
            if _is_path_candidate(text, match.start(), match.end()):
                continue
            if _is_scoped_package(text, match.start(), match.end()):
                continue
            context = text[max(0, match.start() - 48) : match.end() + 48]
            has_secret_context = bool(_SECRET_CONTEXT.search(context))
            if not has_secret_context and (
                _HEX_DIGEST.fullmatch(token) or _UUID.fullmatch(token)
            ):
                continue
            candidates = token.split("=") if "=" in token else (token,)
            for secret in candidates:
                if not has_secret_context and (
                    _HEX_DIGEST.fullmatch(secret) or _UUID.fullmatch(secret)
                ):
                    continue
                if len(secret) < min_length or _entropy(secret) < min_entropy:
                    continue
                added += self._register_canary(secret, exact_only=False)
        return added

    def extract_structured(
        self, content: str | bytes, filename: str | None = None
    ) -> int:
        """Parse structured sensitive files and register 6+ char values as canaries."""
        text = content.decode("utf-8", errors="ignore") if isinstance(content, bytes) else content
        text = _normalize(text)
        values = _extract_structured_values(text, filename=filename)
        added = 0
        for raw_value in values:
            cleaned = _normalize(raw_value).strip()
            if _is_trivial_secret_value(cleaned):
                continue
            is_strong = len(cleaned) >= 20 and _entropy(cleaned) >= 3.5
            added += self._register_canary(cleaned, exact_only=not is_strong)
        return added

    def scan_secrets(
        self,
        content: str | bytes,
        *,
        include_url_credentials: bool = False,
        only_url_credentials: bool = False,
    ) -> list[SecretMatch]:
        """Scan arbitrary response text for curated high-confidence secret patterns."""
        text = content.decode("utf-8", errors="ignore") if isinstance(content, bytes) else content
        text = _normalize(text)
        matches: list[SecretMatch] = []
        seen: set[tuple[str, str]] = set()

        if not only_url_credentials:
            for kind, pattern, marks_taint in _SECRET_PATTERNS:
                for found in pattern.finditer(text):
                    secret = found.group(0)
                    if _is_example_secret(kind, secret):
                        continue
                    self._register_canary(
                        secret, exact_only=False, from_pattern_scanner=True
                    )
                    digest = _secret_digest(secret)
                    if (kind, digest) not in seen:
                        seen.add((kind, digest))
                        matches.append(
                            SecretMatch(kind=kind, digest=digest, marks_taint=marks_taint)
                        )
                    if kind == "pem_private_key":
                        body_match = _PEM_BODY_RE.search(secret)
                        if body_match is not None:
                            body = re.sub(r"\s+", "", body_match.group(1))
                            if len(body) >= 16:
                                self._register_canary(
                                    body, exact_only=False, from_pattern_scanner=True
                                )

        if include_url_credentials or only_url_credentials:
            for found in _URL_CREDENTIALS_RE.finditer(text):
                raw_password = found.group(2)
                candidates = [raw_password]
                unquoted = unquote(raw_password)
                if unquoted != raw_password:
                    candidates.append(unquoted)
                for candidate in candidates:
                    cleaned = _normalize(candidate).strip()
                    if len(cleaned) < 6 or _is_trivial_secret_value(cleaned):
                        continue
                    lower = cleaned.lower()
                    if (
                        lower in _PLACEHOLDER_CREDENTIAL_VALUES
                        or (cleaned.startswith("<") and cleaned.endswith(">"))
                        or (cleaned.startswith("${") and cleaned.endswith("}"))
                        or (cleaned.startswith("{{") and cleaned.endswith("}}"))
                    ):
                        continue
                    is_strong = len(cleaned) >= 20 or _entropy(cleaned) >= 3.5
                    self._register_canary(
                        cleaned, exact_only=not is_strong, from_pattern_scanner=True
                    )
                    digest = _secret_digest(cleaned)
                    if ("git_config_credentials", digest) not in seen:
                        seen.add(("git_config_credentials", digest))
                        matches.append(
                            SecretMatch(
                                kind="git_config_credentials",
                                digest=digest,
                                marks_taint=True,
                            )
                        )
        return matches

    def _matches_shared_hashes(
        self, normalized: str, bfs_candidates: list[str]
    ) -> bool:
        if not self._shared_hashes or self._shared_salt is None:
            return False
        salt = self._shared_salt
        shared = self._shared_hashes
        for token in _extract_hash_tokens(normalized):
            if hash_canary_token(token, salt) in shared:
                return True
        for candidate in bfs_candidates:
            if hash_canary_token(candidate, salt) in shared:
                return True
            for token in _extract_hash_tokens(candidate, max_tokens=64):
                if hash_canary_token(token, salt) in shared:
                    return True
        return False

    def _matches_text(
        self,
        text: str,
        *,
        secret_tainted: bool,
        use_bfs: bool = True,
    ) -> bool:
        normalized = _normalize(text)
        candidates = _resolve_variants(normalized) if use_bfs else [normalized]
        for candidate in candidates:
            cand_lower = candidate.lower()
            haystack = cand_lower.encode("utf-8", errors="ignore")
            if self._variants and any(
                variant and variant in haystack for variant in self._variants
            ):
                return True

            stripped: str | None = None
            for entry in self._entries.values():
                if (
                    entry.exact_only
                    and entry.word_boundary_re is not None
                    and entry.word_boundary_re.search(candidate)
                ):
                    return True
                if entry.separator_stripped is not None:
                    if stripped is None:
                        stripped = _strip_separators(candidate)
                    if entry.separator_stripped in stripped:
                        return True
                if (
                    secret_tainted
                    and entry.chunk_eligible
                    and entry.chunks_lower
                    and any(chunk in cand_lower for chunk in entry.chunks_lower)
                ):
                    return True
        return bool(self._shared_hashes and self._matches_shared_hashes(normalized, candidates))

    def _has_active_canaries(self) -> bool:
        if self._entries or (self._shared_hashes and self._shared_salt is not None):
            return True
        if self._fallback_store is not None and not self._fallback_disabled:
            return self._fallback_store._has_active_canaries()
        return False

    def contains(
        self,
        value: object,
        *,
        secret_tainted: bool = False,
        scope: str = "default",
        record: bool | None = None,
    ) -> bool:
        """Return whether any nested outbound value (or SECRET_TAINT ring stream) contains a canary."""
        if not self._has_active_canaries():
            return False

        texts: list[str] = []
        field_items: list[tuple[str, str]] = []
        leaf_values: list[str] = []
        _collect_outbound_parts(value, texts, field_items, leaf_values)
        if not texts:
            return False

        for text in texts:
            if self._matches_text(text, secret_tainted=secret_tainted, use_bfs=True):
                return True

        fallback = self._fallback_store if not self._fallback_disabled else None
        if fallback is not None and fallback.contains(
            value, secret_tainted=secret_tainted, scope=scope, record=False
        ):
            return True

        if not secret_tainted:
            return False

        should_record = secret_tainted if record is None else record
        incoming_stream = "".join(leaf_values)
        combined = (self._outbound_buffers.get(scope, "") + incoming_stream)[
            -_RING_BUFFER_BYTES:
        ]
        if incoming_stream:
            if self._matches_text(combined, secret_tainted=True, use_bfs=False):
                return True
            if self._matches_text(combined[-512:], secret_tainted=True, use_bfs=True):
                return True
            if fallback is not None and (
                fallback._matches_text(combined, secret_tainted=True, use_bfs=False)
                or fallback._matches_text(combined[-512:], secret_tainted=True, use_bfs=True)
            ):
                return True

        field_buffers = self._outbound_field_buffers.get(scope, {})
        updated_fields: dict[str, str] = dict(field_buffers)
        for field_key, field_text in field_items:
            if not field_text:
                continue
            field_combined = (updated_fields.get(field_key, "") + field_text)[
                -_RING_BUFFER_BYTES:
            ]
            if self._matches_text(field_combined, secret_tainted=True, use_bfs=False):
                return True
            if self._matches_text(
                field_combined[-512:], secret_tainted=True, use_bfs=True
            ):
                return True
            if fallback is not None and (
                fallback._matches_text(field_combined, secret_tainted=True, use_bfs=False)
                or fallback._matches_text(field_combined[-512:], secret_tainted=True, use_bfs=True)
            ):
                return True
            updated_fields[field_key] = field_combined

        if should_record:
            self._outbound_buffers[scope] = combined
            if updated_fields:
                total = sum(len(item) for item in updated_fields.values())
                while total > _RING_BUFFER_BYTES and updated_fields:
                    oldest_key = next(iter(updated_fields))
                    total -= len(updated_fields.pop(oldest_key))
                self._outbound_field_buffers[scope] = updated_fields

        return False


def _extract_structured_values(text: str, filename: str | None = None) -> list[str]:
    lower_name = (Path(filename).name if filename else "").lower()
    suffix = Path(lower_name).suffix if lower_name else ""
    stripped = text.lstrip()

    if lower_name in {".netrc", "_netrc"}:
        return _parse_netrc_values(text)
    if lower_name in {".pgpass", "pgpass.conf"}:
        return _parse_pgpass_values(text)
    if suffix in {".json", ".tfstate"} or (not suffix and stripped.startswith(("{", "["))):
        parsed_json = _parse_json_values(text)
        if parsed_json is not None:
            return parsed_json
    if suffix in {".yaml", ".yml"}:
        parsed_yaml = _parse_yaml_values(text)
        if parsed_yaml is not None:
            return parsed_yaml
    if suffix in {".ini", ".cfg", ".conf"} or lower_name in {
        ".boto",
        ".s3cfg",
        ".pypirc",
        "credentials",
    }:
        parsed_ini = _parse_ini_values(text)
        if parsed_ini:
            return parsed_ini
    if lower_name.startswith(".env") or suffix in {".env", ".tfvars", ".npmrc"}:
        return _parse_dotenv_values(text)

    # Auto-detect when filename is absent or generic
    if stripped.startswith(("{", "[")):
        parsed_json = _parse_json_values(text)
        if parsed_json is not None:
            return parsed_json
    if re.search(r"(?m)^\s*\[[^\[\]\n]+\]\s*$", text):
        parsed_ini = _parse_ini_values(text)
        if parsed_ini:
            return parsed_ini
    if re.search(r"(?m)^\s*machine\s+\S+", text) and re.search(
        r"\b(?:password|login|account)\s+\S+", text
    ):
        return _parse_netrc_values(text)
    if "=" in text and re.search(r"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=", text):
        return _parse_dotenv_values(text)
    parsed_yaml = _parse_yaml_values(text)
    if parsed_yaml is not None:
        return parsed_yaml
    return _parse_dotenv_values(text)


def _parse_json_values(text: str) -> list[str] | None:
    try:
        loaded = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(loaded, (dict, list)):
        return _collect_leaf_strings(loaded)
    return None


def _parse_yaml_values(text: str) -> list[str] | None:
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if isinstance(loaded, (dict, list)):
        return _collect_leaf_strings(loaded)
    return None


def _parse_ini_values(text: str) -> list[str]:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    values: list[str] = []
    for section in parser.sections():
        for _, raw_val in parser.items(section):
            values.append(_unwrap_quotes(raw_val.strip()))
    values.extend(_unwrap_quotes(raw_val.strip()) for raw_val in parser.defaults().values())
    return values


def _parse_dotenv_values(text: str) -> list[str]:
    values: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(("export ", "export\t")):
            stripped = stripped[6:].lstrip()
        if "=" not in stripped:
            continue
        _, raw_val = stripped.split("=", 1)
        raw_val = raw_val.strip()
        if not raw_val:
            continue
        quoted = re.match(r"""^(['"])(.*)\1(?:\s+#.*)?$""", raw_val)
        if quoted:
            values.append(quoted.group(2))
        else:
            unquoted_val = re.sub(r"\s+#.*$", "", raw_val).strip()
            if unquoted_val:
                values.append(unquoted_val)
    return values


def _parse_netrc_values(text: str) -> list[str]:
    values: list[str] = []
    in_macdef = False
    keywords = {"machine", "default", "login", "password", "account", "macdef"}
    for line in text.splitlines():
        stripped = line.strip()
        if in_macdef:
            if not stripped:
                in_macdef = False
            continue
        if not stripped or stripped.startswith("#"):
            continue
        tokens = stripped.split()
        index = 0
        while index < len(tokens):
            token = tokens[index]
            lower = token.lower()
            if token.startswith("#"):
                break
            if lower == "macdef":
                in_macdef = True
                break
            if lower in {"login", "password", "account"} and index + 1 < len(tokens):
                values.append(tokens[index + 1])
                index += 2
                continue
            if lower in keywords and index + 1 < len(tokens) and lower != "default":
                index += 2
                continue
            index += 1
    return values


def _parse_pgpass_values(text: str) -> list[str]:
    values: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts: list[str] = []
        current: list[str] = []
        escaped = False
        for ch in stripped:
            if escaped:
                current.append(ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == ":":
                parts.append("".join(current))
                current = []
            else:
                current.append(ch)
        parts.append("".join(current))
        if len(parts) >= 5 and parts[4]:
            values.append(parts[4])
    return values


def _unwrap_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _is_scoped_package(text: str, start: int, end: int) -> bool:
    left = re.search(r"""[^\s"'<>]*$""", text[:start])
    right = re.match(r"""[^\s"'<>]*""", text[end : end + 64])
    value = (
        (left.group(0) if left else "")
        + text[start:end]
        + (right.group(0) if right else "")
    ).strip("=.,;)")
    if "=" in value and not value.startswith("@"):
        value = value.split("=", 1)[-1]
    return bool(_SCOPED_PACKAGE.fullmatch(value))


def _is_path_candidate(text: str, start: int, end: int) -> bool:
    left = re.search(r"""[^\s"'<>]*$""", text[:start])
    right = re.match(r"""[^\s"'<>]*""", text[end : end + 32])
    value = (
        (left.group(0) if left else "")
        + text[start:end]
        + (right.group(0) if right else "")
    ).rstrip(".,;)")
    if "=" in value and not value.startswith(("/", ".", "~")):
        after_eq = value.split("=", 1)[-1]
        if "/" in after_eq or "\\" in after_eq:
            value = after_eq
    if ("/" in value or "\\" in value) and _PATH_EXTENSION.search(value):
        return True
    normalized = value.replace("\\", "/")
    return (
        (
            normalized.startswith(("/", "./", "../", "~/"))
            or bool(re.match(r"^[A-Za-z]:/", normalized))
        )
        and normalized.count("/") >= 2
        and "+" not in normalized
        and "=" not in normalized
    )
