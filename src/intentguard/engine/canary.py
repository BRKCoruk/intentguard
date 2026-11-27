"""Secret extraction and outbound canary matching."""

from __future__ import annotations

import base64
import math
import re
from dataclasses import dataclass, field

_CANDIDATE = re.compile(r"[A-Za-z0-9_+/=-]{20,}")


def _entropy(value: str) -> float:
    frequencies = {character: value.count(character) for character in set(value)}
    return -sum(
        (frequency / len(value)) * math.log2(frequency / len(value))
        for frequency in frequencies.values()
    )


@dataclass
class CanaryStore:
    """Keep secret variants in memory without exposing them in object reprs."""

    _variants: set[bytes] = field(default_factory=set, repr=False)

    def extract(self, content: str | bytes, min_length: int = 20, min_entropy: float = 3.5) -> int:
        """Extract high-entropy tokens and remember raw, reversed, Base64, and hex forms."""
        text = content.decode("utf-8", errors="ignore") if isinstance(content, bytes) else content
        added = 0
        for match in _CANDIDATE.finditer(text):
            token = match.group(0)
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
            haystack = value
        elif isinstance(value, str):
            haystack = value.encode("utf-8", errors="ignore")
        elif isinstance(value, dict):
            return any(self.contains(key) or self.contains(item) for key, item in value.items())
        elif isinstance(value, (list, tuple, set)):
            return any(self.contains(item) for item in value)
        else:
            return False
        return any(variant and variant in haystack for variant in self._variants)
