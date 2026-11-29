"""Hashes and entropy, computed in one streaming pass."""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path

CHUNK = 1 << 20


def fingerprint(path: Path) -> tuple[dict[str, str], float, int]:
    """Return ({md5, sha1, sha256}, Shannon entropy in bits per byte, size)."""
    hashers = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
    counts: Counter[int] = Counter()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            size += len(chunk)
            counts.update(chunk)
            for h in hashers.values():
                h.update(chunk)
    return {n: h.hexdigest() for n, h in hashers.items()}, entropy(counts, size), size


def entropy(counts: Counter[int] | dict[int, int], total: int) -> float:
    if total == 0:
        return 0.0
    value = -sum((c / total) * math.log2(c / total) for c in counts.values() if c)
    return round(value, 3)


def entropy_of(data: bytes) -> float:
    return entropy(Counter(data), len(data))
