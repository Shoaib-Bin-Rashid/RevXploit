"""Hashing and Shannon-entropy helpers."""
from __future__ import annotations

import hashlib
import math
from collections import Counter


def hashes(data: bytes) -> dict[str, str]:
    """Return common cryptographic digests of ``data``."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte, in the range [0.0, 8.0].

    0.0 means perfectly uniform (e.g. all one byte value); values near 8.0
    indicate compressed, encrypted, or packed data.
    """
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    result = 0.0
    for c in counts.values():
        p = c / n
        result -= p * math.log2(p)
    return result


def is_high_entropy(data: bytes, threshold: float = 7.2) -> bool:
    """Heuristic: data whose entropy exceeds ``threshold`` is likely packed."""
    return entropy(data) >= threshold
