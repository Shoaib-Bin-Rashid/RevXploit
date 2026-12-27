"""Extract printable strings (ASCII and UTF-16LE) from a binary."""
from __future__ import annotations

import re

_ASCII_TMPL = rb"[\x20-\x7e]{%d,}"
_UTF16LE_TMPL = rb"(?:[\x20-\x7e]\x00){%d,}"


def extract_strings(data: bytes, min_length: int = 4) -> list[str]:
    """Return printable ASCII and UTF-16LE strings of at least ``min_length``.

    Order is preserved (ASCII first in offset order, then UTF-16LE), with
    duplicates removed while keeping the first occurrence.
    """
    if min_length < 1:
        raise ValueError("min_length must be >= 1")
    ascii_re = re.compile(_ASCII_TMPL % min_length)
    utf16_re = re.compile(_UTF16LE_TMPL % min_length)
    found: list[str] = []
    for m in ascii_re.finditer(data):
        found.append(m.group().decode("ascii"))
    for m in utf16_re.finditer(data):
        found.append(m.group().decode("utf-16-le"))
    # de-dup, preserve order
    seen: set[str] = set()
    out: list[str] = []
    for s in found:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out
