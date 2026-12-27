"""Minimal, dependency-free PE (Portable Executable) header and section parser."""
from __future__ import annotations

import struct

from ..hashing import entropy

_MACHINE = {
    0x014C: "x86", 0x0200: "IA-64", 0x8664: "x86-64",
    0x01C0: "ARM", 0x01C4: "ARMv7 (Thumb-2)", 0xAA64: "ARM64",
}
_SUBSYSTEM = {1: "native", 2: "GUI", 3: "console", 9: "Windows CE GUI", 10: "EFI application"}


class ParseError(ValueError):
    pass


def parse(data: bytes) -> dict:
    if data[:2] != b"MZ":
        raise ParseError("not an MZ/PE file")
    if len(data) < 0x40:
        raise ParseError("truncated DOS header")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ParseError("missing PE signature (likely a DOS/16-bit MZ stub)")

    coff = e_lfanew + 4
    machine, n_sections, _ts, _psym, _nsym, opt_size, characteristics = \
        struct.unpack_from("<HHIIIHH", data, coff)

    opt = coff + 20
    entry = 0
    bits = 0
    subsystem = None
    if opt_size >= 2 and opt + 2 <= len(data):
        magic = struct.unpack_from("<H", data, opt)[0]
        bits = 64 if magic == 0x20B else 32 if magic == 0x10B else 0
        if opt + 20 <= len(data):
            entry = struct.unpack_from("<I", data, opt + 16)[0]
        # Subsystem is at offset 68 (PE32) / 68 (PE32+) within optional header
        sub_off = opt + 68
        if sub_off + 2 <= len(data):
            subsystem = struct.unpack_from("<H", data, sub_off)[0]

    sections = _parse_sections(data, opt + opt_size, n_sections)

    return {
        "format": "PE",
        "bits": bits or "unknown",
        "endian": "little",
        "arch": _MACHINE.get(machine, f"0x{machine:x}"),
        "dll": bool(characteristics & 0x2000),
        "entry_point": hex(entry),
        "subsystem": _SUBSYSTEM.get(subsystem, subsystem),
        "section_count": len(sections),
        "sections": sections,
    }


def _parse_sections(data, table_off, n_sections) -> list[dict]:
    sections = []
    for i in range(n_sections):
        base = table_off + i * 40
        if base + 40 > len(data):
            break
        name = data[base:base + 8].rstrip(b"\x00").decode("latin-1", "replace")
        _vsize, _vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, base + 8)
        characteristics = struct.unpack_from("<I", data, base + 36)[0]
        body = data[raw_ptr:raw_ptr + raw_size] if raw_ptr + raw_size <= len(data) else b""
        sections.append({
            "name": name,
            "offset": raw_ptr,
            "size": raw_size,
            "entropy": round(entropy(body), 3) if body else 0.0,
            "executable": bool(characteristics & 0x20000000),
        })
    return sections
