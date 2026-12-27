"""Minimal, dependency-free ELF (32/64-bit) header and section parser."""
from __future__ import annotations

import struct

from ..hashing import entropy

_E_MACHINE = {
    0x00: "none", 0x02: "SPARC", 0x03: "x86", 0x08: "MIPS", 0x14: "PowerPC",
    0x16: "S390", 0x28: "ARM", 0x2A: "SuperH", 0x32: "IA-64",
    0x3E: "x86-64", 0xB7: "AArch64", 0xF3: "RISC-V",
}
_E_TYPE = {0: "none", 1: "relocatable", 2: "executable", 3: "shared object (PIE/so)", 4: "core"}


class ParseError(ValueError):
    pass


def parse(data: bytes) -> dict:
    if data[:4] != b"\x7fELF":
        raise ParseError("not an ELF file")
    if len(data) < 24:
        raise ParseError("truncated ELF header")

    ei_class = data[4]   # 1=32-bit, 2=64-bit
    ei_data = data[5]    # 1=little, 2=big
    if ei_class == 1:
        bits, addr = 32, "I"
    elif ei_class == 2:
        bits, addr = 64, "Q"
    else:
        raise ParseError(f"unknown EI_CLASS {ei_class}")
    endian = "<" if ei_data == 1 else ">"
    endian_name = "little" if ei_data == 1 else "big"

    off = 16
    e_type, e_machine, _e_version = struct.unpack_from(endian + "HHI", data, off)
    off += 8
    e_entry, e_phoff, e_shoff = struct.unpack_from(endian + addr * 3, data, off)
    off += struct.calcsize(endian + addr * 3)
    _e_flags, _e_ehsize, _e_phentsize, _e_phnum, e_shentsize, e_shnum, e_shstrndx = \
        struct.unpack_from(endian + "IHHHHHH", data, off)

    sections = _parse_sections(data, endian, bits, e_shoff, e_shentsize, e_shnum, e_shstrndx)

    return {
        "format": "ELF",
        "bits": bits,
        "endian": endian_name,
        "arch": _E_MACHINE.get(e_machine, f"0x{e_machine:x}"),
        "type": _E_TYPE.get(e_type, f"0x{e_type:x}"),
        "entry_point": hex(e_entry),
        "section_count": len(sections),
        "sections": sections,
    }


def _parse_sections(data, endian, bits, shoff, shentsize, shnum, shstrndx) -> list[dict]:
    if shoff == 0 or shnum == 0:
        return []
    addr = "Q" if bits == 64 else "I"
    # layout differs between 32/64 bit
    if bits == 64:
        fmt = endian + "IIQQQQIIQQ"   # name,type,flags,addr,offset,size,link,info,align,entsize
    else:
        fmt = endian + "IIIIIIIIII"
    size = struct.calcsize(fmt)
    raw = []
    for i in range(shnum):
        base = shoff + i * shentsize
        if base + size > len(data):
            break
        vals = struct.unpack_from(fmt, data, base)
        raw.append(vals)

    # section-header string table
    strtab = b""
    if shstrndx < len(raw):
        _n, _t, _f, _a, s_off, s_size = raw[shstrndx][:6]
        strtab = data[s_off:s_off + s_size]

    def name_at(idx: int) -> str:
        end = strtab.find(b"\x00", idx)
        if end == -1:
            end = len(strtab)
        return strtab[idx:end].decode("latin-1", "replace")

    sections = []
    for vals in raw:
        name, _type, _flags, _addr, s_off, s_size = vals[:6]
        body = data[s_off:s_off + s_size] if s_off + s_size <= len(data) else b""
        sections.append({
            "name": name_at(name) if strtab else "",
            "offset": s_off,
            "size": s_size,
            "entropy": round(entropy(body), 3) if body else 0.0,
        })
    return sections
