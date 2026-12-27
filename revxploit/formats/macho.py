"""Minimal, dependency-free Mach-O (32/64-bit, single-arch) parser."""
from __future__ import annotations

import struct

from ..hashing import entropy

_CPU = {
    0x00000007: "x86", 0x01000007: "x86-64", 0x0000000C: "ARM",
    0x0100000C: "ARM64", 0x00000012: "PowerPC", 0x01000012: "PowerPC64",
}
_FILETYPE = {1: "object", 2: "executable", 3: "fixed VM lib", 4: "core",
             6: "dylib", 7: "dylinker", 8: "bundle", 10: "dSYM"}

_MAGIC = {
    b"\xcf\xfa\xed\xfe": ("<", 64),
    b"\xce\xfa\xed\xfe": ("<", 32),
    b"\xfe\xed\xfa\xcf": (">", 64),
    b"\xfe\xed\xfa\xce": (">", 32),
}

LC_SEGMENT = 0x01
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_MAIN = 0x80000028


class ParseError(ValueError):
    pass


def parse(data: bytes) -> dict:
    if data[:4] not in _MAGIC:
        raise ParseError("not a single-arch Mach-O (fat binaries: split first)")
    endian, bits = _MAGIC[data[:4]]
    hdr_size = 32 if bits == 64 else 28
    if len(data) < hdr_size:
        raise ParseError("truncated Mach-O header")

    _magic, cputype, _cpusub, filetype, ncmds, _sizeofcmds, _flags = \
        struct.unpack_from(endian + "IiiIIII", data, 0)

    sections: list[dict] = []
    dylibs: list[str] = []
    entry = None
    off = hdr_size
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        if cmdsize < 8:
            break
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            sections.extend(_parse_segment(data, off, endian, cmd == LC_SEGMENT_64))
        elif cmd == LC_LOAD_DYLIB:
            name_off = struct.unpack_from(endian + "I", data, off + 8)[0]
            raw = data[off + name_off: off + cmdsize]
            dylibs.append(raw.split(b"\x00", 1)[0].decode("latin-1", "replace"))
        elif cmd == LC_MAIN:
            entry = struct.unpack_from(endian + "Q", data, off + 8)[0]
        off += cmdsize

    return {
        "format": "Mach-O",
        "bits": bits,
        "endian": "little" if endian == "<" else "big",
        "arch": _CPU.get(cputype & 0xFFFFFFFF, f"0x{cputype & 0xFFFFFFFF:x}"),
        "type": _FILETYPE.get(filetype, f"0x{filetype:x}"),
        "entry_point": hex(entry) if entry is not None else None,
        "dylibs": dylibs,
        "section_count": len(sections),
        "sections": sections,
    }


def _parse_segment(data, off, endian, is64) -> list[dict]:
    out: list[dict] = []
    if is64:
        # cmd,cmdsize,segname[16],vmaddr,vmsize,fileoff,filesize,maxprot,initprot,nsects,flags
        _c, _s, _seg, _vma, _vms, _fo, _fs, _mp, _ip, nsects, _fl = \
            struct.unpack_from(endian + "II16sQQQQiiII", data, off)
        sect_fmt = endian + "16s16sQQIIIIIIII"
        sect_start = off + struct.calcsize(endian + "II16sQQQQiiII")
    else:
        _c, _s, _seg, _vma, _vms, _fo, _fs, _mp, _ip, nsects, _fl = \
            struct.unpack_from(endian + "II16sIIIIiiII", data, off)
        sect_fmt = endian + "16s16sIIIIIIIII"
        sect_start = off + struct.calcsize(endian + "II16sIIIIiiII")

    sect_size = struct.calcsize(sect_fmt)
    for i in range(nsects):
        base = sect_start + i * sect_size
        if base + sect_size > len(data):
            break
        vals = struct.unpack_from(sect_fmt, data, base)
        sectname = vals[0].rstrip(b"\x00").decode("latin-1", "replace")
        segname = vals[1].rstrip(b"\x00").decode("latin-1", "replace")
        if is64:
            s_addr, s_size, s_off = vals[2], vals[3], vals[4]
        else:
            s_addr, s_size, s_off = vals[2], vals[3], vals[4]
        body = data[s_off:s_off + s_size] if s_off + s_size <= len(data) else b""
        out.append({
            "name": f"{segname},{sectname}",
            "offset": s_off,
            "size": s_size,
            "entropy": round(entropy(body), 3) if body else 0.0,
        })
    return out
