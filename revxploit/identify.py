"""Identify a file's format from its magic bytes."""
from __future__ import annotations

# (label, offset, signature) - first match wins, most specific first.
_SIGNATURES: list[tuple[str, int, bytes]] = [
    ("ELF", 0, b"\x7fELF"),
    ("PE/MZ", 0, b"MZ"),
    ("Mach-O 64 (LE)", 0, b"\xcf\xfa\xed\xfe"),
    ("Mach-O 32 (LE)", 0, b"\xce\xfa\xed\xfe"),
    ("Mach-O 64 (BE)", 0, b"\xfe\xed\xfa\xcf"),
    ("Mach-O 32 (BE)", 0, b"\xfe\xed\xfa\xce"),
    ("Mach-O universal", 0, b"\xca\xfe\xba\xbe"),
    ("Java class", 0, b"\xca\xfe\xba\xbe"),  # same magic as fat Mach-O; disambiguated below
    ("ZIP/JAR/APK", 0, b"PK\x03\x04"),
    ("gzip", 0, b"\x1f\x8b"),
    ("xz", 0, b"\xfd7zXZ\x00"),
    ("7z", 0, b"7z\xbc\xaf\x27\x1c"),
    ("RAR", 0, b"Rar!\x1a\x07"),
    ("PDF", 0, b"%PDF-"),
    ("PNG", 0, b"\x89PNG\r\n\x1a\n"),
    ("GIF", 0, b"GIF8"),
    ("Windows shortcut (LNK)", 0, b"\x4c\x00\x00\x00"),
    ("WASM", 0, b"\x00asm"),
    ("Shell script", 0, b"#!"),
]

MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
}


def identify(data: bytes) -> str:
    """Return a human label for the file's format, or ``"unknown"``.

    ``\\xca\\xfe\\xba\\xbe`` is shared by Java ``.class`` files and Mach-O fat
    (universal) binaries; we tell them apart by the next field.
    """
    if data[:4] == b"\xca\xfe\xba\xbe":
        # Shared magic. Java class: bytes[4:6]=minor (usually 0), bytes[6:8]=major
        # (>=45 for Java 1.1+). Fat Mach-O: bytes[4:8]=nfat_arch, a small count.
        if len(data) >= 8:
            minor = int.from_bytes(data[4:6], "big")
            major = int.from_bytes(data[6:8], "big")
            nfat = int.from_bytes(data[4:8], "big")
            if minor == 0 and 45 <= major <= 80:
                return "Java class"
            if 0 < nfat <= 40:
                return "Mach-O universal (fat)"
        return "Mach-O universal / Java class"

    for label, off, sig in _SIGNATURES:
        if label in ("Mach-O universal", "Java class"):
            continue
        if data[off:off + len(sig)] == sig:
            return label
    return "unknown"


def is_executable_format(label: str) -> bool:
    """True for formats RevXploit can parse structurally."""
    return label in ("ELF", "PE/MZ") or label.startswith("Mach-O")
