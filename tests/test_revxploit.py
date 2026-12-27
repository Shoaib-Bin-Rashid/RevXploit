"""Tests for RevXploit. Format fixtures are crafted byte-for-byte so the suite
is deterministic, offline, and cross-platform (no real binaries needed)."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from revxploit import analyze, identify, indicators
from revxploit.formats import elf, macho, pe
from revxploit.hashing import entropy, hashes
from revxploit.strings import extract_strings


# --------------------------- fixtures ---------------------------
def make_elf64():
    strtab = b"\x00.shstrtab\x00.text\x00"   # .shstrtab@1, .text@11
    text_body = b"\x90" * 16
    ehdr_size = 64
    text_off = ehdr_size
    strtab_off = text_off + len(text_body)
    shoff = strtab_off + len(strtab)
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2, 0x3E, 1, 0x401000, 0, shoff, 0, 64, 0, 0, 64, 3, 2,
    )
    assert len(ehdr) == 64

    def shdr(name, typ, flags, addr, offset, size):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, offset, size, 0, 0, 0, 0)

    shdrs = shdr(0, 0, 0, 0, 0, 0) + shdr(11, 1, 6, 0x401000, text_off, len(text_body)) \
        + shdr(1, 3, 0, 0, strtab_off, len(strtab))
    return ehdr + text_body + strtab + shdrs


def make_pe64():
    text_body = b"\xcc" * 32
    dos = b"MZ" + b"\x00" * (0x3C - 2) + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x2022)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)     # PE32+ magic
    struct.pack_into("<I", opt, 16, 0x1500)   # entry point
    struct.pack_into("<H", opt, 68, 3)        # subsystem = console
    headers = dos + b"PE\x00\x00" + coff + bytes(opt)
    sect_off = len(headers) + 40              # section data goes right after the 1 section header
    sec = struct.pack("<8sIIII", b".text", 32, 0x1000, len(text_body), sect_off)
    sec += struct.pack("<IIHHI", 0, 0, 0, 0, 0x60000020)   # pad + characteristics (code|exec|read)
    assert len(sec) == 40
    return headers + sec + text_body


def make_macho64():
    magic = b"\xcf\xfa\xed\xfe"
    # mach_header_64: magic,cputype,cpusubtype,filetype,ncmds=2,sizeofcmds,flags,reserved
    header = magic + struct.pack("<iiIIIII", 0x01000007, 3, 2, 2, 0, 0, 0)
    # LC_SEGMENT_64 with one section
    text_body = b"\x90" * 16
    seg_fixed = struct.calcsize("<II16sQQQQiiII")  # 72
    sect_size = struct.calcsize("<16s16sQQIIIIIIII")  # 80
    cmdsize = seg_fixed + sect_size
    body_off = len(header) + cmdsize + struct.calcsize("<III") + 24  # dylib cmd below; set later
    # we lay out: header | seg64(+sect) | load_dylib ; put section body AFTER all commands
    # compute section file offset after both load commands
    dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
    dylib_pad = (-(24 + len(dylib_name))) % 8
    dylib_cmdsize = 24 + len(dylib_name) + dylib_pad
    total_cmds = cmdsize + dylib_cmdsize
    sect_file_off = len(header) + total_cmds
    seg = struct.pack("<II16sQQQQiiII", 0x19, cmdsize, b"__TEXT",
                      0, 0x1000, sect_file_off, len(text_body), 7, 5, 1, 0)
    sect = struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT",
                       0, len(text_body), sect_file_off, 0, 0, 0, 0, 0, 0, 0)
    dylib = struct.pack("<III", 0x0C, dylib_cmdsize, 24) + b"\x00" * 12 + dylib_name + b"\x00" * dylib_pad
    return header + seg + sect + dylib + text_body


# --------------------------- hashing / entropy ---------------------------
def test_entropy_bounds():
    assert entropy(b"") == 0.0
    assert entropy(b"\x00" * 1000) == 0.0
    # all 256 byte values equally -> 8 bits/byte
    assert abs(entropy(bytes(range(256))) - 8.0) < 1e-9


def test_hashes_known():
    h = hashes(b"abc")
    assert h["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert h["md5"] == "900150983cd24fb0d6963f7d28e17f72"


# --------------------------- identify ---------------------------
def test_identify_formats():
    assert identify.identify(b"\x7fELF\x02\x01\x01") == "ELF"
    assert identify.identify(b"MZ\x90\x00") == "PE/MZ"
    assert identify.identify(b"\xcf\xfa\xed\xfe....") == "Mach-O 64 (LE)"
    assert identify.identify(b"PK\x03\x04....") == "ZIP/JAR/APK"
    assert identify.identify(b"%PDF-1.7") == "PDF"
    assert identify.identify(b"nope nope") == "unknown"


def test_identify_disambiguates_fat_macho_from_java():
    fat = b"\xca\xfe\xba\xbe" + struct.pack(">I", 2)          # 2 architectures
    java = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 52)    # minor=0, major=52 (Java 8)
    assert "Mach-O" in identify.identify(fat)
    assert identify.identify(java) == "Java class"


# --------------------------- strings / indicators ---------------------------
def test_extract_strings_ascii_and_utf16():
    blob = b"\x01\x02hello world\xff\xff" + "secret".encode("utf-16-le") + b"\xff"
    found = extract_strings(blob, min_length=4)
    assert "hello world" in found
    assert "secret" in found


def test_indicators_classify():
    strs = ["visit http://evil.test/payload", "c2 at 10.0.0.5", "flag is CTF{r3v_x}", "ping me a@b.co"]
    found = indicators.classify(strs)
    assert "http://evil.test/payload" in found["urls"]
    assert "10.0.0.5" in found["ipv4"]
    assert "CTF{r3v_x}" in found["flags"]
    assert "a@b.co" in found["emails"]


def test_capabilities():
    strs = ["VirtualAllocEx", "WriteProcessMemory", "IsDebuggerPresent", "harmless"]
    caps = indicators.capabilities(strs)
    assert "process-injection" in caps
    assert "anti-debug" in caps


# --------------------------- ELF ---------------------------
def test_parse_elf64():
    r = elf.parse(make_elf64())
    assert r["format"] == "ELF" and r["bits"] == 64
    assert r["arch"] == "x86-64"
    assert r["type"].startswith("executable")
    assert r["entry_point"] == "0x401000"
    names = [s["name"] for s in r["sections"]]
    assert ".text" in names and ".shstrtab" in names


# --------------------------- PE ---------------------------
def test_parse_pe64():
    r = pe.parse(make_pe64())
    assert r["format"] == "PE" and r["bits"] == 64
    assert r["arch"] == "x86-64"
    assert r["entry_point"] == "0x1500"
    assert r["subsystem"] == "console"
    assert r["sections"][0]["name"] == ".text"
    assert r["sections"][0]["executable"] is True


# --------------------------- Mach-O ---------------------------
def test_parse_macho64():
    r = macho.parse(make_macho64())
    assert r["format"] == "Mach-O" and r["bits"] == 64
    assert r["arch"] == "x86-64"
    assert r["type"] == "executable"
    assert any("__text" in s["name"] for s in r["sections"])
    assert any("libSystem" in d for d in r["dylibs"])


# --------------------------- full report ---------------------------
def test_analyze_end_to_end():
    data = make_elf64() + b"http://c2.example/health IsDebuggerPresent"
    r = analyze(data, name="sample.elf")
    assert r["format"] == "ELF"
    assert r["structure"]["arch"] == "x86-64"
    assert "anti-debug" in r["capabilities"]
    assert r["file"]["size"] == len(data)
    assert "sha256" in r["file"]


def test_packing_flag_on_high_entropy():
    import os as _os
    data = b"MZ" + _os.urandom(5000)   # random -> high entropy, not a real PE
    r = analyze(data, name="packed.bin")
    assert r["packing"]["likely_packed"] is True
