# RevXploit

> A fast, dependency-free static **reverse-engineering triage** CLI for binaries,
> by **Shoaib Bin Rashid** (`R3D_XplOiT`).

RevXploit tells you what a binary *is* and what it probably *does* — in one
command, using only the Python standard library. Point it at an ELF, PE, or
Mach-O and it identifies the format, hashes it, measures entropy, parses the
headers and sections, pulls printable strings, and surfaces indicator and
capability hints for a human analyst.

It is a lightweight **command-line** companion to a full analysis suite — no
web server, no heavy dependencies, nothing to install but Python 3.10+.

> **Scope & ethics.** RevXploit performs **static** analysis only — it never
> executes, emulates, or sandboxes the target. Use it on files you are
> authorised to analyse (your own binaries, CTF challenges, samples handled in
> an isolated environment). Capability and indicator output is a *hint* for a
> human, not a verdict.

## Install

```bash
pip install -e .          # from a clone
# or just run it in place:
python -m revxploit.cli <file>
```

No third-party packages are required.

## Usage

```bash
revxploit <file>                 # human-readable report
revxploit <file> --json          # full report as JSON (for pipelines)
revxploit <file> --min-str 6     # only strings >= 6 chars
revxploit <file> --max-strings 100
```

Example:

```text
== RevXploit report: sample.elf ==
  size      : 344 bytes
  format    : ELF
  entropy   : 2.50/8.0
  sha256    : 00b021aa...
  structure :
    arch    : x86-64 (64-bit, little-endian)
    type    : executable
    entry   : 0x401000
    sections (3):
      .text                  size=16         entropy=0.0
      .shstrtab              size=17         entropy=3.10
  packed?   : no strong signs
  capability hints:
    process-injection: CreateRemoteThread, VirtualAllocEx
  indicators:
    urls: http://c2.test/beacon
```

## What it does

| Area | Detail |
|------|--------|
| **Identify** | Magic-byte detection for ELF, PE/MZ, Mach-O (32/64, LE/BE), fat Mach-O, Java class (disambiguated from fat Mach-O), ZIP/JAR/APK, gzip/xz/7z/RAR, PDF, PNG, GIF, WASM, scripts |
| **Hash & entropy** | MD5 / SHA-1 / SHA-256, plus Shannon entropy (whole file and per section) |
| **ELF** | class/endianness, machine (x86-64, AArch64, RISC-V, …), type, entry point, section table with per-section entropy |
| **PE** | machine, PE32/PE32+ bitness, DLL flag, entry point, subsystem, section table with executable flag and entropy |
| **Mach-O** | CPU type, file type, entry point, linked dylibs, segment/section table |
| **Strings** | printable ASCII and UTF-16LE runs, de-duplicated |
| **Indicators** | URLs, IPv4, emails, Windows paths, CTF-style `flag{...}` |
| **Capabilities** | hint groups from API/symbol names: networking, process-injection, anti-debug, crypto, persistence, filesystem |
| **Packing** | heuristic from overall/section entropy and known packer section names (UPX, ASPack, Themida, VMProtect, …) |

Fat (universal) Mach-O binaries are identified but not split; analyse a single
slice for the full structural report.

## Testing

```bash
pip install -e ".[test]"
python -m pytest -q
```

The suite crafts ELF/PE/Mach-O fixtures byte-for-byte, so it is deterministic
and needs no real binaries.

## License

MIT — see [LICENSE](./LICENSE).

## Author

**Shoaib Bin Rashid** — [GitHub](https://github.com/Shoaib-Bin-Rashid) ·
[LinkedIn](https://www.linkedin.com/in/shoaib-bin-rashid/)
