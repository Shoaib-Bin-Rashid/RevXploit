"""Command-line interface for RevXploit."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .report import analyze_file


def _print_text(r: dict) -> None:
    f = r["file"]
    print(f"== RevXploit report: {f['name'] or '(stdin)'} ==")
    print(f"  size      : {f['size']} bytes")
    print(f"  format    : {r['format']}")
    print(f"  entropy   : {f['entropy']}/8.0")
    print(f"  sha256    : {f['sha256']}")
    print(f"  md5       : {f['md5']}")

    st = r.get("structure")
    if isinstance(st, dict) and "error" not in st:
        print("\n  structure :")
        print(f"    arch    : {st.get('arch')} ({st.get('bits')}-bit, {st.get('endian')}-endian)")
        if st.get("type"):
            print(f"    type    : {st['type']}")
        print(f"    entry   : {st.get('entry_point')}")
        if st.get("dylibs"):
            print(f"    dylibs  : {', '.join(st['dylibs'][:8])}")
        sections = st.get("sections") or []
        if sections:
            print(f"    sections ({len(sections)}):")
            for s in sections[:40]:
                print(f"      {s['name']:<22} size={s['size']:<10} entropy={s['entropy']}")
    elif isinstance(st, dict) and "error" in st:
        print(f"\n  structure : could not parse ({st['error']})")

    pk = r["packing"]
    print(f"\n  packed?   : {'LIKELY' if pk['likely_packed'] else 'no strong signs'}")
    for reason in pk["reasons"]:
        print(f"      - {reason}")

    if r["capabilities"]:
        print("\n  capability hints:")
        for cap, hits in r["capabilities"].items():
            print(f"    {cap}: {', '.join(sorted(set(hits)))}")

    if r["indicators"]:
        print("\n  indicators:")
        for kind, vals in r["indicators"].items():
            print(f"    {kind}: {', '.join(vals[:10])}")

    print(f"\n  strings   : {r['strings']['count']} found (showing {len(r['strings']['sample'])})")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="revxploit",
        description="Fast, dependency-free static reverse-engineering triage for binaries.",
    )
    p.add_argument("file", help="path to the binary to analyse")
    p.add_argument("--json", action="store_true", help="emit the full report as JSON")
    p.add_argument("--min-str", type=int, default=4, help="minimum string length (default 4)")
    p.add_argument("--max-strings", type=int, default=50, help="max strings to include (default 50)")
    p.add_argument("--version", action="version", version=f"revxploit {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = analyze_file(args.file, min_str=args.min_str, max_strings=args.max_strings)
    except FileNotFoundError:
        print(f"error: file not found: {args.file}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
