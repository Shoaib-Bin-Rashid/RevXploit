"""Assemble a full static-analysis report for a binary."""
from __future__ import annotations

from . import identify, indicators
from .formats import elf, macho, pe
from .hashing import entropy, hashes
from .strings import extract_strings

# Section names commonly left behind by executable packers.
_PACKER_SECTIONS = (
    "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".petite", ".pklstb",
    "nsp0", "nsp1", ".nsp0", ".themida", ".vmp0", ".vmp1", ".enigma1",
)


def _structural(data: bytes, label: str) -> dict | None:
    try:
        if label == "ELF":
            return elf.parse(data)
        if label == "PE/MZ":
            return pe.parse(data)
        if label.startswith("Mach-O") and "universal" not in label:
            return macho.parse(data)
    except ValueError as exc:
        return {"error": str(exc)}
    return None


def _packing(data: bytes, structural: dict | None) -> dict:
    reasons: list[str] = []
    overall = entropy(data)
    if overall >= 7.2:
        reasons.append(f"overall entropy is high ({overall:.2f}/8.0)")
    if structural and isinstance(structural.get("sections"), list):
        for s in structural["sections"]:
            if s.get("name") and any(s["name"].lower().startswith(p.lower()) for p in _PACKER_SECTIONS):
                reasons.append(f"packer section name: {s['name']}")
            if s.get("entropy", 0) >= 7.5 and s.get("size", 0) >= 1024:
                reasons.append(f"section {s['name'] or '?'} has high entropy ({s['entropy']})")
    return {"likely_packed": bool(reasons), "reasons": reasons}


def analyze(data: bytes, name: str = "", min_str: int = 4, max_strings: int = 50) -> dict:
    """Return a structured report dict for ``data``."""
    label = identify.identify(data)
    structural = _structural(data, label)
    strs = extract_strings(data, min_length=min_str)

    report: dict = {
        "file": {
            "name": name,
            "size": len(data),
            "entropy": round(entropy(data), 3),
            **hashes(data),
        },
        "format": label,
        "structure": structural,
        "indicators": indicators.classify(strs),
        "capabilities": indicators.capabilities(strs),
        "packing": _packing(data, structural),
        "strings": {
            "count": len(strs),
            "sample": strs[:max_strings],
        },
    }
    return report


def analyze_file(path: str, min_str: int = 4, max_strings: int = 50) -> dict:
    with open(path, "rb") as fh:
        data = fh.read()
    import os
    return analyze(data, name=os.path.basename(path), min_str=min_str, max_strings=max_strings)
