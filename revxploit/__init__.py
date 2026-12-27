"""RevXploit - a fast, dependency-free static reverse-engineering CLI toolkit.

Identify a binary's format, hash it, measure entropy, parse ELF / PE / Mach-O
headers and sections, pull printable strings, and surface indicator and
capability hints - all from the standard library, for authorised analysis.
"""
from __future__ import annotations

from .report import analyze, analyze_file

__version__ = "0.1.0"
__all__ = ["analyze", "analyze_file", "__version__"]
