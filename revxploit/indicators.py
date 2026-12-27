"""Lightweight, honest indicator heuristics over extracted strings.

These are *hints* for a human analyst, not verdicts. Everything is pattern
matching on strings - there is no execution or emulation.
"""
from __future__ import annotations

import re

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\\\?(?:[^\s'\"<>|]+)")
_FLAG_RE = re.compile(r"\b[A-Za-z0-9_]{2,}\{[^}]{1,64}\}")  # CTF-style flags

# API / symbol names grouped by capability. Matching is case-insensitive substring.
_CAPABILITY_SIGNS: dict[str, tuple[str, ...]] = {
    "networking": ("socket", "connect", "WSAStartup", "InternetOpen", "recv", "send", "gethostbyname", "URLDownloadToFile"),
    "process-injection": ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC"),
    "anti-debug": ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString", "ptrace"),
    "crypto": ("CryptAcquireContext", "CryptEncrypt", "BCryptEncrypt", "AES", "RC4", "EVP_", "RSA_"),
    "persistence": ("CurrentVersion\\Run", "schtasks", "crontab", "LaunchAgents", "SetWindowsHookEx"),
    "filesystem": ("CreateFile", "WriteFile", "fopen", "unlink", "DeleteFile", "MoveFile"),
}


def classify(strings: list[str]) -> dict[str, list[str]]:
    """Group interesting findings extracted from ``strings``."""
    joined = "\n".join(strings)
    out: dict[str, list[str]] = {
        "urls": _dedup(_URL_RE.findall(joined)),
        "ipv4": _dedup(_IPV4_RE.findall(joined)),
        "emails": _dedup(_EMAIL_RE.findall(joined)),
        "windows_paths": _dedup(_WIN_PATH_RE.findall(joined)),
        "flags": _dedup(_FLAG_RE.findall(joined)),
    }
    return {k: v for k, v in out.items() if v}


def capabilities(strings: list[str]) -> dict[str, list[str]]:
    """Return capability -> matched tokens, from API/symbol-name hints."""
    lowered = [(s, s.lower()) for s in strings]
    result: dict[str, list[str]] = {}
    for cap, signs in _CAPABILITY_SIGNS.items():
        hits: list[str] = []
        for sign in signs:
            sl = sign.lower()
            for original, low in lowered:
                if sl in low:
                    hits.append(sign)
                    break
        if hits:
            result[cap] = hits
    return result


def _dedup(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out
