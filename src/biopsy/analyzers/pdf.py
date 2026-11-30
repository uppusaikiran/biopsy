"""PDF triage: count risky name objects, including hex-obfuscated ones.

Works on raw bytes, so it still reports on malformed PDFs that strict parsers reject.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from biopsy.analyzers.base import Analysis
from biopsy.report import Severity

KEYWORDS = (
    "/JS",
    "/JavaScript",
    "/OpenAction",
    "/AA",
    "/Launch",
    "/EmbeddedFile",
    "/RichMedia",
    "/XFA",
    "/AcroForm",
    "/URI",
    "/SubmitForm",
    "/GoToR",
    "/ObjStm",
    "/Encrypt",
)
_NAME = re.compile(rb"/[A-Za-z0-9#]+")
_HEX = re.compile(rb"#([0-9A-Fa-f]{2})")
_URI = re.compile(rb"/URI\s*\(([^)]{1,500})\)")
_STRUCT = {"obj": rb"\bobj\b", "stream": rb"\bstream\b", "xref": rb"\bxref\b", "eof": rb"%%EOF"}


def analyze(path: Path) -> Analysis:
    data = path.read_bytes()
    result = Analysis()

    counts: Counter[str] = Counter()
    obfuscated = 0
    for raw in _NAME.findall(data):
        name = raw
        if b"#" in raw:
            name = _HEX.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
            obfuscated += name != raw
        decoded = name.decode("latin-1")
        if decoded in KEYWORDS:
            counts[decoded] += 1

    structure = {k: len(re.findall(p, data)) for k, p in _STRUCT.items()}
    uris = sorted({u.decode("latin-1", "replace") for u in _URI.findall(data)})[:25]
    last_eof = data.rfind(b"%%EOF")
    trailing = len(data) - (last_eof + 5) if last_eof >= 0 else 0

    header = data[:16].split(b"\n")[0].decode("latin-1", "replace").strip()
    result.details = {
        "version": header.removeprefix("%PDF-"),
        "keywords": {k: counts[k] for k in KEYWORDS if counts[k]},
        "structure": structure,
        "obfuscated_names": obfuscated,
        "incremental_updates": max(structure["eof"] - 1, 0),
        "trailing_bytes": max(trailing - 2, 0),  # allow a final newline
        "uris": uris,
    }

    _flag(result, counts, obfuscated)
    return result


def _flag(result: Analysis, counts: Counter[str], obfuscated: int) -> None:
    has_js = counts["/JS"] or counts["/JavaScript"]
    auto = counts["/OpenAction"] or counts["/AA"]
    if has_js and auto:
        result.flag(
            Severity.HIGH,
            "JavaScript runs automatically on open",
            "/JavaScript combined with /OpenAction or /AA",
        )
    elif has_js:
        result.flag(Severity.MEDIUM, "Contains JavaScript")
    if counts["/Launch"]:
        result.flag(Severity.HIGH, "Launch action can start external programs")
    if counts["/EmbeddedFile"]:
        result.flag(Severity.MEDIUM, "Embedded file attached")
    if counts["/RichMedia"] or counts["/XFA"]:
        result.flag(Severity.MEDIUM, "Rich media or XFA form (historically exploited)")
    if obfuscated:
        result.flag(
            Severity.MEDIUM,
            "Hex-obfuscated name objects",
            f"{obfuscated} names use #xx escapes to hide keywords",
        )
    if counts["/ObjStm"] and has_js:
        result.flag(Severity.LOW, "Object streams can hide content from simple scanners")
    if result.details["trailing_bytes"] > 64:
        result.flag(
            Severity.MEDIUM,
            "Data after the final %%EOF",
            f"{result.details['trailing_bytes']} bytes appended",
        )
    if counts["/Encrypt"]:
        result.flag(Severity.LOW, "Encrypted PDF; contents could not be inspected")
