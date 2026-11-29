"""Archive triage: risky payloads, path traversal, encryption and zip bombs. Never extracts."""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from biopsy.analyzers.base import Analysis
from biopsy.report import Severity

RISKY = {
    ".exe",
    ".dll",
    ".scr",
    ".com",
    ".pif",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".wsf",
    ".hta",
    ".lnk",
    ".ps1",
    ".bat",
    ".cmd",
    ".iso",
    ".img",
    ".jar",
    ".docm",
    ".xlsm",
    ".pptm",
    ".msi",
}
BOMB_RATIO = 100


def analyze(path: Path) -> Analysis:
    entries = _zip_entries(path) if zipfile.is_zipfile(path) else _tar_entries(path)
    result = Analysis()
    compressed = path.stat().st_size or 1
    expanded = sum(size for _, size, _ in entries)
    risky = [n for n, _, _ in entries if PurePosixPath(n).suffix.lower() in RISKY]
    double_ext = [n for n in risky if len(PurePosixPath(n).suffixes) >= 2]
    traversal = [n for n, _, _ in entries if n.startswith("/") or ".." in PurePosixPath(n).parts]
    encrypted = [n for n, _, enc in entries if enc]

    result.details = {
        "entries": len(entries),
        "expanded_bytes": expanded,
        "ratio": round(expanded / compressed, 1),
        "risky_entries": risky[:25],
        "encrypted_entries": len(encrypted),
        "path_traversal": traversal[:25],
    }
    if risky:
        result.flag(Severity.MEDIUM, "Executable or script payloads inside", ", ".join(risky[:5]))
    if double_ext:
        result.flag(
            Severity.HIGH, "Double extension disguises a payload", ", ".join(double_ext[:5])
        )
    if traversal:
        result.flag(Severity.HIGH, "Path traversal entries", ", ".join(traversal[:5]))
    if encrypted and risky:
        result.flag(
            Severity.MEDIUM,
            "Password-protected payload",
            "encryption hides contents from mail and AV scanners",
        )
    if result.details["ratio"] > BOMB_RATIO:
        result.flag(
            Severity.HIGH, "Possible decompression bomb", f"{result.details['ratio']}x expansion"
        )
    return result


def _zip_entries(path: Path) -> list[tuple[str, int, bool]]:
    with zipfile.ZipFile(path) as zf:
        return [(i.filename, i.file_size, bool(i.flag_bits & 0x1)) for i in zf.infolist()]


def _tar_entries(path: Path) -> list[tuple[str, int, bool]]:
    try:
        with tarfile.open(path) as tf:
            return [(m.name, m.size, False) for m in tf.getmembers()]
    except tarfile.TarError:
        return []
