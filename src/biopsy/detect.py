"""Identify a file by its bytes, never by its extension."""

from __future__ import annotations

import zipfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class Kind(StrEnum):
    PDF = "pdf"
    PE = "pe"
    ELF = "elf"
    MACHO = "macho"
    OLE = "ole"  # legacy Office (doc/xls/ppt), MSI
    OOXML = "ooxml"  # docx/xlsx/pptx and macro-enabled variants
    RTF = "rtf"
    ZIP = "zip"
    GZIP = "gzip"
    TAR = "tar"
    SEVENZIP = "7z"
    RAR = "rar"
    LNK = "lnk"
    SCRIPT = "script"
    HTML = "html"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Detection:
    kind: Kind
    description: str


_SIGNATURES: list[tuple[bytes, int, Kind, str]] = [
    (b"%PDF-", 0, Kind.PDF, "PDF document"),
    (b"MZ", 0, Kind.PE, "Windows executable (MZ)"),
    (b"\x7fELF", 0, Kind.ELF, "ELF executable"),
    (b"\xcf\xfa\xed\xfe", 0, Kind.MACHO, "Mach-O executable (64-bit)"),
    (b"\xce\xfa\xed\xfe", 0, Kind.MACHO, "Mach-O executable (32-bit)"),
    (b"\xca\xfe\xba\xbe", 0, Kind.MACHO, "Mach-O universal binary"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, Kind.OLE, "OLE compound file (legacy Office)"),
    (b"{\\rt", 0, Kind.RTF, "Rich Text Format document"),
    (b"\x1f\x8b", 0, Kind.GZIP, "gzip archive"),
    (b"7z\xbc\xaf\x27\x1c", 0, Kind.SEVENZIP, "7-Zip archive"),
    (b"Rar!\x1a\x07", 0, Kind.RAR, "RAR archive"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, Kind.LNK, "Windows shortcut (LNK)"),
    (b"ustar", 257, Kind.TAR, "tar archive"),
]

_OOXML_PARTS = {"word/": "Word", "xl/": "Excel", "ppt/": "PowerPoint"}


def detect(path: Path) -> Detection:
    with path.open("rb") as fh:
        head = fh.read(4096)

    for magic, offset, kind, description in _SIGNATURES:
        if head[offset : offset + len(magic)] == magic:
            if kind is Kind.PE and not _has_pe_header(head):
                continue
            return Detection(kind, description)

    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return _detect_zip(path)

    text = head.lstrip().lower()
    if text.startswith(b"#!"):
        return Detection(Kind.SCRIPT, "script with shebang")
    if text.startswith((b"<!doctype html", b"<html", b"<script")):
        return Detection(Kind.HTML, "HTML document")
    return Detection(Kind.UNKNOWN, "unrecognised format")


def _has_pe_header(head: bytes) -> bool:
    if len(head) < 0x40:
        return True  # too short to check; let the PE analyzer decide
    offset = int.from_bytes(head[0x3C:0x40], "little")
    return offset + 4 > len(head) or head[offset : offset + 4] == b"PE\x00\x00"


def _detect_zip(path: Path) -> Detection:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
    except zipfile.BadZipFile:
        return Detection(Kind.ZIP, "ZIP archive (damaged)")
    if "[Content_Types].xml" in names:
        app = next((v for k, v in _OOXML_PARTS.items() if any(n.startswith(k) for n in names)), "")
        macro = any(n.lower().endswith("vbaproject.bin") for n in names)
        label = f"{app} document (OOXML)".strip() + (", macro-enabled" if macro else "")
        return Detection(Kind.OOXML, label)
    return Detection(Kind.ZIP, "ZIP archive")
