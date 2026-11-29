"""Synthetic samples only. Nothing here is real malware; each file just carries the markers."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest


def _zip(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return path


@pytest.fixture
def make(tmp_path: Path):
    def _make(name: str, data: bytes) -> Path:
        p = tmp_path / name
        p.write_bytes(data)
        return p

    return _make


@pytest.fixture
def clean_pdf(make) -> Path:
    return make("clean.pdf", b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n")


@pytest.fixture
def evil_pdf(make) -> Path:
    body = (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /S /J#61vaScript /JS (app.alert(1)) >>\nendobj\n"
        b"3 0 obj\n<< /URI (http://example.invalid/payload) >>\nendobj\ntrailer\n%%EOF\n"
    )
    return make("evil.pdf", body)


@pytest.fixture
def docx_template_injection(tmp_path: Path) -> Path:
    rels = (
        b'<Relationships><Relationship Id="rId1" Type="attachedTemplate" '
        b'Target="http://example.invalid/t.dotm" TargetMode="External"/></Relationships>'
    )
    return _zip(
        tmp_path / "invoice.docx",
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
            "word/_rels/settings.xml.rels": rels,
        },
    )


@pytest.fixture
def risky_zip(tmp_path: Path) -> Path:
    return _zip(
        tmp_path / "parcel.zip",
        {
            "readme.txt": b"hi",
            "invoice.pdf.exe": b"MZ",
            "../../etc/cron.d/x": b"* * * * * root id",
        },
    )


@pytest.fixture
def minimal_pe(tmp_path: Path) -> Path:
    """A tiny but well-formed PE32 with one writable+executable section."""
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = (64).to_bytes(4, "little")
    coff = (
        b"PE\x00\x00"
        + (0x14C).to_bytes(2, "little")
        + (1).to_bytes(2, "little")
        + (0x5F5E1000).to_bytes(4, "little")
        + bytes(8)
        + (224).to_bytes(2, "little")
        + (0x0102).to_bytes(2, "little")
    )
    opt = bytearray(224)
    opt[0:2] = (0x10B).to_bytes(2, "little")
    opt[16:20] = (0x1000).to_bytes(4, "little")  # entry point
    opt[28:32] = (0x400000).to_bytes(4, "little")  # image base
    opt[32:36] = (0x1000).to_bytes(4, "little")  # section alignment
    opt[36:40] = (0x200).to_bytes(4, "little")  # file alignment
    opt[40:42] = (4).to_bytes(2, "little")
    opt[48:50] = (4).to_bytes(2, "little")
    opt[56:60] = (0x2000).to_bytes(4, "little")  # size of image
    opt[60:64] = (0x200).to_bytes(4, "little")  # size of headers
    opt[68:70] = (2).to_bytes(2, "little")  # GUI subsystem
    opt[92:96] = (16).to_bytes(4, "little")  # number of data directories
    section = (
        b".text\x00\x00\x00"
        + (0x200).to_bytes(4, "little")
        + (0x1000).to_bytes(4, "little")
        + (0x200).to_bytes(4, "little")
        + (0x200).to_bytes(4, "little")
        + bytes(12)
        + (0xE0000020).to_bytes(4, "little")
    )
    headers = bytes(dos) + coff + bytes(opt) + section
    image = headers.ljust(0x200, b"\x00") + b"\xc3".ljust(0x200, b"\x00")
    path = tmp_path / "tiny.exe"
    path.write_bytes(image)
    return path


@pytest.fixture
def yara_rules(tmp_path: Path) -> Path:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "marker.yar").write_text(
        'rule biopsy_marker { strings: $a = "BIOPSY-TEST" condition: $a }'
    )
    (rules / "broken.yar").write_text("rule broken { condition: }")
    return rules


@pytest.fixture
def bytes_io() -> type[io.BytesIO]:
    return io.BytesIO
