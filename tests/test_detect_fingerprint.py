import os

import pytest

from biopsy.detect import Kind, detect
from biopsy.fingerprint import entropy_of, fingerprint


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"%PDF-1.7\n", Kind.PDF),
        (b"\x7fELF\x02\x01", Kind.ELF),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(8), Kind.OLE),
        (b"{\\rtf1\\ansi}", Kind.RTF),
        (b"\x1f\x8b\x08\x00", Kind.GZIP),
        (b"#!/bin/sh\necho hi\n", Kind.SCRIPT),
        (b"<!DOCTYPE html><html></html>", Kind.HTML),
        (b"just some text", Kind.UNKNOWN),
    ],
)
def test_detects_by_bytes_not_extension(make, data, kind):
    assert detect(make("sample.txt", data)).kind is kind


def test_ooxml_is_told_apart_from_zip(docx_template_injection, risky_zip):
    assert detect(docx_template_injection).kind is Kind.OOXML
    assert detect(risky_zip).kind is Kind.ZIP


def test_pe_detection(minimal_pe):
    assert detect(minimal_pe).kind is Kind.PE


def test_fingerprint_hashes_and_entropy(make):
    hashes, entropy, size = fingerprint(make("zeros.bin", bytes(4096)))
    assert size == 4096
    assert entropy == 0.0
    assert hashes["sha256"] == "ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7"


def test_random_data_is_near_maximum_entropy():
    assert entropy_of(os.urandom(65536)) > 7.9
