from biopsy import Severity, examine


def titles(report):
    return {f.title for f in report.findings}


def test_clean_pdf_has_no_strong_signals(clean_pdf):
    report = examine(clean_pdf)
    assert report.kind == "pdf"
    assert report.verdict == "no strong signals"


def test_auto_running_obfuscated_javascript_pdf(evil_pdf):
    report = examine(evil_pdf)
    assert "JavaScript runs automatically on open" in titles(report)
    assert "Hex-obfuscated name objects" in titles(report)
    assert report.details["uris"] == ["http://example.invalid/payload"]
    assert report.findings[0].severity is Severity.HIGH  # sorted most severe first
    assert report.verdict in {"suspicious", "malicious"}


def test_data_after_eof_is_flagged(make):
    pdf = make("tail.pdf", b"%PDF-1.4\ntrailer\n%%EOF\n" + b"X" * 500)
    assert "Data after the final %%EOF" in titles(examine(pdf))


def test_remote_template_injection(docx_template_injection):
    report = examine(docx_template_injection)
    assert "Remote template injection" in titles(report)
    assert report.details["external_targets"] == ["http://example.invalid/t.dotm"]


def test_rtf_equation_editor(make):
    rtf = make(
        "cv.rtf", b"{\\rtf1{\\object\\objupdate{\\*\\objclass Equation.3}{\\*\\objdata 0102}}}"
    )
    found = titles(examine(rtf))
    assert {"Equation Editor object", "Object auto-updates on open (\\objupdate)"} <= found


def test_archive_payloads_and_traversal(risky_zip):
    report = examine(risky_zip)
    assert {"Double extension disguises a payload", "Path traversal entries"} <= titles(report)


def test_pe_sections_and_flags(minimal_pe):
    report = examine(minimal_pe)
    assert report.details["machine"] == "IMAGE_FILE_MACHINE_I386"
    assert report.details["sections"][0]["name"] == ".text"
    assert "Writable and executable sections" in titles(report)


def test_truncated_pe_is_flagged_not_crashed(make):
    header = bytearray(64)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = (0x1000).to_bytes(4, "little")  # PE header offset past end of file
    report = examine(make("truncated.exe", bytes(header)))
    assert report.kind == "pe"
    assert "Malformed PE header" in titles(report)


def test_mz_without_pe_header_is_not_a_pe(make):
    assert examine(make("notpe.bin", b"MZ" + bytes(62))).kind == "unknown"


def test_yara_matches_and_skips_broken_rules(make, yara_rules):
    report = examine(make("sample.bin", b"xx BIOPSY-TEST xx"), str(yara_rules))
    assert [m["rule"] for m in report.yara] == ["biopsy_marker"]
