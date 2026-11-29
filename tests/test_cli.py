import json

from biopsy.cli import main


def test_human_output(evil_pdf, capsys):
    assert main([str(evil_pdf)]) == 0
    out = capsys.readouterr().out
    assert "verdict:" in out and "!! JavaScript runs automatically on open" in out


def test_json_output(clean_pdf, capsys):
    assert main([str(clean_pdf), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["kind"] == "pdf" and "sha256" in data["hashes"]


def test_fail_on_gates_ci(evil_pdf, clean_pdf):
    assert main([str(evil_pdf), "--fail-on", "suspicious"]) == 1
    assert main([str(clean_pdf), "--fail-on", "suspicious"]) == 0


def test_directory_is_walked(evil_pdf, clean_pdf, capsys):
    assert main([str(evil_pdf.parent), "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) >= 2


def test_missing_file(capsys):
    assert main(["/nonexistent/file"]) == 2
