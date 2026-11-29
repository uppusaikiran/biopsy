"""RTF triage: embedded OLE objects and the Equation Editor exploit pattern."""

from __future__ import annotations

from pathlib import Path

from biopsy.analyzers.base import Analysis
from biopsy.report import Severity

# Equation Editor CLSID 0002CE02-..., abused by CVE-2017-11882 and CVE-2018-0802.
_EQUATION = (b"0002ce02", b"equation.3")


def analyze(path: Path) -> Analysis:
    data = path.read_bytes().lower()
    result = Analysis()
    result.details = {
        "objects": data.count(b"\\object"),
        "objdata": data.count(b"\\objdata"),
        "objupdate": data.count(b"\\objupdate"),
    }
    if any(marker in data for marker in _EQUATION):
        result.flag(
            Severity.HIGH,
            "Equation Editor object",
            "pattern used by CVE-2017-11882 / CVE-2018-0802 exploits",
        )
    if result.details["objdata"]:
        result.flag(Severity.MEDIUM, "Embedded OLE object data")
    if result.details["objupdate"]:
        result.flag(Severity.MEDIUM, "Object auto-updates on open (\\objupdate)")
    return result
