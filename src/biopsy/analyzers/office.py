"""Office triage: VBA macros (via oletools) and remote-template injection (OOXML)."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from biopsy.analyzers.base import Analysis, missing_extra
from biopsy.report import Severity

_EXTERNAL = re.compile(
    rb'Target="([^"]+)"[^>]*TargetMode="External"|'
    rb'TargetMode="External"[^>]*Target="([^"]+)"'
)


def analyze(path: Path) -> Analysis:
    result = Analysis()
    if zipfile.is_zipfile(path):
        _remote_templates(path, result)
    macros = _macros(path)
    result.details.update(macros.details)
    result.findings.extend(macros.findings)
    return result


def _remote_templates(path: Path, result: Analysis) -> None:
    """Template injection: the document pulls a remote .dotm when opened."""
    targets: list[str] = []
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if name.endswith(".rels"):
                for m in _EXTERNAL.finditer(zf.read(name)):
                    target = (m.group(1) or m.group(2)).decode("utf-8", "replace")
                    if target.lower().startswith(("http://", "https://", "\\\\", "file:")):
                        targets.append(target)
    result.details["external_targets"] = sorted(set(targets))[:25]
    if any(t.lower().split("?")[0].endswith((".dotm", ".dot", ".docm")) for t in targets):
        result.flag(
            Severity.HIGH,
            "Remote template injection",
            "document loads a macro-enabled template from an external location",
        )
    elif targets:
        result.flag(Severity.LOW, "References external resources", f"{len(targets)} external links")


def _macros(path: Path) -> Analysis:
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return missing_extra("office", "Macro")

    result = Analysis()
    parser = VBA_Parser(str(path))
    try:
        if not parser.detect_vba_macros():
            result.details["macros"] = False
            return result
        indicators = parser.analyze_macros() or []
        by_type: dict[str, list[str]] = {}
        for kind, keyword, _description in indicators:
            by_type.setdefault(kind, []).append(keyword)
        modules = [vba_filename for _f, _s, vba_filename, _c in parser.extract_macros()]
        result.details["macros"] = True
        result.details["macro_modules"] = sorted(set(modules))
        result.details["indicators"] = {k: sorted(set(v)) for k, v in by_type.items()}
    finally:
        parser.close()

    found = result.details["indicators"]
    result.flag(Severity.MEDIUM, "Contains VBA macros", ", ".join(result.details["macro_modules"]))
    if "AutoExec" in found:
        result.flag(Severity.HIGH, "Macro runs automatically", ", ".join(found["AutoExec"]))
    if "Suspicious" in found:
        result.flag(
            Severity.HIGH, "Suspicious macro behaviour", ", ".join(found["Suspicious"][:10])
        )
    if "IOC" in found:
        result.flag(
            Severity.MEDIUM,
            "Network or file indicators in macro code",
            ", ".join(found["IOC"][:10]),
        )
    return result
