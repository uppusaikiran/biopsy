from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from biopsy.report import Finding, Severity


@dataclass
class Analysis:
    details: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def flag(self, severity: Severity, title: str, detail: str = "") -> None:
        self.findings.append(Finding(severity, title, detail))


def missing_extra(extra: str, what: str) -> Analysis:
    result = Analysis()
    result.flag(
        Severity.INFO, f"{what} analysis skipped", f"install with: pip install 'biopsy[{extra}]'"
    )
    return result
