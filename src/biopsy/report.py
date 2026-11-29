"""Report model: what Biopsy found, and how worried to be about it."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    severity: Severity
    title: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"severity": str(self.severity), "title": self.title, "detail": self.detail}


@dataclass
class Report:
    path: str
    size: int
    kind: str
    description: str
    hashes: dict[str, str]
    entropy: float
    details: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    yara: list[dict[str, Any]] = field(default_factory=list)

    @property
    def score(self) -> int:
        """0-100. HIGH findings dominate; YARA hits count as MEDIUM."""
        weights = {Severity.INFO: 0, Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 40}
        total = sum(weights[f.severity] for f in self.findings) + 15 * len(self.yara)
        return min(total, 100)

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "malicious"
        if self.score >= 20:
            return "suspicious"
        return "no strong signals"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        data["score"] = self.score
        data["verdict"] = self.verdict
        return data
