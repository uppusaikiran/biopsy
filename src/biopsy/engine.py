"""Tie it together: detect → fingerprint → dissect → (YARA) → report."""

from __future__ import annotations

from pathlib import Path

from biopsy.analyzers import REGISTRY
from biopsy.detect import detect
from biopsy.fingerprint import fingerprint
from biopsy.report import Finding, Report, Severity


def examine(path: str | Path, rules_dir: str | None = None) -> Report:
    path = Path(path)
    detection = detect(path)
    hashes, entropy, size = fingerprint(path)
    report = Report(
        path=str(path),
        size=size,
        kind=detection.kind.value,
        description=detection.description,
        hashes=hashes,
        entropy=entropy,
    )

    if analyzer := REGISTRY.get(detection.kind):
        try:
            analysis = analyzer(path)
        except Exception as exc:  # noqa: BLE001  a broken sample must never crash a triage run
            report.findings.append(
                Finding(
                    Severity.LOW,
                    "Analyzer failed on malformed input",
                    f"{type(exc).__name__}: {exc}",
                )
            )
        else:
            report.details = analysis.details
            report.findings.extend(analysis.findings)

    if entropy > 7.5 and size > 4096 and detection.kind.value in {"unknown", "pe", "elf"}:
        report.findings.append(
            Finding(
                Severity.LOW,
                "Whole-file entropy is very high",
                f"{entropy} bits/byte: compressed or encrypted",
            )
        )

    if rules_dir:
        from biopsy.yara_scan import scan

        report.yara = scan(path, rules_dir)

    report.findings.sort(key=lambda f: f.severity, reverse=True)
    return report
