"""biopsy CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from biopsy import __version__
from biopsy.engine import examine
from biopsy.report import Report, Severity
from biopsy.yara_scan import YaraUnavailable

_MARK = {Severity.HIGH: "!!", Severity.MEDIUM: "! ", Severity.LOW: "~ ", Severity.INFO: "  "}
_LEVEL = {"suspicious": 20, "malicious": 60}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="biopsy", description="Fast static triage for suspicious files."
    )
    p.add_argument("files", nargs="+", type=Path, help="files to examine (directories are walked)")
    p.add_argument("-r", "--rules", help="directory of YARA rules to scan with")
    p.add_argument("--json", action="store_true", help="print JSON (one object, or a list)")
    p.add_argument(
        "--fail-on", choices=sorted(_LEVEL), help="exit 1 if any file reaches this verdict"
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _expand(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        out.extend(sorted(f for f in p.rglob("*") if f.is_file()) if p.is_dir() else [p])
    return out


def render(report: Report) -> str:
    lines = [
        f"{report.path}",
        f"  {report.description} · {report.size:,} bytes · entropy {report.entropy}",
        f"  sha256 {report.hashes['sha256']}",
        f"  verdict: {report.verdict} (score {report.score}/100)",
    ]
    lines += [
        f"  {_MARK[f.severity]} {f.title}" + (f": {f.detail}" if f.detail else "")
        for f in report.findings
    ]
    lines += [f"  !  YARA {m['rule']}" for m in report.yara]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    files = _expand(args.files)
    missing = [f for f in files if not f.exists()]
    if missing:
        print(f"biopsy: not found: {', '.join(map(str, missing))}", file=sys.stderr)
        return 2

    try:
        reports = [examine(f, args.rules) for f in files]
    except YaraUnavailable as exc:
        print(f"biopsy: {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload = [r.to_dict() for r in reports]
        print(json.dumps(payload[0] if len(payload) == 1 else payload, indent=2, default=str))
    else:
        print("\n\n".join(render(r) for r in reports))

    if args.fail_on and any(r.score >= _LEVEL[args.fail_on] for r in reports):
        return 1
    return 0
