"""Type-specific dissectors. Each takes a path and returns an Analysis."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from biopsy.analyzers import archive, office, pdf, pe, rtf
from biopsy.analyzers.base import Analysis
from biopsy.detect import Kind

Analyzer = Callable[[Path], Analysis]

REGISTRY: dict[Kind, Analyzer] = {
    Kind.PDF: pdf.analyze,
    Kind.OLE: office.analyze,
    Kind.OOXML: office.analyze,
    Kind.RTF: rtf.analyze,
    Kind.PE: pe.analyze,
    Kind.ZIP: archive.analyze,
    Kind.TAR: archive.analyze,
}

__all__ = ["REGISTRY", "Analysis", "Analyzer"]
