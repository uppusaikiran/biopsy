"""Optional YARA scanning against a directory of rules you choose."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any


class YaraUnavailable(RuntimeError):
    pass


@lru_cache(maxsize=4)
def compile_rules(rules_dir: str) -> tuple[Any, tuple[str, ...]]:
    """Compile every .yar/.yara file; skip (and report) any that fail to compile."""
    try:
        import yara
    except ImportError as exc:
        raise YaraUnavailable("install with: pip install 'biopsy[yara]'") from exc

    good: dict[str, str] = {}
    broken: list[str] = []
    for file in sorted(Path(rules_dir).rglob("*")):
        if file.suffix.lower() not in {".yar", ".yara"}:
            continue
        try:
            yara.compile(filepath=str(file))
        except yara.Error:
            broken.append(str(file))
            continue
        good[file.stem] = str(file)
    if not good:
        raise YaraUnavailable(f"no compilable YARA rules found in {rules_dir}")
    return yara.compile(filepaths=good), tuple(broken)


def scan(path: Path, rules_dir: str) -> list[dict[str, Any]]:
    rules, _broken = compile_rules(rules_dir)
    return [
        {"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags), "meta": dict(m.meta)}
        for m in rules.match(str(path), timeout=60)
    ]
