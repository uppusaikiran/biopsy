"""Windows PE triage: packing, injection APIs, odd sections, timestamps (via pefile)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from biopsy.analyzers.base import Analysis, missing_extra
from biopsy.analyzers.pe_capabilities import STANDARD_SECTIONS, anti_debug, anti_vm
from biopsy.fingerprint import entropy_of
from biopsy.report import Severity

PACKER_SECTIONS = {"upx0", "upx1", ".aspack", ".adata", ".petite", ".mpress1", ".themida", ".vmp0"}
INJECTION = {
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "QueueUserAPC",
    "SetThreadContext",
}
SUSPICIOUS = INJECTION | {
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "CryptEncrypt",
    "InternetOpenUrlA",
    "InternetOpenUrlW",
}
_WRITE, _EXEC = 0x80000000, 0x20000000


def analyze(path: Path) -> Analysis:
    try:
        import pefile
    except ImportError:
        return missing_extra("pe", "PE")

    result = Analysis()
    try:
        pe = pefile.PE(str(path), fast_load=False)
    except pefile.PEFormatError as exc:
        result.flag(Severity.LOW, "Malformed PE header", str(exc))
        return result
    try:
        result.details = _details(pefile, pe, path)
    finally:
        pe.close()
    _flag_structure(result)
    _flag_behaviour(result)
    return result


def _details(pefile: Any, pe: Any, path: Path) -> dict[str, Any]:
    sections = [
        {
            "name": s.Name.rstrip(b"\x00").decode("latin-1"),
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "entropy": entropy_of(s.get_data()),
            "writable_and_executable": bool(
                s.Characteristics & _WRITE and s.Characteristics & _EXEC
            ),
        }
        for s in pe.sections
    ]
    imports = {
        entry.dll.decode("latin-1").lower(): [
            i.name.decode("latin-1") for i in entry.imports if i.name
        ]
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    }
    all_imports = {name for names in imports.values() for name in names}
    exports = [
        (e.name or b"").decode("latin-1") or f"ordinal_{e.ordinal}"
        for e in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])
    ]
    stamp = pe.FILE_HEADER.TimeDateStamp
    compiled = datetime.fromtimestamp(stamp, UTC) if stamp else None
    overlay = pe.get_overlay_data_start_offset()
    opt = pe.OPTIONAL_HEADER
    directories = opt.DATA_DIRECTORY
    return {
        "machine": pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "subsystem": pefile.SUBSYSTEM_TYPE.get(opt.Subsystem, opt.Subsystem),
        "exe": pe.is_exe(),
        "dll": pe.is_dll(),
        "driver": pe.is_driver(),
        "entry_point": hex(opt.AddressOfEntryPoint),
        "compiled": compiled.isoformat() if compiled else None,
        "linker_version": f"{opt.MajorLinkerVersion}.{opt.MinorLinkerVersion}",
        "image_version": f"{opt.MajorImageVersion}.{opt.MinorImageVersion}",
        "checksum": {"declared": opt.CheckSum, "actual": pe.generate_checksum()},
        "sections": sections,
        "nonstandard_sections": sorted(
            s["name"] for s in sections if s["name"].lower() not in STANDARD_SECTIONS
        ),
        "import_count": len(all_imports),
        "imported_dlls": sorted(imports),
        "imports": sorted(all_imports),
        "bound_imports": len(getattr(pe, "DIRECTORY_ENTRY_BOUND_IMPORT", [])),
        "export_count": len(exports),
        "exports": exports[:50],
        "export_size": directories[0].Size,
        "debug_size": directories[6].Size,
        "suspicious_imports": sorted(all_imports & SUSPICIOUS),
        "anti_debug": anti_debug(all_imports),
        "anti_vm": anti_vm(path.read_bytes()),
        "signed": directories[4].VirtualAddress != 0,
        "overlay_bytes": path.stat().st_size - overlay if overlay else 0,
    }


def _flag_structure(result: Analysis) -> None:
    """Packing, odd sections, checksum and timestamp."""
    d = result.details
    sections = d["sections"]
    names = {s["name"].lower() for s in sections}
    if d["driver"]:
        result.flag(Severity.INFO, "Kernel-mode driver")
    declared, actual = d["checksum"]["declared"], d["checksum"]["actual"]
    if declared and declared != actual:
        result.flag(
            Severity.LOW, "PE checksum does not match", f"declared {declared}, actual {actual}"
        )
    if names & PACKER_SECTIONS:
        result.flag(
            Severity.MEDIUM, "Known packer sections", ", ".join(sorted(names & PACKER_SECTIONS))
        )
    dense = [s["name"] for s in sections if s["entropy"] > 7.2 and s["raw_size"] > 1024]
    if dense:
        result.flag(
            Severity.MEDIUM, "High-entropy sections (packed or encrypted)", ", ".join(dense)
        )
        if d["import_count"] < 10:
            result.flag(
                Severity.MEDIUM,
                "Very few imports with packed sections",
                "imports are probably resolved at runtime",
            )
    if wx := [s["name"] for s in sections if s["writable_and_executable"]]:
        result.flag(Severity.MEDIUM, "Writable and executable sections", ", ".join(wx))
    compiled = datetime.fromisoformat(d["compiled"]) if d["compiled"] else None
    if compiled and (compiled.year < 2000 or compiled > datetime.now(UTC)):
        result.flag(Severity.LOW, "Implausible compile timestamp", compiled.isoformat())


def _flag_behaviour(result: Analysis) -> None:
    """What the imports and embedded bytes say the program will try to do."""
    d = result.details
    injection = set(d["imports"]) & INJECTION
    if len(injection) >= 3:
        result.flag(Severity.HIGH, "Process-injection API set", ", ".join(sorted(injection)))
    elif d["suspicious_imports"]:
        result.flag(Severity.LOW, "Suspicious imports", ", ".join(d["suspicious_imports"]))
    if len(d["anti_debug"]) >= 2:
        result.flag(Severity.MEDIUM, "Anti-debugging imports", ", ".join(d["anti_debug"][:8]))
    strong_vm = [v["technique"] for v in d["anti_vm"] if v["strong"]]
    weak_vm = [v["technique"] for v in d["anti_vm"] if not v["strong"]]
    if strong_vm:
        result.flag(Severity.MEDIUM, "Anti-VM techniques", ", ".join(strong_vm))
    elif weak_vm:
        result.flag(Severity.LOW, "Possible anti-VM byte patterns", ", ".join(weak_vm))
