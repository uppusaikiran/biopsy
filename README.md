<img src="assets/logo.svg" width="96" height="96" alt="biopsy logo: a file under a magnifier">

# biopsy

**Fast static triage for suspicious files.** Point it at a file (or a folder) and get, in one
pass: what the file *really* is, its fingerprints, the risky parts of its structure, optional
YARA hits, and a verdict, as readable text or JSON.

```console
$ biopsy invoice.pdf
invoice.pdf
  PDF document · 1,284 bytes · entropy 5.412
  sha256 9f2c…
  verdict: suspicious (score 55/100)
  !! JavaScript runs automatically on open: /JavaScript combined with /OpenAction or /AA
  !  Hex-obfuscated name objects: 1 names use #xx escapes to hide keywords
```

Biopsy never executes or extracts a sample. It reads bytes and reports.

## What it looks for

| File type | Detected from bytes | Signals |
|---|---|---|
| **PDF** | `%PDF-` | Auto-run JavaScript (`/JS` + `/OpenAction`/`/AA`), `/Launch`, embedded files, XFA / rich media, **hex-obfuscated names** (`/J#61vaScript`), data after `%%EOF`, URIs |
| **Office (OOXML)** | ZIP + `[Content_Types].xml` | **Remote template injection** (external `.dotm`), external links, VBA macros |
| **Office (legacy OLE)** | `D0 CF 11 E0` | VBA macros: auto-exec triggers, suspicious keywords, IOCs ([oletools](https://github.com/decalage2/oletools)) |
| **RTF** | `{\rt` | Equation Editor objects (CVE-2017-11882 / CVE-2018-0802 pattern), embedded OLE data, `\objupdate` |
| **Windows PE** | `MZ` + `PE\0\0` | Packer sections, high-entropy sections, **process-injection API set**, **anti-debugging imports**, **anti-VM byte signatures** (Red Pill, VirtualPC, VMware, Xen, Bochs/QEMU, Torpig), W+X and non-standard sections, checksum mismatch, exports, linker / image version, driver vs exe vs DLL, odd timestamps, overlay, signature ([pefile](https://github.com/erocarrera/pefile)) |
| **ZIP / tar** | magic bytes | Executable payloads, **double extensions** (`invoice.pdf.exe`), path traversal, password-protected payloads, decompression bombs |
| **Everything** | | MD5 / SHA-1 / SHA-256, Shannon entropy, optional YARA |

Also recognised (fingerprint + entropy only): ELF, Mach-O, 7z, RAR, gzip, LNK, scripts, HTML.

## Install

```bash
pip install "biopsy[all] @ git+https://github.com/uppusaikiran/biopsy"
```

The core needs only the standard library. Extras add depth: `office` (oletools), `pe` (pefile),
`yara` (yara-python). Without an extra, that analysis is skipped and the report says so.

## Use

```bash
biopsy sample.docm                     # human-readable report
biopsy ./quarantine/                   # walk a folder
biopsy sample.exe --json               # machine-readable
biopsy sample.exe --rules ./my-rules   # add YARA (rules that fail to compile are skipped)
biopsy ./uploads --fail-on suspicious  # exit 1 if anything reaches the verdict (for CI / pipelines)
```

As a library:

```python
from biopsy import examine

report = examine("sample.pdf")
print(report.verdict, report.score)
for finding in report.findings:  # most severe first
    print(finding.severity, finding.title)
```

## How it works

```
file ─► detect (magic bytes) ─► fingerprint (hashes + entropy, one streaming pass)
                              └► analyzer for that type ─► findings (info / low / medium / high)
                                                         └► optional YARA ─► score 0–100 ─► verdict
```

```
src/biopsy/
├── detect.py        file type from bytes, never from the extension
├── fingerprint.py   hashes + entropy
├── analyzers/       pdf · office · rtf · pe · archive  (one module per type, one registry)
├── yara_scan.py     optional rules, compiled once per run
├── engine.py        detect → fingerprint → analyze → score
├── report.py        Report / Finding / Severity
└── cli.py           the `biopsy` command
```

A broken or hostile sample never crashes a run: analyzer errors become a finding.

**Scoring:** high = 40, medium = 15, low = 5, each YARA hit = 15, capped at 100.
60+ is *malicious*, 20+ is *suspicious*. It's a triage signal, not a detection engine.

## Develop

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

Tests build synthetic samples on the fly (a crafted PDF, OOXML, RTF, archives and a minimal PE).
No real malware is stored in this repository.

## History

Version 1 (2017–2018) was `generic-parser`, a Python 2 tool. Version 2 is a ground-up rewrite
for Python 3.11+ with new detections (template injection, obfuscated PDF names, Equation
Editor RTFs, injection APIs, archive tricks) and no bundled third-party rules.

## License

MIT
