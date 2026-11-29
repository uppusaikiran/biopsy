"""Evasion capabilities carried over from biopsy v1: anti-debugging imports and anti-VM byte
signatures, plus the list of section names compilers normally emit."""

from __future__ import annotations

ANTI_DEBUG_PREFIXES = (
    "CheckRemoteDebuggerPresent",
    "IsDebuggerPresent",
    "OutputDebugString",
    "FindWindow",
    "GetWindowThreadProcessId",
    "Process32First",
    "Process32Next",
    "TerminateProcess",
    "UnhandledExceptionFilter",
    "SetUnhandledExceptionFilter",
    "ZwQueryInformation",
    "NtQueryInformationProcess",
    "NtSetInformationThread",
    "GetTickCount",
    "QueryPerformanceCounter",
)

# technique → (byte signature, strong?). Short signatures are kept from v1 but reported as weak,
# because 4-byte patterns appear by chance in large binaries.
ANTI_VM_SIGNATURES: dict[str, tuple[bytes, bool]] = {
    "Red Pill (SIDT)": (b"\x0f\x01\x0d\x00\x00\x00\x00\xc3", True),
    "VirtualPC trick": (b"\x0f\x3f\x07\x0b", False),
    "VirtualPC VMCheck": (b"\x0f\x3f\x07\x0b\xc7\x45\xfc\xff\xff\xff\xff", True),
    "VMware backdoor port (VMXh)": (b"VMXh", False),
    "VMCheck.dll": (b"\x45\xc7\x00\x01", False),
    "Xen (XenVMM)": (b"XenVMM", True),
    "Bochs/QEMU CPUID": (b"\x44\x4d\x41\x63", False),
    "Torpig VMM trick": (
        b"\xe8\xed\xff\xff\xff\x25\x00\x00\x00\xff\x33\xc9\x3d\x00\x00\x00\x80\x0f\x95\xc1\x8b"
        b"\xc1\xc3",
        True,
    ),
    "Torpig (UPX) VMM trick": (
        b"\x51\x51\x0f\x01\x27\x00\xc1\xfb\xb5\xd5\x35\x02\xe2\xc3\xd1\x66\x25\x32\xbd\x83\x7f"
        b"\xb7\x4e\x3d\x06\x80\x0f\x95\xc1\x8b\xc1\xc3",
        True,
    ),
    "VirtualBox guest strings": (b"VBoxGuest", True),
    "VMware tools strings": (b"vmtoolsd", True),
}

STANDARD_SECTIONS = frozenset(
    {
        ".text",
        ".bss",
        ".rdata",
        ".data",
        ".rsrc",
        ".edata",
        ".idata",
        ".pdata",
        ".debug",
        ".reloc",
        ".stab",
        ".stabstr",
        ".tls",
        ".crt",
        ".gnu_deb",
        ".eh_fram",
        ".exptbl",
        ".rodata",
        ".didat",
        ".gfids",
        ".00cfg",
        ".xdata",
        "init",
        "page",
        "code",
        "data",
    }
)


def anti_debug(imports: set[str]) -> list[str]:
    return sorted(name for name in imports if name.startswith(ANTI_DEBUG_PREFIXES))


def anti_vm(data: bytes) -> list[dict[str, object]]:
    found = []
    for technique, (signature, strong) in ANTI_VM_SIGNATURES.items():
        offset = data.find(signature)
        if offset >= 0:
            found.append({"technique": technique, "offset": hex(offset), "strong": strong})
    return found
