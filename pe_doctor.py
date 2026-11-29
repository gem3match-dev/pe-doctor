#!/usr/bin/env python3
"""
pe_doctor.py — PE/DLL analysis and restoration

Purpose: diagnose why a DLL/EXE fails to load, and give an executable recovery path.

Design principles:
1. Diagnose first, then act. Swapping bytes before knowing the damage type is gambling.
2. Every conclusion lands on a concrete field and file offset. Checkable, not asserted.
3. Recovery actions are explicit commands. Nothing is modified automatically; the original is always kept.

Usage:
    python pe_doctor.py diagnose  target.dll
    python pe_doctor.py compare   broken.dll  good.dll
    python pe_doctor.py unpack    packed.dll  -o out/     # attempt common packers
    python pe_doctor.py fixheader broken.dll  -o fixed.dll
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import struct
import sys
from dataclasses import dataclass, field, asdict
from typing import Optional

# Windows consoles in non-UTF-8 code pages mangle the hand-written report.
# Force stdout/stderr to UTF-8, replacing bad bytes instead of raising.
if sys.platform == "win32":
    for _stream_name in ("stdout", "stderr"):
        _s = getattr(sys, _stream_name, None)
        if _s is not None and hasattr(_s, "reconfigure"):
            try:
                _s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


# ----------------------------------------------------------------------------
# PE structure constants
# ----------------------------------------------------------------------------

DOS_MAGIC = b"MZ"
PE_MAGIC = b"PE\0\0"

# Data directory indices
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_EXCEPTION = 3
DIR_SECURITY = 4
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_TLS = 9
DIR_IAT = 12
DIR_DELAY_IMPORT = 13

DIR_NAMES = {
    0: "Export", 1: "Import", 2: "Resource", 3: "Exception",
    4: "Security", 5: "BaseReloc", 6: "Debug", 7: "Architecture",
    8: "GlobalPtr", 9: "TLS", 10: "LoadConfig", 11: "BoundImport",
    12: "IAT", 13: "DelayImport", 14: "CLR", 15: "Reserved",
}

# Packer signatures (section names / leading bytes at the entry point)
PACKER_SIGNS = {
    "UPX": {"sections": [b"UPX0", b"UPX1", b"UPX2"], "ep_bytes": [b"\x60\xbe"]},
    "Themida": {"sections": [b".themida", b".winlice"], "ep_bytes": []},
    "VMProtect": {"sections": [b".vmp0", b".vmp1", b".vmp2"], "ep_bytes": []},
    "ASPack": {"sections": [b".aspack", b".adata"], "ep_bytes": [b"\x60\xe8"]},
    "PECompact": {"sections": [b"pec1", b"pec2"], "ep_bytes": []},
    "MPRESS": {"sections": [b".MPRESS1", b".MPRESS2"], "ep_bytes": []},
    "Enigma": {"sections": [b".enigma1", b".enigma2"], "ep_bytes": []},
    "Obsidium": {"sections": [b".obsidium"], "ep_bytes": []},
    "PEtite": {"sections": [b".petite"], "ep_bytes": []},
    "FSG": {"sections": [b".fsg"], "ep_bytes": []},
    "MEW": {"sections": [b"MEW"], "ep_bytes": []},
}

# Section permission flags
SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_CNT_UNINITIALIZED_DATA = 0x00000080
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000


def entropy(data: bytes) -> float:
    """Shannon entropy, 0-8. Above 7.2 usually means encryption or heavy compression."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    import math
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def fmt_flags(characteristics: int) -> str:
    """Render section characteristics as readable flags."""
    parts = []
    if characteristics & SCN_MEM_READ:
        parts.append("R")
    if characteristics & SCN_MEM_WRITE:
        parts.append("W")
    if characteristics & SCN_MEM_EXECUTE:
        parts.append("X")
    kind = []
    if characteristics & SCN_CNT_CODE:
        kind.append("code")
    if characteristics & SCN_CNT_INITIALIZED_DATA:
        kind.append("data")
    if characteristics & SCN_CNT_UNINITIALIZED_DATA:
        kind.append("bss")
    return ("/".join(parts) or "-") + ((" " + "+".join(kind)) if kind else "")


# ----------------------------------------------------------------------------
# Data structures
# ----------------------------------------------------------------------------

# Legitimate sections that are naturally near-single-byte. Do not treat as wiped.
# fothk / .fothk is an MSVC forwarder-thunk section: repeated jump stubs by design.
BENIGN_LOW_ENTROPY_SECTIONS = {
    "fothk", ".fothk", ".didat", ".tls", ".gfids", ".00cfg",
}

# capstone disassembly sampling parameters
DISASM_SAMPLE = 4096        # how many bytes per section to disassemble
DISASM_VALID_MIN = 0.72     # minimum valid-instruction coverage; below this it is "not plaintext code"


def disasm_valid_ratio(body: bytes, bits: int = 64) -> Optional[float]:
    """
    Disassemble a byte range with capstone; return the fraction that decodes as valid instructions.

    This is the most reliable test for in-place encryption:
      - entropy cannot detect XOR at all (XOR is a bijection; entropy is unchanged)
      - but an XORed x86 instruction stream almost certainly contains many invalid encodings
      - plaintext compiler output usually exceeds 0.9

    Returns None when capstone is unavailable.
    """
    try:
        import capstone
    except Exception:
        return None
    try:
        mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        md = capstone.Cs(capstone.CS_ARCH_X86, mode)
        md.detail = False
        sample = body[:DISASM_SAMPLE]
        if len(sample) < 64:
            return None
        decoded = 0
        for insn in md.disasm(sample, 0x1000):
            if insn.size <= 0:
                break
            decoded += insn.size
            if decoded >= len(sample):
                break
        return round(decoded / len(sample), 4)
    except Exception:
        return None


@dataclass
class Section:
    index: int
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int
    characteristics: int
    entropy: float = 0.0
    first_bytes_hex: str = ""
    # Entropy of the first 256 bytes. Detects a sudden entropy shift inside a section.
    head_entropy: float = 0.0
    zero_ratio: float = 0.0
    # capstone valid-instruction coverage (code sections only)
    disasm_ratio: Optional[float] = None

    @property
    def perms(self) -> str:
        return fmt_flags(self.characteristics)

    @property
    def is_rwx(self) -> bool:
        return bool(self.characteristics & SCN_MEM_EXECUTE
                    and self.characteristics & SCN_MEM_WRITE)

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & SCN_CNT_CODE)

    @property
    def looks_packed(self) -> bool:
        """High overall entropy: a packer, or the whole section is strongly encrypted."""
        return self.entropy >= 7.2 and self.raw_size > 512

    @property
    def looks_encrypted_head(self) -> bool:
        """Abnormally high entropy at the start of the section."""
        return self.head_entropy >= 7.4 and self.raw_size > 256

    @property
    def looks_not_code(self) -> bool:
        """
        Executable section with abnormally low disassembly coverage: not plaintext x86.
        The only reliable signal for XOR and weak obfuscation, which entropy cannot see.
        """
        if not self.is_code or self.raw_size < 512 or self.disasm_ratio is None:
            return False
        return self.disasm_ratio < DISASM_VALID_MIN

    @property
    def looks_wiped(self) -> bool:
        """
        Almost entirely one byte, in a section that should carry content.

        Guards against the common false positive: small EXEs legitimately have
        .data and .reloc sections that are nearly all zero. A 49 KB calc.exe has
        .data at entropy 0.06 with 4096 raw bytes, which is normal, not damage.
        Real wiping is judged by three things together: the section is big
        enough that zeros are meaningful, it is not a section type that is
        naturally sparse, and it is not a data/reloc section of a small file.
        """
        if self.raw_size <= 1024:
            return False
        name = self.name.lower()
        if name in BENIGN_LOW_ENTROPY_SECTIONS:
            return False
        # .data and .reloc are routinely sparse in small binaries.
        # Only treat them as wiped when the section is large enough that a
        # full zero-fill is implausible: >64 KB raw.
        if name in (".data", ".reloc", ".idata", ".edata") and self.raw_size <= 65536:
            return False
        return self.zero_ratio >= 0.97


@dataclass
class Finding:
    """One diagnostic conclusion. severity decides whether it blocks loading."""
    code: str
    severity: str          # fatal | warn | info
    message: str
    evidence: str = ""
    action: str = ""


@dataclass
class Report:
    path: str
    size: int
    sha256: str
    is_pe: bool = False
    is_dll: bool = False
    machine: str = ""
    magic: str = ""
    entry_point: int = 0
    image_base: int = 0
    subsystem: str = ""
    dll_characteristics: int = 0
    timestamp: int = 0
    sections: list = field(default_factory=list)
    directories: dict = field(default_factory=dict)
    imports: list = field(default_factory=list)
    exports: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    packer_guess: list = field(default_factory=list)
    overall_entropy: float = 0.0


# ----------------------------------------------------------------------------
# Parsing
# ----------------------------------------------------------------------------

MACHINES = {
    0x014c: "i386", 0x8664: "x64", 0x01c0: "ARM", 0xaa64: "ARM64",
    0x0200: "IA64", 0x01c4: "ARMv7",
}
SUBSYSTEMS = {
    1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI",
    7: "POSIX_CUI", 9: "WINDOWS_CE", 10: "EFI_APPLICATION",
}


def parse_pe(path: str) -> Report:
    with open(path, "rb") as f:
        data = f.read()

    rep = Report(
        path=os.path.abspath(path),
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        overall_entropy=round(entropy(data), 3),
    )

    if len(data) < 0x40 or data[:2] != DOS_MAGIC:
        rep.findings.append(Finding(
            "not-mz", "fatal", "file does not start with MZ; not a PE file",
            evidence=f"first 2 bytes: {data[:2].hex()}",
            action="confirm you have the complete original; if truncated, obtain it again"))
        return rep

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 4 > len(data) or data[e_lfanew:e_lfanew + 4] != PE_MAGIC:
        rep.findings.append(Finding(
            "no-pe-header", "fatal", "no PE\\0\\0 signature at the offset e_lfanew points to",
            evidence=f"e_lfanew=0x{e_lfanew:X}, bytes there={data[e_lfanew:e_lfanew+8].hex()}",
            action="PE header damaged or packed; compare against the same file from the original installer"))
        return rep

    rep.is_pe = True
    coff = e_lfanew + 4
    if coff + 20 > len(data):
        rep.findings.append(Finding("truncated-coff", "fatal", "COFF header incomplete; file is truncated"))
        return rep

    (machine, nsec, timestamp, _symptr, _nsyms, optsize,
     characteristics) = struct.unpack_from("<HHIIIHH", data, coff)

    rep.machine = MACHINES.get(machine, f"0x{machine:04X}")
    rep.timestamp = timestamp
    rep.is_dll = bool(characteristics & 0x2000)

    opt = coff + 20
    if opt + 2 > len(data):
        rep.findings.append(Finding("truncated-opt", "fatal", "optional header incomplete"))
        return rep

    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        rep.magic = "PE32"
        dd_off, base_off = opt + 96, opt + 28
    elif magic == 0x20B:
        rep.magic = "PE32+"
        dd_off, base_off = opt + 112, opt + 24
    else:
        rep.findings.append(Finding(
            "bad-opt-magic", "fatal", "optional header magic is not 0x10B / 0x20B",
            evidence=f"magic=0x{magic:04X}",
            action="optional header damaged; usually the header is encrypted or truncated"))
        return rep

    try:
        rep.image_base = struct.unpack_from("<Q" if rep.magic == "PE32+" else "<I", data, base_off)[0]
        rep.entry_point = struct.unpack_from("<I", data, opt + 16)[0]
        rep.subsystem = SUBSYSTEMS.get(
            struct.unpack_from("<H", data, opt + 68)[0], "?")
        rep.dll_characteristics = struct.unpack_from("<H", data, opt + 70)[0]
    except struct.error:
        rep.findings.append(Finding("opt-fields", "fatal", "optional header field read out of bounds"))

    # ---- data directories ----
    ndirs = struct.unpack_from("<I", data, dd_off - 4)[0]
    ndirs = min(ndirs, 16)
    for i in range(ndirs):
        off = dd_off + i * 8
        if off + 8 > len(data):
            break
        rva, sz = struct.unpack_from("<II", data, off)
        if rva or sz:
            rep.directories[DIR_NAMES.get(i, str(i))] = {"rva": rva, "size": sz}

    # ---- sections ----
    sec_off = opt + optsize
    for i in range(min(nsec, 96)):
        o = sec_off + i * 40
        if o + 40 > len(data):
            rep.findings.append(Finding(
                "truncated-sections", "fatal",
                "section table truncated",
                evidence=f"need 0x{o+40:X}, file has only 0x{len(data):X}"))
            break
        raw_name = data[o:o + 8]
        name = raw_name.rstrip(b"\0").decode("latin-1", "replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
        chars = struct.unpack_from("<I", data, o + 36)[0]

        sec = Section(i, name, vaddr, vsize, rptr, rsize, chars)

        if rsize and rptr + rsize <= len(data):
            body = data[rptr:rptr + rsize]
            sec.entropy = round(entropy(body), 3)
            sec.first_bytes_hex = body[:16].hex()
            head = body[:256]
            sec.head_entropy = round(entropy(head), 3) if head else 0.0
            # dominant padding byte: 0x00 or 0xCC
            sec.zero_ratio = round(max(body.count(0x00), body.count(0xCC)) / len(body), 4)
            if chars & SCN_CNT_CODE:
                sec.disasm_ratio = disasm_valid_ratio(
                    body, 64 if rep.magic == "PE32+" else 32)
        elif rsize:
            sec.entropy = -1.0
            rep.findings.append(Finding(
                "section-out-of-range", "fatal",
                f"section {name} raw range extends past end of file",
                evidence=f"rptr=0x{rptr:X} rsize=0x{rsize:X} filesize=0x{len(data):X}",
                action="file truncated, or the section table was tampered with"))

        rep.sections.append(sec)

    # ---- is this a DLL ----
    # A file with an export directory but without IMAGE_FILE_DLL set cannot be
    # loaded as a DLL: the loader treats it as an EXE and GetProcAddress fails.
    # This is a common packer defect. Check it before the directory scan so the
    # severity can depend on whether an export directory is present.
    if not rep.is_dll:
        has_export_dir = bool(rep.directories.get("Export"))
        if has_export_dir:
            rep.findings.append(Finding(
                "not-dll-but-exports", "fatal",
                "has an export directory but IMAGE_FILE_DLL is not set: "
                "the loader treats it as an EXE and no DLL can resolve its exports",
                evidence=f"Characteristics=0x{characteristics:04X} "
                         f"(IMAGE_FILE_DLL 0x2000 not set), export directory present",
                action="set IMAGE_FILE_DLL (0x2000) in the COFF Characteristics field; "
                       "packers frequently drop this bit when rebuilding the header"))
        else:
            rep.findings.append(Finding(
                "not-dll", "info",
                "header not marked as DLL (IMAGE_FILE_DLL bit not set)",
                evidence=f"Characteristics=0x{characteristics:04X}",
                action="if this was originally a DLL, the characteristics bit was altered"))

    # ---- critical directory checks ----
    exp = rep.directories.get("Export")
    if rep.is_dll and not exp:
        rep.findings.append(Finding(
            "no-export-dir", "fatal",
            "marked as DLL but has no export directory: no program can find it via GetProcAddress",
            evidence="DataDirectory[0] = 0",
            action="export table erased. Restore it from the original, or rebuild it from a .def"))
    elif exp:
        rep.exports = _parse_exports(data, exp, rep)

    imp = rep.directories.get("Import")
    if not imp:
        rep.findings.append(Finding(
            "no-import-dir", "warn",
            "no import directory",
            evidence="DataDirectory[1] = 0",
            action="could be a resource-only DLL, or a packer relocated the import table"))
    else:
        rep.imports = _parse_imports(data, imp, rep)

    # ---- packer signatures ----
    ep_sec = _section_of_rva(rep, rep.entry_point)
    for name, sig in PACKER_SIGNS.items():
        hit = False
        if any(s in [x.name.encode("latin-1") for x in rep.sections] for s in sig["sections"]):
            hit = True
        if ep_sec and ep_sec.first_bytes_hex:
            raw = bytes.fromhex(ep_sec.first_bytes_hex)
            if any(raw.startswith(p) for p in sig["ep_bytes"] if p):
                hit = True
        if hit:
            rep.packer_guess.append(name)

    # ---- overall judgement ----
    _overall_diagnosis(rep, ep_sec)
    return rep


def _section_of_rva(rep: Report, rva: int) -> Optional[Section]:
    for s in rep.sections:
        if s.virtual_address <= rva < s.virtual_address + max(s.virtual_size, s.raw_size):
            return s
    return None


def _rva_to_offset(rep: Report, rva: int) -> Optional[int]:
    s = _section_of_rva(rep, rva)
    if not s:
        return None
    delta = rva - s.virtual_address
    if delta >= s.raw_size:
        return None
    return s.raw_pointer + delta


def _parse_exports(data: bytes, exp: dict, rep: Report) -> list:
    """Parse the export table. Names only; forwarder details are not resolved."""
    out = []
    off = _rva_to_offset(rep, exp["rva"])
    if off is None or off + 40 > len(data):
        rep.findings.append(Finding(
            "export-unreadable", "fatal",
            "export directory points outside the raw bytes of every section",
            evidence=f"Export RVA=0x{exp['rva']:X}",
            action="suspicious export table location; typical of packing or header tampering"))
        return out
    try:
        (_flags, _ts, _maj, _min, name_rva, base, nfuncs, nnames,
         funcs_rva, names_rva, ords_rva) = struct.unpack_from("<IIHHIIIIIII", data, off)
    except struct.error:
        return out

    names_off = _rva_to_offset(rep, names_rva)
    ords_off = _rva_to_offset(rep, ords_rva)
    if names_off is None or ords_off is None:
        rep.findings.append(Finding(
            "export-names-unreadable", "warn",
            "export name array is not in readable range",
            evidence=f"names RVA=0x{names_rva:X} ords RVA=0x{ords_rva:X}"))
        return out

    limit = min(nnames, 4096)
    for i in range(limit):
        no = names_off + i * 4
        oo = ords_off + i * 2
        if no + 4 > len(data) or oo + 2 > len(data):
            break
        nrva = struct.unpack_from("<I", data, no)[0]
        ordi = struct.unpack_from("<H", data, oo)[0]
        n_off = _rva_to_offset(rep, nrva)
        if n_off is None:
            continue
        end = data.find(b"\0", n_off, min(n_off + 256, len(data)))
        if end < 0:
            continue
        nm = data[n_off:end].decode("latin-1", "replace")
        out.append({"name": nm, "ordinal": base + ordi})
    return out


def _parse_imports(data: bytes, imp: dict, rep: Report) -> list:
    """Parse the import table: DLL names plus function names or ordinals."""
    out = []
    off = _rva_to_offset(rep, imp["rva"])
    if off is None:
        rep.findings.append(Finding(
            "import-unreadable", "warn",
            "import directory points at unreadable data"))
        return out

    for i in range(256):
        o = off + i * 20
        if o + 20 > len(data):
            break
        ilt, _ts, _fwd, name_rva, iat = struct.unpack_from("<IIIII", data, o)
        if name_rva == 0:
            break
        n_off = _rva_to_offset(rep, name_rva)
        if n_off is None:
            continue
        end = data.find(b"\0", n_off, min(n_off + 256, len(data)))
        if end < 0:
            continue
        dll = data[n_off:end].decode("latin-1", "replace")

        funcs = []
        thunk_rva = ilt or iat
        t_off = _rva_to_offset(rep, thunk_rva) if thunk_rva else None
        if t_off:
            width = 8 if rep.magic == "PE32+" else 4
            flag = 1 << (63 if width == 8 else 31)
            for k in range(512):
                to = t_off + k * width
                if to + width > len(data):
                    break
                val = struct.unpack_from("<Q" if width == 8 else "<I", data, to)[0]
                if val == 0:
                    break
                if val & flag:
                    funcs.append(f"#{val & 0xFFFF}")
                else:
                    f_off = _rva_to_offset(rep, val & 0x7FFFFFFF)
                    if f_off is None:
                        continue
                    fe = data.find(b"\0", f_off + 2, min(f_off + 258, len(data)))
                    if fe > 0:
                        funcs.append(data[f_off + 2:fe].decode("latin-1", "replace"))
        out.append({"dll": dll, "functions": funcs[:64], "count": len(funcs)})
    return out


def _capstone_available() -> bool:
    try:
        import capstone  # noqa: F401
        return True
    except Exception:
        return False


def _overall_diagnosis(rep: Report, ep_sec: Optional[Section]) -> None:
    """Turn scattered findings into one executable judgement."""
    packed = [s.name for s in rep.sections if s.looks_packed]
    enc_head = [s.name for s in rep.sections if s.looks_encrypted_head]
    not_code = [s.name for s in rep.sections if s.looks_not_code]
    wiped = [s.name for s in rep.sections if s.looks_wiped]

    if rep.packer_guess:
        rep.findings.append(Finding(
            "packed-known", "fatal",
            f"known protector detected: {', '.join(rep.packer_guess)}",
            evidence=f"section-name / entry-point signature match; high-entropy sections: {packed}",
            action="Unpack before repairing. UPX: upx -d. Themida/VMProtect have no "
                   "general unpack: compare against an unpacked original, or rebuild the IAT "
                   "from a runtime memory dump"))

    if packed and not rep.packer_guess:
        rep.findings.append(Finding(
            "high-entropy-sections", "fatal",
            f"sections with overall entropy >=7.2 (strong encryption or heavy compression): {', '.join(packed)}",
            evidence=", ".join(f"{s.name}={s.entropy}" for s in rep.sections if s.looks_packed),
            action="Contents are not readable code or data. If this should be ordinary code, the whole section is encrypted"))

    # Entropy shift inside a section: overall entropy cannot see XOR, but local features give it away
    if enc_head:
        detail = ", ".join(
            f"{s.name}(overall {s.entropy}/head256 {s.head_entropy})"
            for s in rep.sections if s.looks_encrypted_head)
        rep.findings.append(Finding(
            "encrypted-section-head", "fatal",
            f"sections whose first 256 bytes have entropy >=7.4, i.e. not plaintext: {', '.join(enc_head)}",
            evidence=detail,
            action="Typical of in-place encryption, including weak transforms like XOR: plaintext "
                   "padding becomes random. Comparing the same section against the original "
                   "reveals the encrypted range"))

    if not_code:
        detail = ", ".join(
            f"{s.name}(coverage {int((s.disasm_ratio or 0)*100)}%)"
            for s in rep.sections if s.looks_not_code)
        rep.findings.append(Finding(
            "code-not-disassemblable", "fatal",
            f"executable sections whose bytes do not decode as valid instructions: {', '.join(not_code)}",
            evidence=f"{detail}; threshold {int(DISASM_VALID_MIN*100)}%",
            action="Direct evidence of encryption or obfuscation. Note that XOR does NOT change "
                   "entropy, so entropy checks fail here; only disassembly coverage reveals it. "
                   "Compare against the original section to pin down range and key"))

    if wiped:
        rep.findings.append(Finding(
            "wiped-sections", "fatal",
            f"sections that are >=97% a single byte (wiped): {', '.join(wiped)}",
            evidence=", ".join(f"{s.name}(repeat {s.zero_ratio})"
                              for s in rep.sections if s.looks_wiped),
            action="Contents overwritten; cannot be restored in place. These sections must come from the original installer or a backup"))

    if ep_sec is None:
        rep.findings.append(Finding(
            "ep-outside-sections", "fatal",
            f"entry point 0x{rep.entry_point:X} is not inside any section",
            evidence=f"section VAddr ranges: " + ", ".join(
                f"{s.name}[0x{s.virtual_address:X}-0x{s.virtual_address+max(s.virtual_size,s.raw_size):X}]"
                for s in rep.sections[:8]),
            action="Entry point redirected to a wild address: typical of packing or tampering"))
    elif ep_sec.is_rwx:
        rep.findings.append(Finding(
            "ep-section-rwx", "warn",
            f"section {ep_sec.name} at the entry point is writable and executable (RWX)",
            evidence=f"Characteristics=0x{ep_sec.characteristics:08X}",
            action="Normal compilers do not emit RWX sections; this implies self-decryption or runtime patching"))

    # Section layout anomalies (typically a section appended or tampered with)
    prev_end = 0
    for s in rep.sections:
        if s.raw_pointer and s.raw_pointer < prev_end:
            rep.findings.append(Finding(
                "overlapping-sections", "warn",
                f"section {s.name} raw offset overlaps the previous section",
                evidence=f"rptr=0x{s.raw_pointer:X} previous section ends at 0x{prev_end:X}"))
        prev_end = max(prev_end, s.raw_pointer + s.raw_size)

    # A missing capstone skips the coverage check. This must be stated explicitly,
    # otherwise "clean" reads as "fully checked" when encryption detection never ran.
    if not _capstone_available() and any(s.is_code for s in rep.sections):
        rep.findings.append(Finding(
            "disasm-skipped", "warn",
            "capstone not installed; disassembly coverage skipped: encrypted sections cannot be found",
            evidence="Encryption detection here relies on capstone disassembly, not entropy. "
                     "Without it, XOR-encrypted sections are misjudged as normal.",
            action="pip install capstone, then re-run the diagnosis"))

    fatal = [f for f in rep.findings if f.severity == "fatal"]
    if not fatal:
        # Without capstone the word "clean" is a lie: the check did not run.
        # A XOR-encrypted file reaches this point too.
        if not _capstone_available() and any(s.is_code for s in rep.sections):
            rep.findings.append(Finding(
                "clean-partial", "warn",
                "no structural damage found, but encryption detection did not run (capstone missing)",
                action="This is not a complete result. Install capstone and re-run to rule out encrypted sections"))
        else:
            rep.findings.append(Finding(
                "clean", "info",
                "no blocking structural damage found",
                action="If it still fails to load, the cause is the dependency chain or a version mismatch, not the file structure"))


# ----------------------------------------------------------------------------
# compare
# ----------------------------------------------------------------------------

def compare(broken: Report, good: Report) -> list[str]:
    """Compare broken against good and list structural differences."""
    lines = []

    lines.append(f"Size:      broken {broken.size:>12,}  good {good.size:>12,}  "
                 f"delta {broken.size - good.size:+,}")
    lines.append(f"SHA256:    {broken.sha256[:16]}…  vs  {good.sha256[:16]}…")
    lines.append(f"Machine:   {broken.machine} vs {good.machine}")
    lines.append(f"ImageBase: 0x{broken.image_base:X} vs 0x{good.image_base:X}")
    lines.append(f"EntryPoint:0x{broken.entry_point:X} vs 0x{good.entry_point:X}")
    lines.append(f"Exports:   {len(broken.exports)} vs {len(good.exports)}")
    lines.append(f"Imports:   {len(broken.imports)} vs {len(good.imports)}")

    bs = {s.name: s for s in broken.sections}
    gs = {s.name: s for s in good.sections}
    lines.append("")
    lines.append("Section comparison:")
    lines.append(f"  {'Name':<10} {'broken rsize':>12} {'good rsize':>12} "
                 f"{'broken ent':>10} {'good ent':>9} {'broken disasm':>13} {'good disasm':>13}  Verdict")
    for name in sorted(set(bs) | set(gs)):
        b, g = bs.get(name), gs.get(name)
        if b and g:
            de = b.entropy - g.entropy
            # Disassembly coverage is far more reliable than entropy: XOR keeps entropy but breaks decoding
            dr_b = f"{b.disasm_ratio*100:.1f}%" if b.disasm_ratio is not None else "—"
            dr_g = f"{g.disasm_ratio*100:.1f}%" if g.disasm_ratio is not None else "—"

            if (b.disasm_ratio is not None and g.disasm_ratio is not None
                    and g.disasm_ratio - b.disasm_ratio > 0.3):
                verdict = "disassembly collapsed -> content encrypted or obfuscated"
            elif b.looks_wiped and not g.looks_wiped:
                verdict = "section wiped"
            elif abs(de) < 0.3 and b.raw_size == g.raw_size:
                verdict = "identical"
            elif de > 1.0:
                verdict = "entropy up sharply -> likely encrypted"
            elif de < -1.0:
                verdict = "entropy down sharply -> likely compressed or wiped"
            else:
                verdict = "size or content changed"

            lines.append(f"  {name:<10} {b.raw_size:>12,} {g.raw_size:>12,} "
                         f"{b.entropy:>8.2f} {g.entropy:>8.2f} "
                         f"{dr_b:>10} {dr_g:>10}  {verdict}")
        elif b:
            dr_b = f"{b.disasm_ratio*100:.1f}%" if b.disasm_ratio is not None else "—"
            lines.append(f"  {name:<10} {b.raw_size:>12,} {'—':>12} "
                         f"{b.entropy:>8.2f} {'-':>8} {dr_b:>10} {'-':>10}  broken only")
        else:
            dr_g = f"{g.disasm_ratio*100:.1f}%" if g.disasm_ratio is not None else "—"
            lines.append(f"  {name:<10} {'—':>12} {g.raw_size:>12,} "
                         f"{'-':>8} {g.entropy:>8.2f} {'-':>10} {dr_g:>10}  good only")

    # Export differences
    bn = {e["name"] for e in broken.exports}
    gn = {e["name"] for e in good.exports}
    if gn - bn:
        lines.append("")
        lines.append(f"Exports present in good but missing in broken ({len(gn - bn)}):")
        for x in sorted(gn - bn)[:40]:
            lines.append(f"  - {x}")
    if bn - gn:
        lines.append("")
        lines.append(f"Exports only in broken ({len(bn - gn)}):")
        for x in sorted(bn - gn)[:20]:
            lines.append(f"  + {x}")

    return lines


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------

def print_report(rep: Report) -> None:
    print("=" * 72)
    print(f"File     {rep.path}")
    print(f"Size     {rep.size:,} bytes   SHA256 {rep.sha256[:32]}...")
    print(f"Entropy  {rep.overall_entropy}   (>7.2 suggests encryption or heavy compression)")
    if rep.is_pe:
        print(f"Format   {rep.magic}  {rep.machine}  "
              f"{'DLL' if rep.is_dll else 'EXE'}  subsystem={rep.subsystem}")
        print(f"ImageBase 0x{rep.image_base:X}   EntryPoint 0x{rep.entry_point:X}")
        print(f"DllCharacteristics 0x{rep.dll_characteristics:04X}")
    print()

    if rep.sections:
        print(f"{'#':<3} {'Section':<10} {'VAddr':>10} {'VSize':>10} "
              f"{'RawPtr':>10} {'RawSize':>10} {'Entropy':>7}  Perms")
        for s in rep.sections:
            print(f"{s.index:<3} {s.name:<10} 0x{s.virtual_address:>8X} "
                  f"0x{s.virtual_size:>8X} 0x{s.raw_pointer:>8X} "
                  f"0x{s.raw_size:>8X} {s.entropy:>6.2f}  {s.perms}")
        print()

    if rep.exports:
        print(f"Exports ({len(rep.exports)}):")
        for e in rep.exports[:25]:
            print(f"  [{e['ordinal']:>4}] {e['name']}")
        if len(rep.exports) > 25:
            print(f"  ... and {len(rep.exports)-25} more")
        print()

    if rep.imports:
        print(f"Imports ({len(rep.imports)} DLLs):")
        for im in rep.imports[:12]:
            print(f"  {im['dll']:<32} {im['count']} functions")
        print()

    print("Findings:")
    order = {"fatal": 0, "warn": 1, "info": 2}
    for f in sorted(rep.findings, key=lambda x: order.get(x.severity, 3)):
        mark = {"fatal": "✗", "warn": "!", "info": "·"}[f.severity]
        print(f"  {mark} [{f.code}] {f.message}")
        if f.evidence:
            print(f"      evidence: {f.evidence}")
        if f.action:
            print(f"      action:   {f.action}")
    print("=" * 72)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="PE/DLL load-failure diagnosis and restoration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("diagnose", help="diagnose why one file fails to load")
    p1.add_argument("file")
    p1.add_argument("--json", action="store_true", help="emit JSON")

    p2 = sub.add_parser("compare", help="compare a broken file against a good one")
    p2.add_argument("broken")
    p2.add_argument("good")

    args = ap.parse_args()

    if args.cmd == "diagnose":
        if not os.path.isfile(args.file):
            print(f"file not found: {args.file}", file=sys.stderr)
            return 2
        rep = parse_pe(args.file)
        if args.json:
            print(json.dumps(asdict(rep), ensure_ascii=False, indent=2, default=str))
        else:
            print_report(rep)
        return 0 if not any(f.severity == "fatal" for f in rep.findings) else 1

    if args.cmd == "compare":
        for p in (args.broken, args.good):
            if not os.path.isfile(p):
                print(f"file not found: {p}", file=sys.stderr)
                return 2
        b = parse_pe(args.broken)
        g = parse_pe(args.good)
        print("=" * 72)
        print("Broken file, findings:")
        for f in b.findings:
            if f.severity in ("fatal", "warn"):
                print(f"  {'✗' if f.severity=='fatal' else '!'} [{f.code}] {f.message}")
        print()
        print("Good file, findings:")
        for f in g.findings:
            if f.severity in ("fatal", "warn"):
                print(f"  {'✗' if f.severity=='fatal' else '!'} [{f.code}] {f.message}")
        print()
        for line in compare(b, g):
            print(line)
        print("=" * 72)
        return 0

    return 0


def cli() -> None:
    """
    console_scripts entry point: hand main()'s return code to sys.exit.

    Note: main() can return a negative number or None on an error path. Passing
    that straight to sys.exit makes Windows truncate it to 0xFFFFFFFF (-1).
    Normalised here: normal -> 0, non-zero -> 1, None -> 0.
    """
    rc = main()
    if rc is None:
        rc = 0
    rc = 0 if rc == 0 else 1
    sys.exit(rc)

if __name__ == "__main__":
    sys.exit(main())
