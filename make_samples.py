#!/usr/bin/env python3
"""
make_samples.py — build the corruption fixtures the test suite uses.

Why this exists: the tests need broken PE files, and shipping a real Windows
DLL in a public repository is not an option being distributed. So the fixtures
are generated here, deterministically, from a synthetic minimal PE that this
script writes from scratch. Anyone can run it and get byte-identical samples.

The seven corruption types correspond to what actually breaks a DLL in the
field, not to what is convenient to test.

Usage:
    python make_samples.py [output_dir]
"""
from __future__ import annotations

import os
import struct
import sys
import zlib

# ---------------------------------------------------------------- minimal PE

# A PE32+ x64 DLL with one code section, one export directory and three
# exported names. Built by hand so every offset is known and the tests can
# assert on exact values rather than "it parsed".
#
# Layout:
#   0x000  DOS header (64 bytes) + stub
#   0x080  PE signature + COFF header + optional header + section table
#   0x200  .text  (code)
#   0x400  .rdata (export directory + names)

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000


def _build_pe(dll: bool = True, with_exports: bool = True) -> bytearray:
    """Return a minimal but valid PE32+ DLL as bytes."""
    IMAGE_BASE = 0x180000000
    CODE_SIZE = 0x200
    RDATA_SIZE = 0x200

    text_rva = 0x1000
    rdata_rva = 0x2000
    text_off = 0x200
    rdata_off = 0x400

    # --- code: three trivial functions that never run, plus padding of 0xCC
    code = bytearray()
    for i in range(3):
        code += b"\x48\x31\xc0"          # xor rax, rax
        code += b"\xc3"                   # ret
        code += b"\x90" * 5
    code += b"\xcc" * (CODE_SIZE - len(code))
    assert len(code) == CODE_SIZE

    # --- rdata: export directory, then three names, then address/name tables
    # Export directory is 40 bytes.
    exp_dir_rva = rdata_rva
    names = [b"AlphaFunc", b"BetaFunc", b"GammaFunc"]
    name_rvas = []
    cursor = exp_dir_rva + 40 + 3 * 4 + 3 * 2     # after dir + Eat + Eot
    name_blob = bytearray()
    for n in names:
        name_rvas.append(cursor + len(name_blob))
        name_blob += n + b"\x00"

    # Export Address Table: 3 entries, each a 4-byte RVA into .text
    eat = b"".join(struct.pack("<I", text_rva + i * 8) for i in range(3))
    # Export Name Pointer Table
    enpt = b"".join(struct.pack("<I", r) for r in name_rvas)
    # Export Ordinal Table: 3 u16 ordinals 0,1,2
    eot = b"".join(struct.pack("<H", i) for i in range(3))

    dll_name = b"sample.dll\x00"
    dll_name_rva = cursor + len(name_blob)

    exp_dir = struct.pack(
        "<IIHHIIIIIII",
        0,                      # Characteristics
        0,                      # TimeDateStamp
        0, 0,                   # Major/Minor version
        dll_name_rva,           # Name RVA
        1,                      # Base ordinal
        3,                      # NumberOfFunctions
        3,                      # NumberOfNames
        exp_dir_rva + 40,       # AddressOfFunctions
        exp_dir_rva + 40 + 12,  # AddressOfNames
        exp_dir_rva + 40 + 24,  # AddressOfNameOrdinals
    )
    assert len(exp_dir) == 40

    rdata = exp_dir + eat + enpt + eot + bytes(name_blob) + dll_name
    rdata += b"\x00" * (RDATA_SIZE - len(rdata))
    assert len(rdata) == RDATA_SIZE

    # --- headers
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<H", dos, 0x02, 0x90)      # e_cblp
    struct.pack_into("<H", dos, 0x04, 0x03)      # e_cp
    struct.pack_into("<H", dos, 0x06, 0x00)      # e_crlc
    struct.pack_into("<H", dos, 0x18, 0x40)      # e_lfarlc
    struct.pack_into("<I", dos, 0x3C, 0x80)      # e_lfanew

    opt_size = 240
    num_sections = 2
    characteristics = 0x0022                      # executable | large address aware
    if dll:
        characteristics |= 0x2000                 # IMAGE_FILE_DLL

    coff = struct.pack("<HHIIIHH",
                       0x8664,          # Machine: x64
                       num_sections,
                       0,               # TimeDateStamp
                       0, 0,            # symbol table
                       opt_size,
                       characteristics)

    # Optional header, PE32+
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B)             # magic PE32+
    opt[2] = 14                                        # MajorLinkerVersion
    struct.pack_into("<I", opt, 4, CODE_SIZE)          # SizeOfCode
    struct.pack_into("<I", opt, 8, RDATA_SIZE)         # SizeOfInitializedData
    struct.pack_into("<I", opt, 20, text_rva)          # EntryPoint RVA
    struct.pack_into("<I", opt, 24, text_rva)          # BaseOfCode
    struct.pack_into("<Q", opt, 24 + 0, IMAGE_BASE) if False else None
    # ImageBase sits at offset 24 in PE32+ after BaseOfCode(4)... rebuild cleanly:
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B)
    opt[2] = 14
    struct.pack_into("<I", opt, 4, CODE_SIZE)          # SizeOfCode
    struct.pack_into("<I", opt, 8, RDATA_SIZE)         # SizeOfInitializedData
    struct.pack_into("<I", opt, 16, text_rva)          # AddressOfEntryPoint
    struct.pack_into("<I", opt, 20, text_rva)          # BaseOfCode
    struct.pack_into("<Q", opt, 24, IMAGE_BASE)        # ImageBase
    struct.pack_into("<I", opt, 32, SECT_ALIGN)        # SectionAlignment
    struct.pack_into("<I", opt, 36, FILE_ALIGN)        # FileAlignment
    struct.pack_into("<H", opt, 40, 6)                 # MajorOSVersion
    struct.pack_into("<H", opt, 48, 6)                 # MajorSubsystemVersion
    struct.pack_into("<I", opt, 56, rdata_rva + RDATA_SIZE)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)             # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)                 # Subsystem: CUI
    struct.pack_into("<H", opt, 70, 0)                 # DllCharacteristics
    struct.pack_into("<I", opt, 108, 16)               # NumberOfRvaAndSizes

    # Data directories start at offset 112 in PE32+
    if with_exports:
        struct.pack_into("<II", opt, 112 + 0 * 8, exp_dir_rva, 40)

    # Section table
    def section(name: bytes, vsize: int, vaddr: int, rsize: int, rptr: int, ch: int) -> bytes:
        return struct.pack("<8sIIIIIIHHI",
                           name.ljust(8, b"\x00"), vsize, vaddr, rsize, rptr,
                           0, 0, 0, 0, ch)

    SCN_CODE = 0x60000020
    SCN_IDATA = 0x40000040
    secs = section(b".text", CODE_SIZE, text_rva, CODE_SIZE, text_off, SCN_CODE)
    secs += section(b".rdata", RDATA_SIZE, rdata_rva, RDATA_SIZE, rdata_off, SCN_IDATA)

    pe = bytearray()
    pe += dos
    pe += b"PE\x00\x00"
    pe += coff
    pe += bytes(opt)
    pe += secs
    pe += b"\x00" * (0x200 - len(pe))     # pad to first section
    pe += bytes(code)
    pe += bytes(rdata)
    return pe


# ------------------------------------------------------------- corruptions

def corrupt_no_mz(data: bytearray) -> bytearray:
    d = bytearray(data)
    d[0:2] = b"ZZ"
    return d


def corrupt_bad_lfanew(data: bytearray) -> bytearray:
    d = bytearray(data)
    struct.pack_into("<I", d, 0x3C, 0x7FFFFFF0)
    return d


def corrupt_no_dll_bit(data: bytearray) -> bytearray:
    """Clear IMAGE_FILE_DLL while keeping the export directory. The classic
    packer bug: Windows then loads it as an EXE and GetProcAddress fails."""
    d = bytearray(data)
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    chars_off = lf + 4 + 18
    chars = struct.unpack_from("<H", d, chars_off)[0]
    struct.pack_into("<H", d, chars_off, chars & ~0x2000)
    return d


def corrupt_wild_entry(data: bytearray) -> bytearray:
    d = bytearray(data)
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    opt = lf + 24
    struct.pack_into("<I", d, opt + 16, 0x7FFFFFF0)
    return d


def corrupt_truncated(data: bytearray) -> bytearray:
    return bytearray(data[: int(len(data) * 0.6)])


def corrupt_zero_export_dir(data: bytearray) -> bytearray:
    d = bytearray(data)
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    opt = lf + 24
    struct.pack_into("<II", d, opt + 112, 0, 0)
    return d


def corrupt_xor_text(data: bytearray) -> bytearray:
    """XOR the .text section with 0x5A. Entropy is provably unchanged;
    only disassembly coverage reveals it. This is the sample that proves the
    core claim of the tool."""
    d = bytearray(data)
    lf = struct.unpack_from("<I", d, 0x3C)[0]
    opt_size = struct.unpack_from("<H", d, lf + 4 + 16)[0]
    sec_off = lf + 24 + opt_size
    rptr = struct.unpack_from("<I", d, sec_off + 20)[0]
    rsize = struct.unpack_from("<I", d, sec_off + 16)[0]
    for i in range(rptr, rptr + rsize):
        d[i] ^= 0x5A
    return d


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "samples")
    os.makedirs(out, exist_ok=True)

    original = _build_pe()
    variants = {
        "A0_original.dll": original,
        "A1_xor_text.dll": corrupt_xor_text(original),
        "B1_no_export.dll": corrupt_zero_export_dir(original),
        "B2_no_dll_bit.dll": corrupt_no_dll_bit(original),
        "C1_bad_ep.dll": corrupt_wild_entry(original),
        "D1_truncated.dll": corrupt_truncated(original),
        "E1_not_pe.dll": corrupt_no_mz(original),
        "E2_bad_lfanew.dll": corrupt_bad_lfanew(original),
    }

    for name, blob in variants.items():
        p = os.path.join(out, name)
        with open(p, "wb") as f:
            f.write(blob)
        print(f"  {name:24} {len(blob):>7,} B  crc32={zlib.crc32(blob) & 0xffffffff:08X}")

    print(f"\n{len(variants)} samples written to {out}")
    print("Entropy of .text is identical in A0 and A1 by construction:")
    print("  XOR is a bijection, so the byte histogram only gets relabelled.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
