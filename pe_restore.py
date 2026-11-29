#!/usr/bin/env python3
"""
pe_restore.py — from "diagnose" to "actually fixed"

pe_doctor answers "what is broken"; this tool handles "how to repair it".

Three recovery paths, cheapest first:

  R1  single-byte XOR brute force, then transplant from a reference
      Cheapest with an original: copy the good section straight over.
      Without an original but with an encrypted section: brute-force the single-byte
      XOR key, scored by disassembly coverage.
  R2  transplant sections from a reference
      Compare section by section; move only the damaged ones over, leave the rest alone.
      Benefit: preserves any legitimate changes in the broken build.

  R3  rebuild the export table
      When the export directory is zeroed but the code survives, rebuild from the
      reference export structure.
Every action:
  - prints what will change in dry-run first
  - writes a new file, never overwrites the input
  - records the file offset of every change, checkable
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

if sys.platform == "win32":
    for _n in ("stdout", "stderr"):
        _s = getattr(sys, _n, None)
        if _s is not None and hasattr(_s, "reconfigure"):
            try:
                _s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from pe_doctor import parse_pe, Report, Section  # noqa: E402


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def disasm_ratio(body: bytes, bits: int) -> float:
    """Disassembly coverage of valid instructions. Scores XOR candidate keys."""
    try:
        import capstone
    except Exception:
        return 0.0
    try:
        mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        md = capstone.Cs(capstone.CS_ARCH_X86, mode)
        sample = body[:8192]
        if len(sample) < 64:
            return 0.0
        decoded = 0
        for insn in md.disasm(sample, 0x1000):
            if insn.size <= 0:
                break
            decoded += insn.size
            if decoded >= len(sample):
                break
        return decoded / len(sample)
    except Exception:
        return 0.0


def printability_ratio(body: bytes) -> float:
    """
    Fraction of ASCII-printable bytes. A secondary signal for XOR keys:
    text-heavy data becomes markedly more printable with the right key.
    """
    if not body:
        return 0.0
    sample = body[:8192]
    printable = sum(1 for b in sample if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
    return printable / len(sample)


def section_bytes(data: bytes, sec: Section) -> bytes:
    end = min(sec.raw_pointer + sec.raw_size, len(data))
    if sec.raw_pointer >= len(data):
        return b""
    return data[sec.raw_pointer:end]


# ----------------------------------------------------------------------------
# R1a: single-byte XOR brute force
# ----------------------------------------------------------------------------

def brute_xor_single(data: bytes, sec: Section, bits: int, top: int = 5):
    """
    Assumes the whole section uses one single-byte XOR key.

    Scoring differs by section type:
      - code sections: disassembly coverage; the right key jumps above 0.9
      - data sections: printability plus zero-byte ratio; plaintext has many 0x00 and ASCII bytes

    Returns [(key, score, detail), ...] descending by score.
    """
    body = section_bytes(data, sec)
    if len(body) < 256:
        return []

    is_code = bool(sec.characteristics & 0x20)
    results = []

    for k in range(1, 256):  # 0 means unencrypted; skip
        probe = bytes(b ^ k for b in body[:8192])
        if is_code:
            score = disasm_ratio(probe, bits)
            detail = f"disasm={score:.3f}"
        else:
            pr = printability_ratio(probe)
            zr = probe.count(0) / len(probe)
            # Plaintext data: high printability OR many zero bytes; take the stronger signal
            score = max(pr, zr * 2.0)
            detail = f"printable={pr:.3f} zero={zr:.3f}"
        results.append((k, score, detail))

    results.sort(key=lambda x: -x[1])
    return results[:top]


def apply_xor(data: bytearray, sec: Section, key: int) -> int:
    """XOR the whole section in place; return the number of bytes changed."""
    end = min(sec.raw_pointer + sec.raw_size, len(data))
    n = 0
    for i in range(sec.raw_pointer, end):
        data[i] ^= key
        n += 1
    return n


# ----------------------------------------------------------------------------
# R2: transplant sections from a reference
# ----------------------------------------------------------------------------

def transplant_section(broken: bytearray, broken_rep: Report,
                       good_data: bytes, good_rep: Report,
                       sec_name: str) -> dict:
    """
    Write one reference section into the broken file at its original offset.

    Only when raw_size matches on both sides and the offset fits. Different sizes need
    section-table reconstruction, a different order of change, not done quietly here.
    """
    bs = next((s for s in broken_rep.sections if s.name == sec_name), None)
    gs = next((s for s in good_rep.sections if s.name == sec_name), None)

    if not bs or not gs:
        return {"ok": False, "reason": f"section {sec_name} missing on one side"}
    if bs.raw_size != gs.raw_size:
        return {"ok": False,
                "reason": f"raw_size differs ({bs.raw_size} vs {gs.raw_size}), "
                          f"needs section-table reconstruction, out of scope"}
    if bs.raw_pointer + bs.raw_size > len(broken):
        return {"ok": False, "reason": "section extends past EOF in the broken file; cannot write in place"}

    src = section_bytes(good_data, gs)
    if len(src) != bs.raw_size:
        return {"ok": False, "reason": f"reference section read length mismatch ({len(src)})"}

    dst_off = bs.raw_pointer
    broken[dst_off:dst_off + bs.raw_size] = src
    return {"ok": True, "offset": dst_off, "size": bs.raw_size,
            "sha256": hashlib.sha256(src).hexdigest()[:16]}


# ----------------------------------------------------------------------------
# R3: rebuild the export table
# ----------------------------------------------------------------------------

def find_export_table_in_good(good_data: bytes, good_rep: Report):
    """Locate the export directory's real position and size in the reference."""
    exp = good_rep.directories.get("Export")
    if not exp:
        return None
    # RVA -> file offset
    for s in good_rep.sections:
        size = max(s.virtual_size, s.raw_size)
        if s.virtual_address <= exp["rva"] < s.virtual_address + size:
            delta = exp["rva"] - s.virtual_address
            if delta >= s.raw_size:
                return None
            return {"offset": s.raw_pointer + delta,
                    "size": exp["size"],
                    "section": s.name,
                    "rva": exp["rva"]}
    return None


def rebuild_export_directory(broken: bytearray, broken_rep: Report,
                             good_data: bytes, good_rep: Report,
                             dry_run: bool) -> dict:
    """
    When the export directory is zeroed, copy both the directory entry and the export
    table body back from the reference.
    Requires identical section layout (same version). A different version needs table
    relocation, which this refuses explicitly rather than forcing.
    """
    b_dir = broken_rep.directories.get("Export")
    g_dir = good_rep.directories.get("Export")
    if b_dir:
        return {"ok": False, "reason": "broken file already has an export directory; step not applicable"}
    if not g_dir:
        return {"ok": False, "reason": "reference has no export directory either"}

    # Find the file offset of DataDirectory[0]
    e_lfanew = struct.unpack_from("<I", bytes(broken), 0x3C)[0]
    coff = e_lfanew + 4
    opt = coff + 20
    magic = struct.unpack_from("<H", bytes(broken), opt)[0]
    dd_off = opt + (112 if magic == 0x20B else 96)

    # Whether the section layouts match
    bmap = {s.name: (s.virtual_address, s.raw_pointer, s.raw_size)
            for s in broken_rep.sections}
    gmap = {s.name: (s.virtual_address, s.raw_pointer, s.raw_size)
            for s in good_rep.sections}
    if bmap != gmap:
        diff = [n for n in set(bmap) | set(gmap) if bmap.get(n) != gmap.get(n)]
        return {"ok": False,
                "reason": f"section layout differs ({', '.join(sorted(diff)[:5])}), "
                          f"cannot transplant the export table directly"}

    # Export table body
    tbl = find_export_table_in_good(good_data, good_rep)
    if not tbl:
        return {"ok": False, "reason": "cannot locate export table data in the reference"}

    actions = [
        {"what": "DataDirectory[0] entry",
         "offset": dd_off, "size": 8,
         "value": f"rva=0x{g_dir['rva']:X} size=0x{g_dir['size']:X}"},
        {"what": "Export table body",
         "offset": tbl["offset"], "size": tbl["size"],
         "value": f"section {tbl['section']}"},
    ]

    if not dry_run:
        struct.pack_into("<II", broken, dd_off, g_dir["rva"], g_dir["size"])
        src_end = tbl["offset"] + tbl["size"]
        broken[tbl["offset"]:src_end] = good_data[tbl["offset"]:src_end]

    return {"ok": True, "dry_run": dry_run, "actions": actions}


# ----------------------------------------------------------------------------
# Automatic restoration
# ----------------------------------------------------------------------------

def auto_restore(broken_path: str, good_path: str, out_path: str,
                 dry_run: bool) -> int:
    broken_data = open(broken_path, "rb").read()
    good_data = open(good_path, "rb").read()

    br = parse_pe(broken_path)
    gr = parse_pe(good_path)

    print("=" * 72)
    print(f"Broken   {broken_path}")
    print(f"         {br.size:,} bytes  {br.magic} {br.machine}  "
          f"exports {len(br.exports)}")
    print(f"Good     {good_path}")
    print(f"         {gr.size:,} bytes  {gr.magic} {gr.machine}  "
          f"exports {len(gr.exports)}")
    print()

    if br.magic != gr.magic or br.machine != gr.machine:
        print("x architectures differ; not attempting automatic restoration")
        return 2

    bad_fatal = [f for f in br.findings if f.severity == "fatal"]
    if not bad_fatal:
        print("no blocking findings in the broken file; nothing to restore")
        return 0

    print(f"broken file has {len(bad_fatal)} blocking findings:")
    for f in bad_fatal:
        print(f"  - {f.code}: {f.message[:90]}")
    print()

    work = bytearray(broken_data)
    plan = []

    # Decide section by section whether a transplant is needed
    for bs in br.sections:
        gs = next((s for s in gr.sections if s.name == bs.name), None)
        if not gs:
            continue

        need = False
        why = ""

        if bs.entropy < 0 or bs.raw_pointer + bs.raw_size > len(broken_data):
            need, why = True, "raw range past EOF"
        elif bs.disasm_ratio is not None and gs.disasm_ratio is not None:
            if gs.disasm_ratio - bs.disasm_ratio > 0.3:
                need = True
                why = (f"disassembly coverage {bs.disasm_ratio*100:.1f}% -> "
                       f"expected {gs.disasm_ratio*100:.1f}%")
        elif bs.looks_wiped and not gs.looks_wiped:
            need, why = True, "section wiped"
        elif gs.entropy - bs.entropy > 2.0 and gs.entropy < 7.0:
            need, why = True, f"entropy {bs.entropy} -> expected {gs.entropy}"

        if need:
            plan.append((bs.name, why))

    print("Recovery plan:")
    if not plan:
        print("  no sections need transplanting")
    for name, why in plan:
        print(f"  transplant {name}: {why}")
    print()

    if dry_run:
        print("[dry-run] not writing any file")
        print("=" * 72)
        return 0

    # Execute
    done = []
    for name, why in plan:
        r = transplant_section(work, br, good_data, gr, name)
        if r["ok"]:
            done.append((name, r))
            print(f"  OK {name}  offset 0x{r['offset']:X}  "
                  f"{r['size']:,} bytes  {r['sha256']}")
        else:
            print(f"  ✗ {name}  {r['reason']}")

    # Export directory
    if not br.directories.get("Export") and gr.directories.get("Export"):
        r = rebuild_export_directory(work, br, good_data, gr, False)
        if r["ok"]:
            print(f"  OK rebuilt export directory")
            for a in r["actions"]:
                print(f"      {a['what']} @ 0x{a['offset']:X}  {a['value']}")
        else:
            print(f"  FAIL rebuilding export directory: {r['reason']}")

    with open(out_path, "wb") as f:
        f.write(bytes(work))

    print()
    print(f"Wrote: {out_path}  ({len(work):,} bytes)")
    print(f"SHA256: {hashlib.sha256(bytes(work)).hexdigest()[:32]}…")

    # Re-check
    print()
    print("Re-checking the restored file:")
    after = parse_pe(out_path)
    after_fatal = [f for f in after.findings if f.severity == "fatal"]
    if after_fatal:
        print(f"  still {len(after_fatal)} blocking findings:")
        for f in after_fatal:
            print(f"    - {f.code}: {f.message[:80]}")
    else:
        print("  OK no blocking findings")
    print(f"  exports: {len(br.exports)} -> {len(after.exports)}")
    print("=" * 72)
    return 0 if not after_fatal else 1


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------

def cmd_brutexor(args) -> int:
    data = open(args.file, "rb").read()
    rep = parse_pe(args.file)
    bits = 64 if rep.magic == "PE32+" else 32

    targets = [s for s in rep.sections if s.name == args.section] \
        if args.section else \
        [s for s in rep.sections if s.looks_not_code or s.looks_wiped or s.looks_packed]

    if not targets:
        print("no sections to brute-force. Use --section to name one, or the file is already clean.")
        return 0

    for sec in targets:
        print(f"\n=== section {sec.name}  (raw_size={sec.raw_size:,}, "
              f"entropy={sec.entropy}, disasm={sec.disasm_ratio}) ===")
        cands = brute_xor_single(data, sec, bits, top=args.top)
        if not cands:
            print("  sample too small or no candidates")
            continue
        print(f"  {'key':>6}  {'score':>8}  detail")
        for k, sc, det in cands:
            flag = "  ←" if sc >= (0.7 if sec.characteristics & 0x20 else 0.5) else ""
            print(f"  0x{k:02X}  {sc:>8.3f}  {det}{flag}")

        best_k, best_sc, _ = cands[0]
        print(f"\n  best guess: 0x{best_k:02X} (score {best_sc:.3f})")
        if args.apply and best_sc > 0.5:
            work = bytearray(data)
            n = apply_xor(work, sec, best_k)
            out = args.output or (args.file + ".xorfix")
            open(out, "wb").write(bytes(work))
            print(f"  applied 0x{best_k:02X} to {n:,} bytes -> {out}")
            after = parse_pe(out)
            af = [f for f in after.findings if f.severity == "fatal"]
            sd = next((s for s in after.sections if s.name == sec.name), None)
            print(f"  re-check: disasm={sd.disasm_ratio if sd else '?'}  "
                  f"blocking findings {len(af)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="DLL/PE restoration: from diagnosis to a real fix",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("auto", help="auto restore: compare against a reference and transplant")
    p.add_argument("broken")
    p.add_argument("good")
    p.add_argument("-o", "--output", required=False,
                   help="output path, default <broken>.restored")
    p.add_argument("--dry-run", action="store_true", help="print the plan only, write nothing")

    p2 = sub.add_parser("brutexor", help="single-byte XOR key brute force")
    p2.add_argument("file")
    p2.add_argument("--section", help="name a section; by default picks suspicious ones")
    p2.add_argument("--top", type=int, default=5)
    p2.add_argument("--apply", action="store_true", help="apply the best key to the output file")
    p2.add_argument("-o", "--output")

    args = ap.parse_args()

    if args.cmd == "auto":
        for f in (args.broken, args.good):
            if not os.path.isfile(f):
                print(f"file not found: {f}", file=sys.stderr)
                return 2
        out = args.output or (args.broken + ".restored")
        return auto_restore(args.broken, args.good, out, args.dry_run)

    if args.cmd == "brutexor":
        if not os.path.isfile(args.file):
            print(f"file not found: {args.file}", file=sys.stderr)
            return 2
        return cmd_brutexor(args)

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
