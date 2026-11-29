# pe-doctor

**Diagnose and restore broken PE/DLL files.** Two command-line tools, no GUI, one dependency.

```bash
pip install pe-doctor
```

```bash
pe-doctor diagnose suspect.dll          # why won't it load
pe-doctor compare broken.dll good.dll   # which section changed
pe-restore auto broken.dll good.dll     # transplant only the damaged sections
pe-restore brutexor broken.dll --section .text --apply
```

---

## The point most tools miss

**Entropy cannot detect XOR encryption.**

XOR is a bijection — it permutes byte frequencies, so Shannon entropy is *identical* before and after. Measured on a real 471 KB `.text` section:

```
original     entropy 6.235   disassembly coverage 99.95%
XOR 0x5A     entropy 6.235   disassembly coverage  0.2%
```

Same entropy. 500× difference in decodable instructions. A tool that only measures entropy looks at a XOR-encrypted section and reports `clean`.

So the decisive test here is **capstone disassembly coverage**, not entropy. And when `capstone` is missing, the tool says so instead of guessing — it reports `clean-partial`, never `clean`.

---

## What `diagnose` checks

**Structure** — DOS/PE signatures, `e_lfanew`, COFF header, OptionalHeader magic, section table truncation, section raw ranges past EOF, overlapping sections.

**Semantics** — `IMAGE_FILE_DLL` bit vs. presence of an export directory, import directory resolvability, export table RVA inside readable bytes, entry point inside a section.

**Content** — per-section entropy, head entropy, padding-byte ratio, **capstone disassembly coverage** (code sections only), known packer signatures (UPX, Themida, VMProtect, ASPack, PECompact, MPRESS, Enigma, Obsidium, PEtite, FSG, MEW).

**Verdict** — `fatal` blocks loading · `warn` is suspicious · `info` is a note.

---

## Measured on real binaries

Seven production DLLs from a Windows install, **zero false positives**:

| File | Size | Exit | Fatal | Time |
|---|---|---|---|---|
| advapi32.dll | 0.7 MB | 0 | 0 | 0.15 s |
| kaldifst_core.dll | 1.1 MB | 0 | 0 | 0.10 s |
| kaldifst_fstscript.dll | 11.3 MB | 0 | 0 | 0.70 s |
| mshtml.dll | 22.9 MB | 0 | 0 | 1.50 s |
| edgehtml.dll | 24.8 MB | 0 | 0 | 1.63 s |
| nvcuvid.dll | 30.8 MB | 0 | 0 | 2.08 s |

Time scales linearly. A 30 MB NVIDIA decoder DLL takes 2 seconds.

**Detection verified** — six corruption types constructed against real DLLs, each classified correctly:

| Corruption | Detected as |
|---|---|
| `.text` XOR 0x5A | `code-not-disassemblable` |
| Export directory zeroed | `no-export-dir` |
| Entry point → 0x7FFFFFF0 | `ep-outside-sections` |
| Truncated to 60% | `section-out-of-range` ×8 |
| Section zeroed | `wiped-sections` |
| Clean file | `clean` |

**Restoration verified** — three recovery paths return the file to a byte-identical SHA256:

| Path | Result |
|---|---|
| XOR brute-force | key 0x5A scored 1.000 (runner-up 0.053) → coverage 0.002 → 0.9995 |
| Section transplant | coverage 0.2% → 100%, byte-identical to reference |
| Export table rebuild | exports 0 → 853, no blocking findings |

---

## Exit codes

Drive CI with these directly:

```bash
pe-doctor diagnose artifact.dll || echo "blocking structural defect"
```

- `0` — structurally clean
- `1` — blocking problem found
- `2` — file unreadable or not a PE

---

## Boundaries

**Does:**
- Structural damage (section table, directories, entry point, characteristics bits)
- Single-byte XOR
- Transplanting any section from a same-version reference
- Rebuilding a zeroed export table

**Does not, and says so:**
- **Multi-byte XOR / RC4 / AES** — key space is not brute-forceable; needs a reference or a memory dump
- **Themida / VMProtect / Enigma** — virtual-machine protection, no general unpack. The realistic path is a runtime memory dump plus IAT rebuild, and the output is not the original DLL
- **Truncated files without a backup** — the lost bytes cannot be invented
- **Different section layout from the reference** — needs section-table reconstruction; the tool refuses instead of forcing it

These boundaries are part of the tool, not a defect. A tool that claims to fix anything is not trustworthy at step one.

---

## Requirements

Python 3.9+ · `capstone>=5.0` (installed automatically)

`pefile` is **not** used — PE parsing is hand-written so every field offset is controlled, printable, and checkable.

---

## Links

- **Source / full docs:** https://github.com/gem3match-dev/match3-canvas-engine/blob/main/pe-doctor-tool.md
- **Releases:** https://github.com/gem3match-dev/match3-canvas-engine/releases
- **Issues:** https://github.com/gem3match-dev/match3-canvas-engine/issues

MIT licensed.
