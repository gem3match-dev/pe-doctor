"""
构造测试样本并验证 pe_doctor 的诊断能力。

不要用"能跑"当验证。要构造出每种损坏类型，逐一确认工具判对了。

五种场景：
  A0 原始文件          应判 clean
  A1 .text 整节 XOR    熵不变，但反汇编覆盖率崩塌 → code-not-disassemblable
  B1 清零导出目录      结构性缺失 → no-export-dir
  C1 入口点野地址      → ep-outside-sections
  D1 文件截断 60%      → section-out-of-range
  E1 compare 对比      → 能指出哪一节被加密
"""
import json
import os
import struct
import subprocess
import sys

PY = sys.executable
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pe_doctor.py")
SRC = r"C:\Windows\System32\advapi32.dll"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")

os.makedirs(OUT, exist_ok=True)


def read_sections(data):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    optsize = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    dd_off = opt + (112 if magic == 0x20B else 96)

    out = []
    sec_off = opt + optsize
    for i in range(nsec):
        o = sec_off + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
        chars = struct.unpack_from("<I", data, o + 36)[0]
        out.append((i, name, vsize, vaddr, rsize, rptr, chars))
    return out, dd_off, opt


def run_tool(path, expect_codes, label):
    r = subprocess.run([PY, TOOL, "diagnose", path, "--json"],
                       capture_output=True, encoding="utf-8", errors="replace")
    if r.returncode not in (0, 1):
        print(f"  [{label}] TOOL ERROR rc={r.returncode}")
        print("   stderr:", r.stderr[:500])
        return False
    try:
        d = json.loads(r.stdout)
    except Exception as e:
        print(f"  [{label}] JSON FAIL: {e}")
        print("   stdout:", r.stdout[:400])
        return False

    codes = {f["code"] for f in d["findings"]}
    hit = [c for c in expect_codes if c in codes]
    ok = len(hit) == len(expect_codes)
    fatal = [f for f in d["findings"] if f["severity"] == "fatal"]

    print(f"  [{label}] {'PASS' if ok else 'FAIL'}  rc={r.returncode}  fatal={len(fatal)}")
    if not ok:
        print(f"       expected {expect_codes}")
        print(f"       got      {sorted(codes)}")
    for f in d["findings"]:
        if f["severity"] == "fatal":
            print(f"       - {f['code']}: {f['message'][:80]}")
    return ok


def main():
    if not os.path.isfile(SRC):
        print(f"missing source: {SRC}")
        return 2

    orig = open(SRC, "rb").read()
    print(f"baseline: {SRC}  {len(orig):,} bytes\n")

    results = []

    # A0 baseline
    base = os.path.join(OUT, "A0_original.dll")
    open(base, "wb").write(orig)
    results.append(run_tool(base, ["clean"], "A0 original"))

    sections, dd_off, opt = read_sections(orig)

    # A1 XOR .text
    print("\n--- A1: XOR .text (0x5A) ---")
    d = bytearray(orig)
    text = next((s for s in sections if s[1] == ".text"), None)
    p_enc = None
    if text:
        _, nm, vs, va, rs, rp, _ = text
        for i in range(rp, min(rp + rs, len(d))):
            d[i] ^= 0x5A
        p_enc = os.path.join(OUT, "A1_encrypted_text.dll")
        open(p_enc, "wb").write(bytes(d))
        results.append(run_tool(p_enc, ["code-not-disassemblable"], "A1 XOR .text"))
    else:
        print("  skip: no .text")

    # B1 clear export directory
    print("\n--- B1: clear export dir ---")
    d = bytearray(orig)
    struct.pack_into("<II", d, dd_off + 0, 0, 0)
    p = os.path.join(OUT, "B1_no_export.dll")
    open(p, "wb").write(bytes(d))
    results.append(run_tool(p, ["no-export-dir"], "B1 no export"))

    # C1 bad entry point
    print("\n--- C1: entry point to wild address ---")
    d = bytearray(orig)
    struct.pack_into("<I", d, opt + 16, 0x7FFFFFF0)
    p = os.path.join(OUT, "C1_bad_ep.dll")
    open(p, "wb").write(bytes(d))
    results.append(run_tool(p, ["ep-outside-sections"], "C1 bad EP"))

    # D1 truncate
    print("\n--- D1: truncate to 60% ---")
    p = os.path.join(OUT, "D1_truncated.dll")
    open(p, "wb").write(orig[:int(len(orig) * 0.6)])
    results.append(run_tool(p, ["section-out-of-range"], "D1 truncated"))

    # E1 compare
    print("\n--- E1: compare encrypted vs original ---")
    if p_enc and os.path.isfile(p_enc):
        r = subprocess.run([PY, TOOL, "compare", p_enc, base],
                           capture_output=True, encoding="utf-8", errors="replace")
        out_txt = r.stdout
        has_cipher = ("failed" in out_txt.lower() or
                      "炸" in out_txt or
                      "encrypt" in out_txt.lower() or
                      "骤降" in out_txt or
                      "覆盖率" in out_txt)
        ok = r.returncode == 0 and has_cipher and ".text" in out_txt
        print(f"  [E1 compare] {'PASS' if ok else 'FAIL'}  rc={r.returncode}")
        if not ok:
            print("   stderr:", r.stderr[:300])
            print("   stdout tail:", out_txt[-400:])
        else:
            for line in out_txt.splitlines():
                if ".text" in line or "节区对比" in line:
                    print("       " + line.strip())
        results.append(ok)
    else:
        print("  skip: no encrypted sample")

    print("\n" + "=" * 62)
    print(f"PASSED {sum(results)}/{len(results)}")
    print("=" * 62)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
