"""
端到端验证 pe_restore：真的把一个被破坏的 DLL 修回来。

不测"命令能跑"，测"修完的文件是否真的恢复正常"。

三个场景：
  1. XOR 加密 → brute 找出密钥 → 应用 → 反汇编覆盖率应回到 >90%
  2. XOR 加密 → auto 用正常件移植 → 恢复后应判 clean
  3. 导出目录清零 → auto 重建 → 导出函数数应恢复
"""
import json
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
DOCTOR = os.path.join(HERE, "pe_doctor.py")
RESTORE = os.path.join(HERE, "pe_restore.py")
SAMPLES = os.path.join(HERE, "samples")
SRC = r"C:\Windows\System32\advapi32.dll"

os.makedirs(SAMPLES, exist_ok=True)


def run(cmd):
    return subprocess.run([PY] + cmd, capture_output=True,
                          encoding="utf-8", errors="replace")


def diag(path):
    r = run([DOCTOR, "diagnose", path, "--json"])
    return json.loads(r.stdout)


def sec_of(rep, name):
    return next((s for s in rep["sections"] if s["name"] == name), None)


def main():
    results = []
    orig = open(SRC, "rb").read()

    # ---------- 场景 1: brute-xor ----------
    print("=" * 66)
    print("场景 1: XOR 加密 → 爆破密钥 → 应用")
    print("=" * 66)

    KEY = 0x5A
    # 用 .rdata 测，因为数据节的判据是"可打印率"，与代码节互补
    d = bytearray(orig)
    e_lfanew = struct.unpack_from("<I", orig, 0x3C)[0]
    coff = e_lfanew + 4
    optsize = struct.unpack_from("<H", orig, coff + 16)[0]
    nsec = struct.unpack_from("<H", orig, coff + 2)[0]
    opt = coff + 20
    sec_off = opt + optsize
    target = None
    for i in range(nsec):
        o = sec_off + i * 40
        nm = orig[o:o + 8].rstrip(b"\0").decode("latin-1")
        vs, va, rs, rp = struct.unpack_from("<IIII", orig, o + 8)
        if nm == ".text":
            target = (nm, rs, rp)
            break

    if not target:
        print("找不到 .text")
        return 2
    nm, rs, rp = target
    for i in range(rp, min(rp + rs, len(d))):
        d[i] ^= KEY

    p_enc = os.path.join(SAMPLES, "E1_xor_text.dll")
    open(p_enc, "wb").write(bytes(d))

    before = diag(p_enc)
    tb = sec_of(before, ".text")
    print(f"加密后 .text: 熵={tb['entropy']} 反汇编={tb['disasm_ratio']}")

    # 爆破
    r = run([RESTORE, "brutexor", p_enc, "--section", ".text", "--top", "3",
             "--apply", "-o", os.path.join(SAMPLES, "E2_xor_fixed.dll")])
    print(r.stdout.strip()[-1200:] if r.stdout else "(无输出)")

    fixed_path = os.path.join(SAMPLES, "E2_xor_fixed.dll")
    ok1 = False
    if os.path.isfile(fixed_path):
        after = diag(fixed_path)
        ta = sec_of(after, ".text")
        ok1 = ta["disasm_ratio"] > 0.90
        print(f"\n恢复后 .text: 熵={ta['entropy']} 反汇编={ta['disasm_ratio']}")
        if ok1:
            same = open(fixed_path, "rb").read() == orig
            print(f"  与原件字节完全一致: {same}")
    print(f"\n[场景1] {'PASS' if ok1 else 'FAIL'}  "
          f"反汇编 {tb['disasm_ratio']} → {ta['disasm_ratio'] if os.path.isfile(fixed_path) else '?'}")
    results.append(ok1)

    # ---------- 场景 2: auto 移植 ----------
    print()
    print("=" * 66)
    print("场景 2: auto 自动移植（有正常件）")
    print("=" * 66)
    base = os.path.join(SAMPLES, "E0_good.dll")
    open(base, "wb").write(orig)

    out2 = os.path.join(SAMPLES, "E3_auto_restored.dll")
    r = run([RESTORE, "auto", p_enc, base, "-o", out2])
    print(r.stdout.strip()[-1500:] if r.stdout else r.stderr[:600])

    ok2 = False
    if os.path.isfile(out2):
        af = diag(out2)
        fatal = [f for f in af["findings"] if f["severity"] == "fatal"]
        ta2 = sec_of(af, ".text")
        identical = open(out2, "rb").read() == orig
        ok2 = len(fatal) == 0 and identical
        print(f"\n恢复后: 阻断问题={len(fatal)} .text反汇编={ta2['disasm_ratio']} "
              f"与原件一致={identical}")
    print(f"[场景2] {'PASS' if ok2 else 'FAIL'}")
    results.append(ok2)

    # ---------- 场景 3: 导出目录重建 ----------
    print()
    print("=" * 66)
    print("场景 3: 导出目录被清零 → auto 重建")
    print("=" * 66)
    d3 = bytearray(orig)
    magic = struct.unpack_from("<H", orig, opt)[0]
    dd_off = opt + (112 if magic == 0x20B else 96)
    struct.pack_into("<II", d3, dd_off, 0, 0)
    p3 = os.path.join(SAMPLES, "E4_no_export.dll")
    open(p3, "wb").write(bytes(d3))

    b3 = diag(p3)
    print(f"清零后导出数: {len(b3['exports'])}")
    fatal3 = [f["code"] for f in b3["findings"] if f["severity"] == "fatal"]
    print(f"诊断: {fatal3}")

    out3 = os.path.join(SAMPLES, "E5_export_restored.dll")
    r = run([RESTORE, "auto", p3, base, "-o", out3])
    print(r.stdout.strip()[-1500:] if r.stdout else r.stderr[:600])

    ok3 = False
    if os.path.isfile(out3):
        a3 = diag(out3)
        fatal_a = [f for f in a3["findings"] if f["severity"] == "fatal"]
        ok3 = len(fatal_a) == 0 and len(a3["exports"]) > 800
        print(f"\n恢复后: 导出={len(a3['exports'])} 阻断问题={len(fatal_a)}")
    print(f"[场景3] {'PASS' if ok3 else 'FAIL'}")
    results.append(ok3)

    print()
    print("=" * 66)
    print(f"PASSED {sum(results)}/{len(results)}")
    print("=" * 66)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
