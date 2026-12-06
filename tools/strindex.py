"""建立全局「字符串地址 → 文本 → 引用函数」索引。

用法：
    python tools/strindex.py            # 生成 extract/strindex.json 与 extract/strindex.tsv

扫描 .text 全段，跟踪 adrp+add 的页内引用，遇到寄存器被其他指令改写即失效。
字符串池：0x3E16A0-0x3E7500、0x1E4D000-0x1E4DE50。
"""

import bisect
import json
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

D = open("payload.bin", "rb").read()

PHOFF = struct.unpack_from("<Q", D, 0x20)[0]
PHNUM = struct.unpack_from("<H", D, 0x38)[0]
PHSZ = struct.unpack_from("<H", D, 0x36)[0]
SEGS = []
for i in range(PHNUM):
    o = PHOFF + i * PHSZ
    t = struct.unpack_from("<I", D, o)[0]
    off, va, pa, fs, ms, al = struct.unpack_from("<QQQQQQ", D, o + 8)
    if t == 1:
        SEGS.append((va, fs, off))


def v2o(va):
    for base, size, off in SEGS:
        if base <= va < base + size:
            return off + va - base
    return None


POOLS = [(0x3E16A0, 0x3E7500), (0x1E4D000, 0x1E4DE50)]
TEXT_S, TEXT_E = 0xCC830, 0x3E1698

FUNCS = []
for line in open("extract/funcs.tsv"):
    a, b, _ = line.split("\t")
    FUNCS.append((int(a, 16), int(b, 16)))
STARTS = [f[0] for f in FUNCS]


def find_fn(a):
    i = bisect.bisect_right(STARTS, a) - 1
    if i >= 0 and FUNCS[i][0] <= a < FUNCS[i][1]:
        return FUNCS[i][0]
    return None


def in_pool(a):
    return any(s <= a < e for s, e in POOLS)


def cstr(a):
    o = v2o(a)
    if o is None:
        return ""
    e = D.find(b"\0", o)
    if e < 0 or e - o > 600:
        e = min(len(D), o + 600)
    return D[o:e].decode("utf-8", "replace")


def main():
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    regs = {}
    hits = {}
    for ins in md.disasm(D[TEXT_S:TEXT_E], TEXT_S):
        m = ins.mnemonic
        ops = ins.operands
        chain = (m in ("add", "ldr", "ldrb", "ldrh", "ldrsw", "str", "strb", "cmp", "mov")
                 and len(ops) >= 3 and ops[0].type == ARM64_OP_REG
                 and ops[1].type == ARM64_OP_REG and ops[0].reg == ops[1].reg)
        if m == "adrp" and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
            regs[ops[0].reg] = ops[1].imm
            continue
        if not chain:
            if ops and ops[0].type == ARM64_OP_REG:
                regs.pop(ops[0].reg, None)
            continue
        if len(ops) >= 3 and ops[2].type == ARM64_OP_IMM and ops[2].imm >= 0:
            base = regs.get(ops[1].reg)
            if base is not None and in_pool(base + ops[2].imm):
                hits.setdefault(base + ops[2].imm, set()).add(find_fn(ins.address) or 0)
        elif m in ("ldr", "ldrb", "ldrh", "ldrsw", "str", "strb") and len(ops) >= 2 \
                and ops[1].type == ARM64_OP_MEM and ops[1].mem.base == ops[1].reg:
            base = regs.get(ops[1].reg)
            if base is not None and in_pool(base + ops[1].mem.disp):
                hits.setdefault(base + ops[1].mem.disp, set()).add(find_fn(ins.address) or 0)

    out = {}
    for addr in sorted(hits):
        out["%x" % addr] = {"text": cstr(addr), "funcs": sorted("%x" % f for f in hits[addr])}

    with open("extract/strindex.json", "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=0)
    with open("extract/strindex.tsv", "w", encoding="utf-8") as fh:
        for addr, rec in out.items():
            fh.write("%s\t%s\t%s\n" % (addr, ",".join(rec["funcs"]), rec["text"].replace("\t", " ").replace("\n", "\\n")))
    print("strings:", len(out), "funcs:", len({f for r in out.values() for f in r["funcs"]}))


if __name__ == "__main__":
    main()
