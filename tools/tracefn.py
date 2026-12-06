"""按地址顺序打印一个函数内的调用/字符串引用流，用于重建控制流与 UI 文案顺序。

用法：
    python tools/tracefn.py 0xDF9F0 [end] > out.txt

输出列：<addr>\t<kind>\t<detail>，kind ∈ call/blr/str/strp。
"""

import bisect
import struct
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

D = open("payload.bin", "rb").read()
FUNCS = []
for line in open("extract/funcs.tsv"):
    a, b, _ = line.split("\t")
    FUNCS.append((int(a, 16), int(b, 16)))
STARTS = [f[0] for f in FUNCS]
NAMES = {}
try:
    for line in open("extract/ida_funcs.txt"):
        p = line.rstrip("\n").split("\t")
        if len(p) >= 2:
            NAMES[int(p[0], 16)] = p[1]
except FileNotFoundError:
    pass

POOLS = [(0x3E16A0, 0x3E7500), (0x1E4D000, 0x1E4DE50)]
MD = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
MD.detail = True


def find_fn(a):
    i = bisect.bisect_right(STARTS, a) - 1
    if i >= 0 and FUNCS[i][0] <= a < FUNCS[i][1]:
        return FUNCS[i]
    return None


def cstr(a):
    n = D.find(b"\0", a)
    if n < 0 or n - a > 400:
        n = min(len(D), a + 400)
    return D[a:n].decode("utf-8", "replace").replace("\n", "\\n").replace("\t", " ")


def in_pool(a):
    return any(s <= a < e for s, e in POOLS)


def main():
    args = [a for i, a in enumerate(sys.argv) if not (a == "-o" or (i and sys.argv[i - 1] == "-o"))]
    start = int(args[1], 16)
    end = int(args[2], 16) if len(args) > 2 else find_fn(start)[1]
    adrp = {}
    pos = start
    while pos < end:
        ins = next(MD.disasm(D[pos:pos + 4], pos), None)
        if ins is None:
            pos += 4
            continue
        pos = ins.address + ins.size
        ops = ins.operands
        m = ins.mnemonic
        chain = (m in ("add", "ldr") and len(ops) >= 3 and ops[0].type == ARM64_OP_REG
                 and ops[1].type == ARM64_OP_REG and ops[0].reg == ops[1].reg)
        if not chain and m != "adrp" and ops and ops[0].type == ARM64_OP_REG:
            adrp.pop(ops[0].reg, None)
        if m == "bl" and ops and ops[0].type == ARM64_OP_IMM:
            t = ops[0].imm
            print("%x\tcall\t%x\t%s" % (ins.address, t, NAMES.get(t, "")))
        elif m == "blr":
            print("%x\tblr\t%s" % (ins.address, ins.op_str))
        elif m == "adrp" and len(ops) == 2 and ops[1].type == ARM64_OP_IMM:
            adrp[ops[0].reg] = ops[1].imm
        elif chain:
            base = adrp.get(ops[1].reg)
            if base is None:
                continue
            if ops[2].type == ARM64_OP_IMM and ops[2].imm >= 0:
                t = base + ops[2].imm
                if in_pool(t):
                    print('%x\tstr\t%x\t"%s"' % (ins.address, t, cstr(t)))
            elif ops[2].type == ARM64_OP_MEM and ops[2].mem.base == ops[1].reg:
                t = base + ops[2].mem.disp
                if in_pool(t):
                    print('%x\tstrp\t%x\t"%s"' % (ins.address, t, cstr(t)))


if __name__ == "__main__":
    out = sys.argv[sys.argv.index("-o") + 1] if "-o" in sys.argv else None
    if out:
        sys.stdout = open(out, "w", encoding="utf-8")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
    main()
