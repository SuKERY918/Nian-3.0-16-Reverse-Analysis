import collections
import pathlib
import struct

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG

d = pathlib.Path("payload.bin").read_bytes()

def off(va):
    return va - 0x4000 if va >= 0x1EA0000 else va

TEXT_S, TEXT_E = 0xCC830, 0x3E1698
RESOLVER = 0x303258
code = d[TEXT_S:TEXT_E]
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True
insns = list(md.disasm(code, TEXT_S))

page = {}
targets = collections.Counter()
detail = collections.defaultdict(list)
for i, ins in enumerate(insns):
    m = ins.mnemonic
    ops = ins.operands
    if m == "adrp" and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
        page[ops[0].reg] = ops[1].imm
    elif m == "add" and len(ops) == 3 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_REG and ops[2].type == ARM64_OP_IMM:
        if ops[0].reg == ops[1].reg and ops[0].reg in page and ops[2].imm >= 0:
            page[ops[0].reg] = page[ops[0].reg] + ops[2].imm
    elif m == "bl" and ops and ops[0].type == ARM64_OP_IMM and ops[0].imm == RESOLVER:
        tgt = None
        for j in range(max(0, i - 4), i):
            p = insns[j]
            for op in p.operands:
                if op.type == ARM64_OP_REG and op.reg in page and 0x2040000 <= page[op.reg] < 0x2050000:
                    tgt = page[op.reg]
        if tgt is not None:
            targets[tgt] += 1
            detail[tgt].append(ins.address)

print("distinct bss objects:", len(targets))
for a, c in sorted(targets.items()):
    print(f"{a:#x} calls={c} first={detail[a][:3]}")
