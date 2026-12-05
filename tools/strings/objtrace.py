import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

d = open("payload.bin", "rb").read()


def foff(va):
    return va - 0x4000 if va >= 0x1EA0000 else va


md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True
TEXT_S, TEXT_E = 0xCC830, 0x3E1698
insns = list(md.disasm(d[TEXT_S:TEXT_E], TEXT_S))

targets = [int(x, 16) for x in sys.argv[1:]]
WINDOW = 46

hits = []
for i, ins in enumerate(insns):
    if ins.mnemonic != "adrp" or len(ins.operands) != 2:
        continue
    if ins.operands[1].imm not in {t & ~0xFFF for t in targets}:
        continue
    if i + 1 < len(insns) and insns[i + 1].mnemonic == "add" and len(insns[i + 1].operands) == 3:
        add = insns[i + 1]
        if add.operands[1].type == 1 and md.reg_name(add.operands[1].reg) == md.reg_name(ins.operands[0].reg) and add.operands[2].type == 2:
            va = ins.operands[1].imm + add.operands[2].imm
            if va in targets:
                hits.append(i)

for h in hits:
    ins = insns[h]
    page = ins.operands[1].imm
    print(f"\n===== ref at {ins.address:#x} to {page + insns[h+1].operands[2].imm:#x}")
    for j in range(h, min(h + WINDOW, len(insns))):
        x = insns[j]
        print(f"{x.address:06X}: {x.mnemonic:<8} {x.op_str}")
