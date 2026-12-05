import struct, bisect, sys, re
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

d = open('payload.bin', 'rb').read()
def off(va):
    return va - 0x4000 if va >= 0x1ea0000 else va

TEXT_S, TEXT_E = 0xcc830, 0x3e1698
funcs = []
for line in open('extract/funcs.tsv'):
    s, e, _ = line.split('\t')
    funcs.append((int(s, 16), int(e, 16)))
starts = [f[0] for f in funcs]

def find_fn(a):
    i = bisect.bisect_right(starts, a) - 1
    if i >= 0 and funcs[i][0] <= a < funcs[i][1]:
        return funcs[i]
    return None

POOLS = [(0x3e16a0, 0x3e7500), (0x1e4d000, 0x1e4de50), (0x3e2863, 0x3e2900)]

def in_pool(a):
    for s, e in POOLS:
        if s <= a < e:
            return True
    return False

md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True
code = d[TEXT_S:TEXT_E]
regs = {}
hits = {}
for ins in md.disasm(code, TEXT_S):
    m = ins.mnemonic
    if m == 'adrp' and len(ins.operands) == 2 and ins.operands[0].type == ARM64_OP_REG and ins.operands[1].type == ARM64_OP_IMM:
        regs[ins.operands[0].reg] = ins.operands[1].imm
    elif m in ('add', 'ldr', 'ldrb', 'ldrh', 'ldrsw', 'str', 'strb', 'cmp', 'mov', 'adr') and len(ins.operands) >= 2:
        op0 = ins.operands[0]
        if op0.type != ARM64_OP_REG:
            continue
        src = None
        if len(ins.operands) >= 3 and ins.operands[1].type == ARM64_OP_REG and ins.operands[2].type == ARM64_OP_IMM:
            if ins.operands[1].reg == op0.reg and ins.operands[2].imm >= 0:
                src = regs.get(op0.reg)
                if src is not None:
                    a = src + ins.operands[2].imm
                    if in_pool(a):
                        hits.setdefault(find_fn(ins.address) or (0, 0), set()).add(a)
        elif len(ins.operands) == 2 and ins.operands[1].type == ARM64_OP_MEM and ins.operands[1].mem.base in regs:
            a = regs[ins.operands[1].mem.base] + ins.operands[1].mem.disp
            if in_pool(a):
                hits.setdefault(find_fn(ins.address) or (0, 0), set()).add(a)
    elif m == 'bl':
        if len(ins.operands) == 1 and ins.operands[0].type == ARM64_OP_IMM:
            regs = {}
            continue
    if m in ('ret', 'b', 'br', 'blr', 'b.eq', 'b.ne', 'cbz', 'cbnz', 'tbz', 'tbnz') and m != 'b':
        pass
print('functions referencing pools:', len(hits))
# dump strings per function
def cstr(a):
    o = off(a)
    e = d.find(b'\0', o)
    return d[o:e]
rows = []
for (fs, fe), addrs in hits.items():
    strs = []
    for a in sorted(addrs):
        s = cstr(a)
        try:
            s = s.decode('utf-8')
        except Exception:
            s = repr(s)
        strs.append(s)
    rows.append((fs, fe, strs))
rows.sort()
with open('extract/fn_strings.tsv', 'w', encoding='utf-8') as f:
    for fs, fe, strs in rows:
        f.write('%x\t%x\t%s\n' % (fs, fe, ' | '.join(x.replace('\t', ' ') for x in strs)))
print('wrote extract/fn_strings.tsv')
