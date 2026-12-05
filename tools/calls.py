import sys, bisect, struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG, ARM64_OP_MEM

d = open('payload.bin', 'rb').read()
def off(va):
    return va - 0x4000 if va >= 0x1ea0000 else va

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

# names from IDA export if present
names = {}
try:
    for line in open('extract/ida_funcs.txt'):
        a, n, s = line.rstrip('\n').split('\t')
        names[int(a, 16)] = (n, int(s))
except FileNotFoundError:
    pass

strs = {}
try:
    for line in open('extract/fn_strings.tsv', encoding='utf-8', errors='replace'):
        p = line.split('\t', 2)
        if len(p) == 3:
            strs[int(p[0], 16)] = p[2][:160]
except Exception:
    pass

def cstr(a):
    o = a
    z = d.find(b'\0', o)
    return d[o:z]

POOLS = [(0x3e16a0, 0x3e7500), (0x1e4d000, 0x1e4de50)]
def in_pool(a):
    for s, e in POOLS:
        if s <= a < e:
            return True
    return False

md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True

def scan(s, e):
    regs = {}
    calls = {}
    vcalls = 0
    strrefs = []
    for ins in md.disasm(d[s:e], s):
        m = ins.mnemonic
        if m == 'adrp' and len(ins.operands) == 2 and ins.operands[1].type == ARM64_OP_IMM:
            regs[ins.operands[0].reg] = ins.operands[1].imm
        elif m in ('add', 'ldr') and len(ins.operands) >= 3 and ins.operands[1].type == ARM64_OP_REG and ins.operands[2].type == ARM64_OP_IMM and ins.operands[2].imm >= 0:
            src = regs.get(ins.operands[1].reg)
            if src is not None and in_pool(src + ins.operands[2].imm):
                strrefs.append((ins.address, src + ins.operands[2].imm))
        elif m == 'bl' and ins.operands and ins.operands[0].type == ARM64_OP_IMM:
            t = ins.operands[0].imm
            calls[t] = calls.get(t, 0) + 1
        elif m == 'blr':
            vcalls += 1
    return calls, vcalls, strrefs

if __name__ == '__main__':
    s = int(sys.argv[1], 16)
    e = int(sys.argv[2], 16) if len(sys.argv) > 2 else find_fn(s)[1]
    calls, vcalls, strrefs = scan(s, e)
    print('range %x-%x  BL=%d unique, BLR=%d' % (s, e, len(calls), vcalls))
    for t, n in sorted(calls.items()):
        f = find_fn(t)
        print('  call %x x%d  %s %s' % (t, n, names.get(t, ('', 0))[0], f and ('span %x-%x' % f)))
    for a, t in strrefs:
        try:
            print('  str %x -> %s' % (a, cstr(t).decode('utf-8', 'replace')[:120]))
        except Exception:
            pass
