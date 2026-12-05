"""Recover the inlined driver-read graph of a function (sub_D7448 call sites).

Chain semantics: each read lands in a temp slot; loading that slot and adding an
offset produces the address of the next read, i.e. Rk+0xOFF.

Output line:  addr  R|W  src  -> Rk  size=N
"""
import sys, re, capstone

PATH = r'D:\workspace\Nian\payload.bin'
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = True
md.skipdata = True

GLOBALS = {
    0x2249C58: 'GAMECORE',
    0x2249C50: 'IL2CPP',
    0x2249C60: 'BASE60',
    0x2216B28: 'P_B28',
    0x2216B50: 'P_B50',
    0x2216B88: 'P_B88',
}
READ, WRITE = 0xD7448, 0xD75F8


def norm(r):
    if r and r[0] == 'w' and r[1:].isdigit():
        return 'x' + r[1:]
    return r


def ops(ins):
    out = []
    for op in ins.operands:
        if op.type == capstone.arm64.ARM64_OP_IMM:
            out.append(('imm', op.imm))
        elif op.type == capstone.arm64.ARM64_OP_REG:
            out.append(('reg', norm(ins.reg_name(op.reg))))
        elif op.type == capstone.arm64.ARM64_OP_MEM:
            out.append(('mem', norm(ins.reg_name(op.mem.base)) if op.mem.base else None,
                        op.mem.disp))
    return out


def shifted(ins):
    m = re.search(r',\s*lsl\s*#(\d+)', ins.op_str)
    return int(m.group(1)) if m else 0


def main():
    start, end = int(sys.argv[1], 0), int(sys.argv[2], 0)
    d = open(PATH, 'rb').read()
    prov = {}
    slot_read = {}
    n = [0]
    out = []
    for ins in md.disasm(d[start:end], start):
        m, o = ins.mnemonic, ops(ins)
        if m == 'adrp' and len(o) == 2 and o[0][0] == 'reg' and o[1][0] == 'imm':
            prov[o[0][1]] = ('page', o[1][1])
        elif m in ('ldr', 'ldrb', 'ldrh', 'ldrsw', 'ldur') and len(o) == 2 and o[0][0] == 'reg' and o[1][0] == 'mem':
            rd, base, disp = o[0][1], o[1][1], o[1][2]
            src = prov.get(base)
            if isinstance(src, tuple) and src[0] == 'page':
                prov[rd] = ('g', GLOBALS.get(src[1] + disp, 'G%X' % (src[1] + disp)))
            elif base == 'sp':
                prov[rd] = ('v', slot_read.get(disp, 'S%X' % disp), 0)
            else:
                prov[rd] = ('?', ins.address)
        elif m == 'add' and len(o) == 3 and o[0][0] == 'reg':
            rd = o[0][1]
            a = prov.get(o[1][1]) if o[1][0] == 'reg' else ('imm', o[1][1])
            k = o[2][1] << shifted(ins) if o[2][0] == 'imm' else None
            b = prov.get(o[2][1]) if o[2][0] == 'reg' else None
            if o[1][0] == 'reg' and o[1][1] == 'sp' and k is not None:
                prov[rd] = ('e', 'S%X' % k, 0)
            elif isinstance(a, tuple) and a[0] in ('g', 'v') and k is not None:
                prov[rd] = ('e', a[1], (a[2] if a[0] == 'v' else 0) + k)
            elif isinstance(a, tuple) and a[0] == 'e' and k is not None:
                prov[rd] = ('e', a[1], a[2] + k)
            elif isinstance(a, tuple) and a[0] == 'e' and isinstance(b, tuple) and b[0] == 'c':
                prov[rd] = ('e', a[1], a[2] + b[1])
            elif isinstance(a, tuple) and a[0] in ('g', 'v') and isinstance(b, tuple) and b[0] == 'c':
                prov[rd] = ('e', a[1], (a[2] if a[0] == 'v' else 0) + b[1])
            elif isinstance(a, tuple) and a[0] == 'imm' and b is None:
                prov[rd] = ('c', a[1] << shifted(ins))
            else:
                prov[rd] = ('?', ins.address)
        elif m == 'mov' and len(o) == 2 and o[0][0] == 'reg':
            if o[1][0] == 'reg':
                prov[o[0][1]] = prov.get(o[1][1], ('?', ins.address))
            else:
                prov[o[0][1]] = ('c', o[1][1])
        elif m == 'movz' and len(o) == 2:
            prov[o[0][1]] = ('c', o[1][1] << shifted(ins))
        elif m == 'movk' and len(o) >= 2:
            cur = prov.get(o[0][1])
            if isinstance(cur, tuple) and cur[0] == 'c':
                prov[o[0][1]] = ('c', cur[1] | (o[1][1] << shifted(ins)))
        elif m == 'bl' and o and o[0][0] == 'imm' and o[0][1] in (READ, WRITE):
            a1, a2, a3 = prov.get('x1'), prov.get('x2'), prov.get('x3')
            dst = None
            if isinstance(a2, tuple) and a2[0] == 'e' and a2[1].startswith('S'):
                dst = int(a2[1][1:], 16) + a2[2]
            src = '?'
            if isinstance(a1, tuple) and a1[0] == 'e':
                src = '%s+0x%X' % (a1[1], a1[2])
            elif isinstance(a1, tuple) and a1[0] in ('g', 'v'):
                src = a1[1]
            sz = a3[1] if isinstance(a3, tuple) and a3[0] == 'c' else '?'
            n[0] += 1
            tag = 'R%d' % n[0]
            if dst is not None:
                slot_read[dst] = tag
                out.append('%08x %s %-22s -> %-4s size=%s [slot 0x%X]' % (
                    ins.address, 'R' if o[0][1] == READ else 'W', src, tag, sz, dst))
    print('\n'.join(out))
    print('calls:', len(out))


if __name__ == '__main__':
    main()
