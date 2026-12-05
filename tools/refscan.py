import sys, struct, capstone

PATH = r'D:\workspace\Nian\payload.bin'
BASE = 0               # base LOAD: file_off == vaddr (up to 0x1e8d0b4)
TEXT_START, TEXT_END = 0xcc830, 0x3e1698


def main():
    target = int(sys.argv[1], 0)
    span = int(sys.argv[2]) if len(sys.argv) > 2 else 6
    d = open(PATH, 'rb').read()
    code = d[TEXT_START - BASE:TEXT_END - BASE]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    insns = list(md.disasm(code, TEXT_START))
    hits = []
    for i, ins in enumerate(insns):
        if ins.mnemonic != 'adrp' or not ins.operands:
            continue
        try:
            if ins.operands[1].imm != (target & ~0xfff):
                continue
        except Exception:
            continue
        page = target & ~0xfff
        for j in range(i + 1, min(i + 4, len(insns))):
            n = insns[j]
            off = None
            if n.mnemonic == 'add' and len(n.operands) == 3:
                try:
                    off = n.operands[2].imm
                except Exception:
                    off = None
            elif n.mnemonic in ('ldr', 'ldrb', 'ldrh', 'ldrsw', 'str', 'strb', 'strh') and '#' in n.op_str:
                parts = n.op_str.split('#')
                if len(parts) > 1:
                    try:
                        off = int(parts[-1].strip('] '), 0)
                    except Exception:
                        off = None
            if off == (target - page):
                ctx = []
                for k in range(max(0, j - 1), min(len(insns), j + span)):
                    m = insns[k]
                    ctx.append('%08x %-8s %s' % (m.address, m.mnemonic, m.op_str))
                hits.append((n.address, ctx))
                break
    out = []
    for a, ctx in hits:
        out.append('--- %08x ---' % a)
        out.extend(ctx)
    print('\n'.join(out))
    print('hits:', len(hits))


if __name__ == '__main__':
    main()
