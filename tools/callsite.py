import sys, capstone, re

PATH = r'D:\workspace\Nian\payload.bin'
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = True
md.skipdata = True


def load():
    return open(PATH, 'rb').read()


def insns(start, end, d):
    return list(md.disasm(d[start:end], start))


def main():
    start = int(sys.argv[1], 0)
    end = int(sys.argv[2], 0)
    target = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0xd7448
    nwin = int(sys.argv[4]) if len(sys.argv) > 4 else 8
    d = load()
    lst = insns(start, end, d)
    for i, ins in enumerate(lst):
        if ins.mnemonic == 'bl' and ins.operands and ins.operands[0].imm == target:
            lo = max(0, i - nwin)
            ctx = ['%08x %-8s %s' % (m.address, m.mnemonic, m.op_str) for m in lst[lo:i + 1]]
            print('=== call at %08x ===' % ins.address)
            print('\n'.join(ctx))


if __name__ == '__main__':
    main()
