import struct, sys, json, os

d = open('payload.bin', 'rb').read()

def off(va):
    return va - 0x4000 if va >= 0x1ea0000 else va

EH_HDR = 0x1e4de50
h = d[off(EH_HDR):off(EH_HDR)+8]
ver, ehf_enc, cnt_enc, tbl_enc = h[0], h[1], h[2], h[3]
p = off(EH_HDR) + 4
eh_frame_ptr = struct.unpack_from('<i', d, p)[0] + EH_HDR + 4
p += 4
cnt = struct.unpack_from('<I', d, p)[0]
p += 4
base = EH_HDR
funcs = []
for i in range(cnt):
    s_off = struct.unpack_from('<i', d, p)[0]
    f_off = struct.unpack_from('<i', d, p+4)[0]
    p += 8
    start = EH_HDR + s_off
    fde = base + f_off
    q = off(fde)
    length = struct.unpack_from('<I', d, q)[0]
    cie_off = struct.unpack_from('<I', d, q+4)[0]
    s2 = struct.unpack_from('<i', d, q+8)[0]
    rng = struct.unpack_from('<I', d, q+12)[0]
    fn_start = fde + 8 + s2
    funcs.append((fn_start, rng, fde))
print('fde_count', cnt, 'eh_frame_ptr', hex(eh_frame_ptr), 'ver', ver, 'enc', hex(ehf_enc), hex(cnt_enc), hex(tbl_enc))
funcs.sort()
bad = [f for f in funcs if f[0] + f[1] > 0x3e1698 or f[1] == 0]
print('bad', len(bad), bad[:5])
os.makedirs('extract', exist_ok=True)
with open('extract/funcs.tsv', 'w') as f:
    for s, r, fde in funcs:
        f.write('%x\t%x\t%x\n' % (s, s+r, fde))
print('total', len(funcs), 'text range', hex(funcs[0][0]), hex(max(s+r for s, r, _ in funcs)))
import collections
sizes = collections.Counter()
for s, r, _ in funcs:
    if r < 64: sizes['<64'] += 1
    elif r < 256: sizes['64-256'] += 1
    elif r < 1024: sizes['256-1K'] += 1
    elif r < 4096: sizes['1K-4K'] += 1
    else: sizes['>4K'] += 1
print(dict(sizes))
