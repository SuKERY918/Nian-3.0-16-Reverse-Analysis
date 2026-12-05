import sys, re, collections
from elftools.elf.elffile import ELFFile

path = sys.argv[1]
f = open(path, 'rb')
e = ELFFile(f)

d = open(path,'rb').read()

def hexdump(off, n=256):
    b = d[off:off+n]
    for i in range(0, len(b), 16):
        row = b[i:i+16]
        print("%08x  %-48s %s" % (off+i, ' '.join('%02x'%x for x in row), ''.join(chr(x) if 32<=x<127 else '.' for x in row)))

print("== head of .rodata (file off 0x3e16a0) ==")
hexdump(0x3e16a0, 256)
print("== 0x11e16a0 ==")
hexdump(0x11e16a0, 256)
print("== 0x13e16a0 ==")
hexdump(0x13e16a0, 512)
print("== head of .data (file off 0x1ea0000) ==")
hexdump(0x1ea0000, 256)
print("== .data.rel.ro ==")
hexdump(0x1e91630, 256)

print("\n== embedded magic scan ==")
pats = {
 b'\x7fELF': 'ELF',
 b'PK\x03\x04': 'ZIP',
 b'\x1f\x8b\x08': 'GZIP',
 b'dex\n': 'DEX',
 b'\x89PNG': 'PNG',
 b'// Copyright': 'copyright',
 b'JNI_OnLoad': 'JNI_OnLoad',
}
for pat, name in pats.items():
    idxs = [m.start() for m in re.finditer(re.escape(pat), d)]
    print(name, len(idxs), [hex(i) for i in idxs[:20]])
