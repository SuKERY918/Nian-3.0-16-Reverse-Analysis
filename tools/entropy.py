import sys, re, math, collections
from elftools.elf.elffile import ELFFile

path = sys.argv[1]
f = open(path, 'rb')
e = ELFFile(f)

def sec(name):
    s = e.get_section_by_name(name)
    if not s:
        return None, 0
    off = s['sh_offset']
    data = s.data()
    return data, s['sh_addr']

def entropy(b):
    if not b:
        return 0
    c = collections.Counter(b)
    n = len(b)
    return -sum((v/n) * math.log2(v/n) for v in c.values())

for name in ['.text', '.rodata', '.data', '.data.rel.ro']:
    d, a = sec(name)
    if d is None:
        continue
    print("== %s size=0x%x addr=0x%x entropy=%.3f ==" % (name, len(d), a, entropy(d)))
    step = 0x100000 if len(d) > 4*1024*1024 else 0x40000
    for i in range(0, len(d), step):
        chunk = d[i:i+step]
        ent = entropy(chunk)
        if name == '.rodata' or ent > 7.2 or ent < 3.0:
            print("  0x%08x..0x%08x ent=%.2f" % (a+i, a+i+len(chunk), ent))
