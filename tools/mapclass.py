import sys, math, collections
d = open(sys.argv[1],'rb').read()

def ent(b):
    c = collections.Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def printable_ratio(b):
    return sum(1 for x in b if 32<=x<127 or x in (9,10,13))/len(b)

start = int(sys.argv[2],0); end = int(sys.argv[3],0); step = int(sys.argv[4],0) if len(sys.argv)>4 else 0x1000

run = None
for off in range(start, end, step):
    b = d[off:off+step]
    e = ent(b); p = printable_ratio(b)
    cls = 'STR' if (p>0.85 and e<6.5) else ('CODE' if 6.0<e<7.3 else 'ENC')
    if run and run[0]==cls and off == run[2]:
        run = (cls, run[1], off+len(b), run[3]+1)
    else:
        if run: print("%-5s 0x%08x..0x%08x  blocks=%d" % run)
        run = (cls, off, off+len(b), 1)
if run: print("%-5s 0x%08x..0x%08x  blocks=%d" % run)
