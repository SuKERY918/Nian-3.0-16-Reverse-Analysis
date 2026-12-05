import sys, re, struct
d = open(sys.argv[1],'rb').read()
start, end = 0x1e00000, 0x1e4de50

for pat, name in [(b'PK\x01\x02','CD'), (b'PK\x05\x06','EOCD'), (b'PK\x03\x04','LFH'), (b'PK\x07\x08','DD')]:
    hits=[m.start() for m in re.finditer(re.escape(pat), d)]
    print(name, len(hits), [hex(x) for x in hits[:40]])

# try EOCD parse
for m in re.finditer(re.escape(b'PK\x05\x06'), d):
    off=m.start()
    if not (start <= off < end+0x100000): continue
    eocd=d[off:off+22]
    if len(eocd)<22: continue
    sig, disk, cddisk, n1, n2, cdsize, cdoff, clen = struct.unpack('<IHHHHIIH', eocd)
    print("EOCD @0x%x n=%d cdsize=0x%x cdoff=0x%x comment=%d" % (off, n2, cdsize, cdoff, clen))
    # zip start = off - cdsize - cdoff (approx, ignoring comment)
    zstart = off - cdsize - cdoff
    print("  => zip starts at 0x%x, archive size 0x%x" % (zstart, off + 22 + clen - zstart))
    print("  bytes at start:", d[zstart:zstart+8].hex())
    if clen and clen < 4096:
        print("  comment:", d[off+22:off+22+clen])
