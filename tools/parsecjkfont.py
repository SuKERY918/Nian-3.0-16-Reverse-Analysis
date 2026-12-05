import struct

data = open(r"D:\workspace\Nian\payload.bin", "rb").read()
off = 0x1360A68
n = struct.unpack(">H", data[off + 4:off + 6])[0]
print("sfnt ok, tables:", n)
tables = {}
for k in range(n):
    rec = data[off + 12 + 16 * k: off + 28 + 16 * k]
    tag = rec[:4].decode("latin1")
    csum, toff, tlen = struct.unpack(">III", rec[4:16])
    tables[tag] = (off + toff, tlen)
    print(f"  {tag} off={toff:#x} len={tlen} ({tlen/1024:.1f} KiB)")

if "maxp" in tables:
    p, _ = tables["maxp"]
    print("numGlyphs:", struct.unpack(">H", data[p + 4:p + 6])[0])
if "head" in tables:
    p, _ = tables["head"]
    print("unitsPerEm:", struct.unpack(">H", data[p + 18:p + 20])[0], "created", struct.unpack(">q", data[p + 20:p + 28])[0])
if "name" in tables:
    p, ln = tables["name"]
    fmt, count, strOff = struct.unpack(">HHH", data[p:p + 6])
    print("name fmt", fmt, "count", count)
    seen = set()
    for j in range(count):
        pid, eid, lid, nid, slen, soff = struct.unpack(">HHHHHH", data[p + 6 + 12 * j: p + 18 + 12 * j])
        if (pid, nid) in seen:
            continue
        seen.add((pid, nid))
        raw = data[p + strOff + soff: p + strOff + soff + slen]
        if pid in (0, 3):
            try:
                txt = raw.decode("utf-16-be")
            except UnicodeDecodeError:
                continue
        else:
            txt = raw.decode("latin1", "replace")
        if nid in (0, 1, 2, 3, 4, 5, 6, 8, 9, 11, 13, 14, 16, 17, 18, 21, 22):
            print("   name", nid, repr(txt))
end = max(o + l for o, l in tables.values())
print("font file size:", end - off, hex(off), "->", hex(end))
