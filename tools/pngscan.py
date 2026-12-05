import sys, struct, zlib, os, json
d = open(sys.argv[1],'rb').read()
sig = b'\x89PNG\r\n\x1a\n'
res = []
i = 0
while True:
    i = d.find(sig, i)
    if i < 0: break
    # parse chunks
    p = i + 8
    ok = True
    w=h=bd=ct=None
    idat = b''
    chunks = []
    try:
        while p + 8 <= len(d):
            ln = struct.unpack('>I', d[p:p+4])[0]
            typ = d[p+4:p+8]
            if ln > 0x2000000 or typ.decode('latin1').isalnum() is False:
                ok = False; break
            chunks.append(typ.decode('latin1'))
            if typ == b'IHDR':
                w,h,bd,ct = struct.unpack('>IIBB', d[p+8:p+18])
            if typ == b'IDAT':
                idat += d[p+8:p+8+ln]
            if typ == b'IEND':
                p += 12
                break
            p += 12 + ln
    except Exception:
        ok = False
    valid = False
    if ok and idat:
        try:
            raw = zlib.decompress(idat)
            valid = True
        except Exception:
            valid = False
    res.append(dict(off=i, end=p, w=w, h=h, bd=bd, ct=ct, chunks=chunks[:8], valid=valid, idat=len(idat)))
    i += 8

print("total png:", len(res), " valid:", sum(1 for r in res if r['valid']))
for r in res:
    if r['valid']:
        print("0x%08x size=%d %dx%d bd=%d ct=%d %s" % (r['off'], r['end']-r['off'], r['w'], r['h'], r['bd'], r['ct'], ','.join(r['chunks'])))
json.dump(res, open(sys.argv[2],'w'), indent=0)
