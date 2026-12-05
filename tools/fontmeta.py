import struct
import sys

src = sys.argv[1] if len(sys.argv) > 1 else 'payload.bin'
dst = sys.argv[2] if len(sys.argv) > 2 else 'report_assets/font_metadata.txt'
data = open(src, 'rb').read()
off = 0x1360A68

ver, num, _, _ = struct.unpack('>IHHH', data[off:off + 10])
tables = {}
for i in range(num):
    tag, cs, o, l = struct.unpack('>4sIII', data[off + 12 + i * 16:off + 28 + i * 16])
    tables[tag.decode('latin1')] = (o, l, cs)

lines = ['内嵌字体元数据（从 payload.bin 偏移 0x%X 解析）' % off,
         'sfntVersion: 0x%08X   numTables: %d' % (ver, num), '',
         '%-6s %10s %10s %10s' % ('tag', 'offset', 'length', 'checksum')]
for tag, (o, l, cs) in tables.items():
    lines.append('%-6s %10d %10d 0x%08X' % (tag, o, l, cs))

o, l, _ = tables['name']
fmt, count, strOff = struct.unpack('>HHH', data[off + o:off + o + 6])
lines += ['', 'name table: format=%d count=%d stringOffset=%d' % (fmt, count, strOff)]
ids = {0: 'copyright', 1: 'family', 2: 'subfamily', 3: 'unique', 4: 'full', 5: 'version',
       6: 'ps', 7: 'trademark', 8: 'manufacturer', 9: 'designer', 10: 'description',
       11: 'vendorURL', 12: 'designerURL', 13: 'license', 14: 'licenseURL'}
for i in range(count):
    pid, eid, lid, nid, ln, so = struct.unpack('>HHHHHH', data[off + o + 6 + i * 12:off + o + 18 + i * 12])
    raw = data[off + o + strOff + so:off + o + strOff + so + ln]
    try:
        txt = raw.decode('utf-16-be') if pid == 3 else raw.decode('latin1')
    except UnicodeDecodeError:
        txt = repr(raw)
    lines.append('  [%d] platform=%d enc=%d lang=0x%04X nameID=%d(%s): %s'
                 % (i, pid, eid, lid, nid, ids.get(nid, '?'), txt))

ho, hl, _ = tables['head']
lines += ['', 'head: version=0x%08X unitsPerEm=%d indexToLocFormat=%d'
          % (struct.unpack('>I', data[off + ho:off + ho + 4])[0],
             struct.unpack('>H', data[off + ho + 18:off + ho + 20])[0],
             struct.unpack('>h', data[off + ho + 50:off + ho + 52])[0])]
mo, ml, _ = tables['maxp']
lines.append('maxp: numGlyphs=%d' % struct.unpack('>H', data[off + mo + 4:off + mo + 6])[0])
os2o, os2l, _ = tables['OS/2']
lines.append('OS/2: fsType=%d (0=可嵌入, 2=禁止嵌入, 4=预览打印, 8=可编辑嵌入)'
             % struct.unpack('>H', data[off + os2o + 8:off + os2o + 10])[0])
total = max(o + l for o, l, _ in tables.values())
lines += ['', '字体总范围: 0x%X - 0x%X (%d 字节)' % (off, off + total, total)]

open(dst, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
