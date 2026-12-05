import json, os, struct, sys

ROOT = r"D:\workspace\Nian"
BIN = os.path.join(ROOT, "payload.bin")
OUT = os.path.join(ROOT, "report_assets")
os.makedirs(OUT, exist_ok=True)

pngs = json.load(open(os.path.join(ROOT, "extract", "pngs.json"), encoding="utf-8"))
valid = [p for p in pngs if p.get("valid")]
print("valid pngs:", len(valid))

av = [p for p in valid if p["w"] == 108 and p["h"] == 108]
print("108x108:", len(av))
print("first offset", hex(valid[0]["off"]), "last end", hex(valid[-1]["end"]))

from collections import Counter
c = Counter((p["w"], p["h"]) for p in valid)
print("top sizes:", c.most_common(10))

data = open(BIN, "rb").read()

gif_off = data.find(b"GIF89a")
print("gif at", hex(gif_off))
gw, gh = struct.unpack("<HH", data[gif_off + 6: gif_off + 10])
print("gif size", gw, gh, "frames(0x21f9):", data[gif_off:gif_off + 200000].count(b"\x21\xf9\x04"))

font_start = 0x13E16A0
font_blob = data[font_start:font_start + 0x80000]
import re
names = re.findall(rb"[\x20-\x7e]{4,40}", font_blob)
print("font strings:", [n.decode() for n in names[:25]])

font_end = 0x1E4DE50
print("font span MB", (font_end - font_start) / 1048576)
print("sfnt:", data[font_start:font_start + 4].hex(), "numTables", struct.unpack(">H", data[font_start + 4:font_start + 6])[0])
ntabs = struct.unpack(">H", data[font_start + 4:font_start + 6])[0]
for i in range(ntabs):
    rec = data[font_start + 12 + 16 * i: font_start + 28 + 16 * i]
    tag = rec[:4].decode("latin1")
    off, ln = struct.unpack(">II", rec[8:16])
    if tag in ("name", "head", "maxp", "cmap", "OS/2"):
        print(tag, hex(off), ln)
    if tag == "name":
        noff = font_start + off
        fmt, count, strOff = struct.unpack(">HHH", data[noff:noff + 6])
        for j in range(min(count, 40)):
            pid, eid, lid, nid, slen, soff = struct.unpack(">HHHHHH", data[noff + 6 + 12 * j: noff + 18 + 12 * j])
            raw = data[noff + strOff + soff: noff + strOff + soff + slen]
            if pid == 3 or pid == 0:
                try:
                    txt = raw.decode("utf-16-be")
                except UnicodeDecodeError:
                    txt = raw.decode("latin1")
            else:
                txt = raw.decode("latin1")
            print("  name", pid, nid, repr(txt))


