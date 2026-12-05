import os, sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, "strings_sim.py"), encoding="utf-8").read().split("out = []")[0]
exec(src)
rows = []
for o in sorted(dec_hi):
    ln = dec_hi[o]
    bs = bytes(mem[o].get(i, 0) for i in range(ln))
    z = bs.find(b"\x00")
    if z >= 0:
        bs = bs[:z]
    while bs and bs[-1] < 0x20 and len(bs) > 1:
        bs = bs[:-1]
    t = None
    for _ in range(4):
        try:
            t = bs.decode("utf-8")
            break
        except UnicodeDecodeError:
            bs = bs[:-1]
    if t is None:
        t = bs.decode("latin-1")
    rows.append((o, ln, len(bs), t))
print("count", len(rows))
lines = [f"{o:#08x}\t{ln:3d}\t{bl:3d}\t{t}" for o, ln, bl, t in rows]
for ln in lines:
    print(ln)
os.makedirs("extract", exist_ok=True)
open("extract/dump_dec2.txt", "w", encoding="utf-8").write("\n".join(lines))
