import os, sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, "strings_sim.py"), encoding="utf-8").read().split("out = []")[0]
exec(src)
rows = []
for o in sorted(objs):
    ci = cipher_src.get(o, {})
    if ci:
        mx = max(ci) + 1
        bs = bytes(ci.get(i, 0) for i in range(mx))
    else:
        bs = b""
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in bs)
    rows.append(f"{o:#08x}\t{'D' if dec_hi.get(o) else ('L' if lengths.get(o) else '-')}\t{len(bs):3d}\t{bs.hex()}\t{asc}")
open("extract/all_objs.txt", "w", encoding="utf-8").write("\n".join(rows))
print("rows", len(rows))
