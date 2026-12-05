import sys, re
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
d1 = {}
for ln in open("extract/dump_dec2.txt", encoding="utf-8"):
    p = ln.rstrip("\n").split("\t")
    if len(p) >= 4 and p[0].startswith("0x"):
        d1[int(p[0],16)] = p[-1]
d2 = {}
for ln in open("extract/solve4.txt", encoding="utf-8"):
    p = ln.rstrip("\n").split("\t")
    if len(p) >= 4 and p[0].startswith("0x"):
        d2[int(p[0],16)] = (int(p[1]), p[-1])

bad = []
rows = []
for a in sorted(set(d1) | set(d2)):
    if a in d2:
        sc, t = d2[a]
        if a in d1 and len(d1[a]) >= len(t):
            rows.append((a, d1[a], "sim"))
        else:
            rows.append((a, t, "gen"))
            if sc < 60: bad.append((a, sc, t))
    else:
        rows.append((a, d1[a], "sim"))
open("extract/final_strings.txt","w",encoding="utf-8").write("\n".join(f"{a:#08x}\t{t}\t{src}" for a,t,src in rows))
print("total", len(rows), "low-score", len(bad))
for a, sc, t in bad: print(f"  LOW {a:#x} sc={sc} {t!r}")
