import sys, bisect
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
rows = []
for ln in open("extract/funcs.tsv", encoding="utf-8"):
    p = ln.split()
    if len(p) >= 2:
        rows.append((int(p[0], 16), int(p[1], 16), p[2]))
rows.sort()
starts = [r[0] for r in rows]
for a in sys.argv[1:]:
    t = int(a, 16)
    i = bisect.bisect_right(starts, t) - 1
    if i >= 0 and rows[i][0] <= t < rows[i][1]:
        r = rows[i]; print(f"{a} -> {r[0]:#x}-{r[1]:#x} name {r[2]}")
    else:
        print(f"{a} -> not found")
