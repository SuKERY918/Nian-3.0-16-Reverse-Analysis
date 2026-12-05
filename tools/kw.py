import sys, re, collections
path = sys.argv[1]
kws = sys.argv[2].split(',')
lines = open(path, encoding='utf-8', errors='replace').read().splitlines()
for kw in kws:
    hits = [l for l in lines if kw.lower() in l.lower()]
    print("\n### %s  (%d hits)" % (kw, len(hits)))
    for h in hits[:40]:
        print("  ", h)
