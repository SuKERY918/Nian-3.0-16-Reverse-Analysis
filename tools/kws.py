import os
import sys
from collections import Counter

TSV = os.environ.get('KWS_FILE', r'D:\workspace\Nian\extract\strings_all.tsv')
rows = []
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        line = line.rstrip('\n')
        parts = line.split('\t')
        if len(parts) < 2:
            continue
        rows.append((int(parts[0], 16), parts[1]))

pats = sys.argv[1:]
for p in pats:
    hits = [(a, s) for a, s in rows if p in s]
    print('### %s  %d' % (p, len(hits)))
    seen = set()
    for a, s in hits:
        k = s[:40]
        if k in seen:
            continue
        seen.add(k)
        print('   %08x %s' % (a, s[:190]))
