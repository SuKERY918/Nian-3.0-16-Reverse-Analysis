import sys

PATH = r'D:\workspace\Nian\payload.bin'
data = open(PATH, 'rb').read()
for w in sys.argv[1:]:
    pat = w.encode('utf-8')
    idx = data.find(pat)
    hits = []
    while idx != -1 and len(hits) < 12:
        hits.append(idx)
        idx = data.find(pat, idx + 1)
    print('%s  %d  %s' % (w, len(hits), ' '.join(hex(h) for h in hits)))
    for h in hits[:3]:
        s = data[max(0, h - 40):h + 60]
        try:
            print('    ...', s.decode('utf-8', 'replace').replace('\n', '\\n'))
        except Exception:
            pass
