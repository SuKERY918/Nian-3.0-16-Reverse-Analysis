import re
import sys

path = sys.argv[1]
out_path = sys.argv[2]
src = open(path, encoding='utf-8').read().split('\n')
decl = [i for i, l in enumerate(src) if re.match(r'^\s+\S.*;\s*//', l)]
start = (decl[-1] + 1) if decl else 0
pat_str = re.compile(r'"')
pat_call = re.compile(r'\b(sub|off|nullsub|loc|byte|dword|qword|word|unk)_[0-9A-Fa-f]+\s*\(')
secs = []
cur = None
for i in range(start, len(src)):
    l = src[i]
    if pat_str.search(l):
        cur = {'line': i + 1, 'text': l.strip()[:200], 'calls': []}
        secs.append(cur)
    elif cur is not None and pat_call.search(l):
        for m in pat_call.finditer(l):
            cur['calls'].append(m.group(0)[:-1].strip())
with open(out_path, 'w', encoding='utf-8') as out:
    out.write('# decl ends L%d, sections=%d\n' % (start + 1, len(secs)))
    prev = start + 1
    for s in secs:
        out.write('\n=== L%d (gap %d) %s\n' % (s['line'], s['line'] - prev, s['text']))
        prev = s['line']
        seen = []
        for c in s['calls']:
            if not seen or seen[-1] != c:
                seen.append(c)
        out.write('    calls: ' + ' '.join(seen[:50]) + (' ...' if len(seen) > 50 else '') + '\n')
print('ok sections', len(secs), 'start', start + 1)
