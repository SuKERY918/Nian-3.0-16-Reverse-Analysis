import re, sys
from collections import Counter, defaultdict

PATH = r'D:\workspace\Nian\extract\readgraph.txt'
pat = re.compile(r'^([0-9a-f]{8}) (R|W) (\S+)\s+-> (R\d+)\s+size=(\S+) \[slot (0x[0-9A-Fa-f]+)\]')

edges = []
root_ids = set()
for line in open(PATH, encoding='utf-8', errors='replace'):
    m = pat.match(line)
    if not m:
        continue
    addr, kind, src, dst, size, slot = m.groups()
    edges.append((addr, kind, src, dst, size, slot))

children = defaultdict(list)
id2slot = {}
for addr, kind, src, dst, size, slot in edges:
    children[src].append((dst, kind, size, addr))
    id2slot[dst] = slot

print('edges:', len(edges))
roots = Counter()
for addr, kind, src, dst, size, slot in edges:
    if src.startswith(('GAMECORE', 'IL2CPP', 'BASE60', 'P_B')):
        roots[src] += 1
print('\n== roots ==')
for k, v in sorted(roots.items()):
    print('%-24s %d' % (k, v))


def walk(node, depth, out, maxdepth):
    if depth > maxdepth:
        return
    for dst, kind, size, addr in children.get(node, ()):
        out.append('%s%s %s (%s) %s' % ('  ' * depth, node, '+' if '+' in node else '', kind, size))
        if dst not in seen:
            seen.add(dst)
            walk(dst, depth + 1, out, maxdepth)


print('\n== trees ==')
for root in sorted(roots):
    if '+' not in root:
        continue
    base = root.split('+')[0]
    out = ['ROOT %s  count=%d' % (root, roots[root])]
    seen = set()
    # only expand the first-level chain of this root's ids
    ids = [d for s, (d, k, sz, a) in [(0, e) for e in []]]
    for dst, kind, size, addr in children.get(root, ())[:6]:
        out.append('  -> %s %s (%s)' % (dst, kind, size))
        seen2 = set()
        stack = [(dst, 1)]
        while stack:
            node, depth = stack.pop()
            if depth > 4:
                continue
            for d2, k2, s2, a2 in children.get(node, ()):
                out.append('%s%s%s %s (%s)' % ('  ' * (depth + 1), 'R' and '', d2, k2, s2))
                if depth + 1 <= 3:
                    stack.append((d2, depth + 1))
    print('\n'.join(out[:40]))
    print()

print('== field offset histogram (chain steps) ==')
hist = Counter()
for addr, kind, src, dst, size, slot in edges:
    if '+' in src and src.split('+')[0].startswith('R'):
        hist[src.split('+')[1]] += 1
for k, v in hist.most_common(30):
    print('%-8s %d' % (k, v))
