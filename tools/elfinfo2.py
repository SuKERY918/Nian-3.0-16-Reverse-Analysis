import sys
from elftools.elf.elffile import ELFFile

path = sys.argv[1]
f = open(path, 'rb')
e = ELFFile(f)

d = e.get_section_by_name('.dynamic')
for t in d.iter_tags():
    tag = t.entry.d_tag
    if tag in ('DT_NEEDED', 'DT_SONAME', 'DT_RPATH', 'DT_RUNPATH', 'DT_FLAGS', 'DT_FLAGS_1', 'DT_INIT', 'DT_INIT_ARRAY', 'DT_FINI_ARRAY'):
        print(tag, getattr(t, 'needed', None) or getattr(t, 'soname', None) or getattr(t, 'rpath', None) or getattr(t, 'runpath', None) or getattr(t, 'val', None))

print("\n== .comment ==")
c = e.get_section_by_name('.comment')
if c:
    print(c.data().decode('utf-8', 'replace'))

print("\n== .note.android.ident ==")
n = e.get_section_by_name('.note.android.ident')
if n:
    print(n.data())

print("\n== build-id ==")
b = e.get_section_by_name('.note.gnu.build-id')
if b:
    print(b.data().hex())

print("\n== dynsym (first 200) ==")
ds = e.get_section_by_name('.dynsym')
syms = [s for s in ds.iter_symbols()]
print("count", len(syms))
for s in syms[:200]:
    print(s.name, s['st_info']['type'], s['st_value'], s['st_size'])
