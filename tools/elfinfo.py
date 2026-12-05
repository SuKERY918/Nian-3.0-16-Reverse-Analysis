import sys
from elftools.elf.elffile import ELFFile

path = sys.argv[1]
f = open(path, 'rb')
e = ELFFile(f)

print("== ELF header ==")
print("class", e.elfclass, "data", e.little_endian, "type", e['e_type'], "machine", e['e_machine'])
print("entry 0x%x" % e['e_entry'])
print("phnum", e.num_segments(), "shnum", e.num_sections())

print("\n== Segments ==")
print("%-8s %-10s %-12s %-12s %-10s %s" % ("type", "flags", "vaddr", "filesz", "memsz", "align"))
for s in e.iter_segments():
    print("%-8s %-10s 0x%08x 0x%08x 0x%08x 0x%x" % (s['p_type'], s['p_flags'], s['p_vaddr'], s['p_filesz'], s['p_memsz'], s['p_align']))

print("\n== Sections ==")
print("%-28s %-10s %-12s %-10s %-6s %s" % ("name", "type", "addr", "size", "flags", "entsize"))
for s in e.iter_sections():
    print("%-28s %-10s 0x%08x 0x%08x 0x%04x %s" % (s.name, s['sh_type'], s['sh_addr'], s['sh_size'], s['sh_flags'], s['sh_entsize']))

print("\n== Dynamic ==")
d = e.get_section_by_name('.dynamic')
if d:
    for t in d.iter_tags():
        print(t.entry.tag, t.entry.val)

print("\n== Dynamic symbols count ==")
for secname in ('.dynsym', '.symtab'):
    sec = e.get_section_by_name(secname)
    if sec:
        print(secname, len(sec.get_symbols()) if hasattr(sec, 'get_symbols') else '?')

print("\n== Needed ==")
dyn = e.get_section_by_name('.dynamic')
if dyn:
    for t in dyn.iter_tags('DT_NEEDED'):
        print("  ", t.needed)
    for t in dyn.iter_tags('DT_SONAME'):
        print("  soname", t.soname)
    for t in dyn.iter_tags('DT_RPATH'):
        print("  rpath", t.rpath)
    for t in dyn.iter_tags('DT_RUNPATH'):
        print("  runpath", t.runpath)
