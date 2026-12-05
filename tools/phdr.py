from elftools.elf.elffile import ELFFile

PATH = r'D:\workspace\Nian\payload.bin'

with open(PATH, 'rb') as f:
    e = ELFFile(f)
    for s in e.iter_segments():
        h = s.header
        print('%-14s off=0x%-8x vaddr=0x%-8x filesz=0x%-8x memsz=0x%-8x flags=%s' % (
            h.p_type, h.p_offset, h.p_vaddr, h.p_filesz, h.p_memsz, h.p_flags))
