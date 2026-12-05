import sys

PATH = r'D:\workspace\Nian\payload.bin'
data = open(PATH, 'rb').read()
n = len(data)

def is_print(b):
    return 32 <= b < 127 or b in (9,)

out = []
i = 0
minlen = 4
while i < n:
    b = data[i]
    if 32 <= b < 127 or b >= 0xC2:
        j = i
        buf = bytearray()
        ok = True
        while j < n:
            c = data[j]
            if 32 <= c < 127 or c == 9:
                buf.append(c)
                j += 1
            elif c >= 0xC2:
                # try utf8 sequence
                seq = None
                if 0xC2 <= c < 0xE0 and j + 1 < n and 0x80 <= data[j + 1] < 0xC0:
                    seq = 2
                elif 0xE0 <= c < 0xF0 and j + 2 < n and 0x80 <= data[j + 1] < 0xC0 and 0x80 <= data[j + 2] < 0xC0:
                    seq = 3
                elif 0xF0 <= c < 0xF5 and j + 3 < n and all(0x80 <= data[j + k] < 0xC0 for k in (1, 2, 3)):
                    seq = 4
                if seq is None:
                    break
                buf += data[j:j + seq]
                j += seq
            else:
                break
        if len(buf) >= minlen and (not all(32 <= x < 127 or x == 9 for x in buf)):
            try:
                s = buf.decode('utf-8')
            except UnicodeDecodeError:
                s = None
            if s and sum(1 for ch in s if '\u4e00' <= ch <= '\u9fff') >= 1:
                out.append((i, s))
        i = j if j > i else i + 1
    else:
        i += 1

with open(r'D:\workspace\Nian\extract\strings_utf8.tsv', 'w', encoding='utf-8') as f:
    for a, s in out:
        f.write('%08x\t%s\n' % (a, s.replace('\t', ' ').replace('\n', ' ')))
print('utf8 strings:', len(out))
