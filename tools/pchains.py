"""从 Hex-Rays 伪代码中还原「bss 基址 → 多级解引用 → 字段偏移」的指针链。

用法：
    python tools/pchains.py <pseudo.c> <out.txt>

输出形如 `*[il2cpp_bss+0x56b548+0xb8] + 0x334`，用于整理游戏数据结构偏移。
"""

import re
import sys

SEED = {"qword_2249C58": "il2cpp_bss", "qword_2249C50": "gc_bss"}
DECL = re.compile(r"^\s*(?:__int64|unsigned __int64|int|unsigned int|_QWORD|_DWORD|__int128|long double|float|double)?\s*(v\d+)\s*=\s*(.+);\s*$")
ADD = re.compile(r"^(v\d+|qword_2249C5[08])\s*\+\s*(\d+)$")
MASKBUF = re.compile(r"^(v\d+)\s*=\s*v1963\[0\]")
BUFCLEAR = re.compile(r"^LODWORD\(v1963\[0\]\)\s*=")
READ = re.compile(r"^sub_D7448\(qword_2088A78,\s*([^,]+),\s*([^,]+),\s*(\d+)\)")
WRITE = re.compile(r"^sub_D75F8\(qword_2088A78,\s*([^,]+),\s*([^,]+),\s*(\d+)\)")


def parse(text):
    addr = {}
    out = []
    last_addr = None
    busy = False
    for i, ln in enumerate(text.split("\n")):
        s = ln.strip()
        if BUFCLEAR.match(s):
            continue
        m = MASKBUF.match(s)
        if m and last_addr:
            addr[m.group(1)] = "*[%s]" % last_addr
            continue
        m = READ.match(s)
        if m:
            a, buf, size = (x.strip() for x in m.groups())
            e = addr.get(a, a)
            out.append("L%-6d rd%-3s *[%s]  -> %s" % (i + 1, size, e, buf))
            last_addr = e
            busy = True
            continue
        m = WRITE.match(s)
        if m:
            a, _buf, size = (x.strip() for x in m.groups())
            out.append("L%-6d wr%-3s %s" % (i + 1, size, addr.get(a, a)))
            continue
        m = DECL.match(s)
        if m:
            var, rhs = m.group(1), m.group(2).strip()
            last_addr = None if not busy else last_addr
            a = ADD.match(rhs)
            if a:
                base, off = a.groups()
                if base in SEED:
                    addr[var] = "%s+%#x" % (SEED[base], int(off))
                elif base in addr:
                    addr[var] = "%s + %#x" % (addr[base], int(off))
                else:
                    addr[var] = "v%s + %#x" % (base[1:], int(off))
            else:
                addr.pop(var, None)
            continue
        m = re.match(r"^\*(?:\([^)]*\))?\s*(qword_[0-9A-Fa-f]{6})\s*=\s*([^;]+);", s)
        if m:
            g, rhs = m.groups()
            out.append("L%-6d global %s = %s" % (i + 1, g, addr.get(rhs.strip(), rhs.strip())))
    return out


if __name__ == "__main__":
    src = open(sys.argv[1], encoding="utf-8", errors="replace").read()
    rows = parse(src)
    with open(sys.argv[2], "w", encoding="utf-8") as fh:
        fh.write("\n".join(rows))
    print(len(rows))
