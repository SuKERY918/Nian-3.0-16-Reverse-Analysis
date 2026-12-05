import sys, pickle
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from capstone import *
from capstone.arm64 import *
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import scan_dec2 as sd

data = open("payload.bin","rb").read()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
insns = list(md.disasm(data[0xCC830:0x3E1698], 0xCC830))

def nm(ins, reg):
    try: return ins.reg_name(reg)
    except Exception: return None

cipher = {}
for ln in open("extract/all_objs.txt", encoding="utf-8"):
    p = ln.rstrip("\n").split("\t")
    if len(p) >= 5:
        cipher[int(p[0],16)] = bytes.fromhex(p[3])

def page_add(seq):
    tgt = None
    for i in range(len(seq)-1):
        a = seq[i]; b = seq[i+1]
        if a.mnemonic == "adrp" and b.mnemonic == "add" and len(a.operands)==2 and len(b.operands)==3:
            if nm(a, a.operands[0].reg) == nm(b, b.operands[1].reg) and b.operands[2].type == ARM64_OP_IMM:
                tgt = a.operands[1].imm + b.operands[2].imm
    return tgt

cache = {}
hint = {}
for i, ins in enumerate(insns):
    if ins.mnemonic != "bl" or not ins.operands or ins.operands[0].type != ARM64_OP_IMM: continue
    if ins.operands[0].imm != 0x303258: continue
    obj = page_add(insns[max(0,i-6):i])
    if obj is None or obj not in cipher: continue
    for p in insns[i+1:i+9]:
        if p.mnemonic == "bl" and p.operands and p.operands[0].type == ARM64_OP_IMM:
            t = p.operands[0].imm
            if not (0x100000 <= t <= 0x3E0000): continue
            if t not in cache:
                r = sd.parse_dec(t)
                cache[t] = r if r and len(r[1]) >= 4 else None
            if cache[t]: hint.setdefault(obj, []).append(t)
            break

by_len = {}
for t, r in cache.items():
    if r: by_len.setdefault(r[0], []).append(t)

def score(bs):
    if not bs: return -100
    try:
        bs.decode("utf-8"); s = 60
    except UnicodeDecodeError:
        s = 0
    for b in bs:
        if 32 <= b < 127: s += 2
        elif b >= 0x80: s += 0
        else: s -= 4
    return s

def show(bs):
    bs = bs.split(b"\x00")[0]
    for _ in range(4):
        try: return bs.decode("utf-8")
        except UnicodeDecodeError: bs = bs[:-1]
    try: return bs.decode("gbk")
    except Exception: return bs.decode("latin-1")

res = {}
for obj, ci in cipher.items():
    L = len(ci) - 1
    cand = list(by_len.get(L, []))
    if not cand: continue
    best = None
    for t in cand:
        KL, key = cache[t]
        if KL > len(ci): continue
        plain = bytes(ci[i] ^ key.get(i, 0) for i in range(KL))
        sc = score(plain)
        if hint.get(obj) and t in hint[obj]: sc += 25
        if best is None or sc > best[0]: best = (sc, t, KL, plain)
    if best:
        res[obj] = best

print("resolved", len(res))
out = []
for obj in sorted(res):
    sc, fn, KL, plain = res[obj]
    out.append(f"{obj:#08x}\t{sc:4d}\tfn={fn:#x}\t{show(plain)}")
open("extract/solve4.txt","w",encoding="utf-8").write("\n".join(out))
print("\n".join(out))
