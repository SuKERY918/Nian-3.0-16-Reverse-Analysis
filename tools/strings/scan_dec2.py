import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from capstone import *
from capstone.arm64 import *
data = open("payload.bin","rb").read()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True

def rd(addr, n):
    if addr < 0 or addr + n > len(data): return b"\x00"*n
    return data[addr:addr+n]

def nm(ins, reg):
    try: return ins.reg_name(reg)
    except Exception: return None

def vkey(ins, reg):
    n = nm(ins, reg)
    if n and n[0] in "qvd" and n[1:].isdigit(): return "v" + n[1:]
    return None

def parse_dec(entry, maxb=320):
    insns = list(md.disasm(data[entry:entry+maxb], entry))
    if not insns: return None
    f = insns[0]
    if f.mnemonic not in ("ldrb","ldurb") or len(f.operands) != 2: return None
    mem = f.operands[1]
    if mem.type != ARM64_OP_MEM or nm(f, mem.mem.base) != "x0": return None
    L = mem.mem.disp
    if L <= 0 or L > 64: return None
    regs = {}; key = {}
    for ins in insns[1:]:
        m = ins.mnemonic; ops = ins.operands
        if m == "ret": break
        if m == "adrp" and len(ops) == 2 and ops[1].type == ARM64_OP_IMM:
            regs[nm(ins, ops[0].reg)] = ops[1].imm
        elif m == "add" and len(ops) == 3 and ops[2].type == ARM64_OP_IMM:
            b = regs.get(nm(ins, ops[1].reg))
            if isinstance(b, int): regs[nm(ins, ops[0].reg)] = b + ops[2].imm
        elif m in ("ldr","ldur","ldp") and len(ops) >= 2 and ops[1].type == ARM64_OP_MEM:
            base = nm(ins, ops[1].mem.base); disp = ops[1].mem.disp
            if base == "x0":
                for o in ops[:-1]:
                    vk = vkey(ins, o.reg)
                    if vk: regs[vk] = ("obj", disp)
            else:
                b = regs.get(base)
                if isinstance(b, int):
                    addr = b + disp
                    for o in ops[:-1]:
                        vk = vkey(ins, o.reg)
                        if vk:
                            regs[vk] = ("bytes", rd(addr, 16))
                            addr += 16
        elif m in ("ldrb","ldurb") and len(ops) == 2 and ops[1].type == ARM64_OP_MEM and nm(ins, ops[1].mem.base) == "x0":
            regs[nm(ins, ops[0].reg)] = ("off", ops[1].mem.disp)
        elif m in ("mov","movz") and len(ops) == 2 and ops[1].type == ARM64_OP_IMM:
            regs[nm(ins, ops[0].reg)] = ("imm", ops[1].imm)
        elif m == "eor" and len(ops) == 3:
            if ops[2].type == ARM64_OP_IMM:
                s = regs.get(nm(ins, ops[1].reg))
                if isinstance(s, tuple) and s[0] == "off": key[s[1]] = ops[2].imm & 0xFF
            elif ops[2].type == ARM64_OP_REG:
                s = regs.get(nm(ins, ops[1].reg)); t = regs.get(nm(ins, ops[2].reg))
                if isinstance(s, tuple) and s[0] == "off" and isinstance(t, tuple) and t[0] == "imm":
                    key[s[1]] = t[1] & 0xFF
                elif isinstance(t, tuple) and t[0] == "off" and isinstance(s, tuple) and s[0] == "imm":
                    key[t[1]] = s[1] & 0xFF
                elif ops[0].type == ARM64_OP_REG and (vkey(ins, ops[0].reg) in regs or True):
                    a = vkey(ins, ops[1].reg); b2 = vkey(ins, ops[2].reg)
                    va = regs.get(a) if a else None; vb = regs.get(b2) if b2 else None
                    src = None
                    if isinstance(va, tuple) and va[0] == "obj": src = vb
                    elif isinstance(vb, tuple) and vb[0] == "obj": src = va
                    if isinstance(src, tuple) and src[0] == "bytes":
                        for i, v in enumerate(src[1][:16]): key[i] = v
            else:
                pass
    return L, key

if __name__ == "__main__":
    found = {}
    for a in range(0x121000, 0x123000, 4):
        r = parse_dec(a)
        if r and len(r[1]) >= 8:
            L, key = r
            if L not in found or len(found[L][1]) < len(key):
                found[L] = (a, key)
    for L in sorted(found):
        a, key = found[L]
        print(f"len={L:3d} fn={a:#x} keylen={len(key)} key=" + " ".join(f"{i:02x}" for i in sorted(key)))
