import collections
import pathlib
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.stderr.reconfigure(encoding='utf-8', errors='replace')

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

OP_REG, OP_IMM, OP_MEM = 1, 2, 3
d = pathlib.Path("payload.bin").read_bytes()


def foff(va):
    return va - 0x4000 if va >= 0x1EA0000 else va


ROM_LO, ROM_HI = 0x3E0000, 0x3EC000
OBJ_LO, OBJ_HI = 0x2040000, 0x2060000

md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True


def rom_bytes(addr, n):
    if ROM_LO <= addr and addr + n <= ROM_HI:
        return d[foff(addr):foff(addr) + n]
    return None


def rn(reg):
    n = md.reg_name(reg)
    if not n:
        return ""
    c, rest = n[0], n[1:]
    if not rest.isdigit():
        return n
    if c in "wx":
        return "x" + rest
    if c in "bhsdq":
        return "v" + rest
    return n


def is_zr(reg):
    return "zr" in md.reg_name(reg)


def load_width(ins, dstreg):
    name = md.reg_name(dstreg)
    if ins.mnemonic in ("ldrb", "ldurb", "ldrsb"):
        return 1
    if ins.mnemonic in ("ldrh", "ldurh", "ldrsh"):
        return 2
    if name.startswith("b"):
        return 1
    if name.startswith("h"):
        return 2
    if name.startswith("s"):
        return 4
    if name.startswith("d"):
        return 8
    if name.startswith("q"):
        return 16
    if name.startswith("w"):
        return 4
    return 8


def store_width(ins, srcreg):
    if ins.mnemonic in ("strb", "sturb"):
        return 1
    if ins.mnemonic in ("strh", "sturh"):
        return 2
    name = md.reg_name(srcreg)
    if name.startswith("b"):
        return 1
    if name.startswith("h"):
        return 2
    if name.startswith("s"):
        return 4
    if name.startswith("d"):
        return 8
    if name.startswith("q"):
        return 16
    if name.startswith("w"):
        return 4
    return 8


funcs = []
for line in open("extract/funcs.tsv"):
    s, e, _ = line.split("\t")
    funcs.append((int(s, 16), int(e, 16)))
funcs.sort()
TEXT_S, TEXT_E = 0xCC830, 0x3E1698
insns = list(md.disasm(d[TEXT_S:TEXT_E], TEXT_S))
print(f"insns={len(insns)} funcs={len(funcs)}", file=sys.stderr)


_starts = [f[0] for f in funcs]
import bisect
_fidx = {}
def fstart(addr):
    return bisect.bisect_right(_starts, addr) - 1


mem = collections.defaultdict(dict)
lengths = {}
dec_hi = {}
objs = set()


def run(pass_no):
    st = {}
    fi = -1
    for ins in insns:
        addr = ins.address
        fs = fstart(addr)
        if fs != fi:
            fi = fs
            st = {}
        mn = ins.mnemonic
        ops = ins.operands

        if mn in ("adrp", "adr") and len(ops) == 2 and ops[1].type == OP_IMM:
            st[rn(ops[0].reg)] = ("abs", ops[1].imm)
            continue
        if mn == "add" and len(ops) == 3 and ops[1].type == OP_REG and ops[2].type == OP_IMM:
            base = st.get(rn(ops[1].reg))
            if base is None:
                st[rn(ops[0].reg)] = ("unk",)
            elif base[0] == "abs":
                st[rn(ops[0].reg)] = ("abs", base[1] + ops[2].imm)
            elif base[0] == "obj":
                st[rn(ops[0].reg)] = ("obj", base[1], base[2] + ops[2].imm)
            elif base[0] == "int":
                st[rn(ops[0].reg)] = ("int", (base[1] + ops[2].imm) & 0xFFFFFFFFFFFFFFFF)
            else:
                st[rn(ops[0].reg)] = base
            continue
        if mn in ("mov", "movz", "movk", "movn"):
            if len(ops) == 2 and ops[0].type == OP_REG:
                src = ops[1]
                if src.type == OP_REG:
                    st[rn(ops[0].reg)] = st.get(rn(src.reg), ("unk",))
                elif src.type == OP_IMM:
                    v = src.imm
                    shift = src.shift.value if hasattr(src, "shift") else 0
                    if mn == "movn":
                        v = (~(v << shift)) & 0xFFFFFFFFFFFFFFFF
                    elif mn == "movk":
                        old = st.get(rn(ops[0].reg))
                        base = old[1] if old and old[0] == "int" else 0
                        v = (base & ~(0xFFFF << shift)) | ((v & 0xFFFF) << shift)
                    elif shift:
                        v = (v << shift) & 0xFFFFFFFFFFFFFFFF
                    st[rn(ops[0].reg)] = ("int", v & 0xFFFFFFFFFFFFFFFF)
            continue
        if mn in ("movi", "mvni"):
            if len(ops) == 2 and ops[1].type == OP_IMM:
                v = ops[1].imm & 0xFF
                if mn == "mvni":
                    v = (~v) & 0xFF
                st[rn(ops[0].reg)] = ("vec", bytes([v]) * 16)
            continue
        if mn == "mvn":
            if len(ops) == 2 and ops[1].type == OP_REG:
                v = st.get(rn(ops[1].reg))
                if v and v[0] == "int":
                    st[rn(ops[0].reg)] = ("int", (~v[1]) & 0xFFFFFFFFFFFFFFFF)
                elif v and v[0] == "vec":
                    st[rn(ops[0].reg)] = ("vec", bytes((~x) & 0xFF for x in v[1]))
                else:
                    st[rn(ops[0].reg)] = ("unk",)
            continue
        if mn in ("ldr", "ldrb", "ldrh", "ldrsw", "ldur", "ldurb", "ldurh", "ldrsb", "ldrsh", "ldp"):
            if len(ops) == 2 and ops[1].type == OP_MEM:
                dst, m = ops[0], ops[1]
                base = st.get(rn(m.mem.base))
                w = load_width(ins, dst.reg)
                if base and base[0] == "abs":
                    va = base[1] + m.mem.disp
                    data = rom_bytes(va, w)
                    if data is not None:
                        st[rn(dst.reg)] = ("vec", data) if w > 8 else ("int", int.from_bytes(data, "little"))
                    elif OBJ_LO <= va < OBJ_HI:
                        st[rn(dst.reg)] = ("mem", va, 0, w)
                    else:
                        st[rn(dst.reg)] = ("abs", va)
                elif base and base[0] == "obj":
                    off = base[2] + m.mem.disp
                    o = base[1]
                    bs = bytearray()
                    ok = True
                    for k in range(w):
                        b = mem[o].get(off + k)
                        if b is None:
                            ok = False
                            break
                        bs.append(b)
                    st[rn(dst.reg)] = ("vec", bytes(bs)) if ok else ("unk",)
                elif base and base[0] == "mem":
                    st[rn(dst.reg)] = ("unk",)
                else:
                    st[rn(dst.reg)] = ("unk",)
            elif len(ops) == 3 and ops[2].type == OP_MEM:
                m = ops[2]
                base = st.get(rn(m.mem.base))
                if base and base[0] == "obj":
                    o = base[1]
                    off = base[2] + m.mem.disp
                    for si, dst in enumerate(ops[:2]):
                        if dst.type != OP_REG:
                            continue
                        w = load_width(ins, dst.reg)
                        oo = off + si * w
                        bs = bytearray()
                        ok = True
                        for k in range(w):
                            b = mem[o].get(oo + k)
                            if b is None:
                                ok = False
                                break
                            bs.append(b)
                        st[rn(dst.reg)] = ("vec", bytes(bs)) if ok else ("unk",)
            continue
        if mn in ("str", "strb", "strh", "stur", "sturb", "sturh", "stp"):
            m = None
            srcs = []
            if len(ops) == 2 and ops[1].type == OP_MEM:
                srcs, m = [ops[0]], ops[1]
            elif len(ops) == 3 and ops[2].type == OP_MEM:
                srcs, m = [ops[0], ops[1]], ops[2]
            if m is not None:
                base = st.get(rn(m.mem.base))
                if base and base[0] == "obj":
                    a, off = base[1], base[2] + m.mem.disp
                    objs.add(a)
                    for si, src in enumerate(srcs):
                        if src.type != OP_REG:
                            continue
                        w = store_width(ins, src.reg)
                        oo = off + si * w
                        if is_zr(src.reg):
                            lengths.setdefault(a, oo)
                            continue
                        v = st.get(rn(src.reg))
                        if not v:
                            continue
                        data = None
                        if v[0] == "int":
                            if (v[1] & 0xFF) == 0 and w == 1 and pass_no == 1:
                                lengths.setdefault(a, oo)
                                continue
                            data = (v[1] & ((1 << (8 * w)) - 1)).to_bytes(w, "little")
                        elif v[0] == "vec":
                            data = v[1][:w]
                        if data is None:
                            continue
                        if pass_no == 1:
                            for k, b in enumerate(data):
                                mem[a][oo + k] = b
                        else:
                            if oo == lengths.get(a) and w == 1:
                                continue
                            same = all(cipher_src[a].get(oo + k, b) == b for k, b in enumerate(data))
                            if not same:
                                dec_hi[a] = max(dec_hi.get(a, 0), oo + w)
                                for k, b in enumerate(data):
                                    mem[a][oo + k] = b
            continue
        if mn in ("eor", "orr", "and", "bic", "orn", "eon", "bics", "add", "sub", "lsl", "lsr", "asr", "rbit", "clz"):
            if len(ops) == 3:
                va = ops[1]
                vb = ops[2]
                if va.type == OP_IMM:
                    va_v = ("int", va.imm)
                elif va.type == OP_REG:
                    va_v = st.get(rn(va.reg))
                else:
                    va_v = None
                if vb.type == OP_IMM:
                    if mn in ("lsl", "lsr", "asr"):
                        vb_v = ("int", vb.imm)
                    else:
                        vb_v = ("int", vb.imm)
                elif vb.type == OP_REG:
                    vb_v = st.get(rn(vb.reg))
                else:
                    vb_v = None
                st[rn(ops[0].reg)] = alu(mn, va_v, vb_v)
            continue
        if mn in ("bsl", "bit", "bif"):
            if len(ops) == 3:
                vd = st.get(rn(ops[0].reg))
                vn = st.get(rn(ops[1].reg))
                vm = st.get(rn(ops[2].reg))
                st[rn(ops[0].reg)] = bsel(mn, vd, vn, vm)
            continue
        if mn == "bl":
            target = ops[0].imm if ops and ops[0].type == OP_IMM else -1
            if target == 0x303258:
                v = st.get("x0")
                if v and v[0] == "abs" and OBJ_LO <= v[1] < OBJ_HI:
                    objs.add(v[1])
                    st["x0"] = ("obj", v[1], 0)
                else:
                    st["x0"] = ("unk",)
            else:
                for r in list(st):
                    if r[0] == "x" and r[1:].isdigit() and int(r[1:]) <= 18:
                        del st[r]
                    elif r[0] == "v":
                        del st[r]
            continue
        continue


def to_vec(v):
    if v is None:
        return None
    if v[0] == "vec":
        return v[1]
    if v[0] == "int":
        return (v[1] & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    return None


def from_vec(b):
    if b is None:
        return ("unk",)
    return ("vec", b) if len(b) > 8 else ("int", int.from_bytes(b, "little"))


def alu(mn, a, b):
    ba, bb = to_vec(a), to_vec(b)
    if mn in ("lsl", "lsr", "asr", "rbit", "clz"):
        if ba is None or (b is None or b[0] != "int"):
            return ("unk",)
        x = int.from_bytes(ba, "little")
        n = b[1] & 63
        if mn == "lsl":
            x = (x << n) & 0xFFFFFFFFFFFFFFFF
        elif mn == "lsr":
            x >>= n
        elif mn == "asr":
            if x >> 63:
                x = ~((~x) >> n)
            else:
                x >>= n
        elif mn == "rbit":
            x = int(bin(x)[2:].zfill(64)[::-1], 2)
        else:
            x = 64 - x.bit_length()
        return ("int", x & 0xFFFFFFFFFFFFFFFF)
    if ba is None or bb is None:
        return ("unk",)
    n = max(len(ba), len(bb))
    ba = ba.ljust(n, b"\x00")
    bb = bb.ljust(n, b"\x00")
    out = bytearray(n)
    for i in range(n):
        x, y = ba[i], bb[i]
        if mn == "eor" or mn == "eon":
            r = x ^ y
        elif mn == "orr":
            r = x | y
        elif mn == "orn":
            r = x | (~y & 0xFF)
        elif mn == "and":
            r = x & y
        elif mn == "bic":
            r = x & (~y & 0xFF)
        elif mn in ("bics",):
            r = x & (~y & 0xFF)
        elif mn == "add":
            r = None
        elif mn == "sub":
            r = None
        else:
            r = None
        if r is None:
            break
        out[i] = r & 0xFF
    else:
        return from_vec(bytes(out))
    if mn in ("add", "sub"):
        xa = int.from_bytes(ba, "little")
        xb = int.from_bytes(bb, "little")
        return ("int", (xa + xb if mn == "add" else xa - xb) & 0xFFFFFFFFFFFFFFFF)
    return ("unk",)


def bsel(mn, vd, vn, vm):
    bd, bn, bm = to_vec(vd), to_vec(vn), to_vec(vm)
    if bn is None or bm is None:
        return ("unk",)
    if mn == "bsl":
        if bd is None:
            return ("unk",)
        n = max(len(bn), len(bm), len(bd))
        bd = bd.ljust(n, b"\x00")
        bn = bn.ljust(n, b"\x00")
        bm = bm.ljust(n, b"\x00")
        return ("vec", bytes(((bn[i] & bd[i]) | (bm[i] & (~bd[i] & 0xFF))) for i in range(n)))
    if mn == "bit":
        if bd is None:
            return ("unk",)
        n = max(len(bn), len(bm), len(bd))
        bd = bd.ljust(n, b"\x00")
        bn = bn.ljust(n, b"\x00")
        bm = bm.ljust(n, b"\x00")
        return ("vec", bytes(((bn[i] & bm[i]) | (bd[i] & (~bm[i] & 0xFF))) for i in range(n)))
    if bd is None:
        return ("unk",)
    n = max(len(bn), len(bm), len(bd))
    bd = bd.ljust(n, b"\x00")
    bn = bn.ljust(n, b"\x00")
    bm = bm.ljust(n, b"\x00")
    return ("vec", bytes(((bn[i] & (~bm[i] & 0xFF)) | (bd[i] & bm[i])) for i in range(n)))


run(1)
print(f"pass1 objs={len(objs)} cipher_offsets={sum(len(v) for v in mem.values())}", file=sys.stderr)
import copy
cipher_src = {k: dict(v) for k, v in mem.items()}
for o in list(mem):
    ln = lengths.get(o)
    if ln is not None and ln in mem[o]:
        del mem[o][ln]
cipher_src = {k: dict(v) for k, v in mem.items()}
run(2)

out = []
okn = 0
for o in sorted(objs):
    dh = dec_hi.get(o)
    lz = lengths.get(o)
    ln = min(dh, lz) if (dh is not None and lz is not None) else (dh or lz)
    if ln is None:
        ln = max(mem[o]) + 1 if mem[o] else 0
    bs = bytes(mem[o].get(i, 0) for i in range(ln))
    z = bs.find(b"\x00")
    if z >= 0:
        bs = bs[:z]
    complete = all(i in mem[o] for i in range(ln))
    try:
        text = bs.decode("utf-8")
    except UnicodeDecodeError:
        text = bs.decode("latin-1")
    printable = sum(1 for c in bs if 32 <= c < 127 or c in (9, 10, 13) or c >= 0x80)
    flag = "ok" if complete else "part"
    if complete:
        okn += 1
    out.append((o, ln, flag, text, printable, ln))

with open("extract/strings_sim.tsv", "w", encoding="utf-8") as f:
    for o, ln, flag, text, pr, n in out:
        f.write(f"{o:#x}\t{ln}\t{flag}\t{pr}/{n}\t{text}\n")

print(f"objs={len(objs)} complete={okn}", file=sys.stderr)
for o, ln, flag, text, pr, n in out:
    if pr == n and n > 1:
        print(f"{o:#08x} {ln:3d} {flag} {text}")
