#!/usr/bin/env python3
"""OLLVM 控制流平坦化（CFF）还原工具。

针对 Nian 3.0-16 payload 中被 OLLVM 处理过的函数。每个基本块尾部为：

    ldr  xT, [xB, xI]        ; xT = 表项（8 字节，值为 target - delta）
    add  xT, xT, xD          ; xT = 真实目标
    br   xT

xI 由块内 `cmp/ccmp/cset` + `mov wI1,#imm` + `mov wI2,#imm` +
`csel xI, xA, xB, cond` 得到，因此每个 br 只有两个候选目标。

工具静态求值出 xB（跳转表基址）、xD（delta）和两个索引，得到两个目标；
可选地把 `add xT,xT,xD` 改写为 `b.cond T_true`、把 `br xT` 改写为
`b T_false`，其余指令（含夹在中间的 movk/stp）原样保留，让 IDA 恢复 CFG。
"""
import argparse
import bisect
import json
import struct
import sys
from collections import Counter, defaultdict

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import (ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM,
                            ARM64_SFT_INVALID)
from elftools.elf.elffile import ELFFile

M64 = (1 << 64) - 1

COND_CODE = {'eq': 0, 'ne': 1, 'hs': 2, 'cs': 2, 'lo': 3, 'cc': 3,
             'mi': 4, 'pl': 5, 'vs': 6, 'vc': 7, 'hi': 8, 'ls': 9,
             'ge': 10, 'lt': 11, 'gt': 12, 'le': 13}

FLAG_WRITERS = {'cmp', 'cmn', 'tst', 'ccmp', 'ccmn', 'adds', 'subs', 'ands',
                'bics', 'negs', 'adcs', 'sbcs'}

NOP = 0xD503201F


def enc_b(pc, target):
    imm = (target - pc) & M64
    if imm >= 1 << 63:
        imm -= 1 << 64
    if imm % 4 or not -(1 << 27) <= imm < (1 << 27):
        raise ValueError('b 越界 %x -> %x' % (pc, target))
    return 0x14000000 | ((imm >> 2) & 0x3FFFFFF)


def enc_bcond(pc, target, cond):
    imm = (target - pc) & M64
    if imm >= 1 << 63:
        imm -= 1 << 64
    if imm % 4 or not -(1 << 20) <= imm < (1 << 20):
        raise ValueError('b.cond 越界 %x -> %x' % (pc, target))
    return 0x54000000 | (COND_CODE[cond] << 0) | (((imm >> 2) & 0x7FFFF) << 5)


def emulate_prologue(binf, start, md, max_steps=400):
    """从函数入口执行到第一个 br，返回寄存器快照，用于补全远离序言的常量寄存器。"""
    try:
        from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
        import unicorn.arm64_const as uac
        from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_X0,
                                         UC_ARM64_REG_X29, UC_ARM64_REG_X30,
                                         UC_ARM64_REG_PC)
    except ImportError:
        return {}
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped = []
    for vaddr, off, size, memsz in binf.segs:
        page = vaddr & ~0xFFF
        span = ((vaddr + memsz - page) + 0xFFF) & ~0xFFF
        merged = False
        for k, (mp, ms) in enumerate(mapped):
            if page < mp + ms and mp < page + span:
                lo = min(mp, page)
                hi = max(mp + ms, page + span)
                mapped[k] = (lo, hi - lo)
                merged = True
                break
        if not merged:
            mapped.append((page, span))
    mapped.sort()
    for mp, ms in mapped:
        try:
            uc.mem_map(mp, ms)
        except UcError:
            return {}
    for vaddr, off, size, memsz in binf.segs:
        try:
            uc.mem_write(vaddr, bytes(binf.data[off:off + size]))
        except UcError:
            return {}
    STACK = 0x100000000
    try:
        uc.mem_map(STACK, 0x100000)
    except UcError:
        return {}
    uc.reg_write(UC_ARM64_REG_SP, STACK + 0x80000)
    uc.reg_write(UC_ARM64_REG_X29, STACK + 0x80000)
    uc.reg_write(UC_ARM64_REG_X30, 0)
    stop = {'hit': False}
    seed = {}

    def snap():
        for k in range(31):
            try:
                seed['x%d' % k] = uc.reg_read(getattr(uac, 'UC_ARM64_REG_X%d' % k))
            except (UcError, KeyError):
                pass

    def hook(uc_, addr, size, user):
        try:
            ins = next(md.disasm(bytes(uc_.mem_read(addr, 4)), addr))
        except (StopIteration, UcError):
            return
        if ins.mnemonic in ('br', 'ret'):
            stop['hit'] = True
            snap()
            uc_.emu_stop()
    uc.hook_add(UC_HOOK_CODE, hook)
    try:
        uc.emu_start(start, 0, count=max_steps)
    except UcError:
        snap()
    if not stop['hit'] and not seed:
        return {}
    return seed


class Bin:
    def __init__(self, path):
        self.path = path
        self.data = bytearray(open(path, 'rb').read())
        self.segs = []
        with open(path, 'rb') as fp:
            elf = ELFFile(fp)
            for seg in elf.iter_segments():
                if seg['p_type'] != 'PT_LOAD':
                    continue
                self.segs.append((seg['p_vaddr'], seg['p_offset'], seg['p_filesz'], seg['p_memsz']))
        self.segs.sort()

    def off(self, va):
        for vaddr, off, size, memsz in self.segs:
            if vaddr <= va < vaddr + size:
                return off + (va - vaddr)
        raise ValueError('va %x 不在 PT_LOAD 段内' % va)

    def has(self, va):
        try:
            self.off(va)
            return True
        except ValueError:
            return False

    def u32(self, va):
        return struct.unpack_from('<I', self.data, self.off(va))[0]

    def u64(self, va):
        return struct.unpack_from('<Q', self.data, self.off(va))[0]

    def put32(self, va, val):
        struct.pack_into('<I', self.data, self.off(va), val & 0xFFFFFFFF)

    def read(self, va, size):
        off = self.off(va)
        n = size
        for vaddr, _o, fsz, _m in self.segs:
            if vaddr <= va < vaddr + fsz:
                n = min(size, vaddr + fsz - va)
                break
        return bytes(self.data[off:off + n])
    def save(self, path):
        open(path, 'wb').write(bytes(self.data))


class Func:
    def __init__(self, binf, start, end):
        self.b = binf
        self.start = start
        self.end = end
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.md.detail = True
        raw = bytes(self.b.data[self.b.off(start):self.b.off(end)])
        self.insns = list(self.md.disasm(raw, start))
        self.idx = {i.address: k for k, i in enumerate(self.insns)}
        self.defs = {}
        for k, i in enumerate(self.insns):
            ops = i.operands
            if ops and ops[0].type == ARM64_OP_REG:
                self.defs.setdefault(i.reg_name(ops[0].reg)[1:], []).append(k)
            if i.mnemonic in ('ldp', 'ldpsw', 'ldnp') and len(ops) >= 3 and ops[1].type == ARM64_OP_REG:
                self.defs.setdefault(i.reg_name(ops[1].reg)[1:], []).append(k)
        self.def_addrs = {s: [self.insns[k].address for k in v] for s, v in self.defs.items()}
        self.seed = emulate_prologue(binf, start, self.md)

    def last_writer(self, reg, before, lo=None):
        lst = self.defs.get(reg[1:])
        if not lst:
            return None
        addrs = self.def_addrs[reg[1:]]
        p = bisect.bisect_left(addrs, before) - 1
        if p < 0:
            return None
        if lo is not None and addrs[p] < lo:
            return None
        return self.insns[lst[p]]

    def inside(self, va):
        return self.start <= va < self.end

    def ins_at(self, va):
        k = self.idx.get(va)
        return self.insns[k] if k is not None else None

    def block_start(self, before):
        k = self.idx.get(before)
        if k is None:
            return self.start
        for j in range(k - 1, -1, -1):
            ins = self.insns[j]
            if ins.mnemonic in ('b', 'br', 'ret', 'brk', 'hlt', 'svc'):
                return ins.address + 4
        return self.start

    def writer(self, reg, before, limit=80):
        suffix = reg[1:]
        k = self.idx.get(before)
        if k is None:
            return None
        for j in range(k - 1, max(-1, k - limit), -1):
            ins = self.insns[j]
            if ins.mnemonic in ('b', 'bl', 'br', 'ret') or ins.mnemonic.startswith('b.'):
                return None
            if not ins.operands or ins.operands[0].type != ARM64_OP_REG:
                continue
            if ins.reg_name(ins.operands[0].reg)[1:] == suffix:
                return ins
        return None

    def imm_chain(self, reg, before):
        w = self.writer(reg, before)
        if w is None or w.mnemonic not in ('mov', 'movz', 'movk'):
            return None
        if len(w.operands) < 2 or w.operands[1].type != ARM64_OP_IMM:
            return None
        suffix = reg[1:]
        k = self.idx[w.address]
        seq = []
        while k >= 0 and k >= self.idx[w.address] - 40:
            ins = self.insns[k]
            if k != self.idx[w.address] and (ins.mnemonic in ('b', 'bl', 'br', 'ret') or ins.mnemonic.startswith('b.')):
                break
            if ins.operands and ins.operands[0].type == ARM64_OP_REG and \
                    ins.reg_name(ins.operands[0].reg)[1:] == suffix:
                if ins.mnemonic in ('mov', 'movz', 'movk'):
                    seq.append(ins)
                    if ins.mnemonic in ('mov', 'movz'):
                        break
                else:
                    return None
            k -= 1
        if not seq or seq[-1].mnemonic not in ('mov', 'movz'):
            return None
        val = 0
        for ins in reversed(seq):
            if ins.mnemonic in ('mov', 'movz'):
                val = ins.operands[1].imm & M64
            else:
                imm = ins.operands[1].imm & 0xffff
                sh = 0
                if ins.operands[1].shift.type != ARM64_SFT_INVALID:
                    sh = ins.operands[1].shift.value
                val = (val & ~(0xffff << sh)) | (imm << sh)
        return val & M64


class Sym:
    def __init__(self, fn):
        self.fn = fn
        self.imm_cache = {}
        self.mem_cache = {}

    def val(self, reg, before, depth=0):
        if reg in ('xzr', 'wzr'):
            return 0
        if depth > 8:
            return None
        fn = self.fn
        w = fn.writer(reg, before)
        if w is None:
            return fn.seed.get(reg)
        m = w.mnemonic
        ops = w.operands
        try:
            if m in ('mov', 'movz'):
                if len(ops) == 2 and ops[1].type == ARM64_OP_IMM:
                    return ops[1].imm & M64
                if len(ops) == 2 and ops[1].type == ARM64_OP_REG:
                    return self.val(w.reg_name(ops[1].reg), w.address, depth + 1)
                return None
            if m == 'movk':
                return fn.imm_chain(reg, before)
            if m == 'movn':
                if ops[1].type != ARM64_OP_IMM:
                    return None
                v = (~ops[1].imm) & M64
                if reg.startswith('w'):
                    v &= 0xFFFFFFFF
                return v
            if m in ('adrp', 'adr'):
                return ops[1].imm & M64
            if m == 'orr' and len(ops) == 3 and ops[1].type == ARM64_OP_REG and \
                    w.reg_name(ops[1].reg) in ('xzr', 'wzr') and ops[2].type == ARM64_OP_REG:
                return self.val(w.reg_name(ops[2].reg), w.address, depth + 1)
            if m in ('add', 'sub'):
                a = self.val(w.reg_name(ops[1].reg), w.address, depth + 1)
                if a is None:
                    return None
                if ops[2].type == ARM64_OP_IMM:
                    b = ops[2].imm
                elif ops[2].type == ARM64_OP_REG:
                    b = self.val(w.reg_name(ops[2].reg), w.address, depth + 1)
                    if b is None:
                        return None
                else:
                    return None
                v = (a + b) if m == 'add' else (a - b)
                return v & M64
            if m in ('ldr', 'ldur'):
                if len(ops) != 2 or ops[1].type != ARM64_OP_MEM:
                    return None
                mem = ops[1]
                if mem.mem.index != 0:
                    return None
                base = self.val(w.reg_name(mem.mem.base), w.address, depth + 1)
                if base is None:
                    return None
                addr = (base + mem.mem.disp) & M64
                if not fn.b.has(addr):
                    return None
                key = (addr, ops[0].reg)
                if key in self.mem_cache:
                    return self.mem_cache[key]
                if w.reg_name(ops[0].reg).startswith('w'):
                    return fn.b.u32(addr)
                return fn.b.u64(addr)
            return None
        except (ValueError, IndexError):
            return None


class Resolver:
    STORES = ('str', 'stp', 'stur', 'stnp', 'st1', 'st2', 'st3', 'st4')
    NODEST = ('cmp', 'cmn', 'tst', 'ccmp', 'ccmn', 'br', 'b', 'bl', 'blr', 'ret',
              'cbz', 'cbnz', 'tbz', 'tbnz', 'nop', 'svc', 'brk', 'hlt')

    def __init__(self, fn, sym=None):
        self.fn = fn
        self.md = fn.md
        self.csel_seen = []
        self.sites = {}
        self.lo = None
        self.relaxed = False

    def block_start(self, before):
        fn = self.fn
        k = fn.idx.get(before)
        if k is None:
            return fn.start
        for j in range(k - 1, -1, -1):
            ins = fn.insns[j]
            if ins.mnemonic in ('b', 'br', 'ret', 'brk', 'hlt', 'svc'):
                return ins.address + 4
        return fn.start

    def def_of(self, reg, before, limit=240):
        ins = self.fn.last_writer(reg, before, lo=self.lo)
        if ins is None and self.relaxed:
            ins = self.fn.last_writer(reg, before)
        if ins is not None and ins.mnemonic in self.NODEST:
            return None
        return ins

    def ev(self, reg, before, pick, depth=0):
        if self.lo is None:
            self.lo = self.block_start(before)
        if reg in ('xzr', 'wzr'):
            return 0
        if depth > 12:
            return None
        fn = self.fn
        w = self.def_of(reg, before)
        if w is None:
            v = fn.seed.get(reg)
            if v is None and reg.startswith('w'):
                v = fn.seed.get('x' + reg[1:])
                if v is not None:
                    v &= 0xFFFFFFFF
            return v
        m = w.mnemonic
        ops = w.operands

        def E(r):
            return self.ev(r, w.address, pick, depth + 1)

        is_w = reg.startswith('w')
        try:
            if m in ('mov', 'movz', 'movn'):
                if len(ops) < 2:
                    return None
                if ops[1].type == ARM64_OP_IMM:
                    v = ops[1].imm & M64
                    if m == 'movn':
                        v = (~v) & M64
                elif ops[1].type == ARM64_OP_REG:
                    v = E(w.reg_name(ops[1].reg))
                    if v is None:
                        return None
                else:
                    return None
                return v & 0xFFFFFFFF if is_w else v
            if m == 'movk':
                v = fn.imm_chain(reg, w.address + 4)
                return None if v is None else (v & 0xFFFFFFFF if is_w else v)
            if m in ('adrp', 'adr'):
                if ops[1].type != ARM64_OP_IMM:
                    return None
                return ops[1].imm & M64
            if m == 'orr' and len(ops) == 3 and ops[1].type == ARM64_OP_REG \
                    and w.reg_name(ops[1].reg) in ('xzr', 'wzr') and ops[2].type == ARM64_OP_REG:
                v = E(w.reg_name(ops[2].reg))
                return v
            if m in ('add', 'sub'):
                if ops[1].type != ARM64_OP_REG:
                    return None
                a = E(w.reg_name(ops[1].reg))
                if a is None:
                    return None
                if ops[2].type == ARM64_OP_IMM:
                    b = ops[2].imm
                elif ops[2].type == ARM64_OP_REG:
                    b = E(w.reg_name(ops[2].reg))
                    if b is None:
                        return None
                else:
                    return None
                v = (a + b) if m == 'add' else (a - b)
                return v & 0xFFFFFFFF if is_w else v & M64
            if m in ('ldr', 'ldur', 'ldrsw'):
                if len(ops) != 2 or ops[1].type != ARM64_OP_MEM:
                    return None
                mem = ops[1]
                base = E(w.reg_name(mem.mem.base))
                if base is None:
                    return None
                idx = 0
                if mem.mem.index:
                    idx = E(w.reg_name(mem.mem.index))
                    if idx is None:
                        return None
                    if ops[1].shift.type != ARM64_SFT_INVALID:
                        idx <<= ops[1].shift.value
                addr = (base + idx + mem.mem.disp) & M64
                if not fn.b.has(addr):
                    return None
                dname = w.reg_name(ops[0].reg)
                if dname.startswith('w'):
                    return fn.b.u32(addr)
                return fn.b.u64(addr)
            if m == 'csel' and len(ops) >= 3:
                cond = w.op_str.split(',')[-1].strip()
                if cond not in COND_CODE:
                    return None
                self.csel_seen.append(cond)
                a = E(w.reg_name(ops[1].reg))
                b = E(w.reg_name(ops[2].reg))
                if a is None or b is None:
                    return None
                v = a if pick else b
                return v & 0xFFFFFFFF if is_w else v
            if m == 'cset' and len(ops) >= 1:
                return None
            if m in ('and', 'eor', 'lsl', 'lsr', 'asr', 'ubfx', 'sbfx') and len(ops) == 3 \
                    and ops[2].type == ARM64_OP_IMM:
                a = E(w.reg_name(ops[1].reg))
                if a is None:
                    return None
                if m == 'and':
                    v = a & ops[2].imm
                elif m == 'eor':
                    v = a ^ ops[2].imm
                elif m == 'lsl':
                    v = a << ops[2].imm
                elif m == 'lsr':
                    v = a >> ops[2].imm
                elif m == 'asr':
                    v = a >> ops[2].imm
                else:
                    v = (a >> ops[2].imm) & ((1 << 32) - 1)
                return v & 0xFFFFFFFF if is_w else v & M64
            return None
        except (ValueError, IndexError, struct.error):
            return None

    def resolve(self, br):
        fn = self.fn
        ops = br.operands
        if not ops or ops[0].type != ARM64_OP_REG:
            return None
        tname = br.reg_name(ops[0].reg)

        def ok(a):
            return a is not None and fn.inside(a) and fn.ins_at(a) is not None

        self.csel_seen = []
        self.lo = self.block_start(br.address)
        self.relaxed = False
        t = self.ev(tname, br.address, True)
        f = self.ev(tname, br.address, False)
        if not ok(t) and not ok(f):
            self.csel_seen = []
            self.relaxed = True
            t = self.ev(tname, br.address, True)
            f = self.ev(tname, br.address, False)
        cond = self.csel_seen[0] if self.csel_seen else None
        add = self.def_of(tname, br.address)
        ldr = None
        base = delta = None
        if add is not None and add.mnemonic == 'add' and len(add.operands) == 3 \
                and add.operands[1].type == ARM64_OP_REG and add.operands[2].type == ARM64_OP_REG:
            delta = self.ev(add.reg_name(add.operands[2].reg), add.address, True)
            ldr = self.def_of(add.reg_name(add.operands[1].reg), add.address)
        if ldr is not None and ldr.mnemonic in ('ldr', 'ldur') and len(ldr.operands) == 2 \
                and ldr.operands[1].type == ARM64_OP_MEM:
            mem = ldr.operands[1]
            base = self.ev(ldr.reg_name(mem.mem.base), ldr.address, True)

        if not ok(t):
            t = None
        if not ok(f):
            f = None
        if t is None and f is None:
            return None
        if t is None:
            t = f
        if f is None:
            f = t
        single = t == f
        if single:
            cond = None
        return dict(br=br.address, add=add.address if add is not None else None,
                    ldr=ldr.address if ldr is not None else None, csel=None,
                    base=base, delta=delta, cond=cond, idx_true=None, idx_false=None,
                    t=t, f=f, single=single)

    def scan(self):
        for ins in self.fn.insns:
            if ins.mnemonic != 'br':
                continue
            r = self.resolve(ins)
            if r is not None:
                self.sites[ins.address] = r
        return self.sites


def build_cfg(fn, sites):
    succ = {}

    def succ_of(va):
        ins = fn.ins_at(va)
        if ins is None:
            return []
        m = ins.mnemonic
        if m == 'br':
            r = sites.get(va)
            return [t for t in (r['t'], r['f']) if t is not None] if r else []
        if m == 'b':
            return [ins.operands[-1].imm]
        if m.startswith('b.') or m in ('cbz', 'cbnz', 'tbz', 'tbnz'):
            t = ins.operands[2].imm if m in ('tbz', 'tbnz') else ins.operands[-1].imm
            return [t, va + 4]
        if m in ('ret', 'brk', 'hlt', 'svc'):
            return []
        return [va + 4]

    seen = set()
    order = []
    stack = [fn.start]
    while stack:
        va = stack.pop()
        if va in seen or not fn.inside(va):
            continue
        seen.add(va)
        order.append(va)
        for t in succ_of(va):
            if t not in seen:
                stack.append(t)
    return seen, order, succ_of


def patch(fn, binf, sites, dry=False, strict=False):
    """把可解析的两路分发改写成 b.cond + b。返回补丁列表。"""
    out = []
    for va, r in sorted(sites.items()):
        if r['t'] is None:
            continue
        if not fn.inside(r['t']):
            continue
        if r['add'] is None:
            continue
        if not (fn.block_start(va) <= r['add'] < va):
            continue
        if strict and r['add'] + 4 != va:
            continue
        tname = fn.md.reg_name(fn.ins_at(va).operands[0].reg)
        bad = False
        for j in range(fn.idx[r['add']] + 1, fn.idx[va]):
            mi = fn.insns[j]
            if mi.operands and mi.operands[0].type == ARM64_OP_REG \
                    and mi.reg_name(mi.operands[0].reg)[1:] == tname[1:] \
                    and mi.mnemonic not in ('str', 'stp', 'stur'):
                bad = True
                break
        if bad:
            continue
        single = r.get('single')
        if not single:
            if r['f'] is None or not fn.inside(r['f']) or r['cond'] is None:
                continue
            if va == r['add']:
                continue
            try:
                w1 = enc_bcond(r['add'], r['t'], r['cond'])
                w2 = enc_b(va, r['f'])
            except ValueError:
                continue
            out.append(dict(br=va, add=r['add'], cond=r['cond'], t=r['t'], f=r['f'],
                            word_cond=w1, word_b=w2))
            if not dry:
                binf.put32(r['add'], w1)
                binf.put32(va, w2)
        else:
            try:
                w1 = enc_b(r['add'], r['t'])
            except ValueError:
                continue
            if va == r['add']:
                continue
            out.append(dict(br=va, add=r['add'], cond=None, t=r['t'], f=None,
                            word_cond=w1, word_b=NOP))
            if not dry:
                binf.put32(r['add'], w1)
                binf.put32(va, NOP)
    return out


def patch_dyn(fn, binf, dyn, done, dry=False):
    out = []
    for va, tgts in sorted(dyn.items()):
        if va in done or not fn.inside(va):
            continue
        ins = fn.ins_at(va)
        if ins is None or ins.mnemonic != 'br':
            continue
        tgts = sorted(set(t for t in tgts if fn.inside(t) and fn.ins_at(t) is not None))
        if len(tgts) != 1:
            continue
        t = tgts[0]
        try:
            word = NOP if t == va + 4 else enc_b(va, t)
        except ValueError:
            continue
        out.append(dict(br=va, add=None, cond=None, t=t, f=None, word_b=word, src='dyn'))
        if not dry:
            binf.put32(va, word)
    return out


def has_br(binf, start, end):
    raw = binf.read(start, end - start)
    for i in range(0, len(raw) - 3, 4):
        if ((raw[i] | raw[i + 1] << 8 | raw[i + 2] << 16 | raw[i + 3] << 24)
                & 0xFFFFFC1F) == 0xD61F0000:
            return True
    return False


def batch(binf, fdes, dyn=None, strict=False):
    rows = []
    all_p = []
    tot_sites = tot_patch = 0
    for s, e in fdes:
        if not has_br(binf, s, e):
            continue
        fn = Func(binf, s, e)
        sites = Resolver(fn).scan()
        out = patch(fn, binf, sites, strict=strict) if sites else []
        done = {p['br'] for p in out}
        if dyn:
            sub = {k: v for k, v in dyn.items() if s <= k < e}
            if sub:
                out.extend(patch_dyn(fn, binf, sub, done))
        tot_sites += len(sites)
        tot_patch += len(out)
        all_p.extend(out)
        rows.append(dict(start=s, end=e, sites=len(sites), patched=len(out)))
        print('%x-%x 站点 %d 补丁 %d' % (s, e, len(sites), len(out)))
    return rows, tot_sites, tot_patch, all_p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bin', required=True)
    ap.add_argument('--func', help='start:end（十六进制）')
    ap.add_argument('--fdes', help='funcs.tsv（每行 start end，十六进制），批量模式')
    ap.add_argument('--json')
    ap.add_argument('--dot')
    ap.add_argument('--patched', help='输出打过补丁的二进制')
    ap.add_argument('--patch-json')
    ap.add_argument('--dyn', help='动态目标 JSON（br 地址→目标列表）')
    ap.add_argument('--strict', action='store_true', help='只补 add 与 br 相邻的站点，保证补丁前后行为等价')
    ap.add_argument('--quiet', action='store_true')
    args = ap.parse_args()
    binf = Bin(args.bin)
    if args.fdes:
        fdes = []
        for line in open(args.fdes):
            p = line.split()
            if len(p) >= 2:
                fdes.append((int(p[0], 16), int(p[1], 16)))
        dyn = None
        if args.dyn:
            dyn = {int(k): v for k, v in json.load(open(args.dyn)).items()}
        rows, tot_sites, tot_patch, patches = batch(binf, fdes, dyn, args.strict)
        if args.patched:
            binf.save(args.patched)
        print('函数 %d  站点 %d  补丁 %d' % (len(rows), tot_sites, tot_patch))
        if args.json:
            json.dump([{k: (hex(v) if isinstance(v, int) else v) for k, v in r.items()} for r in rows],
                      open(args.json, 'w'), indent=1)
        if args.patch_json:
            json.dump([{k: (hex(v) if isinstance(v, int) else v) for k, v in p.items()} for p in patches],
                      open(args.patch_json, 'w'), indent=1)
        return
    s, e = [int(x, 16) for x in args.func.split(':')]
    fn = Func(binf, s, e)
    sym = Sym(fn)
    sites = Resolver(fn, sym).scan()
    seen, order, succ_of = build_cfg(fn, sites)

    brs = [i.address for i in fn.insns if i.mnemonic == 'br']
    reach = [b for b in brs if b in seen]
    two = sum(1 for r in sites.values() if r['cond'] is not None and r['t'] and r['f'])
    if not args.quiet:
        print('函数 %x-%x  指令 %d  br %d' % (s, e, len(fn.insns), len(brs)))
        print('解析成功 %d（双路 %d，单路 %d）  未解析 %d' % (
            len(sites), two, len(sites) - two, len(brs) - len(sites)))
        print('可达指令 %d  可达 br %d  不可达 br %d' % (len(seen), len(reach), len(brs) - len(reach)))
        cnt = Counter()
        for r in sites.values():
            cnt[(r['base'], r['delta'])] += 1
        print('跳转表基址/delta 组合 %d 个:' % len(cnt))
        for (b, d), c in cnt.most_common(6):
            print('   base=%s delta=%s 站点=%d' % (hex(b) if b is not None else None, hex(d) if d is not None else None, c))

    if args.json:
        json.dump({hex(k): {kk: (hex(vv) if isinstance(vv, int) else vv)
                            for kk, vv in v.items()} for k, v in sites.items()},
                  open(args.json, 'w'), indent=1)

    if args.dot:
        with open(args.dot, 'w') as fp:
            fp.write('digraph f {\n  node [shape=box,fontname=monospace];\n')
            for va in order:
                ins = fn.ins_at(va)
                if ins is None:
                    continue
                fp.write('  n%x [label="%x %s %s"];\n' % (va, va, ins.mnemonic, ins.op_str.replace('"', '\\"')))
                for t in succ_of(va):
                    if t in seen:
                        fp.write('  n%x -> n%x;\n' % (va, t))
            fp.write('}\n')

    if args.patched:
        out = patch(fn, binf, sites, strict=args.strict)
        done = {p['br'] for p in out}
        if args.dyn:
            raw = json.load(open(args.dyn))
            dyn = {int(k): v for k, v in raw.items()}
            extra = patch_dyn(fn, binf, dyn, done)
            out.extend(extra)
        binf.save(args.patched)
        if not args.quiet:
            print('补丁 %d 处 -> %s' % (len(out), args.patched))
        if args.patch_json:
            json.dump([{k: (hex(v) if isinstance(v, int) else v) for k, v in p.items()} for p in out],
                      open(args.patch_json, 'w'), indent=1)


if __name__ == '__main__':
    main()
