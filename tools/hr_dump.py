"""IDA 批处理伪代码导出（无交互、无超时）。

用法（命令行）：
    set HR_DUMP_ARGS=<outdir> <addr>[,<addr>...]
    idat64.exe -A -S"tools/hr_dump.py" payload_copy.bin

输出：
    <outdir>/<addr>.c        每个函数的 Hex-Rays 伪代码
    <outdir>/index.tsv       addr<TAB>name<TAB>size<TAB>seconds<TAB>lines<TAB>status
"""

import os
import time
import traceback

import ida_auto
import ida_funcs
import ida_hexrays
import ida_nalt
import idc


def log(msg):
    print(msg, flush=True)


def main():
    ida_auto.auto_wait()
    raw = os.environ.get("HR_DUMP_ARGS", "").strip()
    if not raw:
        log("HR_DUMP_ARGS empty")
        idc.qexit(1)
        return
    outdir, _, addrs = raw.partition(" ")
    os.makedirs(outdir, exist_ok=True)
    try:
        ida_hexrays.init_hexrays_plugin()
    except Exception:
        pass
    index = open(os.path.join(outdir, "index.tsv"), "a", encoding="utf-8")
    for item in addrs.replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            ea = int(item, 16)
            fn = ida_funcs.get_func(ea)
            if fn is None:
                index.write(f"{item}\t?\t0\t0\t0\tno-func\n")
                index.flush()
                continue
            t0 = time.time()
            cf = ida_hexrays.decompile(fn.start_ea)
            dt = time.time() - t0
            text = str(cf) if cf else ""
            path = os.path.join(outdir, f"{ea:x}.c")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            index.write(
                f"{ea:x}\t{ida_funcs.get_func_name(fn.start_ea)}\t"
                f"{fn.end_ea - fn.start_ea}\t{dt:.1f}\t{text.count(chr(10)) + 1}\tok\n"
            )
            index.flush()
            log(f"[+] {ea:x} {dt:.1f}s {len(text)} bytes")
        except Exception as exc:
            index.write(f"{item}\t?\t0\t0\t0\terror:{type(exc).__name__}\n")
            index.flush()
            log(f"[-] {item} {exc}")
            traceback.print_exc()
    index.close()
    idc.qexit(0)


main()
