import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from capstone import *
data = open("payload.bin","rb").read()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
start = int(sys.argv[1],16); n = int(sys.argv[2])
for insn in md.disasm(data[start:start+n*4], start):
    print("%08X: %-8s %s" % (insn.address, insn.mnemonic, insn.op_str))
