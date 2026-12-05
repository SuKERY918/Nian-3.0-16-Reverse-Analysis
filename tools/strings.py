import sys, re
d = open(sys.argv[1],'rb').read()
out = open(sys.argv[2],'w',encoding='utf-8')
pat = re.compile(rb'[\x20-\x7e\t]{6,}')
n=0
for m in pat.finditer(d):
    s = m.group().decode('latin1')
    out.write("%08x\t%s\n" % (m.start(), s))
    n+=1
out.close()
print("strings:", n)
