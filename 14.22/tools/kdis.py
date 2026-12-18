import sys, capstone
F="kernel.elf"
BASEOFF=0xffffffff80200000  # VA - BASEOFF = file offset (uniform across LOADs)
data=open(F,"rb").read()
def dis(va,n):
    off=va-BASEOFF
    code=data[off:off+n]
    md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail=False
    for ins in md.disasm(code, va):
        print("0x%x:\t%-10s\t%s" % (ins.address, ins.mnemonic, ins.op_str))
if __name__=="__main__":
    va=int(sys.argv[1],16); n=int(sys.argv[2],0) if len(sys.argv)>2 else 64
    dis(va,n)
