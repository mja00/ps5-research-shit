import idapro, idautils, idc, ida_funcs, ida_name, ida_bytes, ida_hexrays, ida_auto
idapro.open_database("/home/matta/.omp/agent/idbs/78f7223d364a46a7-KIMUNAKI_hypervisor_14.22.elf/KIMUNAKI_hypervisor_14.22.elf.i64", True)
ida_auto.auto_wait(); ida_hexrays.init_hexrays_plugin()
import ida_segment
# 1. find instructions that branch to 0x4b925 (identity-map err tail)
TARGET=0x4b925
print(f"=== branches to {TARGET:#x} ===")
for f in idautils.Functions():
    for item in idautils.FuncItems(f):
        for xr in idautils.XrefsFrom(item,0):
            if xr.to==TARGET and xr.frm!=TARGET-0 and xr.frm<TARGET:
                pass
# simpler: scan code refs
for xr in idautils.XrefsTo(TARGET, 0):
    ff=ida_funcs.get_func(xr.frm)
    print(f"  from {xr.frm:#x} type={xr.type} in {(ff.start_ea if ff else 0):#x}")
# 2. decompile given addrs
import sys
for a in sys.argv[1:]:
    ea=int(a,16); f=ida_funcs.get_func(ea); s=f.start_ea if f else ea
    print(f"=== DEC {s:#x} {ida_funcs.get_func_name(s)} ===")
    try: print(str(ida_hexrays.decompile(s)))
    except Exception as e: print("ERR",e)
idapro.close_database(False)
