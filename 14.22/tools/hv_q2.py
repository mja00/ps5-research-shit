import idapro, idautils, idc, ida_funcs, ida_name, ida_bytes, ida_hexrays
idapro.open_database("/home/matta/.omp/agent/idbs/78f7223d364a46a7-KIMUNAKI_hypervisor_14.22.elf/KIMUNAKI_hypervisor_14.22.elf.i64", True)
import ida_auto; ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()
import sys
mode=sys.argv[1]
if mode=="callers":
    for a in sys.argv[2:]:
        ea=int(a,16)
        print(f"=== CALLERS of {ea:#x} {ida_funcs.get_func_name(ea)} ===")
        seen=set()
        for xr in idautils.XrefsTo(ea):
            f=ida_funcs.get_func(xr.frm)
            if f and f.start_ea not in seen:
                seen.add(f.start_ea)
                print(f"  {xr.frm:#x} in {f.start_ea:#x} {ida_funcs.get_func_name(f.start_ea)}")
elif mode=="dec":
    for a in sys.argv[2:]:
        ea=int(a,16); f=ida_funcs.get_func(ea); s=f.start_ea if f else ea
        print(f"=== DECOMPILE {s:#x} {ida_funcs.get_func_name(s)} ===")
        try: print(str(ida_hexrays.decompile(s)))
        except Exception as e: print("ERR",e)
elif mode=="coderef":
    # find code that references a data address (e.g. a string addr)
    for a in sys.argv[2:]:
        ea=int(a,16)
        print(f"=== CODE REFS to {ea:#x} ===")
        for xr in idautils.XrefsTo(ea):
            f=ida_funcs.get_func(xr.frm)
            print(f"  {xr.frm:#x} in {(f.start_ea if f else 0):#x} {ida_funcs.get_func_name(f.start_ea) if f else '?'}")
idapro.close_database(False)
