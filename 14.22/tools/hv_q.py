import idapro, idautils, idc, ida_funcs, ida_name, ida_bytes, ida_hexrays, ida_xref
idapro.open_database("/home/matta/.omp/agent/idbs/78f7223d364a46a7-KIMUNAKI_hypervisor_14.22.elf/KIMUNAKI_hypervisor_14.22.elf.i64", True)
import ida_auto; ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()

def xrefs_to_str(sub):
    # find string containing sub, print code xrefs
    res=[]
    for s in idautils.Strings():
        t=str(s)
        if sub.lower() in t.lower():
            ea=s.ea
            for xr in idautils.XrefsTo(ea):
                f=ida_funcs.get_func(xr.frm)
                fn=ida_funcs.get_func_name(f.start_ea) if f else "?"
                res.append((t[:70], xr.frm, f.start_ea if f else 0, fn))
    return res

import sys
mode=sys.argv[1] if len(sys.argv)>1 else "help"
if mode=="str":
    for sub in sys.argv[2:]:
        print(f"=== STRING XREFS: {sub!r} ===")
        for t,frm,fs,fn in xrefs_to_str(sub):
            print(f"  {frm:#x} in {fs:#x} {fn}  | {t!r}")
elif mode=="dec":
    for a in sys.argv[2:]:
        ea=int(a,16)
        f=ida_funcs.get_func(ea)
        s=f.start_ea if f else ea
        print(f"=== DECOMPILE {s:#x} {ida_funcs.get_func_name(s)} ===")
        try:
            cf=ida_hexrays.decompile(s)
            print(str(cf))
        except Exception as e:
            print("ERR",e)
elif mode=="funcs":
    for ea in idautils.Functions():
        print(f"{ea:#x}\t{ida_funcs.get_func_name(ea)}")
idapro.close_database(False)
