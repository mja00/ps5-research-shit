import idapro, idautils, idc, ida_funcs, ida_hexrays, ida_auto, sys
idapro.open_database("/home/matta/.t3/projects/ps5-exploration/14.22/kernel_named_next_work.i64", True)
ida_auto.auto_wait(); ida_hexrays.init_hexrays_plugin()
mode=sys.argv[1]
if mode=="xref":
    for a in sys.argv[2:]:
        ea=int(a,16); print(f"=== XREFS to data {ea:#x} {idc.get_name(ea)} ===")
        seen=set()
        for xr in idautils.XrefsTo(ea):
            f=ida_funcs.get_func(xr.frm)
            key=(f.start_ea if f else xr.frm)
            if key in seen: continue
            seen.add(key)
            print(f"  {xr.frm:#x} {('W' if xr.type in (1,) else '')} in {ida_funcs.get_func_name(key) if f else '?'}")
elif mode=="dec":
    for a in sys.argv[2:]:
        ea=int(a,16); f=ida_funcs.get_func(ea); s=f.start_ea if f else ea
        print(f"=== DEC {s:#x} {ida_funcs.get_func_name(s)} ===")
        try: print(str(ida_hexrays.decompile(s)))
        except Exception as e: print("ERR",e)
idapro.close_database(False)
