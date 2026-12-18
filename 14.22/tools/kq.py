import idapro, idautils, idc, ida_funcs, ida_hexrays, ida_auto, sys
idapro.open_database("/home/matta/.t3/projects/ps5-exploration/14.22/kernel_named_next_work.i64", True)
ida_auto.auto_wait(); ida_hexrays.init_hexrays_plugin()
mode=sys.argv[1]
if mode=="dec":
    for a in sys.argv[2:]:
        ea=int(a,16); f=ida_funcs.get_func(ea); s=f.start_ea if f else ea
        print(f"=== DEC {s:#x} {ida_funcs.get_func_name(s)} ===")
        try: print(str(ida_hexrays.decompile(s)))
        except Exception as e: print("ERR",e)
elif mode=="callers":
    for a in sys.argv[2:]:
        ea=int(a,16); print(f"=== CALLERS {ea:#x} {ida_funcs.get_func_name(ea)} ===")
        seen=set()
        for xr in idautils.XrefsTo(ea):
            f=ida_funcs.get_func(xr.frm)
            if f and f.start_ea not in seen:
                seen.add(f.start_ea); print(f"  {xr.frm:#x} {ida_funcs.get_func_name(f.start_ea)}")
idapro.close_database(False)
