import idapro, idautils, idc, ida_funcs, ida_name, ida_bytes, ida_hexrays, ida_auto
idapro.open_database("/home/matta/.omp/agent/idbs/78f7223d364a46a7-KIMUNAKI_hypervisor_14.22.elf/KIMUNAKI_hypervisor_14.22.elf.i64", True)
ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()
import sys
# Force-create a function at an address, then decompile its container
for a in sys.argv[1:]:
    ea=int(a,16)
    f=ida_funcs.get_func(ea)
    if not f:
        # walk back to find a plausible start: search for prologue, else just define here
        ida_funcs.add_func(ea)
        ida_auto.auto_wait()
        f=ida_funcs.get_func(ea)
    s=f.start_ea if f else ea
    print(f"=== DECOMPILE container of {ea:#x} -> {s:#x} {ida_funcs.get_func_name(s)} ===")
    try: print(str(ida_hexrays.decompile(s)))
    except Exception as e:
        print("DECERR",e)
        print("--- raw disasm ---")
        for i in range(60):
            print(f"{s:#x}: {idc.GetDisasm(s)}")
            s=idc.next_head(s)
idapro.close_database(False)
