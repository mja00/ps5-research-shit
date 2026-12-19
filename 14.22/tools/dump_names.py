import idapro, idautils, idc, ida_funcs, ida_name
idapro.open_database("/home/matta/.t3/projects/ps5-exploration/14.22/kernel_named_next_work.i64", False)
import ida_auto; ida_auto.auto_wait()
out=[]
for ea in idautils.Functions():
    n=ida_funcs.get_func_name(ea)
    if n: out.append(f"{ea:#x}\t{n}")
# also named data/globals
for ea,name in idautils.Names():
    out.append(f"{ea:#x}\t{name}")
open("/home/matta/.t3/projects/ps5-exploration/14.22/tools/names_dump.txt","w").write("\n".join(out))
print("TOTAL", len(out))
idapro.close_database(False)
