import idaapi, idc, ida_name, ida_funcs, json, re, sys
idaapi.auto_wait()
argv = idc.ARGV
mappath = argv[1]
namemap = json.load(open(mappath))
import idautils
existing = {}
for ea in idautils.Functions():
    n = ida_funcs.get_func_name(ea)
    if n:
        existing[n] = ea
applied = skipped = 0
for ea_hex, name in sorted(namemap.items()):
    ea = int(ea_hex, 16)
    f = ida_funcs.get_func(ea)
    if not f:
        skipped += 1
        continue
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if clean in existing and existing[clean] != ea:
        clean = clean + "_" + format(ea & 0xFFFFFF, "x")
    ok = ida_name.set_name(ea, clean, ida_name.SN_NOWARN)
    if ok:
        existing[clean] = ea
        applied += 1
    else:
        skipped += 1
print(f"APPLIED={applied} SKIPPED={skipped}")
idaapi.save_database(idc.get_idb_path(), 0)
idc.qexit(0)
