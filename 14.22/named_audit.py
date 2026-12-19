import idaapi, idc, ida_funcs, ida_name, idautils, re, json, sys
idaapi.auto_wait()
out = sys.argv[sys.argv.index("-S")+1].split(":",1)[1] if False else None
# output path passed via env-like: second arg after script name handled by idc.ARGV
argv = idc.ARGV
outpath = argv[1] if len(argv) > 1 else "named_audit.json"
AUTO = re.compile(r'^(sub_|FUN_|loc_|unk_|nullsub_|j_|__imp_|def_)')
AUTO = re.compile(r'^(sub_|FUN_|loc_|unk_|nullsub_|__imp_|def_)')
def is_auto_name(name):
    if name.startswith("j_"):
        return bool(AUTO.match(name[2:]))
    return bool(AUTO.match(name))
rows = []
total = named = 0
thunk = lib = 0
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    name = ida_funcs.get_func_name(ea) or ""
    is_auto = is_auto_name(name)
    flags = f.flags if f else 0
    is_thunk = bool(flags & ida_funcs.FUNC_THUNK)
    is_lib = bool(flags & ida_funcs.FUNC_LIB)
    if is_thunk: thunk += 1
    if is_lib: lib += 1
    total += 1
    if not is_auto:
        named += 1
    rows.append({"ea": hex(ea), "name": name, "size": (f.end_ea - f.start_ea) if f else 0,
                 "auto": is_auto, "thunk": is_thunk, "lib": is_lib})
with open(outpath, "w") as fh:
    json.dump({"total": total, "named": named, "pct": round(100.0*named/max(total,1),2),
               "thunk": thunk, "lib": lib, "functions": rows}, fh)
print(f"TOTAL={total} NAMED={named} PCT={100.0*named/max(total,1):.2f} THUNK={thunk} LIB={lib}")
idc.qexit(0)
