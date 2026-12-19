import idaapi, idc, ida_hexrays, ida_funcs, idautils, json, sys
idaapi.auto_wait()
argv = idc.ARGV
outpath = argv[1]
limit = int(argv[2]) if len(argv) > 2 else 0
feats = {}
try:
    for r in json.load(open("14.22/func_features.json")):
        feats[r["ea"]] = r
except Exception:
    pass
named = {}
try:
    d = json.load(open("14.22/named_after_thunk.json"))
    for f in d["functions"]:
        if not f["auto"]:
            named[int(f["ea"], 16)] = f["name"]
except Exception:
    pass
import re
AUTO = re.compile(r'^(sub_|FUN_|loc_|unk_|nullsub_|j_|__imp_|def_)')
out = open(outpath, "w")
n = 0
done = 0
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    if not f:
        continue
    if f.flags & ida_funcs.FUNC_THUNK:
        continue
    name = ida_funcs.get_func_name(ea) or ""
    if not AUTO.match(name):
        continue
    if limit and done >= limit:
        break
    try:
        cf = ida_hexrays.decompile(ea)
        txt = str(cf) if cf else ""
    except Exception:
        txt = ""
    if not txt:
        txt = "; <decompile failed>\n" + "\n".join(idc.generate_disasm_line(h, 0) for h in list(idautils.FuncItems(ea))[:40])
    feat = feats.get(ea, {})
    callees = []
    for c in feat.get("callees", []):
        callees.append({"ea": hex(c), "name": named.get(c, "")})
    cpath = ""
    for s in feat.get("strings", []):
        mm = re.search(r'([\w/.-]+\.c)\b', s)
        if mm:
            cpath = mm.group(1); break
    rec = {"ea": hex(ea), "size": f.end_ea - f.start_ea, "decomp": txt[:6000],
           "strings": feat.get("strings", [])[:8], "callees": callees,
           "ncallers": feat.get("ncallers", 0), "cpath": cpath}
    out.write(json.dumps(rec) + "\n")
    done += 1
out.close()
print("EXPORTED", done)
idc.qexit(0)
