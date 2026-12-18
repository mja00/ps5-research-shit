import idaapi, idc, ida_funcs, idautils, ida_bytes, ida_xref, ida_name, re, json
idaapi.auto_wait()
import sys
argv = idc.ARGV
outpath = argv[1] if len(argv) > 1 else "func_features.json"

def cstr(ea, maxlen=160):
    try:
        s = ida_bytes.get_strlit_contents(ea, maxlen, ida_nalt.STRTYPE_C)
        if s:
            return s.decode("utf-8", "replace")
    except Exception:
        pass
    return None

import ida_nalt
rows = []
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    if not f:
        continue
    strs = []
    callees = set()
    # walk instructions for data refs + calls
    for head in idautils.FuncItems(ea):
        for xref in idautils.XrefsFrom(head, ida_xref.XREF_ALL):
            t = xref.to
            if xref.iscode and t != head:
                tf = ida_funcs.get_func(t)
                if tf:
                    callees.add(tf.start_ea)
            elif not xref.iscode:
                s = cstr(t)
                if s:
                    strs.append(s)
    # dedupe keep order
    seen = set(); ustrs = []
    for s in strs:
        if s not in seen:
            seen.add(s); ustrs.append(s[:160])
    # data xrefs TO this function (tables)
    data_from = []
    for xref in idautils.XrefsTo(ea, ida_xref.XREF_ALL):
        if not xref.iscode:
            data_from.append(xref.frm)
    rows.append({
        "ea": ea, "size": f.end_ea - f.start_ea,
        "flags_thunk": bool(f.flags & ida_funcs.FUNC_THUNK),
        "strings": ustrs[:12],
        "callees": sorted(callees),
        "ncallers": len([x for x in idautils.XrefsTo(ea, ida_xref.XREF_ALL) if x.iscode]),
        "data_from": sorted(set(data_from))[:10],
    })
with open(outpath, "w") as fh:
    json.dump(rows, fh)
nstr = sum(1 for r in rows if r["strings"])
ncpath = sum(1 for r in rows if any(".c" in s for s in r["strings"]))
ndata = sum(1 for r in rows if r["data_from"])
print(f"TOTAL={len(rows)} WITH_STRINGS={nstr} WITH_CPATH={ncpath} WITH_DATA_FROM={ndata}")
idc.qexit(0)
