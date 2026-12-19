import idaapi, idc, ida_hexrays, ida_funcs, idautils, ida_xref, ida_bytes, ida_nalt, json
idaapi.auto_wait()
argv = idc.ARGV
slice_path, outpath = argv[1], argv[2]
items = json.load(open(slice_path))
out = open(outpath, "w")
for it in items:
    ea = int(it["ea"], 16)
    f = ida_funcs.get_func(ea)
    if not f:
        out.write(json.dumps({**it, "error": "not a function"}) + "\n"); continue
    try:
        cf = ida_hexrays.decompile(ea)
        txt = str(cf) if cf else ""
    except Exception:
        txt = ""
    if not txt:
        txt = "; <decompile failed>\n" + "\n".join(idc.generate_disasm_line(h, 0) for h in list(idautils.FuncItems(ea))[:60])
    strings = []
    callees = []
    seen_c = set()
    for head in idautils.FuncItems(ea):
        for xr in idautils.XrefsFrom(head, ida_xref.XREF_ALL):
            if xr.iscode:
                tf = ida_funcs.get_func(xr.to)
                if tf and tf.start_ea != ea and tf.start_ea not in seen_c:
                    seen_c.add(tf.start_ea)
                    callees.append({"ea": hex(tf.start_ea), "name": ida_funcs.get_func_name(tf.start_ea) or ""})
            else:
                try:
                    s = ida_bytes.get_strlit_contents(xr.to, 160, ida_nalt.STRTYPE_C)
                    if s:
                        t = s.decode("utf-8", "replace")
                        if t not in strings:
                            strings.append(t[:160])
                except Exception:
                    pass
    out.write(json.dumps({**it, "decomp": txt[:12000], "strings": strings[:10], "callees": callees[:24]}) + "\n")
out.close()
print("DUMPED", len(items))
idc.qexit(0)
