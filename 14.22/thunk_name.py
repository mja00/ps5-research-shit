import idaapi, idc, ida_funcs, idautils, ida_name, ida_xref, re, json
idaapi.auto_wait()
AUTO = re.compile(r'^(sub_|FUN_|loc_|unk_|nullsub_|def_)')
def is_auto(n):
    if n.startswith("j_"):
        return bool(AUTO.match(n[2:]))
    return bool(AUTO.match(n))
def real_name(ea):
    n = ida_funcs.get_func_name(ea) or ""
    return n if n and not is_auto(n) else ""
applied = 0
for ea in list(idautils.Functions()):
    f = ida_funcs.get_func(ea)
    if not f or not (f.flags & ida_funcs.FUNC_THUNK):
        continue
    cur = ida_funcs.get_func_name(ea) or ""
    if cur.startswith("j_") and not is_auto(cur):
        continue
    tgt_name = ""
    # code refs from the thunk body (jmp target)
    for head in idautils.FuncItems(ea):
        for xr in idautils.XrefsFrom(head, ida_xref.XREF_ALL):
            if xr.iscode and xr.to != ea:
                tf = ida_funcs.get_func(xr.to)
                if tf and tf.start_ea != ea:
                    tgt_name = real_name(tf.start_ea)
                    if tgt_name:
                        break
        if tgt_name:
            break
    if not tgt_name:
        continue
    if tgt_name.startswith("j_"):
        tgt_name = tgt_name[2:]
    new = "j_" + tgt_name
    if ida_name.set_name(ea, new, ida_name.SN_NOWARN):
        applied += 1
print("THUNKS_NAMED", applied)
idaapi.save_database(idc.get_idb_path(), 0)
idc.qexit(0)
