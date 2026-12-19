import idaapi, idc, ida_funcs, idautils, ida_xref
idaapi.auto_wait()
log = open("14.22/thunk_debug.log", "w")
n = 0
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    if not f or not (f.flags & ida_funcs.FUNC_THUNK):
        continue
    log.write(f"THUNK {hex(ea)} name={ida_funcs.get_func_name(ea)} size={f.end_ea-f.start_ea}\n")
    for head in idautils.FuncItems(ea):
        log.write(f"  item {hex(head)}: {idc.generate_disasm_line(head, 0)}\n")
        for xr in idautils.XrefsFrom(head, ida_xref.XREF_ALL):
            log.write(f"    xref to={hex(xr.to)} iscode={xr.iscode} type={xr.type}\n")
    n += 1
    if n >= 6:
        break
log.write(f"shown={n}\n")
log.close()
idc.qexit(0)
