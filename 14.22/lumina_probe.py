import idaapi, idc, idautils, ida_lumina, ida_idaapi, traceback
idaapi.auto_wait()
log = open("14.22/lumina_probe.log", "w")
def p(*a):
    log.write(" ".join(str(x) for x in a) + "\n"); log.flush()
try:
    eas = list(idautils.Functions())[:60]
    conn = ida_lumina.get_server_connection()
    p("conn:", conn)
    if conn:
        v = ida_idaapi.eavec_t()
        for e in eas:
            v.push_back(e)
        res = conn.pull_md(v, 0)
        p("results dir:", [a for a in dir(res) if not a.startswith("_")])
        try:
            p("results len:", len(res.results))
            for r in list(res.results)[:15]:
                p("RES name=", getattr(r, "name", "?"), "size=", getattr(r, "size", "?"), "freq=", getattr(r, "frequency", "?"))
        except Exception as e:
            p("results err:", repr(e))
        try:
            p("codes len:", len(res.codes))
            for c in list(res.codes)[:15]:
                p("CODE:", repr(c))
                p("  dir:", [a for a in dir(c) if not a.startswith("_")])
                break
        except Exception as e:
            p("codes err:", repr(e))
except Exception:
    p(traceback.format_exc())
log.close()
idc.qexit(0)
