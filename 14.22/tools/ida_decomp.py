#!/usr/bin/env python3
"""Headless Hex-Rays decompiler over the NAMED 14.22 IDA DB (prior session's RE,
~25k real function names). Far richer than decomp_all.jsonl (stock sub_ names).

Setup: run with idalib on PATH:
  PYTHONPATH=/home/matta/ida-pro-9.4/python python3 ida_decomp.py <fullVA> [<fullVA> ...]

Addresses are full VAs (0xffffffff80......). Prints each function's name, its
named callers, and the Hex-Rays pseudocode. Opens a scratch COPY of the named DB
so the real .i64 is never touched; first run copies it if missing.

Name map: 14.22/knw_names.txt (VA<TAB>name). Grep it to pick targets by subsystem
(sys_mem_*, sce_dmem_*, gc_ioctl_*, *_copyin_*, crfree/crhold, etc.).
"""
import os
import shutil
import sys

NAMED_DB = "/home/matta/.t3/projects/ps5-exploration/14.22/kernel_named_next_work.i64"
# Per-worker scratch copy avoids idalib lock contention when several agents run
# in parallel. Set IDA_SCRATCH to a unique path per worker (e.g. /tmp/knw_A.i64).
SCRATCH = os.environ.get("IDA_SCRATCH", "/tmp/knw.i64")

if not os.path.exists(SCRATCH) or os.path.getmtime(SCRATCH) < os.path.getmtime(NAMED_DB):
    shutil.copy(NAMED_DB, SCRATCH)

import idapro, idautils, idc, ida_hexrays, ida_funcs, ida_xref  # noqa: E402

idapro.open_database(SCRATCH, run_auto_analysis=False)
ida_hexrays.init_hexrays_plugin()


def name(ea):
    return idc.get_func_name(ea)


def callers(ea):
    out = set()
    xb = ida_xref.xrefblk_t()
    if xb.first_to(ea, 0):
        while True:
            f = ida_funcs.get_func(xb.frm)
            if f:
                out.add(f.start_ea)
            if not xb.next_to():
                break
    return sorted(out)


def dec(ea):
    f = ida_funcs.get_func(ea)
    if not f:
        return "// no func @%#x" % ea
    cf = ida_hexrays.decompile(f.start_ea)
    return str(cf) if cf else "// decompile failed @%#x" % ea


for a in sys.argv[1:]:
    ea = int(a, 16)
    print("//==== %#x %s ====" % (ea, name(ea)))
    print("// callers:", ", ".join("%#x:%s" % (c, name(c)) for c in callers(ea)))
    print(dec(ea))

idapro.close_database(save=False)
