# Variant A bisect — DECISIVE RESULT

Fired kstuff_1400_varA.elf (early-return heartbeat after "kekcall ok", zero copyouts).

RESULT: all 30 heartbeats printed (t=0..2900ms), "survived 3s", core_main returned 1,
kstuff.elf exited cleanly (exit_value=1). **Console SURVIVED (9021 still OPEN).**

## Conclusion
The async panic REQUIRES kstuff's copyout/IDT-read sequence in core_main. Ruled OUT:
- inherited pipe primitive sitting idle (survived 3s with it live)
- r0gdb_init (ran, no panic)
- resume-gate (ran, no panic)

The leftover rpipe buffer pointer (r0gdb copyout leaves rpipe+15 -> last src kernel addr,
r0gdb.c:167) is dereferenced by a later kernel callout -> async panic. FIX = restore the
pipe state after the copyouts (kstuff side, not an offset bug).

NOTE: clean exit() keeps the loader UP -> fast iteration now possible.
