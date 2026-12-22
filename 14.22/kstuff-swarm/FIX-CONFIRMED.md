# FPKG-14.00 async panic — ROOT CAUSE FIXED

## Confirmed via Variant B (loader survived, all 30 heartbeats + "FIX CONFIRMED")

Root cause: r0gdb's copyout (r0gdb.c:167) sets the inherited pipe to cnt=0x40000000
(claims ~1GB available) with its buffer pointer = the kernel src address being read,
and NEVER resets it. After the copyout sequence, a later kernel callout / pipe access
dereferences that dangling kernel buffer pointer -> ASYNC kernel panic (fault point !=
bug point; die() never fires; happens during a sleep).

Fix: reset the pipe to empty (cnt=0, what copyin uses) after copyout reads.
Proven: with `kwrite20(rpipe, 0, 0x4000000000000000, 0)` after the IDT-read copyouts,
the exact point that always panicked survived 3s and exited cleanly, loader still UP.

Permanent fix: add the reset inside copyout() so every kernel read leaves the pipe safe.
This affects ONLY kstuff's r0gdb (probe757 has its own copyout, unaffected).

## Full-chain test (kstuff_1400_fixed.elf, pipe fix in copyout)
Reached "DIAG fwver got" then loader went down. Either (a) advanced past the pipe
panic into the heavy r0gdb_setup/kmalloc/A53 FPKG setup (new wall), or (b) "entering
CFI" didn't flush before a fast panic there. Next: instrument the post-fwver heavy
region (entering CFI, after kmalloc loop, after r0gdb_setup, before/after A53) with
usleep-flushed markers to pinpoint the new wall.

## Heavy-diag fire (kstuff_1400_heavy.elf): PIPE FIX HELD ON FULL CHAIN
Trail: entering CFI -> DIAG H1 past-fwver (pipe fix held) -> DIAG H2 kmalloc loop start -> SILENCE.
=> Pipe fix CONFIRMED on the real chain (H1 = past the original async panic).
=> NEW wall: the r0gdb_kmalloc loop (for i<0x300: r0gdb_kmalloc(0x100)), i.e. the first
   run_in_kernel / kernel-code-exec, which likely triggers r0gdb_setup() (IDT/IST install).
   H3 (loop done) never printed. Next: instrument the first r0gdb_kmalloc / r0gdb_setup.
