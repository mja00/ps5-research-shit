# FPKG-14.00 kstuff diagnosis — progress

## Confirmed working (klog-captured, in order):
- fpkg_manager_prepare_resume_gate -> 0  ✓
- core_main entry ✓
- r0gdb_init ok ✓          (kernel-exec bootstrap works on 14.00!)
- kekcall ok ✓             (libkernel kekcall gate works)
- shellcore_patches n=35 ✓ (SceShellCore offsets 0x6a09b0 etc. valid)
- TSS read ok: TSS(0)=0xffffffffc4e47000 ✓  (tss_array offset correct)
- IDT int1 read ok: IDT=0xffffffffc4e44300 ✓ (idt offset correct)

## Crash point:
Hard KERNEL PANIC (console reboots) in the window AFTER "IDT int1 ok",
before "IDT int1/3/13 read ok". die() NEVER fires (no die marker) =>
it is an ASYNC panic, not a controlled die()/short-count.

## Key deductions:
- int3/int13 IDT reads are SAME 4KiB page as int1 (which succeeded) =>
  a direct read fault is impossible. The panic is ASYNC — an earlier
  r0gdb kernel operation (copyout via kernel pipe/thread) has a deferred
  effect that lands here. Fault point != bug point.
- USE_INT3_SYSCALL_HOOK is NOT defined => the XOM .text CFI scan is
  compiled out (ruled out as cause).
- TSS + IDT + shellcore + kekcall all correct => the broken offset is
  NOT one of those. Suspect: an r0gdb internal offset (IST/trap-frame/
  pcpu) that corrupts kernel state asynchronously.

## Next (diag v2 staged: kstuff_1400_diag.elf, 12 markers):
Per-copyout markers (int3 start/ok, int13 start/ok, fwver got) each
with usleep flush -> next loader test shows the exact copyout the async
panic coincides with, narrowing the guilty r0gdb operation.

## Assessment:
Async-panic offset bug = multi-session kernel RE. r0gdb offsets for
14.00 need validation we can't do statically (.text is XOM/unreadable,
and 14.22 kernel.elf differs from 14.00 in 38/78 core offsets per
A53Fpkg14). Likely needs either a real 14.00 kernel dump or upstream
r0gdb 14.00 offset validation.
