# FPKG-14.00 blocker: kstuff core (r0gdb) SIGILL — diagnosed via klogtail

## Breakthrough: working klog capture
`elfldr-bootstrap/klogtail/klogtail.elf` — pure-userland sysctl("kern.msgbuf")
streamer, CANNOT panic. Streams kernel log to PC:9099. PROVEN working (1701+ lines
captured live on 14.00). This unblocks all future kstuff/payload diagnosis.

## Diagnosis (from captured klog, ring buffer of prior kstuff attempts)
```
# A user thread receives a fatal signal
# signal: 4 (SIGILL)
# thread name: SceSpZeroConfMain
# proc name: payload.elf          <- kstuff (before it renames to kstuff.elf)
# reason: privileged instruction fault
```
kstuff crashes with SIGILL / privileged-instruction fault. This is in core_main's
**r0gdb kernel-exec bootstrap**, which runs FIRST (before the FPKG/A53 path). A
privileged x86 instruction (wrmsr/rdmsr/mov-cr3/swapgs) executed in USER mode =>
the kernel-mode hijack missed => a core gadget offset in 14_00.h is wrong for our
14.00, OR 14.00 added a CFI/kernel-exec mitigation the technique doesn't handle.

## This REFRAMES the FPKG problem
- The blocker is NOT the A53/SDBGP black box (that path runs later, never reached).
- It is the r0gdb CORE gadgets in `kstuff-ng/src/src/core/offsets/14_00.h`:
  wrmsr_ret(-0xa9339c), rdmsr_start(-0xa91fca), dr2gpr_start(-0xa960b3),
  gpr2dr_1/2, mov_cr3_rax_mov_ds(-0xa95ad9), mov_rax_cr3(-0x3ef421),
  doreti_iret(-0xa90893), swapgs_add_rsp_iret, cpu_switch, etc.
- These ARE verifiable against the live 14.00 kernel (elfldr kernel_copyout):
  each gadget offset must point at the expected instruction (wrmsr;ret etc.).
- CAVEAT (A53Fpkg14): 14.22/kernel.elf is NOT a 14.00 proxy (38/78 core offsets
  differ). Must verify against the LIVE 14.00 kernel, not the 14.22 ELF.

## Path to FPKG (honest, multi-step)
1. Re-land loader (grind, WIDEN_SCAN enabled).
2. klogtail armed + dump the ~15 r0gdb gadget regions from live 14.00 kernel via
   kernel_copyout (.text reads at the gadget VAs = slid base 0x96e70000 + offset).
3. Disassemble each; find the gadget(s) whose bytes != expected => the SIGILL cause.
   If ALL gadgets are correct => 14.00 kernel-exec mitigation (harder: r0gdb needs
   a 14.00-specific technique update, not just an offset).
4. Fix 14_00.h, rebuild, retry (klogtail armed) -> core should pass -> reach FPKG.
5. THEN the A53/SDBGP FPKG path (separate, harder; DrSenior 13.60 material + the
   named A53 ELF give a GET_MSGBUF diff reference; see a53-fpkg-14.00-analysis.md).

## Reality
FPKG-on-14.00 is a genuine multi-session RE project: fix r0gdb core for 14.00, THEN
crack the A53 MSGBUF path. Each on-console test costs a loader re-grind + reboot.
Homebrew (FSELF via AniketosHEN) already works and needs none of this.
