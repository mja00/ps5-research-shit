# kstuff-14.00 async-panic — 3-agent swarm synthesis

## Unanimous verdict: it is NOT a kstuff offset bug
- **R0gdbGadgetAudit:** All gadget offsets correct. kdata_base=0xffffffff83fc0000 derived
  two independent ways (TSS-tss_array AND IDT-idt agree exactly). idt/tss/gdt/pcpu CONFIRMED.
  The whole interrupt-return cluster (doreti/pop_all/swapgs/cpu_switch/cr3/msr) has
  byte-identical 13.60->14.00 spacing + is dynamically corroborated by 8 successful copyouts.
  Only push_pop_all_iret was a residual suspect -> EXONERATED (copyout routes through it,
  and 8 copyouts succeeded).
- **ResumeGateProbe:** resume-gate installs NOTHING resident (userland kekcall probe +
  event-flag only). return=0x53 = the ppid from getppid. RULED OUT.
- **AsyncPanicBisect:** r0gdb_init NEVER calls r0gdb_setup() -> no IDT/TSS/IST writes before
  the panic. 8 prior usleeps survived (each a context switch) -> cpu_switch/pcpu/tss RULED
  OUT. The ONLY kernel interaction before the panic is the inherited pipe+IPv6-pktopts R/W
  primitive (copyout/kread8/kwrite20).

## Conclusion: async time-bomb from the pipe+pktopts R/W PRIMITIVE
r0gdb's copyout (r0gdb.c:167) repoints the kernel `struct pipe` buffer pointer (rpipe+15)
to the kernel src address, read()s it, and leaves it there. kwrite20 corrupts
victim_pktopts+112/+120 (setsockopt IPV6_PKTINFO). This is the SAME primitive probe757
builds and passes via payload_args (rwpipe/rwpair/kpipe_addr). probe757 survives it, but
kstuff's copyout *sequence* leaves kernel state (a pipe buffer ptr or pktopts field pointing
at a kernel addr) that a periodic kernel callout later dereferences -> async panic during a
sleep. die() never fires; fault point != bug point.

## Decisive test staged: kstuff_1400_varA.elf (Variant A heartbeat)
Early-returns right after "kekcall ok" with a 30x100ms heartbeat loop doing NOTHING
(no copyouts/IDT/fwver). One fire splits:
- **Panics mid-heartbeat** -> time-bomb armed PRE-core_main (the inherited pipe primitive /
  probe757's payload_args setup). The last heartbeat t= = time-to-detonation. => the fix is
  on OUR side (probe757's pktopts/pipe cleanup), not kstuff.
- **Survives 3s + returns** -> the trigger REQUIRES kstuff's copyout/IDT-read sequence (the
  leftover rpipe->kernel-addr). => fix is restoring pipe state after kstuff's copyouts.

Either outcome localizes the bug to the primitive interaction and tells us which side to fix.
