# MILESTONE: Root + JIT + Persistent Debug Menu on PS5 14.00

Date: 2026-12-18. Authorized security audit, own console.

## Confirmed on-console (pid=92, slide=0xe120000)

Full chain landed in a single run (hit=1024, tbOff=0x8):

- **Root**: rootOk=1, rootFinal=1 (ucred uid=0 + caps via forged-fd fdtable swap)
- **JIT enabled (M4)**: P714J3 jitOk=1 — jitshm_create(0,0x4000,7) succeeded
- **Cred JIT bits (M3)**: P714J2 bit61=1 bit62=1 exec80=1 bitsOk=1
  - caps[1] hiBefore=0x80000000 -> hiAfter=0xe0000000 (bits 61+62 set)
  - ucred+0x82 |= 0x80 (unsigned-code attr)
- **Live cred fix (M2)**: P714J0 ok=1, same=0 (read NEW post-setuid cred from curProc+0x40, not stale q.cred)
- **Persistent debug menu**: P714DP step=post pristine=1 (security_flags remapped to .bss donor 0xffffffff92040000, survives WebContent exit)

## Reorder that made it work
JIT phases (jit_cred -> jit_read -> jit_write) run AFTER remap_read but BEFORE the donor remap,
in the proven-clean forged-fd state. All 4 jit exit paths fall through to the donor walk so a
jit failure cannot block menu persistence.

## Remaining: M5 first unsigned code execution
P714J3 shows cal=-1, err=9 (EBADF on the RW-alias setup for the JIT page). JIT is ENABLED but the
test-call (mov eax,imm32; ret in a jitshm RX page via RW alias) has not executed cleanly yet.
Last step to first code exec.

## Winning beacons
P714J0 proc=0xffffca8b0b21e6d0|pucredAt=0xffffca8b0b21e710|liveCred=0xffffca8f42c39e00|oldCred=0xffffca8b4bd1ea00|same=0|rd=0,0|ok=1|phase=jit_read|err=0
P714J1 cred=0xffffca8f42c39e00|caps1=0x800000000000ff00|b6f=0x80|bit61=0|bit62=0|a80=0x80000000|a84=0x40004000|a88=0x00000000|b82=0x00|b83=0x80|exec80=0|suser=0|rd=0,0,0,0,0,0|leakOk=1|phase=jit_write|err=0
P714J2 w1=0|w2=0|hiBefore=0x80000000|hiAfter=0xe0000000|b6f=0xe0|bit61=1|bit62=1|a80Before=0x80000000|a80After=0x80800000|b82=0x80|b83=0x80|exec80=1|credNow=0xffffca8f42c39e00|credSame=1|bitsOk=1
P714J3 cal=-1|conv=libc|jit=8234|jitOk=1|err=9|w1=0|w2=0|bitsOk=1|phase=walk
P714DP step=zero|donorVA=0xffffffff92040000|donorPhys=0x0000000012040000|donorLeaf=0x80000000120001e3|newPteDRead=0x8000000012040125|ret=0,0,0,0,4096,4096|nonzero=0|zeroOk=1|phase=donor_write|err=9
P714DP step=write|donorPhys=0x0000000012040000|newPteDWrite=0x8000000012040167|newPteS=0x8000000012040121|ret=0,0,4096,4096,0,0|writeOk=1|phase=remap_write|err=9
P714DP step=post|donorPhys=0x0000000012040000|readLen=4096|diffBytes=0|pristine=1|phase=cleanup|err=9
P714$ leak=p22:0xffffff8019b0c000:z2046|slide=0xe120000|ready=1|hit=1024|rootOk=1|pid=92|dmap=0xffffca8b00000000|alias=0xffffca8b0fdb4064|pageOk=1|aliasOk=1|verifyOk=1|rootFinal=1|cleanup=8234|rangeEnd=8233|testOk=1|copyOk=1|jit=8234|jitBits=1|jitOk=1|phase=cleanup|err=9
