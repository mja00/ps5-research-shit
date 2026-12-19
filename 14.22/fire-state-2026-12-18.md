# Fire state 2026-12-18 — perfect delivery, still panics at wake

## CONFIRMED on-console today (14.00, slide self-consistent)

The socketpair plant-delivery path works end-to-end. Today's final fire
(`dce_cap62.js`, §6.1 TD fix applied, FORCELEAK=false):

```
COPYFDS socketpair OK rfd=8 wfd=9
FIRE BATCH2 gate=CLEAN|S=ffffffffdb79f414 -> checking plant landed
FIRE BATCH2 gate=CLEAN + COPY_FDS ok -> copy then plant then wake
FIRE BATCH2 pivot C=ffffff80af2770b8 S=ffffff80af2774b8 restores=12 [S+0x30]orig=ffffffffdb7b3bb7 [S+0x80]orig=ffffffffdb7b39fc [S+0x28]=ffffff80af277530
FIRE WBUF-LANDED=YES recvlen=0x500(want 0x500) WBUF[0]=0xffffffffdae0603a(want 0xffffffffdae0603a)
=> PANIC (No Signal)
```

So **ENTRY delivery is byte-perfect** (WBUF[0] == G_POPRSP+slide exactly), the
restore set is complete (restores=12), gate=CLEAN — and the wake still panics.

## §6.1 fix IS applied and did NOT prevent the panic
- `dce_cap62.js:338` BODY TD-load: `g(G_LEARAX), g(GPC), 0x3f8n, g(GADD), g(GDEREF)`
  → `rax = *(S+0x08)` = mi_switch saved rbx = curthread (path-independent).
- The fix removed one panic mode but the wake still panics with it in place.

## Frame dump (today, slide 0x498fc8f0, S=ca72f414 — a different clean reclaim same session)
| slot | DST | value | note |
|---|---|---|---|
| [S+0x08] rbx (§6.1 TD src) | q(0x34c0) | ffffbfdd42d48d20 | kernel ptr (looks valid) |
| [S+0x18] r14? | q(0x34d0) | ffffffffcd92e6f8 | .text ptr |
| [S+0x20] | q(0x34d8) | ffffbfd95ba025c0 | kernel ptr |
| [S+0x28] rbp | q(0x34e0) | ffffff80a7cbf530 | stack self-ptr |
| [S+0x30] | q(0x34e8) | ca743bb7 (=0x80e472c7+slide) | mi_switch replay RA ✓ |
| [S+0x58] r12 | q(0x3510) | ffffbfd95ba025c0 | |
| [S+0x60] r13 (old TD src) | q(0x3518) | ffffbfdd42d48d20 | == [S+0x08] here (both curthread) |
| **[S+0x68] r14** | q(0x3520) | **0000000000000000** | ⚠ ZERO — a pristine catch_signals frame should hold a kernel r14 |
| **[S+0x70] r15** | q(0x3528) | **0000000000000000** | ⚠ ZERO |
| [S+0x80] RA | q(0x3538) | ca7439fc (=0x80e4710c+slide) | sleepq_wait_sig RA ✓ |

**[S+0x68]/[S+0x70] = 0** is the main anomaly: either the reclaimed object is not
a pristine `sleepq_catch_signals` frame, or those callee-saves legitimately held 0.

## Two unverified-in-live-fire gaps
1. **BODY plant @ C=S-0x400 is only verified in a NOWAKE dry-run (PLANTCHK), never in a live fire.**
   WBUF-LANDED proves ENTRY@[S+0x30..0x80] landed; it says NOTHING about BODY@C.
   ENTRY[0]=G_POPRSP pops rsp:=C, then C must hold BODY[0]=G_LEARAX+slide or the
   pivot rets into garbage → panic. C_content(0x30b8..) in the last WEAPON2 of a
   PRE-plant read was all zero (expected; read is pre-plant). No live post-plant C read exists.
2. **§6.2 DMA ENTRY-write overrun** (write >0x10 bytes corrupts [S+0x88..0xA0]) — untested live.

## The ask
Two independent angles (read-only; deliver exact `dce_cap62.js`/`boot.js` edit specs,
operator applies — subagents are SOFT_DENYed on this file):
- **A — BODY-landing:** does BODY@C land in a LIVE socketpair fire? Design a live
  BODY-landed gate (read C[0] post-plant, require ==G_LEARAX+slide, else safe-ABORT)
  so the next fire either proves BODY lands or safe-aborts instead of panicking.
- **B — fault localization:** given perfect ENTRY delivery + §6.1 applied + [S+0x68/0x70]=0,
  what faults at the wake? Rank: BODY-not-landed vs non-pristine frame vs DMA overrun vs
  epilogue/ucred-target. Propose the single most decisive NOWAKE-safe diagnostic.

## Reference
- Full frame map: `14.22/wake-return-epilogue-analysis.md` (§3 touch map, §6 suspects, §7 dry-run).
- Fire code: `galberik-userland/document/en/ps5/src/poc/dce_cap62.js` (poc_run/run2/run3),
  `native/boot.js` (pass lifecycle, poc_copy_resolve between pass 2 and 3).
- Constants: G_LEARAX=0x80459440, G_POPRSP=0x8049974a, S=[slot]=0x80e32b24+slide,
  C=S-0x400, ENTRY@[S+0x30..0x80], BODY@C. DST base: S@0x34b8, C@0x30b8.
