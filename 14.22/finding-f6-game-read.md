# HONEST VERDICT (2026-12-05, after full re-read): F6 arbitrary read is CLOSED in the game process too.
# - op-2 arbitrary read NEEDS the double-free; the double-free NEEDS dce_alloc_eop to fail by exhausting
#   the 32-slot pool (kernel-audit-findings.md:145). The pool CANNOT be filled: the global 166-entry
#   dce-event table panics the console at 18 live EOPs (on-console bisect: N=17 ok, N=18 panic, :151).
#   Each live/leaked EOP burns 5 of ~86 free records -> ~17 max << 32. CONSOLE-WIDE ceiling, not WebKit.
# - The slot-leak early-window workaround is capped by the SAME 166-record ceiling even if the 30ns race
#   is won. So the game process's real threads do NOT reopen the double-free.
# - Path (a) single-free (the only reachable primitive) is a FIXED DMAP leak + fixed {+0x18,+0x20,+0x28}
#   write, NOT an arbitrary read (:178). The DMAP leak is redundant with F12.
# - Residual (unsearched): path-a's fixed +0x28=0x170 / +0x20=DMAP write could corrupt a 4096-zone VICTIM
#   with a length/ptr field there (none found in WebKit; game-proc victim surface unsearched) -> a
#   constrained (fixed-value) write. Low probability. This is the only write-capable thread F6 leaves.
# v0 reachability + tight race overlap below are real and were worth confirming, but do not change this.
#
# Finding F6 (game process): /dev/dce EOP UAF → kernel READ — sidesteps the cross-cache wall

2026-12-05. Authorized Sony HackerOne audit. The "find a read" redirect: F6 (shelved for F7 in WebKit)
is the viable path in the GAME process. It avoids EVERY wall that blocked the write effort.

## Why F6 beats S1/bt/F7
- **General-zone free, NOT cross-cache.** The 0x840 EOP frees into the shared **4096 malloc bucket** (and the
  0x18 sub-object → 32 bucket). In-zone reclaim with IPV6_RTHDR works — the exact wall that killed S1 is gone.
- **Per-ioctl EOP, NOT the dce softc.** We create/destroy our OWN EOPs, so the "dce pre-held in game" wall that
  killed F7 does NOT apply. Freeable in the game process.
- **Ungated, no 14.00 RVAs.** ioctl 0xc0588212 has no cred/cap-62 gate; op-2 read has no cred gate.
- **Real threads for the race.** F6 was deprioritized because the create/destroy double-free race was
  unreliable in WebKit's ROP children (no pinning, short overlap). The loader has real, pinnable threads.

## ✅ v0 shakedown CONFIRMED in game proc (pid 80, 14.00, dce_f6_v0.lua)
- open("/dev/dce",O_RDWR)=fd 18; create(id0x10)=0 (GPU VA 0xc80004200, size 0x170); query=0; destroy=0;
  re-query=-1 (gone). EOP lifecycle + UAF window validated, non-destructive.

## The chain (from kernel-audit-findings.md, byte-identical 13.60/14.22)
- ioctl 0xc0588212 (_IOWR, 0x58-byte arg): +0x00 u32 op (0=create,1=destroy,2=query); +0x04 u32 F
  (gate F&0x3000; id=(F>>8)&0x3f, valid 0x10..0x3f); +0x08/+0x10 create OUT (GPU VA, size).
- create path 0x808a0ee0: publish under spinlock (0x808a1008 unlock), then AFTER unlock writes
  +0x28=0x170, +0x18=GPU VA, +0x20=DMAP ptr via dce_alloc_eop (0x80a74680, can sleep). RACE WINDOW =
  unlock(0x808a1008) → end of dce_alloc_eop(0x808a1026).
- destroy (op1): unlink under lock, unlock, dce_free_eop, free() both the 0x18 sub-obj (+0x830) and the

## ✅ Race overlaps heavily in game proc (dce_f6_race.lua, 2026-12-05)
- Child (core5, 500 unrolled destroys) + main (core0, tight create/query), re-spawned 6x. Result:
  103 creates_ok, **97 "window hits"** (id gone in the create->query gap). The 2-thread race overlaps
  TIGHTLY — exactly what WebKit's ROP children could not do.
- HONEST caveat: "window hit" = destroy fired AROUND the create (create returned ok, then gone). It does
  NOT prove the destroy landed INSIDE the 30ns post-unlock window (0x1008->0x1026). dce_alloc_eop
  (0x80a74680, 0xb7 bytes) has NO sleep/malloc/lock -> the window is a genuine ~30ns instruction gap.
  Benign overlap vs real UAF is indistinguishable from the main thread. Weaponization is the real test.

## Remaining work (the weaponization grind)
- SINGLE-free UAF write lands in the freed-not-reclaimed chunk (benign unless reclaimed in 30ns -> infeasible).
- DOUBLE-FREE is the viable primitive: leaves the chunk doubly-freed (exploit at leisure, no tight window).
  Needs the 3-thread interleave: create A publishes+unlocks (in-window) -> destroy frees chunk C ->
  create B reuses C (live EOP again) -> create A's error path frees C again (double-free). Then:
  spray IPV6_RTHDR to fill C with a forged EOP (+0x830=SUB, SMAP off so SUB can be userland) ->
  ioctl(op-2, id) reads 0x20 bytes at EOP+0x30+[SUB+8]*0x20 -> relative read -> absolute via EOP kaddr.
- Detection == weaponization: op-2 reading our forged content proves the double-free+reclaim worked.
- STATUS: mechanically possible in the game proc (real threads, tight overlap, in-zone reclaim, ungated),
  which it was NOT in WebKit. The 3-thread double-free interleave is the hard timing grind that remains.
  0x840 EOP. Never waits for an in-progress create.
- **op-2 read gadget** (0x808a10e0 derefs +0x830; ring-copy 0x808a12a2): forge [EOP+0x830]=SUB, then
  op-2 reads **0x20 bytes at EOP + 0x30 + (signed i32 [SUB+8])*0x20** -> user arg. ±64 GiB RELATIVE read,
  0x20-granular, repeatable, frees nothing, no cred gate. Needs SUB[0]!=0, SUB[+4]!=SUB[+8], SUB[+8]=idx.
  Absolute read via the EOP kaddr (the +0x20 DMAP ptr, leaked before reclaim; or sweep + F12 anchors).

## Build plan (game process)
1. v0 reachability — DONE.
2. **Race → double-free**: pool-exhaust (32 creates/fd), child thread(s) destroy-spam + main create loop,
   pinned to different cores, steer to double-free (3rd create reuses, 1st creator frees live chunk).
   Simpler first milestone: SINGLE-free UAF leak — reclaim freed EOP with IPV6_RTHDR, let the slow create
   write the +0x20 DMAP ptr into it, getsockopt readback = kernel DMAP pointer leak.
3. Reclaim double-freed EOP (4096, IPV6_RTHDR) forging +0x830=SUB (userland OK, SMAP off).
4. op-2 relative read → leak EOP kaddr → absolute arbitrary read → self-dump kernel.
5. General-zone double-free → object overlap → path to arbitrary WRITE (cap-62) too.

## Existing: poc/dce_race.js (WebKit v2, thr_new child destroy-spam + main create loop — race exercised,
## low win rate without pinning). Port to Lua loader with thread.lua + cpuset_setaffinity pinning.
