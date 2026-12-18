# Kernel R/W — Linchpin & Reclaim Plan (handoff for next session)

Status date: 2026-12-04. Target: PS5 fw 14.00 from the WebKit sandbox (galberik chain). Analysis
on 14.22 + 13.60 decrypted ELFs (no 14.00 kernel exists). Authorized Sony HackerOne audit.

## TL;DR — the blocker moved from "leak" to "reclaim"

The audit's long-standing "linchpin" was framed as *one controlled-content kernel VA*. **That framing is
now largely obsolete.** Two things changed:

1. **SMAP is OFF in the galberik ROP context (2026-12-03).** The whole ROP runs with RSP in the userland
   stage backing and the kernel reads its control/return data from there without faulting — so a kernel
   gadget can dereference a **userland** pointer. F7's write gadget `0x4277a0`
   (`rcx=*(rdi+0x18); rax=*(rdi); rcx=*(rcx+0x88); *(rax+0x10)=rcx`, rdi=kl_lockarg) therefore takes
   `kl_lockarg` = a **userland stage VA** (known at `poc_run` build time). The arming buffer no longer
   needs to live in kernel memory. This dissolved the "controlled-content kernel VA" linchpin for the
   WRITE. (stage2c..stage9 already encode this: `sbuf+0x58 = arm`, a userland buffer; write target T is
   userland, read back in JS.)

2. **The true remaining blocker is the RECLAIM of the freed dce softc O.** For the dangling-knote fire to
   call our gadget, the freed 256-zone softc O must hold forged bytes at `O+0x38` (kl_lock = write stub)
   and `O+0x58` (kl_lockarg = userland arming VA). Planting those requires re-allocating O with controlled
   content. **This session (2026-12-04) proved that is blocked by a Sony anti-UAF mitigation** (below).

So: the leak side is effectively solved for the write; the reclaim side is the wall. Any "linchpin leak"
work should be re-scoped to **"a deterministic controlled-content reclaim of a freed kernel object
reachable from the sandbox."**

## What this session established (high confidence, ~12 independent agents, all converged)

**Sony replaced UMA's per-CPU free cache with a RANDOMIZED magazine (anti-UAF).** For the 256 zone
(F7's softc) and every magazined zone:
- per-CPU cache at `zone+0x180+cpu*0x40`; slot `+0x00` = random-index magazine (free target),
  slot `+0x08` = LIFO allocbucket (alloc source, cap 61 for 256).
- alloc serves the LIFO bucket first; only when empty serves the magazine, and only while
  `count >= watermark` (11 for 256), at a RANDOM index. Below watermark it imports a fresh depot bucket.
- Key addrs: uma_zalloc_arg `0x806446e0`, uma_zfree_arg `0x80644f20`, cache helper `0x80645cb0`,
  RNG pool `0x8373a950`, magazine cap/wm table `0x81d01f50` {(4,3)<=0x2000,(8,6)<=0x800,(15,11)<=0x80,(23,17)cat},
  bucket-size table `0x81d01bb0`.
- **Consequence: no deterministic same-CPU reclaim of a freed <=64KB object exists.** F7 console runs
  stage4..9 (~40 crash-free runs incl. ~7 plant-race+fire wins) produced 0 controlled writes — the fire
  always hit O's original knlist_init content.

**Exhaustive magazine-bypass survey — all negative (2026-12-04):**
- **No non-magazine victim** among the 5 findings. Only `malloc(size) > 0x10000` (kmem_zmax `0x82e3c8f0`)
  escapes UMA (→ malloc_large `0x80646ed0` → kmem/vmem, deterministic). F2 socket(0x568, MAXBUCKET),
  F6(4096), F7(256) all magazined. F1(physical/DMEM, the only magazine-free victim) is
  **console-confirmed dead** (expand → ENOMEM, empty GPU-VA aperture, needs priv; see
  `finding1-blockpool-mmap-abi` memory).
- **No sandbox-reachable >64KB controlled-content allocator** (2 agents, 2384 malloc sites each):
  ioctl capped 0x1fff, iov 0x4030, setsockopt per-option (SOL_SOCKET <=255, IPv6/IP ctloutput clamped to
  **exactly 0xffff — one byte under the 0x10000 threshold**, deliberate), TCP 0x2000, SysV shm/msg + POSIX
  mq all `nosys`, extattr `nosys`. Sony level 0xfffe setsockopt clamps valsize to 4. The one uncapped
  `malloc(2*valsize)` at `0x805c1610` has zero static refs (not in any protosw table) → unreachable.
- **No >64KB victim** with a lifetime bug.
- **Cross-cache is reclaim-gated, not free-gated** (2 agents): a fully-free slab only relists on the keg
  free-slab list; the page returns to vm_phys ONLY via `keg_drain` (`0x80643770`, uk_freef@keg+0xa8 →
  uma_small_free `0x805b85e0` → vm_page_free `0x80db3840`), reachable solely through `uma_reclaim`
  / vm_lowmem — **no unprivileged per-zone trigger**, drains all kegs at once, buddy-coalescing destroys
  page-recapture determinism. F6's 4096-zone has ipers=1 (one free fully-frees the slab — the clean
  *geometry*) but the reclaim bottleneck still applies.

**Net structural result (reportable):** from the WebKit sandbox there is NO deterministic controlled-content
reclaim class. Sony's defenses compose: randomized magazine (<=64KB) + every >64KB content path capped
below the malloc_large threshold + reclaim-gated slab return. This is worth stating in the HackerOne writeup.

## What IS proven / green on 14.00 console

- **F12 leak**: unprivileged RTM_GET over-read → KASLR slide (this boot 0x4f960000), canary, 9 DMAP + 3 KVA
  heap pointers. DMAP_base recovery proven (`0xffffd89d00000000` this boot; per-boot, re-leak each boot via
  `dce_f12class.js`).
- **F7 UAF arm + plant-race + CFI-valid fire**: all console-validated crash-free (stage1b/stage4/stage9).
  The ONLY missing step is reclaiming O with controlled content.
- **SMAP off** (arming buffer can be userland) — see above.
- **RTHDR 256-zone carrier** accepts on console (setsockopt IPV6_RTHDR, 152B) — correct zone, just can't
  deterministically land on O.

## Prioritized leads for the next agent (reclaim-first, not leak-first)

The honest state: kernel R/W is currently blocked at the reclaim step. Options, roughly by expected value:

1. **Statistical reclaim ceiling — decide if F7 is bankable or grind-worthy.** We get ~1/11–1/15 per
   magazine-served alloc and only a few served allocs per run, composed with ~40% plant-race. If the next
   agent wants to push F7, the ONLY improvement left is more magazine draws per run (keep the allocbucket
   empty + magazine above watermark via interleaved free/alloc RTHDR churn) — but ~40 runs at 0 writes
   suggests the effective per-run P is very low. Recommend: bank F7 at proven severity unless a cleaner
   idea appears.

2. **A write-independent AIMABLE kernel READ — SWEPT 2026-12-04; produced Finding 14 (live lead).**
   Avenue (c) (driver-ioctl index reads) was run exhaustively over the full sandbox-reachable ioctl
   surface. Reachable device set (on-console devsweep): dce, sce_zlib, gc, hid, camera, hmd_cmd/hmd_3da/
   hmd_snsr/hmd_dist, hmd2_cmd, notification0. Ruled out: **ajm/ajmi is console EPERM-blocked** (devsweep
   ground truth — the static "device open gating" table that lists ajm as open is WRONG), so the plan's
   named ajm `0xc028890c/0d` lead is DEAD for WebKit; gc ioctl dispatch is authid/cap-gated (`0x809301c0`);
   notification0 + hmd_dist have NULL `d_ioctl`. Agent sweeps (corpus of ~970 decompiled fns at
   `/tmp/ps5work/decomp`, tool `/tmp/ps5work/DumpDecomp.java`):
   - **hid — HIT: Finding 14.** ioctl `0xc0484851` sub-op 2 forwards a user dword (`arg+0x10`) UNCHECKED as
     an index to `*(int*)(endpoint+0x18+idx*4)` for both a read and a write-back (14.22 `0x80cf0f30:60/123`,
     13.60 `0x80cd91c0` byte-identical → present on 14.00). Ungated (siblings `0xc020487b/0xc0284876` cap-
     gate, this one does not). Unprivileged aimable OOB r/w off a heap object. See Finding 14 in the
     findings doc. **Open = console reachability** (can the sandbox open /dev/hid + register/enumerate an
     endpoint? no priv gate, but object-existence preconditions) and turning the ×4 relative r/w into a
     usable R/W pivot (the write value is the ring-head counter; the read is two-step via a ring index).
   - **sce_zlib — CLEAN** (3 cmds, all bound user pointers to the caller's own vm_map with overflow guards;
     DMAP translation kept internal, never copied out).
   - **hmd family (hmd2_cmd/hmd_cmd/hmd_snsr/hmd_3da) — CLEAN** (command-forwarding/telemetry; user words
     scalarized or equality-matched to 0..3 slots; copyouts fixed-source/fixed-length; several hmd2 cmds
     also cap-gated).
   Avenues (a) uninitialized-struct copyouts and (b) sysctl OPAQUE index-deref within the reachable ioctl
   trees were covered incidentally (all output buffers bzeroed/fully-filled; no index-as-data deref) — both
   negative there; the broader non-ioctl syscall surface for (a)/(b) remains per the findings-doc "not yet
   covered" list, lower priority.
   NEXT: a console probe for Finding 14 reachability (open /dev/hid, walk sub-op 0/1 for a handle+device-id,
   fire sub-op 2 with small idx, then test OOB offsets). Note we STILL need the reclaim/write story for full
   R/W — but F14's write-back is itself an aimable kernel write that may sidestep the magazine-reclaim wall.

3. **Cross-cache on F6's 4096-zone victim — SETTLED NO-GO (static, 2026-12-04).** The gating question
   ("can the sandbox induce vm_lowmem without crashing, and recapture the page") was swept on the 14.22 ELF
   and fails on two independent axes, either fatal alone:
   - **(B) trigger unsteerable.** keg_drain (0x80643770) is invoked only via a keg-stored fn-ptr from the
     uma_reclaim helper kproc, woken only by the vm_lowmem EVENTHANDLER invoke at 0x8089fb12 inside
     vm_pageout_scan (0x8089f878). No syscall/sysctl reaches it (no vm.uma_reclaim OID); path is ungated but
     pagedaemon-driven. A sandboxed WebProcess hits its own RLIMIT (self-OOM) before the global free-page
     threshold, and Sony's PER-CONTAINER pageout (SceLocalPageworker, per-container workers) reclaims
     container pages, NOT the global kegs holding the 4096 victim.
   - **(C) recapture non-deterministic.** The reclaim iterator drains ALL kegs at once (hundreds of pages →
     vm_phys buddy lists), and vm_page_free_toq_batch coalesces (0x80e329b0) order-0 pages into higher
     orders, destroying page-granular identity. No sandbox consumer (uma_small_alloc slab import,
     malloc_large 0x80646ed0, anon fault) can select the freed victim page.
   Only a self-OOM-risky console experiment could disprove (B), and (C) sinks it regardless. Do not retread.

4. **Bank it and write up.** F7 (UAF + plant-race + CFI fire proven; controlled-write gated by the
   randomized-magazine mitigation), F12, F1/F2/F6, and the structural reclaim-surface result make a strong
   report. The exploitation effort has a clean, well-evidenced stopping point.

## Key file pointers

- Memory: `finding7-status.md` (full F7 + magazine + survey history), `rw-pivot-computed-dmap.md`
  (SMAP-off dissolution, F12/DMAP, dead leak routes), `linchpin-pcblist-candidate.md`,
  `finding1-blockpool-mmap-abi.md` (F1 dead), `finding6-path-status.md`.
- Probes: `galberik-userland/document/en/ps5/src/poc/` — `dce_f7stage9.js` (latest reclaim probe),
  `dce_f12class.js` (DMAP leak), `dce_f7ref.js` (O-is-freed proof). Lint with `poc/lint.sh`; stage to
  `poc/payload.js`; user reopens the PS5 User's Guide to run; beacons in `logs/host.log`.
- Findings doc: `14.22/kernel-audit-findings.md`.

## Do-not-repeat (settled negatives)

F1 physical UAF (ENOMEM, console-dead); pcblist sysctl (ENOENT, Sony-stripped); RTM_ADD route-install
(EPERM); virtual_query (sandbox-gated EINVAL); DMEM CPU-map (EPERM); getsockopt VA leak (structurally emits
no VA); dce op-2 text-scan (3 walls); deterministic 256-zone reclaim (randomized magazine); malloc_large
controlled-content allocator (capped below threshold); setsockopt uncapped malloc (closed, 2 agents); aimable-read avenue (c) on sce_zlib + hmd family (CLEAN);
ajm ioctl index reads (ajm is console EPERM-blocked, unreachable from WebKit); gc ioctl (authid/cap-gated);
hmd d_mmap device-page map (2026-12-04, paired Opus decomp converged NO-GO: hmd2_cmd 0x808dcfb0 + hmd_dist
0x80c19760 both ignore the user mmap offset, return pmap_kextract 0x80aee3b0 of a single fixed device-buffer
global 0x83fd4308/0x83f563f0 — not offset-aimable, bounded single-page map not arbitrary phys read; devstat+gc
remain the only other mmap handlers, prior-audited); DIRECT KERNEL CALL FROM ROP (Avenue A — INVALID: native
ROP runs CPL3 userland, build_call_chain rets into libkernel userland VAs; a ret into a kernel VA #PFs. The
only kernel-exec bridge is the F7 knote-fire, gated by the same magazine reclaim).
NOT a negative — hid ioctl `0xc0484851` sub-op 2 = Finding 14 (live aimable OOB r/w; console reachability open).
