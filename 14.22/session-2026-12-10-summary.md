# Session 2026-12-10 — S1 jailbreak reopened: keg_drain fires in WebProcess, fire-chain fully specced, cross-cache obstacle localized to vmem per-CPU/async-drain

Authorized Sony HackerOne research. PS5 14.00 live console (192.168.48.93) + 14.22 static (named DBs).
Goal: kernel R/W from the galberik WebKit WebProcess sandbox. This session converted "jailbreak blocked
pending a new bug" (2026-12-05 conclusion) into a fully-specced, architecture-validated exploit with ONE
precisely-located remaining obstacle.

## THE ARC (what happened, in order)

### 1. Large-kmem direct-R/W hunt — EXHAUSTED (refuted/gated)
Premise: secure UMA is GLOBAL (`dword_81D01E10=1`) ⇒ every object ≤0x10000 is in a hardened randomized
per-CPU cache ⇒ reclaim is an unexploitable lottery (dce-152 dead, 0/68 landings). Objects >0x10000 go to
kmem (`sub_80646ED0`) with no random cache ⇒ deterministic. Hunted a sandbox-reachable large-kmem UAF:
- Reclaim LEVER confirmed: kqueue knlist grow (`kqueue_knote_table_grow` 0x8051FDF0), `malloc(8*roundup(
  ident+1,256))`, kmem at fd≥8192, via kevent; maxfilesperproc≈12556 permits it.
- REFUTED: filecaps fc_ioctls double-free (dead alias path), AIO (small UMA), GNM-debug (devkit-gated),
  blockpool fd lifetime (260 KiB, reachable via syscall 653, but monolithic + refcount-balanced — NO UAF),
  gc GPU driver (openable fd=12 but allocates no on-demand heap; priv-gated). Sony hardened these paths.
- On-console REACHABILITY SWEEP (reach_sweep.js): blockpool(653)=fd, blockpool_ctl(657)=ok, /dev/{dce,gc,
  hmd_cmd,notification0} openable; sc573/622 auth-gated; lvd/ctrlp/pfsctldev/dmem UNREACHABLE.
Conclusion recorded in finding-large-kmem-exploit-hunt.md + finding-kmem-large-alloc-forward.md +
finding-blockpool-fd-lifetime.md. The direct-R/W approach is dead for the reachable surface.

### 2. PIVOT to S1 — and the decisive breakthrough
The real chain (finding-s1-cap62-attack.md): S1 syncache UAF → flip cap-62 → cap-62 ungates sc573 →
arbitrary kernel R/W. The ONLY wall was the cross-cache controlled-content reclaim of the freed
udpp2p_inpcb (needs keg_drain to force the 16 KB slab page to VM), declared "conclusively infeasible from
the GAME sandbox" (anon mmap capped 416 MB, too small for vm_lowmem).

**finding-webkit-memceiling-reopens-s1.md measured our WebProcess at ~1.15 GB faulted + ungated mlock** —
the 416 MB wall does NOT bind us. So the experiment: does keg_drain fire here?

**✅ keg_drain CONFIRMED FIRING (net_s1_xcache.js):** NP=0 baseline recv2 FIRED ~67%; NP=9 (1.15GB+mlock)
recv2 ~83% SILENT, mlock_ok=9/9, subsystem healthy (l2bind=0). The game-sandbox blocker is GONE in the
WebProcess. The S1→cap-62→sc573 chain is REOPENED.

### 3. Named DB + full verified fire-chain spec (finding-s1-fake-template-verified.md)
User supplied `kernel_named.i64` then `kernel_named_next.i64` (LLM-named, far better than sub_XXXX).
RE'd the whole fire path against them:
- The cap-62 write cluster = `netsock_account_tx_bytes` (0x809c7c90); cap-62 gate = `ctx_flag_test_bit62`
  (0x80811680); knlist grow = `kqueue_knote_table_grow`.
- **The KERNEL fake needs only 2 planted qwords** per 472 B slot: `+0x58`=&fake_so(userland, ≠0, benign-bail
  guard), `+0x180`=1 (the `rw_wlock_hard` CAS that stores curthread = the leak). Everything else (fake_so,
  inp2, v13s, so2) is userland (SMAP off).
- Entry gates on the real sc (incl. NEW `sc+0xA1 bit4`), leak readback via getsockopt(IPV6_RTHDR), the write
  primitive + 2 so2 targets (A=cap-62 at td_ucred-0x498 w/ a3=0x4000; B=all-userland self-test), 11
  panic-guards, 2 corrected offsets (inp2+0x30 not +0x48). Build-ready.

### 4. Built the controlled-content reclaim (net_s1_reclaim.js) — LEAK-ONLY milestone
IPV6_RTHDR spray of the 2-qword fake; `getsockopt` readback scans for `+0x180`→kernel ptr (= curthread).
- ✅ Machinery works: 0 panics across ~40 attempts, plumbing confirmed (template round-trips).
- ❌ 0 cross-cache landings. Diagnosed exhaustively (below).

### 5. Cross-cache landing — diagnosed to the allocator, levers exhausted
- Dual detector (udpp2p recv2 + rthdr leak): **drain=YES 100%, grab=0** ⇒ drain works, grab is the gap.
- 16 KB-SLAB insight (from `keg_ctor`): slabs are 0x4000, udpp2p=34 obj/slab (the ">34" note). My NG=24 was
  BROKEN (didn't free a full slab); fixed to 40.
- Size class (512 vs 2048): no difference.
- **Expanded the ROP region** (0x7c00→0xf800; rop.js/boot.js/arena.js — bringup verified healthy) to allow a
  big exhaust prime. NPRIME=60 and NPRIME=100: still 0 grabs ⇒ **exhaust/cache-depth is NOT the lever.**
- PAGE ALLOCATOR RE: `pmap_alloc_range_free_wrapper`→`kmem_malloc_arena_back(F8 arena)`;
  `pmap_map_range_release`→`vmem_free_fast(F8)`. udpp2p and 2048 kegs share the **same F8 vmem arena** ⇒
  cross-cache architecturally possible. **The block is vmem per-CPU quantum caching + the ASYNC drain**:
  keg_drain fires on the pagedaemon thread (different CPU) from the WebProcess reclaim, so L1's freed 16 KB
  region lands in a cache the reclaim's CPU doesn't draw from.

## CURRENT STATE
- ✅ Cross-cache wall DOWN (keg_drain fires in WebProcess).
- ✅ Fire-chain spec COMPLETE + verified (named DB).
- ✅ Reclaim machinery built (0 panics, getsockopt readback confirmed) + expanded ROP infra.
- ✅ Obstacle localized: vmem per-CPU quantum cache + async pagedaemon drain ⇒ the controlled reclaim (on the
  WebProcess CPU) never sees L1's region (freed on the pagedaemon CPU).

## NEXT STEP (frontier — vmem/pagedaemon, not more grinding)
**Same-CPU / synchronous drain** so the free and the controlled alloc share the per-CPU quantum cache:
1. RE `vmem_free_fast` / `kmem_malloc_arena_back` (F8): is there a per-CPU 16 KB quantum cache? global span vs
   per-CPU bucket? That decides whether same-CPU timing suffices.
2. Find a SAME-THREAD synchronous reclaim trigger (an in-thread uma_reclaim path / a syscall that reclaims on
   the caller), OR pin the reclaim to the pagedaemon's CPU.
3. Then: Fire #1 (leak td via getsockopt readback) → td_ucred=*(td+0x140) → Fire #2 (so2=td_ucred-0x498,
   a3=0x4000 ⇒ cap-62) → sc587 verify → sc573 arbitrary R/W.

## ARTIFACTS CREATED/MODIFIED TODAY
Findings (14.22/):
- finding-s1-fake-template-verified.md — THE main doc: fire-chain spec + all reclaim/cross-cache work + allocator RE.
- finding-webkit-memceiling-reopens-s1.md — keg_drain confirmation appended.
- finding-large-kmem-exploit-hunt.md, finding-kmem-large-alloc-forward.md, finding-blockpool-fd-lifetime.md —
  the (exhausted) large-kmem hunt.
- finding-uma-randomized-reclaim.md, finding-f7-knote-fire-dead.md — allocator RE + dce-path-dead (earlier today).
Probes (galberik-userland/.../poc/):
- net_s1_reclaim.js — controlled-content cross-cache reclaim (leak-only). Current: 2048 zone, NG=40, NPRIME=100,
  NR6=16, NR_UDP=0 (L2-only detector), expanded ROP.
- reach_sweep.js — on-console syscall/dev reachability sweep (seq model).
- net_s1_xcache.js — keg_drain detector (NP toggle).
Infra (galberik-userland/.../native/): rop.js (ROP_LIMIT 0xf800), boot.js (RESULT_OFF 0x14000), arena.js
(HEAP_OFFSET 0x18000) — expanded ROP region. boot.js:282 currently loads net_s1_reclaim.js.
DB copies: kernel_named_next_work.i64 (primary, best-named), kernel_bp/fc/gc/rv/uma_a/uma_b (subagent copies).

## KEY VERIFIED FACTS (for next session)
- UMA slabs = 0x4000 (16 KB). udpp2p_inpcb zone = 472 B, 34 obj/slab, own keg, DEFAULT allocator (no custom allocf).
- Default keg page alloc/free = F8 vmem arena (`off_FFFFFFFF81D291F8`→0x83907180) via
  pmap_alloc_range_free_wrapper(0x80646f60)/pmap_map_range_release(0x8070d060)/vmem_free_fast/kmem_malloc_arena_back.
- keg_drain = uma_zone_reclaim_slab_cache_drain(0x80eb0310) via uma_reclaim_zones_locked(0x80646970), triggered
  by vm_lowmem on the PAGEDAEMON thread (async, different CPU).
- rthdr: setsockopt(AF_INET6,41,51,buf,L); buf=[next, len=2N, type=0, segleft=N, N×16B]; segleft>0 required.
  N=29→472B(512 zone), N=127→2040B(2048 zone). getsockopt(0x76) reads it back.
- WebProcess: ~1.15 GB faulted physical + ungated mlock (not the 416 MB game cap).
- native_syscall/native_call DEAD in poc_main (CAPTURE_RETRY_EXHAUSTED even for getpid); ONLY the ROP-seq path
  (poc_run returns calls, results at RESULT_OFF) works. syscall_wrapper (libkernel close+7) returns libc -1.
- Driving: ps5nav (`ps5nav press cross`, `ps5nav goto guide`); circle→cross = fresh load.
  INCONCLUSIVE_CAL_INDEX_DRIFT / STAGE_STOP / STRERROR_GOT = transient bringup misses (retry fresh load).
- HDMI ground truth http://192.168.48.52:8090/snapshot.jpg (nosignal~5603=panic; menu~22000; in-guide~14000).
