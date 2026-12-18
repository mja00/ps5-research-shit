# S1 fake-object template + fire chain — VERIFIED against named DB (2026-12-10)

Build spec for the controlled-content cross-cache reclaim (keg_drain now confirmed firing in the WebProcess,
see finding-webkit-memceiling-reopens-s1.md). Functions decompiled from `14.22/kernel_named.i64`.
Corrects the old finding-s1-cap62-attack.md spec (2 wrong offsets, 2 missed collateral writes).

## Chain (named)
`syncache_respond_syn`(0x8054b310) reads sc+0x98 (dangling inp) → passes as a5 to
`net_socket_send_wrapper`(tail→`net_socket_send_msg_core` 0x80c43e40) → `tcp_pcb_build_segment_header`
(0x80c464c0) → write cluster `netsock_account_tx_bytes`(0x809c7c90, a1=so2). SMAP OFF: only the reclaimed
`fake` (472-B udpp2p_inpcb slot) is kernel; fake_so/inp2/v13s/so2(self-test) are userland.

## ENTRY GATES — the REAL sc (controlled via SYN/listener), reach the fake chain:
- sc+0x10 bit0 = 0  (IPv4 branch)
- sc+0xA0 bit13(0x2000)=0 and bit14(0x4000)=0  (enc/mac off; else bail)
- **sc+0xA1 bit4(0x10) = 1**  (branch gate — NEW; else → ipfw dead-end, no fire)
- sc+0x98 = &fake  (the UAF value)
- sc+0xA8 → becomes a3 (the 16-bit written "uh_dport"); ON-CONSOLE-CONFIRM = bound UDP p2p port (set 0x4000)

## KERNEL FAKE (the IPV6_RTHDR-sprayed bytes) — only TWO fields read:
- fake+0x58  = ptr→userland fake_so (≠0)   [inp_socket; 0 ⇒ benign bail]
- fake+0x180 = **1 EXACTLY**                [INP_WLOCK word; the CAS leak. G1 HARDEST GUARD: ≠1 ⇒ hang/panic]
RTHDR layout: 472-B spray = N=29 in6_addrs; +0x58=in6_addr[5], +0x180=in6_addr[23]. Page-granular repeat so
ANY slot the dangle resolves to is a valid fake.

## LEAK (Fire #1) — rw_wlock_hard 0x809e4af0:
`cmpxchg(fake+0x180, curthread, expect=1)` ⇒ if fake+0x180==1 it becomes `td` (curthread).
Read back `fake+0x180` from userland via `getsockopt(IPV6_RTHDR)` ⇒ td. Then `td_ucred = *(td+0x140)`.
Unlock restores 1 (curthread low3=0, uncontested) — no panic.

## USERLAND CHAIN (malloc + fill once; SMAP off):
- fake_so: +0x18=&inp2 ; +0x498=0 (comid, no match)
- inp2 (≥0x108 B, zeroed): **+0x30=&v13s (valid readable ptr — G5; OLD SPEC SAID +0x48, WRONG)** ;
  +0x58=so2 ; +0x6C=0
- v13s: +0x18=0  (⇒ a4=0 ⇒ so2+0x502 write skipped)

## WRITE CLUSTER (a1=so2), confirmed offsets:
if byte[so2+0x4F0]&1:
  if a2!=0: so2+0x4F8 |= 1<<crc32(a2)        (32-bit OR)
  if a3!=0: so2+0x4FE = a3                     (16-bit)  ← cap-62 lever
  if a4!=0: so2+0x502 = a4                     (16-bit)  (a4=0 ⇒ skipped)
  so2+0x530 += a5                              (64-bit add)
  COLLATERAL (⚠ old spec missed): so2+0x510 = 16-B monotonic clock; so2+0x504++

## so2 TARGET A — cap-62 flip:  so2 = td_ucred − 0x498
- so2+0x4FE = ucred+0x66; a3=0x4000 ⇒ byte[ucred+0x67]=0x40 = cap bit 62 of ucred+0x60 qword.
  Gate `ctx_flag_test_bit62`(0x80811680): `*(cred+0x60)&0x4000000000000000`. Verify via sc587 buf[1].
- CONDITION byte[so2+0x4F0]=ucred+0x58=authid LSB — UNKNOWN parity; even ⇒ clean no-op (safe to test).
- Collateral lands in ucred authinfo DATA region 0x58–0x98 (no kernel pointers there; real cr_* ptrs at
  0x20–0x38, untouched). LOW stability risk; ON-CONSOLE-CONFIRM sc573 still works after.

## so2 TARGET B — SELF-TEST (safe, all-userland, NO kernel write): so2 = W − 0x4FE (W = userland qword)
- set byte[W−0xE] odd ⇒ condition passes deterministically.
- a3 written to word[W] ⇒ read W: low16 == a3 ⇒ primitive fired end-to-end AND reveals real a3 (=*(sc+0xA8)).
- collateral at W−6, W+4, W+0x12(16B), W+0x32, W−0xA ⇒ pad W ≥0x40 both sides. Run this FIRST.

## PANIC/HANG GUARDS (blind-reclaim killers)
G1 fake+0x180==1 EXACT (kernel fake) — hardest. G2 fake+0x58 valid userland ≠0 (0=benign bail).
G3 fake_so+0x18 valid (inp2). G5 inp2+0x30 valid readable (⚠ not +0x48). G6 v13s+0x18=0.
G8 sc enc/mac=0. G10 post-write reads so2+8 + inp2 fields readable. G11 ipfw_rtfree tail on crafted
inp2+mbuf — ON-CONSOLE-CONFIRM clean.

## BUILD ORDER
1. Controlled-content reclaim (IPV6_RTHDR spray of the 2-qword fake template, page-granular) + fire + **TARGET B
   self-test** — proves reclaim-lands-in-sc+0x98 + fire reaches write, safely (no kernel write, no panic).
2. Add Fire #1: leak td via getsockopt(rthdr) readback of fake+0x180 ⇒ td_ucred.
3. Fire #2 Target A: so2=td_ucred−0x498, a3=0x4000 ⇒ cap-62. Verify sc587. Retry reclaim until it lands.

## ON-CONSOLE-CONFIRM: (i) a3==*(sc+0xA8)==bound UDP port 0x4000; (ii) authid LSB parity;
(iii) ucred collateral doesn't regress sc573; (iv) ipfw_rtfree tail clean.

## RECLAIM-PROBE STATUS (2026-12-10, net_s1_reclaim.js — leak-only milestone)
Built the controlled-content reclaim (IPV6_RTHDR spray of the 2-qword fake: +0x58=0 benign-bail, +0x180=1
CAS-leak; wide readback scan via getsockopt).
- ✅ Machinery works: bringup OK, mlock_ok=9/9, recv1=26 (path OK), LIVE ok. **0 panics across ~20 attempts.**
- ✅ Plumbing confirmed: getsockopt round-trips the template (buf0 @0x180=1, @0x58=0 every run) ⇒ a landed CAS
  WOULD be visible.
- ❌ **0 cross-cache landings** (template always round-trips unchanged ⇒ no rthdr grabbed L1's drained page at
  a scanned/any offset). Tried: NR6=16/24, NPRIME=0/10/20 (2048-zone pre-exhaust). ROP budget caps the chain
  at ~31744B (NR6=24+NPRIME=20 ⇒ ROP_TOO_LONG|36544); current fit = NR6=16, NPRIME=10.

### Why no landing yet (the known hard step) + NEXT LEVERS
1. **Verify keg_drain actually fires in THIS probe config** — removing the udpp2p reclaim lost the xcache
   detector. Re-add a few udpp2p reclaim sockets + recv2 ALONGSIDE the rthdr spray: recv2 silent confirms the
   drain still happens here; isolates drain-ok-but-grab-fails from drain-not-firing.
2. **Reclaim zone/size**: rthdr L=2040 ⇒ 2048 zone (2/page). udpp2p is its own 0x1d8 keg. The 2048-zone slab
   may not reliably grab the drained udpp2p page. Try a smaller rthdr (L≈472 ⇒ 512 zone, 8/page, denser grab)
   or a different reclaim primitive; and ensure the spray exhausts the reclaim zone so allocs hit fresh pages.
3. **Alignment**: L1=groom[0] should sit at slab offset 0; the wide readback scan already covers any in-buffer
   offset, but the rthdr OBJECT must land on L1's page (page-grab is the gap, not in-object alignment).
4. **Spray volume**: more NR6 needs budget — expand the ROP region or split across loads.
5. Consider unmlocking right before the spray to steer the specific freed page, or a 2-stage groom.

The leak-only variant is SAFE to grind (0 panics): once ONE run shows `+0x180`→kernel ptr, that's td leaked
⇒ td_ucred=*(td+0x140) ⇒ Fire #2 (Target A) flips cap-62.

## DUAL-DETECTOR ISOLATION (2026-12-10) — drain CONFIRMED, grab is the sole gap
Added a udpp2p reclaim + L2 relisten (recv2) ALONGSIDE the rthdr spray. recv2 FIRED => L1's slot still valid
(not drained); recv2 silent => drained.
- Result: **drain=YES (recv2 silent) 4/4 clean runs**, leak=0/4. keg_drain fires 100% in net_s1_reclaim's
  groom/free/pressure (same as xcache). **The drain is NOT the problem.**
- => The sole remaining gap is the **page-GRAB**: the 2048-zone IPV6_RTHDR alloc is not grabbing L1's drained
  udpp2p page (or not at L1's slot offset). Confirmed isolated.

### Lever #2 plan (the page-grab — the real remaining work)
The drained udpp2p page goes to VM, but the 2048-rthdr grabs SOME page, rarely L1's. Fixes to try:
1. **Full-page reclaim**: IPV6_RTHDR max is 2040B (2048 zone, 2 obj/page). Use mdbg **cmd 0xA** controlled
   malloc (len up to 0x10000, content = user copyin) at len≈4096 => 4096 zone, 1 obj/page => grabs the WHOLE
   drained page with our fake. (Watch the cmd-9 livelock: call cmd 9 at most once/boot; see finding-s1-cap62.)
2. **Corner VM free list** so L1's drained page is the NEXT handed out: heavier/sequenced mlock, or free a
   SINGLE anon page right before the spray so the allocator reuses the most-recently-freed (L1's) page.
3. **Zone match**: try L≈472 rthdr (512 zone, 8/page) for denser coverage; or spray enough to cover many pages.
4. **Alignment**: ensure L1=groom[0] is at slab offset 0 AND the reclaim object lands at page offset 0.

STATUS: wall down + drain confirmed + machinery built + problem isolated to the page-grab. The grind from here
is lever #2 (likely cmd-0xA full-page reclaim is the highest-EV next build).

## RTHDR CROSS-CACHE NOT LANDING (2026-12-10) — ~14 attempts, 0 grabs, drain reliable
Tuned groom (NG 40/24 = 5/3 drained slabs), spray (NR6 12-16), prime (NPRIME 8-16). Every config: drain=YES
(recv2 silent, 90%+), **leak=0**. The 2048-zone IPV6_RTHDR alloc never grabs L1's drained udpp2p page.
Two hypotheses (need a decider):
  (H1) 2048-zone slab cache not exhausted by NPRIME ⇒ rthdr served from cached slabs, never requests a fresh
       VM page ⇒ never grabs the drained page. Fix: exhaust the 2048 zone much harder (hundreds of held
       allocs — needs a budget-free pre-spray, e.g. a separate pre-load that fills the zone, or a bigger ROP
       region) before the real spray.
  (H2) PS5 hardened UMA segregates the inpcb keg's page source from general malloc zones ⇒ keg_drain returns
       the udpp2p page to a pool the 2048 malloc zone can't draw from ⇒ cross-cache via rthdr is impossible.
       Decider: static — check keg_drain / the udpp2p uma_zone's backend allocator (uma_zcreate flags,
       zone import/release, whether it uses the shared kmem arena or a private one) in kernel_named.i64.
NEXT (highest-EV): (a) STATIC decide H1 vs H2 from the named DB (keg_drain page destination + udpp2p zone
backend). If H2, the rthdr/cross-zone approach is dead ⇒ need a reclaim in a zone sharing udpp2p's page source,
or an in-keg controlled-content path. If H1, exhaust the 2048 zone hard (pre-load spray) then grind.
(b) cmd-0xA full-page reclaim remains an option but its leak-READBACK is unproven (no getsockopt equivalent).

## H1 CONFIRMED (2026-12-10, kernel_named_next): cross-cache is POSSIBLE — not segregated
Decompiled `in_pcbinfo_init` (udpp2p zone = `uma_zcreate(size=472, flags=a9)`): **NO custom `allocf`** set
(no uma_zone_set_allocf). So the udpp2p keg uses the DEFAULT keg page allocator — `keg_ctor` sets
keg+160=`pmap_alloc_range_free_wrapper` (page alloc), keg+168=`uma_page_free_dispatch`→`pmap_map_range_release`
(page free). Malloc zones (incl. the 2048/rthdr zone) use the SAME default. ⇒ the drained udpp2p page returns
to the SAME shared pool the 2048 zone draws from ⇒ **cross-cache via rthdr is architecturally possible.**
Corroborated empirically: the udpp2p reclaim DOES re-grab the drained page (recv2 silent = page left + regrabbed).
=> H2 (segregated page source) is REFUTED. The 0-leak result is H1: the 2048 zone is served from its slab CACHE
and never requests a fresh page from the shared pool, so it never grabs L1's drained page.

### Refined next step (force the controlled zone onto a fresh page)
The reclaim object's zone must REQUEST a fresh page at spray time (so it pulls L1's drained page from the pool):
1. **Harder exhaust** of the reclaim zone than NPRIME=16 allows — ROP budget caps in-load prime at ~20. Options:
   expand the ROP region (currently 0x7c00), or pick a reclaim SIZE CLASS that is near-empty (so even a few
   allocs force a fresh page) instead of the heavily-cached 2048 zone.
2. **Corner the shared pool** so L1's page is the next handed out: the udpp2p reclaim proves the page is
   first-in-line for the udpp2p zone; replicate that ordering for the controlled zone (alloc the controlled
   object IMMEDIATELY after the drain, before anything else touches the pool).
3. Fresh WebProcess per load ⇒ cannot pre-exhaust across loads; must do it in-load within budget.
STATUS: architecture green (cross-cache possible); remaining = force-fresh-page tuning (a budget/zone-choice
engineering problem, not a wall).

## 16KB-SLAB ROOT CAUSE (2026-12-10) — exhaust is budget-capped below what's needed
Reading `keg_ctor`: UMA slabs are **0x4000 (16 KB)**, not 4 KB. So udpp2p (472B) = **34 obj/slab** (the ">34"
note), 512-zone = 32/slab, 2048-zone = 8/slab. Consequences found on-console:
- NG must be **> 34** to free a FULL udpp2p slab. My NG=24 was BROKEN (never freed a full slab); reverted to 40.
- Size-class experiment (user ask): tried 512-zone (N=29) AND 2048-zone — both `drainYES` 100%, **LEAK=0**.
  Size class is NOT the lever.
- **Root cause**: the udpp2p reclaim grabs L1's drained slab because keg_drain EMPTIED the udpp2p cache (its
  next alloc is forced to a fresh 16 KB region). The CONTROLLED zone (512/2048) is NOT drained, so its allocs
  are served from cached partial slabs (up to 31 free objects each) — it never requests a fresh region, so it
  never grabs L1's slab. NPRIME must consume a FULL partial slab (~32-64 allocs) to force a fresh region, but
  the **ROP budget (0x7c00) caps NPRIME at ~16-20** ⇒ exhaust is insufficient. THIS is why 0 grabs.

### The real fixes (pick one)
1. **Drain the controlled zone too**: parallel-groom + free a full 512/2048 slab alongside udpp2p so
   keg_drain empties BOTH caches ⇒ the controlled reclaim is ALSO forced to a fresh region (which may be L1's).
   Budget-heavy but the most principled.
2. **Bigger ROP budget** so NPRIME can hit ~48-64 (exhaust a full partial slab). Check if the 0x7c00 region
   (rop.js ROP_LIMIT=0xbc00, RESULT_OFF=0xc000) can be enlarged.
3. **Near-empty LARGE zone via cmd-0xA**: a 16 KB (0x4000) mdbg cmd-0xA alloc hits a rarely-used large zone
   (1 obj/slab, near-empty ⇒ first alloc grabs a fresh region = whole 16 KB slab). Needs the cmd-0xA leak
   readback solved (no getsockopt equiv).
ARCHITECTURE STILL GREEN (H1): cross-cache possible; this is purely the force-fresh-region exhaust problem,
now precisely diagnosed (16 KB slabs × budget cap). Fix #1 (drain controlled zone) is the highest-EV next build.

## EXHAUST IS NOT THE LEVER (2026-12-10) — region-affinity is the real obstacle
Expanded the ROP region (0x7c00→0xf800; rop.js ROP_LIMIT=0x13c00, boot.js RESULT_OFF=0x14000, arena.js
HEAP_OFFSET=0x18000 — bringup verified healthy) to allow a big exhaust prime. Result:
- NPRIME=60: drain=YES 4/4, **LEAK=0**.  NPRIME=100: drain=YES 4/4, **LEAK=0**.
- => Even forcing the 2048 zone onto ~100 fresh-slab allocations never grabs L1's drained udpp2p region.
  **Exhaust/cache-depth is NOT the problem.**
- The udpp2p reclaim DOES regrab L1's region (recv2 silent). So L1's region IS grabbable — but it returns
  preferentially to the **udpp2p zone**, NOT to the 2048 malloc zone. => **REGION-SELECTION AFFINITY**: the
  Sony page allocator (`pmap_alloc_range_free_wrapper` / `pmap_map_range_release`, pools `off_81D291F0/F8`)
  hands a drained page back to its origin zone/domain, not to an arbitrary cross-zone requester. This is a
  finer-grained block than H1/H2: same allocator identity, but per-origin/domain region affinity.

### The real decider (next): RE the Sony page allocator's region selection
Decompile `pmap_alloc_range_free_wrapper` (keg+160, page alloc) and `pmap_map_range_release`/
`uma_page_free_dispatch` (keg+168, page free) + the two pools `off_FFFFFFFF81D291F0/F8` (selected by the a3&2
vs a3&4 flag in uma_page_free_dispatch). Determine: (i) does a freed page go to a GLOBAL free list or a
per-zone/per-domain reserve? (ii) can a controlled zone (rthdr/2048, or a size we pick) be made to draw from
the SAME pool the udpp2p page returns to (same domain/flag)? If yes, match that condition. If the drained page
returns to a per-zone reserve, cross-cache via a different zone is DEAD ⇒ need an in-udpp2p-zone controlled-content
path (none known) or a different victim whose zone WE also control content in.
STATUS: reclaim-tuning levers (groom, size class, exhaust depth, ROP budget) EXHAUSTED; the block is the page
allocator's region affinity. Static RE of pmap_alloc_range_free_wrapper is the decisive next step (not more grinding).

## PAGE ALLOCATOR RE (2026-12-10) — shared F8 vmem; the block is async-drain + per-CPU quantum cache
Decompiled the Sony page alloc/free (named DB):
- `pmap_alloc_range_free_wrapper` (keg+160, every default keg's page alloc): `kmem_malloc_arena_back(off_81D291F8
  = F8 arena, size, flags)`, sets page flag=2.
- `uma_page_free_dispatch`→`pmap_map_range_release` (keg+168, free): `vmem_free_fast(pool, addr, size)`,
  pool=F8 for flag&2. So pages alloc from AND free to the **same F8 vmem arena**.
=> udpp2p (472) and the 2048 keg BOTH alloc/free 16 KB slabs through the **same F8 vmem arena** ⇒ cross-cache is
   possible at the arena level. The 0-grab block is DEEPER: **vmem per-CPU quantum caching + the ASYNC drain**.
   keg_drain fires on the **pagedaemon thread (a different CPU)** from the WebProcess reclaim, so L1's freed
   16 KB region lands in a per-CPU/quantum cache the reclaim's CPU doesn't draw from. (Correction: recv2 silent
   only proves L1's slab DRAINED, not that udpp2p regrabbed its exact slot — earlier read was too strong.)

### Next directions (frontier — needs vmem/pagedaemon RE, not more grinding)
1. **Same-CPU drain**: make keg_drain run on the WebProcess's CPU, or pin + trigger a SYNCHRONOUS reclaim
   (uma_reclaim variant callable in-thread) so the free and the controlled alloc share the per-CPU quantum cache.
2. **RE vmem_free_fast / kmem_malloc_arena_back** (F8 arena): is there a per-CPU quantum cache for 16 KB? Does a
   freed region go to a global span or a per-CPU bucket? That decides whether same-CPU timing suffices.
3. If the async pagedaemon drain is unavoidable, the controlled reclaim must run on the pagedaemon's CPU or
   drain+reclaim must be same-thread (a self-induced synchronous low-memory reclaim).
STATUS after ~9h: fire-chain spec complete + verified; cross-cache ARCHITECTURALLY possible (shared F8 vmem);
all userland reclaim-tuning levers exhausted; the remaining obstacle is vmem per-CPU/async-drain mechanics —
a deep, well-characterized frontier, not a dead end.
