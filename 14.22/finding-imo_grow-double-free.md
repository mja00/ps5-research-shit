# FINDING: imo_grow / im6o_grow partial-realloc double-free (PIVOT TARGET)

Status: **VALIDATED REAL + UNPATCHED in 14.22** (instruction-level, ImoGrowValidateOpus 2026-12-17).

## ON-CONSOLE VALIDATION LOG (2026-12-17, dce_cap62.js IMOGROW mode, driven by ps5nav)
- **v1 go/no-go CONFIRMED (REACHABLE).** 2 deterministic runs: `socket(AF_INET,SOCK_DGRAM)=5`,
  5x `IP_ADD_MEMBERSHIP`(239.1.1.1-5)=`[0,0,0,0,0]`. The WebKit sandbox PERMITS AF_INET DGRAM sockets
  and multicast membership joins (even with "Internet connection: Failed" / no route). fd fans to every
  setsockopt arg0 via multi-target `forward` (scales fine).
- **v2a grow-path CONFIRMED (CLEAN).** `IMO_NJOIN=32`, 2 deterministic runs: `socket=5`,
  `fills(1..31)=[0 x31]` (num reaches max=31), `grow#32=0` => the 32nd distinct join triggers
  `imo_grow(31->63)` and BOTH reallocs succeed (no groom). The grow path is reached and exercised.
- **v2b/v2c groom results (drain + starve):** drain 64x 2040B IPV6_RTHDR works (drain0 rc=0) but 2048 refills
  (grow#32=0). Adding mmap+mlock page starve: mlock(64M)=0 AND mlock(128M)=0 both still grow#32=0 (IDENTICAL) =>
  wiring user pages does NOT fail the slab alloc. SWARM (ImoGrowDeepOpus + ImoGrowSurveyDS, 2026-12-17,
  instruction-level on 14.22/kernel.elf) explains + fully validated the bug:
  - Bug MECHANICS CONFIRMED: both reallocs M_NOWAIT (0x80b1fb81/fb9a); realloc frees-old-on-move / keeps-old-on-fail
    (0x80e350b8 / 0x80e35098); partial-fail frees NEW membership, leaves imo_membership(+0x20) pointing at the
    freed OLD 256 block (DANGLING), returns 0x3b, caller 0x80b1e62c has NO rollback. Zones 256/512/1024/2048 from
    kmemzones@0x82e3c390; 2040B M_IP6OPT shares the 2048 zone with mfilters(1512). keg uncapped => M_NOWAIT slab
    fetch returns NULL w/o sleeping. => the double-free is REAL + the chain is sound IF realloc#2 can be failed.
  - **DEFECT B (why the starve failed):** the 2048-slab allocf (uma_small_alloc@0x805b850b / noobj_alloc) requests
    pages VM_ALLOC_SYSTEM; mlock/user-fault wiring is VM_ALLOC_NORMAL. mlock only drives vmd_free_count to the
    NORMAL reserve (v_free_reserved) then ENOMEMs; the SYSTEM-class slab keeps succeeding in the reserve band BELOW
    that. **User mlock can NEVER fail realloc#2.** allocf chain (DS): pmap_alloc_range_free_wrapper ->
    kmem_malloc_arena_back -> vm_page_alloc_container_pindex(default container @0x81d291f8), shared w/ vm_fault_hold.
    To fail realloc#2 one must drive the SELECTED domain/container below the SYSTEM/severe reserve => needs
    KERNEL-SIDE SYSTEM-class consumers (the GPU/shm "pool-0" path), not ANON mlock. OPEN: most efficient reachable
    SYSTEM-class / GPU page consumer; is gbase GPU wiring SYSTEM-class / does it bypass the NORMAL reserve?
  - **DEFECT A (certain):** 512-zone PRE-SEED is MANDATORY. realloc#1 (256->512) must move => needs a free 512 item;
    under starvation its malloc(504,M_NOWAIT) also fails => old 256 NOT freed => no dangling, yet imo_grow STILL
    returns 0x3b (both-fail path returns 0x3b too). So **grow#32==0x3b is necessary but NOT sufficient** -- it is
    returned by BOTH the dangling and the benign both-fail cases. Milestone (b) GPU-DMA-confirm the 256 chunk is on
    the UMA freelist is the SOLE discriminator. Fix: alloc+free one 512B item on the pinned core AFTER the starve,
    immediately before the joins (its freed item sits in core-11's warm UMA bucket, backed by an already-allocated
    slab page => immune to page starvation => realloc#1 succeeds while realloc#2 fails).
  - **CORRECTED GROOM:** pin core 11; pre-warm 64/256/1024 zones (so joins 1..31 never need a fresh slab under
    starvation); drain the 2048 zone; drive container-0 below the SYSTEM reserve via a SYSTEM-class/GPU consumer;
    512-zone pre-seed last; 32 joins. Then GPU-DMA-read the freed 256 chunk to CONFIRM dangling (do NOT trust 0x3b).
    Socket close with num unfixed => inp_gcmoptions double-free/bad-deref => PANIC (recover via `ps5nav goto home`).
  - **v3 on-console status (2026-12-17, StarveMechOpus/DS validated the recipe):** correct starve = mlock-FLOOR (NORMAL)
    then SYSTEM-class socket mbuf-cluster stuffing to drive container-0 free pages to <=2 (SYSTEM floor
    v_interrupt_free_min=2; NORMAL floor v_free_reserved=page_count/768+26; gap=v_free_reserved-2 pages). GPU/shm wiring
    is ALSO NORMAL-class (ruled out). Socket-buffer fields: container-0 @0x83775EA0+0x88*c; v_page_count @0x83775F10,
    v_free_reserved @+0x74(0x83775F14), v_free_count @+0x80(0x83775F20), v_cache_count @+0x94. mbuf allocf =
    pmap_alloc_range_free_wrapper (SAME SYSTEM allocf as the 2048 zone); clusters wired/unreclaimable; sb_max=0x555555.
    BUILD PROGRESS (dce_cap62.js IMO_STUFF, TCP loopback self-connect, bisected step 1..6): socket(SOCK_STREAM)+bind+
    listen+connect(non-block returns 0 on loopback)+accept ALL WORK in the sandbox (acc returns a valid fd). BLOCKER:
    the stream WRITE hangs when >~64KB (write 64KB => wrote=65536 OK; 1MB/5MB => HANG, TRIG_PRE no TRIG_DONE). The
    socket buffer is RLIMIT_SBSIZE-clamped to <1MB AND non-blocking does NOT take (tried SOCK_NONBLOCK at socket(),
    ioctl FIONBIO, fcntl F_SETFL O_NONBLOCK) => a >buffer write blocks forever on the never-reading peer. mlock(64MB)
    and mlock(128MB) both succeed (container headroom >128MB, never floored). At <1MB/socket the stuff is fd-infeasible
    for a whole-RAM-domain ~16MB gap. NEXT: (a) GPU-DMA-read v_page_count/v_free_count/v_free_reserved (+slide) to get
    the REAL container gap -- if the WebProcess container is only hundreds of MB the gap is ~1-2MB and the clamped
    buffers suffice with a few sockets + full mlock-floor; (b) setrlimit(RLIMIT_SBSIZE=9,{64MB,64MB}) ALREADY TRIED --
    did NOT lift the clamp (5MB write still hangs; sandbox-denied or sb_max binds), so dense single-write stuffing is
    out; if the gap is small, many <=64KB writes across a few sockets may still fit the budget; (c) use v_free_count as
    a live oracle (read it after the stuff to confirm free<=2 before
    firing). Probe flags: IMO_GROOM/IMO_DRAIN/IMO_STARVE(mlock-floor)/IMO_STUFF/IMO_STUFF_STEP/IMO_STUFF_PAIRS.
  - **swarm-3 strategic (2026-12-17, DirectRootOpus + ReserveForgeOpus):** (1) RESERVE-FORGE RULED OUT -- GPU-DMA cannot
    write the reserve counters: they are boot-resident .bss (vm_dom[] @0x83775ea0 is 8.4MB past the RW-LOAD FileSiz,
    inside MemSiz), permanently wired, never on the free list; our GPU-DMA is a stale gvmsw-PTE R/W over OUR freed
    shm/anon frames after the kernel reclaims them, dst is a GPU VA not a raw physical -- it can NEVER address a fixed
    kernel .data page. (2) "GPU-DMA arbitrary physical R/W" is a MISNOMER: it is a reclaim-confined UAF (you touch only
    frames you freed; content = whatever reclaims them), NOT a flat write(phys). You cannot sweep physmem for a ucred
    signature. (3) THEREFORE the imo_grow finding's step-2 (GPU-DMA num fixup word[imo+0x1a]=0) and step-6 (GPU-DMA
    reclaim-edit) are NOT backed by a reliable flat primitive and re-introduce the reclaim race -- RE-PLAN the
    weaponization as PURE-UMA type-confusion: reclaim the freed 256-chunk with a controlled same-zone object, close the
    socket so inp_gcmoptions double-frees it, dup-alloc a 2nd 256-zone object aliasing the first => type confusion =>
    virtual arb R/W => patch ucred (td_ucred @td+0x140; cr_uid/ruid/svuid=0; cr_prison=&prison0 0x82e36fe0; cap bit
    *(ucred+0x60)|=1<<62). GPU is OPTIONAL (the num-fixup only avoids the GC content-deref; a controlled reclaim object
    with safe in_multi-shaped fields survives the GC instead). (4) imo_grow is CONFIRMED the right path, NOT redundant.
    SOLE remaining blocker = fail realloc#2 via a SYSTEM-class consumer (socket stuffing is DEAD -- see below).
  - **swarm-3 SOLUTION (2026-12-17, GapSizeOpus + ConsumerOpus) -- the new starve recipe:**
    - **Container-0 is a SHARED boot-fixed physical partition** (1 of 11 built in vm_page_startup 0x80db26d0; domain is
      obj->[+336], the kernel arena's object => always container-0 for every process). v_page_count[0] is whole-
      partition (multi-GB), NOT a per-WebProcess cap. So failing the SYSTEM 2048-slab = driving the SHARED partition
      free to <=2 (system-wide severe pressure). Gap = v_free_reserved - 2 = page_count/768+24 pages (~7-17MB for
      multi-GB; <=1MB only if partition<=512MB). v_free_reserved is a live 32-bit dword @0x83775F14+slide.
    - **SOCKET STUFFING IS DEAD:** the <1MB clamp is chgsbsize/ui_sbsize (0x806ab850), CUMULATIVE PER-UID across ALL
      sockets (more fds do NOT raise the ~1MB total); setrlimit is neutralized by a Sony per-proc budget hook on
      lim_cur (0x806ab330). Only rlimit-free socket lever = TCP receive autotuning (sbreserve cred=0, ~5MB/conn) -- a
      fragile fallback.
    - **WINNER consumer: blockpool_new (syscall 653)** = malloc(0x410B0, M_WAITOK)@0x80bb75ed -> container-0
      VM_ALLOC_SYSTEM = **17 wired SYSTEM pages per ONE syscall**, held until fd close+mmap refs==0. NO RLIMIT_SBSIZE,
      NO priv, NO blocking write. cfg arg = 0 (needs (*arg & 0xFFAFFFFF)==0). Per-group count cap (cnt@0x83DE5E90 <
      lim@0x83DE5EC0, .bss) => probe K_max by looping 653 to EMFILE. Runner-up: IPV6_RTHDR 2040B hold-spray (0.125
      pg/fd, but its NOWAIT malloc is the FIRE ORACLE).
    - **RECIPE (one ROP batch, no yield):** (0) mlock()->ENOMEM: wire NORMAL pages, strip the pagedaemon, park free at
      the known anchor R=v_free_reserved. (1) spray held IPV6_RTHDR (inet6 UDP) to drain the 2048-zone free items.
      (2) K=floor((R-8)/17) x syscall(653,&cfg=0) -> each wires 17 SYSTEM pages -> lands free in [8,24], STAYING above
      the floor. (3) NOWAIT setsockopt(IPV6_RTHDR,2040) on extra sockets until it returns **ENOBUFS** -- since the
      daemon is stripped free is monotone, so ENOBUFS == free<=2 AND 2048-zone empty = BOTH fire conditions, and is a
      precise same-batch oracle (band <=8 pg, <=64 fds). (4) same batch: 32nd IP_ADD_MEMBERSHIP -> imo_grow realloc#2
      malloc(1512,M_NOWAIT) fresh-slab SYSTEM alloc FAILS -> partial-realloc double-free fires.
    - **KEY RISK (measure first):** mlock-to-floor wires (partition_free - R) pages. If partition_free is multi-GB this
      is GB of mlock (slow + system-wide NORMAL starvation -> may crash before fire). FIRST on-console step: mlock in
      large chunks until ENOMEM and read how much succeeded = partition_free size; decides feasibility. Compute R / K
      from v_free_reserved; the ENOBUFS oracle self-adjusts the last band.
    - Detail files: finding-SYSTEM-consumer-ranking.md, finding-container-size-and-sockbuf-clamp.md,
      finding-reserveforge-GPU-write-verdict.md.
  - **IMO_MEASURE on-console floor test (2026-12-17) -- FEASIBILITY WALL:** probe = mmap anon regions + chunked
    mlock-to-ENOMEM + munmap, beacon chunk rc's. Results: mlock 512MB OK (no floor), mlock 1GB OK (no floor, system
    SURVIVED) => partition_free > 1GB. BUT single mmap of 2GB FAILS (mmap=0xffffffff) and a 2nd 1GB region at
    0xe00000000 FAILS while the 1st (0xd00000000) succeeds => the WebProcess vmspace/RLIMIT_AS caps MY mappings at
    ~1GB total (framework already holds most of RLIMIT_AS; setrlimit likely re-clamped by the Sony budget hook). So
    max NORMAL consumption via mlock = ~1GB; max SYSTEM consumption via blockpool(653)+rthdr = ~70MB (budget/fd).
    Total consumable ~1.07GB, but partition_free > 1GB on a SHARED partition and the amount above 1GB is unmeasurable
    (can't wire past the vmspace cap to find the floor). **=> imo_grow is firable ONLY if partition_free < ~1.07GB at
    probe time; otherwise BLOCKED by the shared-partition-GB vs ~1GB-vmspace-cap wall -- the SAME system-wide-pressure
    wall the project hit with cross-cache ("needs a new bug").** LAST HOPE (one risky full-recipe shot): mlock 1GB +
    blockpool K + rthdr-NOWAIT spray + 32 joins in one batch; if free crosses to <=2 the rthdr returns ENOBUFS and the
    join fires (grow#32=-0x3b); if not, grow#32=0 (safe) => partition_free too large => blocked. K-sizing is unsafe
    (blockpool WAITOK wedges if it overshoots the floor), so use small K + accept it may not reach <=2. Console note:
    it rest-modes mid-session; wake with UDP WAKEUP to 192.168.48.93:9302 (user-credential:83255509), then ps5nav goto
    home (handles Press-PS/user-picker/cert); post-reboot the cert "Display" dialog returns (press cross).
- Driving is now **ps5nav** (OCR + Pi pad), NOT chiaki/vpad.py/HDMI-snapshot. Reload: `goto home` then
  `goto guide-open`; it stops at the cert "Display" dialog and the first-load OOM dialog -- `press cross` each.
  Probe source served by host.py (galberik-userland/), boot.js cache-busts `dce_cap62.js?v=`; beacons in logs/host.log.
Chosen over the GPU stale-PTE/kstack FLOODREAD path, which the 2026-12-17 re-audit showed never
actually fired (bg kern_select thread wins every reclaim; RDBUF always 0; the "KSTACK_RECLAIM_OK =>
arbitrary read + KASLR" verdict is bogus — saturated cap, impossible ucred predicate, broken isText).
UAF premise itself is sound (ftrunc0 DOES free the GPU page; mlock does not keep it wired), but the
reclaim race is unwinnable from batched ROP. imo_grow is a DETERMINISTIC double-free instead of a race,
and it REUSES our working GPU-DMA physical R/W (for the num fixup + type-confusion), not the dead kstack path.

## The bug (unslid 14.22, base 0xffffffff80210000)
- imo_grow  @ 0xffffffff80b1fb30 (IPv4), im6o_grow @ 0xffffffff80b10f80 (IPv6) — identical logic.
- realloc @ 0xffffffff80e34ff0: on GROW it ALWAYS moves (frees old block @ e350b8); on M_NOWAIT FAILURE
  returns NULL and LEAVES THE OLD BLOCK INTACT (e350c2). This is the linchpin.
- imo_grow does realloc#1 (membership ptr array, 8*newmax) then realloc#2 (mfilters, 24*newmax).
  imo->imo_membership / imo_mfilters are committed ONLY on full success (fc05/fc09). If #1 succeeds and
  #2 fails: imo_membership was NOT updated -> still points at the OLD block, which realloc#1 ALREADY FREED
  -> DANGLING. Cleanup (fc0d) frees the NEW block + returns ETOOMANYREFS(0x3b); caller inp_join_group
  @ 0xffffffff80b1e3c9 has NO rollback (jumps to error exit 0x80b1e62c, never restores/nulls the stale ptr).
- Zones (from inp_findmoptions @ 0xffffffff80b1eaa0): imo=64-zone; membership(31 ptrs=248B)=256-zone;
  mfilters(31*24=744B)=1024-zone. First grow 31->63: membership malloc(504)=512-zone (moves, frees old 256);
  mfilters malloc(1512)=2048-zone. **Double-freed object = the OLD 248B membership array, UMA 256-zone, type M_IPMOPTS (0xffffffff82790400).**

## Deterministic M_NOWAIT differential (membership OK / mfilters FAIL) — all HAVE
1. Pre-seed 512-zone (alloc+free one 512-bucket item) so malloc(504,M_NOWAIT) hits cache -> SUCCEEDS.
2. Drain 2048-zone free items (rthdr IPV6_RTHDR / M_IP6OPT 2048 spray) so malloc(1512,M_NOWAIT) needs a fresh slab.
3. Starve pool-0 pages (GPU/shm page exhaustion) so keg_fetch_slab under M_NOWAIT cannot grab a slab -> NULL.
   M_NOWAIT cannot run pageout => page starvation deterministically fails the 2048 alloc.

## Sink / reclaim — teardown GC inp_gcmoptions @ ~0xffffffff80b1f6c0, loop @ 0x80b1f7e0
- rax=imo->imo_membership (dangling); inm=imo_membership[idx] (controlled after reclaim); calls inm_merge
  (0x80b1cc20), in_delmulti (0x80b715c0), inm_release (0x80b1c550); then free(imo_membership)=DOUBLE FREE; free(imo).
- inm_release gadgets: dec dword[inm+0x38] (arb 32-bit decrement); write 8*NUL at *(inm+0x20)+0x30; free(inm).
- struct in_multi offsets: +0x08/+0x10 filter-tree roots; +0x20 inm_ifp (ifnet*, deref by in_delmulti [ifp+0x20],[+0x2e8]);
  +0x24/0x25 mode; +0x38 u32 refcount; +0x50 filter head; +0x58 src count (cmp 0x200); +0x60..0x70 src list heads.

## RECOMMENDED weaponization (GPU-DMA num fixup => CLEAN double-free, no fragile content-deref)
1. [HAVE bug] after failed grow: num=31, imo_membership dangles to freed 256 chunk.
2. [HAVE GPU-DMA] GPU-DMA scan for the ip_moptions 64-zone object ([+0x1c]==0x1f==31 AND [+0x20]==freed-256-chunk addr),
   re-leak slide first; set word[imo+0x1a]=0 (imo_num_memberships) => GC loop SKIPPED (no content deref).
3. [HAVE spray] reclaim the freed 256 chunk with controlled object A.
4. [HAVE] close(socket) -> GC: num==0 => loop skipped => free(imo_mfilters) ok -> free(imo_membership)=2nd free of 256 chunk while A owns it -> free(imo).
5. [HAVE] dup-alloc 256-zone object B aliases A => type confusion.
6. [HAVE GPU-DMA] forge via A/B aliasing (or GPU-DMA edit the aliased chunk) => arbitrary kernel R/W.
7. [HAVE] patch our ucred: cr_uid/ruid/svuid/gid=0 + cap-62/authid (verified_offsets_14.22; prison0 0xffffffff82e36fe0) => root.

Fallback (no GPU num fixup): fake in_multi table (31x &FAKE), +0x20=leaked real ifnet, +0x08/0x10/0x50/0x58=0, +0x38=1;
survive inm_merge/in_delmulti, land inm_release's arb write-zero (*(inm+0x20)+0x30<-0) + arb 32-bit dec. Fragile; prefer GPU route.

## FIRST on-console validation milestone (before building the full chain)
Drive steps 1-3 (socket(AF_INET), 31x IP_ADD_MEMBERSHIP distinct groups, zone groom, 32nd join) and CONFIRM:
(a) 32nd setsockopt returns ETOOMANYREFS=0x3b; (b) GPU-DMA-read the 256-zone chunk shows it on the UMA freelist
(dangling). That single observation validates the whole chain before investing in dup-alloc type-confusion.

## Build notes / known challenges (probe infra = dce_cap62.js sc()/native_call ROP)
- sc(id,args,extra)={rax:id,address:syscall_wrapper,args}; st(addr,val); forward:[{to,arg}] (ONE dependent only); store_abs:[addr].
- SYSCALL.socket, SYSCALL.setsockopt present. IPv4: socket(AF_INET=2,SOCK_DGRAM=2,0); setsockopt(fd,IPPROTO_IP=0,IP_ADD_MEMBERSHIP=12,&ip_mreq,8).
- ip_mreq = {imr_multiaddr(4, distinct 224.0.0.x/239.x per join), imr_interface(4, INADDR_ANY=0)}.
- CHALLENGE: 32 setsockopt need the SAME socket fd, but fd-forward reaches only ONE dependent. Options: (a) socket in an
  early pass, store_abs the fd + beacon it, hardcode the (predictable low) fd in the 32 setsockopt args of a later pass;
  (b) extend the ROP to read a stored fd into an arg slot. Resolve before coding the trigger.
- Reuse dce_cap62.js: rthdr 2048 spray (drain), pool-0 page exhaustion (GPU/shm), GPU-DMA phys R/W (num fixup + reclaim edit),
  F12 PF_ROUTE KASLR slide (re-leak before any slide-dependent GPU write), the host.py/beacon/hammer-guard driving.
