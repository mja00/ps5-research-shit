# ✅✅ 2026-12-10 H2 MILESTONE — the flush RECLAIMS O. Remaining wall: foreign depot race, not the plant.

H2 (freebucket-flush, Option B) **works**: R keeps N_SOCK=48 (plant intact), P pre-arms 160 pool
sockets on core 13, then post-close R FILLs (frees all 160 on core 9 -> fills the freebucket -> flushes
O's bucket to the depot) and ARMs (re-arms all 160 -> pulls O's bucket back). Result on-console:
- Pre-H2: every dangle was a benign MISS (O never touched, no panic).
- H2: a dangle now **PANICS** (`cfi_check_fail`/bad call -> console reboot). That is decisive: O's slot
  is finally being **overwritten and fired**. The flush reaches O.

**The panic is FOREIGN reclaim, not a plant bug.** With the CORRECT slide, if OUR sbuf reclaimed O the
fire would call the right WRITE_STUB and cleanly write MARKER (`this=HIT`, no panic). It panics even with
a correct slide -> O holds a foreign object. Mechanism: the flush pushes O into the **shared UMA depot**,
and a foreign core allocs O's bucket before R's re-arm pulls it (LIFO top). Pre-H2 O stayed in R's LOCAL
freebucket (unreachable but foreign-safe -> benign miss); H2 trades that for depot exposure (reachable but
a race R currently loses ~half the dangles).

**Next, in priority:**
1. **Win the race.** Tune N_FILL so O flushes to the depot on the LAST free, then ARM's first alloc pulls
   it immediately (minimal foreign window). Needs the malloc-152 UMA bucket size (find in kernel: the zone's
   `uz_count`/`ub_cnt` cap) OR sweep N_FILL for the miss->reclaim threshold. At threshold = tightest race.
2. **Or avoid the depot entirely:** make R drain its own allocbucket so the LOCAL freebucket->allocbucket
   swap surfaces O (FreeBSD-11 swap-first), never exposing O to foreign cores. Needs allocbucket depth.
3. **Infra:** panics reboot -> stale slide -> manual recapture (run GROOM_GRID=[[0,0]] no-reclaim ->
   `slide=STALE(0xFRESH)` beacon -> update SLIDE const). Auto-heal across loads (localStorage) is possible
   but carries panic-loop risk; do carefully. Timestamps now in host.log; OCR driver (drive_f7.py) cycles
   circle->cross with `-l afr` OCR (no eng tessdata) and reads stamped verdicts.

Slide after the 2026-12-10 post-panic reboots changes every time; last leaked=0xd5e0000 (now stale again).

---

# ✅ 2026-12-10 BREAKTHROUGH — cpuset_setaffinity is NOT gated; pinning WORKS. (reclaim still open)

The long-held "cpuset_setaffinity is gated in WebKit (pin=-1)" belief is **WRONG**. Live probe
(`affin_probe.js`): `getaffinity` returns the WebProcess's allowed cpuset = **0x00ea = cores
{9,11,13,14,15}**. `setaffinity` to a core OUTSIDE that set (4, 5) returns -1 — which is the ONLY
reason dce_cap62 saw `pin=-1` (it pinned to cores 4/5). `setaffinity` to an ALLOWED core (9)
returns 0 and `getaffinity` reads back `0x0002` = exactly core 9. **Pinning works to cores
{9,11,13,14,15}.** Wired into dce_cap62: R→core9, main→core11, pool→core13; on-console
`mainpin=0 childpin=0` confirmed, R verifiably alone on core 9.

## N_EXTRA swap-drain sweep RESULT (2026-12-11, console, selftest, USB-pad driven)
Two sweeps via the Pi USB pad (survives panics; chiaki retired):
- **N_FILL sweep** (N_FILL 20..260, N_EXTRA=8): 100% MISS at every fill depth, 0 panics. 8-arm pull never
  drains the allocbucket down to O — depot-flush with a tiny pull does not surface O.
- **N_EXTRA swap-drain sweep** (N_FILL=0, N_EXTRA 40..320): threshold found.
  - N_EXTRA = 40, 80, 120 → **all MISS**, no panic (drain too shallow; O never reached).
  - N_EXTRA = 160 → **PANIC** (foreign reclaim) within 3-4 loads. O is reached; a foreign on-core
    allocation wins it before our arm. No HIT at any depth.
- **Conclusion:** the drain depth where O becomes reclaimable is **between 120 and 160**. At/above it the
  result is a foreign panic, never our HIT — exactly the "foreign wins the swap" wall. N_EXTRA tuning alone
  does not produce a HIT; the fix is to remove/out-race the on-core general-256 competitor (below), not more
  sweeping (each threshold load panics + reboots, ~90 s Pi cold-boot each — low value).

## STATUS 2026-12-11 (late) — host-gated lottery is the path; container pre-alloc fully disproven
- **Host-gated arming WORKS** (host.py bakes logs/f7_arm into the probe; driver arms only after slide=OK):
  12 consecutive armed grooms at N_EXTRA=200 with fresh slides, zero stale-slide panics. Good data every boot.
- **Container pre-alloc disproven twice more.** Pre-setting a sticky option on all N_EXTRA arm sockets to
  pre-create the 0xD0 container (so R's arm frees its throwaway 0xD0 instead of installing it) churns the
  256-zone far too heavily (hundreds of extra container+buffer allocs on core 13) and disturbs O — the first
  armed groom panics (RTHDR pre-set: panic on armed groom #1, vs baseline's 12 clean grooms). Reverted.
  One-socket reuse also fails: each re-set frees the prior rthdr, so only the last attempt persists.
- **Baseline RTHDR lottery is the vehicle.** Fresh-socket arms: ~12 clean grooms/boot, then one O-reach that
  is ~50/50 HIT (our 152B draws O -> SELFTEST MARKER) vs panic (the installed 0xD0 draws O). Each boot ends on
  its first O-reach, so ~50% of boots end in a HIT -> **~2 boots per HIT**. A HIT = kernel write primitive.
- **Operational limit:** the console does not reliably auto-reboot after a panic (often full power-off), and
  the Pi is USB-powered by it, so driver auto-recovery (wait_pi 320 s) frequently times out. The grind is
  therefore manual: run -> ~12 grooms -> panic -> operator reboots -> renavigate + relaunch. ~2 cycles/HIT.

## ROOT CAUSE 2026-12-11 (console + static) — RTHDR's 0xD0 companion: ~50/50 HIT/panic per O-reach (not fully broken; a lottery)
`ip6_pktopts_init_and_set` (`0x80841110`, reached from `ip6_ctloutput` 0x80840130+0x95A) **unconditionally**
`malloc(0xD0, ip6opt, M_WAITOK)` in the **256-zone** FIRST, then takes the inp wlock and frees that 0xD0 if
`in6p_outputopts` already exists, else installs it; only afterwards does the dispatcher alloc the 152 B rthdr
buffer. So EVERY `setsockopt(IPV6_RTHDR)` does a 256-zone `malloc(0xD0)` before our controlled 152 B — an
uncontrolled alloc that races O. Consequences:
- The pre-alloc-container fix is DISPROVEN, twice: statically (the 0xD0 malloc is unconditional) and on
  console (host-gated, fresh-slide groom at N_EXTRA=120 PANICKED — the uncontrolled 0xD0 reached O; 120 was a
  clean miss pre-fix). Pre-allocating actually makes it worse: the 0xD0 races O and our 152 B gets the
  recycled non-O slot.
- This is why S1's reclaim machinery runs panic-free: its victim (udpp2p inpcb, 472 B) is in the **512-zone**,
  so the 0xD0 companion (256-zone) never collides. Only F7's 152 B softc (256-zone) self-collides.
- **F7 needs a different reclaim vehicle: a SINGLE 256-zone malloc with fully controlled content, no companion
  alloc.** Candidate: `sys_ioctl` with `IOCPARM_LEN` in 129..254 (`M_IOCTLOPS`) — it `malloc`s exactly that
  many bytes and `copyin`s the verbatim user arg before `fo_ioctl`, a single 256-zone alloc with 100%
  user-controlled content (the F6 blocking-holder path, `0x806f5f70`/`0x806f602a`). Reclaim timing (buffer is
  freed after `fo_ioctl`) and a blocking fo_ioctl to hold it are the open design questions.

## LEAD 2026-12-11 — the arm's OWN pktopts container (0xD0) is a 256-zone self-competitor (CONFIRMED as the cause; see ROOT CAUSE above)
The "foreign reclaim" that wins O at the N_EXTRA threshold may be our OWN arm, not another CPU.
- dce_cap62's arm is `socket()` + `setsockopt(IPPROTO_IPV6, IPV6_RTHDR, sbuf, 152)` on a FRESH socket.
  The 152 B rthdr buffer is the controlled reclaim vehicle (152 → 256 zone, matches O).
- But on a fresh socket `in6p_outputopts` is NULL, so the sticky-option path
  `ip6_pktopts_init_and_set` (`0x80841110`) FIRST does `malloc(0xD0, ip6opt, M_WAITOK)` — a **208 B
  pktopts container, also in the 256 zone** — and only then calls the RTHDR setter (`0x808419e0`) which
  allocs the 152 B buffer. Verified in decomp: init_and_set allocs 0xD0 then calls 0x808419e0.
- So EVERY arm makes two 256-zone allocations, the uncontrolled 0xD0 container BEFORE the controlled
  152 B buffer. If O is the next 256-zone slot, the container grabs it and the fire derefs a
  kernel-initialised pktopts struct → CFI-invalid call → PANIC. That reproduces the exact "reached O but
  foreign/garbage won → panic, no HIT" signature at N_EXTRA≥160, with no second CPU required.
- **Fix to test:** pre-allocate the container OUT of the groom window. Have pool thread P set a benign
  sticky IPv6 option (e.g. a throwaway IPV6_RTHDR, or IPV6_TCLASS) on each arm socket BEFORE the close,
  so `in6p_outputopts` already exists; then R's groom `setsockopt(RTHDR)` reuses it and allocs ONLY the
  controlled 152 B buffer. That makes our controlled content the first/only 256-zone alloc to land on O,
  which should convert threshold panics into HITs. This is the next build, and it is a chain change, not
  another blind sweep.

## CORRECTION 2026-12-11 — the on-core competitor is NOT `struct knote`
The H2 next-step guessed the foreign 152/256-zone grabber is "the main thread's kevent/knote machinery."
Statically wrong: `struct knote` has its **own** dedicated UMA zone `uma_zcreate("KNOTE", 0x80)` (global
`0x830A92D8`, size 128 → its own keg), created at `0x8051AC90`-adjacent init (asm `80h` + `aKnote`). A
dedicated zone never shares slabs with the general malloc zone, so knote allocs cannot reclaim/steal O.

The dce softc is 152 B → general malloc class 4 (`kz_size 0xfe`, the **256** zone), confirmed from
`kmemzones` (`0x82E3C390`): 152 is the smallest class whose `kz_size`≥152. So the foreign grabber must be
another **general** `malloc(0x7f..0xfe)` caller scheduled on R's core. 68 such const sites exist;
WebProcess-reachable ones (candidate self-competitors in the fire path, or cleaner reclaim vehicles than
RTHDR): `ip6_pktopts_*` 0xd0 (setsockopt IPV6), `ksem_alloc_init` 0x80, `evf_create_post_event` 0xc8,
`in6_mcast_group_join_source` 0xa0. Next: diff which of these the fire chain itself triggers on core 9,
and move them off-core / post-reclaim — that is the concrete form of H2 option (b).

## The reclaim miss — two kernel causes RULED OUT; mechanism still open (leading hypothesis + tests)
With R pinned to core 9 (childpin=0), arms succeeding (armRet=0): **79 groom attempts, 36 dangles
(fireRet≤71), 0 reclaim, 0 panic.** Two kernel hypotheses RULED OUT this session:
- **Zone mismatch — NO.** dce O alloc `sub_80E1C6E0` is a thunk `return sub_80E34BD0(a1,a2,a3)`; dce
  free `sub_80E1C6F0` is a thunk `return sub_80E34E80(a1,a2)`. Both are the generic malloc/free, size
  152 → SAME UMA zone as the RTHDR reclaim vehicle. Confirmed.
- **Deferred free — NO.** dce close frees O **inline**: `808a200f call free` with `rdi=O,
  rsi=&M_dce(0x82434C60), edx=0x98`. Direct call, no callout/taskqueue. O is freed the instant close runs.

**Still unexplained.** Textbook FreeBSD-11 `cache_alloc` swaps the per-CPU freebucket into the
allocbucket the moment the allocbucket empties (`uc_freebucket->ub_cnt>0`), so R's 400 same-core arms
*should* drain the allocbucket, swap, and hit O. They don't, and there is **no panic** (O keeps its
original valid content → benign fire), which proves O is simply never overwritten. Candidate causes,
in priority order, each with a cheap on-console test:
- **(H1) allocbucket deeper than N_EXTRA — TESTED, BLOCKED by fd ceiling.** Swept N_EXTRA 400→800→1200
  (buffers enlarged to 0x28000/0x30000). Result: the 800 and 1200 rungs **NEVER emit a groom beacon** —
  max `extra=` in the whole host.log is 400. N_SOCK=48+400 arms (~520 fds) emits groom; N_SOCK=128+400
  (~600) and extra≥800 (~900+) crash/reload before the fire. So there's a **WebProcess fd ceiling ~550–600**
  (pool P creates N_EXTRA sockets up-front). Raw-depth H1 is untestable this way; if the allocbucket is
  >~450 deep we can't reach it by adding sockets. Grid reverted to [[0,400]].
- **(H2) busy-zone depot refill — NOW THE LEAD, and it dodges the fd ceiling.** If the hot zone refills the
  allocbucket from the depot instead of swapping the local freebucket, O stays stranded locally. FIX uses
  **fd-REUSE, not more fds:** R arms a batch of ~128 sockets (alloc 152), then `setsockopt(RTHDR, NULL)` /
  close to FREE them (fills+flushes the freebucket, pushing O's bucket to the depot), THEN re-arms the SAME
  fds to pull O's bucket back. Stays under ~550 fds. This is the next build.
- **(H3) freed O ≠ the knote's dangling object.** The close frees `rbx` (M_dce,152); verify statically that
  this is the same softc the dangling knote's `kn+0x10` references, not a sibling dce object.
Infra (pin+pool+plant+fire) all verified working; the remaining change is H2's flush-via-reuse groom.

---

# ⛔ OVERTURNED 2026-12-10 — F7 IS NOT DEAD. The fire is REAL; the wall is reclaim, not the trigger.

The 2026-12-09 "structurally dead" conclusion below is **WRONG**. It analyzed only the `EV_DELETE`
path (which *is* a no-op for dce) and scanned callers of `knlist_remove` — but the fire is via
**`kn_list_lock`**, a different function, reached by **re-`EV_ADD`** of the same (ident, dce filter),
not by EV_DELETE.

## What is now proven (IDA on rebuilt `kernel.elf.i64` + on-console galberik WebKit 14.00)
- **Re-EV_ADD fires.** `kqueue_register` (0x8051ac90) modify path, plain EV_ADD on the existing knote,
  unconditionally runs: `r15=[kn+0x10]` (=freed O+0x30) → `rbx=[r15+8]` (*(O+0x38)=kl_lock) →
  CFI range-check vs `j_ret_void_191` (limit 0x8CA) → `rdi=[r15+0x28]` (*(O+0x58)=kl_lockarg) → `call rbx`.
  `kqueue_scan` (0x8051df30) derefs it too. The forged RTHDR body already sets O+0x38=WRITE_STUB
  (CFI-valid thunk, idx 0x710) → write gadget 0x806377a0 with rdi=arm. Chain verified end to end.
- **On-console: the fire reaches the deref.** Switching `dce_cap62.js` from EV_DELETE to re-EV_ADD,
  loads that foreign-reclaim O now **panic** (cfi_check_fail) — impossible under EV_DELETE. Plant lands
  every load (`fireRet` 72→71 = exactly one dangle).
- **The old "0/100, no crash" was CONFOUNDED**: the dead EV_DELETE trigger could never fire regardless
  of reclaim, so "0 landings" measured nothing about reclaim.

## The real wall: reclaim can't be aimed because `cpuset_setaffinity` is GATED in WebKit
- **`pin=-1`** on-console (main + child). With no per-CPU pinning the UMA per-CPU bucket grooming has no
  core to align to. `struct socket`=0x568, inpcb=0x1d8 — neither 152, so socket() itself doesn't steal O.
- Single-thread reclaim variants explored, each hits a wall:
  - split create-all→arm-all, `ts_cycle` sleep: clean (no panic) but **miss** — the post-close nanosleep
    migrates the child off O's core.
  - `ts0` (on-core, no sleep): **panic** — a 152 competitor (knote/close-path, not socket struct) wins
    O before our arm, which runs only after the 400 post-close socket() creates.
  - pre-create sockets pre-close + pure arm post-close on-core: **plant breaks** (`fireRet=72`) — 400
    pre-close socket()s smear/shift the close window so the straddle can't align (preburst retune insufficient).
- **Conclusion:** a pure-152 reclaim needs ~254+ allocs to force the per-CPU swap, but doing them
  post-close churns (steals O) and doing them pre-close smears the close (kills plant). These conflict in
  one thread. **Fix = multi-thread build-out:** a helper thread owns the socket-pool creation off the
  race thread's critical path; the race thread does a tight close+arm on O's core. (Or find a WebKit-
  reachable pin, or a cross-CPU depot-flush reclaim.) This is the open next step; the avenue is LIVE.

## Multi-thread build (2026-12-10) — infra WORKS, reclaim wall now fully mapped
Built the two-thread reclaim in `dce_cap62.js`: **Pool thread P** pre-creates the N reclaim sockets off
R's critical path and patches each fd into the **Race thread R**'s arm-entry rdi immediate; R does a
tight SETUP(48)→close→arm(pure 152). Verified on-console: `poolDone=1`, `arm0fd=10` (P patched R's arm
with a live fd), `thrNewP=0`, R completes, **plant lands ~65%** (`fireRet=71`). So the infra is sound and
R's close timing is restored (`preburst=160000`).

**But the reclaim still never lands, and the cause is now a hard dichotomy (both observed on-console):**
- **Post-close `nanosleep` (even `{0,0}`) → R migrates off O's core.** 16-load grind: 10 plant-landed,
  **0 reclaim, 0 panic** — O left completely stale-valid (arms pop a different core's bucket; never touch O).
- **No post-close sleep (close→arm, zero yield) → R stays on-core → O IS reclaimed, but by a FOREIGN
  152-allocation → PANIC** (cfi_check_fail), not our arm. O sits deep in the freebucket (~200 arms to
  drain+swap); during that window a concurrent 152-allocator — most likely the main thread's kevent/knote
  machinery (72 straddle adds + 72 re-adds) scheduled onto R's core — wins O before our arm reaches it.

**Next step:** out-race the on-core competitor. Options: (a) drain R's allocbucket pre-close so O is
grabbed at arm ~1 (conflicts with plant timing — the core tension), (b) identify the concurrent 152
competitor (check `struct knote` zone size; the rebuilt .i64 lost its string labels — re-derive) and
keep the fire's allocations off R's core / after the reclaim, or (c) a reclaim primitive that doesn't
depend on per-CPU bucket ordering (cross-CPU depot flush). Probe currently: multi-thread, `CLOSE_ENT=40`
(no post-close sleep, on-core → panics). Clean no-panic fallback = re-add the `ts0` post-close nanosleep.

---
_original (now-refuted) 2026-12-09 writeup follows:_

# F7 (dce knote UAF) is STRUCTURALLY DEAD — the fire is a no-op, not a reclaim problem

2026-12-09 · IDA Hex-Rays on `14.22/kernel.elf.i64` + on-console empirics (galberik WebKit, 14.00).
Authorized Sony HackerOne audit. This closes the dce-knote-dangle avenue that `dce_cap62.js`
(a.k.a. dce_f7fire) has been grinding for many sessions as if it were a *reclaim* problem.

## TL;DR
The dangling knote's `kn_knlist` (kn+0x10 = freed `O+0x30`) is **never dereferenced** after `close`.
No amount of reclaim tuning can fire the gadget, because nothing fires. ~100+ loads across the full
parameter space (fill 0..192, fresh pops 24..**448**, cadence, N_SOCK) landed **0**, with no crash —
exactly what a structural no-op predicts.

## The proof (addresses are unslid 14.22)

### dce filter design: both attach AND detach re-look-up O by pid; they never use the knote's stored knlist
- filterops @ `0x82e406c0`: f_isfd=0, f_attach=`0x80e76370` (thunk `0x804687f0`),
  f_detach=`0x80e76450` (thunk `0x8046d0d0`), f_event=`0x80e764a0`, f_touch=0.
- **f_attach `0x80e76370`**: `pid=curproc->p_pid`; `kn+0x70 = pid`; `O = dce_lookup_by_pid(pid)` (`0x808a1400`);
  if `O==NULL` → ERR; else `knlist_add(O+0x30, kn)` (`0x8051c6d0`), which sets `kn+0x10 = O+0x30`.
- **f_detach `0x80e76450`**: `O = dce_lookup_by_pid(curproc->p_pid)`; **if `O==NULL` → return (no-op)**;
  else `knlist_remove(O+0x30, kn)` (`0x8051c7a0`). It uses a FRESH relookup, not `kn+0x10`.

### close unlinks O from the pid registry BEFORE freeing it
- dce close `0x808a1ec0`: when refcount (`[O+0x28]`) hits 0, it walks `qword_83B44488` via the `+0x70`
  links and unlinks O (`0x808a1fa0..0x808a1fd1`), then `free(O, M_dce, 152)` at `0x808a200f`.
  **No post-free alloc** in close — O genuinely returns to the 152 zone.
- `dce_lookup_by_pid 0x808a1400` walks exactly `qword_83B44488` via `+0x70`, matching `[O+0x80]==pid`.
  So after close, the relookup returns NULL (or another live O for the pid), **never the freed O**.
- The close drop-helper `0x808a0c00` drains the **O+0x68** list (0x840-byte objects), NOT the O+0x30
  knotes. close never touches O+0x30 → every attached knote dangles, but harmlessly.

### the generic knote_drop never derefs the dangling kn_knlist
- `knlist_remove = 0x8051c7a0`. Scanned **all 60 callers**: NONE loads its `knl` argument from `[reg+0x10]`
  (the kn_knlist field) within 10 preceding instructions. The only dce caller is f_detach (relookup-based).
- Therefore `EV_DELETE → knote_drop → kn->kn_fop->f_detach(kn)` [dce relookup, no-op post-close], and the
  generic code does **not** call `knlist_remove(kn->kn_knlist)`. The freed `O+0x30` is never locked/removed.

### consequence
`EV_DELETE` (or kqueue close) after dce close is a **structural no-op** w.r.t. the reclaimed O:
`kl_lock = *(O+0x38)` at `O+0x58` is never invoked on the dangling object. The forged RTHDR body we
reclaim onto O is never read. This is independent of whether the reclaim lands.

The only path that would deref the reclaimed O is a ~5-instruction TOCTOU **race** inside f_attach/f_detach
(relookup-returns-O → knlist lock), and it is serialized by the registry mutex (`qword_83B44428`): the
lookup holds it; close must re-acquire it to unlink+free. Close cannot complete a walk+unlink+free in the
~5-instruction post-unlock window before knlist_add/remove locks the still-valid O. Impractical.

## What this kills / what remains
- **DEAD**: dce knote-dangle via EV_DELETE (the entire `dce_cap62.js`/dce_f7fire premise). Not a settings
  or reclaim problem. Stop grinding reclaim params.
- Reusable infra from the grind (still valid): single-load stage, F12 canary + live KASLR slide, 72-key
  straddle plant (~75-100%), in-load fresh-pop reclaim, 0x40000 stage (192KB heap → hundreds of pops),
  direct kR/W oracles.
- Real jailbreak chain remains **S1 (syncache tcp_inpcb UAF)** — Stage A confirmed on-console; walled on
  cross-cache page-to-VM (game sandbox: anon mmap 416MB too small for vm_lowmem). **Untested lever**:
  whether the WebKit WebProcess's larger memory budget (big ArrayBuffers/mmap) can reach
  vm_lowmem → uma_reclaim → keg_drain(tcp_inpcb) and enable the controlled cross-cache reclaim.
- mdbg (601) reachable; cap-62 bypass via cmd 8 works, but `debug_rwmem` is own-vm_map / GPU-DMEM-window
  only, not general kernel R/W.
