# P3 concurrency audit (auth sm sx hook under many SELF/PRX loads)

Scope: `src/uelf/fself.c` P3 section and `src/uelf/shared_area.h`, read against the 14.22 `sx_xlock`
(0x80e78f30) and `sx_xunlock` (0x80e798b0) bytes (rizin) and the 14.00 .data dump. Build:
`elfldr-bootstrap/kstuff_1400_p3conc.elf` (P2+P3 config, sha256 fb37998d...b105). Patch:
`dist/swarm/P3Concurrency.patch` (against the fself8 working tree). P2-only build also compiles.

## 0. What the logs already say

Last P3 lock lines before the Blue Prince hangs (deduped captures):

| capture | acquired | sleeps | wakes | restarts | handoffs | spins | handovers | heals | last_fail |
|---|---|---|---|---|---|---|---|---|---|
| fself5launch | 4142 | 4 | 4 | 3 | 6 | 0 | 0 | 0 | 0x0 |
| fself6b_launch | 8660 | 100 | 100 | 28 | 110 | 0 | 0 | 0 | 0x0 |
| fself7_launch | 4436 | 38 | 38 | 9 | 46 | 0 | 0 | 0 | 0x0 |

`word=0xdeb0c0ffee000000 shadow=0x1` in every one. sleeps == wakes means every parked contender took
the shadow exactly once by then (no stranded sleeper); handoffs > wakes is expected (one sleeper can be
woken several times by a herd before it takes the shadow). No handover/heal/spin ever happened, so every
"native owner" corner below was never entered in the logged part of a run. The relay stops while a game
is foreground, so the gameplay part is unobserved.

Also checked against the 14.00 dump: authmgr's SELF contexts are a 4-slot table at kdata+0x20a4d10
(stride 0x60; +0x08 header size 0xb60 for system modules, +0x1c SAMU id, +0x30 slot index, +0x38 header
VA = 0xffffff8007ab0000 + slot*0x1000, fixed per slot), refcounts at kdata+0x20a4d00 (u32 x4), mutex
kdata+0x20a4cf0 (14.22 0x8049a709: `cmp r12d,3; jnbe` error). SAMU ids in the traces are 0..3. So the
ctx pointer P3 stores is a recycled slot, header VA and size repeat across modules, and ids are reused
constantly. P3's 64-entry id table cannot fill (at most 4 live ids) and leaks are visible as `live`.

## 1. Defects fixed

### D1 (critical): woken contender that held Giant is misrouted; shadow stays WOKEN forever

Bytes (14.22 sx_xlock success tail):
```
0x80e79422 test r14d,r14d ; jle 0x80e79443        ; r14d = Giant drops
0x80e79427 lea  rbx,[Giant]                         ; rbx is no longer the sx
0x80e79430 mov rdi,rbx ; ... call mtx_lock ; dec r14d ; jnz
0x80e79461 mov rax,[rbp-0x50]                       ; = WOKEN for a parked contender
0x80e79465 inc word [rax+0x112]                     ; #GP here
```
and the sleep path drops Giant before sleeping (0x80e792d0..0x80e7931f, `inc r14d` per recursion).

Interleaving:
1. H holds the real lock (HELD) for any authmgr call.
2. T holds Giant (e.g. a non-MPSAFE sysctl/ioctl handler whose copyout faults on an unpaged page of the
   FSELF eboot, so the SELF pager runs decryptSelfBlock under Giant [INFERENCE: which callers hold
   Giant]), faults at the r13 owner read, sees HELD, is parked (rbx = shadow).
3. T reaches the shadow's sleep path, drops Giant (r14d = 1), sleeps with shadow = fake|4.
4. H releases: shadow -> H|4, H's own `call sx_xunlock` stores 1 and broadcasts.
5. T takes the shadow (word = WOKEN), re-takes Giant (rbx = &Giant), faults at 0x80e79465 with
   rax = WOKEN.
6. Old `try_handle_fself_p3_gp`: `rbx == shadow_va` is false, so it falls into the real-lock path; the
   register scan finds rax = WOKEN, `in_sx_xlock` is false, the value is not HELD, so `regs[RAX] = td`
   and, if the real word is FREE, CAS FREE -> 1 (a handover).
7. T returns from sx_xlock believing it owns auth sm sx: it runs the decrypt natively (SAMU with a
   mini-syscore context: failed page-in), and its stock `sx_xunlock(real)` takes the non-owner hard path
   (0x80e79951: unconditional store of 1 + broadcast), so if another UELF holder had the lock meanwhile
   mutual exclusion is gone (two SAMU mailbox users, shared `hdr_backup`).
8. The shadow word stays WOKEN for good: every later contender reads owner WOKEN -> redirected to the
   fake owner -> sleeps; `fself_p3_release_locks` only wakes when the shadow reads `fake`, so no release
   ever wakes them. Every authmgr caller that contends from then on (game page-ins, ShellCore launches,
   dynlib loads) sleeps forever.

Fix: the td_locks++ fault is recognised by `rax == WOKEN` and the planted `[rbp-0x50] == WOKEN`
(checked read), whatever rbx is; `fself_p3_handle_woken` additionally requires the guard frame and,
when rbx is not the shadow, a known site return, before it touches the shadow. Counted in the new
`woken_giant` (also included in `wakes`). Owner-read redirects (r13/rcx with rbx = shadow) keep
priority, so nothing else changes for the existing paths.

### D2: stale lock tags left in dead caller-saved registers after an unwind

At the woken fault rax = WOKEN exactly, and at the rcx-path owner read (0x80e79258) rax = FREE/HELD
exactly. `fself_p3_unwind` restored callee-saved registers only, so the thread continued at lock_ret (and
into the pass-through mailbox) with a tag in rax. Any later kernel trap routed through
`handle_kernel_trap_fast` before rax is overwritten runs `try_handle_fself_p3_gp` first, whose register
scan would take that stale tag as a lock fault: `regs[RAX] = td` (clobbers a live register for the
faulting code) and, for a stale FREE with the word FREE, a handover of the real lock. Fix: the unwind
zeroes rax and rcx (dead after a void `call sx_xlock`).

### D3: per-CPU header/context caches can serve another module's auth info to IsLoadable2

`s_context_cache`/`s_header_cache` are UELF statics (one per CPU image) keyed by ctx pointer + first 64
context bytes and by header VA + size. With the 4 recycled slots above, two FSELF modules of the same
header size that land in the same slot with the same reissued SAMU id read back byte-identical.
Interleaving: CPU2 emulates IsLoadable2 for prx A (slot 1, id 1, size S) and caches A's parse; A is
finalized; prx B (same S) is verified into slot 1 and gets id 1 again; B's IsLoadable2 runs on CPU2 ->
cache hit -> A's e_type/authinfo are written for B (wrong PAID/caps; exec vs dynlib table if sizes
collide across kinds). Load failure or wrong privileges, not a hang. `verify_header` already invalidated
the header cache, but only on its own CPU. Fix: `fself_p3_emulate_loadable` invalidates both caches
(one header parse per IsLoadable2) and counts `ctx_alias` when the slot's +0x1c id no longer equals the
request id.

### D4: return-trap give-up released without a handoff

`fself_p3_handle_return` released through `fself_p3_release_if_holder` (td = 0) when the frame's td did
not match current, which leaves flagged shadow sleepers parked with no holder (`release_locks(0)` cannot
wake). It now releases whenever `holder == current`, through the site's own unlock call, so sleepers are
handed off (`FAIL_RETURN` still set when the frame td differs). No reachable normal path changes.

## 2. Watchdog DIAG (new)

* Acquisition records `holder_tsc` (rdtsc|1) and `holder_site`; release clears them and keeps
  `max_hold_ticks`/`max_hold_site`.
* `fself_p3_rearm` (every UELF entry) runs `fself_p3_watchdog`:
  * real word HELD and `now - holder_tsc > KSTUFF_FSELF_P3_STUCK_MS` (1000 ms): `stuck_holds++` once per
    hold, `stuck_td`/`stuck_site` recorded, `stuck_age_ms` kept growing, trace event `stuck`.
  * shadow has the waiter bit while the real word is not HELD for > 1000 ms: `strands++` once, last
    shadow/real words recorded, trace event `strand`.
* TSC rate: kstuff sets `cal_req = 1` and calls getppid twice 50 ms apart; the first UELF entry that sees
  the request stamps `cal_tsc`. Rate 0 (failed stamp) leaves the watchdog off; nothing else depends on it.
  No userland rdtsc is used.

Expected lines:

```
kstuff-ng: DIAG FSELF P3 watchdog tsc_per_ms=<~1.6e6..3.5e6> stuck_ms=1000 watch_va=0x<kva> (armed)
kstuff-ng: DIAG P3 watch stuck=0 td=0x0 site=0 age_ms=0 strands=0 strand_shadow=0x0 strand_word=0x0 max_hold_ms=<small> max_site=<n> woken_giant=0 holder=0x...
```
(watch line is printed whenever stuck/strands/woken_giant/max_hold_ms or the stuck age in seconds changes,
to klog and /data/kstuff_p3.log through the existing relay queues).

Failure signatures:
* stuck holder: `DIAG P3 ev N t=.. <site> stuck id=<td low 32> n=0 v=0x<age ms>` and
  `DIAG P3 watch stuck=1 td=0xffff... site=<k> age_ms=<growing>`; site 3 = verify (swapped header in
  SAMU), 4..6 = load/decrypt pass-through, 7..11 = x400..x700. Read the thread's `td_wchan`/`td_wmesg`
  (td+0xf8/+0x100) to see where it sleeps.
* stranded sleepers: `DIAG P3 ev N t=.. ? strand id=0 n=0 v=0x<age ms>` and
  `strand_shadow=0x<fake|4 or WOKEN|4> strand_word=0x<1 / native td / FREE>`.
* D1 having been hit: `woken_giant=N` > 0 (the old build would have stranded the shadow there).
* `max_hold_ms` shows the longest SAMU hold, which bounds how long a contender herd can be parked.

Visibility caveat: the relay is not scheduled while a game is foreground, so these lines appear once the
game is suspended/closed, and not at all after a hard hang. `watch_va` is printed so an external reader
with kernel read (e.g. a klogtail variant using `kernel_copyout`) can poll the block
(`holder_tsc..woken_giant`, layout in `struct kstuff_fself_p3`) during gameplay.

## 3. Verified OK (no change)

* Shadow lost-wakeup ordering: sleepers set bit 2 under the shadow's sleepq chain lock and sleepq_add
  before releasing it; the waker's native `sx_xunlock` takes the same chain lock before its store of 1 and
  broadcast (0x80e79951..0x80e799a8), and UELF's transitions are CASes on the word, so a bit is either seen
  by the release or the sleeper's CAS fails and it re-reads 1. Every transition that leaves `fake|4`
  without a holder is followed by the woken thread's own retry (acquire or re-park).
* `sx_xunlock` on the shadow stores 1 (no shared waiters on the shadow), so shadow = 5 never happens; the
  5-path take uses `[rbp-0x90]` = real td|4, which `handle_woken` already accepts (`s == td`).
* td_locks: acquisition skips both ++ and --; handoff does +1 (read before the CAS) then the native unlock
  does -1; woken faults happen before ++. Balanced.
* Adaptive budget `[rbp-0x48] < 10` is per sx_xlock call; parking happens at the first fault of a fresh
  frame, restarts re-enter with a fresh frame, the shadow protocol needs no owner-read faults.
* Barrier: `push rbp; mov rbp,rsp; push rbx; push rax` confirmed, so the rbp-based return is exact.
* Context ids: verifyHeader return drops any stale entry for the returned id; SmFinalize drops it; both
  run under the lock. With 4 SAMU ids the 64-slot table cannot fill.
* Trace ring: lossy by design (relay reports `trace lost`), never blocks.

## 4. Residual risks (not fixed)

* R1 native-owner periods (handover, heal, a stock non-owner unlock) with `fake|4` sleepers: they wait for
  the next UELF acquisition; now reported as `strand`.
* R2 a real-lock frame that exhausts its 10 owner reads (only via handover/spin paths) sleeps directly on
  the real lock with FREE|4 / HELD|4; release heals to 5, the next caller takes the lock natively (an FSELF
  request then reaches SAMU) and the sleeper can starve while rearm re-poisons. Visible as `heals`.
* R3 `handle_woken` with rbx = shadow and an unknown site re-faults forever (unreachable: parking needs a
  known site in the same frame). R4 an unreadable return frame re-runs the faulting iretq forever.
* R5 a pass-through SAMU call that never returns holds the lock forever, as stock would; now `stuck`.
* Panic risk of this patch: calibration adds two getppid() calls and a 50 ms sleep at init plus one
  copyin; the watchdog touches only shared-area memory; the WOKEN check is a checked read; zeroing rax/rcx
  at the unwind follows the SysV ABI for a void call.

## 5. Ranked hypotheses for the Blue Prince hard hang (P3 view)

1. Not the lock protocol in the logged regime: sleeps == wakes, no handover/heal/spin, last_fail 0. A
   permanently HELD or stranded authmgr lock only puts threads to sleep; the network stack keeps answering
   ping. "No ping" points at a CPU/HV-level stop (NPT/XOM write in an emulated copy, interrupt-off
   livelock, SAMU wedge) rather than a lost wakeup [INFERENCE].
2. D1 during gameplay (page-in under Giant): would strand every later authmgr contender and let a second
   SAMU mailbox user run concurrently with the holder; concurrent use of the shared SAMU message buffer
   could plausibly wedge SAMU [INFERENCE]. The fix removes it; `woken_giant` shows whether it happens.
3. A stuck pass-through (SAMU never answers a swapped verifyHeader / x4xx-x7xx call): the watchdog names
   the site and age.

## 6. Combo3 integration (KlogKernel + PrxPath NOXO + this patch)

Tree `/tmp/kswarm/Combo3` (900b376 + working changes), `dist/swarm/Combo3.patch` = `git diff 1b4e0d9`
(applies clean to a 1b4e0d9 checkout), build `elfldr-bootstrap/kstuff_1400_combo3.elf`
(P2+P3+NOXO, KLOGK=1 by default, sha256 ded32b21...d9f7). P2-only build compiles.

* Conflicts: `fself.c` trace block (this patch moved the outcome enum + `fself_p3_trace` above the
  watchdog; Combo had added `FSELF_P3_EV_XO` and a KLOGK call there) -> one block, order native, emulated,
  denied, swapped, return, xo, stuck, strand; `shared_area.h` (both field sets kept); `src/main.c`
  (ported by hand: relay `outcomes[]` gets stuck/strand after xo, watch line added).
* Bug in Combo fixed on the way: `s_p3_outcome_names[]` had 5 entries while NOXO traces outcome 5 (xo),
  so every `P3 verify xo` kstuff-k line read a pointer past the array as `%s` (UELF fault risk). Names now
  cover all 8 outcomes (static assert), and site names go through a bounds check (watchdog strand uses
  site 0xff, printed `-`).
* Watchdog over klogk (URGENT bucket): the stuck/strand trace events print as
  `P3 <site> stuck id=<td lo32> n=0 v=0x<ms>` / `P3 - strand id=0 n=0 v=0x<ms>`, plus
  `P3 watchdog stuck td=<td> site=<name> age_ms=<ms> word=<real> shadow=<shadow> holds=<n>` and
  `P3 watchdog strand age_ms=<ms> shadow=<s> word=<w> holder=<td> strands=<n>` at ages 1, 2, 4, 8 ... s
  (one line per doubling across all CPUs, `stuck_logged_s`/`strand_logged_s`). `woken_giant` logs as
  `P3 giant n=<n>` every time.
* NOXO interaction: `fself_p3_deny_xo` writes the IsPS5Title PAID list (auth sm sx + 0x48) relying on UELF
  holding the lock. The watchdog only reads the lock word/shadow; handoffs happen after the pass-through
  returns, so neither touches that window (the write only lengthens the hold by microseconds, visible in
  max_hold_ms). D1 and D2 each removed a path that ran an authmgr call natively while a UELF holder held
  the lock, i.e. a site 11 (cmd 0x700, list refresh) or verifyHeader could have run concurrently with the
  list write; remaining exclusivity breaks are only the unreachable non-owner stock unlock (barrier frame
  failure).
