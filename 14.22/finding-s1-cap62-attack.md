# Finding: S1 syncache UAF → cap-62 set → sc573 arbitrary kernel R/W (the jailbreak chain)

2026-12-05. Authorized Sony HackerOne audit. Static (14.22) + on-console (14.00, game pid 80). This ties the
confirmed S1 UAF to a concrete cap-62 flip, which unlocks a deterministic arbitrary kernel R/W. The whole
chain's only probabilistic step is the S1 reclaim (retryable; cap-62 persists once set and is verifiable).

## STAGE A ✅ CONFIRMED ON-CONSOLE (game pid 80, 14.00, 2026-12-05) — s1_stageA.lua
- S1 UAF **fires in the game process**: baseline `recv1=26` (SYN-ACK, listener alive), and after
  `close(L1)` + magazine reclaim + `L2` relisten + duplicate SYN, `recv2=26` (SYN-ACK reflected AFTER
  close ⇒ freed `tcp_inpcb` slot reused by a live pcb ⇒ stale `sc+0x98` dereffed). In-zone/benign.
- **KEY: CPU pinning is required** — `cpuset_setaffinity(3,1,-1,16, mask=core0)` before the sequence.
  Without it (Lua has no implicit pin) free + reclaim land on different per-CPU magazines ⇒ `recv2=-1`.
- Reclaim params (same as WebKit net_s1_mag): drain allocbucket ND=14, free L1+NF=7 fillers past wm 6,
  reclaim NR=20. Note leaked sockets persist across loader runs (port reuse ⇒ bind=-1 on reruns; harmless
  for the oracle, but use unique ports / cleanup for the real fire).

## Why cap-62 is the whole game
`sub_80811680(cred) = (*(cred+0x60) & 0x4000000000000000) != 0` — the master gate. Everything useful
(sc573 internal_workbench R/W, mdbg cmd 0x18/0x1F, privileged ioctls, pointer-leak sysctls) is cap-62 gated.
So: don't hunt a deterministic write — **get ONE write that flips cap-62**, then sc573 gives deterministic R/W.

## DECIDING CHECK (2026-12-05): DMEM pressure lever is DEAD — cross-cache CONCLUSIVELY INFEASIBLE
- The DMEM reserve core (0x805cc730, 0x805cc520, 0x805cc270) makes NO vm_page_alloc / vm_phys / contig call;
  it manages the container's physical budget internally from a boot-partitioned DMEM region (sweep: "binds
  physical from the container's budget", per-container free space, no per-process quota). So DMEM reservation
  does NOT decrement vm_cnt.v_free_count -> never triggers vm_lowmem -> never fires keg_drain(tcp_inpcb).
- Therefore the ONLY two large-pressure levers both fail: anon mmap (416 MB cap, too small) and DMEM (separate
  pool, doesn't touch v_free_count). keg_drain cannot be triggered from the game sandbox.
- **FINAL: S1 cross-cache is infeasible from the game sandbox.** The tcp_inpcb slab page can never be forced to
  VM, so the controlled-content reclaim required for S1's useful write is impossible. With every other write
  path independently dead (bt fd-keyed, dce pre-held, dmem-map own-pool, device UAF none, mdbg cap-62-gated),
  **there is no kernel-write primitive reachable from the game-process sandbox with the currently-known bugs.**
  cap-62 / kernel R/W / jailbreak is blocked pending a NEW bug (a fresh UAF in a general-malloc zone with a
  non-fd-keyed dangle, an OOB write, or a WebKit-side chain) — not an engineering gap in the known surface.

## STAGE B cross-cache PRESSURE result (2026-12-05) — anon pressure INFEASIBLE
- rthdr spray fixed (segleft>0); cross-cache harness s1_xcache.lua works + is SAFE (no panic, closes all fds).
- Memory pressure to force keg_drain: anon mmap budget is only **~416 MB** (mmap -1 after 416×1MB touched).
  416 MB pressure did NOT trigger keg_drain(tcp_inpcb) — far too small for vm_lowmem on a 16 GB system.
  **Conclusion: anon-mmap pressure cannot force the tcp_inpcb slab page to VM.**
- Remaining large-pressure lever = **direct-memory reservation** (games get GBs; ioctl on /dev/dmem0,
  allocate cmd in 0x80188025/0x80288011 range, dispatcher 0x805dac60 — arg struct NOT resolved statically,
  needs reversing). Uncertain whether DMEM reservation lowers the general free-page count enough for
  vm_lowmem (DMEM may be a separate accounting pool). reserve_2mb_page(675) just sets flags (no reservation).
- **Net: cross-cache from the game sandbox is blocked** unless DMEM-reservation pressure works. The S1 write
  path, and thus cap-62, is gated behind this. All other write paths (bt dangle, dce pre-held, dmem map,
  device UAF, mdbg) independently dead. This is the characterized wall.

## STAGE B cross-cache TEST RESULT (2026-12-05, s1_xcache.lua) — SAFE, NEGATIVE
- rthdr spray works once `ip6r0_segleft > 0` (segleft=0 → EINVAL; segleft=NSEG → ok). NSEG=127 → 2040B → 2048 zone.
- Free L1 + 96 tcp_inpcbs + 80× page-granular rthdr (template +0x180=1 / +0x58=0) + respond trigger:
  **NO cross-cache** — no curthread leaked, recv2=-1. The freed tcp_inpcb slab page **stays in the tcp keg**
  (UMA caches empty slabs); without `keg_drain`/`vm_lowmem` it never reaches VM, so another zone can't grab it.
  Trigger was SAFE (template bails: fake+0x58=0; no in-zone pcb either so no real-lock path, but no panic).
- **Blocker is now precisely: page-to-VM.** Options: (a) memory pressure to fire vm_lowmem→uma_reclaim→
  keg_drain(tcp_inpcb) — risky on PS5 per-process budget, may OOM/destabilize; (b) a zone that SHARES the
  tcp keg (none found); (c) a different write primitive entirely. Arounds tried & dead: cleaner device UAF
  (hmd=global knlist), dmem (own-pool only, prior sweep), bt dangle (fd-keyed).

## Boot 2 (2026-12-05) — td_ucred leak candidate + ops notes
- **F12 likely leaks td_ucred directly.** route_output (0x80d0a0b0) does `v87=*(td+0x140)`=td_ucred at
  lines 483 & 506 (passed to cred checks). F12 dump shows a **DMAP pointer repeated at +0x98 AND +0xa0**
  (boot2: `0xffffd451097060a0`; boot1: `0xffffafb634005050`) — the twice-referenced td_ucred. If confirmed,
  **so2 = td_ucred − 0x498 with NO cross-cache leak needed** (skips S1's curthread-leak step entirely).
  Confirm by aiming the write there + sc587 (or try the other DMAP ptrs as fallback candidates).
- **OPS: probes MUST close their fds.** s1_stageA leaked ~40 sockets/run → EMFILE (socket() fails) after a
  few runs. Recovery: blind-close fds 16..4096 in a probe (loader control/listen fds are <16, survive).
  fcntl(F_GETFD) detection returned nothing — use blind close. Every future probe: close all sockets at end.
- **Still the wall:** the WRITE needs cross-cache controlled-content reclaim of the 0x1d8 tcp_inpcb slot
  (free slab page → VM → regrab). Page-to-VM needs pressure/churn; alignment needs page-granular templates
  (max RTHDR ~4KB, or cmd 0xA) so any slot sc+0x98 lands on is a valid fake. Panic-prone to test blind
  (rw_wlock on fake+0x180 must be exactly 1, else hang). This is the remaining research-grade obstacle.

## STAGE B — lessons from the first grind (2026-12-05, pre-reboot)
- **cmd 0xA cap-62 bypass WORKS** (passed the gate, not ENOSYS). Descriptor offsets (corrected):
  `desc+0x00`=handle, `+0x08`=id1(dedup), `+0x0C`=id2(dedup), **`+0x18`=content ptr, `+0x20`=len, `+0x24`=type(4)**.
  (First attempt failed with res=22 because I had +0x10/+0x18/+0x1C.)
- **cmd 9 is a TRAP (S3 livelock).** Sequence B→9→8→0xA works ONCE per boot. On rerun, a prior thread still
  holds td+0x528 bit 0x100 (survives exec, can't clear) → cmd 9 spins forever in a 1ms-nanosleep loop →
  **wedges the loader thread** (had to reboot the console). RULE: call cmd 9 at most once per boot, before any
  cmd 8; do the ENTIRE exploit (setup→reclaim→fire) in ONE script run on ONE thread.
- **PREFER IPV6_RTHDR over cmd 0xA for controlled-content reclaim** (no cmd 9 hazard): `setsockopt(AF_INET6
  sock, IPPROTO_IPV6=41, IPV6_RTHDR=51, buf, L)` → persistent kernel buffer, content = the rt0 header (8B,
  kernel-set) + N×16B in6_addrs (fully attacker-controlled). L=472 (N=29) → 512 UMA zone (= bt softc 416→512).
  Max rthdr (~4KB) → 4096 zone (for S1 cross-cache page reclaim). Content lands at offset 8+ (covers +0x20..).
- **bt dangle is WALLED (re-confirmed).** close(bt_fd) removes the fd from the table BEFORE knote_fdclose runs,
  so a racing EV_ADD's fget fails → no window to attach-after-scan. Double-detach race panics after the write.
  ⇒ **S1 is the path** (its dangle is proven, Stage A). S1's hard part = cross-cache reclaim of the 0x1d8
  tcp_inpcb slot: free a full slab page → VM → regrab with a max IPV6_RTHDR (or cmd 0xA) page laid out as
  repeated 0x1d8 fake templates (so any slot sc+0x98 lands on is a valid fake). Verify via self-verifying
  userland write (so2=W−0x4FE, read W).

## STAGE B — cmd 0xA controlled-content allocator (the reclaim content source)
Ungated via cmd 8 bypass (bit 0x100). Sequence: `mdbg(0xB)` create ctx → `mdbg(9,0,0)` → `mdbg(8,&out40,40)`
(sets td+0x528 bit 0x100) → `mdbg(0xA,&desc60,&res8)`. desc = 60 bytes copied in (0x80ecf937):
- `desc+0x20` dword = **len** (`cmp [var_54],0x10000` ⇒ len ≤ 0x10000).
- `desc+0x24` dword = **type** (whitelist 0xB8 = {3,4,5,7}); types 3/4 = `malloc(len+1,M_ZERO)`+`copyin(ptr,buf,len)`.
- `desc+0x0C` qword = **user content ptr**; plus id fields (dedup vs [r15+0x10/+0x14/+0x2c]) — use unique ids.
- Buffer persists until process exit (held, not freeable) → good "hold" spray. Type 3 does a namei first (use 4).
- Still CROSS-ZONE to tcp_inpcb (general malloc). The cross-cache page reuse (free tcp_inpcb slab page → VM →
  grabbed by a malloc slab) is the unsolved layout problem; exact desc offsets above need on-console confirmation.

## STAGE B groundwork — fake-chain field spec (from 0x80c43e40 → 0x80c464c0 → 0x809c7c90)
Only `fake` is kernel (cross-cache reclaim target); `fake_so`, `inp2`, the condition page are **userland** (SMAP off).
- **fake** (reclaimed tcp_inpcb slot, `sc+0x98`): `+0x58`=&fake_so (inp_socket, must !=0); `+0x180`=unlocked
  rwlock (INP_WLOCK CAS succeeds; value 1 also leaks curthread there). sc flags `sc+0xa0` enc/MAC bits = 0
  (set via L1) so the encrypt branch (a6|a7) is skipped.
- **fake_so** (userland): `+0x18`=&inp2 (so_pcb); `+0x498`=comid key = 0 (no comid-list match → v11=null, benign).
- **inp2** (userland): `+0x58`=so2 (= target − 0x4FE for the 16-bit write; = ucred−0x498 for cap-62);
  `+0x48`=&v13 (userland, v13+24 = vport = a4 → write at so2+0x502, set benign); reads `*(so2+8)` (must be readable).
- **uh_dport (a3, the 16-bit written value) = our U socket's bound UDP port.** Bind U to **0x4000** ⇒
  `word[ucred+0x66]=0x4000` ⇒ cap-62. (For the self-test: bind U to a marker, so2=W−0x4FE, read W after.)
- **Condition** `byte[so2+0x4F0]&1`: for cap-62 target = `byte[ucred+0x58]&1` (authid LSB, unknown→test).
  For the self-test target W (userland) we set `byte[W−0xE]` odd ourselves ⇒ condition always holds.

## STAGE B core (NOT yet built — the hard part)
Cross-cache reclaim of the freed `tcp_inpcb` (0x1d8 own UMA zone) with controlled content: drain+free a full
slab page back to VM, reclaim the physical page with a controlled-content allocation (cmd 0xA kernel malloc /
mmap / other-zone spray) so our bytes land at the freed slot. **Verification without a kernel read** = the
self-verifying userland write (so2 = W−0x4FE, read W). This is the classic hard, probabilistic step; needs
iterative on-console layout tuning. Everything upstream (UAF trigger, fake-field spec, uh_dport control,
cap-62 target + oracle) is now pinned down.

## On-console facts (get_authinfo sc587, game pid 80, 2026-12-05)
- `sc587(pid=0, &buf136)` unprivileged returns: `buf[0]`=authid (only if whitelisted; ours=0 → NOT whitelisted),
  `buf[1] = *(ucred+0x60) & 0x7000000000000000` = **cap bits 60-62**.
- Result: `buf[1] = 0x2000000000000000` → **cap-61 SET, cap-62 NOT set, cap-60 NOT set.**
- **This is our cap-62 verification oracle** (call sc587 before/after the write; bit 62 of buf[1] = 0x4000...).
- Our authid is NOT revealed unprivileged (sc587 whitelist miss; sc607 needs cred+0x6F bit0). Unknown statically.

## The cap-62 write (S1 write cluster sub_809c7c90, a1 = so2 = fully attacker-controlled)
```c
if ( (*(BYTE*)(a1+0x4F0) & 1) != 0 ) {         // CONDITION: byte[so2+0x4F0] odd
    *(DWORD*)(a1+0x4F8) |= 1 << v11;           // 32-bit OR (cap bits 0-31; v11 from uh_dport)
    if ((WORD)a3 != 0) *(WORD*)(a1+0x4FE) = a3; // 16-bit write = uh_dport  (a3)
    if ((WORD)a4 != 0) *(WORD*)(a1+0x502) = a4; // 16-bit write = vport     (a4)
    *(QWORD*)(a1+0x530) += a5;                   // 64-bit add = len
    ...
}
```
**Aim `so2 = td_ucred - 0x498`:**
- `a1+0x4FE = ucred+0x66` → `word = uh_dport`. Set **uh_dport = 0x4000** → byte `ucred+0x67 = 0x40` = **cap-62**.
- `a1+0x4F0 = ucred+0x58` = **authid** → CONDITION = authid bit 0. Fires iff authid is **odd** (UNKNOWN; safe to test:
  condition-fail skips the whole block → clean no-op, no panic).
- `a1+0x4F8 = ucred+0x60` (low dword): the 32-bit OR can set cap bits 0-31 but NOT bit 62.
- `a1+0x530 = ucred+0x98`, `a1+0x502 = ucred+0x6A`, `a1+0x4FC = ucred+0x5C` also get touched — check these don't
  corrupt a ref/pointer we need before sc587 verify (they're past the cap field; likely fine for a one-shot).
- `td_ucred` = `*(td+0x140)`; `td` leaked by S1's own curthread CAS (rw_wlock on fake lock word == 1 stores curthread).

## S1 reclaim / fake-object chain (SMAP off → chain is userland except the one reclaimed tcp_inpcb)
`sc+0x98` (dangling listen inp) → reclaim `fake` (tcp_inpcb 0x1d8 zone) with controlled content:
- `fake+0x58` = &fake_so (userland), `fake+0x180` = unlocked rwlock (INP_WLOCK succeeds; ==1 leaks curthread).
- `fake_so+0x18` = inp2 (userland); `inp2+0x58` = so2 = `td_ucred-0x498`; `inp2+0x30`→`+0x18` = a4 (vport, set 0 to skip).
- 0x80c464c0 reads inp2+0x30/0x58/0x6c/0x75/0x100 — give valid-enough fields to reach the 0x809c7c90 call.

## Chain
1. sc587 → confirm cap-62==0 (done: 0x2000... = cap-61 only).
2. S1 fire #1 (fake lock=1) → leak curthread → td_ucred = *(td+0x140).
3. S1 fire #2: so2 = td_ucred-0x498, uh_dport=0x4000 → word[ucred+0x66]=0x4000 → cap-62 (iff authid odd).
4. sc587 → verify cap-62 now set (buf[1] & 0x4000...).  Retry step 2-3 reclaim until it lands (persists once set).
5. cap-62 set → sc573 internal_workbench: store kernel ptr in td+0x580, bit 0x400 → reads 8 qwords from any addr
   → deterministic arbitrary kernel READ; find the matching write path → full R/W → patch for jailbreak.

## Open
- authid bit 0 (game pid 80): unknown; EMPIRICAL via step 3-4 (safe). If even → pivot so2 target.
- S1 reclaim reliability in the game process (real threads + syncache_timer race + cross-cache page reclaim).
- Probe: get_auth.lua (oracle, done). Next: bt-style S1 fire probe for the game process.
