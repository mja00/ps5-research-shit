# WebKit WebProcess physical-memory ceiling ~1.15 GB + mlock works — the 416 MB cross-cache wall is GAME-specific, not WebKit

2026-12-09 · on-console (galberik WebKit, 14.00) via `poc/net_memceil.js`. Reopens the S1 cross-cache path
that `finding-s1-cap62-attack.md` declared "infeasible from the game sandbox."

## Measurement
Probe: open `/dev/zero`, then per chunk `mmap(anon, CHUNK)` + `read(/dev/zero, buf, CHUNK)` (the read
writes CHUNK zero bytes → **faults every page = real physical consumption**, not just address space).
- 64 MB × 8 = **512 MB faulted cleanly** (every read returned full 64 MB).
- 128 MB × N: **9 chunks (1152 MB) succeeded, chunk 9 mmap→ -1 (ENOMEM, graceful)**. Ceiling ≈ **1.15 GB**.
- `mlock(chunk0) = 0` → **page wiring is ungated** (a stronger pressure lever: wired pages leave the
  pageable pool and directly reduce `v_free_count`).
- mmap VAs march through the `0x2_xxxxxxxx` flexible-memory region (e.g. 0x2009cc000 +0x8000000/chunk).

## Why this matters
The game-sandbox S1 cross-cache was walled because anon mmap capped at **416 MB** — too small to trip
`vm_lowmem → uma_reclaim → keg_drain(inpcb)` on a 16 GB console, so a freed inpcb slab page never
returns to VM for a controlled-content zone to regrab. The WebKit WebProcess budget is **~2.7× larger
(1.15 GB) and the pages genuinely fault** (and mlock can wire them). This is the one untested "right
setting" on the confirmed-firing S1 chain.

## Open question (next experiment)
Is 1.15 GB (ideally wired) enough to cross the system `vm_lowmem` threshold and drain a udpp2p_inpcb
slab page to VM? Decisive test: the S1 in-zone oracle (recv2 = SYN-ACK when the freed listener slot is
reused by a live inpcb) should **flip to silent under sufficient pressure** (the freed slab page drains
to VM → same-zone reclaim can't get the slot back). recv2 FIRED→silent under pressure == keg_drain
reached == cross-cache feasible.

## Kernel facts re-verified this session (trusting no probe)
- inpcb zone size = **0x1d8 = 472** (`in_pcbinfo_init 0x80583260`, `uma_zcreate(..., 0x1d8, ...)`).
  Separate dedicated kegs: `tcp_inpcb`, `udp_inpcb`, `udpp2p_inpcb` (all 472 B).
- S1 listener is `socket(AF_INET, 10, 0)` = **P2P type → `udpp2p_inpcb` keg** (finding mislabels it
  `tcp_inpcb`; size is right, keg identity corrected). The probe reclaims with the same socket type →
  correct keg.
- `syncache_respond = sub_8054B310` reads `sc+0x98` (the dangling listener inpcb) and feeds it to the
  output path (a5), plus `sc+0x58` (a lock). Bug shape confirmed real.

## Probe
`poc/net_memceil.js` — knobs `CHUNK`/`N`. Beacons `MEMCEIL`. Non-destructive (fresh WebProcess/load).

## ✅ keg_drain CONFIRMED FIRING under WebProcess pressure (2026-12-10, net_s1_xcache.js)
The cross-cache page-to-VM step — "conclusively infeasible from the game sandbox" per
finding-s1-cap62-attack.md — **fires in the WebKit WebProcess.** Full-slab groom (ND=10 drain, NG=40 groom
incl L1, free whole batch so L1's udpp2p_inpcb slab page is fully free), then toggle NP (0 vs 9×128MB
mmap+mlock=1.15GB wired), then same-zone reclaim (NR=40) + L2 relisten; S1 oracle recv2 = did a same-zone
reclaim regrab L1's freed slot?
- **NP=0 baseline: recv2 FIRED ~67% (6/9)** — page stays in the udpp2p keg, reclaim gets L1's live slot.
- **NP=9 pressure: recv2 FIRED ~17% (1/6), i.e. ~83% SILENT**, with `mlock_ok=9/9` (full 1.15GB wired) and
  `recv1=26`+`l2bind=0`+`close=0` EVERY run (subsystem healthy; reclaim allocation works ⇒ NOT a
  reclaim-failure false positive). The identical 2s sleep in both paths rules out syncache-expiry.
=> The 1.15GB+mlock pressure drives `vm_lowmem → uma_reclaim → keg_drain(udpp2p_inpcb)`, draining L1's slab
   page to VM. Probabilistic (not 100%; one NP=9 run fired) — fine for a retryable exploit.
**The cross-cache wall is substantially lifted in the WebProcess.** Next: controlled-content reclaim — swap
the NR same-zone sockets for a max IPV6_RTHDR spray (page-granular fake udpp2p_inpcb templates) so OUR bytes
land in L1's drained sc+0x98 slot ⇒ leak curthread (fake+0x180 CAS) ⇒ write cap-62 via
`netsock_account_tx_bytes` (0x809c7c90). RE the fake-field chain with the named DB (kernel_named.i64).
