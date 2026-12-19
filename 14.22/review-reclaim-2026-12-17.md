# RED-TEAM review — Deliverable 1 (Deterministic Reclaim) of finding-reliable-jailbreak-plan.md

Reviewer: ReviewReclaim. Target: `14.22/kernel.elf` (unslid base `0xffffffff80210000`, FreeBSD 11.0,
`.text` delta 0 vs 14.00). All kernel VAs below are UNSLID and were read/disassembled directly from the
ELF with rizin (`-N`, no modification). Harness: `galberik-userland/document/en/ps5/src/poc/dce_cap62.js`
and `native/*.js`.

## BOTTOM LINE

| Claim | Verdict |
|---|---|
| Q1a  ≥160 select-park workers drain `kstack_cache` → 0 | **PASS** (mechanism correct; plan's *description* and self-check lever are wrong) |
| Q1b  cache pop is synchronous in parent `thr_new` | **PASS** |
| Q1c  `kstack_pages==1`, watermark `==128`, counter/head addresses | **PASS** (data verified) |
| Q1d  refill between drain and victim alloc is prevented | **PASS** (for a *better* reason than the plan gives) |
| Q2   pool-0 free→grab returns the SAME frame F (P≈1) | **FAIL** — buddy lane is **FIFO**, not LIFO; reservation path is also not frame-exact |
| Q3a  ≥160 `thr_new` + GPU setup + fire in ONE static batch | **FAIL / UNVERIFIED** — this is the exact BATCH1 config the harness reports **HANGS** |
| Q3b  `thr_new` consumes no fd | **PASS** |
| Q3c  select-park `thr_param (0x68)` matches harness | **PASS** |
| Q3d  nanosleep settle after drain, in static batch | **PASS** |

The headline: **the deterministic-reclaim premise (P≈1) is not supported by the kernel.** The pool-0 free
path the victim page actually takes is a **TAILQ_INSERT_TAIL + alloc-from-HEAD = FIFO** buddy lane, which
returns F only if the order-0 free list was empty before the free. That is why the working harness does
**spray-16-and-scan with 192 reclaim objects and an acknowledged `ReclaimRace`** (dce_cap62.js:20,22) — not a
single deterministic frame. Everything in §1.1 (the kstack cache) checks out; the break is in §1.2/§1.4.

---

## Q1 — kstack_cache drain, synchrony, refill

### §1.1 facts — VERIFIED exactly (PASS)

`vm_thread_new` **0x80743450** (default page count → cache FIRST):
```
0x8074348d  cmp   ebx, eax                 ; v2 == kstack_pages ?
0x8074348f  jnz   0x80743501              ; no  -> FRESH path
0x80743491  lea   rdi, [0x837c9dc0]        ; &kstack_cache_mtx
0x8074349e  call  0x806cf8d0               ; mtx_lock   (SYNCHRONOUS, in-syscall)
0x807434a3  mov   r14, [0x837c9dc8]        ; v4 = kstack_cache_head
0x807434ad  jz    0x807434ef               ; head==0 -> unlock+FRESH
0x807434af  mov   rax, [r14+0x08]          ; node->next  (next at +8)   ✓
0x807434c0  mov   [0x837c9dc8], rax        ; head = node->next   (POP)  ✓
0x807434c7  call  0x806cfe70               ; mtx_unlock
0x807434cf  mov   [r15+0x468], rax         ; td->kstack_obj  (td+1128)  ✓
0x807434d6  mov   [r15+0x470], r14         ; td->kstack_addr (td+1136)  ✓
0x807434e3  mov   [r15+0x478], eax         ; td->kstack_pages(td+1144)  ✓
0x807434ea  jmp   0x807435ff               ; return 1 — freed frame NEVER touched ✓
```
FRESH path grab loop (`pages==1` ⇒ one grab):
```
0x807435b0: mov rsi, r14(pindex); mov edx, 0x220; call 0x80db7990   ; vm_page_grab(obj,0,0x220) ✓
```
Data (read from ELF): `kstack_pages [0x81d13f98] = 0x00000001` ✓, watermark `[0x81d11d40] = 0x00000080` ✓,
`kstack_cache_head [0x837c9dc8] = 0` and live-counter `[0x837c9dd0] = 0` (static-image values). **All §1.1
addresses, offsets and constants are correct.**

### §1.1 counter semantics — CORRECTION (the plan mislabels it)

The counter `0x837C9DD0` is **NOT** cache occupancy; it is **total allocated (live + cached) kstacks** (the
FreeBSD `kstacks` global). Proven by its only two writers:
```
0x8074354d  lock add dword [0x837c9dd0], 1      ; vm_thread_new FRESH path only (per fresh vm_page_grab)
0x807436f1  lock add dword [0x837c9dd0], -1     ; vm_thread_kstack_dispose only (physical free)
```
Cache **push** and cache **pop** do NOT touch it (verified: push branch 0x807436a8–0x807436d0 and pop at
0x807434af–0x807434c0 have no counter write). `vm_thread_kstack_cache_free` **0x80743650** gate:
```
0x8074367c  cmp edx, [0x81d13f98] ; jnz 0x807436e0   ; pages != kstack_pages -> DISPOSE
0x80743688  mov eax,[0x837c9dd0]
0x8074368e  cmp eax,[0x81d11d40]  ; jnle 0x807436e0  ; (kstacks > 128)       -> DISPOSE
            else: LIFO push, counter unchanged
```
**Consequence (important and in the plan's favour):** the push branch is reachable only while *total*
kstacks ≤ 128. On a live PS5 the total thread count is far above 128, so in steady state **the cache is
already empty and every thread exit DISPOSES to pool-0** — the fresh `vm_page_grab` path is taken anyway.

- **Q1a drain (PASS, re-described):** spawning ≥160 fresh-path workers (a) drains whatever ≤128 entries
  happen to be cached, and (b) pushes `kstacks` well above 128. Both outcomes force the victim onto the
  fresh path. The *effect* the plan wants is real.
- **Q1d refill (PASS, better reason):** the plan says refill can't happen because "parked threads never
  push back." That is true but **insufficient** — the risk is that *other* (background/kernel) threads
  exit and push. The real guarantee is the `kstacks > 128` invariant: once the 160 over-spawn lifts the
  counter above 128, **every** concurrent background exit hits `jnle → DISPOSE` and cannot push. Refill is
  therefore structurally impossible during the race, independent of the parked workers. ≥160 is sufficient
  in every regime.
- **Self-check lever is WRONG (fix the plan):** §1.4 step 2 says "`dword_837C9DD0` jumped by the number of
  workers = cache drained." It jumps by the number of workers that took the **fresh** path (= 160 − entries
  drained), and a counter jump alone does not prove the cache is empty. Only `head == 0` proves emptiness.
  Worse, this lever is **not actionable**: the arsenal states the fire is one static pass-2 batch with **no
  runtime branching**, so you cannot read the counter and conditionally abort the fire. And the GPU-DMA read
  only reaches frame **F** (via the one stale PTE), **not** arbitrary KVA like `0x837C9DD0/0x837C9DC8`;
  reading those for a self-check is **UNVERIFIED** absent a separate arbitrary-physical-read primitive.

### §1.1 synchrony (Q1b, PASS)
`thr_new → thread_alloc → vm_thread_new` runs in the **parent** syscall. The kstack alloc + counter bump
complete before `thr_new` returns; the child need not be scheduled. After 160 `thr_new` return, the cache is
drained and `kstacks > 128`. The child only needs to run later to *park* in `select()` (see Q3d).

**Caveat (shared stack):** the harness gives all `DRAIN_N` workers ONE `thr_param` and ONE 0x400 stack
(`dtp`/`dpark`, dce_cap62.js:474–491). Creation (copyin of the 0x68 param) is fine, but concurrent execution
of the shared ret-sled would corrupt it. This is only safe because step 1 pins to one core (serial
execution → each blocks in `select()` before the next runs). If a worker ever faults/exits it DISPOSES
(counter−−); you need base-thread-count ≤128 AND >160 deaths before refill is possible, i.e. not on PS5.
Keep the cpuset pin mandatory and consider per-worker stacks for robustness.

---

## Q2 — pool-0 free→grab returns the SAME frame F (make-or-break) — **FAIL**

### The free path routing is PROVEN (and the plan's call chain is right here)
`vm_page_free_toq` **0x80db3860**, after taking the free-queue mutex `0x83fc1718`:
```
0x80db39cd  call 0x8075e640          ; vm_reserv_page_free_check(m)
0x80db39d2  test eax, eax
0x80db39d4  jz   0x80db39e6          ; return 0 (NOT in a reservation) -> BUDDY
            ... (nonzero -> page returned to its reservation, buddy skipped)
0x80db39e6  mov  rdi, rbx
0x80db39eb  call 0x8081dc90          ; buddy insert (pmap_page_link_into_bucket)
```
So reservation-vs-buddy is decided by `vm_reserv_page_free_check`'s return, i.e. by whether F's physical
page is covered by a live reservation.

### Which path does the victim page take? — BUDDY (per the harness's own empirics)
The harness header (dce_cap62.js:1–11, "R4") states the freed GPU-mapped shm pages "**return to the
container-0 buddy free list (object is sub-2MB, so no reservation forms)**." Reservation use on the ALLOC
side requires the object flag `[obj+0xa0] & 0x1001 == 0x1000` (vm_page_alloc_container_pindex,
0x80db4c2f–0x80db4c50 calling `vm_reserv_alloc_page 0x8075df80`); the harness measured that the shm object
does not qualify. **So §1.2's "reservation … the usual case for shm/anon pages" is contradicted by the
project's own measured behaviour.**

### The buddy lane is FIFO, not LIFO — this is the kill
Buddy **insert** `0x8081dc90` is **TAILQ_INSERT_TAIL** (matches the plan's own note), at 0x8081ddc7–0x8081ddfd:
```
m+0x00 = 0                        ; tqe_next = NULL
m+0x08 = [fl+0x08]  (tqh_last)    ; tqe_prev = head->tqh_last
*(old tqh_last) = m               ; *head->tqh_last = m
[fl+0x08] = m                     ; head->tqh_last = &m->tqe_next (== m)
inc dword [fl+0x10]               ; lcnt++
```
Buddy **alloc** `0x8081de10` (reached from vm_page_alloc_container_pindex 0x80db4c6b) removes from the
**HEAD**:
```
0x8081df8b  mov  rsi, [rdi + r10*8]    ; r10 = order*3  ->  fl[order].pl.tqh_first  (HEAD)
0x8081df92  jnz  0x8081e07a           ; take it, then TAILQ_REMOVE via 0x8081e310
```
**INSERT_TAIL + remove-HEAD ⇒ FIFO.** A zero-gap `ftruncate`(free F)→`thr_new`(grab) therefore returns F
**only if the order-0 free list was empty immediately before the free**; otherwise the next grab returns the
*oldest* free frame (the current head), a DIFFERENT frame. On a live system the order-0 list is non-empty,
so **P(victim kstack == F) is low, not ≈1.** The serialization under `0x83fc1718` (which §1.2 correctly
proves) guarantees *ordering*, not *frame identity* — the plan conflates the two.

Note both documents are wrong about the direction: the plan assumes reservation determinism; the harness
comment (dce_cap62.js:20) calls them "order-0 **LIFO-head** targets." The kernel says **FIFO**.

### Even the reservation sub-case is not frame-exact
If a reservation did back F, re-alloc from a partially-populated reservation returns the **lowest free
popmap index** (bit-scan), which is F only when F is that lowest index — not guaranteed. So neither sub-case
yields the frame-exact P≈1 the plan claims.

### What the kernel DOES support (the honest primitive)
- "No per-CPU page magazine / serialized under one mutex": **PASS** — vm_page_alloc_container_pindex takes
  `0x83fc1718` (0x80db4abd) and has no pcpu pgcache pop; the gated batched-free helper `0x80db8430` is OFF
  in the image (gate `[0x83b43d5c]=0`, alloc gate `[0x83fa5620]=0`). *Runtime-settable; re-check on console.*
- But serialized FIFO ⇒ reclaim is a **spray-and-scan race**, exactly what the working harness does:
  free 16 candidate pages (`SZ/DMALEN=0x40000`), spray `RECLAIM=192` reclaim objects, scan all 16, "pool
  wins ≥1 over the bg thread (ReclaimRace)" (dce_cap62.js:20).

### FIX for Q2
1. Drop the "P≈1 single frame" framing. Model reclaim as a race and keep the harness's **spray many
   candidate frames + scan all** approach (already in place). Budget for 1/N odds, not certainty.
2. To actually bias free→grab toward F, you must make the **order-0 free list near-empty** before the free
   (physical-memory starve) so F is at/near the head — the plan's cache-drain does nothing for this. The
   harness's `IMO_STARVE`/mlock-floor is the right lever; Deliverable 1 omits it.
3. Confirm on-console whether the shm object is reservation-backed (it is not, per R4). If buddy, rely on
   the starve+spray race; if reservation, you still need F to be the lowest free index.

---

## Q3 — harness feasibility — **FAIL / UNVERIFIED** on the single-batch fire

### What matches (PASS)
- **`thr_param` 0x68:** harness builds exactly `malloc(0x68)`, zeroed, `+0x10 = stack_base`, `+0x20 =
  tls_base` (dce_cap62.js:458–463, 484–489). Matches the plan's "select-park thr_param (0x68)".
- **`thr_new` consumes no fd:** `sc(SYSCALL.thr_new /*0x1c7*/, [dtp, 0x68])` (dce_cap62.js:491) — takes a
  `thr_param*` and size, returns a tid, opens no descriptor. **PASS.**
- **≥160 drain already implemented:** `DRAIN_N = 160` (dce_cap62.js:473) parked in `select(0,NULL,NULL,
  NULL,NULL)` forever (477–478). The plan's Deliverable-1 recipe is this existing code, not something new.
- **nanosleep settle:** `TSBUF` timespec exists and is used for the post-spray settle "all paths need
  parked kstacks" (dce_cap62.js:340). A static `nanosleep` cell between victim-create and DMA is buildable
  and is in fact required (single-core pin → must yield the core so the victim child reaches `select()`).

### What is NOT feasible as the plan assumes (FAIL)
- **The single-batch ≥160 `thr_new` + GPU + fire is the known-hanging config.** dce_cap62.js:22 (live note):
  *"fire-groom BATCH1 (pipe+thr_new) hangs at TRIG_PRE pass=2 (64/256 both); CREDGROOM path (no pipe/thr_new)
  reaches poc_main."* The author even kept `SKIP_THRNEW`/`SKIP_PIPE` diagnostics (174–175) to isolate it.
  The plan's end-to-end "one static `poc_run` ROP batch" (steps 1–9) places the `thr_new` spray **inside**
  the fire batch — precisely the configuration that hangs. The passing path deliberately **excludes**
  `thr_new`. This is an **unresolved blocker the plan does not acknowledge**, not a solved step. The hang is
  behavioural (it persists at the 256 cap, with headroom), so it is not merely a syscall-count overflow.
- **Plant and wake cannot share one batch.** dce_cap62.js (~1013): *"the old single-batch design only worked
  because a whole pass separated plant from wake."* The harness runs BATCH1 (pass 2, GPU read + mprotect
  flip) and BATCH2 (pass 3, plant + fire + wake) in **different** boot.js passes (boot.js:359 loops 3–4
  passes). The plan's steps 6–9 (read → flip → plant → body → epilogue → wake) in one batch contradict this.
- **Syscall-count budget (tight, secondary):** `DRAIN_N`=160 + per-pipe PCBLAND pool `thr_new` + pipes +
  shm_open/mmap/mlock/ftruncate/ioctl setup + fire ≈ 210–230 cells — under 256 but with little margin, and
  irrelevant while the behavioural BATCH1 hang stands.

### FIX for Q3
1. Keep the `thr_new` kstack drain/spray in a **separate earlier pass** (as BATCH1 does for GPU work), not
   in the fire batch. First **diagnose the BATCH1 pipe+thr_new pass-2 hang** (use `SKIP_THRNEW`/`SKIP_PIPE`
   to bisect `thr_new` vs `pipe`) before relying on any `thr_new`-in-fire design.
2. Split plant and wake across passes (the harness already does; the plan must adopt it).
3. Remove the "GPU-DMA self-check of `kstack_cache_head`/counter before firing" from the plan: it needs
   runtime branching (impossible in the static batch) and an arbitrary-KVA read the GPU-DMA primitive does
   not have (it reaches only frame F). If you want a go/no-go, it must be a *separate pass* that beacons the
   result to JS, which then decides whether to launch the fire pass.

---

## Residual uncertainties to settle on-console
- Runtime value of `kstacks` (`0x837C9DD0`) — asserted >128 here from thread-count reasoning; beacon it.
- Whether the shm victim object is reservation-backed (R4 says no) — reconfirm with a live free→grab frame
  trace.
- Whether the batched-free/alloc gates (`0x83b43d5c`, `0x83fa5620`) are set at runtime (they are 0 in the
  image); if set, a per-CPU page path exists and further erodes determinism.
- Root cause of the BATCH1 pipe+thr_new pass-2 hang — the single biggest blocker to Deliverable 1.
