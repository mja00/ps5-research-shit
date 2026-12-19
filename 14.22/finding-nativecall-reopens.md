# Which banked-DEAD paths RE-OPEN now that imperative native_call works

2026-12-16. Authorized Sony HackerOne audit. Static read-only on `14.22/kernel.elf`
(base `0xffffffff80210000`, .text delta 0 vs 14.00) + the banked finding corpus. No console, no
probe edits. Question from Main: of the banked-dead paths, which were dead because the **pass-based /
non-imperative** execution model made them impractical (timing, ordering, read-then-decide, tight
spray/free/reclaim loops, racing threads) ⇒ **RE-OPEN** with imperative `native_call`, vs. a
**fundamental kernel/HW limit** ⇒ **STILL dead**.

## What "native_call works" actually buys (the lever, stated precisely)

Per `finding-imperative-call-fix.md` + Main's note (beacon `C1_SAVE` every load): we can now issue
**arbitrary syscalls and native kernel-function calls imperatively from JS**, and — decisively — do a
**read‑decide‑write round trip**: batch‑N observes kernel results (syscall returns at `RESULT_OFF`,
F12 kernel reads via `read32(DST)`), batch‑N+1 is *built in JS from those observed values*. Combined
with the already‑proven **F12 arbitrary kernel READ + text‑KASLR**, the new capability is:

> **A self‑verifying kernel groom loop: spray → F12‑read kernel state → decide → act, with the slide
> re‑leaked each iteration.** This converts every *fire‑and‑hope* step into a *measure‑then‑commit*
> step, and lets a step that would panic on bad state simply **not fire** and retry.

That lever moves exactly one class of wall — **reclaim/race timing and ordering** — and moves **none**
of these: randomized‑draw entropy (secure‑UMA), physical memory pressure (page→VM), a missing free
bug, a lock held continuously, or a capability/HV gate. The ranking below follows directly.

---

## VERDICT TABLE

| # | banked path | why it was dead | class | native_call verdict |
|---|---|---|---|---|
| 1 | **F7 (dce knote UAF) reclaim** | magazine‑reclaim **lottery + foreign‑depot race**; panic‑reboot grind | **A (execution model)** | **RE‑OPENS — top pick; plausibly SIMPLER than FloodWrite** |
| 2 | ObjWrite / pipe‑struct GPU‑frame landing | small‑zone flood density; blind landing | **A (partial)** | RE‑OPENS the *verification*, not the density; feeds current path |
| 3 | cross‑syscall TOCTOU (object‑state, NOT double‑fetch) | needs precise 2‑syscall timing + parked racer | **A (new class)** | RE‑OPENS as a hunt; no concrete bug yet |
| 4 | S1 syncache UAF **trigger** | race reliability | A (trigger only) | trigger re‑opens; **reclaim still page‑to‑VM walled ⇒ no root** |
| — | cred cross‑cache | **no cred free bug** + randomized reclaim | **B** | STILL dead (missing bug) |
| — | pipe‑struct cross‑cache ("25:1") | flood density (buffer 25:1 *solved*, struct still can't flood) | **B** | STILL dead for GPU frame (subsumed by FloodWrite) |
| — | AIO 662/663/669 races | **lock‑serialized + state re‑validate + TAILQ panic backstops** | **B** | STILL dead (can't race a continuously‑held lock) |
| — | fork/vfork/rfork EPERM | **cap‑62‑gated** (the cap we're trying to get) | **B** | STILL dead (capability gate) |
| — | parking‑syscall‑write = negative | `select` handler has no on‑frame write | B→moot | pipe DOES ⇒ that is FloodWrite, already active |
| — | kstack‑ROP = H5 | **HV traps kernel RIP hijack** | **B** | STILL dead (HW/HV‑wired) |
| — | S1/F6 cross‑cache (page→VM) | can't force `vm_lowmem`/`keg_drain`; per‑container pageout | **B** | STILL dead (no pressure lever) |
| — | IPMI (Finding 10) | useful cmd **authid‑gated** `0x48…0006/0007`; buddy‑flush reservation‑pinned | **B** | STILL dead (capability gate) |

---

## #1 — F7 (dce knote UAF): RE‑OPENS, and is the standout

**Why it was parked:** `finding-f7-knote-fire-dead.md` (overturned sections) + `linchpin-reclaim-plan.md`.
The *fire* is real and the *impact is CLEARED*; the **sole** wall is planting controlled content into
the freed 152‑byte dce softc O before firing — a per‑CPU **randomized‑magazine lottery** compounded by
a **foreign‑depot race** (H2 flush pushes O to the shared depot; a foreign core grabs it before our
re‑arm ⇒ `cfi_check_fail` panic ⇒ reboot ⇒ stale slide). That panic‑reboot loop (~2 boots/HIT, ~40
runs) is a **timing/ordering** failure, not a structural one.

**Fire is proven + CFI‑clean + SMAP‑dissolved (not H5):**
- Re‑`EV_ADD` of `(ident, dce filter)` → `kn_list_lock` does an **indirect call** `kl->kl_lock(kl->kl_lockarg)`
  through `O+0x38`/`O+0x58` (`finding-f7-knote-fire-dead.md` overturned §; attach `0x80e76370`,
  detach `0x80e76450`, filterops `0x82e406c0`).
- `finding7-gate2-cfi-triage.md`: the call site is a Clang `cfi-icall` range check; **24 fully‑controlled
  write‑what‑where gadgets** and ≥3 arbitrary‑FREE wrappers are **CFI‑VALID** `void(void*)` targets
  (e.g. WRITE_STUB via a resolved slot). So a correctly‑planted fptr fires **cleanly** — the panics were
  *foreign* content (garbage fptr → CFI fail), never our plant.
- The only residual gate in gate2 ("needs a kernel data‑VA for `kl_lockarg`") is **dissolved by SMAP‑off**
  (`linchpin-reclaim-plan.md` §1): `kl_lockarg` may be a **userland stage VA** known at build time. ⇒
  **controlled kernel write → cap‑62** with *no* GPU primitive.

**The native_call exploitation sequence (self‑healing, panic‑free):**
1. Trigger the dce UAF, free O (existing groom); dangling knote's `kn_hook = O_kva`.
2. Imperatively **F12‑read core‑9's per‑CPU cache** `zone152 + 384 + 9*64`
   (`finding-uma-randomized-reclaim.md`): `L.cnt(+0x10)`, `R.cnt(+2)`, `R.floor(+4)`. Compute the exact
   knobs *now*, not from a stale assumption.
3. **Drain L empty** on core 9 (allocs pop LIFO L first), keep `R.cnt ≥ floor`, and spray **exactly
   `(R.cnt − floor)`** controlled‑content 152B arms — never overflow R (overflow bleeds O→L→depot→foreign
   panic). This is the finding's own "reclaim that SHOULD work," which was *impossible to steer* without
   imperative introspection.
4. **Verify before firing (the key move):** F12‑read `knote.kn_hook → O_kva`, then F12‑read `O_kva+0x38`.
   If `== WRITE_STUB` (our plant) → fire. **If foreign → do NOT fire; re‑arm (go to 3).** This turns the
   ~50 % fire‑panic into a **0 % panic** measured retry, eliminating the reboot‑grind that killed the path.
5. Re‑leak the slide each iteration (F12/PF_ROUTE) so no step rides a stale slide (`finding-kaslr-slide`).
6. On a verified plant, fire → CFI‑valid WRITE_STUB writes a 64‑bit value to a chosen target → flip
   `ucred+0x60` bit62 (cap‑62) per `zzb-ucred-recipe.md`; confirm with `sc587`.

**Class A, and flagged SIMPLER/more‑reliable than FloodWrite:** F7 needs **no** GPU‑stale‑PTE frame, no
non‑snooping DMA coherence dance, and no PCBLAND pipe‑park — the three things `finding-writeregress.md`
shows are *actively breaking* FloodWrite's write on the pipe‑park config today (the select‑park write
mechanism works at `0x34b8`, but the pipe‑park needed for `rpipe@0x36a8` perturbs the reclaim so the
write misses). F7's blocker was purely the pre‑native_call inability to *steer and verify* the magazine
reclaim — exactly what the lever supplies.

**Honest caveat (don't overclaim):** the randomized draw itself is fundamental (secure‑UMA global,
`dword_81D01E10==1`); per‑cycle `P(hit O) ≈ (R.cnt−floor)/R.cnt`. native_call does not raise that
single‑draw probability — it gives **many cheap, panic‑free, measured draws per boot** plus plant
verification, which is what the fire‑and‑hope grind lacked. Expected value: **MEDIUM‑HIGH likelihood ×
SHORT distance‑to‑root (one controlled write)**. Decisive next step: port the F12‑read‑verify‑before‑fire
loop into the dce probe and measure clean O‑reaches/boot vs. the old ~0.5.

## #2 — ObjWrite / pipe‑struct GPU‑frame landing: verification re‑opens, density does not

`finding-objwrite-pipe-reclaim.md` wanted the freed pipe *slab* to land on the GPU frame; the pipe
*buffer* 25:1 competition is **solved** (`finding-floodwrite-primitive.md` §5: `pipespace_new`
`0x80a127f0` only reserves VA, buffer is **demand‑faulted** ⇒ `pipe()`‑only spray allocates zero buffer
pages). But the pipe **struct** is a `0x238` zone object (~28/slab, magazine‑cached) and cannot achieve
the kstack's direct‑page‑grab **density** in the µs ROP window. native_call does **not** make `pipe()`
syscalls denser (Class B for density). What it **does** re‑open: the §2.3 self‑verify step — GPU‑read /
F12‑read the frame, confirm a pipe‑slab signature (`[+0x0c]==0x4000`, `[+0x10]` a `pipe_map` KVA) and
confirm cache‑line RAM‑residency, then corrupt only a verified lander. Marginal; and FloodWrite already
obtains the identical pipe R/W primitive from a carrier that *does* flood, so this stays a fallback.

## #3 — cross‑syscall TOCTOU (new class the double‑fetch audit did not cover)

`toctou-audit.md` closed the **double‑fetch** class (size re‑read within one handler) as structurally
immune — every length is cached/clamped from kernel memory, never re‑read from user. That verdict is
**B** and unaffected by native_call. **But** a *different* class is newly viable: an object **validated
by syscall A and used by syscall B**, where a parked helper thread mutates the object's backing in the
A→B gap. Pre‑native_call this needed pre‑baked boot passes and could not place B precisely after A with a
racer parked between; imperative sequencing + `thr_new` helpers (thr_new works in‑sandbox; only
fork/rfork are cap‑62‑gated, `finding-gpu-stale-pte.md:182`) makes it drivable. This is a **hunt
direction, not a bug** — ranked low until a concrete A/B pair with a mutable shared backing is found.
Best places to look: fd/`struct file` state between `fget` validation and use (`fd-audit-*`), and
mmap/madvise page‑state transitions. Flag: do not claim exploitable without a named handler pair.

## #4 — S1 syncache UAF: trigger re‑opens, exploitation does not

`finding-s1-cap62-attack.md`: Stage A (UAF) is confirmed on‑console; the `syncache_timer` race
reliability is a **timing** problem that imperative control + a parked racer improves (trigger = Class A).
But the **write** needs a *controlled‑content* reclaim of the freed `0x1d8` tcp_inpcb slot, and within
the tcp zone only `socket()` lands there (content not attacker‑controlled), so the only route to
controlled content is **cross‑cache** (free slab page → VM → malloc regrab). That migration needs
`keg_drain`←`vm_lowmem`, and **both pressure levers fail**: anon mmap caps at ~416 MB, DMEM is a separate
accounting pool that never decrements `v_free_count` (the finding's "DECIDING CHECK"). native_call
generates **no** physical pressure and shares **no** keg ⇒ **Class B wall persists ⇒ no root**. (The
F12/`td_ucred − 0x498` "no‑cross‑cache" note still needs the same in‑slot controlled reclaim, so it does
not escape this wall.)

## Still‑dead paths — fundamental limits native_call cannot touch (Class B)

- **cred cross‑cache:** `finding-cred-zone-uaf-angle.md` + `finding-cred-reaudit-named-db.md` +
  `cred-audit-aio.md` + `cred-audit-dce-aio-object.md`: all 74 `crfree` sites (`0x804b15c0`) are single‑
  owned, balanced, lock‑serialized. **No reachable cred double‑free/underflow/borrowed‑free exists.** The
  "zone‑landing fail" is a *second* wall (randomized reclaim), but there is **no free bug to land into** —
  a MISSING BUG, not an execution‑model gap. Imperative grooming has nothing to trigger.
- **AIO 662 / 663 / 669:** `cred-audit-aio.md` + `cred-audit-dce-aio-object.md`: the cancel/completion
  "double‑free" is defeated by a continuous `aioinfo`/SceIdTable `sx`‑lock across remove→free, a
  **state‑word re‑read after lock** (`state!=3`/`==1` ⇒ bail), generation bump, obj‑ptr clear, per‑slot
  null, and compiled‑in **TAILQ bad‑link panics**. `aio_multi_wait(663)` mode 0 requires `count==1`;
  `662`'s "double free" was a double‑STATUS artifact (`collab-notes-14.00.md`). You **cannot race a lock
  that is never dropped in the free window** — imperative child‑thread races do not create a window that
  the serialization forbids. Class B.
- **fork/vfork/rfork EPERM:** `finding-gpu-stale-pte.md:182` — all three begin with
  `ctx_flag_test_bit62(td_ucred)` (`ucred+0x60` bit62) and return EPERM. The gate is the *exact cap‑62 we
  are trying to obtain* (chicken‑and‑egg). A capability gate is not a timing gate. Class B.
- **kstack‑ROP (= H5):** corrupting `pcb_rip` for a clean‑resume ROP pivot is trapped by the HV on kernel
  control‑flow hijack (`finding-floodwrite-primitive.md` §VERDICT; HV surface defused in
  `finding-hv-nptxo-no-cpl-check.md` — NPT targets range‑checked, XO→RW blocked). HW/HV‑wired; userland
  native_call cannot alter HV enforcement. Class B. (This is *why* FloodWrite targets `pcb_rbx` data, not
  `pcb_rip`.)
- **IPMI (Finding 10, ipmimgr cmd 299):** `kernel-audit-findings.md:430` — needs system authids
  `0x48…0006/0007`; WebKit holds an app authid. And the related buddy‑flush reclaim is pinned:
  `finding-swap-to-buddy-flush.md` — a wired, GPU‑mapped victim keeps its reservation `popcnt ≥ 1`
  forever, so freed pages never reach the vm_phys buddy list. Both are capability/structure walls. Class B.

---

## Bottom line for Main

**One banked path genuinely re‑opens with distance‑to‑root = one write: F7.** Its fire is proven and
CFI‑clean, its impact is CLEARED (SMAP‑off → userland `kl_lockarg`), and its *only* wall was the
unsteerable, panic‑prone magazine reclaim — the precise failure mode that imperative
**spray → F12‑read‑verify → fire‑only‑if‑ours → re‑arm** (with per‑iteration slide re‑leak) converts
from a fire‑and‑hope reboot grind into a safe measured loop. **F7 is a credible parallel/alternative to
FloodWrite and is simpler in its moving parts** (no GPU stale‑PTE, no DMA coherence, no PCBLAND pipe‑park
— the parts `finding-writeregress.md` shows are breaking FloodWrite's write *right now*). Its residual
risk is the fundamental secure‑UMA draw entropy, which native_call mitigates (many cheap verified draws)
but does not erase. Everything else banked‑dead stays dead for a fundamental reason native_call cannot
touch: a missing free bug (cred), continuous lock serialization (AIO), a capability gate (fork, IPMI),
an HV control‑flow trap (kstack‑ROP), or an unavailable memory‑pressure lever (S1/F6 cross‑cache).

**Recommended action:** run F7 and FloodWrite in parallel. Decisive, cheap F7 test: add the
F12‑read‑plant‑verify‑before‑fire loop to the dce probe and measure clean (panic‑free) O‑reaches per boot
— if it clears the old ~0.5/boot ceiling and lands one verified clean fire, that is cap‑62 with less
machinery than the pipe‑park write FloodWrite is still debugging.

## Evidence index
- Lever: `finding-imperative-call-fix.md` (batch‑N→N+1 read‑decide‑write; `RESULT_OFF`/`read32(DST)`).
- Secure‑UMA (reclaim entropy + the steerable groom): `finding-uma-randomized-reclaim.md`
  (`dword_81D01E10==1`; cache `zone+384+cpu*64`; L/R/floor knobs).
- F7 fire + CFI: `finding-f7-knote-fire-dead.md` (overturned §; `0x80e76370/450`, `0x82e406c0`),
  `finding7-gate2-cfi-triage.md` (24 CFI‑valid write‑what‑where gadgets), `linchpin-reclaim-plan.md`
  (SMAP off → userland `kl_lockarg`), `zzb-ucred-recipe.md` (cap‑62 recipe).
- Dead walls: `finding-cred-zone-uaf-angle.md`, `cred-audit-aio.md`, `cred-audit-dce-aio-object.md`,
  `finding-s1-cap62-attack.md` (DECIDING CHECK), `finding-swap-to-buddy-flush.md`,
  `finding-gpu-stale-pte.md:182` (fork EPERM), `finding-hv-nptxo-no-cpl-check.md` (HV), `toctou-audit.md`.
- FloodWrite comparison: `finding-floodwrite-primitive.md`, `finding-writeregress.md` (pipe‑park perturbs
  the write today).
