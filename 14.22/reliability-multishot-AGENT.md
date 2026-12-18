# probe714 reliability — groom success rate + in-page multishot (Angle 2 + 3)

**Author:** MultiShotGroom · **Scope:** `galberik-userland/document/en/ps5/src/poc/payload.probe714.js` (1603 lines) + driver `…/native/boot.js`. Static analysis only, no console. Operator applies edits.

**Verdict (one line):** The dominant loss is **P[tail located] ≈ 40%** (not alignment), and the current design **wastes the P2 donor pages** by freeing them after the final table-defining `fdgrowtable`. The round loop in `boot.js` is already a generic stage-runner, so the entire groom→scan→hit can be **re-rolled N times inside one page load with ZERO boot.js changes** by dispatching `poc_run`/`poc_done` on an internal `q.stage` instead of the literal round number `R`, and raising `P714_ROUNDS`. Combine both for a ~5–10× increase in attempts/minute.

---

## A. Measured failure breakdown (from `galberik-userland/logs/host.log`, `P714F` beacons)

`tbOff` histogram over the sampled runs:

| outcome | count | meaning |
|---|---|---|
| `tbOff=0x-1` (ready=0 / tbB=-1) | **33** | **groom never located a table page** — DOMINANT |
| `tbOff=0x8` | 10 | located + good align (candFds `{0,1024,…,8192}`) |
| `tbOff=0x2a8` | 4 | located, base-path fallback (cap16k page, `cands=[14]`) |
| `tbOff=0x28` | 4 | located, wrong align → no usable candFds |
| `tbOff=0x278` | 2 | located, wrong align |
| `tbOff=0x18` | 2 | located, wrong align |

So of ~55 runs only **~22 (40%) even reach `ready=1`**, and of those ~14/22 (`0x8`+`0x2a8`) already have a usable layout. **P[located] is the big lever; alignment (Angle 1 / peer `AlignmentDeterminism`) is secondary.** Even located+aligned runs sometimes miss the write (`16:19:17 … tbOff=0x8 … hit=-1`; `16:44:00 … tbOff=0x2a8 … vals=14:4294967295`), so `P[write lands | located&aligned] < 1` too.

**Target of this doc:** raise P[located] per attempt (§B) and multiply attempts/load (§C).

---

## B. Angle 2a — raise P[located]: donor-page provisioning + spray/free reorder

### B0. Mechanism (reconstructed, grounds the fixes)

Stale-GPU-PTE + fdtable-swap:
1. `shmFd` mmaps at `P714_P` (GPU_R), truncated to `VPLEN` (`P714_PAGES*P714_SZ` = 256×0x4000 = **4 MB**, 256 pages of 16 KB). Same for `shm2Fd` at `P714_P2`.
2. `R9` (line 509-514): `mprotect P → GPU_W` then **`trunc0`** (`truncate(shmFd,0)`) frees P's 256 physical pages. The GPU PTE still maps `P714_P → those freed phys pages` (stale). `R15` (line 530-535): same for P2 via `trunc2`.
3. Dup spray (`dup(zeroFd)` ×8220, split ≤680/round by `p714DupRaw`, line 134-138) grows the process fdtable through `fdgrowtable`/`fdalloc` (`0x809392e0`, see `14.22/fd-audit-core-dupclose.md`). A grown `fdescenttbl` allocation that reuses a freed donor phys page becomes visible through the stale GPU PTE.
4. `R15` GPU-dumps `P→c1` and `P2→c2`; `poc_done` R15 (line 1019-1170) scans: `c1.tails` gives `kBase`, `p714FindTablePage(c2)` (line 177-224) finds the `fde` array (stride `0x30`, `fde_file @ +0`, rights `PAY0/PAY1 @ +8/+0x10`; `fdt_nfiles` header is the `-8` in the candidate math).

Donor set = **P(4 MB) + P2(4 MB) = 8 MB = 512 freed 16 KB pages.** The examined table for 8220 fds is ~`8 + 10240*0x30 ≈ 480 KB ≈ 30 pages`.

### B1. **BUG: P2's free (`trunc2`) lands AFTER the final table-defining `fdgrowtable` — those 256 donor pages are wasted.**

Dup cumulative by round:

| round | dups | cum | event |
|---|---|---|---|
| R1 | 1+150 | 151 | |
| R2 | 240 | 391 | |
| R3–R7 | 680×5 | 3791 | |
| R8 | 208+1 | 4000 | `dupPreEnd` marks PRE_TOTAL |
| R9 | 82 **+ `trunc0` (free P)** + 598 | 4680 | P donor freed at ≈fd 4082 |
| R10–R14 | 680×5 | 8080 | |
| R15 | 98 **+ `trunc2` (free P2)** + 41 + 1 | 8220 | P2 donor freed at ≈fd 8179 |

`fdgrowtable` grows at discrete size-class boundaries (≈doubling; verify exact boundaries on-console — the `preEndFd`/`dupEnd` fd values in the `P714D`/`P714E` beacons already expose them). The **last** boundary crossed before 8220 is ≈fd 5121 (`5120→10240`), which happens at **R9/R10 — only P is freed there; P2's 256 pages are still live.** The final 42 dups after `trunc2` (8180→8220) cross **no** boundary, so **no table is allocated after P2 is freed. P2 contributes nothing to the table that gets read.** Effectively the groom runs on 256 donor pages, not 512.

**Fix B1 (reorder, cheap, highest value):** free *both* donors before the final boundary, then force one clean final growth with all 512 pages free.
- Move `trunc2` (line 533) up next to `trunc0` (R9), i.e. free P2 at the same point P is freed. Both donors (512 pages) now live-free before the big growth.
- Add a deliberate final-growth increment **after** both frees: raise the post-free spray so the examined table is allocated once, with the full donor set free. Concretely, let the spray cross a boundary *after* R9: keep `P714_PRE_TOTAL=4000` (pre-free fds that pin the table *below* the donor-reuse size), free both donors at R9, then spray `P714_POST_TOTAL` past the next boundary so the single final `fdgrowtable` allocates into the fully-freed donor set. This converts the 256→512 usable-donor change into a direct ≈2× lift in P[located].

### B2. Enlarge the donor set (linear P[located] lift)

The ~30-page table vs 512 scattered donor pages → overlap probability scales with donor page count. Bump donors:
- `P714_PAGES` (line 24) `256 → 512` (per region → 8 MB each). And/or add **P3/P4** donor regions (`P714_P3`, `P714_P4`, extra `shm3Fd`/`shm4Fd`, their own `mmap`+`mlock`+`trunc0`, dumped into extra `P714_DST` windows and scanned). Each added 4 MB region ≈ +256 donor pages.
- **Memory budget:** donor regions are `mlock`'d (wired). 8 MB → 32 MB is well under the game-process ceiling (see memories re 416 MB game / 1.15 GB WebKit). Keep total wired ≤ ~64 MB to stay clear of pressure-induced WebProcess instability.
- `P714_DST_LEN` (line 31) must grow to hold the extra dump windows: currently `3*VPLEN` (one scratch + c1 + c2). Each new donor region needs one more `VPLEN` window + its own `p714BuildReadPm4`.

### B3. Free donors as late and as fresh as possible before the growth

Freed donor pages decay (other kernel allocations reclaim them) the longer they sit between `trunc` and the `fdgrowtable` that should reuse them. After Fix B1, keep the gap between the donor `trunc`s and the final growth **minimal** — ideally the final growth is the very next spray round after the frees. Do **not** interleave hundreds of unrelated dups between free and the decisive growth.

### B4. Use ALL located table fragments, not just the first

`p714Scan` already collects up to 10 `tails` (line 165) and `FindTablePage` keeps only `best`. `poc_done` R15 uses `c1.tails[0]` + the single best `tb` (line 1033-1037). When several fragments are located, test each: have `FindTablePage` return an array of candidates and in the hit round (`R16`) sweep candFds for **all** of them (the `R16` builder at line 567-568 already loops `q.candFds` — just concatenate per-fragment candFds). This raises P[hit | located] for free and dovetails with `AlignmentDeterminism`'s widened derivation.

---

## C. Angle 2b/3 — in-page multishot (the big throughput win)

### C1. Enabler: the driver is already a generic stage-runner — no boot.js change needed

`boot.js` round loop (line 556-729) does, per round: re-capture stack → `poc_run()` builds a plan from `q` → fire one font-event pivot → `poc_done()` reads results → **break when `poc_done()` returns `true`**. `total_rounds = min(POC_ROUNDS, 4096)` (line 489-490). **The harness never branches on the value of `POC_ROUND`** — it is just a monotonic trigger counter. Therefore `poc_run`/`poc_done` may dispatch on an internal **`q.stage`** and re-enter earlier stages freely; the only budget constraint is `P714_ROUNDS`.

**Consequence:** the entire multishot lives inside `payload.probe714.js`. Convert the `if (R === k)` ladder into a `switch (q.stage)` machine with a `q.attempt` counter, and raise `P714_ROUNDS` (line 15) from 72 to e.g. 240.

### C2. Re-roll mechanism (what actually re-randomizes placement)

`fdgrowtable`/`fdalloc` only **grow**; `close()` never shrinks or frees the fdtable (confirmed `14.22/fd-audit-core-dupclose.md`). So:
- Closing the dups and re-spraying the same count **does not** re-roll (same table, same pages). Useless.
- The only in-process re-roll is **progressive growth**: spray *past the next size-class boundary*, which makes `fdgrowtable` **free the current table and allocate a larger one** → fresh physical placement. The freed old table (incl. any donor pages it held) returns to the allocator, so donor pages recycle across attempts automatically.
- **Donor pages are fixed** at the physical pages `shm`/`shm2` held when first mapped; the stale GPU PTE is frozen to those. **Do NOT re-truncate shm up/down between attempts** — truncating up allocates *different* physical pages the GPU PTE does not point at. Re-arming is unnecessary and wrong.

**Self-terminating bound:** progressive growth is capped by `RLIMIT_NOFILE`. Detect exhaustion directly — when a spray `dup` returns negative / `ENFILE` (errno 23), stop re-rolling and let the page reload. (Add a `getrlimit(RLIMIT_NOFILE)` at R0 to pre-size `q.maxAttempts`, OR just watch the dup return value — simpler and adaptive.) Expect ≈`log2(nofile/8220)` re-rolls; even 3–5 removes the ~30 s nav cost for those attempts (a 3–5× attempts/min lift). With §B raising per-attempt P[located], fewer re-rolls are needed per success.

### C3. Per-attempt RESET vs PERSIST

**PERSIST once per page load (never reset):**
- Buffers from `poc_prepare` (`q.pat`, `q.srcBuf`, `q.sPage`, `q.pm4*`, `q.msg`, `q.out*`, `q.donorPage`, …).
- `q.slide`, `q.slideCount` (leaked once from the rtm sockopt at R1; the kernel slide is constant).
- Primitive fds: `q.gcFd`, `q.shmFd`, `q.shm2Fd`, `q.xferFd`, `q.sv0/sv1`, `q.zeroFd`, `q.pid`.
- GPU mappings `P714_P/P2/DST/CMD/SRC/BIG` and their mlock/mprotect state; the GPU submit buffers (`q.submitBuf*`, `q.ibRec*`).
- `q.firstDup` (first attempt's lowest dup — the cleanup range start).
- **Root-once latches:** `q.rootOk`, `q.jitDone`, security_flags-patched. If a prior attempt reached root (R18 escalate), **stop** — jump straight to cleanup; never re-escalate.

**RESET at the start of each groom attempt (lines 1038-1170 set all of these):**
`q.exploitReady, q.p24pg, q.tbBpg, q.tbOff, q.tbFp, q.tbCount, q.candFds, q.hitFd, q.fakeK, q.fakeK2, q.wrTarget, q.origFp, q.origFp2, q.kBase, q.expRead, q.readSafe, q.twentyTwo, q.slotOffs, q.pageBOrig` — plus re-zero/rebuild `q.srcBuf` and `q.pat` page images (done inside the R15 block already; just re-run it). `q.wantFake` is constant (keep).

**Advance per attempt:** `q.attemptLo = q.lastDup + 1` (start of this attempt's growth increment); after the spray, `q.lastDup` = new top. Track `[q.firstDup … q.lastDup]` for the final close.

### C4. Stage machine (maps 1:1 onto existing round code)

| `q.stage` | runs | reuses current code | notes |
|---|---|---|---|
| `init` | once | R0 (line 428-437) + R1 setup/leak/map (line 438-484) | opens fds, leaks slide, maps GPU regions. Never repeated. |
| `spray` | per attempt | R2–R15 dup rounds (`p714DupRaw`) **minus** the one-time `trunc0/trunc2`/mprotect/mmap | attempt 0: full 8220. attempt ≥1: increment past next boundary from `q.lastDup`. The donor `trunc`s move to `init`/attempt-0 only (donors are fixed). |
| `dump` | per attempt | R15 GPU submit (line 530-546 submit portion) | re-dump P/P2 (and P3/P4) into DST windows. |
| `scan` | per attempt | `poc_done` R15 body (line 1019-1170) | `FindTablePage` + build fake page; sets `exploitReady` or marks miss. |
| `hit` | per attempt | R16 (line 548-573 build; 1172-1186 read) | fcntl `F_GETFL` sweep over candFds. **hit → `escalate`; miss → (`attempt<max` ? `spray` : `cleanup`)**. |
| `escalate` | once (on hit) | R17–R19 + R20+ walk/remap/jit/verify (line 574-954, 1188-1560) | unchanged; runs once. |
| `cleanup` | once (end) | `q.phase==='cleanup'` (line 930-953) | close `[firstDup … lastDup]` across ALL attempts + the init fds. |

The existing `q.phase` sub-machine (`walk`/`remap_*`/`jit_*`/`verify`/`restore`/`cleanup`) stays as-is **inside** `escalate`; `q.stage` is the outer loop. Keep them orthogonal (outer `q.stage`, inner `q.phase`).

### C5. Early abort → immediate re-roll (do not idle to R71)

Today a miss at R16 still steps through R17–R71 firing ~55 wasted pivots, then reloads. Replace with: in the `hit` stage's `poc_done`, branch on the result:
```
// in poc_done, stage === 'hit'
if (hit >= 0) { q.stage = 'escalate'; }
else if (q.attempt + 1 < q.maxAttempts && !q.sprayExhausted) {
  q.attempt++;
  p714ResetAttempt(q);          // §C3 reset list
  q.attemptLo = q.lastDup + 1;  // grow past current top
  q.stage = 'spray';
} else {
  q.stage = 'cleanup';
}
```
Also short-circuit **`ready=0`/`tbB=-1`** the same way at the end of the `scan` stage (currently line 1168 `else note='no-tail-or-tb'`): if not `exploitReady`, go straight to `spray` re-roll (or `cleanup` if exhausted) — skip `hit` entirely. This is the single largest time saving because `ready=0` is 60% of runs.

### C6. Concrete edit list (payload.probe714.js)

1. **Line 15:** `P714_ROUNDS = 72 → 240` (budget for ~5–8 attempts + escalate + cleanup; harness caps at 4096 anyway).
2. **Add state (q init, ~line 325):** `q.stage='init'; q.attempt=0; q.maxAttempts=8; q.attemptLo=-1; q.sprayExhausted=false;`
3. **Refactor `poc_run` (line 419) and `poc_done` (line 956):** replace the `if (R===k)` ladder with `switch (q.stage)`; keep each block's body verbatim, only (a) gate the one-time pieces (`open`, `mmap`, `mlock`, `trunc0/trunc2`, slide leak) to `stage==='init'`/attempt 0, (b) parameterize the spray increment by `q.attemptLo..target` instead of fixed cumulative counts, (c) add the stage transitions in §C5.
4. **Add `p714ResetAttempt(q)`** helper performing the §C3 RESET list.
5. **Spray increment sizing:** attempt 0 sprays to 8220 as today; attempt ≥1 sprays `dup` until `q.lastDup` crosses the next size boundary (grow by ≈ current-top so the table doubles). Watch each `dup` return — on negative/ENFILE set `q.sprayExhausted=true`.
6. **Fold in §B1 reorder:** both `trunc0` and `trunc2` in the attempt-0 spray, before the final boundary; later attempts rely on recycled donor pages (no re-trunc).
7. **Cleanup range:** `q.cleanupCur=q.firstDup; q.cleanupEnd=q.lastDup;` set when entering `cleanup`, so the existing batched-close loop (line 930-953) closes every attempt's dups. `q.closeEnabled` guard (line 1028) must use the full multi-attempt range, not `cnt===P714_TOTAL_DUPS`.
8. **Beacon:** add `|att=${q.attempt}|stage=${q.stage}` to `P714F`/`P714E` so on-console runs show attempts-per-load and which attempt hit.

**No `boot.js` edits.** (Optional nicety: `boot.js` line 704 `POC_OUTPUT_EACH_ROUND` already lets per-round beacons flush; set `globalThis.POC_OUTPUT_EACH_ROUND=true` in `poc_prepare` if you want live per-attempt visibility.)

### C7. Risks / correctness notes

- **Stack re-capture per round** (`boot.js` 560-566) already re-validates every round; more rounds = more re-captures, each guarded by `STACK_UNSTABLE_*`. No new risk, just more triggers.
- **fd exhaustion must be detected, not assumed** — rely on the live `dup` return, not a hard-coded max, since `RLIMIT_NOFILE` on the UserGuide WebProcess is unverified here.
- **Donor decay across attempts:** attempt N's bigger table frees attempt N−1's table (recycling its donor pages) then allocates fresh — this is self-consistent, but unrelated kernel allocations between attempts can steal donor pages. Keep attempts back-to-back (no sleeps beyond the GPU `sleep50`).
- **Root-once latch is mandatory:** once R18 patches cred/security_flags, re-grooming would corrupt a now-privileged process. Gate `escalate`/writes behind `!q.rootOk`.

---

## D. MotoSquid cross-check (`/tmp/motosquid`, PS5-14.00-Debug-Menu)

The public clone ships only `document/en/ps5/src/poc/payload.js` (a `notify_fn` debug-menu demo) and `payload.probe714.js` (same file as ours). **The probe673–678 evolution and winning-run evidence are NOT present** (`evidence/` holds only `14.00-debug-settings-host.log`; no `probe67x`). No alignment or in-page-retry trick is recoverable from this clone — nothing was "dropped" that this repo doesn't already have. The design here is derived from our own `host.log` and source, not theirs.

---

## E. Expected impact

- **§B1 (free both donors before final growth):** ~2× P[located] by actually using P2's 256 pages (≈40% → ≈60–65%).
- **§B2 (more donor regions):** further linear P[located] lift per added 4 MB.
- **§C (in-page multishot + early abort):** turns 1 attempt / ~60 s (incl. ~30 s nav) into ~3–8 attempts / page load, killing the nav overhead for every attempt after the first. With `ready=0` (60% of runs) now re-rolling in-page instead of reloading, effective attempts/minute rises ~5–10×.
- Combined with peer `AlignmentDeterminism`'s widened candFds derivation (handles `tbOff≠0x8`), the per-attempt success should rise enough that most page loads land root without a reload.
