# Finding: PCBLAND pass-2 "OOM" is NOT a JS-heap exhaustion — it is a blocking `read()` on an un-owned fd 9

**Verdict:** `EXPLOITABLE-BLOCKER / FIXABLE (high confidence).` The PCBLAND (FloodWrite Phase-1) pass does **not** OOM the WebKit JS heap. It deterministically kills the WebProcess because its park chain parks **64–256 thr_new WebProcess threads in a blocking `read(PIPEFD=9, …)`** while the PCBLAND plan **never creates that pipe** (the pipe-create push is gated to `FIRE||PIPEPARK||TERMTEST`, which excludes `PCBLAND`). fd 9 is a live, un-owned WebProcess descriptor (almost certainly a WebKit IPC/unix socket); 64+ kernel-ROP threads blocking-read on it starves the WebProcess IPC and the console reports the WebProcess loss as "not enough free system memory." The fix is to **create an owned pipe in the PCBLAND plan and patch the real rfd into the park chain's PIPEFD immediate at runtime via `store_abs`** — which simultaneously (a) removes the fatal read-on-unowned-fd and (b) is *required* for the parked thread to actually sleep in `pipe_read` so `rbx=rpipe` spills into the PCB for the locator. Dwell, N, and GPU-groom are **not** the cause.

---

## 1. WHAT dominates the WebKit JS heap in the PCBLAND pass? — Nothing. (Correcting the brief's hypothesis.)

The call-plan is built into **fixed, pre-allocated** memory, not fresh JS allocations:

| Alleged consumer | Reality | Bytes |
|---|---|---|
| "one giant `build_call_sequence` plan" | `build_call_sequence` (rop.js) writes qwords straight into the **stage `DataView`** ROP region (`stage_write64(stage_view, ROP_H+cursor, …)`), which is a slice of the single fixed `stage_raw = new Uint8Array(STAGE_SIZE=0x40000)` (boot.js). It is bounded by `ROP_LIMIT=0x13c00`; overflow throws **`ROP_TOO_LONG`, not OOM.** | PCBLAND plan ≈ 128 `thr_new` × 18 words × 8 + ~35 groom calls × ~18 words ≈ **~22 KB** inside a 63 KB cap, inside a 256 KB fixed buffer. |
| the `calls` JS array (`c`) | `sc()`/`st()` (dce_cap62.js:167-168) return tiny plain objects `{rax,address,args,…}`. The whole PCBLAND `c` is ≈160 objects. | tens of KB; trivial for any JS heap. |
| the N thr_new "stacks+params+ROP chains" | **All N threads share ONE `park` (`malloc(0x400)`) and ONE `tp` (`malloc(0x68)`)** (dce_cap62.js:330, 375). The park ROP chain is built **once**. Per-thread JS cost = a single `thr_new` call object (18 ROP words). | one 0x400 + one 0x68 arena bump; N does **not** multiply it. |
| `malloc`/spray buffers | arena.js `malloc` is a **bump allocator inside the fixed 256 KB stage** (`heap_top`), reset once per boot (boot.js:271). poc_run's total bump ≈ 2 KB. | ≤2 KB of the fixed 160 KB arena. |

**Proof it is not JS-heap size:** the in-file note (dce_cap62.js:22) records that BATCH1 "hangs at TRIG_PRE pass=2 **(64/256 both)**." A 64-thread plan is literally half the objects of a 256-thread plan yet hangs **identically**. A heap-size OOM cannot be invariant to a 4× change in plan size. ⇒ The failure is a **runtime effect of executing the pass-2 ROP**, not plan construction.

## 2. WHY it dies now but the leak/recon pass completes — triangulation

Three configs, one differentiator:

| Config | thr_new spray? | park syscall | GPU groom? | Result |
|---|---|---|---|---|
| **kstack recon / leak** | **yes (×128)** | `select(0,NULL,NULL,NULL,NULL)` (dce_cap62.js:383-389) | yes | **reaches poc_main** (finding-floodwrite-primitive.md:252 `KSTACK_RECLAIM_OK`) |
| **CREDGROOM** | no | — | yes | **reaches poc_main** (dce_cap62.js:22) |
| **PCBLAND** | **yes (×128)** | **`read(PIPEFD=9,buf,0x100)`** then select (dce_cap62.js:339-343) | yes | **dies at TRIG_PRE pass=2** |

- thr_new spray + `select`-park → **survives** ⇒ mass thr_new is **not** the killer (count/kstack-wiring identical to PCBLAND).
- no thr_new, same GPU groom → **survives** ⇒ the GPU groom / free / mlock / dwell is **not** the killer.
- thr_new spray + **`read(9)`**-park → **dies.**

The **only** element unique to the dying config is the blocking `read(PIPEFD=9)`. And the PCBLAND plan **never creates that pipe**:

```
dce_cap62.js:322  if ((FIRE || PIPEPARK || TERMTEST) && !CREDGROOM && !PIPEGROOM && !SKIP_PIPE) {
dce_cap62.js:326      c.push(sc(SYSCALL.pipe, [], { store_abs: [RFD] }));          // <-- PCBLAND NOT in this gate
dce_cap62.js:327  }
...
dce_cap62.js:339  push(BigInt(t2.pop_rdi)); push(BigInt(PIPEFD));                 // rfd=9, but no pipe exists at 9
dce_cap62.js:340  push(BigInt(t2.pop_rax)); push(BigInt(SYSCALL.read));
```

`PIPEFD` defaults to **9** (dce_cap62.js:28). In the PS5 WebProcess, fd 9 is a live descriptor the probe does not own (the WebKit↔UIProcess IPC socket family). 64–256 kernel-ROP threads performing a **blocking** `read(9,…)` either (i) drain/steal the IPC channel's data or (ii) park holding it, so the WebProcess can no longer service UIProcess IPC → the UIProcess terminates it. The termination is **deterministic** and **N-invariant** (even 64 threads suffice to break IPC), exactly matching "64/256 both." The "not enough free system memory" string is the console's generic WebProcess-loss label, not a WTF/bmalloc `OutOfMemory` throw (that would surface as a JS `RangeError` beacon, which it does not — beacons simply stop at `TRIG_PRE pass=2`).

**Corollary (second, independent bug):** even if `read(9)` returned instead of blocking, the thread would fall through to `select(0)` and sleep there — so `rbx` in the spilled PCB would be **select's** rbx, not `rpipe`. The locator (dce_cap62.js:984-1022: `0x104c` flags cell, `rpipe@F+0x20`) would find **no pipe frame**. PCBLAND's PCB signature *requires* the thread to be sleeping inside `pipe_read` (0x80a10250). With no owned pipe, PCBLAND cannot work even if it survived. The pipe is mandatory for correctness, not just survival.

## 3. The FIX (ranked). (a) alone does NOT work — the brief's ranking is corrected.

### (PRIMARY) Create an owned pipe and runtime-patch the real rfd into the park immediate — single-run, deterministic.

The park chain's `PIPEFD` is baked at JS-build time (`push(BigInt(PIPEFD))`, line 339), so the cross-run `localStorage('ps5rfd')` self-heal the FIRE path uses **cannot help PCBLAND**: persisting the real rfd needs `poc_main`'s `PIPECHK` (dce_cap62.js:1044-1047) to run, but the WebProcess dies at pass-2 before poc_main → **deadlock, permanent crash loop.** Break it by patching the immediate **in the same run**, exactly as the main chain forwards runtime fds into ROP immediates (rop.js `store_abs` block: *"store this call's rax … into … the rdi-immediate slots of a child thread's ROP chain"* — the infrastructure already exists; PCBLAND just isn't using it).

The park's `PIPEFD` immediate sits at a computable stage KVA: the chain starts at `k = park + 0x200` (line 332); the first pair is `pop_rdi @ park+0x200`, `PIPEFD @ park+0x208`. So **`pipefd_imm = park + 0x208`**.

**Edit 1 — record the immediate slot** (dce_cap62.js:339, inside `if (PCBLAND)`): capture the address of the `PIPEFD` push, e.g. replace line 339 with
```js
const pipefd_imm = k + 8n;                       // k currently = park+0x200 (the pop_rdi slot); value slot = +0x208
push(BigInt(t2.pop_rdi)); push(BigInt(PIPEFD));  // overwritten at runtime by the pipe() store_abs below
```
(or simply compute `const pipefd_imm = BigInt(park) + 0x208n;` after the block — `park` is a Number stage VA < 2^53, exact as BigInt.)

**Edit 2 — create the owned pipe and patch both RFD and the park immediate**, placed **after** the park/`tp` build (after line 350, i.e. after the `if (PCBLAND){…}` chain and the `tp` setup) but **before** the thr_new loop (line 375), so the ROP patches the immediate before any child thread runs:
```js
if (PCBLAND) {
  // owned pipe: both ends open, empty => read() blocks in pipe_read (rbx=rpipe spills to PCB+0x30).
  // store rfd -> RFD (diag) AND -> the park chain's PIPEFD immediate (park+0x208) so EVERY child reads OUR fd,
  // not the un-owned fd 9. Must precede the thr_new spray in `c`.
  c.push(sc(SYSCALL.pipe, [], { store_abs: [RFD, BigInt(park) + 0x208n] }));
}
```
`store_abs` writes `rax`(=rfd) to those userland VAs via the same `store_rax` gadget that already writes `DIAG` (0x600300000n, mmap'd at lines 197-199); `park+0x208` is in the FontFace stage buffer (CPU-RW, same page class the ROP already writes). The build-time `9` is overwritten by the runtime rfd before the dwell elapses. Do **not** close the write end — leaving `wfd` open with an empty pipe is what makes `read` block in `pipe_read`.

This removes the fatal read-on-fd-9 **and** makes the pipe_read PCB signature appear, on run 1, with zero cross-run dependency.

### (SECONDARY — hardening, not the fix) (a) N thr_new count & reclaim density.

Reducing N is **not** a fix: N=64 hangs identically to N=256 (dce_cap62.js:22), because the kill is IPC-starvation, N-invariant. Keep N for landing rate; tune only after the pipe fix lands.

Reclaim density (finding-floodwrite-primitive.md:83-93, 202, 218): `kstack_pages == 1` ⇒ each `thr_new` kstack is one 16 KB object = exactly the freed GPU frame (`SZ=DMALEN=0x4000`), a direct `vm_page_grab` from container-0 **pool-0** (bypasses UMA magazines once `kstack_cache` drains). Landing is a flood race, `p(N) ≈ 1−(1−f)^N` for a single freed frame. The committed `RECLAIM=128` yields the cited **~40 %/fire**; solving `0.6=(1−f)^128 ⇒ f≈0.004` gives `p(96)≈32 %`, `p(64)≈23 %`, `p(32)≈12 %`. **Minimum workable ≈ 64–96** to hold ≥~25–30 % landing; below ~64 the hit-rate collapses. Recommendation: leave `RECLAIM=128` (best landing) once the pipe fix removes the hang; only trim toward ~96 if a *separate*, measured wired-memory pressure is later proven.

### (SECONDARY) (c) Split park out of the groom trigger / move the locator earlier.

If — and only if — a disambiguating test (see Next step) shows a *residual* pressure component after the pipe fix, split the single pass-2 trigger so the N-thread park spray fires in its own lightweight trigger (reuse boot.js pass 0/1, which currently only plant capture marks) and the GPU groom+read fires in pass 2 at CREDGROOM weight (proven to reach poc_main). The locator already lives in `poc_main`, after all passes; no earlier beacon is needed once the pass-2 trigger survives. This is contingency, not the primary fix.

### (SECONDARY) (d) Free JS allocations between steps.

Negligible: the arena is a fixed 256 KB buffer reset once per boot; `c` is ~160 tiny objects. No JS free will move the needle. Skip.

## 4. Does the lean/fixed version still produce the flood-landed pipe frame the locator needs? — Yes.

With the owned pipe and the runtime rfd patch, each of the N parked threads enters `read(rfd)` → blocks in `pipe_read` (0x80a10250) → `cpu_switch` spills `rbx=rpipe` into `pcb+0x30` on that thread's own 16 KB kstack (finding-floodwrite-primitive.md:21-28, 104-109). The kstack floods container-0 pool-0 and lands on the freed GPU frame at the **same ~40 %/fire** as the proven kstack recon (same carrier, 1 page/`thr_new`). The 300 ms dwell (dce_cap62.js:401) lets all N park before the GPU read. Locator B then reads, from the GPU-captured frame in `DST`, the `0x0000104c_00000000` msleep-flags cell at `F`, the pushed `rbx=rpipe` at `F+0x20`, `pageBase` via the rbp chain, and `PIPE_MTX@F-0x10` — exactly the cells FloodWrite's arb-read needs (`buffer@+0x10`, `pipe_mtxp@+0xe8`). None of the fix changes the carrier, the reclaim path, the dwell, or the frame layout; it only makes the parked threads sleep in `pipe_read` on a pipe we own instead of blocking-reading an IPC fd.

---

**Caveats.**
- fd 9 being specifically a WebKit IPC socket is **[INFERENCE, high confidence]** from the deterministic, N-invariant WebProcess kill + the un-created-pipe fact; I cannot read live console fd tables (static-only, per CLAUDE.md). The fix does not depend on the exact identity — owning the pipe is correct regardless of what fd 9 is.
- A **secondary** wired-kstack/pool-0 pressure contributor cannot be fully excluded statically, but the triangulation (§2) makes it non-primary: the select-park recon wires the same N kstacks and survives.
- `store_rax` writing the park immediate assumes PS5 kernel SMAP-off userland writes, which is already proven by every working `store_abs→DIAG` readback in the probe.

**Next step (single decisive test).** Apply **only** the PRIMARY fix (Edits 1+2), keep `RECLAIM=128`, run once. If it reaches `poc_main` and `PCBLOC` reports a `0x104c` flags cell with a KPTR at `F+0x20` → fd-9 blocking was the sole cause; ship. If it still hangs at `TRIG_PRE pass=2` → a residual pressure component exists; then apply (c) split. This one run disambiguates the entire diagnosis.
