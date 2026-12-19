# GPU-DMA write regression — DMA_WRITE_MISS root cause (2026-12-15)

## VERDICT (high confidence, code-proven)
The validated GPU-DMA write did **not** regress in its *kernel* mechanism (COW/unwire, set_attr flip,
stale-PTE reclaim are all intact). It regressed in **userland fd plumbing**: the write-submit ioctl
`iocw` is executed against **literal fd 0**, not the `/dev/gc` fd, so the write packet is **never
submitted to the GPU**. The read-submit ioctl `ioc` still gets the gc fd, so the GPU READ works
(reclaim/kptrs visible ~33%) while the WRITE silently no-ops → `GKPTR_WRITE=DMA_WRITE_MISS, val=0`.

This is a **wrong-fd bug** (the assignment's hypothesis #3 family), introduced by the `TERMTEST`
short-circuit added to the gc-fd `forward` list this session. It is a one-line fix.

File: `galberik-userland/document/en/ps5/src/poc/dce_cap62.js`.

---

## The bug (exact lines)

`poc_run()` builds the two GPU submits with a **placeholder fd 0** and relies on the `forward`
mechanism to patch the real gc fd into `arg[0]` at runtime:

```
411  const iocw = sc(SYSCALL.ioctl, [0, 0xc0108102, argw]);   // WRITE submit (CMDW)  -> arg0 placeholder = 0
413  const ioc  = sc(SYSCALL.ioctl, [0, 0xc0108102, arg]);    // READ  submit (CMD)   -> arg0 placeholder = 0
414  const fwd = (TERMTEST && DOFIRE) ? [{ to: ioc, arg: 0 }]              // fire plant-split: read only (plant->BATCH2)
415            : TERMTEST ? [{ to: ioc, arg: 0 }]                          // <-- BUG: swallows WRITEPATH=true
416            : WRITEPATH ? [{ to: iocw, arg: 0 }, { to: ioc, arg: 0 }]   // never reached when TERMTEST=true
417            : [{ to: ioc, arg: 0 }];
418  c.push(sc(SYSCALL.open, [gcpath, O_RDWR, 0], { forward: fwd }));
...
582  if (WRITEPATH) c.push(iocw);   // WRITE submit IS pushed and executed
583  ... c.push(ioc);               // READ submit
```

Current live config: `WRITEPATH=true, TERMTEST=true, DOFIRE = SLIDE!==0n && !PCBLAND` and
`PCBLAND=true` ⇒ **`DOFIRE=false`**. Evaluating `fwd`:

- `(TERMTEST && DOFIRE)` = `(true && false)` = **false**
- `TERMTEST` = **true** ⇒ `fwd = [{ to: ioc, arg: 0 }]`  — **only `ioc` is forwarded the gc fd.**

`iocw` is **not** in the forward list, so its `arg[0]` stays the literal `0` it was built with
(confirmed in `native/rop.js:93-97`: `forward` patches only the named consumer's arg immediate; an
un-named call's immediate is left untouched). Line 582 then executes
`ioctl(0, 0xc0108102, argw)` → fd 0 (WebProcess stdin / whatever currently sits at 0 — **not**
`/dev/gc`) → kernel returns `ENOTTY`/`EBADF`, the PM4 DMA_DATA write packet is **never queued to the
GPU ring**. Result: no write occurs; readback `DST[WOFF]` is 0 ⇒ `DMA_WRITE_MISS`. No crash (the
stray ioctl is a harmless no-op), matching the observed "val=0, console fine."

### Why this is a *regression* (not a never-worked)
The validated 5/5-write run (finding-gpuw-reclaim-conflict, 2026-12-13) was built on/near the committed
HEAD (`41239df`). HEAD's forward list had **no `TERMTEST` branch**:

```
HEAD:169  const fwd = WRITEPATH ? [{ to: iocw, arg: 0 }, { to: ioc, arg: 0 }] : [{ to: ioc, arg: 0 }];
```

i.e. with `WRITEPATH=true` it forwarded the gc fd to **both** `iocw` and `ioc` → the write submit hit
`/dev/gc` → the write landed. The two `TERMTEST ?` branches added this session (for the
`DOFIRE`/plant-split fire path) are evaluated **before** the `WRITEPATH` branch and unconditionally
drop `iocw`, silently breaking the non-fire WRITEPATH sentinel write. The stale comment on line 410
("One gc fd forwarded to **both** ioctls") still describes the HEAD behavior and corroborates the
regression point.

---

## Assignment checklist

### 1. COW TRIGGER — OK, no explicit CPU-write needed (NOT the cause)
Setup order (lines 282-284): `mmap(P, PROT_READ|GPU_R, MAP_PRIVATE)` → `mlock(P)` →
`mprotect(P, PROT_RW|GPU_R)`. There is **no** `st(P,…)` CPU store anywhere (grep-confirmed), and none is
required: `P` is **mlock'd (USER_WIRED)** *before* the write-adding mprotect, and a wired page cannot
lazy-fault, so `vm_map_protect_range` performs the COW **eagerly** —
`vm_map_copy_entry_clone 0x80915650` (`vm_fault_copy_entry`) allocates copy object B,
`vm_page_unwire`s O's page, wires B — dropping O's only wire. `ftruncate(0)` (line 290) then frees the
now-unwired page to pool-0, where the thr_new kstack reclaims it
(`vm_thread_new 0x80743450 → vm_page_grab 0x80db7990`, container-0 pool-0). This is the
taint-mechanism §3 "VGPUW=false COW clone unwire" path, and is **empirically proven live**: the GPU
READ returns `kptrs>0` (~33%), which is impossible unless the page was freed **and** reclaimed by a
kstack. So the COW/unwire/free/reclaim chain is working; it is not the miss.
(Caveat: this relies on `mlock` succeeding and the entry being NEEDS_COPY at mprotect time — both hold:
`MAP_PRIVATE` at line 272, `mlock` at 283 before the write-add at 284.)

### 2. FLIP ROUTING — OK, routes to set_attr attr-only (NOT the cause)
Line 407 `mprotect(P, SZ, PROT_RW|GPU_R|GPU_W)`: cur prot `0x13` → new `0x33`. In
`vm_map_protect_range 0x804d4170` (taint §4): `(new^cur)&0x30 = 0x20 ≠ 0` enters the GPU branch; the
entry is already GPU-wired (`entry+320 & 0x20` set at insert) so **no re-wire**; the write was already
established at line 284 so **no COW clone fires in this call** ⇒ `v109=1` ⇒ the full
`gbase_gvmsw_unmap`+`vm_map_gvmsw_map_range` remap is **skipped** ⇒ `cur&0x30=0x10≠0` ⇒
`gbase_gvmsw_set_attr` (off_…81CD67A8[4], **attr-only**, stale phys preserved). Routing is correct and
unchanged from the validated run. Proof it is effective: the READ via the same P PTE returns the
reclaimed kstack (kptrs>0), so the stale PTE still points at the reclaimed frame — a full remap would
have re-resolved phys to copy B and the read would show B's data/zeros, which it does not.
(If the fd fix below still shows a miss on kptrs>0 runs, *then* suspect GPU-TLB staleness of the W bit —
see fix #3 — but the fd bug fully accounts for the current 0/5 and must be fixed first.)

### 3. PIPE-PARK PERTURBATION — the fd bug IS here (the real cause); pipe/pool effects are secondary
- **GPU ioctl fd**: as above, `iocw` runs on **literal fd 0**, not gc. This is the collision the
  assignment flagged — though the mechanism is the `TERMTEST` forward short-circuit, not a `pipe()`
  stealing fd 0. (For the record, in BATCH1 the gc fd is obtained by a fresh `open(/dev/gc)` at line
  418 and distributed by `forward`, so even with PCBLAND's `pipe()` churn the *read* fd is always
  correct; only the *write* fd is dropped.)
- **shm fd (fd 0 placeholders at lines 271-273)**: these `ftruncate/mmap(fd=0)` are patched by `shmfwd`
  with the real shm fd (line 276 `forward: shmfwd`), so the shm path is fd-safe regardless of PCBLAND.
- **Reclaim-pool / park perturbation (secondary)**: PCBLAND replaced the block-forever
  `select(0,NULL…)` recon park with `read(PIPEFD,…)` on an empty pipe, created one extra park `pipe()`
  (line 325), and raised the settle dwell 100ms→300ms. These can shift the reclaim rate (observed
  50%→33%) by having the pipe/pipe-buffer allocs compete for the freed frame, but they do **not** gate
  write *landability*: the write misses even on the kptrs>0 runs, which is explained entirely by the
  wrong-fd no-submit, not by reclaim. (`PIPE_DRAIN=100` spray is under `PIPEGROOM=false` and does not
  run; PCBLAND itself only rewrites the park ROP chain + adds the single park pipe.)

### 4. RANKED FIX LIST

**#1 — THE FIX (do this; one line).** Forward the gc fd to the write submit whenever `iocw` is actually
submitted. Replace the `fwd` ternary (lines 414-417) so the `WRITEPATH` case is reached under
`TERMTEST`:

```js
const fwd = (TERMTEST && DOFIRE) ? [{ to: ioc, arg: 0 }]                        // fire: plant moves to BATCH2
          : WRITEPATH            ? [{ to: iocw, arg: 0 }, { to: ioc, arg: 0 }]  // sentinel write + read
          :                        [{ to: ioc, arg: 0 }];                        // leak/read-only
```
(Equivalently: delete the `: TERMTEST ? [{ to: ioc, arg: 0 }]` middle branch — it is redundant with the
final `[{ to: ioc, arg: 0 }]` fallback for the `WRITEPATH=false` leak pass, and it is the exact line
that swallows `WRITEPATH=true`.) This restores the HEAD/validated behavior (both ioctls forwarded) for
the current `WRITEPATH=true, TERMTEST=true, DOFIRE=false` config, while leaving the
`TERMTEST && DOFIRE` fire path untouched (its real plant submits `iocW`/`iocW2` keep their own
`open(/dev/gc){forward…}` in `poc_run2`, lines 697). Expected result: write lands on the ~33-50% of runs
where `kptrs>0`, i.e. 8-byte-granular kernel-kstack write reinstated.

**#2 — defensive (optional, prevents recurrence).** Make the placeholder non-functional so a dropped
forward fails loudly instead of silently hitting fd 0: build `iocw`/`ioc` with `arg[0] = -1` instead of
`0`, so an un-forwarded submit returns EBADF visibly rather than no-op'ing against stdin. (Pure
hardening; #1 is the actual fix.)

**#3 — only if a miss persists on kptrs>0 runs AFTER #1 (GPU-TLB W-staleness).** If, with the fd fixed,
the write still misses while the read shows a reclaimed kstack, the GPU TLB is caching the pre-flip
R-only PTE for P (set_attr rewrites the PTE in RAM but may not invalidate the GPU TLB — this is the
"set_attr needs a pass to propagate" effect the `PCBWRITE` path was built around). Then split
flip→write across passes like `PCBWRITE` does: keep the `LATEGPUW` flip in BATCH1 (line 407) but move
`iocw` to `poc_run2`/BATCH2 (after a nanosleep GPU-settle), so a GPU context cycle flushes the TLB
between the flip and the write. Do **not** pursue this before #1 — the current 0/5 is the fd no-submit,
not TLB.

**#4 — reclaim-rate recovery (orthogonal, not the write miss).** If the 50%→33% reclaim drop matters,
reduce PCBLAND's frame competition: drop the extra park `pipe()` back to the block-forever
`select(0,NULL…)` recon park for pure write validation, or keep the 300ms dwell but ensure the
thr_new spray (RECLAIM=128) still runs (it does: `!CREDGROOM && !PIPEGROOM && !SKIP_THRNEW`). This only
changes HOW OFTEN a kstack wins the frame, not whether the write lands on the winning runs.

---

## One-line summary for Main
`iocw` (GPU write submit) executes on **literal fd 0**, not `/dev/gc`: the `TERMTEST ? [{to:ioc}]`
branch added to the `forward` list (dce_cap62.js:415) short-circuits before the `WRITEPATH` branch and
drops the write ioctl from the gc-fd forward. The write packet is never submitted → `DMA_WRITE_MISS`,
while the (correctly-forwarded) read still shows reclaim. Fix: reorder `fwd` so `WRITEPATH` forwards
`iocw`+`ioc` under `TERMTEST` (lines 414-417). Kernel COW/flip/reclaim mechanism is intact and proven.
