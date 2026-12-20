# fd17 donor-freshness: root cause + reversible A/B fix

Target: PS5 14.00, probe757 fd-table UAF
File: `galberik-userland/document/en/ps5/src/poc/payload.probe757.js`
Question: why does the final fd-table realloc grab STALE donor pages (p24>=10) ~81% of the time at firstDup=17, and what is a reversible A/B that raises the fresh-page (low p24) rate.

---

## Verdict

**INCONCLUSIVE-on-kernel-internals / HIGH-confidence-on-structure.** The miss is a **free -> decisive-grow temporal gap**, not a location bug. The realign (`FD17_REALIGN`) fixed *where* the table lands (tbB small) but left the donor free (R9 `trunc0`/`trunc2`) separated from the grow that the readback actually measures (R15 `d15b`, 8192->16384) by ~4100 intervening `falloc` allocations plus an intermediate table grow. Those allocations drain the freshly-freed donor pages off the per-domain page-cache LIFO, so by R15 the grow pops stale/scattered pages (high p24). The project's own `payload.probe757.OURS.bak` already solved this exact problem ("staleness ~7") by co-locating the free with the decisive grow. The fix restores that: a default-off flag `FD17_FRESH` that relocates the donor free from R9 to immediately before the R15 decisive grow.

---

## Evidence

### 1. The free and the decisive grow are in different rounds

Current R9 (lines 691-701) — free is coupled to the **4096->8192** grow:
```
d9a (96-firstDup dups -> fd table exactly full at 4095)
mprotectCOW/GPUW (P)   ; trunc0  (FREE donor set 1)
mprotectCOW2/GPUW2(P2) ; trunc2  (FREE donor set 2)
d9b (first dup -> fd 4096 -> grow 4096->8192)
```

Current R15 (lines 722-724) — the grow the **readback** measures is **8192->16384**, with **no free** near it:
```
d15a (112-firstDup dups -> table full at 8191)
d15b (first dup -> fd 8192 -> grow 8192->16384)   <-- decisive readback grow
dupEnd ; writeCmdR3/submitR3 (GPU DMA readback) ...
```

Between the R9 free and the R15 grow:
- R9 `d9b` remainder: ~600 `falloc`s + the 4096->8192 table alloc
- R10-R14: 5 * 680 = 3400 `falloc`s
- R15 `d15a`: ~95 `falloc`s

= **~4100 allocations + one intermediate table grow** sit between the donor free and the grow whose page the beacon reports as `p24`.

### 2. The realign preserves fill (location), so it cannot fix freshness

With `P756_PRE_TOTAL = 4000` (line 39) the realign arithmetic makes both grows fire on the **first dup of the b-burst** for *both* firstDup values:

- R9: ending fd after `d9a` = `firstDup + 4000 + (96 - firstDup) - 1 = 4095` for fd14 and fd17 alike -> next dup grows at 4096.
- R15: ending fd after `d15a` = `firstDup + 4000 + 680 + 3400 + (112 - firstDup) - 1 = 8191` for both -> next dup grows at 8192.

So the realign equalizes *fill at the boundary* (hence tbB small, table located) but does nothing about the *temporal distance* from the donor free. The two concerns are orthogonal; realign addressed only the first.

### 3. p24 distribution confirms staleness, not mislocation (`host.log`, firstDup=17)

All 32 `P756F ready=1` runs in `galberik-userland/logs/host.log` are firstDup=17:

| metric | value |
|---|---|
| runs | 32 |
| p24<10 (fresh) | 4 (12.5%) |
| p24>=10 (stale) | 28 (87.5%) |
| hits (ok=1) | 3 |
| hits that were fresh | 2 (p24=0, p24=6); third was borderline p24=14 |

tbB is frequently small on the misses (tbB = 0,1,2,3,8,13 ...), i.e. the table IS located — but p24 is high (100,131,169,205,243,249,254 ...). **Located-but-stale** is the signature of a freshness/ordering problem, not a location problem. Every hit has low p24; no hit has p24>14.

### 4. The project already proved the fix ("staleness ~7")

`payload.probe757.OURS.bak` (lines 710-741) does NOT free in R9. R9 is dups-only (680). The free is in **R10**, split around the decisive boundary:
```
R10:  d10a (420 dups -> ~fd 5113, just under the 5120 grow boundary)
      mprotectCOW/GPUW + trunc0 ; mprotectCOW2/GPUW2 + trunc2   (FREE on FRESH pages)
      d10b (260 dups -> crosses 5120 -> decisive grow grabs the fresh pages)
```
Its own comment: *"420 dups -> ~fd 5113 (just under the 5120 fdgrowtable boundary); FREE the forged donors on FRESH pages; 260 dups cross the boundary so the decisive growth grabs those fresh pages"* and *"staleness ~7"*. The current MotoSquid-derived groom regressed this by moving the free back to R9 (adjacent to the *non-decisive* 4096 grow) while the readback moved to the R15 16384 table.

### 5. Why the 16384 grow cannot recycle the 8192 table's donor pages — [INFERENCE, medium]

FreeBSD `fdgrowtable` is **alloc-before-free**: it `malloc`s the new (16384) table, `memcpy`s, then frees the old (8192) table via deferred/SMR free. So the 16384 alloc cannot be backed by the 8192 table's pages; it draws from whatever is on top of the page cache at that instant. With the free ~4100 allocations in the past, the donor pages are no longer on top -> stale. This is consistent with the measured 87.5% stale and with why "move the free next to the decisive grow" is the remedy rather than any location tweak.

---

## Trace (reachability of the miss)

1. R5: shm primed with `pat`, mapped at `P756_P`/`P756_P2` (MAP_FIXED, GPU_R), lines 625-662.
2. R9: donors freed (`trunc0`/`trunc2`); `d9b` grows 4096->8192 and consumes the freshest donors into that (non-read) table.
3. R10-R14 + R15 `d15a`: ~3500 `falloc`s; each file-zone slab refill pops a page from the same per-domain cache LIFO, draining the remaining fresh donors.
4. R15 `d15b`: 8192->16384 grow — the table the readback reads. By now the LIFO top is stale -> 16384 table lands on a scattered donor page.
5. R15/R16 GPU DMA writes kfake via the `P756_P` alias and reads the table back; because the live table is not on the freshly-aliased page, candidate fds read 0 (`vals=0`).

---

## Fix: reversible A/B `FD17_FRESH` (default OFF)

Relocate the donor-free block (2x mprotect-arm + trunc) from R9 to **between `d15a` and `d15b`** in R15, so the 8192->16384 grow reclaims donors freed one `falloc` earlier (staleness ~1). This is the OURS.bak pattern applied to the current power-of-two groom.

Invariants preserved:
- **Dup totals unchanged**: only `mprotect`/`ftruncate` (non-dup syscalls) move; `d9a`/`d9b`/`d15a`/`d15b` counts are untouched. Grand total stays **8220**; `closeEnabled` (firstDup..lastDup == 8220) is unaffected.
- **Default behavior unchanged**: flag defaults false; with it off the file is byte-for-byte the current path.
- **Requires `FD17_REALIGN` on (the default)** so `d15b` still fires the grow exactly at 8192.

### Edit 1 — flag declaration

Anchor (line 10):
```
globalThis.FD17_REALIGN = (globalThis.FD17_REALIGN !== false);
```
Insert immediately AFTER it:
```js
// fd17 donor-freshness A/B (default OFF = current behavior). When ON, the donor
// free (mprotect-arm + trunc) moves from R9 to between d15a and d15b so the
// decisive 8192->16384 grow reclaims donors freed ~1 falloc earlier (OURS.bak
// "staleness ~7" pattern). Dup totals and the 8220 grand total are unchanged.
// Requires FD17_REALIGN on. Set globalThis.FD17_FRESH=true to enable.
globalThis.FD17_FRESH = (globalThis.FD17_FRESH === true);
```

### Edit 2 — R9: make the free block conditional (skip when FD17_FRESH)

Anchor (lines 695-700, the six free-block pushes between `d9a` and `d9b`):
```js
    calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW'));
    calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW'));
    calls.push(p756S(480, [q.shmFd, 0], 'trunc0'));
    calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW2'));
    calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW2'));
    calls.push(p756S(480, [q.shm2Fd, 0], 'trunc2'));
```
Replace with (wrap in `if (!globalThis.FD17_FRESH) { ... }`):
```js
    if (!globalThis.FD17_FRESH) {
      calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW'));
      calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW'));
      calls.push(p756S(480, [q.shmFd, 0], 'trunc0'));
      calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW2'));
      calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW2'));
      calls.push(p756S(480, [q.shm2Fd, 0], 'trunc2'));
    }
```

### Edit 3 — R15: insert the same free block between `d15a` and `d15b`

Anchor (lines 722-723):
```js
    calls.push({ raw: p756DupRaw(t, q.zeroFd, _d15a), tag: 'd15a' });
    calls.push({ raw: p756DupRaw(t, q.zeroFd, _d15b), tag: 'd15b' });
```
Replace with (insert the conditional free between the two pushes):
```js
    calls.push({ raw: p756DupRaw(t, q.zeroFd, _d15a), tag: 'd15a' });
    if (globalThis.FD17_FRESH) {
      calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW'));
      calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW'));
      calls.push(p756S(480, [q.shmFd, 0], 'trunc0'));
      calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW2'));
      calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW2'));
      calls.push(p756S(480, [q.shm2Fd, 0], 'trunc2'));
    }
    calls.push({ raw: p756DupRaw(t, q.zeroFd, _d15b), tag: 'd15b' });
```

That is the whole change: one flag + two guarded moves of the same six calls. Reverting = flip the flag (or it is already the default).

---

## Verification plan (operator, on-console)

1. **Control:** run with `FD17_FRESH` unset (default). Confirm identical p24/tbB/ok distribution to the current logs (no regression from the edit).
2. **Test:** `globalThis.FD17_FRESH=true` (keep `FD17_REALIGN` default on), firstDup=17. Grep `P756F ready=1` and tally p24<10 vs >=10. Success = fresh rate climbs well above the current 12.5% (target: majority p24<10) and `ok=1` rate rises.
3. Confirm `P756E` still reports `range=17..8236:8220:1` (grand total 8220, closeEnabled=1) — proves dup invariant held.
4. Sanity: `P756D2` (R9) will now print `mpc=undefined ... tr0=undefined` when the flag is on (the tags moved to R15); this is cosmetic only — the R9 handler never gated `q.stop` on those fields. The mprotect/trunc errnos can be read from R15 instead if needed.

## Caveats / open questions

- **GPU-alias coherence [NEEDS-DATA]:** the mprotect GPU-W arm now happens in R15 before the R15/R16 DMA (same as it preceded the first DMA before). The arm->DMA ordering is preserved, but whether the `P756_P` GPU alias tracks the donor pages identically when armed in R15 vs R9 can only be confirmed on-console (step 2). If the test shows fresh p24 but `vals` still 0, the alias is the next suspect, not freshness.
- The "fd14 is reliable" baseline is not present in `host.log` (all P756 runs there are fd17); it is taken from the MotoSquid/OURS.bak claim. The fix does not depend on that baseline — it restores the proven free-adjacent-to-decisive-grow ordering regardless of firstDup.
- If relocating (removing) the R9 free regresses anything subtle in R9's 4096->8192 table (not read by the exploit, but shares the groom), the lower-risk alternative is a purely **additive** variant of hypothesis (3): keep R9 as-is and, in R15 between `d15a` and `d15b`, re-grow shm to `P756_VPLEN` then re-truncate to 0 (re-free fresh donors onto the LIFO top) before `d15b`. This touches R9 zero but costs a 256-page re-alloc; prefer the relocation above unless step-1 control shows the R9 removal disturbs the groom.
