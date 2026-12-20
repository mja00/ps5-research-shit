# firstDup=17 table-location fix — why `tbB=-1` dominates and a reversible A/B

**Scope:** probe757 fd-table UAF groom, the P756F `tbB=-1` failure at firstDup=17.
**Status:** SPEC ONLY. Console cannot validate until the loader re-lands. The live
`payload.probe757.js` is MotoSquid-proven and the operator is grinding on it —
do **not** edit it in place. Apply the A/B below behind a default-OFF flag only
when ready to measure.

---

## 0. Headline (this reframes the problem)

`tbB=-1` does **not** mean "the fd table was not located." The beacon only
*assigns* `q.tbBpg` (and `q.p24pg`) inside

```js
let tb = p756FindTablePage(c2, q);   // finds the live fd-table page
...
if (tails.length > 0 && tb) { q.tbBpg = tb.pg; q.p24pg = tail.pg; ... }
else note = `no-tail-or-tb tails=${c1.tails.length} tb=${tb ? 1 : 0}`;
```

So `tbB` stays at its default `-1` whenever **`tails.length === 0`**, *even when the
table page was found*. Parsing the P756E `note` over the full `host.log`
(124 firstDup=17 attempts):

| outcome | note | count | share |
|---|---|---|---|
| **LOCATED** (tail+table) | `note=kBase=…` | 19 | 15% |
| table found, **tail missing** | `tails=0 tb=1` | 65 | 52% |
| neither found | `tails=0 tb=0` | 33 | 27% |

`tails === 0` in **100%** of the 105 failures, and the **table (`tb`) is actually
found in 65 of them** (68% of all runs find the table: 19+65 of 124). The real
bottleneck at firstDup=17 is the **TAIL donor page**, not the table. The task's
instinct ("the fdtable TAIL/donor page is NOT LOCATED") is exactly right; the
beacon just mislabels it as a table miss.

---

## 1. What `tbB` / `p24` mean, and the two reclaims

`c1 = p756Scan(P756_P-window)`, `c2 = p756Scan(P756_P2-window)` read back, via GPU
DMA, the physical pages that originally backed the two mlock'd shm windows (256
pages each = 512 donor pages). `ftruncate(…,0)` at R=9 frees those shm pages; the
GPU PTEs are **not** torn down, so DMA still reads whatever the kernel now puts in
those physical pages. Two distinct captures must both appear in the window:

- **table page (`tb`, → `tbB`)** — `p756FindTablePage` scans c2 for a page whose
  0x30-stride slots carry the dup'd fde pattern `PAY0/PAY1` (≥30 matching slots).
  The live 16384-entry fd table is ~48 contiguous pages, so it intersects the
  512-page window easily → **found 68%**. When found it is clean: `tbCnt=341/341`.
- **tail page (`p24`, → `p24`/`kBase`)** — `p756Scan` tags a page as a tail iff
  `pz >= 2040` (≈all-zero) **and** `(u64 @ +8)` is a page-aligned dmap pointer in
  `[0xffffff80_00000000, 0xffffffc0_00000000)`. That pointer is `kBase`; the fake
  `struct file` objects are written at `k24 = kBase + 24*0x4000` and DMA'd to the
  window at `p24pg`. This is a **single** qualifying free page and lands only
  **~15%** of the time. All 19 located tails are at `off:8`, `z2046` — a real,
  tight signature (a freed in-item-linked UMA page captured in the window),
  **not** a scan artifact.

### Scan-widening is a dead end (ruled out with data)
The `tails=0 tb=1` runs do contain dmap-range (`0xffffff80…`) pointers, but only at
offsets like `0x230`/`0x2a8` on **densely-populated** pages (e.g. p71 carries a
dozen pointers) — live kernel structs, not clean donors. Loosening the offset,
the `pz>=2040` threshold, or the dmap range would hand the exploit a **wrong
kBase on a non-zero page** → wrong fake-object VA → miss or panic. The qualifying
pages genuinely are not being captured; the fix must live in the **groom**, not
the scan.

---

## 2. Root cause of the tail miss: two dup bursts hard-code firstDup=14

The groom is tuned so that the **table-grow that reclaims a freshly-freed donor
happens exactly at a power-of-two nfiles boundary**. Two *small* dup bursts end
precisely on a boundary; every other burst is a large 680-multiple (phase-
insensitive to ±3). Cumulative dups (dupFirst counts as one):

- `P756_PRE_TOTAL = 4000` dups through R8.
- **R9 `d9a=82`**, then `trunc0/trunc2` free the donors, then `d9b=598`.
  Highest fd after `d9a` = `firstDup + 4000 + 82 − 1`.
  - firstDup **14** → **4095** ⇒ nfiles = **4096** *exactly full* at the free.
    `d9b`'s first dup then grows 4096→8192, reclaiming the just-freed donor.
  - firstDup **17** → **4098** ⇒ the 4096→8192 grow already fired **3 dups
    before** the `trunc` → the grow runs on non-free pages; free and grow are
    **decoupled**.
- **R15 `d15a=98`**, then `d15b=41`, then the PM4 read-back (the moment c1/c2 are
  captured). Cumulative before `d15a` = `4000+680+3400 = 8080`.
  Highest fd after `d15a` = `firstDup + 8080 + 98 − 1`.
  - firstDup **14** → **8191** ⇒ nfiles = **8192** *exactly full*; `d15b` grows
    8192→16384, reclaiming fresh donors, which is what the R15 scan then sees.
  - firstDup **17** → **8194** ⇒ the 8192→16384 grow fired **3 dups early**,
    decoupled from the donor pool again.

The two constants literally are `d9a = 96 − firstDup` and `d15a = 112 − firstDup`
evaluated at firstDup=14 (`96−14=82`, `112−14=98`). Two independent constants both
landing on the 4096 and 8192 boundaries at firstDup=14 is not a coincidence — it
is the alignment MotoSquid tuned. The LESSON doc notes he made all *bounds*
relative to the measured firstDup; these two **absolute dup counts are the one
place the +3 baseline still leaks in**, and the SQLite heap perturbation adds
noise on top of the already-decoupled grow.

**Why this specifically starves the tail:** when the grow is aligned to the free,
the kmem reclaim pulls freshly-freed donors cleanly and leaves the remaining
freed donors sitting in-item-linked on the free list → a qualifying tail page
lands in the window (firstDup=14 is MotoSquid-reliable). At firstDup=17 the grow
consumes/scatters donors 3 dups out of phase, so a clean linked tail page rarely
survives into the window — matching `tails=0` in 100% of failures while the big
contiguous table still shows up 68% of the time.

---

## 3. Kernel-zone note (point 3): bigger table does NOT help

Per RELIABILITY-nonracy-kernel-rw.md §3: `size > 0x10000` bypasses the shared
power-of-two malloc buckets and comes page-granular from `kmem_malloc`. The 8192
table (`sz = 48*8192+24 = 393240`) and the 16384 table (`sz = 786456`) are **both
already > 0x10000**, i.e. already page-granular. The doc's "jump over KMEM_ZMAX
(nfiles≥1408)" hardening is **already satisfied** by this groom — growing larger
buys nothing here. The failure is not shared-bucket contention on the table (the
table lands 68%); it is **phase** between the donor-free and the page-granular
regrow. So the lever is timing, not size.

---

## 4. The A/B change — realign the two boundary bursts to the measured firstDup

**One change, additive, default-OFF (byte-identical to MotoSquid when off),
grand-total-invariant** (keeps `P756_TOTAL_DUPS = 8220`, so `lastDup`,
`cnt === P756_TOTAL_DUPS`, `closeEnabled`, and every firstDup-relative bound are
unchanged). It only shifts the *intra-round phase* of `d9a/d9b` (R9) and
`d15a/d15b` (R15) so the grow again fires immediately after the donor-free at
**any** firstDup.

### Edit 1 — add the flag (near `P756_ROUNDS`, after line 4)

```js
// A/B (default OFF = MotoSquid-exact). d9a/d15a hard-code firstDup=14
// (96-14=82, 112-14=98); at 17 the donor-free/table-grow decouple by +3 and the
// tail donor stops landing. When ON, realign both boundary bursts to the
// MEASURED firstDup, keeping each round's dup total (and the 8220 grand total).
globalThis.FD17_REALIGN = globalThis.FD17_REALIGN || false;
```

### Edit 2 — R9 block (lines 682 and 689)

Replace:
```js
    calls.push({ raw: p756DupRaw(t, q.zeroFd, 82), tag: 'd9a' });
```
...and the later...
```js
    calls.push({ raw: p756DupRaw(t, q.zeroFd, 598), tag: 'd9b' });
```
with (compute `d9a` once at the top of the `if (R === 9)` block, right after
`const calls = [];`, then use it for both):
```js
    const d9aRealign = (globalThis.FD17_REALIGN && q.firstDup > 0 && q.firstDup < 96);
    const d9a = d9aRealign ? (96 - q.firstDup) : 82;   // =82 at fd14, =79 at fd17
    const d9b = 680 - d9a;                             // =598 at fd14, =601 at fd17 (R9 total fixed at 680)
```
```js
    calls.push({ raw: p756DupRaw(t, q.zeroFd, d9a), tag: 'd9a' });
```
```js
    calls.push({ raw: p756DupRaw(t, q.zeroFd, d9b), tag: 'd9b' });
```

### Edit 3 — R15 block (lines 705–706)

Replace:
```js
    calls.push({ raw: p756DupRaw(t, q.zeroFd, 98), tag: 'd15a' });
    calls.push({ raw: p756DupRaw(t, q.zeroFd, 41), tag: 'd15b' });
```
with:
```js
    const d15aRealign = (globalThis.FD17_REALIGN && q.firstDup > 0 && q.firstDup < 112);
    const d15a = d15aRealign ? (112 - q.firstDup) : 98;  // =98 at fd14, =95 at fd17
    const d15b = 139 - d15a;                             // =41 at fd14, =44 at fd17 (d15a+d15b fixed at 139)
    calls.push({ raw: p756DupRaw(t, q.zeroFd, d15a), tag: 'd15a' });
    calls.push({ raw: p756DupRaw(t, q.zeroFd, d15b), tag: 'd15b' });
```

### Resulting values
| firstDup | d9a | d9b | d15a | d15b | grand total |
|---|---|---|---|---|---|
| 14 (flag off or on) | 82 | 598 | 98 | 41 | 8220 |
| 17 (flag **on**) | 79 | 601 | 95 | 44 | 8220 |

`q.firstDup` is set at R=1 processing (`q.firstDup = rv('dupFirst')`), so it is
available when R9/R15 build. The `>0 && <96/<112` guards fall back to MotoSquid's
exact constants if firstDup is unmeasured or out of range (no negative/zero dup
counts, no total drift).

### Expected effect
Restores the firstDup=14 free↔grow phase at firstDup=17: the R15 grow→16384
reclaims freshly-freed donors and leaves a clean linked tail page in the window
again → `tails>0` recovers toward MotoSquid's clean-console rate, lifting the
real LOCATED rate (currently 19/124 ≈ 15%). The table already lands 68%, so
recovering the tail is the whole gap.

---

## 5. How to verify on-console

1. Default run (`FD17_REALIGN=false`): confirm byte-identical behavior — same
   `d9a=82 … d9b=598 … d15a=98 … d15b=41`, same beacons. (Regression guard.)
2. Set `globalThis.FD17_REALIGN = true` before the probe runs. Over **≥30**
   firstDup=17 attempts, parse P756E notes:
   - `located = count(note starts "kBase=")`, `tailMiss = count("tails=0 tb=1")`,
     `both = count("tails=0 tb=0")`.
   - Success metric = **located / total** (equivalently `tails>0` rate). Target:
     materially above the ~15% baseline.
3. Sanity: `lastDup` must stay 8236 and `range=…:8220:1` (total invariant intact);
   if either drifts, the per-round totals were not preserved — revert.

### Zero-risk observability add-on (not the A/B; apply anytime)
Report `tbB` whenever the **table** is found, independent of the tail, so the
operator can see the real split instead of a blanket `tbB=-1`. In the P756E/P756F
emit, set `q.tbBpg = tb ? tb.pg : -1;` *before* the `if (tails.length>0 && tb)`
gate (leave the exploit build fully gated on `tails.length>0 && tb` as now). This
only changes the beacon, never the groom, and surfaces the 68%-table / 15%-tail
reality that this whole finding rests on.
