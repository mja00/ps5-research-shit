# probe714 reliability — alignment-independent fdtable hit + early abort

Scope: `galberik-userland/document/en/ps5/src/poc/payload.probe714.js` (PS5 14.00, FreeBSD‑11 kernel).
Static analysis only — no console testing. Operator applies edits by hand.
Author: AlignmentDeterminism. Angles 1 (alignment determinism) + 4 (early abort).

---

## Verdict

**The ~2% hit rate is a candidate‑fd *selection* bug, not a groom bug.** On almost every
`ready=1` run we already overwrite a **44‑entry contiguous run** of fde slots in the
located tail page, so the kernel side is primed. We then probe the wrong fd numbers.
The derivation at line ~205‑213 throws away the page index and only probes a **sparse
residue class** (fds spaced 1024 apart), so it coincides with the real overwritten fd
only ~`44/1024 ≈ 4%` of the time — which is exactly the observed `ready=1 → hit` rate.

Two self‑contained changes make **any** `tbOff` convert:

1. **Over‑provision the probe** — probe a dense strided band across the whole dup range
   so at least one probe always lands inside the 44‑fd overwritten run. Raises
   `P[hit | ready=1]` from ~4% to ~100%.
2. **Encode the slot index in the fake‑file flags** so the hit tells us *which* slot it
   landed on, letting us recover slot‑0's fd exactly (downstream rounds require
   `hitFd = slot‑0 fd`, see R18/R19 using `hitFd + k`).

Plus an **early‑abort** hook (angle 4) for the residual `ready=0` / no‑tail case so we
stop wasting ~55 rounds.

Confidence: **HIGH** on root cause and on fix #1/#2 correctness (pure arithmetic over
the leaked layout). The one unproven assumption is called out in Caveats and is covered
by the over‑provision approach rather than depended upon.

---

## Evidence / root-cause derivation

### The geometry (from the code)

- `struct filedescent` stride is **0x30**; `f_file` at `+0`, `fde_caps/rights` after.
  Confirmed by the scan stride in `p714FindTablePage` (`off += 0x30`) and by the fde‑caps
  signature `PAY0=0x20007ffffffffff`, `PAY1=0x4000000001fffff` matched at `+8`/`+0x10`
  (line 190, 199‑201).
- `fdt_ofiles[]` is preceded by the `fdescenttbl` header (`fdt_nfiles`, 4 bytes + pad),
  i.e. **fd 0's `f_file` sits 8 bytes into the allocation** — this is the `- 8` constant
  in the derivation (line 207).
- The dup fds `[firstDup .. lastDup]` are **contiguous** (`firstDup = rv('dupFirst')`
  line 988; sprays at 465/485/493/501/510/514/522/530/534; `lastDup = rv('dupEnd')`
  line 1000) and number exactly `P714_TOTAL_DUPS = 8220`.
- **Within one leaked page, consecutive 0x30‑strided entries are consecutive fd numbers**
  (a kernel page is contiguous). This is the property both the current code and the fix
  rely on.
- `q.twentyTwo = (tb.s + 43*0x30 + 8) <= P714_SZ` (line 1112). When true, the pageB write
  (line 1150‑1152) overwrites **44 consecutive fde slots** (`tb.s + i*0x30`, `i = 0..43`)
  with `kfakes[0..43]`, each pointing to a distinct fake file at `page24` offset `offs[i]`.
  So the kernel already holds a 44‑wide band of forged fds; `tb.s ≤ 0x37c0` makes this
  almost always true.

### Why the current candidate set misses

```js
// line ~205-213  (p714FindTablePage)
const cands = [];
for (let k = 0; k < 49; k++) {
  const num = k * 0x4000 + s - 8;
  if (num >= 0 && (num % 0x30) === 0) {
    const fd = num / 0x30;
    if (fd >= 0 && fd <= q.lastDup && fd < 16384) cands.push(fd);
  }
}
```

- `0x4000 ≡ 16 (mod 0x30)`. The `num % 0x30 === 0` filter therefore keeps only
  `k ∈ {k0, k0+3, k0+6, …}`, giving fds spaced `3*0x4000/0x30 = 1024` apart:
  `{fd0, fd0+1024, fd0+2048, …}` — about 16 candidates, **one per 1024 fds**.
- It **never uses the located page index `pg`**. The real fd of the overwritten entry at
  window position `(pg, s)` depends on `pg` and on the (unknown) window↔array base offset;
  the loop guesses a single residue class instead of pinning it.
- A valid candidate exists for `s ≡ 8 (mod 16)` (so `{0x8,0x18,0x28,0x38}` all produce
  candidates — confirmed by the losing example `tbOff=0x28 … vals=342:0,1366:0,…`:
  candidates **were** generated, they were just the wrong fds). So the operator's
  "`(tbOff-8)%0x30==0` required" framing is incomplete — the entries exist, they simply
  don't address the fd we actually corrupted.
- Net: the probe hits only when the real overwritten fd happens to fall in the probed
  residue class. Band width overwritten = 44; residue pitch = 1024 ⇒ `P ≈ 44/1024 ≈ 4%`,
  matching the measured `ready=1→hit` ≈ 2‑4%. **Winning `tbOff=0x8` (and `0x2a8`, same
  phase 8) are the phase whose residue class lines up; the others essentially never do.**

The fix is to stop guessing a residue class and instead guarantee intersection with the
44‑fd run, then self‑locate slot 0.

---

## Fix 1 — Over‑provision the probe (alignment‑independent hit)

**Idea:** the overwritten run is 44 *consecutive* fds `[anchorFd .. anchorFd+43]` for an
unknown `anchorFd`. A probe set with pitch ≤ 44 over `[firstDup .. lastDup]` is guaranteed
(pigeonhole) to place **exactly one** probe inside any 44‑fd window. `8220 / 44 ≈ 187`
probes — cheap in one IB (≈ 6 ROP words each ≈ 1.1k words).

### Edit 1a — add a runlen‑aware strided candidate builder

Replace the candidate loop in `p714FindTablePage` (lines ~205‑213):

```js
// BEFORE
    const cands = [];
    for (let k = 0; k < 49; k++) {
      const num = k * 0x4000 + s - 8;
      if (num >= 0 && (num % 0x30) === 0) {
        const fd = num / 0x30;
        if (fd >= 0 && fd <= q.lastDup && fd < 16384) cands.push(fd);
      }
    }
    if (cands.length === 0) continue;
```

```js
// AFTER  — dense band; pitch = P714_RUNLEN guarantees a hit inside the overwritten run.
// Keep the legacy residue fds too (they cost nothing and preserve known-good hits).
    const cands = [];
    const seen = new Set();
    const pushFd = (fd) => {
      if (fd >= q.firstDup && fd <= q.lastDup && fd < 16384 && !seen.has(fd)) {
        seen.add(fd); cands.push(fd);
      }
    };
    for (let k = 0; k < 49; k++) {
      const num = k * 0x4000 + s - 8;
      if (num >= 0 && (num % 0x30) === 0) pushFd(num / 0x30);
    }
    // Over-provision: stride the full dup range so one probe always lands in the
    // 44-fd run we overwrite via pageB. Pitch must be <= the overwritten run length.
    for (let fd = q.firstDup; fd <= q.lastDup; fd += P714_PROBE_PITCH) pushFd(fd);
    if (cands.length === 0) continue;
```

### Edit 1b — add the constants (near the other `P714_*` defs, ~line 48)

```js
const P714_RUNLEN = 44;                 // consecutive fde slots pageB overwrites when twentyTwo
const P714_PROBE_PITCH = 40;            // < P714_RUNLEN so a 44-fd window always contains one probe
```

`40 < 44` gives a 4‑fd margin so a probe still lands even if the usable run is clipped by
a page boundary or by `fd <= lastDup`. `8220/40 ≈ 206` probes.

> **Why this works for every `tbOff`:** the hit no longer depends on `s`, `pg`, or any
> base‑offset guess. As long as `ready=1 && twentyTwo` (⇒ a 44‑fd forged run exists),
> one of the strided probes is inside it. `tbOff=0x18`, `0x28`, `0x38`, `0x2a8`, anything —
> all convert identically.

---

## Fix 2 — Encode slot index so we recover slot‑0 (`anchorFd`)

Fix 1 guarantees a probe lands *somewhere* in the run, but downstream rounds need
`q.hitFd` to be **slot 0's fd** (R18 reads `hitFd+1..+17`, R19 uses `hitFd..+43` as slot
indices — lines 619‑641, 651). With all slots carrying the same `P714_FAKE_FLAGS`, a hit
mid‑run would set `hitFd` to the wrong slot and break cred read/write.

Make each fake file carry a **slot‑tagged flags value** so the returned `F_GETFL` value
identifies the slot, then set `hitFd = probedFd - slotIndex`.

### Edit 2a — tag each slot's flags (line ~1131, the `for (let i…` fake‑file loop)

```js
// BEFORE
        p714PutU32(page24, offs[i] + 0x24, P714_FAKE_FLAGS);
```

```js
// AFTER  — low byte encodes the slot index; bit 18 stays clear so FgetflExpected is monotone.
        p714PutU32(page24, offs[i] + 0x24, (P714_FAKE_FLAGS & ~0xff) | (i & 0xff));
```

`P714_FAKE_FLAGS = 0x1234567b`; `& ~0xff → 0x12345600`; slot `i` → `0x12345600 | i`.
Bit 18 (`0x40000`) is unaffected for all `i < 44`, so `p714FgetflExpected` (line 363‑367,
`((f-1) + ((f>>18)&1))`) maps slots to **distinct, strictly increasing** return values.
`offs.length = 44 ≤ 256`, so the low byte never overflows.

### Edit 2b — precompute the slot→expected map at R15 (replace line 1026)

```js
// BEFORE
    q.wantFake = p714FgetflExpected(P714_FAKE_FLAGS);
```

```js
// AFTER
    q.wantFake = p714FgetflExpected(P714_FAKE_FLAGS);       // kept for the beacon
    q.slotWant = [];                                        // index -> expected F_GETFL return
    for (let i = 0; i < P714_RUNLEN; i++) {
      q.slotWant.push(p714FgetflExpected((P714_FAKE_FLAGS & ~0xff) | (i & 0xff)) >>> 0);
    }
```

### Edit 2c — decode the slot in the R16 result handler (replace lines ~1176‑1182)

```js
// BEFORE
    const vals = []; let hit = -1;
    for (let i = 0; i < q.candFds.length; i++) {
      const val = rv('gf' + i);
      vals.push(q.candFds[i] + ':' + val);
      if (hit < 0 && val === q.wantFake) hit = q.candFds[i];
    }
    q.hitFd = hit;
```

```js
// AFTER  — match any slot's expected value, then back out slot 0's fd.
    const vals = []; let hit = -1; let hitSlot = -1;
    for (let i = 0; i < q.candFds.length; i++) {
      const val = rv('gf' + i);
      vals.push(q.candFds[i] + ':' + val);
      if (hit < 0) {
        const si = q.slotWant.indexOf(val >>> 0);
        if (si >= 0) { hitSlot = si; hit = q.candFds[i] - si; }
      }
    }
    // Guard: recovered slot-0 fd and the whole run must stay inside the dup range.
    if (hit >= 0 && (hit < q.firstDup || hit + (P714_RUNLEN - 1) > q.lastDup)) { hit = -1; hitSlot = -1; }
    q.hitFd = hit; q.hitSlot = hitSlot;
```

### Edit 2d — surface the slot in the P714F beacon (line ~1183, append fields)

Add `|slot=${hitSlot}|pitch=${P714_PROBE_PITCH}|ncand=${q.candFds.length}` to the P714F
string so the operator can see *which* slot converted and confirm the band width. Example:

```js
    p714Sync('P714F', `ready=${q.exploitReady ? 1 : 0}|p24=${q.p24pg}|tbB=${q.tbBpg}|tbOff=0x${q.tbOff.toString(16)}|slot=${hitSlot}|ncand=${q.candFds.length}|kfake=0x${q.fakeK.toString(16)}|want=${q.wantFake}|hit=${hit}|ok=${hit >= 0 ? 1 : 0}|vals=${vals.join(',')}|wc=${wc},${wcb}|rc=${rc},${rcb}|sub=${sa},${sb}|sl=${sla},${slb}|err=${err}`);
```

> Downstream rounds are **unchanged**: they already key off `q.hitFd + k`. Because
> `q.hitFd` is now always slot 0 (whatever slot the probe hit), `hitFd+1..+43` map to
> `offs[1..43]` exactly as the cred read (R18) and static R/W (R19) expect. Existing
> winning runs (probe hits slot 0, `slotIndex=0`) are unaffected: `hit = probedFd - 0`.

---

## Fix 3 — Early abort on `ready=0` / no usable table (angle 4)

With Fix 1/2, `ready=1 ⇒ hit` is ~certain, so the only remaining dead runs are
`ready=0` (no tail page / no fde page found). Today those still walk R16→R71 (~55 round
trips, ~55s) doing nothing (R16/17/18/19 all early‑return on `!exploitReady`). Detect the
failure at R15 and signal an immediate in‑page re‑groom instead.

### Edit 3a — set a retry flag at the end of the R15 result handler (after line 1168, the
`else note = \`no-tail-or-tb …\`` branch and before the P714E sync at 1169):

```js
    } else note = `no-tail-or-tb tails=${c1.tails.length} tb=${tb ? 1 : 0}`;
    // ── add ──
    q.regroom = !q.exploitReady || q.candFds.length === 0 || q.tbBpg < 0;
    if (q.regroom) p714Sync('P714R', `reason=${!q.exploitReady ? 'ready0' : (q.candFds.length === 0 ? 'nocand' : 'notb')}|tails=${c1.tails.length}|c2cap16k=${c2.cap16k.length}|firstDup=${q.firstDup}|lastDup=${q.lastDup}`);
```

### Edit 3b — make R16 and later builders skip immediately when `regroom`

R16/17/18/19 builders already `return [p714E()]` on `q.stop || !q.exploitReady`. Add
`|| q.regroom` to those guards (lines 549, 575, 587, 650) so no GPU submits happen on a
dead groom:

```js
// e.g. line 549
    if (q.stop || !q.exploitReady || q.regroom) return [p714E()];
```

### Edit 3c — the in‑page retry loop (coordination with `MultiShotGroom`)

The actual "reset `POC_ROUND` back to the groom start and re‑spray without a page reload"
loop is `MultiShotGroom`'s scope. My hook hands them a clean trigger:

- **Signal:** `q.regroom === true` after R15 (and the `P714R` beacon).
- **Rewind target:** re‑enter at **R8** (first `dupPreEnd` round) — R0‑R7 are one‑time
  fd/mmap/GPU setup and must *not* repeat; R8 onward re‑sprays dups and re‑leaks.
- **State that MUST reset before a re‑groom pass** (mirror of `q.*` cleared at line 320‑322):
  `q.exploitReady, q.regroom, q.p24pg, q.tbBpg, q.tbOff, q.candFds, q.hitFd, q.hitSlot,
  q.twentyTwo, q.pageBOrig` — and the dup counters `q.firstDup/q.lastDup/q.preEndFd` are
  re‑read by the R8/R15 handlers, so no manual reset needed there.
- **fd pressure:** a re‑spray without closing the prior 8220 dups will exhaust the fd
  table. The cleanup/close path (`P714_CLOSE_PER_ROUND`, line 933) must run the
  `[firstDup..lastDup]` close band **before** the next spray, or the pre/post dup totals
  must be retuned per in‑page attempt. Flag this to `MultiShotGroom` as the gating detail.

(If `MultiShotGroom` cannot land the rewind, Fix 3a/3b alone still save the ~55 wasted
round trips by turning them into bare `errno` no‑ops, shrinking a dead run from ~60s to
roughly the R0‑R15 setup time.)

---

## Quantification

| tbOff (phase) | old candidate fds | old result | with Fix 1+2 |
|---|---|---|---|
| 0x8  (phase 8)  | `{0,1024,2048,…}` incl. real slot‑0 ≈4% of time | ~hit (winning) | **hit** |
| 0x18 (phase 24) | `{683,1707,…}` real fd not in class | miss | **hit** |
| 0x28 (phase 40) | `{342,1366,2390,…}` (losing example) | miss | **hit** |
| 0x38 (phase 8)  | `{…}` wrong page's slot‑0 | miss | **hit** |
| 0x2a8 (phase 8) | aligned by luck | ~hit | **hit** |

- Old `P[hit | ready=1] ≈ runlen/pitch = 44/1024 ≈ 4%`.
- New `P[hit | ready=1] ≈ 1.0`: pitch `40 < runlen 44` ⇒ a probe is always inside the run,
  and Fix 2 recovers slot 0 regardless of which slot the probe struck.
- Net run hit rate goes from `P[ready=1]·4%` to `≈ P[ready=1]·100%`. With the operator's
  figure of ~1 in several runs reaching `ready=1`, this is the dominant multiplier.
- Cost: `~206` extra `fcntl(F_GETFL)` syscalls in the R16 IB (≈ +1.2k ROP words). One IB,
  no extra GPU submit, no extra round. No change to time‑per‑run except the single R16 IB
  growing modestly.
- Angle 4: dead (`ready=0`) runs drop from ~60s to the R0‑R15 setup cost (or to a fast
  in‑page re‑groom once `MultiShotGroom` wires the R8 rewind).

---

## Caveats / open questions

1. **The one unproven assumption is *avoided*, not relied on.** I did not confirm whether
   the GPU leak captures the fdtable's physical pages in fd order or scattered. The old
   formula implicitly assumed order+alignment; the ~4% match to `runlen/pitch` is strong
   evidence it does **not** hold. Fix 1 makes no ordering/alignment assumption *across*
   pages — it only uses the (always‑true) within‑page contiguity, so it is correct either
   way. This is deliberate robustness over cleverness.
2. **`!twentyTwo` fallback.** If `tb.s > 0x37c0`, only slot 0 is overwritten (run length 1)
   and a pitch‑40 band would usually miss. This is rare (scan tends to pick low‑offset
   pages) and already gates out R17‑R19 (`q.twentyTwo` checks). If it shows up in beacons,
   extend the overwrite run toward the page start (write slots at `tb.s - i*0x30` for the
   entries the scan already confirmed as dups below `tb.s`) to restore a wide run — but
   do **not** overwrite below the first confirmed `(realFp,PAY)` entry.
3. **`hit + 43 <= lastDup` gate (R19, line 651).** Over‑provision can select an
   `anchorFd` near `lastDup`. Edit 2c already rejects a run that would spill past
   `lastDup`, so R19's gate stays satisfied for any reported hit.
4. **basePath fast path** (line 1044‑1051) hardcodes `cands:[14]` for a cap16k page; it is
   untouched. If it ever fires it still works (slot‑0‑at‑fd‑14 case). The new band only
   augments the normal `p714FindTablePage` path.
5. **Flags value collisions.** Slot tags occupy the low byte only; `P714_FAKE_FLAGS`'s
   other bits (incl. the bit‑18 term) are preserved, so `p714FgetflExpected` returns 44
   distinct values and `indexOf` is unambiguous. Verified against the transform at
   line 363‑367.

---

## Decisive next step

Apply Edits 1a/1b + 2a/2b/2c/2d, re‑run, and read **`slot=` in P714F** across ~20 runs:
every `ready=1` run should now report `ok=1` with `slot` taking varied values (proving
the band is catching off‑phase hits), and `tbOff` should no longer correlate with success.
If any `ready=1` run still shows `ok=0`, the single remaining suspect is `twentyTwo=0`
(Caveat 2) — check the `twentyTwo` field in the same beacon.
