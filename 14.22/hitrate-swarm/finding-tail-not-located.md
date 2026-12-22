# firstDup=17 tail-not-located: beacon correction, root cause, and reversible groom A/B

Scope: static analysis of `galberik-userland/document/en/ps5/src/poc/payload.probe757.js`, the 25-run cohort in `data.md`, and the matching raw beacons in `galberik-userland/logs/host.log`. No console run was performed.

## Verdict

1. **The literal `ready=1, p24=-1, tbB=-1` premise is impossible in this source.** `q.exploitReady`, `q.p24pg`, and `q.tbBpg` are all set in the same `tails.length > 0 && tb` branch. Every double-`-1` row in the supplied cohort is actually **`ready=0`**. The raw cohort matched `host.log` P756F lines 397474–422821: 13 double-`-1` rows, all `ready=0`; the other 12 rows are `ready=1`.
2. **`tbB=-1` does not prove that `p756FindTablePage` failed.** `q.tbBpg` is assigned only inside the tail-and-table gate. In the 13 double-`-1` runs, P756E shows:
   - 7: tail missing, table found (`tails=0 tb=1`);
   - 5: both missing (`tails=0 tb=0`);
   - 1: tail present, table missing (`tails=1 tb=0`).

   Thus the dominant located-rate loss is a missing qualifying donor/tail page, not a too-narrow P2 table-page range.
3. **Do not shift the dump by `firstDup-14` and do not loosen the tail signature.** `p756Scan` examines all 256 pages in each window. Its tail test (mostly zero, page-aligned dmap pointer at `+8`) has no fd14 dependency, and 12 firstDup=17 runs in this same cohort match it successfully. `p756FindTablePage` also examines all 256 c2 pages and uses the dup'd fde rights signature, not an fd14 offset. `p24` is a physical donor-window page index, not an fd number, so a +3 fd shift cannot move it by three pages. Loosening the zero/offset/pointer requirements risks selecting a live kernel page and deriving a wrong `kBase`.
4. **FD17_REALIGN has the correct boundary arithmetic, but it does not address donor freshness.** It places the R9 free immediately before the 4096→8192 grow and places the R15 8192→16384 grow immediately after `d15a`. The donor free nevertheless remains in R9, **4096 dup calls before the decisive R15 grow**. The already-implemented `FD17_FRESH` move is the appropriate reversible located-rate fix: free both donor sets between `d15a` and `d15b`, so the first `d15b` dup grows the table immediately after the free.
5. `P756_WIDEN_SCAN` is unrelated to this failure. It only adds R16 `F_GETFL` candidate fds after a table and tail have already been found; it cannot turn `p24=-1` into a located run.

## Evidence

### The beacon gates table reporting on tail success

At R15:

```js
let tb = p756FindTablePage(c2, q);
// ...optional basePath override...
if (tails.length > 0 && tb) {
  const tail = tails[0];
  const p24pg = tail.pg;
  q.p24pg = p24pg; q.tbBpg = tb.pg; q.tbOff = tb.s; /* ... */
  // ...
  q.exploitReady = true;
} else note = `no-tail-or-tb tails=${c1.tails.length} tb=${tb ? 1 : 0}`;
```

P756F subsequently prints `ready=${q.exploitReady ? 1 : 0}`, `p24=${q.p24pg}`, and `tbB=${q.tbBpg}`. Therefore:

- `ready=1` implies both values were assigned and are nonnegative;
- `ready=0, tbB=-1` can mean “table found but tail missing”;
- the actual located metric is `ready=1` / `p24>=0`, corroborated by P756E `note=kBase=...`, not `tbB>=0` alone.

For example, raw P756E line 401609 says `note=no-tail-or-tb tails=0 tb=1`; the following P756F line 401616 is `ready=0|p24=-1|tbB=-1`. The table was found.

### The scan is not fd14-specific

`p756Scan` loops `pg = 0 .. P756_PAGES-1` (`P756_PAGES=256`) and accepts a tail only when:

```js
tail8 !== null && pz >= 2040 &&
tail8 >= 0xffffff8000000000n && tail8 < 0xffffffc000000000n
```

where `tail8` is the page-aligned dmap-range qword at offset 8. Every located tail in the supplied firstDup=17 cohort has `off:8` and `z2046`; the signature works at fd17 when the page is present.

`p756FindTablePage` likewise scans all 256 c2 pages, finds the `0x30` fde phase using `PAY0/PAY1`, and requires at least 30 matching entries with the same `fp`. Its generic candidate filter uses `q.firstDup` and `q.lastDup`. There is no scanned-page origin of 14 to realign.

There **is** a separate hard-coded fd14 bug in the later `basePath` override (below), but it affects candidate selection after location; it does not explain the 13 double-`-1` rows.

### FD17_REALIGN math and the remaining 4096-dup staleness window

`P756_PRE_TOTAL=4000`, including `dupFirst` and `dupPreEnd`; the measured `preEndFd=4016` at firstDup=17 matches `firstDup + 4000 - 1`.

At R9 with realign on:

```text
d9a = 96 - firstDup = 79
highest fd after d9a = firstDup + 4000 + d9a - 1 = 4095
trunc0/trunc2 free the donors with the 4096-entry table exactly full
first d9b dup returns fd 4096 and grows 4096 -> 8192
```

At R15, 8080 dups have completed before `d15a`:

```text
d15a = 112 - firstDup = 95
highest fd after d15a = firstDup + 8080 + d15a - 1 = 8191
first d15b dup returns fd 8192 and grows 8192 -> 16384
```

The values at fd14 remain 82/598 and 98/41; at fd17 they are 79/601 and 95/44. The grand total remains 8220 and `lastDup=8236`.

The raw captures also support this power-of-two model: located runs with `lastDup=8236` contain `cap16k` (`0x4000`) base pages. The older 5120/10240-boundary theory does not match these P756E captures.

The unresolved problem is temporal distance. With the current default (`FD17_FRESH=false`), the number of dup calls between the R9 free and the first R15 `d15b` grow is:

```text
fd17: d9b 601 + R10..R14 3400 + d15a 95 = 4096
fd14: d9b 598 + R10..R14 3400 + d15a 98 = 4096
```

The R9 grow can consume the freshest donors into the intermediate 8192 table; the next 4096 dups can consume or disturb the remaining free pages before the 16384 table is allocated. Realign changes boundary phase, not this 4096-call gap. This is the concrete groom defect that can leave a large table signature visible while no clean, mostly-zero linked donor page remains for `p24`. The exact per-zone page-consumption sequence is an allocator-level inference from the code and bimodal captures, not a directly traced kernel invariant; the paired A/B below is the falsification test.

All recent default-path P756D2 records in the raw log show `tr0=0` and `tr2=0`; the R9 free itself is firing. This is not an unchecked-truncation failure.

## Reversible located-rate fix: move the existing free to the decisive grow

The current source already contains the required groom A/B:

- R9 wraps the six mprotect/trunc calls in `if (!globalThis.FD17_FRESH)`.
- R15 places the same six calls between `d15a` and `d15b` when `FD17_FRESH=true`.
- The flag defaults false, so unset preserves the current behavior.

With realign on and FRESH on, R15 becomes:

```text
d15a -> highest fd 8191
mprotect/arm P; trunc0; mprotect/arm P2; trunc2
d15b first dup -> fd 8192 -> 8192->16384 grow immediately after the free
```

No dup count changes, `lastDup` remains 8236, and R15 remains far below the ROP limit (139 dups plus the moved six calls). This is preferable to adding another spray or enlarging the donor mapping.

### Exact A/B edit

For the test variant, set this before the probe runs:

```js
globalThis.FD17_FRESH = true;
globalThis.FD17_REALIGN = true;
```

Keep `FD17_FRESH=false` as the paired control. If the tested variant is to become the default, the exact reversible source edit is:

```diff
-// fd17 donor-freshness A/B (default OFF = current behavior). When ON, the donor
+// fd17 donor-freshness A/B (default ON; set false for the current behavior). When ON, the donor
@@
-// Requires FD17_REALIGN on. Set globalThis.FD17_FRESH=true to enable.
+// Requires FD17_REALIGN on. Set globalThis.FD17_FRESH=false to restore current behavior.
@@
-globalThis.FD17_FRESH = (globalThis.FD17_FRESH === true);
+globalThis.FD17_FRESH = (globalThis.FD17_FRESH !== false);
```

Do not apply the default flip before collecting the flag-off control.

## Instrumentation to apply with the A/B

These edits do not change the groom. They prevent the next run from being misread.

### 1. Report the actual R15 free results

Current R15 hard-codes `mpc2=-3, mpg2=-3, tr2=-3`, so FRESH-on runs do not prove that the relocated free succeeded. Replace:

```js
    const mpc2 = -3, mpg2 = -3, tr2 = -3;
```

with all six relocated-call results:

```js
    const mpc = rv('mprotectCOW'), mpg = rv('mprotectGPUW'), tr0 = rv('trunc0');
    const mpc2 = rv('mprotectCOW2'), mpg2 = rv('mprotectGPUW2'), tr2 = rv('trunc2');
```

Also prefix the existing P756E `mpc2=...` fields with:

```js
    p756Sync('P756E', `...|mpc=${mpc}|mpg=${mpg}|tr0=${tr0}|mpc2=${mpc2}|mpg2=${mpg2}|tr2=${tr2}|...`);
```

In the actual template literal, insert `mpc=${mpc}|mpg=${mpg}|tr0=${tr0}|` immediately before the existing `mpc2=${mpc2}` text; the ellipses above are not literal edit text. With FRESH off these absent tags report the existing `rv` missing-value sentinel; with FRESH on, P756E reports the real R15 results. Require all six return fields to be zero.

### 2. Report `tbB` whenever a table exists

Insert after the `basePath` block and immediately before `if (tails.length > 0 && tb)`:

```js
    q.tbBpg = tb ? tb.pg : -1;
    q.tbOff = tb ? tb.s : -1;
```

Leave the exploit-build gate unchanged. Subsequent `ready=0` runs can then distinguish `tbB>=0` (tail missing) from `tbB=-1` (table also missing). This beacon correction can mechanically reduce `tbB=-1`; it is not itself a located-rate improvement.

## Separate fd14 assumption that will confound hit-rate measurement

The `basePath` override currently does:

```js
    const sb = 8 + 14 * 0x30;
    // ...
    tb = { pg: bp, s: sb, fp: fp0.toString(), count: 341, total: 341, cands: [14] };
```

At firstDup=17 this reads fd14's slot and probes only fd14. R16 then rejects a reconstructed hit below `q.firstDup`. Three located runs in the supplied cohort took this `tbOff=0x2a8|ncand=1` path and all missed; two had low p24 (1 and 4). This is separate from tail location but can mask a successful FRESH groom when measuring `hit`.

The exact firstDup-independent correction is:

```diff
-    const sb = 8 + 14 * 0x30;
+    const sb = 8 + q.firstDup * 0x30;
@@
-        tb = { pg: bp, s: sb, fp: fp0.toString(), count: 341, total: 341, cands: [14] };
+        tb = { pg: bp, s: sb, fp: fp0.toString(), count: 341, total: 341, cands: [q.firstDup] };
```

This is a no-op at fd14. At fd17 it moves the base-slot offset from `0x2a8` to `0x2f8` and probes fd17, matching the first dup'd slot that `pageB` overwrites. It does not change p24 or the donor groom.

## Predicted beacon effect and acceptance test

Run paired flag-off/flag-on attempts at firstDup=17, with realign on and no other groom changes.

Expected from moving the free next to the decisive grow:

- P756E `note=no-tail-or-tb tails=0 tb=1` and `tails=0 tb=0` should decrease.
- P756E `note=kBase=...` and P756F `ready=1|p24>=0` should increase; this is the real located-rate metric.
- The raw `ready=0|p24=-1|tbB=-1` population should shrink because both tail and table are more often captured together.
- Among located runs, the fresh/low-p24 population should increase and `hit` should improve, provided the separate basePath fd14 correction is applied so those runs are not deliberately probing fd14.
- `range=17..8236:8220:1` must remain unchanged. With FRESH on, verify all six relocated R15 mprotect/trunc results rather than the old hard-coded `-3` fields.

After adding the tbB instrumentation, do not use the tbB=-1 percentage alone as the A/B success criterion: some table-found/tail-missing controls will legitimately change from `tbB=-1` to `tbB>=0` without any groom improvement. Compare `ready=1` / P756E `note=kBase` rates, then p24 and hit among located runs. No numeric uplift is claimed without an on-console A/B.
