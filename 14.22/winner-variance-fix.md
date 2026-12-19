# Calibration fix: variable/low winner → `m=none` (STAGE_ADDRESS_VALIDATION)

File: `galberik-userland/document/en/ps5/src/webkit/arw.js` (READ-ONLY analysis; edits below are a spec, not applied).

## TL;DR of the real mechanism (it is NOT a ±13-cell index drift)

The winner **index** (30–43) is not a calibration input and does not shift the landing by cells.
It only selects **which carrier** we read the victim table from. Different carriers reclaim the
victim table into **different 1 MB chunks**. The plan base (`page0`) is anchored to the **victim
table's** chunk, but the 12 stage strings always spray into the **carrier wrapper's** chunk. On a
"stable-winner" heap those two chunks coincide; on our fat boot they diverge by a whole chunk
(~1.8 MB), so every marker probe and the span scan look in the wrong chunk → `m=none`.

### Evidence (OUR-host.log)

Per-run correlation (grep):

- **Success run** (`WINNER idx=35`): `wrapper=0x1001ad7f40` (chunk **a**), `table=0x1001a0bf30`
  (chunk **a**) → `CAL_DERIVED page0=0x1001a0c000` → reaches `CAL_TARGET`. table page +1 == stage page.
- **Fail run** (`WINNER i=27`): `w=0x1001a493f0` (chunk **a**), `t=0x1001bdbdf0` (chunk **b**) →
  `CAL_DERIVED page0=0x1001bdc000` (chunk **b**) → `STAGE_SCAN want=0x1001bdc12c found=none` →
  `STAGE_ADDRESS_VALIDATION ... m=none`. The strings are in chunk **a**; `want` is ~1.8 MB too high.

Aggregate:

- Chosen-winner table chunk: **940 chunk_a / 188 chunk_b**; `CAL_TARGET` 1142 vs
  `STAGE_ADDRESS_VALIDATION` 64. Every fail is a chunk-**b** victim table.
- Wrapper-vs-table chunk over scanned carriers: `w_a t_a` 314 (works), **`w_a t_b` 288** (the break:
  wrapper in a, table displaced to b), `w_b *` negligible. The **wrapper chunk is a reliable proxy
  for the stage-spray chunk**; the table chunk is not.
- `CAL_DERIVED idx` tracks `table_offset` correctly (stable `toff=0x3a80 → idx=1506`;
  ours `toff=0x38f0 → 1509`, `0x3670 → 1513` — all match `table_shift_of`/`0x3850`). So the
  **index/parity model is fine**; the **chunk anchor is wrong**. The `idx≈1500` in the throw is just
  the plan index, unrelated to the chunk miss.

## The exact line where the fixed assumption breaks

`arw.js:1157` (the active derive-path plan used by the marker loop):

```js
const page0 = page_base_of(victim_table) + PAGE_SIZE;   // <-- assumes stage block is 1 page above victim_table
```

(Diagnostic twin at `arw.js:748`: `const page0 = page_base_of(early_real_table) + 0x4000;`.)

This is only true when the reclaim is adjacent (victim table in the same chunk/page-1 as the stage
block). When the winner's victim table lands in chunk b but the strings sprayed into chunk a, this
`page0` points into chunk b. The 72 marker probes (`arw.js:1456`) and the span scan
(`arw.js:1521-1533`, fixed to `plan.page0`) therefore search chunk b and find nothing → `m=none`.

Why the existing recovery can't save it: the span scan only varies the **index** at the fixed
`plan.page0`, so a whole-chunk miss leaves `bestPlan=null`; the heap-wide `findMarker` rebuild
(`arw.js:1786` block) is gated on `if (bestPlan)` and never runs. And even if it ran, `findMarker`'s
chunk list (`arw.js:1603`) **omits the stage-spray chunk** (`0x1001a00000` and the wrapper chunk).

## Minimal fix (two edits) — re-anchor to the stage chunk when the span scan finds nothing

### Edit 1 (REQUIRED, safe) — `findMarker` chunk list, `arw.js:1602-1603`

Add the carrier wrapper's chunk (the stage-spray chunk) and the literal `0x1001a00000`, so a
heap-wide scan actually covers where the strings live.

Replace lines 1602-1603:

```js
          const vc = victim_table - (victim_table % CHUNK_SIZE);
          const list = [vc, 0x1001b00000, 0x1000100000, 0x1000200000, 0x1000300000, 0x1001c00000, 0x1001d00000, 0x1001900000, 0x1001800000, 0x1001e00000, 0x1001f00000];
```

with:

```js
          const vc = victim_table - (victim_table % CHUNK_SIZE);
          // Stage strings spray in the carrier wrapper's chunk, which differs from
          // the victim-table chunk when the UAF reclaim is non-adjacent.
          const wc = early_wrapper ? early_wrapper - (early_wrapper % CHUNK_SIZE) : 0;
          const list = [vc, wc, 0x1001a00000, 0x1001b00000, 0x1000100000, 0x1000200000, 0x1000300000, 0x1001c00000, 0x1001d00000, 0x1001900000, 0x1001800000, 0x1001e00000, 0x1001f00000];
```

`early_wrapper` is module-scope; `wc===0` and duplicates are skipped by the existing `seenC`/`if (!cb3)`
guards. Marker pairs are unique 64-bit sentinels validated on both halves (`exactAt(mp)` + `exactAt(mp+8)`),
so adding a chunk cannot create false positives — only ~1-2 extra chunks of scan time, on the
already-failing path only.

### Edit 2 (REQUIRED, low risk) — re-anchor when `bestPlan===null`, insert after `arw.js:1621`

Insert immediately after `findMarker`'s closing `};` (line 1621), before the `// Self-test` comment
(line 1622). This locates stage node 0 heap-wide, re-derives `page0` from its real address, and seeds
`bestPlan` with the **correct chunk-a `page0`** so the existing rebuild path (`arw.js:1786`,
`if (bestPlan && known===12) → rebuild_nodes`) runs with the right `page0` (needed for
`packed_source`/`packed_properties`).

```js
        // Whole-chunk displacement: the winner's victim table reclaimed a page in a
        // different chunk than the one the stage strings sprayed into, so no page0-local
        // candidate matched. Re-anchor page0 to the page that actually holds marker 0.
        if (!bestPlan) {
          const ra0 = findMarker(STAGE_MARKERS[0], STAGE_MARKERS_2[0]);
          if (ra0) {
            const raBase0 = ra0 - 20 - MARKER_OFFSET;
            const raPage0 = page_base_of(raBase0);
            for (let g = idx - span; g <= idx + span; g++) {
              if (g < 0 || g + 5 >= STREAM_PAIR_COUNT) continue;
              const cand = make_phase_plan(plan.branch, raPage0, g);
              if (cand.all_bases[0] !== raBase0) continue;
              const res = try_candidate(cand); // validates markers in order, clears ranges
              bestPlan = cand;
              bestAt = plan.branch + 'R@' + g;
              bestReached = res.reached;
              bestFailMi = res.failMi;
              break;
            }
            send_beacon_sync('STAGE_REANCHOR', 'a0=0x' + hex64(ra0) + '|page0=0x' + hex64(raPage0) + '|reached=' + bestReached);
          }
        }
```

All referenced symbols are in scope at the insert point: `findMarker` (defined just above),
`try_candidate`/`branches`/`span`/`idx`/`bestPlan`/`bestReached`/`bestFailMi`/`bestAt` (outer try
block), `make_phase_plan`/`page_base_of`/`MARKER_OFFSET`/`STREAM_PAIR_COUNT`/`STAGE_MARKERS[_2]`
(module). It does **not** push to `found`, on purpose: the `found.length===1` happy path
(`arw.js:1842`) re-plans with the stale `plan.page0` and would re-miss. Leaving `found` empty forces
the `if (found.length !== 1)` rebuild path, which uses `bestPlan` (correct `page0`) and
`actualBases`.

Branch: only the current `plan.branch` is tried (`cal_derive_phase` already fixed the parity, and
`all_bases[0]` differs by exactly one cell between branches, so only the correct branch matches
`raBase0`). This also keeps `orig_branch` consistent with `rebuild_nodes` (which forces `orig_branch`).

## Why the alternatives are worse

- **Widen the span window (assignment option #3): does NOT work.** The miss is a whole chunk
  (~1.8 MB = ~23,000 cells / ~0x1C412C), not the ±13-cell winner spread. `span` would have to span a
  full chunk at both parities, and even then it is pinned to the wrong `plan.page0` (chunk b) so it
  can never reach chunk a. Confirmed by `STAGE_SCAN tried=547 found=none` at `span=128`.
- **Make the search window "track `early_winner`" (options #1/#2): based on a wrong model.** The
  winner index is not in the plan math at all; `early_string_index`/`table_shift_of`/`page0` are
  derived from the victim **table address**, and `CAL_DERIVED idx` already tracks `table_offset`
  correctly. Offsetting by `(early_winner - WINNER_ANCHOR)` would corrupt the (currently correct)
  index on the 95% of runs that pass. Do **not** do this.
- **Alternative root fix (optional, more invasive): pick a better winner.** `find_winner`
  (`arw.js:1245`) returns the first non-zero carrier; preferring a carrier whose `table` chunk ==
  `wrapper` chunk would anchor correctly with no rescan. Rejected as primary: `find_winner` is used in
  two places with strict `winner===early_winner` consistency checks (`arw.js:1296`), could fail to
  find any winner on some boots, and changes the behavior of all runs. Edits 1+2 are localized to the
  already-failing recovery path and are zero-impact on the 1142 passing runs.

## Safety summary

- **Edit 1:** safe. Extra chunk scan only; unique-sentinel validation prevents false hits.
- **Edit 2:** low risk. Runs only when `bestPlan===null` (already a guaranteed failure). Full
  `try_candidate` validation of all 12 markers in order makes a wrong anchor improbable; worst case it
  still fails exactly as today. Adds one `findMarker` + one ±span rescan on the failing path.

Net effect: for a winner whose victim table lands anywhere (chunk a or b), marker 0 is located
heap-wide, `page0` is re-anchored to the real stage chunk, `m` becomes ≥1 (typically 12), and the
existing `rebuild_nodes`/chain-reuse path completes calibration → `ready=1`.
