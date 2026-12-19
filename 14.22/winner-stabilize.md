# Winner stabilization: carrier count, heap state, and the 43-index reference

## Verdict

**No single knob value in the supplied data moves the current low/variable winner to a stable 43.** MotoSquid used the same important BOOT knobs as our successful runs: `pairs=1700`, `faceSpray=2000`, `earlyStringIdx=1510`, `earlyDashIdx=1509`, and `stageBiasCells=11`. Our own log contains 148 valid `WINNER idx=43` runs with those knobs, including a run with the same `tableOff=0x3a80`, derived cell/branch/index, shift, and `firstDup=14` as MotoSquid.

The difference is therefore not a missing carrier-count or geometry constant. It is the heap/reclaim state: in the current revision, every winner in the `0x1001b00000` victim-table chunk is low and variable, while the `0x1001a00000` chunk contains the stable-43 population. Lowering the carrier count to 256 did not help; it produced 30 in 37/39 runs and never produced 43.

For the affected b-chunk/fat-like state, treat the winner as **irreducibly variable with the available knobs** and use the adaptive measured-table/marker plan. This is not a claim that 43 is impossible: rebooting into the a-chunk/slim-like state has historically produced it, but that is an environmental state change, not a reliable calibration fix.

## Scope and method

Read-only analysis only; no source edits and no on-console runs.

- `/tmp/logcompare/OUR-host.log` was filtered with `grep` only, never read whole.
- `/tmp/logcompare/14.00-stable-homebrew-loader-host.log` was used as the MotoSquid reference.
- Source inspected: `src/webkit/arw.js` (resolved in this checkout as `galberik-userland/document/en/ps5/src/webkit/arw.js`) and `src/firmware/calibration/14.00.js`.
- The log has 1,146 BOOT records and 1,129 final `WINNER idx=` records across several revisions. The comparisons below isolate the current `packed-winnerview-self-read1+winscan+linemodel2`, `earlyStringIdx=1510`, `earlyDashIdx=1509`, `stageBiasCells=11` configuration unless stated otherwise.
- In that current configuration there are 307 final winners at fill 2000 and 39 at fill 256. All 697 `WINNER_SCAN` occurrences have `n=1`; among the 346 runs with a final winner, EARLY/LATE identity matches are 346/346. Thus the variance is not a multi-match/first-match census artifact: the single reclaim winner moves between runs.

`a-chunk` below means victim table in 1 MiB chunk `0x1001a00000`; `b-chunk` means `0x1001b00000`. These are observed log labels for the two layouts, not a claim that chunk number alone is the causal mechanism.

## The numeric winner index is not the plan-address input

This distinction matters before trying to force 43.

At `arw.js:735-753`, the data flow is:

1. `early_winner = find_winner()` selects a carrier view.
2. `early_real_table = read_qword(winner_view, TABLE_OFFSET)` reads the victim table through that view.
3. `page0`, `table_offset`, `shared_shift`, and the early string/dash indices are derived from `early_real_table`.
4. `make_phase_plan()` receives `page0` and those table-derived indices.

`make_phase_plan()` at `arw.js:289-291` computes its ordinal from `STREAM_PAIR_COUNT`, the supplied plan index, and `STAGE_BIAS_CELLS`; it does not receive `early_winner`. At `arw.js:846`, `string_plan.winner = dash_plan.winner = early_winner` is identity bookkeeping, not an address calculation.

Consequently, changing only the numeric winner from 30 to 43 would not necessarily move the stage markers. The correlated victim-table placement is the relevant signal. For example:

| Run | Winner | tableOff | shift | stringIdx | dashIdx |
|---|---:|---:|---:|---:|---:|
| Our MotoSquid-like run, 20:07:30 | 43 | `0x3a80` | -3 | 1507 | 1506 |
| Our late low-winner example, 12:53:23 | 30 | `0x01f0` | 87 | 1597 | 1596 |

The plan change comes from the measured table offset/page, not from subtracting 30 from 43.

## Carrier-fill correlation

### Current-revision winner matrix

| `fill` / `faceSpray` | Victim chunk | Runs | Final winner distribution |
|---|---|---:|---|
| 2000 | a-chunk `0x1001a00000` | 158 | **43×148**, 33×5, 35×5 |
| 2000 | b-chunk `0x1001b00000` | 149 | 27×23, 29×43, 30×9, 31×1, 34×4, 35×43, 36×25, 38×1 |
| 256 | b-chunk `0x1001b00000` | 39 | **30×37**, 31×1, 34×1 |

So, at the same fill 2000, the a-chunk population is 148/158 winner 43 (93.7%), whereas the b-chunk population is 0/149 winner 43 and spans 27–38. All 39 fill-256 runs are in the b-chunk and remain low.

In the late bad epoch (BOOT ordinal 950 onward in the filtered log), all 154 fill-2000 final winners and all 39 fill-256 final winners are below 43. The fill-2000 late distribution is 27×23, 29×43, 30×9, 31×1, 34×4, 35×48, 36×25, 38×1. This is the state in which a knob-only stabilization would be needed, and the fill experiment does not provide it.

### Direct answer on MotoSquid's fill

MotoSquid did **not** use a different fill. Its reference log has:

```text
BOOT ... pairs=1700|faceSpray=2000 ... earlyStringIdx=1510|earlyDashIdx=1509|stageBiasCells=11
WINNER_SCAN ... fill=2000 ... i=43
WINNER idx=43 ... tableOff=0x3a80|shift=-3|stringIdx=1507|dashIdx=1506
P756B ... firstDup=14
```

Our 20:07:30 run has the same BOOT knobs, `fill=2000`, `i=43`, `tableOff=0x3a80`, `shift=-3`, `stringIdx=1507`, `dashIdx=1506`, and `firstDup=14`. `CAL_DERIVED` also matches exactly: `cell=187`, `branch=dash`, `idx=1506`. The absolute table pages differ (`0x1001a1fa80` here versus MotoSquid's `0x1001a13a80`), but both are in the a-chunk and have the same offset/derived geometry.

There is no evidence for a higher or lower carrier count that reliably moves our winner toward 43. The tested lower value, 256, moves the distribution to approximately 30 instead. Values above 2000 were not tested, so an arbitrary higher value would be a new heap experiment, not a justified fix.

## `firstDup=17` versus `firstDup=14`

Only runs with both a final winner and a `firstDup` beacon are counted here.

| firstDup | Victim chunk | Runs | Winner result |
|---|---|---:|---|
| 14 | a-chunk | 148 | 43×142, 33×5, 35×1 |
| 14 | b-chunk | 58 | All low; includes fill-256 winner 30×25 |
| 17 | b-chunk | 30 | All low: fill-2000 30×5, 34×1, 36×16; fill-256 30×8 |

Thus `firstDup=17` is a strong marker of the later b-chunk/low-winner state (30/30 in this subset), but `firstDup=14` is not sufficient for winner 43: 58 b-chunk runs with `firstDup=14` are still low. The 14-state is not rare in this log (206 winner-bearing runs total).

Also, `firstDup` is emitted by later P714/P756 beacons after the ARW `WINNER` beacon. It is therefore a correlated boot/heap-state diagnostic, not an earlier input that can be tuned to cause the winner.

## Geometry knobs: what can and cannot move the winner

| Knob | Log evidence | Source-level effect on winner |
|---|---|---|
| `FACE_CARRIER_COUNT` / `fill` | 2000 and 256 tested | Can perturb pre-winner allocations, but 256 gives no 43 and mostly gives 30; no stabilizing value established. |
| `STREAM_PAIR_COUNT` | Every BOOT in the supplied log says 1700 | The 1200 variant is untested here. It changes both the pre-winner string/context loop and the later plan ordinal, so it is coupled, not an isolated winner adjustment. |
| `early_string_index` / `early_dash_index` | Older revisions tried 1509/1510/1511; current reference uses 1510/1509 | Read only after `find_winner()` to construct plans. They cannot directly change the already-selected carrier index. Older revision winners were predominantly 40, not shifted to 43. |
| `stage_bias_cells` | Every BOOT says 11 | Used by `placement_offset()` and `make_phase_plan()` after winner selection; no direct effect on winner. |
| `winner_anchor` | Log scans say `a=41`; current GEOMETRY has 43 | Explicitly historical/diagnostic in `arw.js`; emitted in `WINNER_SCAN`, not used by `find_winner()` or the plan. |
| `PLAN_INDEX_BIAS` / `table_shift_of()` | Derived from measured table offset | Applied to plan indices after the winner/table is measured; not a winner-placement knob. |

No pair-count or stage-bias sweep exists in these logs from which to recommend a value.

## Fix implication

Do not spend the next run changing `GEOMETRY.winner_anchor`, `early_string_index`, `early_dash_index`, or `stage_bias_cells` to force winner 43. Those are not winner-stabilization controls. Do not infer a carrier-count fix from the MotoSquid log either; its fill is identical to ours.

Keep the measured path at `arw.js:735-753` and make the plan/marker recovery adaptive around the existing candidate search and replan logic (`arw.js:1483-1849`): use the measured victim table/page and validated actual marker bases rather than relying on a stable numeric carrier index. The other agent's adaptive-plan fix is therefore required for the current b-chunk state. A reboot that lands in the a-chunk may restore the historical 43 population, but it is not a deterministic substitute for that fix.

## Data caveats

- The supplied log has zero final `WINNER idx=32` and zero final `WINNER idx=37` records. Some scan-only EARLY records show indices such as 37, 48, 56, 59, or 63, but their table pointers are outside the accepted `0x1000000000..0x1002000000` range and are accompanied by `INCONCLUSIVE_THENABLE_TABLE_RANGE`; they are not valid final winners and were excluded from the correlations.
- `ready=0/1` lines in this log are later P714/P756 exploit-stage beacons, not a direct ARW winner/calibration label; they were not used to define the winner populations above.
