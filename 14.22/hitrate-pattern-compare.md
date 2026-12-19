# Hit-rate pattern comparison: OUR runs vs MotoSquid successes

Scope: read-only grep/stream comparison of `/tmp/logcompare/OUR-host.log` against the five supplied successful MotoSquid logs. No payload/source files were edited and nothing was run on-console.

## Executive conclusion

The current `P749$`/`P756$` cohort has **53 terminal runs**: **14/53 (26.4%) reach `ready=1`**, **4/14 (28.6%) of those hit**, and therefore **4/53 (7.5%) hit end-to-end**. Four gain root; one reports `elfOk=1`.

The largest divergence is **not another WebKit calibration verdict**. It is a persistent **process/fd-layout regime change**:

- Every one of our 25 `firstDup=14` terminals contains all 14 ready results and all four hits.
- Every one of our 28 `firstDup=17` terminals is `ready=0`.
- MotoSquid's successful runs use `firstDup=14`, `lastDup=8233`, `preEndFd=4013`; our failing regime uses `firstDup=17`, `lastDup=8236`, `preEndFd=4016`.
- The new layout survives later KASLR-slide and pid resets. This is evidence for a **persistent launch/process-state difference**, not merely random calibration variance. It does **not** prove bad console memory or a console that needs servicing.

The immediate post-calibration losses are also concrete: 39 runs have no donor tail (`tails=0`), and all 10 located-but-unhit runs probe the fallback fd band (`tbOff=0x8`, `ncand=8`) rather than the base-path band that supplies all four hits (`tbOff=0x2a8`, `ncand=1`, `hit=14`).

## Denominators and comparison caveats

- “Current cohort” below means exact terminal beacons `P749$` (42) plus `P756$` (11), **N=53**. Raw counts of `ready=`/`hit=` over the whole 20 MB log include retries and other payload generations and are not run counts.
- Each of these 53 terminals has a preceding `CAL_DERIVED`; none has an explicit `verdict:` failure in its boot segment. Thus these are predominantly **post-CAL** failures.
- The supplied MotoSquid files are successful-selected logs, not a random sample. Their **15/15** terminal success density describes these files only; it is not an estimate of MotoSquid's true attempt reliability.
- `OUR-host.log` is a concatenation of payload generations and timestamps reset between segments. Rates are therefore reported by explicit beacon cohort, not as one uninterrupted wall-clock experiment.

## 1. End-to-end rates

### Current `P749$`/`P756$` terminal cohort

| Measure | OUR count | OUR rate |
|---|---:|---:|
| Terminal runs | 53 | 100% |
| `ready=1` | 14 | 26.4% |
| `ready=0` | 39 | 73.6% |
| Hit given ready (`hit!=-1`) | 4/14 | 28.6% |
| Hit per terminal run | 4/53 | 7.5% |
| No hit | 49/53 | 92.5% |
| `rootOk=1` | 4/53 | 7.5% |
| `elfOk=1` | 1/53 | 1.9% |

Payload split:

| Payload | N | Ready | Hit | Root | `elfOk=1` |
|---|---:|---:|---:|---:|---:|
| OUR `P749$` | 42 | 14 (33.3%) | 4 (9.5%) | 4 | 1 |
| OUR `P756$` | 11 | 0 | 0 | 0 | 0 |
| MotoSquid `P749$` in supplied logs | 2 | 2 | 2 | 2 | 2 |
| MotoSquid `P756$` in supplied logs | 1 | 1 | 1 | 1 | 1 |

Across all supplied MotoSquid logs, **15/15 terminals are `ready=1`, hit, and `rootOk=1`**; 14 explicitly contain `elfOk=1` (the older `P722$` record lacks that field). Their hit values are positive (`14`, `1024`, `3072`, `4096`, `5120`, or `7168`), with zero `hit=-1`, `ready=0`, `tbB=-1`, `INCONCLUSIVE`, or `PACKED_CLEANUP_UNSAFE` markers.

`elfOk=1` is reported as a field, not treated here as proof of a complete payload launch; several later image/entry fields still need separate verification.

### Broader current-WebKit-revision context

The newer `packed-winnerview-self-read1+winscan+linemodel2` revision has **354 BOOT runs**, of which **217 terminal** and **137 no-terminal**:

| Outcome | Count | Denominator | Rate |
|---|---:|---:|---:|
| Terminal | 217/354 | BOOTs | 61.3% |
| No terminal | 137/354 | BOOTs | 38.7% |
| Ready given terminal | 51/217 | terminals | 23.5% |
| Hit given ready | 23/51 | ready terminals | 45.1% |
| Ready per BOOT | 51/354 | BOOTs | 14.4% |
| Hit per BOOT | 23/354 | BOOTs | 6.5% |
| No terminal with explicit verdict | 60/354 | BOOTs | 16.9% |
| No terminal and no explicit verdict | 77/354 | BOOTs | 21.8% |

The older `packed-winnerview-self-read1` revision contributes 792 BOOTs and zero terminals, so including it in a single “all log” percentage would mix incompatible harness generations.

## 2. OUR failure taxonomy

### A. Current 53-terminal post-CAL taxonomy

| Failure/outcome class | Count | % of 53 | Evidence |
|---|---:|---:|---|
| `ready=0`, no tail, table found | 30 | 56.6% | `tails=0 tb=1` |
| `ready=0`, no tail and no table | 9 | 17.0% | `tails=0 tb=0` |
| `ready=1`, fallback candidate scan misses | 10 | 18.9% | `tbOff=0x8`, `slot=-1`, `ncand=8`, `hit=-1` |
| Hit/root via base path, `elfOk=0` | 3 | 5.7% | `tbOff=0x2a8`, `ncand=1`, `hit=14` |
| Hit/root via base path, `elfOk=1` | 1 | 1.9% | Same base-path geometry |

Important interpretation:

- All **39** `ready=0` runs have `tbB=-1` **and `tails=0`**. In 30 of them the table was nevertheless found (`tb=1`); `tbB` remains at its initial `-1` because the ready assignment requires both `tails.length > 0 && tb`. Therefore `tbB=-1` must not be reported as proof that the table itself was not located.
- All **10** `ready=1, hit=-1` runs use the fallback `0x8`/eight-candidate path. All **four** hits use `0x2a8`/one candidate and land on fd 14. This is a perfect candidate-path split in this cohort.
- The three root-only terminals have `elfLoads=0`; one records `elfErr=tx:200:394568`. That is a downstream payload/loader issue, separate from calibration and separate from the fd-groom hit rate.
- All 11 current `P756$` runs fail before ready with `tails=0`; they never exercise the located-run candidate scan.

### B. Explicit no-terminal verdicts (separate population)

Across the whole concatenated OUR log there are **125 explicit `verdict:` failure events in 122 no-terminal runs**. Counting only the explicit `verdict:` form avoids double-counting the duplicate `beacon VERDICT`/`beacon LOG [-] verdict:` representations:

| Explicit verdict | Events | % of 125 |
|---|---:|---:|
| `PACKED_CLEANUP_UNSAFE` | 33 | 26.4% |
| `STAGE_STOP` | 31 | 24.8% |
| `INCONCLUSIVE_CAL_INDEX_DRIFT` | 19 | 15.2% |
| `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT` | 15 | 12.0% |
| `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY` | 14 | 11.2% |
| `INCONCLUSIVE_THENABLE_TABLE_RANGE` | 11 | 8.8% |
| `INCONCLUSIVE_THENABLE_STAGE_BOUNDS` | 2 | 1.6% |

Within the newer revision alone, the 60 explicit events are 33 `PACKED_CLEANUP_UNSAFE`, 14 `CHUNK_BOUNDARY`, 8 `STAGE_STOP`, and 5 `THENABLE_TABLE_RANGE`. None of the 53 terminal runs in section A belongs to this explicit-verdict population; the two taxonomies must not be merged.

### C. Crash/OOM markers

There are **zero** occurrences of `not enough free system memory`, `out of memory`, `WebContent`, or memory-pressure beacons in OUR log, and zero corresponding markers in the supplied MotoSquid logs. Six OUR lines contain the word `crash`, but all are diagnostic `PLANTCHK` text saying a failed plant would pivot into garbage; they are not six observed WebContent crash reports.

## 3. Biggest divergence: fd layout and persistent process state

### Exact descriptor/range comparison

| Field | Early OUR + MotoSquid success regime | Recent OUR failing regime |
|---|---|---|
| `P*A` descriptors | `gc=5, shm=8, xfer=9, shm2=10, sv=11,12, zero=13, rtmFd=14` | `gc=10, shm=11, xfer=12, shm2=13, sv=14,15, zero=16, rtmFd=17` |
| `firstDup` | 14 | 17 |
| `lastDup` | 8233 | 8236 |
| `preEndFd` | 4013 | 4016 |
| Terminal `cleanup` / `rangeEnd` | 8234 / 8233 | 8237 / 8236 |

The other compared `P*B` fields match (`mmP=0xd00000`, `mmD=0x10000`, `mmC=0`, `mmS=0x1700000`, allocation sizes, `pat=524288`, `ctl=1`). The fd shift is therefore isolated rather than a wholesale change in the displayed memory setup.

Outcome cross-tab, which also shows why spray count is confounded:

| `FACE_CARRIER_COUNT` | fd regime | N | Ready | Hits |
|---|---|---:|---:|---:|
| 256 | `firstDup=14` | 25 | 14 | 4 |
| 256 | `firstDup=17` | 8 | 0 | 0 |
| 2000 | `firstDup=17` | 20 | 0 | 0 |

Thus, at the same `faceSpray=256`, changing fd regime coincides with 14/25 ready versus 0/8 ready. Switching back to 2000 at about 12:07 did not restore ready while `firstDup=17` persisted (0/20). These data do **not** support a simple “256 is better” or “2000 is better” conclusion.

### Timeline and console-state interpretation

- From 11:23 through 11:50, OUR runs use slide `0x15bc0000` and fd 14. Outcomes are mixed within that same slide: 14 ready, 11 not-ready, four hits. This is inconsistent with a single uniformly dead console state.
- At 11:57:01 the host log records direct GETs for `payload.probe750.js`, `probe750_payload.elf`, another JS GET, and `index.html`. At 11:57:31 the next `P749A` has the new descriptor layout and pid 80; `P749B` reports `firstDup=17`.
- Later slide/pid groups (`0x0e40000`, `0x0ed70000`, `0x43fd0000`) retain fd 17. All 28 fd-17 terminals are not-ready.
- MotoSquid's slides also vary normally across successful logs (`0x8830000`, `0x1dcc0000`, `0x1c3f0000`, `0x14480000`, `0x413f0000`), while their successful descriptor/range layout remains fd 14.

**Assessment:** the evidence supports a reproducible **launch/process/fd-state divergence**, not “just calibration variance.” A direct payload/ELF prefetch immediately before the transition is a plausible cause of the extra descriptors, but the log does not prove causation; a payload/host version change is also confounded. Nor do these data prove memory fragmentation or a persistently degraded console. The useful console action is to restore and verify the known-good launch/fd regime, not to reboot blindly.

Additional health checks:

- Current `P749/P756` runs have only `POC_ERRNO value=0`. Our older nonzero values 9 and 25 belong to `P714/P722`, not this cohort. MotoSquid's successful logs themselves contain value 22, so a nonzero probe errno alone is not a console-health verdict.
- KASLR slides vary across run groups and are constant within groups; no stuck-slide signature is present.

### Calibration placement is correlated, but not sufficient causation

All 53 current terminals have LOW `CAL_DERIVED` offsets (`0x60–0x6a0`). MotoSquid's four calibration-bearing successes are HIGH (`0x38f0`, `0x38f0`, `0x3a30`, `0x3a80`). However, **all 14 of our ready results and all four hits also occurred at LOW offsets**. Therefore the earlier HIGH-pass/LOW-fail heuristic does not explain this kernel-groom cohort by itself. Table offset is a useful geometry marker, but optimizing only for HIGH placement would miss the fd-layout and candidate-band failures above.

## 4. Timing and OOM prone-ness

For our 53 current terminals, measured BOOT-to-terminal duration is:

- minimum **30.167 s**
- median **35.323 s**
- mean **37.313 s**
- maximum **52.173 s**

None of the supplied MotoSquid logs contains timestamps, so a direct duration comparison is impossible. Long gaps between our page loads are not included as run durations. With no OOM markers on either side and no their-side timing data, the logs do **not** support a claim that our runs are slower or more OOM-prone.

## Recommendation

1. **First restore/verify the known-good fd regime before doing more calibration tuning.** Launch from a clean root path without directly pre-opening payload JS/ELF files, and close any loader/ELF descriptors before round 0. Require the early/MotoSquid signature in `P*A` (`shm=8`, `zero=13`, `rtmFd=14`) and `P*B` (`firstDup=14`, `preEndFd=4013`) before treating a run as comparable. If `firstDup=17` appears, label it as a different groom regime. A reboot is useful only if it actually restores that signature; the logged later slide/pid resets did not.
2. **Make the groom independent of absolute fd numbers.** Derive candidate fds and donor/free/growth scheduling from `q.firstDup` and measured fdtable growth boundaries, not hardcoded fd 14 or absolute boundary timing. At analysis time, `payload.probe757.js:1296-1303` already contains the forged-band `FIX1`, and `trunc2` is already beside `trunc0` in round 9 at `:686-689`; confirm the console actually received those versions rather than reapplying them blindly. The 11 logged `P756` runs never reached ready, so they do not validate or invalidate `FIX1`.
3. **Attack the two measured post-CAL loss classes separately.** For `tails=0`, verify donor-tail provisioning and the actual free-to-`fdgrowtable` boundary ordering (the donor hypotheses in `14.22/reliability-multishot-AGENT.md` §B), with beacons for each growth boundary. For located fallback misses, test the already-present forged-band candidate fix after ready is restored. Do not use expensive re-grooming as the first response to the 10 located-but-unhit runs.
4. **Add timestamps to future comparison logs** and record payload source hash/version plus launch path. This will remove the present timing and source-version confounds.
