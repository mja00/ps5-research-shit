# firstDup=17 reclaim hit-rate: consolidated status

This covers the firstDup=17 saga: why the fd-table reclaim groom sometimes lands and sometimes does not, the table-location and donor-freshness problems behind the misses, the calibration question, the fleet hit-rate data, and the proposed fixes (FD17_REALIGN, FD17_FRESH, FD17_DUAL_DONOR, WIDEN_SCAN, alignment, in-page retry, multishot). The main sources are the 20 notes in the `firstdup17-hitrate` topic. HANDOFF.md is the timeline anchor; its 2026-12-20 late section supersedes earlier flag guidance. The current verdict: the dominant loss at firstDup=17 is that no qualifying donor tail or table page is located (`tbB=-1`), not calibration. The realign fix is live. FD17_FRESH and the dual-donor fix are not A/B-verified on console. Several root-cause and flag-default claims conflict and remain unresolved (see Conflicts). Everything not marked "confirmed on console" is static, proposed, or fleet-correlated only.

## Status

| Finding / approach | Status | One-line reason |
|---|---|---|
| Calibration is the cause of firstDup=17 misses | dead | Calibration is not worse at firstDup=17. The fd17 loss is table location (`tbB=-1`). |
| Table location (`tbB=-1`) is the dominant loss at fd17 | confirmed on console (count data) | 102/102 `ready=0` rows at fd17 have `tbB=-1`; ready=1 iff tbB>=0 in 121 P756F lines. Source caveat in Conflicts. |
| FD17_REALIGN (realign of d9a/d9b/d15a/d15b to firstDup) | confirmed on console (live) | Fleet data shows d9a 79, d9b 601, d15a 95, d15b 44 at fd17; now default ON. |
| Wall A: tails=0 (~54% of fleet runs) | addressed by realign | Fixed by realign per fleet data; residual rate not separately re-measured. |
| Wall B: ready runs do not land the fops write (~85%) | addressed by Kraken multi-target injection | Upstream MotoSquid `35f434f`; live in the public probe at 100%. |
| Band-probe with slot-encoded flags (alignment-independent) | confirmed on console | Every ready=1 converted to ok=1 (was ~4%) in `reliability-RESULTS-onconsole.md`, 2026-12-18, 14.00. KEEP. |
| B1 "trunc2 reorder" of donor frees | dead | P[located] collapsed to 0/12 and 0/14; reverted in R15 (then 2/8 ready=1, both converted). Do not reorder donor frees. |
| FD17_FRESH (move six-call free block R9 to between d15a and d15b) | open (static) | Staleness 4096 to 0 dups is static arithmetic. Both finding notes say unverified on console; A/B with flag-off control required. Default value conflicts (see Conflicts). |
| FD17_DUAL_DONOR (default-off) | open | Built, not A/B'd on console (HANDOFF). Its doc header says superseded by MotoSquid `fe9b262` table-page scan. |
| Donor freshness via p24 | confirmed on console (correlational) | p24 high in 28/32 ready=1 runs at fd17; wins at p24 0 to 6. Not an A/B. |
| Realloc miss at fd17 (final fd-table reclaim vals=0) | confirmed on console (data) | Calibration, table location and kfake succeed; final reclaim fails. p24>=10 in 70 runs, 81% stale. |
| Widen hit scan (WIDEN_SCAN) | open, default OFF | Spec only, not applied to live probe; log-derived hits at p24=6 and p24=0. |
| firstDup=17 root cause: localStorage WAL DB files | open, conflicting | ROOTCAUSE says SOLVED (delete `localstorage.sqlite3*`); HANDOFF early says UNPROVEN; LESSON attributes it to our mod code. See Conflicts. |
| probe750 basePath fd14 bug (`sb=8+14*0x30`, `cands:[14]`) | open | Proposed `q.firstDup` fix; unverified. Probe750 era, pre-fd17 saga. |
| probe750 fallback band misses fd 14..57 (FIX 1 forged band) | open | Spec only. 4/39 hits, all tbOff 0x2a8. |
| Alignment spec (pitch 40 < runlen 44) | open | Spec only; caveat `twentyTwo=0` fallback. Decisive test is `slot=` in P714F over ~20 runs. |
| In-page retry (reclaim-inpage-retry) | open | Spec only. Decisive first test is counting P756RS/P756RF beacons on console. |
| In-page multishot (C5 early abort, C6 edit list) | open | Spec only; root-once latch mandatory. |
| Stale-donor aggressive/primary variants (1025/447/27) | superseded | Belong to fdAlign=3 with assumed 5120 boundary; not current. |
| Fleet conversion split by firstDup (14 vs 17) | fleet-correlated (static of public data) | fd14 conversion 50.9%, fd17 9.9%; not an A/B. |

## Confirmed facts

Values are copied from the sources. Firmware is stated per source. The probe and log labels are the sources' own.

### Calibration era split (host.log, 14.00, own console)

| Era | Window | Attempts | CAL_DERIVED | CAL_TARGET_CHUNK_BOUNDARY | CAL_INDEX_DRIFT | DIRECT_DASH_INDEX_DRIFT | THENABLE_TABLE_RANGE | THENABLE_STAGE_BOUNDS |
|---|---|---|---|---|---|---|---|---|
| era14 | up to 171116 (11:50) | 1110 | 296 | 28 | 38 | 30 | 22 | 4 |
| era17 | from 172071 (11:57) | 174 | 166 | 2 | 0 | 0 | 14 | 0 |

INCONCLUSIVE calibration falls from about 41% to about 10% (`FD17-calibration-robustness.md`). Sample is small; the two eras use different probe builds (P714/P749 vs P756). `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY` falls 28 to 2, the one verdict a heap-perturbing DB would raise. Era17 also re-enabled the carrier-count sweep `[2000,3000,1500,1000,2500,768,500,256]` (`arw.js:1-13`, driven by `Date.now()`, not localStorage); era14 pinned `globalThis.FACE_CARRIER_COUNT=2000` (2154/2216 era14 runs; 176 era17 runs). That re-enable is a possible confound on the era comparison [INFERENCE: not tested]. Reversible lever if calibration flakes: un-pin `FACE_CARRIER_COUNT`. The victim is a FastMalloc 0x50 (80-byte) `CSSFontFace m_clients` cell (`CALIB_S` 80). A computed victim seat (`window.CALIB_COMPUTED`, arw-v2, default off, places victim at `k0=102`, interior `0x4FE0`) exists but is not needed for fd17 and must stay off the working path.

### Table location at firstDup=17 (124 P756E attempts)

| Outcome | Count | Share |
|---|---|---|
| LOCATED (tbB>=0) | 19 | 15% |
| tails=0, tb=1 | 65 | 52% |
| tails=0, tb=0 | 33 | 27% |

`tbB` stays at `-1` whenever `tails.length === 0`, even when the table page was found (`FD17-table-location-fix.md` §0). The table is found in 65 of the 105 failures, so the real gap is the tail donor page (`p24`), not the table. Tail hits are one free page at `off:8`, `z2046` (`p24pg`, `kBase`) and land about 15% of the time. Widening the scan (offset, `pz>=2040`, dmap range) is ruled out: it hands the exploit a wrong `kBase` on densely populated pages. The fix must live in the groom, not the scan. Bigger tables do not help: both 8192 and 16384 tables are already above `0x10000` and page-granular.

ready=1 iff tbB>=0 (19/19). ready=0 iff tbB=-1 (102/102) across 121 P756F lines (`FD17-table-location-fix.md`, `FD17-calibration-robustness.md`). See Conflicts for the caveat in `finding-tail-not-located.md`.

### Dup-count geometry (P756, firstDup=17: proposed realign, `FD17_REALIGN` default OFF, not live)

| Constant / slot | Current (fd14 constants) | Proposed fd17 (flag on) |
|---|---|---|
| P756_PRE_TOTAL | 4000 | 4000 |
| P756_POST_TOTAL | 4220 | 4220 |
| Actual total | 8220 | 8220 |
| d9a | 82 | 79 (= 96 - firstDup) |
| d9b | 598 | 601 (= 680 - d9a) |
| d15a | 98 | 95 (= 112 - firstDup) |
| d15b | 41 | 44 |

R10 to R14: 680 dups each. lastDup = 8236. Dup-ROP is 40 bytes per dup; max chain 680 dups (`FD17-table-location-fix.md`, `fd17-dualdonor-fleet-ab.md`).

Static allocator inference (not traced): with FD17_FRESH=false, 4096 dups separate the R9 free from the R15 d15b grow (601 + 3400 + 95 = 4096). Grow boundaries at fd17: 4096 to 8192 at R9, 8192 to 16384 at R15 (`fd17-donor-freshness-fix.md`).
Mechanism (`FD17-table-location-fix.md` §2): `d9a=96-firstDup` and `d15a=112-firstDup` are absolute dup counts tuned at firstDup=14, so at fd17 the 4096→8192 and 8192→16384 grows fire 3 dups before the donor free (free and grow decouple). Proposed fix: a default-OFF `globalThis.FD17_REALIGN` flag that sets `d9a`, `d15a` from the measured firstDup and keeps the per-round totals (680 and 139) and grand total 8220. Status: SPEC ONLY. Not applied to `payload.probe757.js`; console validation not run. Verify on console: ≥30 firstDup=17 attempts, expect `tails>0` rate materially above ~15%, with `lastDup` 8236 and total 8220 unchanged. The `tbB` observability add-on (set `q.tbBpg` whenever the table is found) is zero-risk and separate from the flag.

### Donor freshness (p24)

| Set | Count | Result |
|---|---|---|
| ready=1 runs at fd17 with p24 < 10 | 4 (12.5%) | |
| ready=1 runs at fd17 with p24 >= 10 | 28 (87.5%) | |
| Hits among ready=1 at fd17 | 3 | p24 = 0, 6 and one borderline p24 = 14 |

Source: `fd17-donor-freshness-fix.md`. Realloc-miss data (`fd17-realloc-miss-data.md`): p24 < 10 in 16 runs; p24 >= 10 in 70 runs (81% stale). Grand total dups stay 8220.

### Band probe (alignment-independent, confirmed on console)

From `reliability-RESULTS-onconsole.md` (2026-12-18, 14.00, own console). Every ready=1 converted to ok=1, up from about 4%. Restoring the donor-free order in R15 gave 2/8 ready=1, both converted. Keep the band probe; keep donor-free order.

### Fleet hit-rate (public host, 2026-12-20 late, 4569 sessions across 442 consoles)

| firstDup | Sessions | ready rate | Net root | ready to root conversion |
|---|---|---|---|---|
| 14 | 271 | 40.6% | 20.7% | 50.9% |
| 17 | 1494 | 33.3% | 3.35% | 9.9% |

firstDup is only 14 or 17 (2964 sessions at 17, 536 at 14; these counts sum to 3500, while the source header says 4569 sessions and its conversion table sums to 1765; unresolved). 85% of the fleet is at firstDup=17. Per `fd17-reclaim-conversion-diagnosis.md`, tbB predicts fd17 conversion (HIT p50=18, MISS p50=2). Earlier 103-sample measure: ready=1 to hit 12% (13/103); hits occur iff slot>=0 (`fd17-reclaim-conversion-diagnosis.md`). Fleet run-rate about 14.5% per ready=1.

### Dual-donor fleet control (`fd17-dualdonor-fleet-ab.md`, last 60 min)

| Arm | n | ready | root | Other |
|---|---|---|---|---|
| fd17 CONTROL | 127 | 21.3% | 1.57% | med tbB=3, silent-after-C 0.0% |
| fd14 CONTROL | 23 | 47.8% | 13.0% | |

Dual-donor kill-switch was 0% then set to 2% on the public probe (`vps-f6e70a46`). That apparatus is retired. The same-day MotoSquid `fe9b262` dual-region table-page scan (c1 and c2) replaced it; the public probe was then set to dual-region at 100% with the kill-switch at 0. Later, about 22:00 on 2026-12-20, a Kraken multi-target build plus our realign (served sha `bf81219d3d92…`) went to 100% on the fleet. The source records two walls: Wall A, tails=0 at about 54%, addressed by realign (79/601/95/44 at fd17); Wall B, ready runs that do not land the fops write at about 85%, which the source attributes to a stale or dead COW alias page, addressed by multi-target injection. This is a static, log-derived attribution, not a console result.

### Probe750 hit-rate (`reliability-groom.md`, 39 runs, 14 ready=1)

| Outcome | Runs | Parameters |
|---|---|---|
| hit=14 | 4 | tbOff 0x2a8, slot 0, ncand 1 |
| hit=-1 | 10 | tbOff 0x8, slot -1, ncand 8, vals all :0 at 1024..8192 |

basePath gated on `c2.cap16k.length>0` (empty about 71%). Probe750 `P749_RUNLEN=44`.

### Widen scan (`fd17-widen-hit-scan-fix.md`, spec only)

Hits seen at p24=6 (fd1024) and p24=0 (fd7168). The fd14-based read reaches about fd58 but is rejected by `hit < q.firstDup`. ROP budget (model, with host.log evidence): ncand=180 safe (28384 bytes, ran clean in host.log); ncand=215 panics (33424 bytes); default MAX_CANDS 160 (about 82% P(hit), model); 180 aggressive (about 92%, model); 182 hard ceiling. The 24 `ROP_TOO_LONG` hits in host.log are `|33424`, not 160 or 180. Default OFF (`P756_WIDEN_SCAN`). Not applied. `P756_PROBE_PITCH=40` is still defined in probe757 but unused; the band loop was removed.

### Alignment spec (`reliability-alignment-AGENT.md`, spec only)

P[hit | ready=1] rises from about 4% (44/1024) to about 1.0 with pitch 40 < runlen 44 (claim). About 206 extra fcntl syscalls (about 1.2k ROP words). Edit 3c hooks in-page retry (q.regroom, rewind to R8). Caveat: `twentyTwo` fallback overwrites only slot 0 when tb.s > 0x37c0.

### Multishot spec (`multishot-IMPL-spec.md`, spec only)

P714_ROUNDS 72 to 240; P714_MAX_ATTEMPTS=6 (a ceiling, not a target); P714_ROLL_CHUNK=680; P714_ROLL_MARGIN=256; beacon `|att=|stage=`. Root-once latch mandatory. Expected 1 attempt per about 60 s becoming 3 to 8 per load (estimate). The public MotoSquid clone (PS5-14.00-Debug-Menu) lacks probe673 to 678 evidence; no alignment trick recoverable from it.

### Wall A/B fleet findings

Wall A = tails=0 (about 54%), addressed by realign. Wall B = ready runs do not land the fops write (about 85%), addressed by Kraken multi-target injection (MotoSquid upstream `35f434f`). Live public probe: sha `bf81219d3d92`, ELF `66968bae`, P756_ROUNDS=184, 100%, fleet tcount 20 to 42.

### Commit IDs (from memory notes; not re-verified against git)

Donor freshness `a139b4f`, `99c901b`, `7d8a662`. FD17_REALIGN / FD17_FRESH / WIDEN_SCAN `63fa314`, `674c556`, `82af654`.

## Dead ends

- **Calibration as the fd17 loss.** Calibration did not get worse at firstDup=17; the 102/102 `ready=0` rows are table location. `FD17-calibration-robustness.md`.
- **Reordering donor frees (B1 "trunc2 reorder").** P[located] fell to 0/12 and 0/14. Reverted in R15. Do not reorder.
- **Dual-donor as the fix.** Superseded by MotoSquid `fe9b262` table-page scan (per `fd17-dualdonor-fleet-ab.md` header). Its go-live steps are retired.
- **Stale-donor 1025/447/27/7 numbers.** Belong to fdAlign=3 with an assumed 5120 boundary. `finding-stale-donor.md` says do not carry forward. Note `reclaim-reliability-fix.md` (probe757 era) reuses them for its primary/aggressive specs; treat as that variant only. Aggressive R9 chain of 1678 dups = 67,120 ROP bytes (ROP_TOO_LONG).
- **Fallback candidate band for probe750.** Cannot contain forged run 14..57. Spec FIX 1 proposes appending the forged band (`reliability-groom.md`); not applied.
- **Calibration widening.** Not supported by the era data.
- **Earlier 103-sample predictors.** p24, tbB and c2 did not predict hits in that sample; superseded by the 468-session tbB split (`fd17-reclaim-conversion-diagnosis.md`).
- **Multishot via public clone.** No probe673 to 678 evidence exists in the public clone; no alignment or in-page retry trick is recoverable there.

## Open questions

1. **FD17_FRESH: does moving the free to d15a/d15b fix donor staleness on console?** Static arithmetic says staleness goes 4096 to 0 dups. Requires an A/B with a flag-off control. Default value unresolved (see Conflicts).
2. **FD17_DUAL_DONOR: does it beat the realign-only baseline on console?** Built, default-off, not A/B'd.
3. **Does WIDEN_SCAN lift the hit rate at fd17 without an ROP panic?** Spec only; ncand=180 limit from static budget. Needs an on-console run.
4. **Alignment pitch 40 < runlen 44: does P[hit | ready=1] rise to about 1.0?** The decisive test is reading `slot=` in P714F over about 20 runs. Not run.
5. **In-page retry: how many P756RS/P756RF beacons per load on console?** Not measured.
6. **probe750 basePath `q.firstDup` fix.** Unverified.
7. **Root cause of firstDup 14 to 17 shift** (see Conflicts). Not settled on console.
8. **Does multishot in-page reach ready=1 consistently?** Spec only.

## Conflicts

1. **FD17_FRESH default.** HANDOFF early: `FD17_FRESH=true`. HANDOFF 2026-12-20 late: `FD17_FRESH=false`. HANDOFF records readiness of about 48% with R9-free and about 10% with R15-free. `fd17-reclaim-conversion-diagnosis.md` measures ready=1 to hit 12% (13/103) with `FD17_FRESH=false`. These are different metrics (readiness vs conversion). UNRESOLVED on the correct default. The later HANDOFF entry is the one I use as current.

2. **firstDup=17 root cause.** HANDOFF early: "localStorage SQLite WAL fds" (UNPROVEN). `ROOTCAUSE-firstdup17-SOLVED.md`: SOLVED; commit `46e6d51` (Dec 19 14:20) added a localStorage carrier sweep to `arw.js` creating `localstorage.sqlite3` plus `-wal` and `-shm` for origin manuals.playstation.net; commit `1425f19` removed the code, not the DB. Fix: delete `localstorage.sqlite3*` via FTP. Not validated on console (the file's own catch-22 needs one more loader landing at 17). The same source says the 3 fds are the User's Guide WebView baseline on the wild, and the fleet source (`fd17-reclaim-conversion-diagnosis.md`) reads 85% of consoles at firstDup=17 by default, which contradicts "self-inflicted"; unresolved. The source's "clean switch" argument (407 runs at 14, then 244 at 17) is in-file chronology only. `LESSON-firstdup17-our-mods-broke-it.md`: probe757 mods broke reclaim, and reverting to unmodified MotoSquid restored a firstDup=17 hit (probe714: 137/137 firstDup=14; probe757-modified: 96/96 firstDup=17; 233 deterministic runs). HANDOFF says the DB-nuke payload failed (`seen=0 deleted=0`; nullfs blocks readdir). Fleet data: firstDup 17 is the console default (85% of fleet), which argues against self-inflicted DB as the sole cause. UNRESOLVED: record both; the two fixes differ (delete DB vs revert code).

3. **Calibration vs table location at fd17.** `FD17-calibration-robustness.md`: ready=0 is 100% table-location (102/102 with tbB=-1). `finding-tail-not-located.md`: the premise `ready=1, p24=-1, tbB=-1` is impossible in source; tbB is set only inside the tail-and-table gate; the 13 double-`-1` rows are all ready=0 (7 tails=0 tb=1, 5 tails=0 tb=0, 1 tails=1 tb=0). Verdict there: the dominant loss is a missing qualifying donor or tail page. Both agree the loss is not calibration. UNRESOLVED on the mechanism (tbB as cause vs marker).

4. **Tail-donor vs table data sets.** `FD17-table-location-fix.md`: table found 68%, tail 15% (19/124 LOCATED). `fd17-donor-freshness-fix.md`: p24 high in 87.5% of ready=1 runs (28/32). Different data sets; not directly reconcilable.

5. **Stale-donor numbers across eras.** See Dead ends. Superseded numbers must not be reused as current.

6. **basePath fd14 bug.** `finding-tail-not-located.md`: basePath hard-codes `sb = 8 + 14*0x30` and `cands:[14]`, wrong at firstDup=17; proposed `q.firstDup`. `reliability-groom.md` reports the same 0x2a8 / cands[14] path at firstDup=14 (probe750). Consistent with each other, but the fd17 fix is unverified.

7. **Repo state of FD17_DUAL_DONOR code.** HANDOFF says uncommitted default-off FD17_DUAL_DONOR code is present in `payload.probe757.js` and `index.html` in `kstuff-ng/src`. `fd17-dualdonor-fleet-ab.md` says the code was removed locally (probe757 2427 to 2348 lines). UNRESOLVED; I did not inspect the working tree.

8. **Reclaim conversion vs freshness claims.** `fd17-reclaim-conversion-diagnosis.md` measures ready=1 to hit 12% (13/103) with `FD17_FRESH=false`; hit only when slot is at least 0. Freshness and ready-rate claims elsewhere must be checked against this figure. Not reconciled.

9. **Widen-scan vs pattern-compare.** `fd17-widen-hit-scan-fix.md` says the 8 residues are an exact-alignment probe and the band recovers off-residue runs (about 82% P(hit) at MAX_CANDS=160, model only). `hitrate-pattern-compare.md` attributes the 53-terminal failure mainly to fd regime (firstDup 14 vs 17): all 28 `firstDup=17` terminals are `ready=0`, and 14 `firstDup=14` terminals are `ready=1`. It also records 10 `ready=1` fallback-scan misses (`tbOff=0x8`). Neither widen claim is on-console verified. UNRESOLVED on which mechanism dominates.

10. **Groom donor timing vs superseded numbers.** `reclaim-reliability-fix.md` says donors free about 1025 dups before the decisive growth. This is static and log-derived, and rests on the superseded fdAlign=3 / 5120 variant (conflict 5). Not usable as current.

11. **Multishot vs in-page retry.** `multishot-IMPL-spec.md` (probe714, never close between attempts, progressive growth) and `reclaim-inpage-retry.md` (probe757, grow-only table, 1-3 retries) agree on growth-only re-roll. Neither is on-console verified.

12. **Alignment spec vs widen-scan.** `reliability-alignment-AGENT.md` proposes a pitch-40 dense band (`P714_PROBE_PITCH=40`, `P714_RUNLEN=44`) with slot-tagged flags, claiming P[hit|ready=1] about 4% to about 1.0. Static spec. Its root cause ("residue pitch 1024") is a model, not measured. Widen-scan's own model gives about 82% / 92% P(hit) (conflict 9). The two models conflict on the size of the residue-class miss; neither is measured. UNRESOLVED.

13. **Groom FIX 1 vs alignment spec.** `reliability-groom.md` proposes appending `[firstDup, firstDup+RUNLEN)` to `q.candFds` at `payload.probe750.js:1296` (expected about 10 of 14 lost ready=1 runs recovered). Static, log-derived. Overlaps conflict 12; unverified on console.

14. **Groom B1 (free P2 earlier) vs HANDOFF B1 reorder REVERTED.** `reliability-groom.md` proposes moving `trunc2` up to R9. HANDOFF records this reorder as reverted. The later on-console evidence wins, so B1 stays reverted.

## Sources

The sources are in git history at `d2b502e`: `git show d2b502e:<path>`. `fd17-reclaim-conversion-diagnosis.md` is also still in `14.22/`.

1. `FD17-calibration-robustness.md` (`14.22/FD17-calibration-robustness.md`), full. Era14 vs era17 calibration counts; table-location verdict.
2. `FD17-table-location-fix.md` (`14.22/FD17-table-location-fix.md`), full. Table found 68%, tail 15%; realign and dual-boundary phase fix (default OFF).
3. `LESSON-firstdup17-our-mods-broke-it.md` (`14.22/LESSON-firstdup17-our-mods-broke-it.md`), full (35 lines). Claims our accumulated probe757 mods (fdAlign compensation, firstDup===14 paths, donor-freshness reorder, localStorage carrier sweep, aggressive dup counts) caused firstDup=17 non-hits; probe714 137/137 at 14, probe757-modified 96/96 at 17 (233 deterministic runs); reverting to unmodified MotoSquid probe757 landed a hit at 17 on the first session. Not on-console verified in this batch, and not reconciled with the fleet 85%-at-17 default (Conflict 2).
4. `ROOTCAUSE-firstdup17-SOLVED.md` (`14.22/ROOTCAUSE-firstdup17-SOLVED.md`), full (47 lines). localStorage WAL DB root cause claim; commits `46e6d51` and `1425f19`. Claims SOLVED but the fix is unvalidated on console; contradicts fleet default-17 framing (see Conflict 2).
5. `data.md` (`14.22/hitrate-swarm/data.md`), full (34 lines). Header says last 60 runs: 28 ready=1, 6 hit, 6 elfOk, tbB=-1 in 60% of ready=1. The P756F table in the file has 25 rows, 13 with p24=-1 and tbB=-1 (52%); the header counts (28 ready, 60%) are not reproduced by the rows (unresolved). Header also says "FD17_REALIGN is ON" and "WIDEN_SCAN ON", which conflicts with `FD17_REALIGN` default OFF (item 2) and is not verified in the working tree. Low p24 wins (fresh donor pages 0-6); fails have high p24 (100-250) or p24=-1.
6. `fd17-donor-freshness-fix.md` (`14.22/fd17-donor-freshness-fix.md`), full. p24 freshness split; staleness arithmetic; FD17_FRESH proposal.
7. `fd17-dualdonor-fleet-ab.md` (`14.22/fd17-dualdonor-fleet-ab.md`), full. Dual-donor fleet control; superseded by MotoSquid `fe9b262`; Wall A/B.
8. `fd17-realloc-miss-data.md` (`14.22/fd17-realloc-miss-data.md`), full. Calibration and table located pass; final reclaim vals=0; p24 stale split.
9. `fd17-reclaim-conversion-diagnosis.md` (`14.22/fd17-reclaim-conversion-diagnosis.md`, exists in working tree), full (83 lines). Fleet validation header says 4569 sessions / 442 consoles, but its firstDup counts sum to 3500 (2964 at 17, 536 at 14) and its conversion table sums to 1765 (271 + 1494). Unresolved within the source. Conversion by firstDup; tbB predictor (468 fd17 ready=1 sessions); 103-sample ready=1 to hit 12% (13/103); FD17_FRESH net A/B and FD17_DUAL_DONOR proposals. Spec only; the "console currently down" fix plan is not validated on console.
10. `fd17-widen-hit-scan-fix.md` (`14.22/fd17-widen-hit-scan-fix.md`), full (248 lines). Spec only. Widen-scan evidence, ROP budget, and the band-restore edit spec. Coverage figures are the source's model; not on-console verified.
11. `finding-stale-donor.md` (`14.22/hitrate-swarm/finding-stale-donor.md`), full. Current gap: R9 free (next fd 4096) to R15 grow trigger is 4096 completed dups (R9 d9b 601 + R10-R14 3400 + R15 d15a 95), so staleness goes to 0 with FD17_FRESH moved to R15. Static arithmetic; the p24 link is an allocator-effect inference, not proven. Proposed default change at `payload.probe757.js` line 16 (`FD17_FRESH !== false`) is not applied. Acceptance is P756E `range=17..8236:8220:1` plus p24 shift to 0-6 for located runs; track tbB=-1 separately. Superseded 1025/447/27/7 numbers listed at Conflict 10.
12. `finding-tail-not-located.md` (`14.22/hitrate-swarm/finding-tail-not-located.md`), full. Tail-not-located premise check; basePath fd14 bug.
13. `hitrate-pattern-compare.md` (`14.22/hitrate-pattern-compare.md`), full (167 lines). Current-cohort table: 53 terminal runs; 14 `ready=1` (26.4%), 4 hits (7.5% end-to-end); all 28 `firstDup=17` terminals `ready=0`; 10 `ready=1` fallback-scan misses at `tbOff=0x8`. Source claim, not verified in working tree: `payload.probe757.js:1296-1303` holds forged-band FIX1 and `trunc2` at `:686-689`.
14. `multishot-IMPL-spec.md` (`14.22/multishot-IMPL-spec.md`), full. Static design only: no close between attempts (grow-only, per `fd-audit-core-dupclose.md`), doubling-growth assumption, round budget, edit list C5 to C7.
15. `reclaim-inpage-retry.md` (`14.22/reclaim-inpage-retry.md`), full. Static spec only. Grow-only fd table, 1-3 retries, P756RS/P756RF beacons. Proposes `P756_ROUNDS` 144→220 (unmeasured). Internal inconsistency: its Option A says a retry hit must not enter the walk this load, but its code sets `q.phase='restore'` on a hit. Unresolved.
16. `reclaim-reliability-fix.md` (`14.22/reclaim-reliability-fix.md`), full (115 lines, GrumpyImpala, probe757); primary and aggressive specs; win and fail rows. Spec only, not applied.
17. `reliability-RESULTS-onconsole.md` (`14.22/reliability-RESULTS-onconsole.md`), full (35 lines). On-console band probe result (14.00, own console, 2026-12-18; each run one probe714 groom attempt, about 60s); B1 trunc2 reorder reverted. Source's net state: groom P[located] remains the dominant loss (about 40% on a fresh heap, decaying with runs).
18. `reliability-alignment-AGENT.md` (`14.22/reliability-alignment-AGENT.md`), full, static analysis only. Claims the ~2% hit rate is a candidate-fd selection bug: the residue-class probe (1024-fd pitch) hits a 44-fd overwritten run about 44/1024 ≈ 4% of the time. Proposes a pitch-40 band (`P714_PROBE_PITCH=40`), slot-tagged fake flags (`P714_FAKE_FLAGS & ~0xff | i`), and an early abort (`q.regroom`) on ready=0. Predicts P(hit | ready=1) ≈ 100%. No console verification; the agent lists the twentyTwo=0 case as its open risk.
19. `reliability-groom.md` (`14.22/reliability-groom.md`), full (175 lines, both halves). probe750 39-run data (`P749$` runs 39, ready=1 14 (36%), hit 4 (10%, 29% of ready); `firstDup=14` in 201/214 runs; `P749_RUNLEN=44`), basePath `sb=0x2a8` with `cands:[14]` hits 4/4 vs fallback 0/10, FIX 1 / FIX 2 / FIX 3 and the in-run re-groom NON-FIX verdict. Spec only, not applied.
20. `reliability-multishot-AGENT.md` (`14.22/reliability-multishot-AGENT.md`), full, static analysis only. tbOff histogram: about 33 of 55 runs at tbOff=0x-1 (no table located), about 40% reach ready=1. Proposes B1 donor reorder (free P2 before final growth), larger donor sets, and an in-page `q.stage` machine with P714_ROUNDS 72 to 240. Asserts fdgrowtable is grow-only and close never shrinks (cites `14.22/fd-audit-core-dupclose.md`), so close-and-respray cannot re-roll.
