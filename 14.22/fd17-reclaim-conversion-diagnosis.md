# fd17 reclaim conversion (ready=1 → hit) — root cause + fix plan

**Date:** 2026-12-20 · User's #1 pain: "I get ready=1s but they never convert to hits."

## ★ FLEET VALIDATION (2026-12-20 late) — public ps5-host log, 4569 sessions / 442 consoles

The public server (`vps-f6e70a46` tailscale 100.94.11.125, OVH 151.80.59.238,
`/opt/ps5-host`, `ps5-host.service`) serves probe757 to the real fleet and logs every
beacon. `scripts/analyze_remote_sessions.py` + `scripts/analyze_fd17_conversion.py` tally it.

- **firstDup is bimodal: ONLY 14 or 17** (2964× 17, 536× 14 — nothing between). The +3 is
  exactly 3 extra open fds in the WebProcess. **85% of the fleet is firstDup=17** — so 17 is the
  DEFAULT console state, NOT our self-inflicted localStorage DB (the wild has no such DB). The 3
  extra fds are intrinsic to the User's Guide WebView (almost certainly its localStorage SQLite
  WAL triple: .sqlite3 + -wal + -shm). MotoSquid's firstDup=14 is the minority/clean state.
- **firstDup DECIDES the outcome** (strong N):
  | firstDup | sessions | ready | net root | ready→root conv |
  |---|---|---|---|---|
  | 14 | 271 | 40.6% | **20.7%** | **50.9%** |
  | 17 | 1494 | 33.3% | **3.35%** | **9.9%** |
  fd17 `ready` (R9 tail) is nearly as good as fd14 — the entire 5–6× gap is **conversion** (R15).
- **NEW: `tbB` predicts fd17 conversion** (overturns the 103-sample "no predictor" claim below).
  Among 468 fd17 ready=1 sessions, run-formers (slot≥0) vs no-run:
  `tbB HIT p50=18 mean=42 | MISS p50=2 mean=20`. `ncand/c2/p24` show no clean split.
  `tbB` = the R15 readback-band table-page count. MISS≈2 means the band is empty → `tb` null →
  `realFp` never set → `slot=-1` (and on the 14.10 probe, the `POC_DONE_ERR q.realFp` crash).
  **So the validated lever is "populate the R15 band" = feed R15 a fresh donor set = FD17_DUAL_DONOR.**
- Each page load = ONE ready attempt (attempts/session=1); persistence = reloads. fd17 run-rate
  per ready=1 is ~14.5%, so ~7 ready sessions per run × ~3× for the 33% ready rate ≈ 20 loads/loader.

## Measured (103 ready=1 attempts, FD17_FRESH=false, current config)
- **ready=1 → hit = 12%** (13/103). The other 88% get `slot=-1` (no hit).
- hit happens exactly when `slot>=0` (a candidate fd reads back a `slotWant` sentinel).
- `p24`/`tbB`/`c2` do NOT predict hits (HIT p24 mean=158 vs MISS 134, fully overlapping). The
  conversion is essentially a probabilistic reclaim race, not gated by any measured param.
- `slot=-1` means the **kfake run never forms** (pitch-40 scan always catches a run that DOES form,
  since pitch 40 < RUNLEN 44). So the 88% failure is the reclaim not landing, not a scan gap.
  → widening the candidate scan can't help; the run isn't forming.

## Root cause (payload.probe757.js R9/R15 phases)
Two different grows need donors, but the code frees donors only ONCE:
- **Tail / calibration** forms from **d9b's 4096→8192 grow** (round R9).
- **Readback / reclaim** (the kfake run we scan) forms from **d15b's 8192→16384 grow** (round R15).

`FD17_FRESH=false`: donors freed in R9 (mprotectCOW+trunc between d9a/d9b). d9b reclaims them → tail
forms (ready=1 ✓). BUT they sit through R10-R14 (5×680 dups) and are **stale by d15b** → the kfake
run doesn't form → slot=-1 (88%).

`FD17_FRESH=true`: donors freed in R15 (between d15a/d15b) → fresh for d15b, BUT d9b (R9) has no
donors → tail never forms → ready=0 (Calib: 10% located, failures all `tails=0 tb=1`).

**The tail and the readback need donors at two different times; one donor set can't serve both at
fd17** (at fd14 the geometry happened to let one set work). This is THE fd17 conversion wall.

## Fix plan (ranked by risk; ALL need the loader up to A/B — console currently down)

### 1. ZERO-risk: A/B FD17_FRESH on NET hit rate (not calibration)
Prior Calib analysis only measured CALIBRATION (ready rate): R9-free=48% vs R15-free=10%. Nobody
measured NET hits. Net = ready_rate × conversion:
- FD17_FRESH=false: 0.48 × 0.12 = **5.8% net**.
- FD17_FRESH=true: 0.10 × (conversion when the tail DOES form, likely HIGH since donors are fresh) —
  if conversion ≥ 60%, net ≥ 6%; could beat false.
Just toggle the flag, drive N attempts each, compare `ok=1` per attempt. Free experiment, maybe a win.

### 2. THE REAL FIX: dual-donor free (R9 tail + R15 readback)
Free donor set A in R9 (keeps the tail → ready=1) AND a FRESH donor set B in R15 (feeds d15b → kfake
run forms → hit). Needs a 2nd GPU-DMA donor set (shm3Fd/shm4Fd, P756_P3/P4, PM4 builders, mmap/mlock
mirroring the shmFd/shm2Fd setup at lines ~656-694), freed before d15b. Implement as a NEW default-off
flag (e.g. FD17_DUAL_DONOR) so the proven path is byte-identical when off (hard-lesson compliant).
Expected: keep ~48% ready AND lift conversion well above 12% → multiplicative net-hit win.
Risk: touches the fragile GPU-DMA groom; MUST be default-off and A/B'd on-console before trusting.

### 3. Lower value: none from scan widening (run doesn't form; see above).

## Why "once an hour" for the user
Manual driving at ~1 attempt/30-60s × ~3% net hit (≈0.48×0.12 further cut by lower boot ready-rate)
= a loader every ~30-60 min. Autonomous fast retry (drive_loader.py) at ~30s/attempt already cuts
this to ~15-20 min; the dual-donor fix attacks the 12% directly for a bigger structural win.

## Next session
1. Loader up → run experiment #1 (FD17_FRESH net A/B) first — it's free and might already help.
2. Then implement #2 (dual-donor, default-off) and A/B it.
3. Data source: host.log P756F `ready=`/`slot=`/`hit=`/`ok=` per attempt; drive_loader.py can tally.
