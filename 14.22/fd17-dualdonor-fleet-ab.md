# FD17 fleet fix — SUPERSEDED by dual-region scan (2026-12-20)

> UPDATE 2026-12-20 ~15:00: MotoSquid shipped commit fe9b262 (same-day, same bug) — a
> **dual-region table-page scan**: at fd17 the table page lands in c1 (P region), not c2, so
> scanning only c2 left tb null -> slot=-1. Readback-only, no groom change, no firstDup shift.
> This SUPERSEDES dual-donor. Actions taken:
> - Local probe757: ported dual-region scan (always-on) AND LEANED — removed FD17_DUAL_DONOR,
>   FD17_FRESH, P756_WIDEN_SCAN (dead branches), inlined FD17_REALIGN. 2427->2348 lines. PARSE_OK.
> - Public probe (vps-f6e70a46 /opt/ps5-host): deployed dual-region at **100%** from the clean
>   pre-dual-donor base + HEN-autoload. served sha 71cebbad8979…, dual-donor gone, HEN kept.
>   Injection `.dualdonor-pct` set to **0** (old flag now a dead no-op). Backup:
>   staging/payload.probe757.js.dualdonor-bak-*.
> - Verify fix working on fleet: `grep -o "tbReg=c[12]" logs/host.log | sort | uniq -c` (c1 hits =
>   Squid's fix catching pages we'd have missed), then watch rootFinal=1 rate vs the 4.4% baseline.
> Dual-donor apparatus below is retired (kept for history).

# (retired) FD17_DUAL_DONOR fleet A/B — apparatus + go-live procedure

**Date:** 2026-12-20 · Goal: A/B the dual-donor fix for fd17 conversion on real fleet traffic
(hundreds of fd17 sessions/day) instead of our single flaky console.

## Why fleet A/B
fd17 = 85% of the fleet; whole 5–6× loss is R15 conversion; `tbB` (R15 band) is the validated gate
(see `fd17-reclaim-conversion-diagnosis.md`). Dual-donor feeds R15 a fresh donor set. Our console is
down + flaky; the public server gets the volume for a statistically-significant answer in hours.

## Server
`vps-f6e70a46` · tailscale **100.94.11.125** · OVH 151.80.59.238 · `/opt/ps5-host` ·
`ps5-host.service` (User=root). SSH **over tailscale** (`ubuntu@100.94.11.125`); the public-IP ssh
alias `ps5-dns` is auto-mode SOFT_DENY. Serves DNS:53 + HTTPS:443 + HTTP:80, probe757 to the fleet.

## DONE this session
1. **host.py A/B injection (DEPLOYED, live, OFF).** New `serve_index_with_ab()` intercepts
   index.html and injects `<script>globalThis.FD17_DUAL_DONOR=true</script>` for a per-load coin-flip
   fraction read LIVE from `/opt/ps5-host/.dualdonor-pct` (default **0** = kill-switch). Per-load roll
   = within-console randomization. no-store. Logs `[LOG] ab index ip=.. pct=.. dualDonor=..`.
   Verified: pct=0 serves clean (no injection), real consoles flow through it, inject path proven on
   the real index.html offline. Backup: `host.py.bak-ab-*`.
2. **Monitor:** `scripts/ab_monitor.py` (treatment=dualDonor=1 vs control, split by firstDup {14,15}
   vs {17,18}; ready / formed-run / root / tbB-median / **panic proxy** = silent-after-P756C%).
3. **Ported fleet probe candidate (syntax-OK, NOT deployed):** the fleet probe757 had **zero**
   dual-donor code AND diverged from local (fleet has HEN-autoload; local has dual-donor). Produced a
   merged candidate (`/tmp/ps5host/probe757.remote.js` on matt-desktop) = fleet probe757 + dual-donor
   + clean-bail P3 validation + `dualDonor=1` marker, HEN-autoload preserved. All additions gated on
   `globalThis.FD17_DUAL_DONOR` (undefined=off) → behavior-identical to live when off.

## LIVE as of 2026-12-20 ~19:28 (user authorized deploy)
- Candidate deployed to live served probe. Served sha `e074952974ee…` over HTTPS, 7 dual-donor refs,
  HEN-autoload preserved. Backup of prior live probe:
  `/opt/ps5-host/staging/payload.probe757.js.live-bak-20261220-142756` (145154 bytes).
- Server has NO node; verified by sha256 identity between the node-checked local candidate and the
  staged/served file (equivalent parse proof).
- **Kill-switch `.dualdonor-pct` = 2** (first exposure). Injection confirmed live at 2.0% (4/200 local
  samples). pct read live per index serve; `echo 0 | sudo tee .dualdonor-pct` = instant off.
- Monitor fixed (regex bug) + redeployed. **Live control baseline (last 60min):**
  - fd17 CONTROL n=127 ready=21.3% root=1.57% tbB(ready)med=3 **silent-after-C=0.0%** (panic floor)
  - fd14 CONTROL n=23 ready=47.8% root=13.0%
  - all CONTROL n=2545 silent-after-C=0.6%
  - No TREAT sessions yet (just enabled; ~2–3 fd17-treat/hr at 2%).

### Next checkpoint (watch procedure)
`ssh ubuntu@100.94.11.125 'sudo python3 /opt/ps5-host/scripts/ab_monitor.py /opt/ps5-host/logs/host.log --since=HH:MM'`
- KILL if fd17/all TREAT `silent-after-C` >> control (≈0%) → `echo 0 | sudo tee /opt/ps5-host/.dualdonor-pct`.
- If flat after ~50–100 fd17-treat sessions, bump to 10% (`echo 10 | sudo tee .dualdonor-pct`) for power.
- WIN signal: fd17 TREAT tbB(ready)med rises above 3 and root% above 1.57%.

## Key correctness notes
- Dual-donor opens `shm3` at R0 → `firstDup` shifts **+1** (fd17→18, fd14→15). This is NOT a bug:
  `FD17_REALIGN` uses the MEASURED firstDup (d9a=96−18), so geometry auto-absorbs the extra donor fd.
  firstDup=18 is a LABEL artifact only; the monitor groups {17,18}=fd17, {14,15}=fd14.
- No firstDup gate needed to run safely: fd14-treatment effect is measured per-arm; add a gate only
  if fd14-treatment root% regresses vs fd14-control.
- Flipping pct>0 on the CURRENT live probe (no dual-donor code) is a harmless **no-op** (flag never
  read) → the experiment only becomes real after the candidate is deployed.

## GO-LIVE procedure (needs user OK for the staging/deploy ssh)
1. Stage + deploy candidate (single reviewed cp), keep pct=0:
   `ssh ubuntu@100.94.11.125` → `sudo cp /opt/ps5-host/staging/payload.probe757.dualdonor.js \
    /opt/ps5-host/document/en/ps5/src/poc/payload.probe757.js` (after staging the file).
   Verify served probe: `curl -sk https://127.0.0.1/document/en/ps5/src/poc/payload.probe757.js -H 'Host: manuals.playstation.net' | node --check -`.
2. **First exposure = tiny:** `echo 2 | sudo tee /opt/ps5-host/.dualdonor-pct` (2%).
3. Watch live:    `sudo python3 /opt/ps5-host/scripts/ab_monitor.py /opt/ps5-host/logs/host.log --since=HH:MM`.
   - Sanity: treatment sessions show firstDup=18 + dualDonor=1, calibrate (ready>0).
   - **Kill immediately if** panic proxy (silent-after-C%) for TREAT >> CONTROL (baseline ≈0%):
     `echo 0 | sudo tee /opt/ps5-host/.dualdonor-pct`.
4. If panic-proxy is flat after a few hundred treatment sessions, bump to 10%; read tbB(treat) vs
   tbB(control) and conversion. Expected win: tbB(treat) rises, fd17 conversion > 10%.
5. On a clean console: before fleet, one smoke test is ideal (confirm firstDup=18 + no panic) — but
   console is down; the 2% + panic-proxy + kill-switch is the bounded substitute.

## Scripts (matt-desktop `scripts/`, also copied to server `scripts/`)
- `analyze_remote_sessions.py` — per-session root vs firstDup/p24/console cross-tab.
- `analyze_fd17_conversion.py` — fd17 winner/loser field mining (found tbB predictor).
- `ab_monitor.py` — live treatment vs control + panic proxy.

## 2026-12-20 ~22:00 — fd17 reliability fix LIVE on fleet (Kraken multi-target + our realign)
Final build deployed to public probe757 (sha bf81219d3d92…), validated on matta's console first
("definitely roots more often"), then pushed 100%. Served over HTTPS verified: multi-target (7),
realign (1), HEN-autoload (3), P756_ROUNDS=184, ELF 66968bae (identical). Fleet executing: tcount=20-42.

### The two walls and their fixes (both now live)
- Wall A — tails=0 (~54%): fd17 tail boundary decoupled. Fix = OUR realign (d9a=96-firstDup etc.;
  79/601/95/44 at fd17, 82/598/98/41 at fd14). Kraken shipped fixed fd14, lacked this.
- Wall B — ready runs don't land the fops write (~85%): the single stomped table page is often a
  stale/dead aliasing COW page, not the live fd-table (cands = /dev/zero dups read 0 = untouched).
  Fix = Kraken MULTI-TARGET injection (p756ScanTargets -> all matching pages, per-target inject
  rounds, union cands). Also handles the tbOff=0x2a8->fd14 wrong-offset sub-case (ScanTargets
  filters cands >= firstDup). This is Squid's shipped code, not a hand-port.

### Key architecture facts
- Kraken (github MotoSquid/PS5-Kraken-Jailbreak) = end-user distribution, vendored from the
  PS5-14.00-Debug-Menu engine repo (synced commit 92550cfe). Our galberik deploy IS Kraken-based
  (ELF byte-identical). Kraken probe757 already has multi-target; we added only realign.
- probe1410 already current (realign deployed earlier + its own ScanTargets multi-target).
- Backups on server: staging/payload.probe757.js.prekraken-bak-*, .prebasepath-bak-*, etc.

### 4-swarm Wall B investigation (all converged)
- KfakeWritePathTrace: MISS = fde still /dev/zero (write didn't repoint live table); stale-alias dominant.
- TableWriteUpstreamDiff: fix = multi-target (upstream 35f434f); ROP-safe (per-round inject).
- HitMissCorrelateMining: tbOff=0x8 right slot but ~15% land; tbB is page-index not readback pop.
- TablePageStalenessAudit: single-page wrong-selection; pm4R readback never submitted (telemetry gap).
