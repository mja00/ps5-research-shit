# probe750 fdtable-groom hit-rate: dominant loss cause + fix spec

Scope: `galberik-userland/document/en/ps5/src/poc/payload.probe750.js`, the
fdtable groom (fd spray → reclaim freed table page → scan candidate fds →
`fgetfl` match). Evidence: `galberik-userland/logs/host.log` (185k lines).
Read-only analysis; no files edited, nothing run on console.

Key beacons:
- `P749F` (per-round groom diagnostic): `ready|p24|c2|tbB|tbOff|slot|ncand|kfake|want|hit|ok|vals|...`
- `P749E` (scan detail): `...|c2cap8k|c2cap16k|c2tails|note|...`
- `P749$` (run summary): `ready|hit|...`

---

## 1. Dominant loss cause (quantified)

From the whole log:
- `P749$` runs: **39**; `ready=1`: **14** (36%); end-to-end hit (`hit>=0`): **4** (10% of all, **29% of ready**).

Cross-tab of the 14 `ready=1` runs (P749F), **perfectly bimodal**:

| outcome | count | tbOff | slot | ncand | candidate fds (`vals`) |
|---|---|---|---|---|---|
| `hit=14` (success) | **4** | `0x2a8` | 0 | 1 | `14:305397883` |
| `hit=-1` (fail)    | **10** | `0x8` | -1 | 8 | `1024,2048,3072,...,8192` → all `:0` |

So the loss is **not** category (a) "tail not located" and **not** (c)
"reclaim not landing": in every failing `ready=1` run the table page IS located
(`tbB` is a valid index, forged-fp markers present, `count>=30`). It is category
**(b): tail located but the candidate-fd scan probes the wrong fds.**

### Root cause (exact)

There are two code paths that build `q.candFds`:

1. **basePath** (`src/poc/payload.probe750.js:1283-1290`): fires only when
   `useC2 && c2.cap16k.length > 0`. It hardcodes the forged fd:
   `sb = 8 + 14*0x30 = 0x2a8`, `cands: [14]`. **This path hits 4/4.**
2. **fallback** `p749FindTablePage` (`:346-388`, assigned at `:1296`): runs when
   basePath does not fire. Its candidate formula
   (`:380-382`: `num = k*0x4000 + s - 8; fd = num/0x30`) with the located
   offset `s = 0x8` enumerates the strided band **{1024, 2048, …, 8192}**.
   **This path misses 10/10.**

The forged fd run is deterministic: `firstDup=14` in 201/214 runs, and
`P749_RUNLEN=44` (`:71`). The dup groom forges exactly fds **[firstDup,
firstDup+RUNLEN) = 14..57** — confirmed because every basePath success lands
`hit=14=firstDup`. The fallback band {1024..8192} **structurally cannot contain
14..57**, so it never matches, regardless of how good the reclaim was.

Why basePath doesn't fire 71% of the time: `c2.cap16k` is empty in nearly all
recent `P749E` lines (the GPU read view isn't capturing a full 16K page). That
is a harder, separate GPU/view problem — but it is the WRONG thing to chase,
because the reclaim itself already succeeded in those runs. The cheap win is to
make the fallback probe the fds that are actually forged.

**Verdict: ~71% of `ready=1` runs (10/14) are lost purely to a wrong fallback
candidate set. The reclaim landed; the scan looked in the wrong place.**

---

## 2. Ranked fixes (exact `file:line` edit specs)

### FIX 1 — Always probe the deterministic forged band [firstDup, firstDup+RUNLEN)  ★ HIGHEST LEVERAGE, SAFE

The forged run is always `firstDup .. firstDup+RUNLEN-1`. Append it to the
candidate set so round 16's `fgetfl` scan probes the real fds no matter which
path produced `tb`.

At `src/poc/payload.probe750.js:1296`, after
`... q.candFds = tb.cands;` append:

```js
      q.candFds = tb.cands.slice();
      // Forged dup run is deterministic: fds [firstDup, firstDup+RUNLEN).
      // basePath proves fd==firstDup(=14) is the real forged slot; always probe
      // the whole run so the fallback path hits too. fgetfl(F_GETFL) is a safe,
      // read-only syscall; the R===16 slotWant check (:1427-1431) rejects any
      // non-forged fd, so extra candidates can never cause a false positive.
      for (let fd = q.firstDup; fd < q.firstDup + P749_RUNLEN && fd <= q.lastDup; fd++) {
        if (q.candFds.indexOf(fd) < 0) q.candFds.push(fd);
      }
```

(`.slice()` so we don't mutate `tb.cands`; drop it if `tb.cands` is already
fresh per call — it is, but slice is harmless.)

- **Safety: provably safe.** Only adds `fcntl(fd, F_GETFL)` probes (syscall 92,
  cmd 3) at `:739-740`. No kernel writes, no object manipulation. Hit validation
  at `:1427-1431` requires an exact `slotWant` flag match AND the bounds check
  `hit>=firstDup && hit+RUNLEN-1<=lastDup`; a non-forged fd returns normal flags
  → no match → no false hit. If the reclaim truly missed, no band fd matches and
  `hit` stays `-1` (no regression). The 14..57 fds are the process's own dup'd
  fds, so `fgetfl` on them is benign.
- **Cost:** `ncand` goes 1→~45 or 8→~52, i.e. ~44 extra `fcntl` calls in round
  16. Negligible next to that round's GPU submit + `sleep50`.
- **Expected effect:** converts most of the 10/14 fallback losses into hits (the
  table page is already forged in those runs). Lifts ready→hit from 29% toward
  ~90%, roughly **tripling end-to-end hit rate (10% → ~30%)** with no extra page
  loads.

### FIX 2 — Make basePath (reliable fd=14) fire without a 16K capture  ☐ MEDIUM, mostly subsumed by FIX 1

basePath is gated on `c2.cap16k.length > 0` (`:1283`), which is empty ~71% of
`ready=1` runs. Since `firstDup` is known and the slot (fd 14) is deterministic,
basePath's precondition is unnecessary. Lower the gate: when `useC2` and a tail
exists but `cap16k` is empty, still construct the fd-14 `tb` directly from the
located table page.

At `src/poc/payload.probe750.js:1283`, broaden:

```js
    if (useC2 && (c2.cap16k.length > 0 || (tb && tb.pg >= 0))) {
      const bp = c2.cap16k.length > 0 ? c2.cap16k[0] : tb.pg;
      const sb = 8 + 14 * 0x30; // 0x2a8
      const fp0 = p749U64(c2.b, bp * P749_SZ + sb);
      if (fp0 > 0x1000n) {
        tb = { pg: bp, s: sb, fp: fp0.toString(), count: 341, total: 341, cands: [14] };
        basePath = 1;
      }
    }
```

- **Safety: safe-ish.** Still only drives `fgetfl` candidates downstream; the
  `fp0 > 0x1000n` guard keeps it from forging on garbage. But it relies on the
  fallback `tb.pg` being the correct table page; if `p749FindTablePage` picked a
  wrong page, `sb` reads a non-marker and `fp0<=0x1000` rejects it (no harm).
- **Note:** FIX 1 already recovers these runs more robustly (it probes the whole
  run instead of trusting one hardcoded slot). Prefer FIX 1; keep FIX 2 only if
  you want `ncand=1` precision.

### FIX 3 — In-run groom RE-SCAN retry (no page reload)  ☐ OPTIONAL, LOW RISK

If after round 16 `hit<0` but `exploitReady` indicators say the page was forged
(`tbB>=0`, marker `count>=30`), re-emit the `fgetfl` candidate scan a second
time over a widened band in a spare round before giving up. Mechanism: gate a
duplicate of the `:720` R===16 call block on a retry counter, reusing the same
`q.candFds` (plus FIX 1's band). Round budget is ample (`P749_ROUNDS=144`;
rounds 17-143 idle when `!exploitReady`). This is a pure RE-SCAN (more `fgetfl`),
not a re-groom, so it is as safe as FIX 1. Marginal once FIX 1 lands (one scan
already covers the real fds); include only if intermittent `fgetfl` read drops
are observed.

### NON-FIX — In-run GROOM retry (re-spray + re-reclaim)  ⚠ RISKY, WRONG LEVER

Re-running the 8220-dup spray + GPU PM4 overwrite mid-run would target the
reclaim-missed class (`ready=0`, `tails=0`), **not** the dominant loss here (the
reclaim already landed). It is expensive (thousands of syscalls), tied to the
fixed mmap layout, and risks destabilizing the already-fragile WebProcess heap.
Do not pursue for the hit=-1 problem — FIX 1 solves it at ~zero risk. (Reclaim/
calibration misses are CalibReliability/ThroughputReliability's territory.)

---

## 3. In-run retry feasibility (Q3)

- Round budget: `P749_ROUNDS=144` (`:3`). Core groom/scan is rounds ~0-16;
  kernel-RW/ELF phases are 17+, which **idle (`return [p749E()]`) when
  `!exploitReady`**. So 120+ rounds are free when the groom misses.
- A **RE-SCAN** retry (FIX 3) is cheap and safe and fits trivially.
- A **re-GROOM** retry is feasible budget-wise but risky and aimed at a
  different failure class; not recommended.
- Crucially, the dominant loss needs **no retry at all** — the correct fds were
  reclaimed in the same round; they just weren't probed. FIX 1 probes them in the
  existing round 16.

---

## Highest-leverage single change

**FIX 1** (append `[firstDup, firstDup+RUNLEN)` to `q.candFds` at
`payload.probe750.js:1296`). One localized, provably-safe edit; adds only
read-only `fgetfl` probes; expected to recover ~10/14 lost `ready=1` runs and
roughly triple end-to-end hit rate, applyable and testable in one on-console
session.
