# probe757 fd-table reclaim landing — root cause + bounded fix (firstDup=17)

**Author:** GrumpyImpala · Scope: `galberik-userland/document/en/ps5/src/poc/payload.probe757.js` groom/reclaim (R9 donor free + R10-R14 growth spray). **Read-only analysis; edits below are a spec, not applied.** Evidence: `galberik-userland/logs/host.log` (`P756D/E/F` beacons). Grounded by prior docs `14.22/reliability-multishot-AGENT.md` §B0-B3 (probe714 predecessor) and `14.22/reliability-groom.md`.

---

## Verdict (high confidence)

The reclaim is a **stale-donor race**: the forged donor pages are freed **~1025 dups too early** relative to the `fdgrowtable` allocation that actually defines the dumped table. On most `ready=1` runs the freed donor pages decay / get consumed by unrelated kernel allocations during that ~1025-dup gap, so the decisive growth lands on non-donor pages → `fgetfl` reads 0 everywhere → `hit=-1`. On the rare run where the donors survive, the table reclaims the fresh contiguous donor run starting at donor-view page 0 → `hit=ok=1`.

**Highest-leverage bounded change: free the donors *just before* the decisive growth boundary instead of ~1025 dups before it.** It is a 1-2 number edit, costs **zero extra wired/mapped memory** (so it cannot worsen the OOM problem), and does not touch the proven calibration, hit-decode, or spray geometry.

---

## Mechanism (reconstructed, grounds the fix)

Cross-cache stale-GPU-PTE + fdtable swap (confirmed in §B0 of the multishot doc):

1. `shmFd`/`shm2Fd` each `mmap` 256×16 KB (4 MB) at `P756_P`/`P756_P2`, GPU-mapped, `mlock`'d, pre-filled with forged `filedescent` content (`fde_file`, rights `PAY0/PAY1`, stride `0x30`).
2. **R9** (`:719-724`): `mprotect→GPU_W` then `trunc0`/`trunc2` free **both** donors (512×16 KB pages). The GPU PTEs for `P756_P/P2` stay frozen on those now-freed phys pages (stale).
3. The `dup(zeroFd)` spray grows the process fd table through `fdgrowtable`. A grown `fdescenttbl` allocation that **reuses a freed donor phys page** becomes visible through the stale GPU PTE and is read back by the R15 GPU dump (`c1`/`c2`).
4. `p756FindTablePage(c2)` locates the `fde` array; `R16` `fgetfl` sweep over `candFds` reads the forged flags → hit.

### The growth-boundary timing (the whole problem)

`fdgrowtable` grows at discrete size-class boundaries (the `20·2^k` sequence `…,2560,5120,10240,…`; the probe714 doc already named the `5120→10240` boundary, and it is consistent with every `P756D/E` beacon here).

Measured, stable across all recent runs:
- `P756D preEndFd=4013` → after PRE the table is the **5120-class** (holds fds 0-5119). PRE does **not** cross a boundary.
- `P756E firstDup=17|lastDup=8233` → POST crosses **exactly one** boundary: **fd 5120 → grow to 10240**. `8233 < 10240`, so there is **no second growth**. The 10240-table is the one dumped and scanned.

Where the free sits vs where the decisive growth fires:

| point | fd (firstDup=17) | event |
|---|---|---|
| R8 `dupPreEnd` | ~4013 | PRE end, table=5120 |
| R9 `d9a` = **82** (`:718`) | ~4095 | |
| R9 `trunc0`+`trunc2` (`:721,:724`) | **~4095** | **both donors freed here** |
| R9 `d9b` = 598 (`:725`) | ~4693 | no boundary |
| R10 (`:730`, 680) | 4693→5373 | **crosses 5120 → `fdgrowtable(10240)` = the decisive reclaim** |

**Gap between free and the decisive growth = `d9b`(598) + ~427 into R10 ≈ 1025 dups.** That is the staleness window. (Note the two donor truncs are already both in R9 — the §B1 reorder from the probe714 doc is applied — but R9 is now ~1025 dups *below* the real boundary, so the frees are far too early. §B3 "free as late and fresh as possible" is **violated**.)

### Evidence it is staleness, not decode (the `p24` tell)

`p24 = tail.pg` = the donor-view page where the reclaimed table fragment's kernel-pointer leak appears. Across every `ready=1` run:

| run | p24 | tbOff | hit |
|---|---:|---|---|
| **win** | **6** | 0x8 | **1024 (ok=1)** |
| **win** | **0** | 0x8 | **7168 (ok=1)** |
| fail | 111 | 0x18 | -1 |
| fail | 123 | 0x8 | -1 |
| fail | 146 | 0x8 | -1 |
| fail | 237 | 0x8 | -1 |
| fail | 248 | 0x8 | -1 |
| fail | 254 | 0x8 | -1 |

Perfectly separable: **both wins land the donor run in the first ~6 pages (contiguous, from page 0); every fail lands scattered in high pages (>100)**, with all `vals=0`. That is the signature of fresh-in-order donor reuse (win) vs partially-consumed stale donors where the table only catches scattered high survivors (fail). The post-fix fails read **all zeros** (not a forged-but-rejected value), confirming the physical page was not reclaimed — a landing miss, not a decode miss. Same `tbOff=0x8`, same `ncand`, bimodal outcome ⇒ page-level all-or-nothing race, exactly as the assignment describes.

---

## Primary fix — free fresh (net-zero, zero-risk)  ★ RECOMMENDED FIRST

Shift the donor free from ~fd 4095 to ~fd 4673 **without changing the total dup count**, by moving dups from `d9b` (post-free) into `d9a` (pre-free). R9's total stays 680, so `lastDup`, `closeEnabled`, `RLIMIT_NOFILE` pressure, and every later round are byte-identical.

- `payload.probe757.js:718` — `d9a`: `82` → **`660`**
- `payload.probe757.js:725` — `d9b`: `598` → **`20`**

Effect: donors freed at ~fd 4673; R10 crosses 5120 ~427 dups later. **Staleness 1025 → ~447 (≈2.3× fresher).** `d9a=660` keeps pre-free fd (4673) well under the 5120 boundary, so no premature pre-free growth. `d9b=20` keeps the raw block non-empty (avoid `p756DupRaw(…,0)` → empty plan entry).

- **OOM risk: NONE.** No change to wired pages (`mlockP/P2` still 8 MB), DST/SRC/BIG maps, SHM donor sizes, dup total, or fd count. Pure reordering within R9.
- **Boundary-robust:** correct for any real boundary above 4673; does not depend on the exact `5120` value.

---

## Aggressive fix — free at the boundary (optimal, 2 preconditions)  ☆ IF PRIMARY UNDER-DELIVERS

Push the free to just under 5120 so the decisive growth fires **~27 dups** after the free (inside `d9b`), i.e. near-zero staleness.

- `payload.probe757.js:718` — `d9a`: `82` → **`1080`**  (free at ~fd 5093, `d9b` crosses 5120 at +27)
- `payload.probe757.js:32` — `P756_POST_TOTAL`: `4220` → **`5218`**  (keeps `P756_TOTAL_DUPS` == new `cnt` so `closeEnabled` at `:1319` stays true; without this the cleanup-close is disabled and dups leak)

Effect: `lastDup` ≈ 9230 (still < 10240 → still only one growth). **Staleness 1025 → ~27.** Expected to reproduce the win's low/contiguous `p24` landing on most `ready=1` runs.

- **Preconditions (operator must confirm on-console):**
  1. `RLIMIT_NOFILE` headroom to ~9230 fds. The current spray reaches 8233 deliberately (`P756E range …:8217:1`, the trailing `:1` = `closeEnabled`, proving the full spray succeeds without `ENFILE`), and PS5 `maxfilesperproc` is large, so this is probable but unverified. If `P756E range` shows fewer than ~9214 or `closeEnabled`=0, back off `d9a` (e.g. 1080→900) and `POST_TOTAL` accordingly, or use the primary fix.
  2. Decisive boundary is ~5120. If a run regresses (growth happened pre-free: table geometry/`p24` worse than today), lower `d9a` until `preEndFd + d9a` sits ~20 below the actual boundary. `d9a` **must** keep `preEndFd + d9a < boundary` (ceiling ≈ 1097 at `preEndFd=4013`).
- **OOM risk: NONE.** Adds ~998 fds = ~48 KB of **kernel** fd-table memory; the WebProcess JS heap and all wired/mmap'd regions (the actual OOM sources) are untouched.

---

## Secondary lever (only if timing alone is insufficient) — enlarge the donor set (§B2)

More donor pages → higher table/donor overlap probability (linear). `P756_PAGES 256→512` (per region → 8 MB each) and/or add P3/P4 donor regions.

- **OOM risk: MODERATE and real.** Donor regions are `mlock`'d (wired): `256→512` doubles wired donors 8 MB → 16 MB, and `P756_DST_LEN` (`3*VPLEN`) must grow by one `VPLEN` per extra scan window (+4 MB mapped each). This directly adds to the memory-pressure budget the probe already strains. Keep total wired ≤ ~64 MB. **Do not combine with other memory increases.** Prefer the timing fix first precisely because it has no OOM cost.

---

## Non-levers (do not spend a run on these)

- **Raise `POST_TOTAL` alone** for "more spray": does not add reclaim attempts — there is only one growth (5120→10240). Raising it far enough to cross 10240 triggers a **second** growth that *frees the reclaimed table before the dump* (regression). Only raise it in lock-step with `d9a` as in the aggressive fix.
- **More `candFds`:** post-decode-fix fails are all-zero across already-probed pages (14:48 even probed pages 2/5/8 — all 0). The forged page is physically absent; no read-side change recovers it.
- **close()+re-dup to re-roll:** `fdgrowtable` never shrinks; closing fds and re-spraying the same count re-allocates nothing (confirmed §C2). Only progressive growth past the next boundary re-rolls — not applicable to a single-shot landing fix.

---

## Verification (what to watch on-console)

1. `P756E range=17..N:cnt:closeEnabled` — confirm `closeEnabled`=1 (spray completed, no `ENFILE`) and read `N`=`lastDup`.
2. `P756F p24` — the fix should drive `p24` **down** (toward 0-6, the win band) on `ready=1` runs. Rising hit rate tracks the fraction of runs with low/contiguous `p24`.
3. `P756F hit/ok` — more `ready=1` runs converting to `ok=1`.

Apply the **primary** (net-zero) fix first: it is provably safe, OOM-neutral, and more than halves the staleness window. Escalate to the aggressive fix only if `p24` is still high and `RLIMIT_NOFILE` headroom is confirmed.
