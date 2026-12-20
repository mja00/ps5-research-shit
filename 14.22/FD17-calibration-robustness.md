# FD17 calibration robustness: is the localStorage SQLite DB degrading CSSFontFace calibration?

**Verdict: NO. Calibration is NOT meaningfully worse at firstDup=17. The entire
firstDup=17 problem is table-location (`tbB=-1` / `THENABLE_TABLE_RANGE`), which
is Fd17Groom's domain. Do not add a calibration change. Defer.**

The perturbation-of-calibration hypothesis is contradicted both architecturally
(the SQLite heap does not share the victim's size class) and empirically (the
one verdict that *would* signal heap-geometry perturbation went **down** 28 -> 2
from the clean era to the dirty-DB era).

---

## 1. SQLite allocator routing — perturbation theory is architecturally WEAK

### 1a. localStorage persistence is NetworkProcess-side, not WebProcess-side
`strings libSceNKWebKit.sprx` shows the `localstorage.sqlite3` engine lives in
the **NetworkProcess** storage subsystem, not the WebProcess that runs arw.js:

- `NetworkStorageManager_ConnectToStorageArea*`, `NetworkProcess_SyncLocalStorage`,
  `NetworkProcess_HasLocalStorage`, and source path
  `.../Source/WebKit\NetworkProcess/storage/FileSystemStorageHandle.cpp`.
- The WebProcess only holds a thin in-memory **`StorageAreaMap`** (a key/value
  cache proxy that talks to the NetworkProcess over IPC) — `StorageAreaMap_*`
  strings. That proxy is a small HashMap, not the SQLite engine, WAL buffer, or
  page cache.

So the SQLite page-cache / WAL / schema heap churn happens in the
**NetworkProcess address space**, a different process from the CSSFontFace
victim heap. (The author of arw.js attributes the +3 fds to the DB opening
"in process"; whichever process actually owns the fds, the *heap* allocations
that the hypothesis cares about are the SQLite engine's, and those are
NetworkProcess-side.)

### 1b. Even if opened WebProcess-side, SQLite misses the victim's size class
The victim is the `CSSFontFace m_clients` Vector backing, a **FastMalloc 0x50
(80)-byte** small-size-class cell (`RELIABILITY-bmalloc-calibration.md`:
`CALIB_S` default 80; `cal_derive_phase()` asserts `alloc % 0x50 === 0`).
bmalloc gives **each 1 MB chunk to exactly one size class**. SQLite's footprint
is a handful of **large** allocations — the default page cache is one
multi-hundred-KB block, plus the WAL write buffer and schema — which take
bmalloc's LargeMap / mmap path, landing in entirely different chunks from the
0x50 small-object arena. A one-time large-alloc burst at page open cannot
reshape the 0x50-class chunk geometry that calibration depends on.

**Conclusion: the DB does not contend with the victim's size class.**

---

## 2. 14-vs-17 calibration rate from the log — the decisive evidence

The log splits into a clean natural experiment. `firstDup` transitions exactly
once: fd14 era ends `host.log:171116` (11:50), fd17 era starts `:172071`
(11:57). The fd17 era (lines >171600) is **100% firstDup=17, zero firstDup=14**
(284 vs 0). So "before" = clean console, "after" = dirty DB, no interleave.

| metric (per era) | ERA14 (clean) | ERA17 (dirty DB) |
|---|---|---|
| attempts (`beacon BOOT`) | 1110 | 174 |
| calibration derived (`CAL_DERIVED`) | 296 | 166 |
| **`INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY`** (perturbation signature) | **28** | **2** |
| `INCONCLUSIVE_CAL_INDEX_DRIFT` | 38 | 0 |
| `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT` | 30 | 0 |
| `INCONCLUSIVE_THENABLE_TABLE_RANGE` (table-location, NOT calib) | 22 | 14 |
| `INCONCLUSIVE_THENABLE_STAGE_BOUNDS` | 4 | 0 |
| total calib-stage INCONCLUSIVE / CAL_DERIVED | 122/296 ≈ **41%** | 16/166 ≈ **10%** |

**`CAL_TARGET_CHUNK_BOUNDARY` is the exact verdict the perturbation theory
predicts should rise** (victim pushed into the first/last object page of its
chunk by a disturbed heap). It fell **28 -> 2**. Calibration-stage rejections
overall fell 41% -> 10%. Calibration is *better* behaved at fd17, not worse.

Caveats (honest): the two eras ran different probe builds (P714/P749 vs P756),
and era17 is a smaller, more-recent sample, so the absolute rates aren't
perfectly comparable. But (a) the direction is unambiguous and (b) the one
perturbation-specific verdict collapsed. There is no signal that the DB hurts
calibration. Part of era17's improvement is also that it re-enabled the
carrier-count sweep (§4), whereas era14 was pinned to 2000.

---

## 3. The `ready=0` field is NOT a calibration miss — it is table-location

The project framing calls `P756F ready=0` a "calibration miss". It is not.
`ready = q.exploitReady ? 1 : 0`, and `q.exploitReady = true` is set **only**
inside the table-located branch (`payload.probe757.js:1412`, guarded by the
table page `tb` being found); the else-branch logs `no-tail-or-tb` and leaves it
false. Cross-tab over all 121 `P756F` lines:

- `ready=1` ⟺ `tbB>=0`: **19/19**
- `ready=0` ⟺ `tbB=-1`: **102/102**

So every one of the 102 `ready=0` runs **passed calibration** (it reached the
fd-table groom and emitted a `firstDup=17` baseline) and then died at
table-location. At fd17, `ready=0` is 100% a table-location failure, 0%
calibration. This is Fd17Groom's `tbB=-1` bottleneck, verbatim.

---

## 4. Already-built reversible levers (no new code needed; keep off the hot path)

The DB-robustness concern was already designed for; two reversible mechanisms
exist and neither needs to be touched for the fd17 problem:

1. **Carrier-count sweep (already live).** `arw.js:1-13` deliberately rotates
   `FACE_CARRIER_COUNT` across the spread `[2000,3000,1500,1000,2500,768,500,256]`
   via `Date.now()` (explicitly *not* localStorage, to avoid the 3-fd DB) because
   "no single count calibrates reliably at firstDup=17". The era17 log confirms
   the full sweep was exercised (faceSpray 1000/1500/2000/2500/256/384/500/768).
   The operator currently pins `globalThis.FACE_CARRIER_COUNT=2000` (2154/2216
   era14 runs; 176 era17 runs). **Reversible lever:** if calibration ever flakes,
   un-pin `globalThis.FACE_CARRIER_COUNT` to re-enable the built-in rotation.
   This is the zero-risk A/B — it changes nothing on the default path and simply
   restores the author's intended DB-robust behavior.

2. **Computed victim seat (already built, gated, off by default on arw.js).**
   `RELIABILITY-bmalloc-calibration.md` §Toggle documents `window.CALIB_COMPUTED`
   / arw-v2 "calibration seat": drive the victim's own 0x50 size class to a fresh
   1 MB chunk, then place it as allocation `k0 = 2*objectsPerPage = 102`
   (interior offset `0x3000 + 102*80 = 0x4FE0`, pages 4/5, clear of the metadata
   and tail boundary). This is *exactly* the "fresh-chunk pre-groom /
   retry-until-interior" robustification the task contemplates, and it is already
   reversible (`window.CALIB_COMPUTED=false` ⇒ byte-identical to arw.js, emits
   only `CALIB_SEAT enabled=0`). **It is not needed for fd17** and must stay off
   the working path; recorded only so no one reinvents it.

---

## 5. Bottom line for the operator

- Keep grinding the working `arw.js` / `probe757` unchanged.
- The fd17 hit-rate loss is **table-location** (`tbB=-1`, `THENABLE_TABLE_RANGE`),
  not calibration. Direct effort there (Fd17Groom).
- If calibration *does* start flaking at fd17, the first (free, reversible) move
  is to un-pin `FACE_CARRIER_COUNT` and let the existing sweep run — not to add
  new groom code.
