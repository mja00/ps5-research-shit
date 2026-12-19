# Making CALIBRATION deterministic: bmalloc/IsoHeap/Gigacage geometry (14.00)

Reverse-engineered from `dumps/14.00/webkit/libSceNKWebKit.sprx` (WebKit
605.1.15, build `Neko.1400.PPR.Dist`) and `NKWebProcess.self`. Goal: replace the
empirical carrier-count sweep with computed victim placement.

**How to read offsets here:** the sprx has no section headers; its first LOAD
segment maps file-offset `0x4000` -> vaddr `0x0`, and *every* LOAD segment keeps
`vaddr = fileoffset - 0x4000`. So the addresses below are the module RVA (what
you get after subtracting the ASLR load base at runtime). All disassembly done
on a flattened image (`tail -c +0x4001 libSceNKWebKit.sprx`) where
`fileoffset == vaddr == RVA`.

Legend: **[V]** = verified from binary disassembly/immediates; **[D]** = derived
from verified facts; **[U]** = upstream WebKit-605 source, consistent with the
binary but not independently re-derived here.

---

## 0. TL;DR / the actionable result

1. **bmalloc chunk = 1 MB, verified** (`and reg, 0xFFFFFFFFFFF00000` everywhere,
   e.g. RVA `0x2ab14cc`). Each 1 MB chunk serves exactly **one size class**.
2. **The first 3 pages (0x0..0x3000) of every chunk are metadata** (chunk header
   + 4096-byte line table + 256-entry page table). Only `0x3000..0x100000`
   (253 pages, 1012 KB) holds objects. **This is the whole story behind
   `CAL_TARGET_CHUNK_BOUNDARY`**: a victim that lands in the first object page
   (just above the metadata) or the last object page has no valid same-chunk
   neighbour at the delta calibration assumes, so the stage-address check
   rejects it.
3. **The victim (CSSFontFace `m_clients` Vector backing) is a plain FastMalloc
   allocation; it is NOT in any Gigacage.** The exploit's "carriers", if they
   are ArrayBuffers/typed arrays, live in the **Primitive Gigacage** — a
   *different* virtual region. Spraying carriers therefore does not
   deterministically place the FastMalloc victim; it only perturbs it through
   global VM pressure / scavenger timing. **That cross-region mismatch is the
   root cause of the carrier-count lottery.**
4. **Fix (calibration):** stop spraying carriers to move the victim. Instead
   spray *same-size-class FastMalloc objects* (see §5) to drive the victim's own
   size-class heap to a fresh chunk, then place the victim as the k-th
   allocation with `objectsPerPage < k < (253-1)*objectsPerPage`. That lands it
   deterministically in the chunk interior. `firstDup` (the WebProcess fd
   baseline) is a **separate, already-solved** problem (§4): it is deterministic
   per build and must be handled *relative* to a runtime measurement, never
   hardcoded.

---

## 1. bmalloc chunk / page / line structure  **[V]**

### 1.1 The size constants, verified from code

Every bmalloc "object -> metadata" lookup inlines the same arithmetic. From the
deallocator-log drain at RVA `0x2ab14b9` (identical copy at `0x2ab1579`):

```
mov  rcx, [rbx+r12+0x10]       ; obj = logged pointer
mov  rdx, rcx
and  ecx, 0xfffff              ; offsetInChunk = obj & (chunkSize-1)   -> chunkSize = 0x100000 = 1 MB
and  rdx, 0xfffffffffff00000   ; chunk        = obj & ~(chunkSize-1)
mov  eax, ecx
shr  eax, 0x08                 ; lineNumber   = offsetInChunk >> 8      -> smallLineSize = 256
dec  byte [rdx+rax*1+0x28]     ; --chunk->lineRefCounts[lineNumber]     -> line table @ chunk+0x28, 1 byte/line
```

From the page deref helper at RVA `0x2ab35f0` (called when a line's refcount
hits 0):

```
shr  rcx, 0x0c                 ; pageNumber = offsetInChunk >> 12        -> smallPageSize = 4096
lea  rax, [rcx+rcx*2]          ; pageNumber*3
lea  r9,  [rdx+rax*8 ...]      ; chunk + pageNumber*24                   -> SmallPage stride = 24 bytes
... [r9+... +0x1028]           ; page table base = chunk+0x1028
mov  word [r9+...+0x1038], cx  ; SmallPage.flagsWord @ page+0x10
movzx eax, byte [r15+0x12]     ; SmallPage.sizeClass @ page+0x12
```

| constant | value | evidence |
|---|---|---|
| `chunkSize` | **0x100000 (1 MB)** | `and reg,0xFFFFFFFFFFF00000` + `and e,0xfffff` **[V]** |
| `smallLineSize` | **256** | `offsetInChunk >> 8` **[V]** |
| `smallLineCount` / chunk | **4096** | 0x100000 / 256 **[D]** |
| `smallPageSize` | **4096** | `offsetInChunk >> 12` **[V]** |
| `smallPageCount` / chunk | **256** | 0x100000 / 4096 **[D]** |
| lines per page | **16** | 4096 / 256 **[D]** |
| `sizeof(SmallPage)` | **24 (0x18)** | `pageNumber*3*8` stride **[V]** |
| `sizeof(SmallLine)` | **1 byte** (bare refcount) | `dec byte [...]` **[V]** |

### 1.2 Verified Chunk layout (1 MB small chunk)

```
chunk+0x0000  Chunk header               (~0x28 bytes: free-list heads, pageClass, object-type)
chunk+0x0028  uint8  lineRefCounts[4096]  (0x1000 bytes)                 ends chunk+0x1028   [V]
chunk+0x1028  SmallPage pages[256]        (256 * 24 = 0x1800 bytes)      ends chunk+0x2828   [V]
chunk+0x3000  <object storage begins>     (first whole page past 0x2828 = page 3)            [D]
chunk+0xFFFFF end of chunk
```

`SmallPage` (24 bytes, from `0x2ab35f0`) **[V]**:
```
+0x00  SmallPage*  prev     (free/active list linkage)
+0x08  SmallPage*  next
+0x10  uint16      flagsWord (refcount in bits 8..14, mask 0x7F00; low byte = flags)
+0x12  uint8       sizeClass (index into Heap's per-class free-list array)
+0x13  uint8       (slide/hasFreeLines)
... packed to 24 bytes
```
Note the deallocator indexes the Heap's per-size-class bucket as
`[heap + sizeClass*8 + 0x28]` and a secondary table as `[r8 + sizeClass*16]`
(`0x2ab365f`), confirming one free-list bucket per size class.

### 1.3 Why a victim lands "near a chunk boundary" (`CAL_TARGET_CHUNK_BOUNDARY`)

Computed, not guessed:

- Usable object span = `0x3000 .. 0x100000` = **0xFD000 bytes = 253 pages**
  (pages 0,1,2 are header+line-table+page-table). **[D]**
- Calibration assumes the victim `m_clients` table and its grooming neighbour
  sit in the **same** 1 MB chunk at a known delta. That holds only while the
  victim is in the chunk *interior*.
- Two boundary failure bands:
  - **Low band** `chunk+0x3000 .. chunk+0x3000+objSize`: the victim is the first
    object in the chunk; anything "below" it at the calibration delta is inside
    the page-metadata table, not an object -> `STAGE_ADDRESS_VALIDATION`.
  - **High band** `chunk+0x100000-objSize ..`: the "next" object at
    `victim+delta` is in the *following* chunk (its own metadata region) ->
    `CAL_TARGET_CHUNK_BOUNDARY`.
- Because bmalloc bump-allocates upward from `chunk+0x3000`, the first few and
  last few allocations into a fresh chunk fall in these bands. A blind spray
  hits them a predictable fraction of the time, which is exactly the observed
  calibration miss rate.

---

## 2. IsoHeap vs FastMalloc: what routes where  **[V]/[U]**

- The general heap is **FastMalloc / `SceNKFastMalloc`** (strings present), which
  is the bmalloc `Heap` with `HeapKind::Primitive`-less default kind described in
  §1. All `WTF::Vector` backing stores go through FastMalloc — **always**, never
  IsoHeap. So the **`m_clients` Vector backing is a FastMalloc allocation of
  `capacity * sizeof(ptr) = capacity*8` bytes** and obeys §1 geometry. **[U, binary-consistent]**
- **IsoHeap** (`bmalloc_IsoHeap` string present; `BMScavenger` thread) gives a
  *dedicated* chunk stream per iso-typed C++ class, so iso objects of class A
  never share a chunk with class B or with FastMalloc. In WebKit 605,
  `CSSFontFace` itself is a **FastMalloc** object (`CSSFontFace.cpp` present; no
  `WTF_MAKE_ISO` for it in this vintage) — iso-heaping of `CSSFontFace` landed in
  later WebKit. So **both** the `CSSFontFace` object and its `m_clients` backing
  are FastMalloc. **[U]**
- Determinism consequence: because the victim is FastMalloc, you *can* place it
  with FastMalloc allocations of the matching size class (they share the same
  size-class chunk stream). IsoHeap would have *prevented* this (segregated
  stream); it does not, which is good for us. The `firstDup` byte table lookups
  and the per-class free-list buckets in §1 are the mechanism you drive.

---

## 3. Gigacage  **[V] cages exist; [U] sizes**

`Gigacage.cpp` is compiled in. Verified string/xref evidence:

- Cage kinds present: **Primitive** and **JSValue** auxiliary cages
  (`"Primitive Gigacage Auxiliary"` xref'd at RVA `0xaab36f`,
  `"JSValue Gigacage Auxiliary"` at `0xaab3d8`). **[V]**
- A process-global config struct is used (`lea rcx,[0x0317b6e8]`, in the RW
  segment) with per-kind cage records at struct offsets **+0x440 (JSValue)** and
  **+0x780/+0x788/+0x790 (Primitive)** — each record holds basePtr/size/enabled.
  **[V]**
- Primitive cage can be *disabled asynchronously* under pressure
  (`"Primitive gigacage disabled asynchronously"` handler at RVA `0x638cc`,
  clears a flag with `and byte [rbx+0x80],0xef`). **[V]**
- Reservation scale: the 32 GB immediate `0x800000000` appears pervasively in the
  WTF region; standard Gigacage reserves a ~32 GB window per cage plus runway.
  Treat the exact byte-size as **[U]**; it is not needed for calibration.

**Exploit implication (the important part):** Gigacage covers **JSC auxiliary
buffers** — typed-array / ArrayBuffer backing stores (Primitive) and butterflies
(JSValue). It does **NOT** cover WebCore FastMalloc/IsoHeap objects. Therefore:

- The CSSFontFace victim and its `m_clients` table are **outside** the cage.
- The kernel fd-table (the UAF target) is **outside** WebKit's address space
  entirely — Gigacage is irrelevant to it.
- If the exploit's carriers are ArrayBuffers, they are **inside** the Primitive
  cage — a disjoint VA region from the victim. **Spraying caged carriers cannot
  deterministically position an uncaged victim.** This is the structural reason
  the carrier-count sweep is a lottery rather than a computation.

---

## 4. `firstDup` (WebProcess fd baseline)  **[V] mechanism; already solved**

`firstDup` is the lowest free fd number at exploit time = count of fds the
WebProcess already holds. It is **100% deterministic per build** (0 variance; see
`LESSON-firstdup17-our-mods-broke-it.md`: 137/137 at 14, 96/96 at 17).

Mechanism of the 14-vs-17 (+3) split, confirmed:

- The WebProcess image **does** contain in-process SQLite with WAL
  (`SQLiteDatabase.cpp`, `SQLiteIDBBackingStore.cpp`, WAL/`-shm` handling, the
  `ObservedDomains`/`Cookie` schema strings are all in `libSceNKWebKit`). **[V]**
- Opening one WAL-mode SQLite database costs exactly **3 fds**: `db` + `db-wal` +
  `db-shm`. The `+3` that pushed us from `firstDup=14` to `17` was **our own
  added localStorage carrier** opening one such WAL database in-process (per the
  lesson), not a console difference.
- `NKWebProcess.self` itself is a thin launcher (sets up DMEM/Piglet GPU memory,
  then calls `SceNKWebProcessMain` exported by `libSceNKWebKit`); its fixed fds
  are stdio + GPU/DMEM device + the IPC socket(s) to UIProcess/NetworkProcess.
  The *variable* part is storage-backend WAL fds like the one above. **[V]/[D]**

**Do not hardcode `firstDup`.** The correct design (MotoSquid's, now shipping)
is firstDup-agnostic: measure it once at runtime (the first fd your spray
obtains == the baseline) and express every groom offset and bound *relative* to
it — `fd >= firstDup`, `hit < firstDup`, with groom deltas `dPre=208`,
`d9a=82`, `d9b=598`. That is already landing at `firstDup=17`. The only lesson to
carry into *calibration* work: don't add storage/localStorage carriers (they
move `firstDup` by 3 as a side effect) and don't special-case a fd value.

---

## 5. Concrete calibration recommendation (replace the sweep)

**Target:** place the `m_clients` FastMalloc backing (size
`S = roundUpToSizeClass(capacity*8)`) deterministically in the interior of a
fresh 1 MB size-class chunk.

**Per-chunk capacity for size class S** (all **[D]** from §1):
```
objectsPerPage = floor(4096 / S)          # bmalloc packs each 4 KB page with objects of class S
usablePages    = 253                       # pages 3..255
objectsPerChunk= objectsPerPage * 253
```
(For small `m_clients` tables: S=16 -> 256/page, 64768/chunk; S=32 -> 128/page;
S=64 -> 64/page; S=128 -> 32/page. Pick the branch matching the real capacity.)

**Deterministic placement procedure:**

1. **Pin the size class.** Compute `S` for the victim table's capacity. If the
   real `capacity*8` straddles a size-class boundary, pre-grow the Vector
   (append dummy clients) so `S` is a *stable, known* class — avoid the smallest
   classes (16/32) whose chunks fill in a single page and are mostly boundary.
   Prefer a class with `objectsPerPage` in the ~8..32 range (S in 128..512) so
   "interior" is a wide, forgiving band.
2. **Force a fresh chunk for class S.** Allocate `>= objectsPerChunk` throwaway
   FastMalloc objects of *exactly* class S (same bmalloc size class as the
   victim — e.g. other same-length `Vector<ptr>` backings or `S`-byte strings),
   so the current class-S chunk is filled and bmalloc opens a new chunk whose
   bump pointer sits at `chunk+0x3000`.
3. **Burn the low boundary band.** Allocate `k0 = 2 * objectsPerPage` more
   class-S objects (keep references so they are not freed). The bump pointer is
   now at `chunk+0x3000 + k0*S`, i.e. page 5, clear of the metadata band.
4. **Allocate the victim now.** The `m_clients` backing lands at
   `chunk+0x3000 + k0*S` — a computed interior offset, with a same-chunk
   neighbour available at any `+delta` up to the chunk end. No sweep.
5. **Stay off the high band.** Ensure `k0 + (allocations until victim)
   < objectsPerChunk - objectsPerPage` so the victim is never in the last page.

**Net effect:** the "carrier count" stops being a magic swept number. The only
real knobs are (a) size class S (computed from the table's capacity) and
(b) `k0` (a small fixed multiple of `objectsPerPage`). Both are computed from the
verified geometry above, not discovered by reload-and-pray.

**Caveats to respect:**
- The carriers in steps 2-3 must be **FastMalloc, same size class as the victim**
  — NOT ArrayBuffers (those go to the Primitive Gigacage, §3, and move nothing).
- Do not use localStorage/SQLite-backed carriers (they add 3 fds and shift
  `firstDup`, §4).
- bmalloc has a thread-local `Deallocator` log (drained at `0x2ab14b9`) and a
  `Cache`/`bumpRangeCache`; allocate on the **same thread** that will run the
  groom so freed donors return to the same local cache you expect.

---

## 6. Open items / what is still inferred

- Exact Gigacage reservation byte-size and whether the Primitive cage is enabled
  at exploit time on retail 14.00 (it can be disabled under pressure, §3). Not
  blocking — the victim is uncaged regardless.
- The precise `Heap` free-list bucket struct (offsets `+0x28`, `*16` seen) if you
  later want to compute cross-size-class donor adjacency for the *groom* stage
  (separate from calibration).
- Whether any WebCore object the groom relies on became IsoHeap'd in this Sony
  fork (checked CSSFontFace: no). If a future object is iso'd, its chunk stream
  is segregated and step-2 same-class spraying will not reach it.

---

## 7. Implementation (arw-v2.js)

Landed in `galberik-userland/document/en/ps5/src/webkit/arw-v2.js` (a copy of the
proven `arw.js`; `arw.js` is untouched and is the known-good A/B fallback). The
change is **additive, toggleable, and leaves the whole existing flow intact** —
with the flag off, arw-v2 == arw.js.

### What was added
- `seat_victim_class_s()` + helpers (`calib_num`, `calib_make_class_s_string`)
  and one retained global `calib_seat_pool`. Called once at the top of
  `start_exploit()`, **after** `LOAD_ENTER` and **before** the
  `document.fonts.load('1em a, x', 'AB')` that allocates the victim `m_clients`
  table. Implements §5: (2) fill the current class-S chunk to force a fresh one,
  (3) burn `k0 = 2*objectsPerPage` retained class-S allocations, then return so
  (4) the font load seats the victim at `chunk+0x3000 + k0*S`.
- The **ArrayBuffer(192) leak carriers** (`make_face_carrier`, the OOB-read
  primitive carrying `MAX_OP/STATUS/ID` and `0x63000000+id`) and the existing
  `FACE_CARRIER_COUNT` / `STREAM_PAIR_COUNT` sprays and the `run_calibration`
  fallback are **unchanged**.

### Toggle + knobs (window-settable, computed defaults)
- `window.CALIB_COMPUTED` — default on; set `false` to make the seat a no-op
  (arw-v2 then behaves exactly like arw.js, emitting only `CALIB_SEAT enabled=0`).
- `window.CALIB_S` — victim size class, default **80 (0x50)**.
- `window.CALIB_K0` — low-band burn, default `2*objectsPerPage`.
- `window.CALIB_FILL` — fresh-chunk fill count, default `objectsPerChunk`.
- `window.CALIB_STRING_LEN` — class-S string char length, default `S-16`.

### Chosen S and k0 (and why)
- **S = 80 (0x50).** Evidence is the live calibration grid in this same file:
  `cal_derive_phase()` computes `alloc = victim_table - 0x10` and asserts
  `alloc % 0x50 === 0`, treating the victim `m_clients` table as an **0x50-byte
  cell** (comment at the `calibration-derive` region: "The victim m_clients
  table is itself an 0x50-byte cell in the same bmalloc run"). So the victim's
  FastMalloc size class in `Neko.1400.PPR.Dist` is 80. This is stronger than the
  doc's generic 128..512 preference because it is measured from the working
  chain; if console A/B shows the real class differs, flip `window.CALIB_S`.
- With S=80: `objectsPerPage = floor(4096/80) = 51`,
  `objectsPerChunk = 51*253 = 12903`, `k0 = 2*51 = 102`,
  computed interior offset = `0x3000 + 102*80 = 0x4FE0` (page 4/5, clear of the
  0x3000 metadata band and far from the high boundary).

### Class-S spray primitive
8-bit (Latin1) `StringImpl` backings via
`String.fromCharCode.apply(null, arr)` with `arr` of length `CALIB_STRING_LEN`
and char codes in `0x41..0x80` — identical construction style to the existing
`make_string` spray, so it is a known-good FastMalloc path. The default length
`S-16` targets class 80 assuming a 16-byte inline StringImpl header; the header
is build-specific, so the final length is window-tunable. Strings (not
ArrayBuffers/typed arrays) are mandatory here: per §3 those are Primitive-Gigacage
caged and cannot move the uncaged victim. The pool is retained in
`calib_seat_pool` so bmalloc cannot recycle the forced chunk before the victim
lands.

### Beacon
`beacon('CALIB_SEAT', ...)` reports
`enabled|S|opp(objectsPerPage)|opc(objectsPerChunk)|k0|fill|strLen|interior(hex)|sprayOK`;
`beacon('CALIB_SEAT_ERR', ...)` fires if the spray throws mid-fill (with the
`filled`/`burned` progress). `sprayOK=1` means the fill+burn completed without
exception — it does **not** prove the fresh chunk was forced (no in-JS leak to
confirm from here); the real signal is the on-console calibration outcome below.

### On-console A/B test plan
Compare arw-v2 (flag on) vs arw.js across repeated loads:
1. **Calibration pass rate** — fraction of loads reaching `CAL_DERIVED` /
   `CAL_TARGET` (vs any `INCONCLUSIVE_*`). Expect arw-v2 ≥ arw.js.
2. **`INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY` rate** — the primary metric; the
   seat exists to drive this toward 0 (plus `STAGE_ADDRESS_VALIDATION` /
   `CAL_UNSAFE|phase-unresolved`).
3. **Control**: run arw-v2 with `window.CALIB_COMPUTED=false` — must match arw.js
   rates exactly (isolates the seat from any other arw-v2 drift).
4. **Tuning sweep** (only if (2) does not drop): hold the console and sweep
   `window.CALIB_S` (64/80/96/128), `window.CALIB_STRING_LEN` (±8 around S-16),
   and `window.CALIB_FILL` (objectsPerChunk, 2×) reading back the `CALIB_SEAT`
   beacon and the resulting boundary rate. Pin the S/strLen that minimizes the
   boundary rate, then bake as the default.
