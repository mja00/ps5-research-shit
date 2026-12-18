# Feasibility: unbounded (arbitrary-VA) write primitive — PS5 14.00 dce_cap62 bench

READ-ONLY investigation. No exploit/fire code changed. Evidence cited as `file:line`,
all under `galberik-userland/document/en/ps5/src/`.

---

## Verdict (one line)

**FEASIBLE but requires a one-time ROP bootstrap — it is NOT a pure-JS self-repoint.**
`write64` cannot retarget itself: the field that decides where its bytes land
(the `stage_view` DataView cell's *cached* `m_vector`/`m_length`) lives **outside** the
stage arena, so the bounded write cannot reach it. The only write that can reach it is the
one we already have — the `store_rax` ROP gadget (`st()` / `native_call`). Spend **one**
ROP write (2 `st()` qwords) to point a **dedicated second** view at base 0 / huge length and
you get a free, repeatable, fully-arbitrary JS write forever. The assignment's recipe
("overwrite `m_vector` + update `native_context.stage.backing`") is **half-right**: updating
`stage.backing` only moves the offset/bounds math; it does **not** move where the bytes go.

Confidence: **high** on the structural blockers (proven by the code); **medium** on the exact
JSC view layout and whether this build caches `m_vector` in the view cell vs. derefs the
buffer per access — one read-only on-console test (below) settles it before any repoint.

---

## How the two current primitives actually work

### Read = arbitrary (forge-based, pure JS, no ROP)
`read_memory(addr,len)` (`native/boot.js:36`) forges a fake CSS descriptor chain
(property → node A → C → V → B{addr,len}) into `winner_view` via `pack_read_graph`
(`webkit/arw.js:408`), then reads `target.display` and decodes the bytes
(`decode_css_string`), restoring the carrier after. `winner_view = carrier_views[winner]`
(`arw.js:674,1135`) is a **`Uint8Array` whose backing store was reclaimed over the freed
CSS object** (`arw_handoff.backing`) — writing `winner_view[i]` edits that one object; the
CSSOM then walks the forged graph and copies out of an arbitrary address.
→ This is an **object-overlap + forged-read-descriptor** primitive. It is **not** a classic
`addrof`/`fakeobj`, and it does **not** yield the address of an arbitrary JS object.

### Write = bounded to the stage arena (pure JS DataView)
`stage_raw = new Uint8Array(STAGE_SIZE)`, `stage_view = new DataView(stage_raw.buffer)`,
and `stage_face = new FontFace('p1245_stage', stage_raw.buffer, …)` all share **one**
ArrayBuffer (`boot.js:293-305`). `write64`/`write_buffer` (`native/arena.js`) compute
`offset = addr - native_context.stage.backing`, bounds-check it against
`[base+HEAP_OFFSET, base+STAGE_SIZE)` in `stage_offset()`, then do `stage_view.setUint32(offset)`.

**Proof the JS DataView and the native backing share memory:** the 3-pass capture
(`native/call.js:63-82`) writes a mark with `stage_write64(stage_view, mark, …)` and the
kernel ROP captures `rsp` *into* `stage.backing + mark`; pass 2 reads it back with
`stage_view.getUint32(mark)`. Bytes written by the JS DataView are seen by the kernel at
`stage.backing`, and vice-versa ⇒ `stage_view`'s data pointer **== `stage.backing`**.

### Write (arbitrary) already exists — but it is the expensive one
`st(addr,val) = { rax: val, address: t.store_rax, args: [addr] }` (`poc/dce_cap62.js:90`),
`store_rax = wk_store_rax_ret` = `mov [rdi], rax ; ret` (`boot.js:244`). Each `st()` is a
`native_call` call-entry (`rop.js build_call_sequence`) ≈ 15–18 chain words. The plant does
~67 ENTRY + ~94 BODY = **~160 `st()`** (`dce_cap62.js:330-341`) because WBUF (`0x600500000`)
is outside the arena so `write64` is refused. That ~160-entry batch is what OOMs pass-2.

---

## (1) Is the view backing inside the arena (hence writable by write64)?

**No.** Two distinct objects:
- **Data buffer** = the arena = `[stage.backing, stage.backing+STAGE_SIZE)`. `write64` owns this.
- **View metadata** that holds the data pointer / length. `locate_stage` reads it:
  `source+0x30 → native_view`; `native_view+0x10 = byteLength (qword)`,
  `native_view+0x18 = data pointer (== stage.backing)` (`boot.js:160-166`). `native_view`
  passes `is_heap_pointer` and is a **different** address from `stage.backing`.

The JS `DataView` cell used by `stage_view.setUint32` is a **third** object again (a
`JSArrayBufferView` on the JSObject GC heap) that caches its own `m_vector`/`m_length`.
JS object cells are never allocated inside an ArrayBuffer's data region, so **none** of the
pointer-bearing metadata sits in the arena. `write64` therefore **cannot** modify its own
(or any) view's `m_vector`. **Self-repoint with the bounded write alone is impossible.**

## (2) The repoint recipe — corrected

Updating `native_context.stage.backing` is trivial (it is a plain JS number:
`native_context = {module, stage, targets, callable}`, `stage = {set_object, face, backing}`
— `boot.js:352` / `locate_stage` return). **But by itself it is wrong/dangerous:** it only
changes `stage_offset`'s subtraction and bounds. If you set `stage.backing = WBUF` without
moving the DataView's cached `m_vector`, then `write64(WBUF+k)` computes `offset=k` and does
`stage_view.setUint32(k)` → writes **`old_backing + k` (the arena)**, not WBUF. You would
silently corrupt your own stage.

The byte destination is governed by the **`stage_view` DataView cell's cached `m_vector`
(+ `m_length` bound)**. To make `write64` arbitrary you must overwrite **that** field — and
that write can only come from `store_rax`/`native_call` (it is outside the arena). Note:
repointing `native_view+0x18` (the FontFace's ArrayBuffer impl data ptr) does **not** move
`stage_view`, because modern JSC caches `m_vector` in each view cell at construction; the
FontFace source and the DataView share the *buffer* but each caches its *own* pointer.

**Approx. JSC `JSArrayBufferView` layout for this build (to be confirmed on-console):**
`+0x00` JSCell(8) · `+0x08` butterfly(8) · `+0x10` `m_vector`(8, caged) · `+0x18`
`m_length`(u32) · `+0x1c` `m_mode`(u32). (The `native_view` object read by `locate_stage`
uses the *opposite* order — length@+0x10, data@+0x18 — i.e. it is the WebCore
ArrayBuffer/source wrapper, **not** the JS view cell. Do not confuse the two.)

**Working recipe (route C — one-time ROP, then free JS arbitrary write):**
1. Create a **dedicated** scratch view so you never disturb `stage_view`
   (`uw = new DataView(new ArrayBuffer(0x1000))`).
2. Obtain `uw`'s **cell address** (see gap below).
3. `native_call` once, batching two `st()`:
   `st(uw_cell + M_VECTOR_OFF, 0)` and `st(uw_cell + M_LENGTH_OFF, 0x7fffffff)`
   (set `m_vector = 0`, `m_length` huge). ~6 chain words, **once**.
4. Now `uw.setFloat64(X, …)` / `uw.setUint32(X, …)` writes **absolute VA X** (0-based index),
   fully arbitrary, 0 syscalls, repeatable. The plant becomes `uw.setBigUint64(WBUF+i, cell)`
   — free JS, zero ROP words — fully eliminating the ~160-`st()` batch.

## (3) Do we have addrof/fakeobj to forge a fresh fake view?

**No usable `addrof`/`fakeobj`.** `winner_view` is an *object overlap*, not `addrof`
(it cannot report the address of an arbitrary JS object). The `locate_stage` font-set walk
(`boot.js:124-172`) reaches `stage_face_native → sources → source+0x30 → native_view →
backing`, i.e. the **native** view and data pointer — but there is **no forward edge** from
the ArrayBuffer impl to its JS views, so it cannot yield the `stage_view`/`uw` **JS cell**
address. Forging a wholly fake view (fakeobj) is therefore not available either.

**This is the one real gap (step 2 above).** Two addrof-free ways to get `uw`'s cell address:
- **Heap scan (works, slightly fragile):** with arbitrary read, scan the JSObject GC region
  for a `JSArrayBufferView` whose cached `m_vector == uw`'s known data pointer. For `uw` we
  don't know its data pointer up front; so instead scan for a view whose `m_vector ==
  stage.backing` → that finds `stage_view` and `stage_raw` (both cache it); from the found
  cell, adjacent allocations give `uw`. Cost is in cheap *reads*, done once.
- **FontFace-locate a second buffer:** build a 2nd stage-style FontFace and re-run the locate
  logic to recover its `native_view`/`backing`. This still does **not** hand you the JS view
  cell (cache problem), so it only helps if the on-console test (below) shows this build
  **derefs the buffer per access** rather than caching.

## (4) Risks of repointing

- **Never repoint `stage_view` itself.** It is load-bearing: `malloc`, the entire
  `build_call_sequence` chain assembly (`rop.js` writes the chain via `stage_write64(stage_view,…)`),
  result-slot seeding/reads, and capture all use it bounded to the arena. Pointing it to base 0
  instantly breaks chain construction and result readback. **Use a second dedicated view.**
- **Caged pointer (`m_vector`):** JSC `JSArrayBufferView::m_vector` is a Gigacage caged
  pointer. Setting it to `0` may be fine (0-based), but writing a raw out-of-cage VA like WBUF
  directly can be transformed on access by cage logic. Base-0 + absolute index is the safe form;
  confirm on-console that `setFloat64(X,…)` lands at raw `X`.
- **GC / structure:** corrupting `m_length`/`m_mode` can confuse GC marking of the view.
  Keep `m_mode` consistent (non-oversize), prefer a `DataView` (no fast-path indexing
  assumptions), and keep the view rooted in a JS variable so it isn't collected.
- **Cache-vs-deref uncertainty:** the whole recipe assumes the view cell caches `m_vector`.
  If this build re-derefs the ArrayBuffer impl per access, you'd instead repoint
  `native_view+0x18` and the math changes. **Resolve before any write (test below).**

## (5) Is it worth it?

**For the OOM: not required.** Route B (already chosen — `write64` the plant into the arena
for free, then `write(wfd,arena,len)`+`read(rfd,WBUF,len)` = 2 syscalls to flush arena→WBUF)
removes the ~160-`st()` batch with no new primitive and a pipe the probe already owns. Ship
route B for the fire.

**For the project: yes, as a separate milestone.** A true unbounded JS write is strictly
stronger than route B (0 syscalls vs 2, and no arena staging), it deletes the plant loop
outright, and — the real prize — it makes the **pktopts durable kernel R/W** (the branch-test
path, `boot.js:448-470`) practical: that needs cheap, repeatable arbitrary writes, which
`st()`-per-qword cannot sustain. Effort estimate: **~1 focused session** — most of it is
step 2 (view-cell address: the heap scan) plus the one on-console cache/cage read test; the
repoint itself is ~6 ROP words and the payoff is permanent.

**Recommendation:** ship **route B** now for the fire; open a separate task for the
**dedicated-view repoint** (route C) targeting pktopts durable R/W, gated on the read test.

---

## Decisive next step (read-only, safe, no fire)

Before any repoint, run one on-console **read** experiment to learn which object controls
`write64`'s destination (cache vs deref) and confirm the caged-pointer behavior:
1. `read64(native_view + 0x18)` → confirm it equals `stage.backing`.
2. Note `stage.backing`; using the existing `st()` once, write a *new* value into
   `native_view + 0x18` (a scratch arena page), then observe (pure read / a harmless
   `stage_view.getUint32`) whether `stage_view`'s effective base moved.
   - If `stage_view` **did not** move ⇒ this build **caches** `m_vector` in the JS view cell ⇒
     use route C exactly as written (repoint the view cell, found by heap scan).
   - If it **did** move ⇒ the view derefs the impl ⇒ repoint `native_view+0x18`
     (+ bump `+0x10` length) and update `native_context.stage.backing` to match.
This test is non-destructive and costs one `native_call` + a few reads.
