# WebKit_1400 14.00 binary n-day hunt — non-JIT WebCore/JSC fixes

Date: 2026-12-20 · Scope: `dumps/14.00/webkit/libSceNKWebKit.sprx` and `libSceJsc.sprx`
(build strings `Neko.1400.PPR.Dist`, WebKit 605.1.15 / Safari 17.0 baseline). Static analysis only;
no console or network interaction.

## Conventions and method

- **Addresses are module RVAs.** Both sprx files map file offset `0x4000` to vaddr `0x0` in LOAD 0
  (and keep `vaddr = fileoff - 0x4000` for the remaining LOADs); every RVA below is a vaddr obtained as
  `fileoff - 0x4000`. No ASLR load base is claimed. **[V]**
- Function starts/sizes were recovered from each module's `GNU_EH_FRAME` / `.eh_frame_hdr` binary
  search table (86,557 FDEs in `libSceNKWebKit`, 12,929 in `libSceJsc`), then located by unique
  constants, source-path strings, call graphs, and fuzzy/instruction-sequence matching against the
  Sony WebKit-1400 source compiled locally with `-O2 -fno-omit-frame-pointer -march=znver2` (the
  combination that reproduced PS5 code shapes best; e.g. `CSSFontFace::fontLoadTiming` at NKWebKit
  `0x1aca500` matched 49/52 instructions, `IDBKey::createBinary` at `0x17f7b00` matched 0.89
  mnemonic-sequence ratio). **[V]/[D]**
- `NKWebProcess.self` imports `libSceNKWebKit.prx` only; it does **not** NEED `libSceJsc.prx`.
  `libSceNKWebKit` statically carries WebCore + JavaScriptCore (JavaScriptCore source paths and the
  JS builtins blob are in it). `libSceJsc` is a separate JSC build; where the same vulnerable code
  exists there, its RVA is listed too. **[V]**
- Tags: **[V]** = verified by disassembly/bytes (module + RVA cited); **[D]** = derived from verified
  facts/source; **[I]** = inference, not directly established.

## Ranked TL;DR — fixes ABSENT in the shipped 14.00 binaries

| # | Candidate (upstream fix) | Primitive | Yield / process | Reachability & determinism | Binary verdict (key RVA) | Single next step |
|---:|---|---|---|---|---|---|
| 1 | `CSSSegmentedFontFace::fontRanges()` reentrancy UAF (upstream `425cd4e565`, per ZZB #404) | WebCore UAF: pointer into `m_cache` `FontRanges` entry kept live across reentrant `CSSFontAccessor::font()` | **WebProcess** UAF → ZZB #404 reports full WebProcess ARW chain (heap leaks, `StringImpl` read oracle, 16-byte write, `Uint8Array` lens, byte ARW) on 14.23; **no JIT, no race, no bmalloc carrier calibration** | Web content (`@font-face`/CSS); deterministic once reentrancy fires; same-origin iframe not created early | **ABSENT**: NKWebKit `0x1af9470`; map-entry pointer `r14` set at `0x1af9948`, `&ranges` at `0x1af9a78` (`r14+0x48`), held across `call 0x1afa560` at `0x1af9ff3`, written after at `0x1afa080`/`0x1afa0ef` | Map 14.00 `CSSSegmentedFontFace`/`FontRanges` field offsets from the binary and port the #404 `fontseg` stages |
| 2 | Resizable-ArrayBuffer `ArrayBufferView::byteLength/byteOffset` inverted check, bug 285876, fix `a12f52cb55e9` (2025-04-03) | OOB **read** (`JSArrayBufferView::byteLength` returns raw length for out-of-range resized views) | **WebContent** read past view/backing; leak needs a key-extraction/grooming step; no direct R/W | JS content (`IDBKeyRange.bound` after `buffer.resize(0)`); deterministic, no JIT/race | **ABSENT**: NKWebKit `IDBKey::createBinary(JSC::JSArrayBufferView&)` RVA `0x17f7b00`; inverted check at `0x17f7cc9..0x17f7ce5` (`setae dl` + `setbe al` + `test dl,al`; `je 0x17f7b7d` uses raw bytes when **not** in range) | Locate an attacker-readable consumer of `ThreadSafeDataBuffer` / build a local 14.00-groomed leak |
| 3 | YARR duplicate named captures linear OOB **write**, bug 308707, fix `e5368156542a` (2026-06-11) | Deterministic linear heap OOB write (attacker-sized offset vector; zero fill then selectable subpattern IDs) | **WebProcess** heap corruption; no JIT, no race; no direct addrof/ARW without adjacent target | HTML `<input pattern>` → `BaseTextInputType::patternMismatch` → `RegularExpression::match`; works with JIT off (write-hunt 3/3 release/ASan on PlayStation port) | **ABSENT** in both binaries: NKWebKit `0x1f5bc0` (`lea r13d,[rax+rax+2]` at `0x1f5c28` from `m_numSubpatterns` loaded `0x1f5c09`); libSceJsc `0x94bc70` (`lea ebx,[rcx+rcx+2]` at `0x94bcd9`) | Compute 14.00 FastMalloc size class for the grown vector and a same-chunk victim (e.g. Butterfly/TypedArray length) |
| 4 | ShadowBlur `blurShadowBuffer` size mismatch OOB, bug 264978, fix `1e8c797c8799` (safari-7617 branch) | OOB read/write inside `blurLayerImage` on the `PixelBuffer` backing (`IntSize`/stride taken from requested template size instead of actual pixel-buffer size) | **WebProcess** image-buffer heap corruption; not a race; no JIT | Web content CSS `box-shadow` with huge geometry + filter; needs successful huge ImageBuffer allocation (resource-limit caveat **[I]**) | **ABSENT**: NKWebKit `ShadowBlur::blurShadowBuffer` RVA `0x2403960`; call to `blurLayerImage` `0x2401790` at `0x2403a40`; size/stride at `0x2403a2e`/`0x2403a3d` come from `templateSize` (`[r15]` loaded `0x24039b2`), not `layerData` at `[rbp-0x50]` | Determine `PixelBuffer` layout and whether a cheaper geometry (no 33M px) produces the mismatch on 14.00 |
| 5 | `TypedArray.from` resizable/detach OOB read, bug 312513, fix `7a9d14998def` | Missing view-detach/length guards inside JS builtin; OOB read class | **WebContent** info-read class; no writes; JIT-off interpreter behavior not established **[I]** | Pure JS (`TypedArray.from(source, mapFn)` with resizable/detached view); deterministic trigger per upstream test | **ABSENT**: embedded builtin text NKWebKit RVA `0x3050816` (`for (var k = 0; k < arrayLikeLength; k++)` … `arrayLike[k]`/`result[k]`); libSceJsc RVA `0xb84195`; guard tokens `@isTypedArrayView(arrayLike)`, `@isDetached(arrayLike)`, `@isTypedArrayView(result)` occur 0 times | Run upstream `JSTests/stress/typedarray-from-oob.js` against the JIT-off `ps5-local` build to see whether the read is reachable in interpreter |
| 6 | `CSSFontFace::setStatus` iterateClients missing membership re-check, bug 313577, fix `5aedb82710ba` (2026-07-03) | WeakHashSet client copied to `Vector<Ref>` then invoked even if removed during an earlier callback → UAF/crash in FontFace load path | **WebContent** UAF/crash; exploit yield not demonstrated; overlaps the FontFace area used by the current chain | Web content `@font-face` load; deterministic per upstream `font-face-load-crash.html` (ordering caveat **[I]**) | **ABSENT**: NKWebKit `CSSFontFace::setStatus` RVA `0x1ac9d90`; copy helper `call 0x1ad24e0` at `0x1ac9de3`, loop `0x1ac9e10..0x1ac9e57`, direct virtual callback `call qword ptr [rax+0x18]` at `0x1ac9e4d` — no `clients.contains(client)` membership test | Check whether removing a client inside `fontStateChanged` gives attacker-controlled reused memory; compare with current carrier |

No candidate here is a kernel or cross-process primitive on its own; all land in the WebContent
process, like the existing chain. **[D]**

---

## 1. CSSSegmentedFontFace::fontRanges() reentrancy UAF — **absent** (top candidate)

Source preimage (`Source/WebCore/css/CSSSegmentedFontFace.cpp:115-145`):

```cpp
auto addResult = m_cache.add(std::make_tuple(FontDescriptionKey(fontDescription), fontPaletteValues), FontRanges());
auto& ranges = addResult.iterator->value;         // reference into m_cache
if (!addResult.isNewEntry)
    return ranges;
...
for (auto& face : m_fontFaces) {
    ...
    auto fontAccessor = CSSFontAccessor::create(...);
    if (ranges.isNull() && !fontAccessor->font(ExternalResourceDownloadPolicy::Forbid))
        continue;                                 // may re-enter CSSFontFace::font
    appendFont(ranges, WTFMove(fontAccessor), face->ranges());
}
ranges.shrinkToFit();
```

`CSSSegmentedFontFace::fontLoaded()` (`CSSSegmentedFontFace.cpp:56`) clears `m_cache`; a reentrant
font load/state callback during `fontAccessor->font()` can therefore invalidate the cached reference
above. **[V]** (source bytes; mechanism **[D]**)

### Binary evidence — fix absent

- Function located at **NKWebKit RVA `0x1af9470`** (size `0x10f0` = 4,336 bytes; FDE-indexed).
  Its only direct caller is at `0x1adaaac` inside function `0x1ada410` (size 2,640) — consistent
  with `CSSFontSelector::fontRangesForFamily()` calling `face->fontRanges(...)`. **[V]**
- Prologue and key construction match the Sony source compiled locally; at
  `0x1af9d60` it calls `0x1aca050`, which is `CSSFontFace::computeFailureState()` (located by
  matching the compiled `CSSFontFace` object; 80-byte function). **[V]**
- The inlined `m_cache.add` result is materialised into **`r14`** as the map entry:
  - `0x1af961d`: `cmovne r12, r14` (hash-table probe result)
  - `0x1af9948`: `mov r14, r12` — `r14` is now the selected `KeyValuePair` entry
  - `0x1af9a78`: `lea rax, [r14 + 0x48]` — `&ranges` value inside the entry (`FontRanges`
    `Vector` at entry `+0x48`, capacity/size at `+0x50`/`+0x54`; cf. object-code offsets
    `+0x48/+0x50/+0x54`). **[V]**
- The loop begins at `0x1af9d50` over `m_fontFaces`; after building `CSSFontAccessor`, it tests
  `cmp dword ptr [r14+0x54], 0` at `0x1af9f89`, confirms the accessor vtable at `0x1af9fe1`, and
  executes:
  - `0x1af9ff3`: `call 0x1afa560` — target `0x1afa560` is `CSSFontAccessor::font(...)` (336-byte
    function whose prologue matches the compiled `CSSFontAccessor::font` object; it calls
    `0x1aca640` = `CSSFontFace::font` at `0x1afa5e6`). Argument `esi=0` = policy `Forbid`. **[V]**
- **`r14` is live across that call** and the code writes through it after the call:
  - `0x1afa080`: `mov esi, dword ptr [r14+0x54]`
  - `0x1afa0a0`: `mov rsi, qword ptr [r14+0x48]`
  - `0x1afa0ef`: `inc dword ptr [r14+0x54]` (within `appendFont` inlining) **[V]**
- The fix pattern (build into a local `FontRanges` / re-fetch the map slot after the call) is **not
  present**: the function writes the accumulated ranges directly into the cache entry throughout
  the loop and only calls `shrinkCapacity` on it at the end. There is no post-call reload of the
  `m_cache` entry (compare `0x1af9948`/`0x1af9a78` and the loop at `0x1af9d50..0x1afa140`). **[V]**
- Attribution of the upstream fix (`425cd4e565`) and the live 14.23 ARW chain are from
  `ZZB_14.20PLUS_REVIEW_2026-12-20.md` (PR #404) — carried here as **[D]** (report content
  verified in-repo, not re-derived from the upstream commit this session).

**Next step:** Map the 14.00 object layouts (`CSSSegmentedFontFace::m_cache`/`m_fontFaces`, map
entry offsets `+0x48/+0x50/+0x54`, `CSSFontAccessor` vtables) from the same binary and port the
#404 `fontseg` stage sequence. The binary check that confirms the bug is the retained `r14` map
pointer across `0x1af9ff3`; a fixed build would not carry a `m_cache` pointer into
`appendFont`/`shrinkToFit`.

---

## 2. Resizable ArrayBuffer C++ wrapper inverted check — **absent** (deterministic OOB read)

Sony source `Source/JavaScriptCore/runtime/ArrayBufferView.h:98,120` has the inverted condition:

```cpp
if (UNLIKELY(!(byteOffsetStart > bufferByteLength || byteOffsetEnd > bufferByteLength)))
    return 0;       // returns 0 when in range, raw values when out of range
```

Fix `a12f52cb55e9` (bug 285876, 2025-04-03) corrects the inversion. The write-hunt report already
confirmed a deterministic OOB read on the local PlayStation port (`IDBKeyRange.bound` +
`buffer.resize(0)` → ASan in `ThreadSafeDataBufferImpl` via `IDBKey::createBinary`). **[V]** (source
text; local result from `write-hunt/REPORT.md`)

### Binary evidence — fix absent

- Located `WebCore::IDBKey::createBinary(JSC::JSArrayBufferView&)` at **NKWebKit RVA `0x17f7b00`**
  (560-byte function; local object mnemonic-sequence match 0.893, same prologue/call shape). It is
  the caller that inlines `ArrayBufferView::byteLength()` and `data()`. **[V]**
- In the resizable branch (selected by `test dl, 3; jne 0x17f7ca3` at `0x17f7b63`, with the
  resizable-bit test `test dl, 4; jne 0x17f7cea` at `0x17f7cc4`), the binary computes:
  ```
  0x17f7cc9  mov  r15, [rax+0x10]      ; raw byteLength
  0x17f7ccd  cmp  rcx, rsi             ; rcx = bufferByteLength, rsi = byteOffsetStart
  0x17f7cd0  setae dl                  ; dl = !(start > len)
  0x17f7cd3  lea  rax, [r15+rsi]       ; end = start + rawLength
  0x17f7cd7  cmp  rax, rcx
  0x17f7cda  setbe al                  ; al = !(end > len)
  0x17f7cdd  test dl, al
  0x17f7cdf  je   0x17f7b7d           ; NOT both in-range -> uses raw length/data
  0x17f7ce5  jmp  0x17f7b7a           ; both in-range -> zeroes result
  ```
  This is exactly the inverted guard: out-of-range views take the `0x17f7b7d` path with `r15 =
  [rax+0x10]` (raw byteLength), so `IDBKey::createBinary` copies past the resized backing.
  The fixed condition would reverse these two targets. **[V]**

**Next step:** Find an attacker-recoverable consumer of the copied `ThreadSafeDataBuffer` (or a
second inlined `byteLength()` user such as `SerializedScriptValue.cpp` / `BufferSource.h`) and
measure a leak; the safer immediate exploit is to combine with a same-process heap grooming target.

---

## 3. YARR duplicate named captures linear OOB write — **absent** (deterministic write)

Write-hunt report (`write-hunt/REPORT.md`) established the Sony preimage and 3/3 release / 3/3 ASan
reproduction on the PlayStation local build:

- `Source/JavaScriptCore/yarr/RegularExpression.cpp:103` allocates
  `offsetVectorSize = (m_numSubpatterns + 1) * 2`.
- `BytecodePattern` requires `m_offsetsSize = (m_numSubpatterns + 1) * 2 + m_numDuplicateNamedCaptureGroups`
  (`YarrPattern.h:656-669`, `YarrInterpreter.cpp:2141-2142`).
- A sequential duplicate-named-capture pattern yields `N` extra slots written past the allocation;
  zero fill initialises them, capture paths write selectable subpattern IDs (`2i+1`/`2i+2`).
  N=8 → 4-byte heap overwrite past a 164-byte `Vector` heap buffer; N=7 → stack-canary failure with
  the inline `Vector<unsigned,32>` buffer. **[V]** (from report + source)

### Binary evidence — fix absent in both binaries

- **libSceNKWebKit** (`JSC::Yarr::RegularExpression::match`): function at **RVA `0x1f5bc0`**:
  - `0x1f5c09`: `mov eax, dword ptr [rdi+0x14]` — `m_numSubpatterns`
  - `0x1f5c28`: `lea r13d, [rax+rax+2]` (bytes `44 8d 6c 00 02`) — computes `(m_numSubpatterns+1)*2`
  - `0x1f5c2d..0x1f5c6c`: `cmp r13d,0x21` / `cmp r13d,0x40000000` / `cmp r13d,0x2a` /
    `lea edi,[rbx*4]` / `call 0x325e70` (`WTF::fastMalloc`, vector growth) and `call 0x1f5ced`
    (`Yarr::interpret`)
  - `0x1f5cc8`: `mov dword ptr [r15+rdi*4], 0xffffffff` (offsetNoMatch fill) and loop bound
    `0x1f5cd3` loads `[rdi+0x14]`, increments for `m_numSubpatterns+1` only. No use of a
    `m_offsetsSize` field from the `BytecodePattern` at `[rdi+0x18]`; the allocation size is the
    vulnerable `(m_numSubpatterns+1)*2`. **[V]**
- **libSceJsc** (`match`): function at **RVA `0x94bc70`**:
  - `0x94bcba`: `mov ecx, dword ptr [rax+0x14]` — `m_numSubpatterns`
  - `0x94bcd9`: `lea ebx, [rcx+rcx+2]` (the same undersized formula)
  - `0x94bcdd`: `cmp ebx, 0x21` then vector grow; no `offsetsSize` use. **[V]**

The fix (`e5368156542a`, bug 308707) replaces the allocation size with the bytecode pattern's
`m_offsetsSize` (and/or clamps interpreter writes to the allocated size); that size selection is
absent at both sites. **[V]/[D]**

**Next step:** Use the verified 14.00 FastMalloc geometry (`RELIABILITY-bmalloc-calibration.md`)
to compute the size class for the grown vector (N≥8) and search for a same-chunk 32-bit
length/index-bearing victim; the sequential pattern supplies repeated, controllable `2i+1`/`2i+2`
dwords after the zero fill.

---

## 4. ShadowBlur `blurShadowBuffer` OOB — **absent** (deterministic rendering memory corruption)

Sony source `Source/WebCore/platform/graphics/ShadowBlur.cpp:902`:

```cpp
blurLayerImage(layerData->bytes(), blurRect.size(), blurRect.width() * 4);
```

Fix `1e8c797c8799` (bug 264978; originally landed on safari-7617 branch, after the Safari 17.0
baseline) changes this to use `layerData->size()` and `layerData->size().width() * 4`, because
`ImageBuffer::getPixelBuffer(format, blurRect)` can return a `PixelBuffer` whose actual size
differs from the requested `blurRect.size()` for very large shadow bounds (floating-point precision).
`blurLayerImage` then reads/writes using the requested size/stride. **[V]** (source + patch data)

### Binary evidence — fix absent

- `ShadowBlur::blurLayerImage` located at **NKWebKit RVA `0x2401790`** (function size 1,136 bytes;
  FDE `0x2401790..0x2401c00`). Its source-distinctive `channels[4]` constant
  `03 00 00 00 00 00 00 00 01 00 00 00 03 00 00 00` sits at **RVA `0x301f6c0`** and is referenced
  by `lea rdx, [rip+0xc1dcbe]` at **`0x24019fb`** (only xref to that constant). The function starts
  with `vmovss xmm5, dword ptr [rdi+0x10]` (`0x24017bd`) and `cmp byte ptr [rdi+0x20], 1`
  (`0x24017c2`), matching `blurLayerImage`'s `m_blurRadius.width()` / `m_shadowsIgnoreTransforms`. **[V]**
- `ShadowBlur::blurShadowBuffer` located at **NKWebKit RVA `0x2403960`** (size 384 bytes; FDE
  `0x2403960..0x2403ae0`). It checks `m_type == BlurShadow` at `0x2403980`, calls the virtual
  `ImageBuffer::getPixelBuffer` at `0x24039fc`, and calls `blurLayerImage` at **`0x2403a40`**. **[V]**
- The arguments at the call site on `0x2403a28..0x2403a40`:
  ```
  0x24039b2  mov rax, qword ptr [r15]        ; r15 = templateSize argument (IntSize)
  0x24039c3  mov qword ptr [rbp-0x40], rax   ; stashed template size
  ...
  0x2403a02  mov rax, qword ptr [rbp-0x50]   ; layerData (PixelBuffer)
  0x2403a2a  mov rsi, qword ptr [rax+0x18]   ; pixel bytes
  0x2403a2e  mov rcx, qword ptr [rbp-0x40]   ; templateSize (NOT layerData->size())
  0x2403a39  mov qword ptr [rbp-0x58], rcx   ; IntSize passed as rdx
  0x2403a3d  shl ecx, 2                      ; rowStride = template width * 4
  0x2403a40  call 0x2401790                  ; blurLayerImage
  ```
  The fixed version loads `layerData->size()` from the PixelBuffer (`[rbp-0x50]`) for both the
  `IntSize` and the stride. The binary has **no load of the pixel-buffer's own size** feeding the
  call; both size and stride come from the caller-provided `templateSize`. That check/load is
  absent. **[V]**
- `getPixelBuffer` is called earlier (virtual call at `0x24039fc`), so a returned `PixelBuffer`
  with a different size is accepted (`test rax,rax` at `0x2403a06` only checks non-null) and the
  mismatched `templateSize` is used. **[V]**
- Reachability caveat: upstream PoC uses a 33,554,432 px box-shadow; whether the 14.00 WebProcess
  can allocate that much for a `PixelBuffer` before resource limits is unverified. **[I]**

**Next step:** Extract `PixelBuffer` size fields from `ImageBuffer::getPixelBuffer` callers and
work out the smallest mismatch geometry; then determine whether the OOB is reachable with an
allocatable shadow size on 14.00.

---

## 5. `TypedArray.from` resizable/detach OOB read — **absent** (JS builtin)

Upstream fix `7a9d14998def` (bug 312513) adds guards in
`Source/JavaScriptCore/builtins/TypedArrayConstructor.js`:

```js
if (@isTypedArrayView(arrayLike) && (@isDetached(arrayLike) || k >= @typedArrayLength(arrayLike)))
    break;
...
if (@isTypedArrayView(result) && (k >= @typedArrayLength(result) || @isDetached(result)))
    break;
```

### Binary evidence — fix absent

- The JS builtins source blob is embedded in **libSceNKWebKit**; the `TypedArray.from` array-like
  loop appears verbatim at **RVA `0x3050816`**:
  ```
  for (var k = 0; k < arrayLikeLength; k++) {
      var value = arrayLike[k];
      if (mapFn)
          result[k] = thisArg === @undefined ? mapFn(value, k) : mapFn.@call(thisArg, value, k);
      else
          result[k] = value;
  }
  ```
  The same loop exists in **libSceJsc at RVA `0xb84195`**. **[V]**
- The fix's exact guard tokens — `@isTypedArrayView(arrayLike)`, `@isDetached(arrayLike)`,
  `@isTypedArrayView(result)` — occur **zero times** in both `libSceNKWebKit.sprx` and
  `libSceJsc.sprx` (searched raw bytes). The guarded loop / break checks are absent. **[V]**
- The upstream test (`JSTests/stress/typedarray-from-oob.js`) resizes/transfers a resizable
  `ArrayBuffer` inside `mapFn` and asserts callback count; the commit classifies the bug as an OOB
  read. Whether the interpreter path on the JIT-off User's Guide webview actually reads out of
  bounds (vs. returns `undefined` via the normal view bounds check) is not established here. **[I]**

**Next step:** Run the upstream test against `ps5-local` (JIT/DFG/FTL off) and instrument with
ASan; if it does not fire without JIT, drop this candidate; if it does, map the stale-length read
to a JS-visible disclosure.

---

## 6. `CSSFontFace::setStatus` iterateClients UAF — **absent** (lower confidence on yield)

Upstream fix `5aedb82710ba` (bug 313577, 2026-07-03) changes `iterateClients` to re-check the
WeakHashSet after copying clients:

```cpp
for (auto& client : copyToVectorOf<Ref<CSSFontFaceClient>>(clients)) {
    if (clients.contains(client))
        callback(client);
}
```

Sony's source has the copy loop without the `clients.contains(client)` guard (`CSSFontFace.cpp:55-59`).
**[V]** (source)

### Binary evidence — fix absent

- `CSSFontFace::setStatus` located at **NKWebKit RVA `0x1ac9d90`** (size 704 bytes). It is the
  only `fontLoadTiming()` caller that matches the source `setStatus` (call `0x1aca500` at
  `0x1ac9ecb`; the other caller at `0x1aca640` is `CSSFontFace::font`). **[V]**
- Inlined `iterateClients`:
  - `0x1ac9dae`: `lea rcx, [rdi+0x58]` — `m_clients` WeakHashSet pointer, stashed at `[rbp-0x50]`
  - `0x1ac9ddb..0x1ac9de3`: `mov rsi,[rbp-0x50]`; `lea rdi,[rbp-0x40]`; `call 0x1ad24e0`
    (copy helper returning `Vector<Ref<Client>>`)
  - loop `0x1ac9e10..0x1ac9e57` over the returned vector; each element is invoked via
    `call qword ptr [rax+0x18]` at **`0x1ac9e4d`** (`client.fontStateChanged(*this, oldStatus,
    newStatus)`).
  - Between `0x1ac9de3` (copy) and `0x1ac9e4d` (virtual call) there is **no membership check**
    against the WeakHashSet (no call through the copy/contains helper; only the loop's vtable
    tests/dynamic cast at `0x1ac9e14..0x1ac9e3a`). The fixed guard is absent. **[V]**

**Next step:** Reproduce the upstream `font-face-load-crash.html` trigger on the local PlayStation
build and check whether the removed client's callback target is attacker-controllable (i.e.
whether it gives a same-type UAF reclaimed by layout/style objects). Keep below fontRanges until a
yield is shown.

---

## Additional source-level leads (NOT binary-adjudicated — no absence verdict claimed)

These patches are also absent from the Sony source tree / patch-data reverse-apply, but I did not
establish a confident binary locator this session; they are listed as leads, not ranked absent
verdicts:

| Lead | Upstream fix | Source preimage | Why not in main ranking |
|---|---|---|---|
| `Node::m_shadowIncludingRoot` UAF via destructor cascade | bug 312712, `9414a9722a84` | `removeDetachedChildrenInContainer` lacks `else if (node->refCount() > 1) node->updateShadowIncludingRootForSubtree();` and `Node::updateShadowIncludingRootForSubtree` is absent | Function not confidently mapped in the stripped binary; requires media/shadow DOM lifetime choreography |
| `DataListButtonElement::defaultEventHandler` raw owner UAF | bug 313521, `be0872059370` | `DataListButtonOwner& m_owner` is a raw reference and `removeShadowSubtree()` does not clear it; fix adds `WeakPtr`/`removeOwner` | Binary locator not established (no source path string; `DataListButtonElement` text absent from binary) |
| `PNGImageDecoder::frameComplete` ICC OOB write | bug 339? (commit `5b391e6d3b14`) | `cmsDoTransform(... rect.maxX())` instead of `rect.width()` | Guarded by `USE(LCMS)`; not enabled in the PlayStation/linked binary (no LCMS dependency/symbols observed) — likely N/A **[D]/[I]** |
| ReadableStream `downcast<JSPromise>` type confusion | bugs 313706 (`87d203651d8a`), 312357 (`96ec73a1e57d`) | Requires `ReadableStreamDefaultReader.cpp` / `StreamPipeToUtilities.cpp` / C++ stream code | Files/functions absent from the 14.00 Sony source baseline (streams are implemented in JS builtins here) — **N/A**, not a missing fix **[V]** (source listing) |
| Navigation API raw `JSC::Exception` cell type confusion | bug 314944 (`e75354878ca3`) | Requires `Source/WebCore/page/Navigation.cpp` and `callPromisePairFunction` | Navigation.cpp absent from the 14.00 Sony source baseline — **N/A** **[V]** (source listing) |
| WebAudio `AudioBufferSourceNode`/`WaveShaper` UAFs; `SharedBuffer::tryCreateArrayBuffer` >4 GB truncation | e.g. `7d0a50fadc7c`, `cf7cd9dbde00`, `a4eefa9bf629` | Present in source | PlayStation build has no WebAudio (local port README); 4 GB SharedBuffer trigger is impractical on a 14.00 WebProcess |

## Bottom line

The shipped 14.00 binaries still contain **six verified missing non-JIT fixes**. Only one of them,
`CSSSegmentedFontFace::fontRanges()`'s `m_cache`-entry lifetime bug (#1), has a demonstrated
full WebProcess R/W route (ZZB #404 on 14.23) that avoids the current CSSFontFace/bmalloc
carrier-count calibration lottery. The other five are deterministic memory-safety bugs (two
OOB reads, one OOB write, one image-buffer OOB, one client UAF) but need an additional
information-leak or victim-placement step before they become addrof/fakeobj/ARW.
