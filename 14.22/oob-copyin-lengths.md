# PS5 14.22 copyin length triage

Scope: all 109 records in `oob_candidates.jsonl` with helper `sub_FFFFFFFF80460EB0`. These collapse to 101 unique functions. I excluded the copyin implementation itself and 27 pure trace-and-return thunks, leaving 73 functions (81 copyin records) for review.

**Result: no heap OOB write confirmed.** The 73 reviewed functions break down as 65 SAFE, 2 GATED, and 6 UNRESOLVED generic helpers. Stack destinations are marked out of scope even where a bound is present. No candidate was promoted to BUG without both destination-capacity provenance and a missing/mismatched clamp.

## Triaged functions

| Function VA | Records | Destination and verdict |
|---|---:|---|
| `0xffffffff805f8320` | 1 | **SAFE** — caller record buffer; 5/6 kernel-selected records are copied first, then only the kernel-count remainder `8 * (v20 - v11)`; not an attacker-selected length. |
| `0xffffffff80991a30` | 1 | **SAFE** — heap `malloc(16*n + 48)`, copyin at offset 48 of exactly `16*n`, with `n <= 0x400`. |
| `0xffffffff805558e0` | 2 | **SAFE** — variable copy is to 32-byte stack storage and is rejected when `v41 >= 0x21`; the other copy is fixed 4 bytes into `a1+3280`. |
| `0xffffffff80d4f3d0` | 2 | **SAFE** — two fixed 4-byte copies into `a1+1492` and `a1+1496`; no variable length. |
| `0xffffffff804a90f0` | 1 | **SAFE** — 0x4000-byte heap buffer; accepted lengths are only 0x190/0x198 from the masked command value. |
| `0xffffffff804c2a90` | 1 | **SAFE (stack; out of scope)** — length `v8 <= 0x80`, aligned/nonzero, into a 0x7f0-byte stack frame. |
| `0xffffffff804c85d0` | 1 | **SAFE (stack; out of scope)** — `v7 < 0xb`, so `16*v7 <= 160`, matching the 160-byte record area. |
| `0xffffffff804c9910` | 1 | **SAFE (stack; out of scope)** — `v6 < 0xb`, so `16*v6 <= 160`, within the stack record area. |
| `0xffffffff804ca510` | 1 | **SAFE (stack; out of scope)** — `v13 < 0xb`, so `24*v13 <= 240`, exactly the 240-byte stack array. |
| `0xffffffff8051c1c0` | 1 | **CLOSED (stack; out of scope)** — sole real callsite clamps count to 8 records into a 0x100-byte stack chunk; see caller-side closure section. |
| `0xffffffff80526100` | 1 | **SAFE** — length `v6` comes from the kernel format table; `malloc(v6)` and copyin `v6` are an exact pair, with caller size `a3 >= v6`. |
| `0xffffffff805500e0` | 1 | **UNRESOLVED** — generic error-translating copyin helper; destination and sign-extended `a3` are wholly caller-owned. |
| `0xffffffff805554c0` | 1 | **SAFE** — destination was zeroed for 0x60 bytes and copy length is `min(0x60, v6[26])`. |
| `0xffffffff80555d80` | 1 | **SAFE (stack; out of scope)** — attacker length `v51` is accepted only below 0xa9, into the 0xa8-byte stack object; earlier fixed copy is 8 bytes. The privilege branches do not remove the later bound. |
| `0xffffffff80588710` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff80588900` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff80589d40` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff80589e30` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff80589f30` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff8058a510` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff8058a620` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff8058aa90` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff8058b0b0` | 1 | **SAFE (stack; out of scope)** — chunks of at most 128 qwords (`8*v4 <= 1024`) into a 128-qword stack array. |
| `0xffffffff8058bd60` | 1 | **SAFE (stack; out of scope)** — fixed 16- or 24-byte timespec-shaped stack copy. |
| `0xffffffff8058c440` | 1 | **SAFE (stack; out of scope)** — request length is capped at 0x18 and the stack object is 0x18 bytes. |
| `0xffffffff80640c60` | 1 | **SAFE (stack; out of scope)** — attacker length is capped at 0x68 into the 0x68-byte stack command buffer; second copy is fixed 4 bytes. |
| `0xffffffff8064fde0` | 1 | **SAFE** — segmented destination uses `min(requested, remaining-in-0x4000-segment)` and advances/decrements after every chunk; flat-buffer mode is caller-capacity-driven with no independent index. |
| `0xffffffff8066ed80` | 1 | **UNRESOLVED** — generic copyin/copy-string helper; copyin destination and sign-extended length are caller-supplied without an intrinsic bound. |
| `0xffffffff806842e0` | 1 | **SAFE (stack; out of scope)** — command-selected copies are fixed at 8, 12, or 16 bytes into matching stack objects. |
| `0xffffffff807140b0` | 1 | **SAFE** — object-backed destination `a1[2]`; length is `min(a3, a1[3])` and `a1[3]` tracks remaining capacity. |
| `0xffffffff80739470` | 1 | **SAFE** — `2 <= v3 <= 0xff`; `malloc(v3)` followed by copyin `v3`. |
| `0xffffffff80739520` | 1 | **SAFE** — `2 <= a3 <= 0xff`; `malloc(a3)` followed by copyin `a3`. |
| `0xffffffff80739710` | 1 | **SAFE** — `2 <= v3 <= 0xff`; `malloc(v3)` followed by copyin `v3`. |
| `0xffffffff8073a230` | 1 | **SAFE** — `2 <= v3 <= 0xff`; `malloc(v3)` followed by copyin `v3`. |
| `0xffffffff8073a630` | 1 | **SAFE** — `2 <= v3 <= 0xff`; `malloc(v3)` followed by copyin `v3`. |
| `0xffffffff8073ab60` | 2 | **SAFE** — first heap pair is exact `malloc(v9)/copyin(v9)` with `v9 <= 0xff`; second uses the buffer returned for `v11`, with `v11` constrained to the supported 12..2048 range. |
| `0xffffffff807611f0` | 1 | **SAFE (stack; out of scope)** — count is constrained to 2..24, making `4*v3 <= 96`, exactly the 24-dword stack array. |
| `0xffffffff807615d0` | 1 | **SAFE** — checks `a1[7] - a1[8] >= a3` before copying to `a1[6] + a1[8]`, then advances the used count. |
| `0xffffffff807e6600` | 2 | **SAFE** — each option string has its own exact `malloc(v7)` or `malloc(v31)` before the same-length copyin; both are capped at 0x10000 and aggregate is capped too. |
| `0xffffffff8084d9e0` | 1 | **SAFE** — count is 1..1024; `malloc(8*count)` and copyin `8*count` are exact. |
| `0xffffffff808ca980` | 1 | **GATED** — `sub_FFFFFFFF80811680` cap-62 credential check at entry. Independently, count is 1..512 and copy is `16*count` into the 8192-byte global array. |
| `0xffffffff809035d0` | 2 | **SAFE** — 1024-byte fragment staging: first chunk is `1024-offset`, full chunks are 1024, and the final chunk is the modulo-1024 remainder at the computed offset; no `offset+length` overflow. |
| `0xffffffff809408a0` | 1 | **SAFE** — 0x17804-byte heap allocation; unsigned entry guard admits only `1 <= a2 <= 0x17804`, and copyin uses `a2`. |
| `0xffffffff8096c190` | 1 | **SAFE (stack; out of scope)** — commands are copied in chunks of at most 32 records, `16*v10 <= 512`, into the 512-byte stack command area. |
| `0xffffffff809916b0` | 1 | **SAFE** — uiomove-style loop uses `min(a2, current-iovec-length)` and subtracts the copied amount from both remaining values. |
| `0xffffffff80991980` | 1 | **SAFE** — `a2 <= 0x400`; `malloc(16*a2)` and copyin `16*a2` are exact. |
| `0xffffffff80a40c20` | 1 | **SAFE** — `a3 <= 0xa000`; destinations are the two global staging pointers allocated with exactly 0xa000 bytes at `0xffffffff80a40f80`. |
| `0xffffffff80a4d0d0` | 1 | **SAFE** — heap size and copy length are both `*(a2+24)`; no independent copy length. Later cap-62 logic does not affect this exact allocation/copy pair. |
| `0xffffffff80a78ae0` | 1 | **SAFE (stack; out of scope)** — `min(a4, 0x60)` into a 96-byte stack object. |
| `0xffffffff80a7a150` | 1 | **SAFE (stack; out of scope)** — `min(a2, 0x54)` into an 84-byte stack object. |
| `0xffffffff80a7a280` | 2 | **SAFE (stack; out of scope)** — first copy is `min(a2, 0x54)` into 80-byte data plus surrounding 84-byte object; optional second is fixed 0x80 into a 128-byte array. |
| `0xffffffff80b61730` | 1 | **SAFE** — `a3 < 0x8001` into the 0x8000-byte heap/softc staging buffer. |
| `0xffffffff80b6fb90` | 1 | **GATED** — `sub_FFFFFFFF80811680` cap-62 check before either copy. Heap pair itself is exact `malloc(min(v19,0x4000))` and same-length copyin. |
| `0xffffffff80ba0660` | 1 | **UNRESOLVED** — generic error-translating copyin helper with caller-owned destination and 64-bit length; no intrinsic bound. |
| `0xffffffff80ba0d40` | 1 | **UNRESOLVED** — generic error-translating copyin helper with caller-owned destination and sign-extended 32-bit length; no intrinsic bound. |
| `0xffffffff80be3e60` | 1 | **SAFE** — command count is required to equal 1; 0x48-byte heap allocation and `72*1` copyin match. |
| `0xffffffff80c095d0` | 1 | **SAFE** — segmented JSON input uses each segment's 136/224-byte (or flagged) capacity, clamps every chunk to total remaining, and caps the total at 0x100000. |
| `0xffffffff80c1da30` | 1 | **SAFE (stack; out of scope)** — dynamic stack allocation is rounded up from `v12`, and copyin uses exactly `v12`; `v12` is capped by the process limit minus 512. |
| `0xffffffff80c2feb0` | 2 | **SAFE** — both copies use `min(request-remaining, object-end-current-offset)` and advance offsets/remaining counts after each successful chunk. |
| `0xffffffff80caf7e0` | 2 | **SAFE (stack; out of scope)** — independent counts are each below 11; `16*v6 <= 160` and `24*count <= 240` match the two stack arrays. |
| `0xffffffff80cb1740` | 1 | **SAFE (stack; out of scope)** — `v7 < 0xb`, so `24*v7 <= 240`, within the stack record area. |
| `0xffffffff80d0b5f0` | 1 | **SAFE (stack; out of scope)** — switch-selected fixed 4-, 72-, or 80-byte copies into an 80-byte stack object. |
| `0xffffffff80d3b490` | 1 | **SAFE** — `a3 <= 0x108`; `malloc(a3)` and copyin `a3` are exact. |
| `0xffffffff80d3def0` | 1 | **SAFE** — `a2 <= 0xa000`; global `hmdTempBuff` is allocated with exactly 0xa000 bytes at `0xffffffff80d3e5a0`. |
| `0xffffffff80d72b90` | 1 | **SAFE (stack; out of scope)** — length is an 8-bit value (maximum 255), and the dynamic stack allocation is rounded up from that same value. |
| `0xffffffff80d9c650` | 1 | **SAFE** — page/iovec loop uses the minimum of request remaining, iovec remaining, and 0x4000-page remaining, then updates all three. |
| `0xffffffff80da90e0` | 1 | **SAFE** — count is capped at 16, limiting the copy to 128 bytes in the fixed pool object used as a 16-qword array; first stack copy is fixed 16 bytes. |
| `0xffffffff80e1b1f0` | 1 | **UNRESOLVED** — `pslinkSys_copyin` validates only positive length and pointer condition; destination/capacity remain caller-owned. |
| `0xffffffff80e264d0` | 1 | **SAFE** — ring allocator takes dwords, not bytes: reserving `4*a2` dwords yields `16*a2` bytes, exactly the copyin length; `a2 <= 0xfff`. |
| `0xffffffff80e26740` | 1 | **SAFE** — `a3 <= 0x400`; allocation helper is called with `8*a3` and copyin uses exactly `8*a3`. |
| `0xffffffff80eae850` | 1 | **SAFE** — fixed global staging destination; sole caller caps the length at 0x400 before calling. Raw caller evidence below. |
| `0xffffffff80eb5400` | 1 | **SAFE (stack; out of scope)** — accepted length is 1..64 into a 72-byte stack object. |
| `0xffffffff80ec4600` | 2 | **SAFE** — cases C/F allocate `(int)a4` and copy exactly the saved same value; C is capped by the process limit and F additionally requires at least 512 bytes. |

## UNRESOLVED generic helpers — exact evidence

These six are not reported as bugs: each is a raw copyin abstraction whose safety is decided by its callers. None contains a destination allocation or capacity from which an overflow can be established locally.

### `0xffffffff8051c1c0`

Raw assembly confirms the scaled attacker count and caller destination:

- `0xffffffff8051c1ce`: load user source from `[rdi+8]`.
- `0xffffffff8051c1db`: `movsxd r14, edx` (signed 32-bit count).
- `0xffffffff8051c1ea`: `shl r14, 0x05` (length `32*count`).
- `0xffffffff8051c1f3`–`0xffffffff8051c1fc`: `rdi=source`, `rsi=caller a2`, `rdx=r14`, call copyin.
- `0xffffffff8051c205`: advances `[a1+8]` by the same byte length on success.

The only direct caller found is CFI stub `0xffffffff80473110`, which jumps to this function. Missing: the indirect caller's destination allocation and its count limit. That caller-side pair is required for a verdict.

### `0xffffffff805500e0`

- `0xffffffff80550100`: `movsxd r15, edx`.
- `0xffffffff8055010a`–`0xffffffff80550113`: forwards original `rdi`, `rsi`, and sign-extended length to copyin.
- kxref finds 36 direct-call sites (including `0xffffffff808cc1d5`, `0xffffffff80b7d031`, and the `0xffffffff80c7xxxx` driver group).

Missing: per-callsite destination allocation versus third argument. The helper itself supplies no clamp.

### `0xffffffff8066ed80`

- `0xffffffff8066eda4`: `movsxd r15, edx`.
- `0xffffffff8066edae`–`0xffffffff8066edb7`: forwards source, caller destination, and length to copyin when `a4 != 0`.
- kxref finds 17 direct-call sites, including `0xffffffff805a43b5`, `0xffffffff80a5cb49`, `0xffffffff80d6f08b`, and `0xffffffff80e464d0`.

Missing: each caller's destination capacity. The alternate `a4 == 0` path is a string copy, not evidence for or against the copyin path.

### `0xffffffff80ba0660`

- `0xffffffff80ba0680`: preserves the full 64-bit `rdx` in `rbx`.
- `0xffffffff80ba068a`–`0xffffffff80ba0693`: forwards original source, destination, and length to copyin.
- kxref finds 18 direct-call sites in the `0xffffffff8080fxxx`, `0xffffffff80e0axxx`, and `0xffffffff80e0dxxx` regions.

Missing: per-callsite destination allocation/length matching.

### `0xffffffff80ba0d40`

- `0xffffffff80ba0d60`: `movsxd r15, edx`.
- `0xffffffff80ba0d6a`–`0xffffffff80ba0d73`: forwards original source, destination, and sign-extended length to copyin.
- kxref finds 18 direct-call sites, including `0xffffffff804e46a3` and 17 sites in the `0xffffffff80cdxxxx` region.

Missing: per-callsite destination allocation/length matching.

### `0xffffffff80e1b1f0` (`pslinkSys_copyin`)

- `0xffffffff80e1b252`: saves `edx` as the 32-bit length.
- `0xffffffff80e1b25f`–`0xffffffff80e1b268`: forwards original `rdi`, `rsi`, and `rdx` to copyin.
- The preceding rejection checks parameter validity/positivity only; it does not compare against a destination size.
- kxref finds 12 direct-call sites: `0xffffffff80550fda`, `0xffffffff80551212`, `0xffffffff80551483`, `0xffffffff805f2c1f`, `0xffffffff805f2d1f`, `0xffffffff805f3750`, `0xffffffff80732018`, `0xffffffff80732177`, `0xffffffff807323cf`, `0xffffffff807327f5`, `0xffffffff80ccc5b5`, and `0xffffffff80cccc05`.

Missing: destination capacity at each pslink caller.

## Cleared high-priority shapes

- **Ring allocation units (`0xffffffff80e264d0`)**: allocator `0xffffffff805b2ed0` computes the returned pointer as `base + 4*v5` and advances by the requested dword count. Therefore its `4*a2` argument reserves `16*a2` bytes; the copyin is not 4x too large.
- **Global staging cap (`0xffffffff80eae850`)**: caller instructions `0xffffffff80eae3c7`–`0xffffffff80eae3db` reject `r12 >= 0x401`; `0xffffffff80eae422` moves that length to `rsi`, and `0xffffffff80eae425` calls the wrapper. Maximum copyin is 0x400.
- **Sony temporary buffers**: `0xffffffff80a40f80` allocates both `0xffffffff83cb8d98` and `0xffffffff83cb8da0` with 0xa000 bytes; `0xffffffff80d3e5a0` allocates `0xffffffff83f56410` with 0xa000 bytes. These exactly match the corresponding copyin caps.
- **Large command buffer (`0xffffffff809408a0`)**: the apparently unusual unsigned comparison is a combined nonzero/upper-bound test; it admits only 1..0x17804, matching the 0x17804 allocation.
- **Pool-backed qword array (`0xffffffff80da90e0`)**: zone initialization at `0xffffffff80da9e6a` passes object size `0x80` to `0xffffffff80643f40`, and `0xffffffff80da9e86` stores the resulting zone at `0xffffffff83f91450`. The 16-entry cap therefore matches the 128-byte object exactly.

## Excluded records

- `0xffffffff80460eb0`: copyin implementation itself, excluded by assignment.
- The following 27 are pure thunks whose only executable operations are the trace call and `return copyin(a1,a2,a3,...)`; they carry no local allocation or bound logic:

`0xffffffff80541d10`, `0xffffffff80684640`, `0xffffffff806b6590`, `0xffffffff806c7330`, `0xffffffff807b00d0`, `0xffffffff80814af0`, `0xffffffff808606b0`, `0xffffffff808df940`, `0xffffffff808f63b0`, `0xffffffff80959f10`, `0xffffffff8095c750`, `0xffffffff8096bda0`, `0xffffffff809a4ea0`, `0xffffffff809edfd0`, `0xffffffff80b11430`, `0xffffffff80b1ffb0`, `0xffffffff80c1a480`, `0xffffffff80c2a820`, `0xffffffff80c5c2b0`, `0xffffffff80ca7040`, `0xffffffff80d194a0`, `0xffffffff80d2aa30`, `0xffffffff80d4f570`, `0xffffffff80d829b0`, `0xffffffff80ddee80`, `0xffffffff80e2a3a0`, `0xffffffff80ec9fe0`.

## Caller-side closure: 0x8051c1c0 (2026-12-12)

`kxref call 0xffffffff8051c1c0` found one direct caller, CFI stub `0xffffffff80473110`; its sole caller is `0xffffffff8051bf22`. **CLOSED — no heap OOB, count/destination are clamped.** The stub forwards to the scaled-copy helper; the real caller supplies `rsi = rbp-0x130` and `rdx = min(remaining_count, 8)`.

Decisive raw-assembly evidence:

- Count source and 32-byte-record limit: `0xffffffff8051bdb5` loads the total count from `[rbx+0x20]`; `0xffffffff8051bd0a`–`0xffffffff8051bd1c` compare the maximum from `[rbx+0x10]` against the kernel 32-byte-record limit, selecting the smaller capacity.
- Per-chunk clamp: `0xffffffff8051bebc` obtains remaining count; `0xffffffff8051bec3`–`0xffffffff8051bec6` exits when nonpositive; `0xffffffff8051bef7` subtracts the consumed chunk. At `0xffffffff8051bf07` (`cmp r14d,8`), `0xffffffff8051bf0b` (`mov r15d,8`), and `0xffffffff8051bf1b` (`cmovb r15d,r14d`), the argument is `min(remaining,8)`. `0xffffffff8051bf1f` passes it in `edx`.
- Destination: `0xffffffff8051bed3` (`lea rbx,[rbp-0x130]`) and `0xffffffff8051bf11` (`mov rsi,rbx`) supply a 256-byte stack chunk, exactly eight 32-byte records. Each round advances by 32-byte records (`0xffffffff8051bf71`) and consumes the copied count (`0xffffffff8051bf75`), preserving the total bound.
- Stub/helper: `0xffffffff80473110` jumps to `0xffffffff8051c1c0`; `0xffffffff8051c1db` sign-extends the already-clamped `edx`, `0xffffffff8051c1ea` shifts it left by 5, and `0xffffffff8051c1f3`–`0xffffffff8051c1fc` copy that many bytes.

Verdict by callsite: `0xffffffff8051bf22` **SAFE (stack; out of scope)** — attacker-influenced total count is reduced to at most eight records per copy, matching the 0x100-byte destination. No unbounded heap copy or BUG trigger exists at this callsite.
