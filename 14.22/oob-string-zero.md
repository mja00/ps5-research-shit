# OOB zero/copy helper sweep (0x80460C20 bzero, 0x80460CE0 memcpy) — 2026-12-12

Authorized Sony HackerOne audit. Static 14.22. Covers the two copy helpers the first sweep
(`oob_write_scan.py`) did not: `sub_FFFFFFFF80460C20` and `sub_FFFFFFFF80460CE0`.

## Helper signatures (raw asm verified, NOT what the task assumed)
- `0x80460C20` = **bzero(dst=arg0, len=arg1)** — `rep stosq`/`stosb`, stack-overlap guard. NOT memset
  (no value arg). Hex-Rays appends phantom tail-call args; ignore args ≥2.
- `0x80460CE0` = **memcpy(dst=arg0, src=arg1, len=arg2)** — `rep movsq`/`movsb`, stack-overlap guard.
  NOT copyinstr; it does not read userland and does not NUL-terminate. Ignore args ≥3.

So both are *kernel-internal* copies: the source/length come from kernel state, not directly from
userland. A bug requires a user-controlled length/offset to have already reached kernel state
unclamped. The scan therefore filters to computed-destination or non-constant-length call sites.

## Scan (`oob_string_zero_scan.py`)
687 call sites with computed dst or non-constant len (bzero=275, memcpy=412) → `oob_sz_candidates.jsonl`.
Triaged by two high-value sub-shapes:

### Direct-user overlap (call site is inside a function that also does copyin) — 4 sites
| VA | verdict |
|---|---|
| `0x805554c0` | SAFE — `bzero(a2+*a2, 96-*a2)` guarded by `*a2 <= 0x5F`; write ends at a2+96 (the copyin'd 96-byte buffer). |
| `0x80c0e3d0` | SAFE — `memcpy(obj+v16-68, …, 0x25)` fixed length; index `v16` loop-bounded (`v16 == 12872` terminator, 200-stride). |
| `0x80c0eb60` | GATED — entry `sub_80475510` (shell_core process only). |
| `0x80d3b490` | SAFE — fixed 0xC/0x25 lengths into sized global/field buffers. |

### Underflow length shape (`CONST - var`, the blind-OOB archetype) — triaged
- `(unsigned __int8)(N - var)` casts (0x80845350, 0x80846c30, 0x80849fc0, 0x808463f0, 0x80be0610 …):
  result truncated to 0..255 regardless of sign — **no underflow reachable**. SAFE class.
- `0x805554c0` `96 - *a2`: guarded `*a2 <= 0x5F`. SAFE.
- `0x80580100` `0x40000 - a3`: the `a3 >= 0x40000` branch returns before the copy; else bounded. SAFE.
- `0x80d00a80` `128 - v6` region: `v6 > 0x80` bails to error (`LABEL_10`). SAFE.
- `0x8068da50` / `0x80e804c0` `0x10000 - a4`: FS/buffer zero-fill-to-end; `a4` is a block-relative
  offset into a `getblk(…,0x10000,…)` buffer, bounded by block geometry, not a sandbox length.
  UNRESOLVED-low (FS internal; no copyin path; would need a caller trace to fully close).
- `0x805414c0` `0x4000 - a9` / `0x8056eab0` `0x4000 - v21`: pager page-fill loops, offset page-aligned
  (`& 0x3FFF` / `& 0xFFFFC000`), bound check `v6+0x4000 <= v20` present. Internal. SAFE class.

## Conclusion
No OOB zero/copy primitive with an attacker-controlled unclamped length/offset found via these two
helpers. The only `CONST - var` sites reachable with user input are explicitly guarded; the remaining
underflow-shaped sites are kernel-internal FS/pager fills with block/page-aligned offsets. Consistent
with the main sweep: no clean blind-write primitive on the known surface.

Remaining soft spot worth a later caller trace: `0x8068da50`/`0x80e804c0` (`0x10000 - a4`) — only if
a filesystem/buffer path lets an unprivileged caller drive `a4` past the block size.
