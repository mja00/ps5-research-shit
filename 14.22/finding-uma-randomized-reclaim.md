# PS5 14.22 UMA per-CPU cache is RANDOMIZED (Sony-hardened) — reclaim is a gated lottery

Two independent decompiles (forward from malloc-152, and from the UMA primitives) **converged**. The
classic FreeBSD-11 "pop allocbucket → swap freebucket → depot" model is **REFUTED** for this kernel.

## Functions (unslid 14.22, DB has no symbols)
- `sub_FFFFFFFF80E34BD0` generic `malloc(size,type,flags)`; size≤max-small → size-class via
  `kmemsize` (`qword_FFFFFFFF8400B460`) → zone from `kmemzones` (`dword_FFFFFFFF82E3C390`) →
  `sub_FFFFFFFF806446E0(zone,0,flags)`.
- `sub_FFFFFFFF806446E0` = **uma_zalloc_arg** (per-CPU cache_alloc fast path). Decisive.
- `sub_FFFFFFFF80E34E80` free → `sub_FFFFFFFF80644F20` = **uma_zfree_arg**; placement helper
  `sub_FFFFFFFF80645CB0` (inlined cache_free). Decisive.
- `sub_FFFFFFFF808AEAB0/...AEAD0` = critical_enter/exit. curcpu via `__readgsdword(0x34)`.

## Per-CPU cache: `zone + 384 + curcpu*64` (64B stride, uz_cpu[] at zone+384)
- **+0x00 R** = RANDOM bucket: `+0 entries(cap)`, `+2 cnt`, `+4 retain-floor`, `+8 shadow/key ptr`, `+0x10 items[]` (8B).
- **+0x08 L** = LIFO bucket: `+0x10 cnt`, `+0x12 entries(cap)`, `+0x18 items[]` (8B).
- +0x10 uc_allocs, +0x18 uc_frees. Zone: **+0x60 depot full-bucket list**, +0xB0/+0xB8 import/release cbs.

## cache_alloc order (806446E0)
1. **(A)** pop **L** (LIFO, +8) FIRST: `cnt=L[+16]; if cnt>0 { cnt--; item=L.items[cnt]; return }`.
2. **(B)** else draw from **R** (+0), ONLY if `R.cnt(+2) >= R.floor(+4)`: `idx = percpu_rng_byte % R.cnt;
   item=R.items[idx]; R.items[idx]=R.items[cnt-1]; R.cnt--; return` — **uniformly RANDOM slot**.
3. **(C)** else discard L to depot, import a FRESH FULL **L** from keg/depot (`zone+96`/import cb), retry.
   **R is NEVER refilled from the depot.**

## cache_free destination (80645CB0 / 80644F20)
Freed item **ALWAYS lands in R** (+0). If R full → randomly bleed victims R→L until room, then insert into R.
If BOTH full → push **L** (+8) to the shared depot `zone+0x60`, install fresh empty buckets, retry.
**Items leave the core only by random selection out of R into L; L is what goes to the shared depot.**

## BOTTOM LINE — why every reclaim attempt behaved as observed
A freed `malloc(152)` O lands in the **per-CPU random bucket R**, NOT the depot.
- **Simple same-core spray MISSES**: allocs serve L (LIFO) first; O is in R, invisible until L drains.
  Then B is a RANDOM draw (~1/R.cnt), and only if `R.cnt >= floor`. Most draws skip O.
- **Flush PANICS (foreign)**: overflowing R bleeds items (maybe O) into L; L fills → pushed to the SHARED
  depot → a FOREIGN core imports O's carrier → fire on garbage → panic.

## The reclaim that SHOULD work (new groom design)
Same-core, depot-free reclaim of O requires ALL of:
1. **Drain L (LIFO, +8) empty** on core 9 first (allocs pop L first) — else O in R is unreachable.
2. **Keep R.cnt >= floor(+4)** after close(O) — else alloc skips R entirely (O stranded). Below floor =
   impossible same-core.
3. **Spray R-allocs to win the lottery**: each B-draw returns O with ~1/R.cnt; you get ~`(R.cnt-floor)`
   draws before R drops below floor and C refills L. P(hit O per cycle) ≈ (R.cnt-floor)/R.cnt.
4. **Never overflow R** (that bleeds O→L→depot→foreign panic). Keep frees below R.entries.

## Runtime introspection (collaboration path)
The cache struct is readable via `read_memory` (works in poc_main; native_syscall chains throw
NATIVE_RETURN_ADDRESS). Compute the 152-zone pointer from `kmemsize`/`kmemzones` (+SLIDE), then read
**core 9's** cache `zone+384+9*64`: R.entries/R.cnt/R.floor and L.cnt — the exact knobs for the groom.

---

## 2026-12-10 hunt: the hardening is GLOBAL — no plain-LIFO small zone; escape is kmem (>64 KiB)

**Secure-UMA is globally ON.** `dword_FFFFFFFF81D01E10 == 1` (static). It is read in `uma_zalloc_arg`
(806446E0) and `uma_zfree_arg` (80644F20); the secure/taint path is gated by
`dword_81D01E10 | (zone+0x200 & 0x10000)`, which is **always nonzero** → every UMA zone gets the hardened
treatment (random `rand%cnt` draw from cache+0, parallel shadow/key array at bucket+8, taint bit
0x10000000, and the on-draw validation callback at `zone+144` that DISCARDS a failed item). Build string
confirms a secure `.../freebsd/sys/vm/uma_core.c`. Extra flags seen: `zone+0x203 & 0x40` (free-path
route), `zone+0x201 < 0`, `zone+0x200 & 0x10000`. The per-CPU RNG is `qword_FFFFFFFF8373A950` (61 B/cpu,
20-byte buffer refilled by `sub_80E0FC00`); it's a CSPRNG ("Cryptographically Secure RNG" string).

**Consequence:** there is NO plain-LIFO *small* zone to retarget. Every object ≤ **0x10000 (64 KiB)** is in
the randomized secure cache. That is why the 152-byte dce softc reclaim is a hard lottery (0/68 landings).

**The escape — kmem.** `malloc` size-class split in `sub_80E34BD0`: `if (size > qword_82E3C8F0==0x10000)`
→ round up to 0x4000 and call `sub_FFFFFFFF80646ED0` (kmem/page allocator). Large allocations bypass the
per-CPU random cache entirely → **deterministic reclaim**. So the "much more successful race" is a UAF/race
on an object **> 64 KiB** (kmem-backed), OR a primitive that needs no UMA-cache reclaim at all
(double-free, refcount overflow, same-object type-confusion). The dce F7 bug frees a 152 B object → wrong
side of the line.

**Next hunt:** find a reachable-from-WebProcess UAF/race whose freed object is kmem-backed (>64 KiB) — or
a non-reclaim primitive. The dce-knote-152 lottery is not the path.
