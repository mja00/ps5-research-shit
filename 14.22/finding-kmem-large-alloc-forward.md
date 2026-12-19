# Forward-from-large-allocator hunt: large (>64 KiB) kmem objects reachable from the sandbox

DB: `14.22/kernel_uma_a.i64` (IDA). All addresses unslid 14.22. Angle: enumerate callers of the
kmem/large path and triage for lifetime bugs on objects **> 0x10000** (the per-CPU-random-cache escape).

## Allocator map (verified)
- `malloc` = `sub_FFFFFFFF80E34BD0(size,type,flags)`. Split at `qword_82E3C8F0 == 0x10000`: size>0x10000 →
  round to 0x4000 page → **`sub_FFFFFFFF80646ED0`** = `uma_large_malloc` (tracking struct from zone
  `qword_8373A8C0`, backing from `sub_8070CE20` = vmem_alloc on `off_81D291F8`). `80646ED0` has exactly
  **1 caller (malloc)** — so *every* kmem-large object in driver/syscall code comes through `malloc(size>0x10000)`.
- Direct `vmem_alloc` (`sub_8070CE20`) callers are all vmem/kmem infra; `sub_80E1C0F0` = `kmem_malloc(arena,sz,0x102)`
  has 4 callers, all **fixed small** sizes (512/264/1584) — not user-controlled. The user-sized large surface is `malloc`.

## Method
1862 malloc xrefs. Back-decoded the size register (`edi/rdi`) at each site:
- 1214 immediate-size, of which **40 are >0x10000** (all fixed → boot pools/caches, e.g. 0x4000000, 0x5000000, 0x300000×3).
- 618 **dynamic** (register/memory/scaled) — the user-controllable set. 119 are `shl/imul` scaled (`malloc(count*elem)`).
Built a syscall-reachability set (BFS over direct calls from both sysent tables, bases `0x810A20C0` and
`0x810AA950`, stride 0x30, sy_call at entry+8 → 310 handlers → 3848 funcs; **indirect** cdevsw/filterops
fptr edges NOT followed, so this UNDER-approximates device-ioctl reach). Then kept malloc sites that are
**(size dynamic or >0x10000) AND the result is stored into a non-stack struct slot AND in the reachable set**
→ **23 retained large/dynamic allocations**. Zone names recovered from `zone+0x10`.

Syscall numbers of the user-sized-malloc+copyin handlers (thunks are `jmp handler` at `0x8046xxxx`):
`sc54=ioctl(806F5F70)`, `sc104(80739470)`, `sc601=mdbg_service(80ECDBF0, prior: cap-62 GATED)`,
`sc701(8084D9E0)`, `sc704(8084EFD0)`, `sc722=workspace_ctrl(8085CC40, prior: reachable, per-op size-validated)`.

---

# Ranked candidates

## #1 — kqueue `kq_knlist` grow = deterministic large-kmem groom primitive (M_"kqueue")  [HIGH VALUE as primitive; UAF NOT confirmed]
`kqueue_expand` = **`sub_FFFFFFFF8051FDF0`** (only caller = `kqueue_register` `sub_FFFFFFFF8051AC90`).
```c
v6 = *(int*)(kq+180);                       // kq_knlistsize
if (v6 <= fd) {                             // fd = kev->ident (fd-filter path)
  v7 = v6-256; do v7 += 256; while (v7 <= fd);          // round up to KQEXTENT(256)
  v8 = malloc(8LL * v7, &M_kqueue, 2-(waitok==0));       // NEW knlist array, size = 8*v7
  ... KQ_LOCK(kq+24) ...
  bcopy(kq+184(old), v12(new), 8*v17);                   // sub_80461810
  *(kq+184)=0; *(kq+180)=v7; *(kq+184)=v12; v12=old;     // swap base, capture old
  KQ_UNLOCK;
}
...
free(v12 /*old*/, &M_kqueue);               // sub_80E34E80, AFTER unlock
```
- **Size user-controlled & can exceed 64 KiB:** `8*roundup(fd+1,256)`; `fd≥8192` → alloc ≥ 0x10000 → kmem.
  Only numeric cap in `kqueue_register` is `if ((u64)kev->ident > 0x7FFFFFFF) → EBADF`; the practical cap is
  `maxfiles` (fd must `fget`). On a sandbox with a raised `maxfiles` this crosses 64 KiB.
- **Reachability:** `kevent` (EVFILT_READ/WRITE) — standard, almost certainly allowed to WebProcess.
- **Lifetime verdict (analyzed, appears correct):** after expand, `kqueue_register` re-derives the list head
  **under KQ_LOCK**: `i = *(kq+184) + 8*ident` (fresh base), then walks the SLIST. expand swaps/captures old
  under the same KQ_LOCK and frees old *after* unlock with no retained alias. No stale-base UAF in the register
  path. The scan/knote paths re-read `kq+184` under KQ_LOCK too. **Not a confirmed UAF** — but it is the
  clean, deterministic, user-sized **>64 KiB kmem allocation reachable from WebProcess** the reclaim plan needs
  (groom/spray lever, and the object to reclaim after an *unrelated* small UAF frees a page into kmem).

## #2 — Capsicum `filecaps` fc_ioctls array + two-phase `filecaps_copy` TOCTOU (M_"filecaps")  [MEDIUM — real lifetime hazard, needs caller confirmation]
`filecaps_copy` = **`sub_FFFFFFFF809395D0(src,dst,locked)`**:
```c
dst[3]=src[3]; dst[2]=src[2]; dst[0]=src[0]; dst[1]=src[1];   // SHALLOW: dst->fc_ioctls ALIASES src->fc_ioctls
if ( ((src[2]!=0) & locked) != 1 ) return src[2]!=0;          // unlocked+has_ioctls -> return TRUE, aliased
v6 = 8 * *(int16*)(src+24);                                   // 8 * fc_nioctls (16-bit -> up to 0x7FFF8 = 512 KiB)
v7 = malloc(8 * fc_nioctls, &M_filecaps, 2 /*M_NOWAIT*/);
dst[2] = v7; bcopy(src->fc_ioctls, v7, v6);                   // locked pass: own buffer
return false;
```
- **Size user-controlled & >64 KiB possible:** `fc_nioctls` is set by `cap_ioctls_limit(fd, cmds, ncmds)`
  (user supplies the ioctl-command array). `8*nioctls > 0x10000` when `nioctls > 8192` → kmem.
- **Hazard:** the UNLOCKED return leaves `dst->fc_ioctls` **aliasing** `src->fc_ioctls` (shared pointer) and
  signals the caller to allocate+retry locked. Any error/teardown that frees `dst->fc_ioctls` on the aliased
  (not-yet-owned) pointer → **double-free of a user-sized kmem object**. Callers are the fd-table copy paths
  `sub_8093CA00` (in reachable set) and `sub_80B9D2C0` (fdcopy/dup, large). Confirming the concrete
  double-free/leak requires reading the caller's prep/err paths (both are large; not finished here).
- **Reachability:** Capsicum is the sandbox's own mechanism; `cap_ioctls_limit` + `dup`/fork-copy are
  plausibly reachable. **Flag, do not claim.**

## #3 — `sc601 mdbg_service` (`sub_FFFFFFFF80ECDBF0`) big retained buffers  [LOW reach — GATED]
56 KB multiplexer; allocates `malloc(0x80000,…) → [r15+58h]` (retained) plus many dynamic shl-2 arrays after
copyin. Prior session: **cap-62 / privilege gated, unreachable from WebKit**. Large retained objects → good
UAF substrate IF a cap-62 path ever opens; otherwise out of scope.

## #4 — `audit_text` record buffer (`sub_FFFFFFFF8064DA60`, M_"audit_text")  [LOW reach]
`v8 = malloc(a3, &M_audit_text, 2); *(rec+0x2F0)=v8; bcopy(user, v8, a3); *(rec+0x300?)` (sibling `8064DAD0`
stores +0x300). Size `a3` user-derived, stored into the per-thread audit record **unconditionally each call**
→ overwrite-without-free (leak) or UAF if the slot is freed concurrently. Audit is typically disabled/gated on
PS5 → deprioritized.

## #5 — "iov" array (`sub_FFFFFFFF80991B50`, M_"iov"): `malloc(16*niov+48)`  [LOW]
`niov = *(int32*)(a1+8)`. Normally capped at IOV_MAX(1024) → 16 KiB (< 64 KiB). Only interesting if a caller
reaches it without the IOV cap. Callers include ioctl-adjacent `806F53E0/806F5A00/8073AB60`.

## Also-flagged user-sized-malloc+copyin syscall handlers (for the surface team)
`sc701 sub_8084D9E0` (narg 8) and `sc704 sub_8084EFD0` (narg 5) — Sony-custom, reachable set, copyin + dynamic
malloc; no retained-UAF isolated yet but custom code is where Sony lifetime bugs live. Worth a dedicated pass.

## Honest status
- **Confirmed:** allocator split & the only kmem-large entry (malloc>0x10000); the 23 reachable retained
  large/dynamic allocations; zone identities; kqueue knlist grow is a user-sized >64 KiB kmem alloc reachable
  via `kevent`.
- **Not confirmed (candidates):** no fully-proven UAF/double-free. #1 analyzed as correctly locked.
  #2 (filecaps two-phase alias) is the strongest *lifetime* hazard but needs the caller err/teardown paths read.
  Next step: finish `sub_8093CA00` / `sub_80B9D2C0` filecaps error paths for a free on the aliased
  `dst->fc_ioctls`; and bound PS5 `maxfiles` to confirm kqueue knlist crosses 64 KiB in the sandbox.
