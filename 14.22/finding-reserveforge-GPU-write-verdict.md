# FINDING: Reserve-forge (GPU-DMA write the vm_dom[] reserve counters) — VERDICT: INFEASIBLE

Target `14.22/kernel.elf`, unslid base `0xffffffff80210000`. Instruction-level, ReserveForgeOpus 2026-12-17.
Idea tested: instead of starving pages, use the GPU-DMA kernel-write primitive to write container-0's reserve
state so `vm_page_alloc` (`0x80db4a40`) fails the SYSTEM-class 2048-slab fetch during imo_grow realloc#2, then restore.

## VERDICT: **CANNOT WORK.** Four independent blockers; the first is dispositive.

1. **The counters are in boot-resident `.bss`, which the GPU-DMA primitive can NEVER address.** (dispositive)
2. A single `v_interrupt_free_min` write is **insufficient** — a first `v_free_reserved` gate short-circuits to success for all classes (instruction proof below). The assignment's hypothesis #1 is wrong on this point.
3. The *correct* write (zero both live counters, or raise both reserves) is **globally catastrophic**; the multi-syscall + async-GPU restore window is **unraceable**. No per-thread/per-container reserve exists.
4. Reservation / object-cache side paths (`obj+0xd8` radix, type-7 vm_reserv) can let the slab succeed **anyway**, independent of the counter write.

Recommendation stands: **socket-buffer mbuf-cluster stuffing** (finding-imo_grow-starve-SYSTEM-reserve.md P3) is the reachable mechanism; reserve-forge is not a lower-risk alternative.

---

## Blocker 1 — addressing: `vm_dom[]` is boot-resident `.bss`, unreachable by the stale-PTE primitive

**What the GPU-DMA primitive actually is** (finding-gpu-exec-CONFIRMED.md, finding-gpuw-reclaim-conflict.md):
a **stale gvmsw (GPU-MMU) PTE** that still points at the *physical page* of a shm/anon mapping we made, **after
we free it**. DMA_DATA's dst is a **GPU virtual address** translated by the GPU MMU — not a raw physical address.
The only physical pages reachable are the ones **our own freed GPU-mapped pages occupied**, after the kernel
**reclaims** them into a fresh allocation (kstack via thr_new, or a UMA slab we groom onto the freed page). It is a
**"R/W over container-0 pool-0 pages we can get freshly reclaimed onto our just-freed pages"** primitive — NOT a
write-any-physical-address primitive.

**Where the counters live** (`readelf -lW kernel.elf`):

| RW `LOAD` segment | value |
|---|---|
| vaddr | `0xffffffff81c95000` |
| FileSiz | `0x12dcc28` → file-backed data ends at vaddr **`0xffffffff82f71c28`** |
| MemSiz | `0x23dd040` → segment ends at vaddr `0xffffffff84072040` |

`vm_dom[0]` = `0xffffffff83775ea0` is **0x804278 (8.41 MB) past FileSiz but inside MemSiz ⇒ `.bss`** (zero-init,
not file-backed). Proof it is a *static global*, not a heap pointer: the init routine writes
`dword_83775F3C = 2` as an **absolute** store (finding-imo_grow-starve-SYSTEM-reserve.md); heap arrays are reached
via a pointer load, static BSS globals via an absolute address. `vm_dom[]` is FreeBSD's
`struct vm_domain vm_dom[MAXMEMDOM]` — a BSS array.

**`.bss` is allocated once at boot and permanently wired into the kernel image.** Its physical pages are **never on
the page free list**, so a freed GPU-mapped page can **never be reclaimed onto them**, so the stale gvmsw PTE can
**never coincide** with the counter page. The GPU can't be pointed at it by any reachable means:
- DMA_DATA dst is a GPU VA → only pages in *our* gvmsw tables (or their stale phys) are reachable.
- Installing a gvmsw PTE aimed at the `.bss` phys would itself require a kernel write (circular).
- `sceKernelMapDirectMemory` only maps offsets inside the process-owned **GPU dmem carve-out** (`physOut=0x110010000`,
  a reserved high region) — the kernel image sits low in the main CPU DRAM domain, not in that carve-out.
- The CPU DMAP is a CPU-side construct; the GPU MMU does not use it.

**General principle (why imo weaponization works but this doesn't):** the GPU-DMA reaches only **freshly
(re)allocated** pool-0 pages that land on our just-freed pages. The imo 64-zone object is **freshly** allocated
(we create the socket, groom its slab onto our freed page, scan) → reachable. `vm_dom[]`, kernel `.text/.data`,
and long-lived zones/kegs are **persistent/boot-resident** → **unreachable**. Same reason kills item-4's
"set the keg's own state": the 2048-zone keg is a boot-time persistent object, not freshly reclaimed, so it is
neither scannable nor writable by this primitive.

---

## Blocker 2 — a single `v_interrupt_free_min` write is INSUFFICIENT (first gate short-circuits)

Re-read of `vm_page_alloc` @`0x80db4a40`, the reserve gate (bytes verified this session):

```
0xffffffff80db4b82  movsxd rax, ebx                    ; ebx = container index i (default=0)
0xffffffff80db4b85  lea    rdi, [0xffffffff83775ea0]    ; vm_dom base
0xffffffff80db4b8f  shl    rcx, 7
0xffffffff80db4b93  lea    rdx, [rcx+rax*8]             ; rdx = i*136 (stride 0x88)
0xffffffff80db4b97  mov    eax, [rdi+rdx+0x80]          ; v_free_count   (+0x80 = 0x83775F20)
0xffffffff80db4b9e  mov    ecx, [rdi+rdx+0x94]          ; v_cache_count  (+0x94 = 0x83775F34)
0xffffffff80db4ba5  lea    esi, [rcx+rax]              ; free = v_free_count + v_cache_count
0xffffffff80db4ba8  cmp    esi, [rdi+rdx+0x74]          ; vs v_free_reserved (+0x74 = 0x83775F14)
0xffffffff80db4bac  jbe    0xffffffff80db4bfd           ; free <= v_free_reserved -> reserve-band path
        ; ELSE free > v_free_reserved -> fall to 0xbae = SUCCESS (grab page), FOR ANY CLASS
...reserve-band path (0xbfd):
0xffffffff80db4bfd  lea    r12, [rdi+rdx+0x1c]
0xffffffff80db4c02  cmp    r13d, 2                       ; class == SYSTEM?
0xffffffff80db4c06  jnz    0xffffffff80db4c97            ; NORMAL/INTERRUPT handling
0xffffffff80db4c0c  cmp    esi, [r12+0x80]               ; free vs v_interrupt_free_min (0x1c+0x80=+0x9c=0x83775F3C)
0xffffffff80db4c14  jnbe   0xffffffff80db4bae            ; free > v_interrupt_free_min -> SUCCESS
0xffffffff80db4c16  jmp    0xffffffff80db4c9d            ; else -> reservation attempt / FAIL
```

**The first gate `free > v_free_reserved` (0xbac) succeeds for EVERY class, SYSTEM included, before
`v_interrupt_free_min` is ever read.** In steady state `free` (thousands of pages) ≫ `v_free_reserved`
(≈ page_count/768 + 26 ≈ a few hundred pages), so writing *only* `v_interrupt_free_min` huge changes nothing —
the alloc already succeeded at 0xbac. To force failure by counter-write you must defeat **both** gates:
- **either** `v_free_count:=0` **and** `v_cache_count:=0` (two dwords, 0x83775F20 + 0x83775F34) ⇒ `free=0` ≤ every reserve, **or**
- **both** `v_free_reserved` **and** `v_interrupt_free_min` raised above the live `free` (two dwords, 0x83775F14 + 0x83775F3C).

Either way it is a **two-dword** edit, and both choices make **all** classes (not just our SYSTEM slab) fail.

---

## Blocker 3 — global blast radius, no per-thread field, unraceable restore

The container index `i` (`ebx`) is chosen by the domain selector `0x8066e170` from the object's fixed domain
(`obj+0x150`) or boot round-robin; the 2048 malloc zone's kmem-arena object resolves to the **default container 0**
for **every process on every core**. `vm_dom[0]` is the *global* accounting for that domain. **There is no
per-thread or per-request reserve field** — writing it fails container-0 SYSTEM (and, per blocker 2, NORMAL)
allocations **fleet-wide**.

Consequence of the required write:
- `free=0` / reserves-huge ⇒ every container-0 `vm_page_alloc` on every core returns NULL. NORMAL faults fail,
  M_WAITOK kernel paths `vm_wait` / live-lock, the pagedaemon itself can't allocate ⇒ **near-instant panic or deadlock**.
- The restore window is **not a microsecond**: GPU-DMA-write-gate → `setsockopt(IP_ADD_MEMBERSHIP)` #32 →
  `imo_grow` → `realloc(1512,M_NOWAIT)` → `keg_fetch_slab` → `vm_page_alloc` → GPU-DMA-restore spans **many
  syscalls and a full join path**, during which thousands of container-0 allocations occur on other cores.
- The GPU write is **asynchronous** (ioctl `0xc0108102` → doorbell → CP fetches cmdbuf → DMA executes) with no
  tight CPU-ordering guarantee, so even the gate-set/restore cannot be pinned to the join. **Unraceable.**

---

## Blocker 4 — reservation / object-cache side paths can satisfy the slab anyway

Even granting a magical write, two paths reach a page **without** consulting the reserve counters, keyed on the
*object* `r15` of the fresh-slab fetch:
- **Object page cache** `obj+0xd8` radix (`0xdb4b71`/`0xdb4bb7` → `vm_radix_lookup 0x80a591e0`): a cached page at
  the target pindex ⇒ SUCCESS pre-gate.
- **Reservation path** `0x8066e010` (0xc9d): returns nonzero only if `*(obj+0x9d)==7` (OBJT type-7) **and** the
  per-domain reserv-table byte `[0x8392d9a0 + color*0x8d0 + 0x8c8]` is set; then a covering reservation can hand a
  page out below the reserve band.
A fresh slab usually has neither (new pindex, no covering reservation), but these make the forge **non-deterministic**
even in the counterfactual where the write were possible.

---

## Answers to the four assignment items
1. **Exact dword(s):** not one — `v_interrupt_free_min` (0x83775F3C) alone is defeated by the `v_free_reserved`
   (0x83775F14) short-circuit; you must write **two** dwords (`v_free_count`0x83775F20 + `v_cache_count`0x83775F34 → 0,
   or both reserves → huge). Comparison re-confirmed above; `obj+0xd8` and type-7 reserv paths can bypass regardless.
2. **virt→phys / reachability:** the counters are `.bss` (vaddr 0x83775ea0 > FileSiz-end 0x82f71c28), boot-resident,
   never on the free list. The GPU-DMA primitive addresses **GPU VAs / stale-PTE physical pages of our own
   freed+reclaimed mappings**, not fixed kernel virtual/physical addresses, not the CPU DMAP, not kernel-image
   phys. **No virt→phys relation helps — the page is categorically unreachable** (can't be reclaimed onto, can't be
   GPU-mapped, not in the dmem carve-out). Signature-scanning also fails: scanning only sees *reclaimed* pages, and
   `.bss` is never one.
3. **Panic/restore:** global, no per-container/per-thread field, multi-syscall + async-GPU window → unraceable, panics first.
4. **Direct micro-decrement / keg-state:** same addressing wall — `v_free_count` is `.bss`; the 2048 keg is a
   persistent boot object (not freshly reclaimed) so it is neither scannable nor writable by this primitive.

**Net:** reserve-forge is **not** a sound lower-risk alternative to socket stuffing. Keep the socket-buffer
jumbo16 SYSTEM-class stuffing starve.
