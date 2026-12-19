# dmem audit — GPU VM mapping path (PDE walk / VMID confinement / direct map)

Target: can a userland-reachable GPU mapping op create a GPU PDE / GPU-DMA mapping
that reaches **CPU kernel physical memory** (→ arbitrary kernel write = cap-62)?

DB: KIMUNAKI_PS5_kernel_1422.elf. All bodies verified in decompiler; the decisive
offset→phys bounds verified in raw asm.

---

## VERDICT: SAFE (GPU VM is strictly confined to owned carve-out / owned pages)

No audited GPU-mapping op accepts a raw/attacker physical address. **Every GPU PDE
physical page is derived from a bounds-checked, owned source**: a fixed dmem physical
carve-out, the inserting process's own vm_page, a fixed kernel scratch page, or an
a53mm region page-table entry keyed by a kernel-set region id. The GPU cannot be
steered to map CPU kernel physmem. One narrow residual surface (non-dmem gvmsw
stale-PDE ordering) is flagged UNRESOLVED but is not a confirmed bug.

---

## Confinement model (GPU VM / gvmsw / mmhub)

**Session open / reachability gate.** `gbase_gvmsw_open` @0x80bfaea0 opens the GPU VM
session and selects the VMID class from `app_mgr_get_app_category(curproc)`. A graphics
app (game process) satisfies the category test, so the GPU-map path **is reachable from
a game process** — but see below, it is confined.

**The CPU vm_map drives the GPU map (mirror model).** GPU PDEs are not programmed by a
free-form userland ioctl with a phys arg; they are a *mirror* of the CPU-side owned
mapping, installed on standard VM operations:
- `vm_map_insert_entry_locked` @0x804cf9c0 (mmap / entry insert) → `vm_map_gvmsw_map_range` @0x804d1d20.
- `vm_map_pmap_remove_range_entries` @0x804dd190 (munmap / mprotect) → `gpuvm_recreate_mapping` @0x804d3e90.
Both resolve the physical page from the **owned object** and hand it to
`gbase_gvmsw_map` @0x80c00cc0 → `gbase_map_2_range_fixed`.

**Physical source is always owned & bounded.** In `vm_map_gvmsw_map_range` the per-entry
phys `v19` is chosen by object type:
1. **dmem object** (type 3, flag `*(obj+162)&1`): `vm_dmem_segment_offset_to_addr(*(*(obj+232)+168), off)` @0x805cc490.
2. **trace mem** (type 9): `vm_trcmem_lookup_kva`.
3. **normal object**: `vm_map_entry_radix_lookup(obj, off>>14)` → `*(entry+48)` = the inserting process's **own** vm_page phys.
4. fallback: `pmap_kextract(static kva qword_FFFFFFFF82F9C000)` — a fixed kernel scratch page.
The size handed to `gbase_gvmsw_map` is `v10 - v47`, clamped to the entry extent (`v55`),
and `v19` advances by exactly that delta each iteration. **No raw-phys arg, no unbounded advance.**

**dmem offset→phys is a fixed carve-out, signed-bounds-checked (raw asm @0x805cc490):**
```
movsx rcx,[rdi+0x8e]          ; extent count; jle -> panic
loop over extents (stride 0x20):
  r8 = start  [rdi+rdx+0x98]
  rax = off - start ; jl  -> dmem_panic_bad_offset   (off < start, SIGNED)
  r8 = start + size [rdi+rdx+0xa8]
  cmp off, r8 ; jl  -> return                         (off < start+size, SIGNED)
  return rax + phys_base [rdi+rdx+0xa0]               ; phys = phys_base + (off-start)
```
off ∈ [start, start+size) → phys ∈ [phys_base, phys_base+size). `start`/`size`/`phys_base`
are **kernel-set** (not attacker values): `phys_base` comes from `dmem_add_segment`
@0x805d1010, whose callers pass either `pmap_get_region_base(r)` @0x80c1b400
(`qword_FFFFFFFF83DF5420[r]`, a static region table) or a dmem-pager chunk over the
carve-out (`dmem_pager_alloc_retry_loop`). The attacker-influenced value is only the
*offset*, already confined to the owned cursor `[obj[9],obj[10])` by the dmem map ioctl
(`dmem_pmap_enter` panics "unmappable dmem offset" otherwise). A bit-63 offset makes
`off-start` negative → panic. No overflow with kernel-fixed start/size.

**prot cannot inject phys.** `agc_memory_type_to_prot(memtype)` @0x804dda30 is
`dword_FFFFFFFF815F4194[memtype]` with `panic if memtype>=0x15`. memtype (set via dmem
attrs) only selects GPU access bits for the owned pages; it never produces or redirects
a physical address. So "prot escalation" at most grants RWX GPU access to the attacker's
**own** dmem carve-out pages — not a kernel write.

**mmhub direct path** (`vm_direct_memory_map_mmhub` @0x804dc2a0, via `vm_map_reserve_mlock_range`
@0x804dbc80): phys `v48` = `a53mm_privilege_get_region_extent(region_id, off)` @0x80831890
→ `a53mm_pt_lookup_pte(area, off)` of that region's own page table; `region_id = *(obj+188)`
is the kernel-set region of the vm_map entry object, not a raw phys. Guarded by
`a53mm_privilege_mode_enter`/`_cleanup`. Confined to the region's physical extent.

---

## Per-op reachability + verdict

| Op | Reached from | Phys source | Verdict |
|----|--------------|-------------|---------|
| `gpuvm_recreate_mapping` 0x804d3e90 | munmap/mprotect of GPU-vis dmem (`vm_map_pmap_remove_range_entries`) — game-reachable | `vm_dmem_segment_offset_to_addr` (carve-out) | **SAFE** |
| `vm_map_gvmsw_map_range` 0x804d1d20 | mmap/entry-insert of GPU-vis obj — game-reachable | owned dmem / own vm_page / fixed scratch | **SAFE** |
| `gpu_vm_map_range_walk_pdes` 0x805d77c0 | CPU pmap fast path for dmem (mislabeled "gpu"; builds x86 PTEs `NX|PAT|0x163`) | `vm_dmem_segment_offset_to_addr` | **SAFE** (not GPU VMID) |
| `gpu_vm_map_range_alloc_pt` 0x80bf7420 | `gbase_gvmsw_*`/`gbase_mmhub_*` | GPU page-table allocator; no raw-phys arg | **SAFE** |
| `gpu_vision_mem_alloc_protect` 0x805d7d50 | `app_launch_validate_and_setup_dmem_phase` only (kernel init) | region-4 carve-out; prot hardcoded 0x11 | **SAFE / not attacker-steerable** |
| `vm_direct_memory_map_mmhub` 0x804dc2a0 | `vm_map_reserve_mlock_range` (mlock) | `a53mm_privilege_get_region_extent` (region PT) | **SAFE** |
| `gpu_vm_unmap_range_check_links` 0x805d71b0 | `dmem_remove_segment`/`dmem_vm_object_populate_range` (internal) | teardown, carve-out pages | **SAFE** |
| `gpu_vision_mem_release_range` 0x805d7ea0 | release path | carve-out teardown | **SAFE** |
| `pmap_page_lookup_by_phys_addr` 0x8081e150 | pmap/malloc internals | read-only vm_page lookup over 11 managed segs | **SAFE / not reachable** |
| `vm_map_dmem_aod_pool_release_all` 0x804ce6d0 | vm_map teardown | internal aod-pool free | **SAFE** |

Gate note: `gbase_gvmsw_open` is category-gated (`app_mgr_get_app_category`) — graphics/game
apps pass, so the path is reachable, not gate-blocked; it is confined, not GATED.

---

## Why a stale/double-mapped GPU PDE still does not reach kernel memory

dmem pages are a **dedicated physical carve-out** (region bases = static
`qword_FFFFFFFF83DF5420[]`; dmem bitmap allocates only within it). They are never
returned to the general kernel page allocator. So even a leaked/stale GPU PDE over a
"freed" dmem page lands on **another dmem carve-out page** (GPU-visible memory) — at
worst a cross-dmem-consumer disclosure/corruption inside the GPU carve-out, never
kernel heap/stack/page-tables. No cap-62 write via that route.

## UNRESOLVED (narrow, not a confirmed bug)

The **non-dmem gvmsw path** (branch 3: a normal, general-allocator vm_page mapped
GPU-visible, e.g. mlock'd GPU memory) is the only source whose physical page *can*
return to the general allocator. A stale GPU PDE there — if the GPU-unmap did not
precede the page free — would let GPU DMA write a reallocated (possibly kernel) page.
I traced teardown: `gpu_vm_unmap_range_check_links` is invoked from
`dmem_vm_object_populate_range` @0x805d90b0 and `dmem_remove_segment` under the object
lock, and iterates every referencing vm_map to drop GPU ranges; I found no ordering gap,
but did not exhaustively prove unmap-before-free for the *normal-object* gvmsw case
across all vm_map paths (vmspace_fork COW, `vm_map_protect_range`, entry split). That
specific populate/COW-split vs GPU-unmap ordering is the one place a real GPU→kernel
stale-PDE could hide and deserves a dedicated follow-up pass. It is not demonstrated here.

---

## Trigger that reaches the path (confined, for reference)
Game process: open gvmsw session (category-gated, auto on graphics app) → dmem
open/map a GPU-visible dmem handle (`sys_dmem_*` + `mmap`) → the entry insert installs a
GPU PDE whose phys is the owned carve-out page; `munmap`/`mprotect` drives
`gpuvm_recreate_mapping`. All physical pages touched stay inside the process's owned
dmem carve-out or its own vm_pages.
