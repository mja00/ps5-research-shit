# dmem handle / pool / bitmap audit — PS5 14.22 (KIMUNAKI)

Scope: can an unprivileged (game) process obtain a dmem **handle / pool / cursor whose owned
offset range maps physical memory OUTSIDE its own carve-out** (kernel RAM, another proc's dmem,
MMIO) — via bitmap bounds, the handle-attr setter, alloc-chunk integer overflow, or missing
carve-out validation in open-handle. Sibling agents own the map-time phys math
(`pmap_enter_mapping`) and GPU-VM path.

## Verdict: **SAFE / GATED** — no handle/pool/bitmap vector lets a game pool cover unowned physmem.

The owned range is never an attacker-set attribute; it is a splay-tree segment produced by a
privileged, one-shot carve-out configuration, and every alloc/map/bitmap operation is confined to
it with overflow-guarded bounds.

---

## 1. Carve-out model (contiguous physical, privileged, one-shot)

Global app-dmem config struct = `qword_FFFFFFFF83DEE010`; system direct-memory arena low bound =
`qword_FFFFFFFF83DEE008`; per-instance runtime descriptors = `qword_FFFFFFFF83710E60[39*N]`
(39 qwords / 312 B each; N = dmem instance "dmem_num", 1..3 for the mutex-accounted ones).

`dmem_reserve_system_direct_memory` @0x80c08090 (callers: `dmem_configure_locked_entry`,
`sysctl_fgc_memory_sdk_version_and_category_config` — **privileged boot/sysctl only**):
```
v8  = *(qword_FFFFFFFF83DEE010 + 128);                 // arena phys cursor (top)
v11 = (a2 + 0x1FFFFF) & ~0x1FFFFF;                      // size, 2MB-aligned up
v10 = (v8 >= v11) ? v8 - v11 : 0;                       // phys base = cursor - size (alloc downward)
v12 = v9 & v10;                                         // align
if ( v12 < qword_FFFFFFFF83DEE008 ) panic("application_malloc failed");  // underflow / arena-floor guard
*(qword_FFFFFFFF83DEE010 + 64) += (a4 + 0x1FFFFF) & ~0x1FFFFF;           // bump used
app_dmem_configure_region(a1, v12 /*phys_base*/, v11 /*size*/, ...);
```
Physical base `v12` is **computed by the kernel from the arena cursor** — userland never supplies a
physical base, and the floor check (`v12 < 83DEE008 → panic`) rules out underflow below the arena.
Offset→physical is therefore **linear within an instance: phys = region_phys_base + offset**.

`app_dmem_configure_region` @0x80c13b00 proves the region table is **immutable after launch**:
```
if ((*(cfg+336) & 0x40)) panic("DMEM has already been configured.");    // one-shot
if ((u32)region >= 0x12) panic("region is invalid: %d");                // max 18 regions
if (*(cfg + 24*region + 360) != 0) panic("...already been allocated");  // no re-config
*(cfg + 24*region + 352) = phys_base;   // region[+0]  = base
*(cfg + 24*region + 360) = size;        // region[+8]  = size
```
Callers are all privileged launch paths (`dmem_configure_direct_reserve`,
`app_launch_validate_and_setup_dmem_phase`, `gc_fgc_launch_bigapp_setup_memory_table`). **A game
cannot add, resize, rebase, or re-configure a region.** Region size == reserved physical size, so
the valid offset space of an instance == exactly its physical carve-out.

The per-instance runtime offset-region array lives at descriptor `+152` (32 B stride:
`[+0]`=region base offset, `[+2]`=region size, `[+3]`=bitmap ptr), count at `+140/+142`, directmap
kernel VA at `+104`, splay tree of segments at `+72`, free-chunk count at `+128`.

## 2. Universal offset bound (every entry, overflow-guarded)

Every dmem offset/size entry enforces the same hard cap `0x5000000000` (= 5<<36, 320 GB), 16KB
alignment, and non-negative size — a *sanity* ceiling on top of the per-region confinement below:

- `dmem_map_range_set_pid_and_prot` @0x805ce7e0:
  `(a3 & 0x8000000000003FFF)!=0 || a4<0` → EINVAL; `0x5000000000 - a3 <= a4 || (a4 & 0x3FFF) ||
  (a3>>36)>=5` → EINVAL. (overflow-safe subtraction form).
- `dmem_alloc_pages_locked` @0x805cdd10:
  `a4<0` / `(a3 & 0x8000000000003FFF | a4 & 0x3FFF)!=0` → EINVAL; `(a3>>36)>=5 || a4==0` → no-op;
  end clamped: `v8 = 0x4FFFFFFFFF - a3 + 1; if (v8>=a4) v8=a4; v9=a3+v8` → **end never exceeds 0x5000000000**.
- `vm_dmem_map_segment_locked` @0x805d4340 (the **game-reachable map setter**):
  `(a5>>36) > 4` → fail; `0x4FFFFFFFFF - a5 + 1 < a7` → fail (offset+size overflow-guarded).

## 3. Owned cursor = splay-tree segment, NOT a user attribute

The "owned cursor" the map path confines to is a splay-tree segment `[node[9], node[10])` tagged
with an owner/attr byte at `+105`. In `vm_dmem_map_segment_locked`:
```
v22 = dmem_tree_splay(a5, v16[9]);          // find segment containing offset a5
if (*(v22+105) != 0xFE) break;              // segment must be mapped-allocatable
if (v22[9] > a5)        break;              // offset >= seg start
if (a5   >= v22[10])    break;              // offset <  seg end
if (v22[10] < a5 + a7)  { ...iterate/split... }   // range must be contained; spanning iterates, never OOB
```
and in `dmem_map_range_set_pid_and_prot`: `if (v9 < v23[9] || v23[10] <= v9 || *(v23+105)==255)
→ EINVAL`. Segments are seeded at configure time to span `[0, size)` of the region and only ever
**split** on allocation (union preserved), so **no segment can exceed its region**. There is no
syscall that lets userland write `node[9]/node[10]` or the region base/size.

## 4. Bitmap cannot mark bits outside the carve-out (on reachable paths)

`dmem_bitmap_set_range` @0x805cd100 locates the region by `a2 ∈ [*v7, *v7+v7[2])`, then indexes
bitmap `v7[3]` by word `(a2-base)>>20` / bit `(a2-base)>>14` up to `(a3-base)>>20`. It does **not**
itself clamp `a3` to the region end — a caller supplying `a2` inside region R but `a3 > R.base+R.size`
*would* walk the bitmap word array OOB. **This is not reachable:** every caller
(`dmem_alloc_range_checked`, `vm_dmem_map_segment_locked`, `gpu_vm_unmap_range_check_links`) derives
`[a2,a3)` from a splay segment already proven `⊆ region` (§3), and an offset outside all regions sets
`v7=nullptr` → `a3 - *v7` NULL-deref → **kernel panic (DoS), not a steerable write**. The same holds
for `dmem_bitmap_count_set_range` @0x805cd020. The bitmap tracks **offset occupancy only** — it never
supplies a physical base — so even a corrupted bit would not by itself grant out-of-carve-out physmemory.

## 5. The "dmem handle-attr" syscalls are mis-named — they are HID device ops (red herrings)

The DB-named `sys_dmem_open_handle_ioctl` @0x805afd20, `sys_dmem_set_handle_attr` @0x805b0110,
`sys_dmem_query_handle_attr` @0x805b0240, and `sys_dmem_ioctl_copyin_int_and_dispatch` @0x80c76fa0
are **NOT the dmem carve-out interface**. Their bodies call `hid_classify_device_type`,
`mbus_hdmi_dp_connection_event_handler`, `ps5_gpu_set_tgt_attr_by_pa`, and their callers are all
HID/HMD/headset/move/mouse/keyboard typed-handle paths. **There is no userland dmem syscall that sets
a dmem cursor start/end/size or a handle's physical base.** The hypothesized "extend owned range via
attr setter" vector does not exist on this surface.

## 6. No game-reachable path reserves/configures a pool with a chosen base/size

`dmem_allocate_direct_memory_range` @0x805d1cf0 (callers `appmgr_app_restore`,
`app_launch_validate_and_setup_dmem_phase`) and `dmem_validate_range_and_alloc` @0x805cdb20
(callers `apr_bind_packages`, `app_info_*_workspace_metadata`) are **privileged app-manager / APR
paths**, not game syscalls. A game inherits a pre-reserved pool and (via the map syscalls) can only
alloc/map **within its own owner-tagged segments**. The 2MB size-align add
`(a2+0x1FFFFF)&~0x1FFFFF` in the reserve could wrap for a near-2^64 size, but `a2` there is a
privileged configuration size, not a game input, and the arena-floor panic catches the resulting
tiny/underflowed base.

---

## BUG candidates evaluated → none reachable
| Vector | Result |
|---|---|
| Set a cursor/handle attr to extend owned range | **No such syscall** — the "dmem_*_handle_attr" syscalls are HID (§5). |
| Open-handle fails to validate physical base/size vs carve-out | Base is kernel-computed from arena cursor; floor-guarded; privileged (§1). |
| Bitmap `set_range` marks bits outside carve-out | Only if a segment exceeded its region; segments are region-seeded & split-only; OOB offset → NULL-deref panic, not steerable (§4). |
| Integer overflow in alloc-chunk sizing | Size-align wrap only on privileged `a2`; game offset/size hard-capped 0x5000000000 with overflow-safe subtraction at every entry (§2). |
| Cross-process / cross-region pool | Region table immutable & privileged (§1); map confined to owner-tagged segment ⊆ region (§3). |

## Residual (handed to siblings, not this surface)
The remaining way to reach unowned physmem would be if the linear `phys = region_base + offset` in
`pmap_enter_mapping` @0x80afd880 (called from `vm_dmem_map_segment_locked` as
`pmap_enter_mapping(v97, v125=v128+v113, v92+v113, prot a9, mem_type_index)`) used a wrong
width/signedness or a `memtype` that aliases the kernel direct map — **owned by DmemMapBounds /
GpuVmMapping**. This audit confirms the *offset* feeding that math is strictly confined to the
owner-tagged segment within the privileged, immutable physical carve-out; the handle/pool/bitmap
layer contributes no escape.
