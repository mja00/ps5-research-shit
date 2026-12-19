# GPU stale-PTE UAF — gate R4: can a freed user shm page be reclaimed as KERNEL data?

DB: KIMUNAKI_PS5_kernel_1422.elf, named scratch `/tmp/knw_r4.i64` (idalib + Hex-Rays). Function bodies were checked
directly; the DB names are wrong in several places (noted inline). Parent finding: `finding-gpu-stale-pte.md`.

## VERDICT: it depends on the attacker's memory container. The container is the only boundary.

| attacker process | `proc+1472` (p_vm_container) | R4 |
|---|---|---|
| **non-bigapp process** (system apps, the WebProcess, every process that never went through bigapp load&exec) | **0** (proc_ctor zeroes it, fork copies it) | **KERNEL-REACHABLE.** Container 0 is the kernel's container: `kernel_object`, `kmem_object`, NOOBJ UMA pages and kernel stacks all allocate from the same container-0 buddy free lists that the freed shm page returns to. |
| **bigapp / game** (Artemis loader game, any title) | **1, 2 or 3** (`app->container`) | **DISJOINT** from kernel memory. Its pages are the app's own FMEM physical range, with their own vm_page array and free lists. Reclaim stays inside the same app's containers (game c and text c+4). That is a **same-app UAF**, worth nothing beyond what the attacker already has. |

**Decisive fact.** Every physical page carries a fixed container byte `m+107`. `vm_page_free_toq` links a freed page
only into `qword_8392D9A0[282*m[107]]`, and buddy coalescing stops at a container mismatch. `vm_page_alloc` takes its
container from `obj+336`, or 0/10 when there is no object. `kernel_object` and `kmem_object` are created with container
**0** in `vm_object_init`, and the ordinary malloc zones (including the 512 bucket that holds `ucred`) back their slabs
from `kmem_object`. A shm object's container is `proc+1472`, which stays **0** for every non-bigapp process. So a page
freed from a container-0 process's shm object lands on the same free list that the next 512-zone (ucred) slab, kmem
page or kstack draws from.

---

## 1. The container model (Sony-custom, replaces vm_domain)

- There are 11 containers: `vm_cnt.v_vm[0..10]` (`vm_cnt_dump_per_domain_stats` 0x8048c120 loops `i != 11`). Each one
  has its own counters `byte_83775EA0[136*c]` (+112 page_count, +116 free_reserved, +128 free_count, +148 cache_count),
  its own buddy/free-list table `qword_8392D9A0[282*c]` (2256 B), its own reservation array `qword_837CA3F0[5*c]` and its
  own pageout domain/thread `qword_83FC1780[72*c]` (`vm_pageout_container_thread_main` 0x8089e880).
- **A page's container is a fixed property of the physical page:** `m+107`. Every writer of a vm_page's `+0x6B` was
  found with an instruction-level scan for byte stores at disp 0x6B, plus wider stores covering +107 in VM code:
  - `pmap_page_enter_segment_entry` 0x8081db30 sets `m[107] = a1` (boot, plus creation of an ext container). Its callers
    are `vm_page_startup` (DB name `vm_page_free_queue_scan_and_blacklist` 0x80db26d0, which enters containers **0** and
    **10** only) and `vm_phys_ext_domain_init` 0x8081edf0.
  - `a53mm_move_prefix_pages_to_context` 0x8081f3b0 and `a53mm_reclaim_text_prefix_pages` 0x8081f570 move a physical
    prefix between **an app's game container c and its text container c+4**. The callers are
    `appmem_auto_text_size_enable_paid_check` (`a53mm_move_prefix_pages_to_context(v40, v40 + 4, sz)`) and app
    load&exec. Only free pages move ("text prefix page %p is not free" panic). Neither function ever targets container
    0 or 10.
  - The other hits are unrelated structs: dmem map entries in `dmem_control_acquire_release`, buf flags, and inlined
    memsets on hdmi/wlan structs.
- Container roles, from callers and strings:
  - 0 = system/kernel
  - 1–3 = bigapp game containers. The bitmap `dword_83DF412C` is initialised to `0x0E`, and the code reads
    `tzcnt; if (_R15D != 0)` in `gc_fgc_launch_bigapp_setup_memory_table`.
  - 4, 8, 9 = fs-cache regions (`vm_fscache_*`). "file system cache memory is almost exhausted" fires when the
    container is 8.
  - 5–7 = text containers, game container c + 4.
  - 10 = kernel "ext" memory, optional (`a53mm_context_is_state_1(10)`).

## 2. Free path: where `vm_page_free_toq` puts the page

`vm_page_free_toq` 0x80db3860 (only the routing is shown):
```c
v6 = *(unsigned __int8 *)(a1 + 107);                          // page's container
...
++*(_DWORD *)&byte_FFFFFFFF83775EA0[136*m[107] + 128];        // container free_count
if ( (unsigned int)vm_reserv_page_free_check(m) != 0 ) ...    // page belongs to a 2 MB reservation -> back to it
else
  pmap_page_link_into_bucket(m, 0);                           // order-0 insert into the container's buddy lists
```
`pmap_page_link_into_bucket` 0x8081dc90 (this is vm_phys_free_pages):
```c
v17 = *(unsigned __int8 *)(a1 + 107);
v4  = &qword_FFFFFFFF8392D9A0[282 * v17 + 5 * pmap_page_find_segment_index(a1)];   // container c, segment
...  // buddy merge loop:
      if ( *(_BYTE *)(v11 + 107) != (_BYTE)v17 ) break;       // never coalesce across containers
...  // TAILQ insert into list[pool = m[105]][order]
```
Reservations: shm objects get `flags |= 0x21010` in `shm_range_lock_alloc` (DB name; this is shm_alloc) 0x80a1c9f0.
That sets 0x1000 and clears 0x2000, so `vm_phys_reserv_alloc_contig_page` is used. While the object lives, a freed
page goes back into its reservation (`vm_reserv_partpopq_remove_page` 0x8075e6a0). When the reservation empties, the
whole block goes to the **same container's** lists (`pmap_page_link_into_bucket(rv->pages, 7)`). On object terminate
(close of the last ref), `vm_reserv_partpopq_drain` → `vm_reserv_objq_remove` → `vm_phys_ext_pages_free_range`
releases the remaining free runs. So in every case the page ends up on the free lists of container `m[107]`.

## 3. Alloc path: where kernel allocations get their pages

`vm_page_alloc_container_pindex` 0x80db4a40 (vm_page_alloc):
```c
active_id = gpu_vmid_get_active_id(obj, pindex, req);   // DB name wrong: the container selector
if ( !a53mm_context_is_state_1(active_id) ) panic("invalid container %d object %p pindex %#lx");
...
v28 = pmap_page_reclaim_range_scan(active_id, obj == 0, 0);   // vm_phys_alloc_pages(container, pool, order 0)
```
`gpu_vmid_get_active_id` 0x8066e170:
```c
if ( obj ) return (req&4 || obj[157] != 7) ? *(u8*)(obj+336) : selfpager_get_page_container_type(obj, pindex);
else       return (req & 0x10) && a53mm_context_is_state_1(10) ? 10 : 0;   // NOOBJ: 0 or 10
```
`pmap_page_reclaim_range_scan` 0x8081de10 indexes the **same** table: `&qword_8392D9A0[80] + 2256*c` (2256 = 282*8).
It tries the requested pool first and then the other pool, and resets `m[105]` (pool). This is stock vm_phys
behaviour, so the pool (object vs NOOBJ) is **not** a barrier inside a container.

Kernel page sources:
- `vm_object_init` 0x8066a250:
  ```c
  vm_object_allocate_internal(4, 0x1FFFFFF, kernel_object = qword_8375E0E8, /*container*/ 0, 2);
  vm_object_allocate_internal(4, 0x1FFFFFF, kmem_object   = qword_8375E478, /*container*/ 0, 2);
  if ( a53mm_context_is_state_1(10) ) { ...E2B0 ("kernel ext vm object", 10) ... E640 ("kmem vm ext object", 10) }
  ```
  `vm_object_allocate_internal` stores the 4th argument as `*(_BYTE *)(obj + 336) = a4`.
- `kmem_malloc_arena_back` 0x8070ce20 (kmem_back). For the F8 arena (`off_81D291F8`, every default UMA keg) it uses
  `kmem_object` (E478) unless `(flags & 0x8000) && container 10 active`, in which case it uses E640:
  ```c
  if ( a1 == off_FFFFFFFF81D291F8 ) { v9 = E640; v10 = E478; }
  if ( !is_state_1 ) v9 = v10;  if ( (a3 & 0x8000u) == 0 ) v9 = v10;
  v14 = vm_page_alloc_container_pindex((__int64)v9, ...);
  ```
  The free side, `pmap_map_range_release` 0x8070d060, keys on the page: `if (m[107] != 10) obj = kmem_object`.
- The UMA keg page import is `uma_slab_alloc_from_keg` 0x80646640 → keg+160 = `pmap_alloc_range_free_wrapper`
  0x80646f60 → `kmem_malloc_arena_back(F8, size, flags)`. The 0x8000 bit comes only from the zone flag:
  `(32 * zone[+200]) & 0x8000`, i.e. zone flag `0x400`.
- **The 512 bucket that holds ucred:** `crget` (DB name `apic_alloc_resource_table` 0x804b1320) calls
  `malloc(0x168, M_cred, 0x102)`. There is no 0x8000, so `malloc` 0x80e34bd0 picks the normal zone at kmemzones
  `+0x20`. kmeminit (0x80e35b96..) creates that zone with `uma_zcreate(..., 7, flags = 0x10 [| 0x80000])`. It is the
  **ext** twin at `+0x28` that gets `or ebx, 400h`, and only when container 10 is active. So the ucred slab pages come
  from `kmem_object` → container **0**.
- NOOBJ UMA (`noobj_alloc` 0x80646390, the target of the `j_vm_page_alloc_container_pages_batch` thunk) calls
  `vm_page_alloc_container_pindex(0, 0, 289 | 49)` → container 0, or 10 for flag 0x10.
- Kernel stacks: `vm_thread_new` 0x80743450 uses `container = state_1(10) ? 10 : 0`.
- Kernel-map anonymous entries: `vm_map_insert_entry_locked` 0x804cf9c0. With `map+580 & 0x10` set, the container is
  `(a8 & 0x200000) ? 10 : 0`. Otherwise it is `curproc[1472]`.
- Game CPU and GPU page tables do **not** come from the FMEM container. They come from dmem system reservations:
  `pmap_grow_pde_pool` and `vm_phys_pagetable_alloc_range` are passed `app+224/+256` ranges from
  `dmem_reserve_system_direct_memory` and `dmem_configure_locked_entry`.

So kernel data lives only in containers **{0, 10}**, and container 0 is always used (kmem_object, kernel_object).

## 4. Which container the attacker's shm object is in

`shm_range_lock_alloc` 0x80a1c9f0 → `bdev_strategy_dispatch_sw_ext` (DB name; this is vm_pager_allocate) →
`default_pager_alloc_object` → `vm_object_alloc_type(0, size, container = curproc[1472], ...)`, so `obj+336 =
(u8)proc+1472`.

Writers of `proc+0x5C0` (full instruction scan):
- `proc_ctor` 0x80744934: `= 0`.
- `proc_fork_create` 0x80edf270: `bcopy(parent+1440, child+1440, 0x598)`, which inherits the value (the later
  `a4+1472 = 0` there is on the thread).
- `app_load_and_exec_validate_and_start` 0x80c126d2: `p->p_vm_container = app->container` (`*(v6+1472) = *(app+304)`).
  This runs only for app structs. The **only** creator of app structs ("APP MAP ENTRY" zone) is
  `gc_fgc_launch_bigapp_setup_memory_table`, which hands out containers 1..3.
- `vm_mmap_set_thread_mode` 0x80ce3ff0 (the `set_vm_container` syscall [INFERENCE from the string table]): accepts
  only {-1, 0, 1}, requires `priv 685`, and requires a non-empty container.

A bigapp container is its own physical region with its own page array:
`vm_phys_ext_domain_init(app->container, app->fmem_paddr, app->fmem_paddr + app[184], ...)` allocates a fresh vm_page
array (`malloc(120*n)` or `vm_phys_ext_page_array_alloc`) and enters every page with `m[107] = container`. These pages
can never be linked into container 0's lists:
- `pmap_page_link_into_bucket` indexes the free-list table by `m[107]`.
- Merges stop at a `m[107]` mismatch.
- No runtime path rewrites `m[107]` to 0 or 10 (§1).

**Corroboration (on-console, 14.00).** `vm_lowmem_handler` 0x8089faa0 (really vm_pageout_scan) runs the `vm_lowmem`
eventhandlers and `uma_reclaim_all_zones()` only when `a1 == qword_83FC1780`, the **container-0** pageout domain.
On 14.00, 1.15 GB of mlock from the WebProcess was observed to fire `vm_lowmem → uma_reclaim → keg_drain(udpp2p)`
(`finding-webkit-memceiling-reopens-s1.md` §"keg_drain CONFIRMED"). Only container-0 pressure can do that, so the
WebProcess's anonymous pages are container 0. That is the same container as kmem_object.

## 5. Consequences for the exploit

- **WebProcess, or any container-0 process, if R1 and R2 hold there.** R1 = mlock, which works in the 14.00
  WebProcess. R2 = gvmsw session, still **unknown** for the WebProcess.
  - Reclaim the freed page by forcing fresh 512-zone slabs: spray creds or `IPV6_RTHDR` 472 B.
  - `kmem_malloc_arena_back` pulls a **fresh physical page** from the container-0 lists for every new slab. The F8
    vmem per-CPU quantum cache only recycles **kernel VA**, not physical pages, so the VA-affinity wall from the S1
    cross-cache work does **not** apply to this physical-page UAF.
  - The GPU R/W then hits live `ucred`s (cap-62 via cr_uid/cr_sceAuthId/caps), or kstacks/pmap pages if those land
    there instead.
  - Practicality [INFERENCE]:
    - Container 0 is the whole 16 GB system pool, so the freed page competes with many other free pages.
    - The page goes back to its reservation until `close()` terminates the object.
    - The insert is TAILQ tail at order 0, and buddy coalescing may lift the page into a higher order before a kmem
      order-0 request splits it again.
    - These affect the hit rate, not reachability. The fix is to free many GPU-mapped pages and spray many slabs.
- **Game, or the Artemis loader game (containers 1–3).** The freed page can only be reallocated to objects whose
  container is that game's container (or its text container c+4). Those are the game's own user memory. It cannot back
  ucred, kmem, UMA, kstacks or page tables. That is **CROSS-PROCESS-ONLY within one app**: no privilege gain.
  - Residual [not traced]: after the bigapp exits, its FMEM region is returned to dmem and reused by the next app (the
    bitmap bit is re-set in `application_delete_sisr_shm_and_npt_cleanup`). This only matters if a stale GPU PTE
    could outlive the process's GPU VM, which is not shown.

## Next step to close the chain
Gate **R2 for the WebProcess**: does a container-0 system-app process get a gvmsw session (`map+580 & 1`, the
`gbase_gvmsw_open` app-category gate)?
- If yes, the GPU UAF is **kernel R/W → cap-62** from the WebProcess (R1 already holds there on 14.00).
- If gvmsw needs a bigapp, the primitive is confined to the game's own FMEM container. In that case the only remaining
  question is whether a bigapp process can call `set_vm_container(0)`, which needs priv 685.
