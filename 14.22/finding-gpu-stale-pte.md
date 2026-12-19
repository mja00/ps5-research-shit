# GPU stale PTE on a reclaimed vm_page (non-dmem gvmsw path): teardown vs free ordering

DB: KIMUNAKI_PS5_kernel_1422.elf, named scratch `/tmp/knw_g.i64`. All orderings below are from Hex-Rays output and were
checked against raw asm where noted. DB names are often wrong, so each function was identified by its body
(for example `vm_map_unwire_range` 0x804d13d0 is really **vm_map_delete**).

## VERDICT: BUG, with an open reachability question for a jailed game

**The flaw.** On the non-dmem path, a page's GPU PTE stays alive only because the page is **wired**. GPU PTEs are
not in pv lists. `vm_page_free_toq` 0x80db3860 checks only the CPU mappings, the wire count and the busy state. So
any path that unwires or replaces the page before it tears down the GPU PTE leaves a GPU translation to a page the
allocator can free.

Two concrete gaps:

1. **Deterministic (main finding): mprotect → `vm_fault_copy_entry` upgrade.** On a USER_WIRED, GPU-mapped
   entry with NEEDS_COPY, adding write runs `vm_map_copy_entry_clone`. That swaps in a new object, copies the pages and
   **unwires the old pages**. mprotect refreshes the GPU mirror **only when the GPU prot bits change**, so the GPU PTEs
   keep pointing at the old pages after the syscall returns. The old object can then free those pages
   (ftruncate/close of the shm). A later mprotect that adds `PROT_GPU_WRITE` rewrites the **existing** stale PTEs
   in place to writable (`gbase_vm_set_attr_range`). The result is GPU-DMA read and write to a freed physical page.
2. **Race (secondary): munmap/vm_map_delete against a concurrent shm ftruncate.** `vm_map_delete` unwires the entry,
   then does `pmap_remove`, then `gbase_gvmsw_unmap`. Only the vm_map lock covers that window, not the object lock.
   `shm_dotruncate` frees unwired pages under the object lock alone, so it can free pages inside the window.

Every other trigger surface is SAFE or unreachable (table at the end).

**What is not closed:**
- **(R1) USER_WIRED (mlock) from a game.** mlock requires priv 361. It passes for an unjailed cred because
  `unprivileged_mlock` = 1, but jailed creds are denied. On 14.00 the WebProcess measured `mlock()=0`.
- **(R4) Reclaim into kernel data.** Freed pages go back to their vm_page container. Whether kernel allocations
  draw from the same container is not resolved.

The ordering gap itself is not a maybe: it is in the decompile.

---

## 0. How a normal (non-dmem) page becomes GPU-visible

`vm_map_insert_entry_locked` 0x804cf9c0 (mmap/shm_mmap path):
```c
if ( !v120 && (v24 & 0x3F0) != 0 ) {                 // GPU prot bits → wire the entry first
    v103 = vm_map_wire_entry_locked(v99, &v138);      // wired_count++, fault-wire pages
    *(_DWORD *)(v138 + 320) |= 0x20u;                 // "GPU-wired" eflag (distinct from USER_WIRED eflags96&0x20)
}
if ( (v24 & 0x30) != 0 && !v120 ) {
    v106 = vm_map_gvmsw_map_range(v99, v117, v100, v101 /*entry object*/, a3, v24 & 0x30, ...);
    *(_BYTE *)(v94 + 320) &= ~0x10u;                  // 0x10 = "GPU map not established"
}
```
`vm_map_gvmsw_map_range` 0x804d1d20 resolves the physical address **only from the entry's top object**, with no
backing-chain walk:
```c
v18 = vm_map_entry_radix_lookup(v7, v10 >> 14);       // vm_page_lookup(top object, pindex)
if ( v18 != 0 ) { v19 = *(_QWORD *)(v18 + 48); ... }  // m->phys_addr
v11 = pmap_kextract(qword_FFFFFFFF82F9C000);           // else: fixed 16K GPU dummy page (bzero'd at 0x804d3dd0)
rw_wunlock_cookie(v49, ...);                           // object lock dropped, then:
... off_FFFFFFFF81CD67A8[2] == j_gbase_gvmsw_map (map, va, len, phys, prot&0x30, ...)
```
GPU prot is stripped only when the entry/object container is 10 (`active_id == 10`, `+332 == 10`). A shm object's
container is `proc+1472` (∈ {-1,0,1}, `shm_alloc` 0x80a1c9f0 → `vm_pager_allocate(..., container=proc+1472, ...)`), so
GPU bits survive. `shm_mmap` (0x80a1bf80, fileops slot 13) passes GPU prot through, with `maxprot = 0x11 | (FWRITE?0x22)`.

**Invariant the design relies on:** the entry's wiring holds the page while the GPU PTE exists. Nothing else does:
- `vm_object_page_remove` 0x8066c250 frees pages with `wire==0` (via `pmap_pv_remove_page_tables`, then `vm_page_clear_dirty_and_free`).
  It skips wired ones.
- `vm_page_free_toq` panics only on a wired or busy page and only logs on a CPU-mapped one. It has no GPU check.

---

## 1. munmap / vm_map_delete (0x804d13d0, also exit, MAP_FIXED, dmem paths)

The order per entry is **unwire → CPU pmap_remove → GPU unmap(flush=1) → entry delete/object deref**, all under the
vm_map xlock:
```c
// 0x804d17dd
if ( v37 /*wired_count*/ != 0 ) vm_map_entry_release_object_4d55f0(a1, v9);
        //   = vm_map_entry_unwire: pmap_unwire_range + vm_object_unwire(obj, off, len, ...)  → vm_page_unwire per page
...
if ( v18 == nullptr || (*((_BYTE *)v18 + 162) & 1) == 0 ) {      // non-dmem object
    pmap_remove_page_range_locked(pmap, start, end);              // 0x804d190f
    if ( (v9[100] & 0x30) != 0 && (v9[320] & 0x10) == 0 )
        off_FFFFFFFF81CD67A8[3](a1, start, end-start, 1);         // 0x804d1966 gbase_gvmsw_unmap, flush=1
}
LABEL_82: vm_map_entry_gap_adjust_for_stack(a1, v9);              // 0x804d1978 = vm_map_entry_delete → object deallocate
```
`gbase_gvmsw_unmap` 0x80c00ec0 → `gbase_unmap_2_vm_checked` clears the PTEs and calls `gbase_invalidate_tlb_internal`
(polls for the ACK up to 800 times; on timeout it **only logs** "gc tlbi err"). Because flush=1 it then runs `gbase_do_gcr_internal`
(polls GCR_PIO_RSP_DONE about 300 µs; on timeout it **only logs**). There is no wait for in-flight GPU command buffers. That is
normal for AMD VM invalidation, but both waits soft-fail.

**For any free that goes through the vm_map:** SAFE. The object is dereferenced only after the GPU unmap and TLB invalidate.

**Ordering gap (race).** `vm_object_unwire` 0x8066d510 drops the page wires under the object **read** lock and then
releases it. From then until the GPU unmap call, only the vm_map lock is held. `shm_dotruncate`
(`shm_truncate_object_pages` 0x80a1c540) needs only the shm rangelock and the object write lock. It refuses to shrink
only when `shm_kmappings>0` (user mappings do not count), and then calls `vm_object_page_remove`, which frees the
now-unwired pages.

Race:
- Thread A: `munmap(p)` on a MAP_SHARED, GPU-prot shm mapping.
- Thread B: spins `ftruncate(fd,0)`.
- Thread C: kernel spray.
- GPU: hammers stores to VA `p`.

When B wins, it frees P between A's `vm_object_unwire` and A's `gbase_gvmsw_unmap`.

Window:
- If the pages have CPU PTEs, B's `pmap_remove_all` contends on the pmap lock, so B effectively frees right after A's
  `pmap_remove` finishes. The remaining window is A's path to the TLB-invalidate ACK, which includes `sx_xlock` of the
  global gvmsw locks `0x83DEA4A8` and `0x83DEA458`.
- With GPU-only prot (0x30, no CPU PTEs) B does not touch the pmap.

The window is microseconds unless those global sx locks can be held by another context. A lost race is harmless
(the pages are freed after the unmap), so it can be retried.

## 2. mprotect (`vm_map_protect_range_4d4170` 0x804d4170, sys 74)

**(a) Removing GPU prot: SAFE.** Inside the per-entry loop, `gbase_gvmsw_unmap` (or a remap) runs first. The
GPU-wire is dropped only afterwards, in the post-loop pass:
```c
LABEL_254: if ((v140 & 0x20) && (prot & 0x3F0) == 0) { ...; if (wired_count == 1) vm_map_entry_release_object_4d55f0(a1, v138); else --wired; }
```

**(b) Write-upgrade on a USER_WIRED entry: BUG.**
```c
// 0x804d4e7b
if ( (v35[96] & 0x20) /*USER_WIRED*/ && (new & 0x2A2) != 0 && (old & 0x2A2) == 0 )
    vm_map_copy_entry_clone(a1, a1, v35, v35, nullptr);            // vm_fault_copy_entry(upgrade)
...
LABEL_221:                                                          // 0x804d5036: xor old,new ; test al,0x30
if ( ((old ^ new) & 0x30) == 0 || (v35[98] & 2) ) {
    if ( (new & 1) == 0 || (old & 1) != 0 || ... ) goto LABEL_177;  // ← GPU bits unchanged: NO GPU unmap/remap
    ...
}
```
`vm_map_copy_entry_clone` 0x80915650 (its panic string is "vm_fault_copy_entry"):
```c
if ( a4 != a3 || (*(_BYTE *)(a3 + 96) & 8) /*NEEDS_COPY*/ ) v9 = vm_object_alloc_type(...);   // new object B
*(_QWORD *)(v7 + 80) = v8;                                    // entry->object = B
... src page v29 found in old object O, dst v36 allocated in B, vm_copyout_pgtbl_wrapper(v29, v36)  // copy
if ( v29 != v48 ) { vm_page_unwire(v29, 0, ...);  /*0x80915ab4*/  vm_page_wire(v48); }     // old page loses its only wire
if ( v76 ) pmap_enter_fmem_page(pmap, va, v48, ...);          // CPU now maps the copy
*(_BYTE *)(v7 + 96) &= 0xF3u; return vm_object_shadow_chain_collapse(v75 /*O*/);   // = vm_object_deallocate(O)
```
After this, the CPU sees B's pages, while the GPU PTEs still point at O's pages, which are now unwired. O is alive only
through the shm fd.

Later, adding `PROT_GPU_WRITE` (GPU bits change 0x10 → 0x30, old bits nonzero) goes to
`off_FFFFFFFF81CD67A8[4]` (`gbase_gvmsw_protect`/`set_attr`), which jumps to `gbase_vm_set_attr_range` 0x80bf8810. That function calls
`gbase_set_attr_one_2_2m64k` on the **existing** PTEs ("valid bit is specified" is a panic). It rewrites only the
attribute bits and keeps the stale physical addresses.

**Trigger sequence** (every syscall below is reachable for a game except mlock, which depends on R1):
1. `fd = shm_open(SHM_ANON, O_RDWR)`, then `ftruncate(fd, N*16K)`.
2. `p = mmap(0, N*16K, PROT_READ|PROT_GPU_READ /*0x11*/, MAP_PRIVATE, fd, 0)`.
   - `vm_mmap_object` sets `docow|=2` because the mapping is neither MAP_SHARED nor MAP_ANON, giving COW|NEEDS_COPY.
   - The GPU-wire fault uses `fault_type=entry prot` with no `VM_PROT_WRITE`, so `vm_map_lookup` 0x804da5a0 keeps
     NEEDS_COPY. The pages P_i are allocated and wired in O.
   - The GPU PTEs map P_i, read-only on the GPU side. This needs a gvmsw session: `map+580&1`.
3. `mlock(p, N*16K)` sets USER_WIRED (wired_count 2; the pages stay wired once).
4. `mprotect(p, N*16K, PROT_READ|PROT_WRITE|PROT_GPU_READ)`. The clone copies O→B and unwires P_i. The GPU bits did not
   change, so the GPU is not refreshed and the GPU PTEs still point at P_i.
5. `ftruncate(fd, 0)` or `close(fd)` (the anonymous shm's last ref, so O is terminated). `vm_object_page_remove` /
   terminate frees every P_i.
6. `mprotect(p, N*16K, 0x33)`. `set_attr` makes the stale PTEs GPU-writable. `maxprot` is 0x33 because the fd is RDWR.
7. Spray kernel allocations to reclaim P_i. Read them through the GPU (leak), then write `ucred+0x60 |= 1<<62` with a
   CP DMA or shader store to VA `p+off`.

Steps 4–6 are deterministic. The only race is the reclaim in step 7.

## 3. vmspace_fork COW (0x804d8aa0): flawed but UNREACHABLE before cap-62

The child entry gets `prot &= 0xFC0F` (GPU stripped) and `wired_count=0`. For the parent:
```c
if ( *(_DWORD *)(v25 + 108) != 0 && (*(_BYTE *)(v25 + 100) & 2) != 0 ) vm_map_copy_entry_clone(v10, a1, v38, v25, a2); // writable+wired → child copies, parent untouched
else { ... *(_BYTE *)(v25 + 96) |= 0xCu; *(_BYTE *)(v38 + 96) |= 0xCu; }   // non-CPU-writable wired → parent COW|NEEDS_COPY, GPU still on shared O
```
This is the same flaw: a later COW fault in `vm_fault_hold` 0x80912ff0 copies, does `vm_page_unwire(old)`, and never
touches the GPU. Collapse or free of O after the child exits would then free a GPU-mapped page.

**Dead in practice:** `sys_fork` 0x80edea70, `vfork` 0x80edf100 and `rfork` 0x80edf1a0 all begin with
`ctx_flag_test_bit62(td->td_ucred)` (`ucred+0x60 bit 62`) and return EPERM otherwise. Every other caller of
`proc_fork_create_child` is kernel-only (`create_init`, `kproc_create`).

## 4. vm_fault COW in general: same flaw class, not reachable as shown

`vm_fault_hold` COW copy branch (`if (wired && !(VM_FAULT_WIRE)) { vm_page_wire(new); vm_page_unwire(old); }`) does no
GPU refresh. Reaching it needs a CPU write fault on a GPU-wired NEEDS_COPY entry. Sony's mprotect, for **wired**
entries, calls `pmap_protect_range_locked(pmap, s, e, new_prot)` (0x804d4f81) **without the COW write mask**. Sony's
`pmap_protect` 0x80af1860 builds `PTE = (old & ~3) | 1 | (prot & 2)`, which **adds RW**. Resident pages therefore never
fault, and the CPU writes straight into the shared object.

That write-through is a separate COW-bypass lead. It matters if `vn_mmap` accepts GPU prot on MAP_PRIVATE read-only
files; not verified here.

## 5. Entry split / partial munmap / partial mprotect: SAFE

`vm_map_delete` and mprotect clip first (`vm_map_clip_start/end_internal`) and then GPU-unmap exactly
`[entry.start, entry.end)` of the clipped piece before deleting it. Clipping itself never changes a GPU PTE.

`vm_map_entry_split_copy` 0x804dd620 (the `vm_fault_hold` type-11 dmem alias fault) deletes the old placeholder entries
and re-maps the GPU over the same VA. That is dmem carve-out only, so it is out of scope.

## 6. Process exit with the GPU running: SAFE ordering

`proc_exit_init_died_sigexit` 0x80e13100 → `vm_map_delete` runs the same per-entry order as §1. The GPU PTE is
invalidated (with ACK polling) before the object is dereferenced. In-flight GPU accesses after the invalidate fault on
the GPU side. The only exposure is the §1 race, here driven by another holder of a shared shm object, plus the
soft-fail TLB/GCR timeouts.

## Lock coverage summary
- The vm_map xlock is held across unwire, pmap_remove, GPU unmap and entry delete (delete), and across clone and the GPU
  set_attr (mprotect).
- The object lock is **not** held between unwire and GPU unmap.
- Object-level frees (`vm_object_page_remove`, terminate) take only the object lock. They are not serialised against
  the vm_map, which is what makes §1 a race and §2 deterministic.
- The gvmsw global sx locks `0x83DEA4A8` and `0x83DEA458` are taken inside unmap and set_attr only.

## Reachability gates (open)
- **R1 USER_WIRED.** `sys_mlock` 0x80ce0f30 → `vm_map_range_wire_or_fault_ops` 0x80ce0f60 →
  `priv_check_cred(cred, 361)` 0x80d07800.
  - If not jailed: granted, because `unprivileged_mlock` = `dword_FFFFFFFF82B0DCB0` = 1.
  - If jailed (`cred+48 != prison0` 0x82E36FE0): `prison_priv_check` 0x80e16820 denies 361 (LABEL_8).
  - On 14.00, the WebProcess measured `mlock()=0` (finding-webkit-memceiling-reopens-s1.md), so mlock works there.
  - Unknown: whether the game cred is jailed. Kernel loaders also user-wire SELF segments, rtld areas and the main stack
    (flags 1/9, when `map+580&4`). Those are a possible non-mlock source, not traced.
- **R2 gvmsw session** (`map+580&1`, `gbase_gvmsw_open` app-category gate). Graphics/game apps pass; the WebProcess is
  unknown.
- **R3 GPU prot kept on the shm object** (container ≠ 10): statically yes (`proc+1472` ∈ {-1,0,1}).
- **R4 Reclaim into kernel data.** Freed P_i go back to container `page+107 = O+336 = proc+1472`
  (`vm_page_alloc_container_pindex` 0x80db4a40 panics on an "invalid container"). Kernel kmem allocates from kernel
  objects `0x8375E0E8` / `0x8375E2B0` and NOOBJ allocations from container 0 (or 10). If the game's container ≠ the
  kernel's and the free lists are partitioned, step 7 can only hit same-container memory, not cap-62. The earlier
  observation (1.15 GB of user mlock drove `uma_reclaim`/`keg_drain`) shows shared pressure, not a shared free list.
  - **Next trace:** `vm_phys` free lists per container (`pmap_page_link_into_bucket`, `byte_83775EA0[136*c]`) and the
    container of `kernel_object`/`kmem_object`.

## Side observations
- The GPU fallback page `qword_FFFFFFFF82F9C000` (16 KB, bzero'd once, used only by `vm_map_gvmsw_map_range`) is
  mapped with the entry's GPU prot, including write, for every hole in the top object. It is shared across processes but
  holds no kernel data: a cross-process scratch channel, not a kernel write.
- TLB invalidate and GCR flush timeouts are log-only, and the caller goes on to free the page.

## On-console test plan (WebProcess first, since mlock is known to work there)
Before step 7, confirm that GPU submission and a gvmsw session exist in that process. Then run steps 1–5 with N=1, fill
P via the shm fd, and after step 5 GPU-read VA `p`. Non-pattern data after the free proves the stale PTE without any
kernel risk. Only then add step 6 and a write.

## Decisive fact
In mprotect, `vm_fault_copy_entry` (`vm_map_copy_entry_clone`) unwires and replaces a GPU-mapped entry's pages, but the
GPU mirror is refreshed only when `(old^new)&0x30` is nonzero (test at 0x804d5036). The GPU PTEs outlive their pages'
wire. Freeing the old shm object then leaves GPU translations to freed physical pages, and a later GPU-prot upgrade
makes them writable in place.
