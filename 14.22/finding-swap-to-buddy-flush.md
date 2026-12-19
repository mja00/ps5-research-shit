# GPU stale-PTE UAF — can we flush freed shm victim pages from the reservation pool to the vm_phys buddy list while keeping victim P mapped?

DB: KIMUNAKI_PS5 14.22 kernel, named scratch `/tmp/knw_SwapToBuddyFlush.i64` (idalib + Hex-Rays). Every function body
was decompiled and read directly; DB names are wrong in several places and are noted inline. Parent findings:
`finding-gpu-uaf-r4-reclaim.md`, `finding-gpu-exec-CONFIRMED.md`.

---

## VERDICT: **NO.** There is no sandbox-reachable syscall that migrates the freed shm pages to the vm_phys buddy list while the wired, GPU-mapped victim page P stays mapped.

The freed pages are **not** in a "swap-pager pool" in the loose sense, and they are **not** on the container buddy
list either. They sit, page-by-page, as *free bits inside a live 2 MB vm_reserv reservation* that still belongs to the
victim shm object. The **only** three transitions that return a reservation's pages to the buddy list all require the
reservation to become fully unpopulated or the object to die:

1. **per-page popcnt → 0 breakup** (`vm_reserv_partpopq_remove_page` tail) — needs *every* page in the 2 MB
   reservation freed, **including P**.
2. **object-death drain** (`vm_reserv_partpopq_drain`, called only from `vm_object_terminate` /
   `vm_object_deallocate_refcnt`) — needs the object's last ref dropped, i.e. **P unmapped/unwired**.
3. **contig/reclaim run** (`vm_page_reclaim_run`) — scans only *free* reservations; a **wired** page is never
   reclaimable ("freeing wired page" panic, below).

P is **wired** and must stay mapped to preserve the stale gvmsw PTE. A wired page can never be freed, paged out, or
reclaimed, so its reservation's populated count is pinned at ≥ 1 forever. **All three buddy-transitions are therefore
structurally unreachable while the exploit's invariant holds.** `madvise`, `msync`, `ftruncate(0)`, `mincore`,
`mlock/munlock` churn and pagedaemon pressure were each traced to the *same* `vm_page_free_toq` routing and change
nothing.

---

## 1. The free-path routing — the decisive gate (`vm_page_free_toq` 0x80db3860)

Every page free in the kernel funnels through `vm_page_free_toq`. Its routing (verified body):

```c
v6 = *(unsigned __int8 *)(a1 + 107);              // page's container byte (page+0x6B)
...
if ( *((_DWORD *)v8 + 22) != 0 ) { ... "vm_page_free: freeing wired page %p" ... }   // wired => PANIC, never freed
...
if ( (unsigned int)vm_reserv_page_free_check((__int64)v8) != 0 )   // (A) page is in a LIVE reservation
{
  if ( (v8[98] & 8) == 0 ) { ipmi_mgr_nop_stub(); goto LABEL_28; } // -> stays reservation-bound, NO buddy insert
}
else                                                               // (B) page NOT in a live reservation
{
  pmap_page_link_into_bucket((__int64)v8, 0);                      // -> ORDER-0 insert into container buddy list
  if ( (v8[98] & 8) == 0 ) goto LABEL_25;
}
```

**`pmap_page_link_into_bucket` (= vm_phys_free, 0x8081dc90) — the buddy list that kmem/UMA draws from — is reached
ONLY on branch (B), when `vm_reserv_page_free_check` returns 0.** If the page belongs to a live reservation, branch
(A) is taken and the page never touches the buddy list. This is the whole ballgame.

Also note the wired guard earlier in the same function: a wired page (`page+88 != 0`) hits
`"vm_page_free: freeing wired page %p"` and panics — **a wired page is simply un-free-able.** This is the invariant
that pins P's reservation.

## 2. `vm_reserv_page_free_check` 0x8075e640 — "is this page in a live reservation?"

```c
__int64 vm_reserv_page_free_check(__int64 a1) {
  v1 = qword_FFFFFFFF837CA3F0[5 * page[107] + 2];                 // reservation array base for the container
  v2 = 80 * ((page->paddr - reserv_phys_base[c]) >> 21);          // index of the 2MB reservation covering this page
  if ( *(_QWORD *)(v1 + v2 + 32) == 0 )                           // reserv->object (reserv+32) == 0 ?
    return 0;                                                     //   -> NO live reservation -> caller does BUDDY insert
  vm_reserv_partpopq_remove_page(v2 + v1, idx_in_reserv);         //   -> clear this page's populated bit
  return 1;                                                       //   -> page kept RESERVATION-bound
}
```

The deciding field is **`reserv+32` = the reservation's owning vm_object pointer**. Non-zero ⇒ the page stays bound to
the reservation; the buddy allocator (hence kmem/UMA/ucred slabs) can never see it.

## 3. When does a reservation actually release its pages to buddy? (`vm_reserv_partpopq_remove_page` 0x8075e6a0)

This is where a reservation-bound free page can *eventually* reach buddy — but only on full depopulation:

```c
LABEL_10:
  reserv[8*(idx>>6)+64] &= ~(1<<idx);          // clear the freed page's populated bit
  if ( (reserv[56])-- != 1 )                   // popcnt-- ; if it was NOT 1 (still populated after this free)
  {
    reserv[60] = 1;                            //   re-queue reservation on the PARTPOP queue (partpopq)
    ... insert at partpopq head ...
    return result;                             //   page is FREE *within the reservation*, NOT on buddy
  }
  // popcnt WAS 1 -> now 0 -> reservation fully depopulated -> BREAK IT UP:
  ... unlink from objq ...
  *(_QWORD *)(a1 + 32) = 0;                     // clear reserv->object
  result = pmap_page_link_into_bucket(reserv[48], 7);   // return the WHOLE 2MB reservation to buddy at ORDER 7
```

**The 2 MB reservation returns to the buddy list ONLY when its last populated page is freed (`popcnt → 0`).** While
*any* page in the reservation is still populated, every freed sibling page lands on the partpopq as a reservation-local
free bit — invisible to the buddy allocator.

Victim page **P is wired and populated** in its reservation. ⇒ `popcnt ≥ 1` permanently ⇒ this breakup never fires for
P's reservation while P stays mapped.

## 4. The object-death drain (`vm_reserv_partpopq_drain` 0x8075e260)

```c
// callers: vm_object_shadow_list_collapse (0x8066b010), vm_object_terminate (0x8066b6c0)   [ONLY]
```

The only *bulk* reservation→buddy drain is driven by **object termination/collapse**. Caller map:
`vm_object_terminate` 0x8066b6c0 ← `vm_object_deallocate_refcnt` 0x8066a7d0 (last-ref drop). The victim shm object
cannot be terminated because the wired GPU mapping of P holds a reference (and un-wiring/un-mapping P tears the stale
gvmsw PTE — the exploit's forbidden move, per the task invariant: `munmap(P) → vm_map_unwire_range 0x804d13d0 →
gbase_gvmsw_unmap 0x80c00ec0`). ⇒ unreachable.

## 5. Per-syscall analysis — every sandbox free path routes through §1, none reaches buddy

- **`ftruncate(0)` / shm truncate** → `shm_truncate_object_pages` 0x80a1c540 → `vm_object_page_remove` 0x8066c250.
  `vm_object_page_remove` frees unwired pages with `vm_page_clear_dirty_and_free` (→ `vm_page_free_toq` → §1 branch A,
  stays reservation-bound because P keeps popcnt ≥ 1). It then calls, at its tail:
  ```c
  if ( *(_QWORD *)(a1 + 216) != 0 )
    vm_reserv_free_range_radix_remove(a1, a2, a3);     // 0x80db43e0
  ```
  **`vm_reserv_free_range_radix_remove` does NOT return pages to buddy.** Its body only does `vm_radix_remove`,
  `*(reserv+32)=0` (clears owner), and counter bookkeeping — **there is no `pmap_page_link_into_bucket` / `vm_phys`
  free call inside it.** So truncate at most *orphans* a reservation (owner → 0); the already-freed sibling pages remain
  reservation-local free bits in an orphaned 2 MB reservation that still holds wired P. They do **not** migrate to the
  buddy list. (And the orphaned reservation can only be collected when popcnt → 0 — again blocked by P.)

- **`madvise(MADV_FREE/DONTNEED)`** → `vm_map_madvise_range_dontneed` 0x80bb9680 / `vm_map_madvise_range_apply`
  0x80ce0930 → `vm_object_pages_madvise_range` 0x8066c450. For MADV_FREE (op 3) it calls
  `vm_page_enqueue_free_pending(page)` (a deferred free that still terminates in `vm_page_free_toq` → §1); for op 5 it
  calls `swap_pager_swap_free_thunk` + `vm_page_set_valid_state` (frees *swap blocks*, not pages). It **never calls
  `vm_reserv_free_range_radix_remove` and never links a page to buddy.** Reservation association is untouched.

- **`msync` / vnode sync** → `vm_object_sync` 0x8066bfa0 → `vm_object_page_remove` (same as truncate, §above) — frees
  clean pages via §1, no buddy migration.

- **`mincore`** — read-only residency query; frees nothing.

- **`mlock`/`munlock` churn** — `vm_map_reserve_mlock_range` / `vm_map_unwire_range` wire/unwire; unwiring a *victim*
  page is forbidden (tears PTE). Unwiring *other* pages does not free them and does not touch reservations.

- **Pagedaemon / low-memory pressure** — `vm_pageout_container_thread_main` 0x8089e880 / `vm_lowmem_handler`
  0x8089faa0 launder dirty pages to swap and free *clean* pages; freeing goes through `vm_page_free_toq` → §1 (stays
  reservation-bound while P populated). The pageout path does **not** call `vm_reserv_partpopq_drain`. `vm_lowmem` /
  `uma_reclaim` drain UMA kegs, not vm_reserv partpop queues. No migration.

- **Contiguous-alloc reclaim** — `vm_page_reclaim_run` 0x80db63e0 (a `vm_reserv_page_free_check` caller) relocates
  *movable* pages to assemble contiguous runs; **wired P is immovable and un-reclaimable** (the `freeing wired page`
  panic), so P's reservation is never a reclaim candidate.

- **GPU-adjacent flush (noted, not a primitive)** — `gpu_gart_flush_stale_pages` 0x80ce4f10 calls
  `vm_object_pages_madvise_range(obj, start, n, 5)` (op 5 = swap-block free + valid-state reset) over a GART object.
  It frees *swap blocks*, not physical pages, and touches no reservation; it is internal GART maintenance, not a
  sandbox page-migration lever.

## 6. The alloc-side asymmetry — why userland MAP_SHARED|MAP_ANON reclaims but kmem/UMA cannot

Allocation decides reservation-vs-buddy at the top of `vm_page_alloc_container_pindex` 0x80db4a40:

```c
if ( (unsigned __int8)gpu_vmid_query_mec_ready(a1) != 0 && vm_radix_lookup((__int64 *)(a1 + 216), a2) != 0 )
  goto LABEL_22;        // object a1 HAS a reservation covering pindex a2 -> allocate FROM that reservation
...                     // else fall through to the container buddy free-list path
```

- **Userland `MAP_SHARED|MAP_ANON` / re-mmap of the shm fd** allocates against a vm_object whose reservation radix
  (`obj+216`) is populated (reservations enabled, §7). Faulting a pindex that the victim reservation still covers hits
  `LABEL_22` and hands back the exact reservation-local free page — reclaim succeeds. This is a *reservation-aware,
  same-/sibling-object* allocation.
- **kmem/UMA slab backing** (`kmem_malloc_arena_back` 0x8070ce20 → `vm_page_alloc_container_pindex` with
  `kmem_object`) uses `kmem_object`'s own VA-indexed pindices, which have no reservation at the victim's physical
  location. It falls through to the **buddy** path — and the victim pages were never placed there. **kmem can never
  reach a reservation-bound free page.** This is exactly the on-console result: 0/6 kmem objects reclaim, 100% userland
  anon reclaims.

## 7. Confirmation the attacker lane is container 0 and reservation-enabled (`shm_range_lock_alloc` 0x80a1c9f0)

This is the WebCore SHM object allocator (DB name wrong; real caller `sce_web_core_shm_open_handler` 0x80a1ce60 — our
exact lane):

```c
v7 = *(_DWORD *)(curproc + 1472);                 // container = proc+0x5C0  (== 0 for the container-0 WebView)
v9 = bdev_strategy_dispatch_sw_ext(0,0,0,3,0, a1, v7, v6);   // = vm_pager_allocate(container = proc+1472)
...
vm_object_clear_flags(v9, 0x2000);
*(_DWORD *)(v9 + 160) |= ((a3 == 0) << 19) | 0x21010;   // obj flags |= 0x21010  (reservation participation)
```

So the shm object's container is `proc+1472` = **0** for the container-0 WebView lane, and its flags carry **0x21010**
(reservation-enabled). **Container 0 is the kernel container.** This kills the alternative "wrong container" explanation
(§8): if the freed pages reached the container-0 buddy list, container-0 kmem would reclaim them. They do not — so they
are reservation-bound, exactly as §1–§6 prove.

## 8. Resolving the R4-vs-on-console contradiction explicitly

- **R4 (`finding-gpu-uaf-r4-reclaim.md`) claimed:** "sub-2 MB ⇒ the freed page lands directly on the container-0 buddy
  free list, so a kmem/ucred spray reclaims it." **This is WRONG.** R4 read `vm_page_free_toq`'s buddy branch (B) but
  **missed the `vm_reserv_page_free_check` gate in front of it** (§1–§2). It even hinted at the truth in its own §5
  ("The page goes back to its reservation until `close()` terminates the object") but did not follow that to the
  conclusion that *kmem therefore cannot reclaim*.
- **On-console (2026-12-13) observed:** userland anon reclaims 100%, 6 kmem/UMA kernel objects reclaim 0% — in a
  **container-0** attacker. **This is the correct, load-bearing fact.** The freed pages are reservation-local free bits
  inside the victim shm object's live 2 MB reservation(s), kept alive by wired P. kmem/UMA draws from the buddy list
  (reservation-blind) ⇒ 0%. Userland anon/shm draws reservation-first ⇒ 100%.
- **The contradiction is not "swap pool vs buddy" per se — it is "live-reservation-local free pool vs buddy".** R4's
  container model is still correct *for pages that actually reach the buddy list*; its error was assuming the freed shm
  pages reach it at all. They do not, because P pins the reservation.

## 9. Implication for the exploit

The swap-pool → kernel-reachable bridge cannot be built with a sandbox syscall. Every candidate
(`ftruncate`/`madvise`/`msync`/`mincore`/`mlock`/pagedaemon) routes through `vm_page_free_toq` and leaves the pages
reservation-bound while P is populated, and the only reservation→buddy exits (`popcnt→0` breakup; `partpopq_drain` via
`vm_object_terminate`; `vm_page_reclaim_run`) all require freeing or moving P — which tears the stale gvmsw PTE.

**To cross into kmem-reachable memory you need one of:**
- a way to keep the stale PTE valid **without** holding a wired populated page in the reservation (so the reservation
  can depopulate to `popcnt → 0` → buddy), **or**
- a kernel object that, like userland anon, allocates **reservation-first** from the victim object's reservation radix
  (none of the 6 tested kmem/UMA objects do; all use `kmem_object`/NOOBJ buddy allocation), **or**
- a different primitive entirely (as the project's earlier S1 conclusion already noted: needs a NEW bug).

[INFERENCE] The single most leveraged structural fact is **P's wiring**. If the stale gvmsw PTE could be preserved
against a page that is *mapped but not wired* (so a reclaim/pageout could migrate it, or the reservation could
depopulate), the buddy bridge would open. Whether gvmsw mapping can survive an unwired page is a GPU-VM question, not a
VM-reservation question, and is the one lever worth testing next. It is **not** verified here.

---

# FOLLOW-UP (2026-12-13): Can we obtain the stale gvmsw PTE on an UNWIRED page, so the reservation can depopulate to buddy?

Answering Main's three sub-questions with quoted asm. **Net:** the wiring is NOT an absolute block — COW can detach the
wire from the gvmsw-target page — but there is a second, harder wall (vm_reserv 2 MB granularity) and a re-establish
hazard at `mprotect`. Below is the exact evidence and a concrete candidate recipe with the on-console tests that decide
viability.

## Q1 — Does munmap of an UNWIRED GPU-prot entry tear the gvmsw PTE?

**The tear is gated on GPU PROTECTION, not on wiring — so munmap of a GPU-prot entry tears the PTE whether or not it is
wired.** The user `munmap(2)` teardown chain is `vm_mmap_copyin_mode_commit → vm_mmap_list_unmap_range 0x80ce3e90 →
vm_map_unwire_range_locked → vm_map_unwire_range 0x804d13d0`. Inside `vm_map_unwire_range`, the delete arm removes the
CPU PTEs and then conditionally tears the GPU PTE (0x804d13d0, verified body):

```c
pmap_remove_page_range_locked(map->pmap, entry->start, entry->end);     // CPU PTEs
if ( (v9[100] & 0x30) == 0 || (v9[320] & 0x10) != 0 )
  LODWORD(v18) = 0;                                                     // no GPU prot -> no gvmsw tear
else {
  *(_BYTE *)(v83 + 279) = 1;
  v18 = off_FFFFFFFF81CD67A8[3];                                        // = j_gbase_gvmsw_unmap
  ((void (__fastcall *)(__int64,_QWORD,_QWORD,__int64))v18)(map, entry->start, entry->end-entry->start, 1); // *** TEAR ***
}
```

The gate `entry+100 & 0x30` is the entry's GPU access bits (GPU_READ/GPU_WRITE); `entry+320 & 0x10` is the GPU-mapped
flag. There is **no `wired_count` test**. Main's caller-set observation is confirmed (`vm_map_delete`/`vm_map_entry_delete`
are not in the `gbase_gvmsw_unmap` caller set) **but** the delete work runs *inside* `vm_map_unwire_range`, which tears
the gvmsw PTE for any GPU-prot entry. **So the PTE cannot be preserved by `munmap`'ing the victim entry — the entry must
never be deleted/unwired/GPU-stripped. The page must instead be freed from under a surviving entry via the vm_object
path (`ftruncate`), which never calls `gbase_gvmsw_unmap` (§5 of the main finding).**

## Q2 — Where is the gvmsw PTE established, and does it require wiring?

Established at **mmap-insert** and re-established at **mprotect** — both FORCE a wire first. `vm_map_gvmsw_map_range`
0x804d1d20 callers: `vm_map_insert_entry_locked` (mmap), `vm_map_protect_range_4d4170` (mprotect),
`gpuvm_recreate_mapping`. **Not** CPU-fault, **not** gc-submit.

Establish requires the page **present** — it reads the page's paddr and panics otherwise (0x804d1d20, verified):
```c
v18 = vm_map_entry_radix_lookup(v7, offset>>14);
if (v18) v19 = *(_QWORD*)(v18 + 48);           // v19 = page paddr (vm_page+0x30)
if (v19 == 0) panic("[KERNEL] %s: page doesn't exists. object:%p, offset:0x%lx", "vm_gvmsw_map", ...);
```
Presence is guaranteed because GPU-prot **insert wires the entry immediately before establishing the PTE**
(`vm_map_insert_entry_locked` 0x804cf9c0, verified):
```c
if ( !v120 && (v24 & 0x3F0) != 0 ) {                 // v24 = prot; 0x3F0 covers the 0x30 GPU bits
    v103 = vm_map_wire_entry_locked(v99, &v138);     // *** WIRE entry (vm_page_wire each resident page) ***
    *(_DWORD *)(v138 + 320) |= 0x20u;                 // entry+320 |= 0x20  (GPU/system-wired flag)
}
if ( (v24 & 0x30) != 0 && !v120 )
    v106 = vm_map_gvmsw_map_range(v99, v117, v100, v101, a3, v24 & 0x30, ...);   // *** then ESTABLISH gvmsw PTE ***
```
`gbase_gvmsw_map` 0x80c00cc0 programs the GPU table from the **raw paddr** (`gbase_map_2_range_fixed(vmid, gpu_va,
offset, paddr_mask, flags)`) — **no `vm_page` pointer, no `vm_page_wire`, no hold.** The GPU mapping does not pin the
page; the pin is entirely the `vm_map_wire_entry_locked` wire. **You cannot form the gvmsw PTE without the page being
present-and-wired at establish time.**

## Q3 — After the COW, is the ORIGINAL shm page still wired? Does ftruncate then drain it to buddy?

**The COW DOES unwire the original page** — the wire transfers source→copy. `vm_map_copy_entry_clone` 0x80915650
(string `"vm_fault_copy_entry"`, verified):
```c
v36 = vm_page_alloc_container_pindex(...);     // private copy
vm_page_insert_locked_release(copy, "fltupg");
vm_page_unwire(v29 /*ORIGINAL src*/, 0, ...);  // *** UNWIRE original (wire_count--) ***
vm_page_wire(v48 /*copy*/);                     // *** WIRE copy ***
```
No `gbase_gvmsw_*` call — the gvmsw PTE is **not** updated; it keeps targeting the original page's raw paddr while the
CPU entry moves to the copy. And `mprotect(+W)` does **not** add a second wire; its wire call is gated on the entry not
already being wired (`vm_map_protect_range_4d4170` 0x804d4170, verified):
```c
if ( ... && (*((_DWORD *)v34 + 80) & 0x20 | v36 & 0x20000) == 0 )   // entry+320 & 0x20 already set by insert -> SKIP
    vm_map_wire_entry_locked(a1, &v179);
```
So after `mmap(GPU_READ) → mprotect(+W) → write`, `P_orig` has wire_count 1 (insert) − 1 (COW) = **0 → UNWIRED**, and
the gvmsw PTE still targets `P_orig`.

**Then why does the current probe still not reach buddy (kmem reclaims 0)?** The remaining wall is **vm_reserv 2 MB
granularity** (main finding §2–§3): a freed page reaches buddy **only when its entire 2 MB reservation hits
`popcnt → 0`** (`vm_reserv_partpopq_remove_page` 0x8075e6a0: `if ((reserv[56])-- != 1)` keeps it reservation-local;
only `== 1 → 0` runs `pmap_page_link_into_bucket(reserv[48], 7)`). Freeing one/few shm pages — even unwired — leaves the
other ~511 pages of that 2 MB reservation populated, so the frames stay reservation-local (userland-anon-reclaimable via
reservation-first alloc, kmem-invisible). **The current probe frees a handful of pages while the anchor + the rest of
the object keep the reservation partially populated, so no 2 MB block ever fully empties.** That — not wiring — is the
empirical "kmem reclaims none / userland reclaims all".

## VERDICT (follow-up): CONDITIONALLY POSSIBLE — wiring is beatable via COW-detach, but the 2 MB reservation wall and an mprotect re-point hazard remain.

Candidate sandbox recipe (each step grounded above):
1. `shm_open` + `ftruncate(obj, 0x200000)` sized to exactly **one 2 MB reservation** (512 pages); fault in all 512 so
   `obj+216` (reservation radix) is live and the reservation is fully populated.
2. `mmap(..., PROT_READ, MAP_PRIVATE, fd, P_off)` the single anchor page `P_orig` with **GPU_READ** → insert wires the
   entry and establishes gvmsw → `P_orig` frame (Q2). Keep this entry forever (never munmap / mprotect-strip-GPU /
   unwire — Q1).
3. `mprotect(P, +W)` then write once → COW: `vm_fault_copy_entry` unwires `P_orig`, moves the entry to a private copy;
   gvmsw still → `P_orig` (Q3). `P_orig` is now present-but-unwired.
4. `ftruncate(obj, 0)` → frees all 512 shm pages (incl. unwired `P_orig`); the last free takes the reservation
   `popcnt → 0` → `pmap_page_link_into_bucket(reserv, 7)` → the whole 2 MB (incl. `P_orig`'s frame) to the **container-0
   buddy list**.
5. Spray kmem/UMA (ucred setuid churn, `IPV6_RTHDR`, `open`→struct file) → fresh container-0 slabs draw `P_orig`'s frame
   from buddy. GPU DMA read via the surviving gvmsw PTE now reads **kernel data** (ucred → cap-62).

### Mandatory on-console checks (static RE cannot settle these)
- **(a) mprotect re-point [DECISIVE].** `vm_map_protect_range_4d4170` re-establishes gvmsw (tear `gbase_gvmsw_unmap`
  line 613/657 + remap `vm_map_gvmsw_map_range` line 620/670). At `mprotect(+W)` the resident is still `P_orig`
  (pre-COW), so it should remap gvmsw → `P_orig`. **Confirm on-console that after the write-COW the gvmsw PTE still
  targets `P_orig`'s original frame, not the wired copy**, and that no later fault / `gpuvm_recreate_mapping` re-points
  it. If it follows the copy, the UAF target moves and the recipe fails.
- **(b) wire_count really 0.** Confirm `ftruncate(0)` frees `P_orig` without the `"vm_page_free: freeing wired page %p"`
  panic (0x80db3860), i.e. no residual wire/hold.
- **(c) full-reservation drain.** Confirm the object is exactly one 2 MB reservation and that `ftruncate(0)` takes its
  `popcnt → 0` (container-0 `free_count` jump / `pmap_page_link_into_bucket(reserv,7)`), i.e. the kmem reclaim of the
  `P_orig` frame now succeeds — not just the userland-anon reclaim.

If (a)–(c) hold, this is a **real swap-reservation → buddy bridge** reachable from the sandbox, making the UAF
kernel-reachable without a new bug. If (a) fails (gvmsw follows the COW copy), the bridge is blocked and the "needs a
NEW bug" conclusion stands. The static evidence makes (b) and (c) likely; **(a) is the single decisive unknown.**
