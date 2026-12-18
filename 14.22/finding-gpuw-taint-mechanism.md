# Why GPU_W (0x20) breaks kstack-reclaim of a freed GPU-mapped page — WIRE vs POOL, and the dual-map verdict

DB: KIMUNAKI_PS5 14.22 kernel, named DB `kernel_named_next_work.i64`, scratch `/tmp/knw_taint.i64` (idalib + Hex-Rays).
Every function below was decompiled and read; DB names are often wrong and were verified by body. Parent findings:
`finding-gpu-stale-pte.md`, `finding-gpuw-reclaim-conflict.md`, `finding-swap-to-buddy-flush.md`,
`finding-swap-pool-kernel-objects.md`, `finding-gpu-exec-CONFIRMED.md`.

VAs are static (add KASLR slide 0xB62C8F0 for running addrs).

---

## TL;DR VERDICT

1. **It is NOT a pool reroute.** The GPU prot bits never select a vm_page free pool. R and W pages come from the
   *same* shm object via the *same* fault-wire (`vm_page_grab(O, pindex, allocflags)`); the GPU-side map/set_attr
   functions (`gbase_gvmsw_map`, `gbase_vm_set_attr_range`) only program GPU page-table bits and take **no vm_page
   reference, no wire, no pool choice**. So there is **no "other pool with juicy kernel objects" to spray** — the
   page, when it is actually freed, returns to the exact same container-0 **pool-0** free list that kstacks
   (`vm_thread_new`) draw from.

2. **The break is a WIRE / free-ordering effect, and the GPU_W bit per se is not even the real cause.** The
   GPU-prot wire at entry insert fires for **any** GPU bit (`prot & 0x3F0`), so 0x10 (R) and 0x20 (W) wire the page
   *identically*. The page only returns to the free list after that wire is **dropped**, and the only thing that
   drops it in the exploit is a **COW clone unwire** (`vm_fault_copy_entry`) or a munmap unwire. The probe's
   `VGPUW=true` config maps the victim **GPU_W + CPU-writable from the start**; a CPU-writable / non-NEEDS_COPY
   mapping **suppresses the COW-clone unwire**, so the GPU-wire is never dropped → `shm_dotruncate` /
   `vm_object_page_remove` **skip the still-wired page** → it is **never freed** → nothing can reclaim it. The GPU
   "write" then lands on our own still-wired *live* page. That is the measured `0/4 reclaim` and "LANDED on my own
   freed page" — the page was never actually freed.

3. **Dual-map (two concurrent live mappings) does NOT escape.** A second live GPU_W entry on the same shm object
   fault-wires the *same* O pages at its own insert and, being writable/non-NEEDS_COPY, never drops that wire → O's
   pages stay wired → never freed → no reclaim. The 2nd mapping re-pins the pages.

4. **The escape that DOES work is TEMPORAL, single-entry, and is already the lab flow:** establish **GPU_R only**
   (NEEDS_COPY) → COW-clone unwire + `ftruncate` free the page *while the GPU PTE is still R-only and stale* → THEN
   add GPU_W with a **separate** `mprotect`, which routes to `gbase_gvmsw_set_attr` (attr-only) and flips the
   existing stale PTE to writable **without re-wiring and without re-resolving phys**. Pool unchanged, page stays
   freed and pool-0-reclaimable, PTE becomes GPU-writable. **The taint is applied only at the instant the page is
   unwired/freed; adding GPU_W afterwards to an already-GPU-R entry does not re-pin or re-pool.**

**Phase-4 recommendation:** do NOT hunt a different pool and do NOT try two live mappings. Keep the proven pool-0
reclaim config (victim GPU_R-only, `VGPUW=false`), free the page, then flip GPU_W in with a late mprotect
(`mmap R|GPU_R` → … COW+free … → `mprotect …|GPU_R|GPU_W`). Reclaim objects stay the Phase-3 ones (kstacks, etc.).

---

## 1. The GPU-side map/set_attr allocate nothing and wire nothing (⇒ not a pool reroute)

`gbase_gvmsw_map` 0x80c00cc0 (via `vm_map_gvmsw_map_range` 0x804d1d20) takes `a5 = prot & 0x30` and calls
`gbase_set_attr_one_2_2m64k` — it writes GPU page-table attribute/phys bits only. No `vm_page_grab`, no
`vm_page_wire`. R vs W is just a bit in the GPU PTE.

`gbase_vm_set_attr_range` 0x80bf8810 (the "make the stale PTE writable" function, off_…81CD67A8[4]) likewise only
rewrites the GPU PTE bits via `gbase_set_attr_one_2_2m64k` on the **existing** entry (panics "valid bit is
specified" if asked to add a mapping) — **no vm_page ref, no wire, no realloc**:
```c
gbase_set_attr_one_2_2m64k((char*)qword_FFFFFFFF83DEA570 + (vmid<<8), a2 /*attr*/, a3 /*len*/, a4, a5, v14);
```

`vm_map_gvmsw_map_range` 0x804d1d20 (parent finding §0) resolves phys **only from the entry's top object**
(`vm_map_entry_radix_lookup` → `m->phys_addr`); for a shm object it never consults a dmem/GART object
(`dmem_object_lookup_by_offset` is the `active_id==10` dmem branch only). It reads an already-allocated page's phys
to program the GPU PTE. **It does not allocate the page and cannot change the page's pool.**

Therefore the page's pool is fixed by whoever first faults it into the shm object `O`, and that path
(`vm_page_grab(O, pindex, allocflags)`) is **identical for GPU_R and GPU_W** — same object, same container
(`proc+1472`), same pool. The kstack reclaimer uses the same primitive: `vm_thread_new` 0x80743450 →
`vm_page_grab` 0x80db7990 (confirmed caller). Same pool ⇒ when the page is genuinely freed it IS reclaim-eligible,
whether it carried R or W.

## 2. The wire is set by ANY GPU bit, not by W — so W does not add a distinct wire

`vm_map_insert_entry_locked` 0x804cf9c0 (mmap/shm path), the wire + GPU-map block:
```c
if ( !v120 && (v24 & 0x3F0) != 0 ) {               // ANY GPU prot bit (R=0x10, W=0x20, X=0x40, …) → wire
    v103 = vm_map_wire_entry_locked(v99, &v138);    // wired_count++, fault-wire the pages
    *(_DWORD *)(v138 + 320) |= 0x20u;               // entry eflag "GPU-wired" (entry+320 & 0x20)
}
if ( (v24 & 0x30) != 0 && !v120 ) {                // R or W → program GPU PTEs
    v106 = vm_map_gvmsw_map_range(v99, v117, v100, v101, a3, v24 & 0x30, …);
    *(_BYTE *)(v94 + 320) &= ~0x10u;                // clear "GPU map not established"
}
```
`0x3F0` covers all 6 GPU prot bits, so **GPU_R-only and GPU_R|GPU_W wire the page the same way**. The gvmsw path
(`v24 & 0x30`) programs the PTE for both. There is **no W-specific wire and no W-specific pool**. Confirmed in
`vm_map_wire_entry_locked` 0x804d0eb0 and the gvmsw path: neither branches on 0x20 vs 0x10 for allocation/wiring.

`vm_page_free_toq` 0x80db3860 (the free/pool-return): panics on a **wired** page ("freeing wired page %p"), only
logs on a CPU-mapped one, has **no GPU check**. A wired page is never returned to the free list.
`vm_object_page_remove` 0x8066c250 / `shm_dotruncate` free only pages with `wire==0` and **skip wired ones**
(parent §0). So: the page reaches pool-0 **iff its wire is dropped first**.

## 3. What actually drops the wire (and why the W-from-start config never does)

The page is freed/reclaimed only when something unwires it:

- **Lab / `VGPUW=false` config: COW clone unwire.** On a USER_WIRED, GPU-mapped, NEEDS_COPY entry, adding CPU write
  runs `vm_map_copy_entry_clone` 0x80915650 (panic string "vm_fault_copy_entry"): it allocates a new object B,
  copies O→B, and `vm_page_unwire(oldpage)` / `vm_page_wire(copy)`. O's page loses its only wire → `ftruncate(0)`
  frees it → pool-0 → kstack reclaims. GPU bits were NOT changed in that mprotect, so the GPU PTE still points at
  O's now-freed page (stale). This is exactly the proven Phase-3 read config.

- **`VGPUW=true` config: no unwire.** Mapping GPU_W bundles CPU `PROT_WRITE` / an established writable mapping. A
  writable (non-NEEDS_COPY) entry never triggers `vm_map_copy_entry_clone`, so the insert GPU-wire is **never
  dropped**. `shm_dotruncate`/`vm_object_page_remove` skip the still-wired page → **never freed** → no kstack and no
  other object can reclaim it. The GPU store lands on our own live, wired page. ⇒ measured `0/4`, "LANDED on my own
  freed page" (really: own live page).

So the `GPU_W` the probe toggles is a proxy for "CPU-writable / non-NEEDS_COPY mapping", which is what suppresses the
unwire. The 0x20 bit itself does not re-pool or add a wire.

## 4. The temporal escape, proven in `vm_map_protect_range` 0x804d4170 (answers Q3)

The mprotect path proves that **adding GPU_W to an entry that is already GPU-R-mapped does not re-pin or re-resolve**:

**(a) No re-wire.** The GPU-prot wire in protect fires only for an entry **not already GPU-wired** (0x804d4170, line
~380):
```c
if ( (a4 & 0x3F0) != 0 ) { … while(…) {
    if ( (v36 & 0x100000) == 0
      && (*((_DWORD*)v34 + 80) & 0x20 | v36 & 0x20000) == 0   // entry+320 & 0x20 == 0  ⇒ NOT already GPU-wired
      && … )
        vm_map_wire_entry_locked(a1, &v179);                  // only then wire
```
A GPU_R-established entry already has eflag `entry+320 & 0x20` set (from insert §2), and the COW clone touches only
`entry+96`/`entry+80` — it does **not** clear `entry+320`. So on the GPU_W-add mprotect, the condition is false →
**no new wire, no new fault, no new page**.

**(b) Attr-only GPU update (stale phys preserved).** GPU-prot-change routing (0x804d4170, LABEL_221 ≈ line 593):
```c
if ( ((new ^ cur) & 0x30) == 0 || (v33[98] & 2) ) goto LABEL_177;    // GPU bits unchanged → CPU-only
LOBYTE(v109) = ((new & 0x30)==0) | (v109 ^ 1);
if ( v109 == 0 )  { gbase_gvmsw_unmap(); vm_map_gvmsw_map_range(); }  // FULL REMAP (re-resolves phys from entry obj)
else if ( (cur & 0x30)==0 || (new & 0x30)!=0 ) {
    … v123 = cur & 0x30;
    off_FFFFFFFF81CD67A8[4](…, new & 0x30, …, v123);                 // = gbase_gvmsw_set_attr  (ATTR ONLY)
}
```
Decode for **add-W, separate mprotect** (cur prot 0x13, new 0x33): `(new ^ cur) & 0x30 = 0x20 ≠ 0` (enter);
the CPU-write add already happened in the earlier mprotect, so **no COW clone fires here** → `v109 = 0` at line 480
… then line 607 `LOBYTE(v109) = (0x30==0? …) | (0 ^ 1) = 1` → **`v109 != 0` ⇒ the full-remap block is skipped** →
`cur & 0x30 = 0x10 ≠ 0` ⇒ **`gbase_gvmsw_set_attr` (off[4], attr-only)**. The existing stale PTE is flipped to
writable; phys is **not** re-resolved from the (now swapped) object B.

**(c) Why W-from-start / clone-in-same-call fails the remap test.** If the COW clone fires in the *same* mprotect as
the GPU_W add (as happens when write + GPU_W are established together), line 472 sets `LOBYTE(v109)=1`, then line 607
`((new&0x30)==0)|（1^1=0) = 0` → **`v109 == 0` ⇒ full `gbase_gvmsw_unmap` + `vm_map_gvmsw_map_range`** → phys
re-resolved from the live copy B → **stale PTE destroyed, no UAF**. This is the second reason the bundled
"W-from-start" path can't produce a stale, writable, reclaimable page.

⇒ **Q3 answer:** the taint is applied at the moment of unwire/free, gated by whether a COW clone fires in the
GPU_W-adding mprotect. Adding GPU_W as a *separate, later* mprotect to an already-GPU-R entry whose page is already
freed does **not** re-taint/re-pin/re-pool it — it only rewrites the stale GPU PTE's attribute bits.

## 5. Dual-mapping (two live entries) verdict — DOES NOT WORK

victim1 GPU_R + victim2 GPU_W on the same shm fd/pages: victim2's insert runs the same `(prot & 0x3F0)` wire on O's
pages (0x804cf9c0 §2). victim2 is writable/non-NEEDS_COPY, so it never COW-clones and never drops its wire.
victim1's COW clone unwires only victim1's reference; O's pages still carry victim2's wire ⇒ `wire>0` ⇒
`vm_object_page_remove`/`shm_dotruncate` skip them ⇒ never freed ⇒ no reclaim. The dual mapping re-pins the pages.

(The only way a two-mapping scheme could work is if victim2 were *also* driven through the temporal flow — i.e. it
is really the single-entry temporal escape in disguise.)

## 6. Candidate reclaim objects

Because the correct escape KEEPS the page in container-0 **pool-0**, the reclaim objects are the **same proven
Phase-3 set**, no new pool to find:
- **Kernel thread kstacks** — `vm_thread_new` 0x80743450 → `vm_page_grab(container-0 obj, pindex, pool 0)`
  0x80db7990. Carries saved kernel return addresses (→ .text base / KASLR), saved RBP/stack VAs, trapframe, PCB,
  and `thread`/`proc`/`ucred` pointers (parent `finding-swap-pool-kernel-objects.md`). This is the already-working
  4/5 reclaim at `kptrs=24`.
- Any other WebProcess-reachable **pool-0 / container-0 `vm_page_grab` consumer** from
  `finding-swap-pool-kernel-objects.md`. The point of the temporal set_attr escape is precisely to NOT leave pool-0,
  so the existing reclaim-object analysis carries over unchanged.

## 7. On-console test (hand to Main; static-RE side is closed)

Keep `VGPUW=false, RECLAIM=128` (4/5 reclaim, kptrs=24). Flow per victim page:
1. `mmap(…, PROT_READ|PROT_GPU_READ, …, fd, …)` (R-only, NEEDS_COPY). `mlock` if USER_WIRED needed.
2. `mprotect(…, PROT_READ|PROT_WRITE|PROT_GPU_READ)` — COW clone unwires O's page (GPU bits unchanged → PTE stays R, stale after free).
3. `ftruncate(fd,0)` / close — frees O's page to pool-0.
4. (reclaim window: kstack spray lands on the freed page — already the proven read config.)
5. **`mprotect(…, …|PROT_GPU_READ|PROT_GPU_WRITE)`** as a SEPARATE call — routes to `gbase_gvmsw_set_attr`
   (attr-only), makes the existing stale PTE GPU-writable **without re-pinning or re-resolving**.
6. GPU DMA_DATA write to the reclaimed kstack (now both stale-mapped and GPU-writable, still pool-0).

If step 5 ever destroys the stale PTE on console, the add-W landed on the full-remap branch (§4c: a COW clone fired
in step 5) — ensure CPU write was already present before step 5 so no clone fires.
