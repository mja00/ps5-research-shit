# GPU_W vs kstack-reclaim conflict (2026-12-13) — RESOLVED (temporal escape, validated)

## RESOLUTION (validated on hardware)
Not a pool reroute — ANY GPU bit WIRES the page at insert; the page frees only after a COW-clone
unwire (finding-gpuw-taint-mechanism.md). ESCAPE: keep victim GPU_R + CPU-writable, free+reclaim while
GPU_R, THEN add GPU_W via a SEPARATE later mprotect (CPU-write already established => no new COW =>
routes to gbase_gvmsw_set_attr = attr-only, no re-wire, stale phys preserved => stale PTE becomes
writable onto the reclaimed kstack). Probe toggles: WRITEPATH=true VGPUW=false DUALMAP=false
LATEGPUW=true RECLAIM=128.

VALIDATED: in reclaim runs (kptrs=24, KSTACK_RECLAIM_OK) the GPU-DMA-write lands at the EXACT chosen
kstack offset. Slot-level proof: with WOFF=0x418 the 0x418 slot vanishes from the pointer map and
0x4b8 stays (=0x8c45f414); with WOFF=0x4b8 the 0x4b8 slot vanishes and 0x418 is restored — every other
kernel pointer (td 0x8f18c310, saved RAs, 0x4d0/0x4e8) intact, thread parked alive. So we have precise
8-byte-granular WRITE into a live kernel kstack + simultaneous READ. reclaim+write coincide ~50%/run
(write 5/5, reclaim ~2-3/5). WOFF now 0x4b8 = the cpu_switch-return saved-RIP (fires first on wake).

CAVEAT for counting: WRITE_OK with kptrs=0 is a write to a FREED (non-kstack) page — NOT a kernel
write. Only kptrs>0 AND WRITE_OK counts.

---
## (historical) the conflict as first observed
# GPU_W vs kstack-reclaim conflict (2026-12-13) — the Phase-4 write obstacle

## Hard data (console, dce_cap62.js, RECLAIM=128, 4 freed pages)
| victim GPU prot | write path | reclaim (kptrs) | write |
|---|---|---|---|
| GPU_R only (VGPUW=false) | off | **4/5, kptrs=24** (reliable) | n/a |
| GPU_R\|GPU_W (VGPUW=true) | off | **0/4** | n/a |
| GPU_R only | on (DMA_DATA dst=P) | 0/4 | **MISS + crashes** |
| GPU_R\|GPU_W | on | 0/4 (freed-not-reclaimed) | **LANDED (on my own freed page)** |

## The conflict
- **Reclaim** (kstack lands on the freed page) works ONLY when the victim is **GPU_R-only**: the freed
  page lands pool-0 (vm_page_grab), which is where vm_thread_new draws kstacks. kptrs=24, stable.
- **GPU-DMA write** (DMA_DATA) **enforces GPU_W on the dst** (GPU-MMU level): writing a GPU_R-only page
  MISSES and crashes the WebProcess/GPU. So the write needs the victim mapped **GPU_W**.
- **GPU_W on the victim breaks reclaim** (0/4): the GPU_W bit taints the freed page's allocation
  (wired, or routed to a pool kstacks don't draw from), so no kstack lands on it.

=> Every `DMA_WRITE_LANDED` so far was on a **freed-but-not-reclaimed** page (our own dead page),
   NEVER a live reclaimed kstack. **Phase 4 (GPU-write a reclaimed kstack) is blocked by this.**
   The GPU UAF is, as mapped today, a kernel READ primitive (Phase 3, done) + a self-page write.

Also independent: the extra GPU mmaps (WBUF/CMDW) + the write submit perturb reclaim too (0/2), but
that is secondary — the fundamental blocker is GPU_W taint.

## Resolution candidates (to investigate)
1. **GPU_W taint mechanism** (RE the gc/gvmsw mmap + vm path in the 14.22 DB): is a GPU_W page WIRED
   (never freed -> write primitive can only hit our own page -> dead end for kernel write) or routed to
   a different POOL (-> find a kernel object that reclaims that pool, write THAT instead of a kstack)?
2. **Dual-mapping escape**: map the SAME shm page twice — victim1 GPU_R (allocates pool-0, stays
   reclaim-compatible) + victim2 GPU_W (adds a writable GPU PTE). If the taint is only at INITIAL
   allocation (not when adding a 2nd mapping), the page stays pool-0 (kstack reclaims via victim1's
   stale PTE for READ) while victim2's stale PTE gives the WRITE. Test empirically.
3. The GPU-MMU enforces W at the page-table level, so no PM4 packet (WRITE_DATA/COPY_DATA) bypasses it
   — do NOT chase a packet-level bypass.

## Dual-map escape TESTED (2026-12-13) — FAILED
Mapped the same shm page twice: victim1 P (GPU_R, reclaim) + victim2 VICTIM2 (GPU_R|GPU_W, write),
victim2 established AFTER P (page already pool-0). Result: write MISS (val=0) AND the GPU-read via P
came back ZEROED (RECLAIMED_ZERO 4/4, not PAT, not kstack kptrs). So victim2's GPU_W **re-taints the
shared page** — the taint is per-PAGE (any GPU_W mapping), not per-initial-allocation. Dual-map on the
SAME shm page cannot work. (Reclaim flipped from kstacks-with-data to zeroing allocations, and the
write still missed — likely victim2's COW diverged its own GPU PTE.) Awaiting GpuwTaint RE to confirm
wire-vs-pool and whether ANY writable-reclaim path exists.

## Stable baseline (keep)
WRITEPATH=false, VGPUW=false, RECLAIM=128 => 4/5 reclaim, kptrs=24. This is the Phase-3 kernel-read
config and the floor to build Phase-4 on.
