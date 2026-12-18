# Can the GPU-DMA primitive be aimed at HV-protected physical memory? — VERDICT: NO

DB: `kernel_named_next_work.i64` (14.22, KIMUNAKI_PS5_kernel_1422.elf) + HV idb
`KIMUNAKI_hypervisor_14.22.elf`. Kernel VAs static; add KASLR slide **0xB62C8F0** for 14.00 running.
Every function below was decompiled (idalib/Hex-Rays) or raw-disassembled where noted.

## VERDICT
**The GPU-DMA (stale-gvmsw-PTE) primitive CANNOT be aimed at HV-protected physical memory**
(kernel `.text`, the AMD NPT/SLAT tables, the HV's own region, or any TMR). The Byepervisor-reborn
angle is **DEAD for the current primitive set.** Two independent, decisive backstops; either alone kills it.

What the primitive CAN reach stays exactly what the project already has: **kernel `.data`/pool DRAM**
(container-0 pool-0 frames, via free→reclaim — proven on HW: kstack reclaim). It does **not** extend to
the HV's code-integrity structures, so it cannot "neuter the HV."

---

## BACKSTOP 1 (kernel gvmsw layer) — DECISIVE, lives in my primary target

A GPU leaf PTE only ever encodes the physical of a frame the caller **owns**; there is no path to an
attacker-chosen SPA, and the one theoretical escape (recursive PT-entry corruption) is architecturally blocked.

- **No raw-phys map op.** `vm_map_gvmsw_map_range` 0x804d1d20 resolves phys **only** from the entry's
  top object (`vm_page_lookup → m->phys_addr`), else the fixed 16 KB GPU dummy page
  `qword_FFFFFFFF82F9C000`. No backing-chain walk, no userland phys input. (Confirmed earlier in
  `dmem-audit-gpuvm.md`; re-verified.)
- **Leaf PTE = owned frame phys.** `gbase_gvmsw_map` 0x80c00cc0 → `gbase_map_2_range_fixed` builds the
  template from prot/flags (`a5&0x30` GPU R/W bits) and writes leaf PTEs `(phys & mask) | flags`, where
  `phys = a3` passed straight down from the owned `m->phys_addr`.
- **Reclaim set is container-0 pool-0 only.** The stale-PTE primitive inherits whatever `m->phys_addr`
  the owned page had; after free it returns to the container-0 **pool-0** free list and is reclaimable by
  general kernel allocs (kstack — proven). `.text`, `.rodata`/kernel_ro, the NPT tables, the HV region and
  TMRs are **boot-reserved/wired and never enter that free list** → a stale GPU PTE can never point at them.
- **Recursive escape (Adreno/CVE-2025-21479 self-map trick) is infeasible.** To redirect a GPU-VA to an
  arbitrary SPA you'd GPU-DMA-write a **gvmsw page-table page**. Those PT pages are **not** general memory:
  - `gpu_vm_map_range_alloc_pt` 0x80bf7420: intermediate PDEs = `pmap_kextract(child_PT) & 0xFFFFFFFFC0 | 5`;
    PT pages pulled from the PTB pool `qword_FFFFFFFF83DEA170` (+0x1B0/0x1F0/0x230 sub-pools).
  - `gbase_gvmsw_ptb_pool_free` 0x80bfc230: freed PT pages go back to the **PTB-pool freelist**, never to vm_phys.
  - `vm_phys_pagetable_alloc_range` 0x80bf2630 (called from `gbase_vm_space_init` 0x80bf2c5b): the PTB pool is
    a **fixed physical carve-out** `[a2,a3)+[a4,a5)` reserved once at init and mapped through a dedicated
    kernel VA window `0xFFFF800000000000 | (dword_83D89294<<39) | (dword_83D89298<<30)`.
  ⇒ GPU PT pages are never reclaimable (not pool-0) and no gvmsw PTE can be aimed at the PTB carve-out
    (same "owned frame only" bound). So we can neither reclaim nor map a PT page → cannot corrupt a PTE →
    cannot redirect the GPU to an arbitrary/HV-protected SPA.

Steelman checked and rejected: large/greedy dmem alloc stays inside the kernel-set dmem carve-out
(`dmem-audit-mapbounds.md`, offset→phys bounds-checked); a53mm/blockpool map paths key phys off kernel-set
region ids; no grooming can push a `.text`/NPT/PTB frame onto pool-0 (they're wired at boot).

## BACKSTOP 2 (HV IOMMU layer) — independent hard backstop

Even if a gvmsw PTE could somehow target a `.text`/NPT/HV SPA, the GPU's system-memory access traverses the
**HV-managed AMD-Vi IOMMU**, which protects those ranges from device write.

- Kernel has the full AMD-Vi driver: `amdiommu_*`, device-context/DTE `amdiommu_get_dev_ctx` 0x807022e0,
  per-process PASID bind `sie_iommu_bind_pasid` 0x80701980 / `init_sie_iommu_bind_proc_pasid` 0x80741090
  (logs `[KERNEL][INSECURE] pid %d pasid %d`).
- HV (`J:/src/svm/iommu.cpp`) builds an **identity map for default devices** (GPU included) over DRAM,
  targets validated against TOM1/TOM2 (`__readmsr 0xC001001A/0xC001001D`) + the HV window `qword_57180`
  (paging core `sub_37A50`; HPT PTE validator `sub_372F0` enforces IOMMU IR/IW, not CPU RW).
- **TMR holing is the device-protection mechanism:** TMR-set **unmaps** the region from the default IOMMU
  (`sub_46C70`), TMR-unset re-maps it (`sub_47270`). Secure regions are removed from GPU reach.
- HV knows `kernel_ro=%p-%p` (BIOSARGS) and the HV region is its own ~52 MB window
  `qword_57180 + [0x200000, 0x3600000]` (NPT remaps range-checked to it — `finding-hv-nptxo-no-cpl-check.md`).
- External corroboration (same architecture): flat_z 6.00–7.61 GPU-DMA wrote kernel `.data` but **not**
  `.text`; ZigZag 14.10 `gpu_dma_research.md` restates "GPU DMA bypasses the CPU hypervisor stage-2 (NPT)
  but **not** the IOMMU; kernel `.text` cannot be written even by GPU DMA." Byepervisor itself (PS5Dev) was
  a **1.xx–2.xx** bug, patched at 3.00 — the *exact* bug does not exist on 14.00.

**Caveat:** the precise 14.22 treatment of kernel_ro in the GPU IOMMU HPT (mapped read-only vs fully holed)
is inferred from the TMR/kernel_ro mechanism + external lore; the HV identity-map blob (~0x4b7c0–0x4b9a1,
iommu.cpp) is not an IDA function and was only partially disassembled. This does **not** change the verdict
because Backstop 1 is independently decisive.

## HV-protection targets (for reference / ByeReborn)
- Kernel `.text`: static [0x80210000, 0x80ef0000); 14.00 running base 0xffffffff8B82C8F0 (slide 0xB62C8F0).
  Physical = boot BIOSARGS kernel_ro range (runtime-only; leakable via our kernel READ, but moot — unwritable).
- HV / NPT region: host-physical `qword_57180 + [0x200000, 0x3600000]` (~52 MB).
- GPU PTB carve-out VA window: `0xFFFF800000000000 | (dword_83D89294<<39) | (dword_83D89298<<30)` (boot values).

## What would revive the angle (NEW primitive required)
1. A bug in the gvmsw map/attr/walker that accepts or mis-derives an **attacker-chosen SPA** for a leaf PTE
   (e.g. OOB in `gpu_vm_map_range_alloc_pt`, or `gbase_vm_set_attr_range` re-pointing phys) — none found on the
   audited surface.
2. A reachable **raw-phys GPU map op** — none exists.
3. An IOMMU-side bug that maps a TMR/kernel_ro/HV SPA writable for the GPU — HV-side, owned by the HV audit.
Absent one of these, the GPU-DMA primitive tops out at kernel `.data`/pool R/W (the existing lane).
