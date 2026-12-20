# DMAP findings report — hardware run 2026-11-16 (a53_dmaptry.elf v2)

**Console:** retail 13.60, image delta `0x5e420000`, payload pid 98.
**Payload:** `a53_dmaptry.elf` (base measurement + PML4 dump + 4-level walks + ungated reads).
**Companion doc:** `X86_A53_RAM_ACCESS_MODEL_EN.md` (this report updates §4/§5 of the model).

---

## 1. The direct-map base is randomized per boot — measured

```
pm_pml4 = 0xffffc8e522fad000      (our process page-table root VA)
pm_cr3  = 0x0000000022fad000      (its physical address)
dmap base = pm_pml4 − pm_cr3 = 0xffffc8e500000000
static constant 0xfffff80000000000 → MATCH: NO
```

- The kernel places its direct map in a **per-boot randomized VA window**
  (`0xffffc8e5_00000000` this boot; the kernel heap pointers share the
  `0xffffc8e9…` high bits).
- **This single fact explains every previous dmap failure** — including the
  witness reads at plain host RAM. The static `0xfffff80000000000` constant
  found in the image serves a different purpose (fixed-map/check code), not
  the runtime dmap.
- The runtime formula `pm_pml4 − pm_cr3` (from our own vmspace via allproc)
  is now the canonical way to obtain the base. All offsets used are
  runtime-verified (`allproc` +0x3599E80 image-relative, p_pid +0xBC,
  p_vmspace +0x200, vm_pml4 +0x308, vm_cr3 +0x310).

## 2. The kernel PML4 — 4 entries only (dumped and saved)

```
PML4[  0] = 0x00f00000234a4067   user space low mappings
PML4[309] = 0x8000000022fad063   page-table self-map region (VA 0x9a8…)
PML4[401] = 0x80f0000022470023   THE DIRECT MAP (VA 0xc88… = 0xffffc8e5…)
PML4[511] = 0x00f0000022485023   kernel image high region (0xffffffff…)
```

Saved to `/data/a53-pml4.txt` (4096 B, raw entries).

## 3. Page-table walks — what the x86 page tables actually map

All candidate VAs were walked 4 levels through the working base.

| Target PA | PML4E | PDPE | PDE | Result |
|---|---|---|---|---|
| 0x04000000 (witness 64M) | 401 P | 404 P | `0x040001e3` 2 MB | **mapped**, identity |
| 0x1c000000 (privdram) | 401 P | 404 P | `0x1c0001e3` 2 MB | **mapped**, identity |
| 0x15e40000 (IOMMU cmd buf) | 401 P | 404 P | `0x15e001e3` 2 MB | **mapped**, identity |
| 0x60000000 (controller dev) | 401 P | 405 P | `0x0` | **NOT present** |
| 0x64000000 (controller VA) | 401 P | 405 P | `0x0` | **NOT present** |
| 0x88100000 (a53.elf G6) | 401 P | 406 P | `0x880001e3` 2 MB | **mapped**, identity |
| 0x88400000 (controllers G6) | 401 P | 406 P | `0x884001e3` 2 MB | **mapped**, identity |

- All mapped entries are **2 MB identity pages** (`P|RW|US|A|D|PS`) — the dmap
  covers these ranges 1:1.
- **Correction to the previous model:** the A53 PA ranges are NOT excluded
  from the kernel's page tables. The earlier "absent from raw physmap"
  finding applies to the **memory allocator lists** (physmap/phys_avail),
  not to the dmap mappings. The dmap covers `0x88000000+`.
- Print bug note: the walk's `phys=0x…` line used a 1 GB mask for 2 MB pages —
  cosmetic only; the entries above are correct (e.g. `0x880001e3` → phys
  `0x88000000`).

## 4. The reads — three distinct behaviors

| PA | Read | Content |
|---|---|---|
| 0x0 / 0x1000 / 0x04000000 | **READ OK** | zeros / random / random — ordinary host RAM |
| 0x1c000000 (privdram) | **READ OK** | `3c bc 85 ca 36 34 2f 1e 79 6b 7f e3 c4 53 c8 4f` — **real data** |
| 0x15e40000 (IOMMU cmd buf) | **READ OK** | `40 00 06 00 00 00 00 00 fb 00 …` — **live ring state** |
| 0x60000000 / 0x64000000 | read FAILED | matches NOT-PRESENT PDEs |
| 0x88100000 / 0x88400000 / 0x88420000 | **READ OK** | `ff ff ff …` — **all 0xFF, three probes** |

## 5. Interpretation

1. **The G6 window reads 0xFF through the x86 dmap.** The EL3 boot log says
   a53.elf is loaded at G6 `0x88100000` — but the x86 physical address
   `0x88000000` returns an unpopulated pattern. Therefore the **G6→PA
   translation happens inside the A53's fabric (Syshub), not on the x86
   side**. The x86 identity mapping at PA `0x88000000` points at a window
   that is simply not populated with the A53's DRAM (or is a different
   aperture entirely).
2. **The private DRAM at PA `0x1c000000` contains real, non-zero data** —
   and the EL3 log anchors it (`m_offSyshubIfDramPriv4K = 0x18000
   (PA:0x1c000000)`, 4 MB). The a53.elf image is 1.5 MB. **The most likely
   physical home of the A53 firmware is inside this carve-out** — possibly
   the G6 window aliases INTO it via the Syshub TLB.
3. The IOMMU command buffer reads live ring state (`0x00060040…`, `fb…`) —
   the host-side ring the A53's IOMMU consumes. This is directly usable for
   the mapper work later.
4. `0x60000000`/`0x64000000` (the controller *VA space* values from the EL3
   log) are not physical addresses for the x86 — they are the A53-side
   virtual addresses (as expected from the EL3 `MAP:` lines).

## 6. Updated answers to the model's open questions

| Model question | Answer (measured) |
|---|---|
| Is the dmap base fixed? | No — randomized per boot; measured via `pm_pml4 − pm_cr3` |
| Does the kernel exclude the A53 PA ranges from its page tables? | **No** — they are mapped 2 MB identity |
| Is the block at L1 (x86 page tables)? | **No** — reads succeed at the mapped PAs |
| Where are the A53 firmware bytes? | **Most likely PA `0x1c000000+` (privdram)** — decisive dump pending |
| What is at PA `0x88000000` for the x86? | A mapped but unpopulated window (0xFF) — the G6 aliasing is Syshub-side |
| Is the HV/EPT (L2) blocking anything? | **No evidence of EPT blocking** — mapped+readable = the reads return data |

## 7. Next step (payload built: `a53_dramdump.elf`)

1. Dump PA `0x1c000000..0x1c800000` (8 MB) with a live ELF-magic scan →
   `/data/a53-privdram-dump.bin`.
2. Probe the G6 window (64 K steps) — is any of it non-0xFF?
3. Probe beyond the carve-out (1 MB steps) — how far the live data extends.

If the ELF magic appears in the privdram dump → the x86 reads the A53
firmware directly. The DRAM unlock, by the user's chosen path, is done.
