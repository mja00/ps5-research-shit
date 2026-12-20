# The x86 → A53 RAM access model — complete vision document

**Date:** 2026-11-17 (updated with measured dmap and candidate-PA evidence)
**Question:** what EXACTLY blocks the x86 from reading the A53's DRAM on retail 13.60, and can we disable it?
**Status:** model + measured facts + ranked decisive experiments. Nothing here is speculation unless tagged `[H]` (hypothesis).

---

## 1. The user's framing (the axiom we work from)

- The A53's own MMU governs **A53 → RAM** accesses. It cannot govern **x86 → RAM** accesses.
- Therefore the x86→A53-DRAM block lives on the **x86 side** (or in a layer between the x86 cores and DRAM that the x86 firmware configures).
- If the x86 side configures it, **we can undo it** — we have kernel R/W.
- Why wasn't it undone before? Because the **hypervisor** was in the way (kernel modification was not possible). The block may live in the **hypervisor itself**.
- Goal: a 100% picture of this path. No moving forward on other fronts until we have it (unless a proven-certain alternative appears).

## 2. The four layers of the path (x86 cores → A53 DRAM bytes)

```
x86 core
  └─ L1: x86 MMU page tables (the kernel's dmap + kernel_copyout)
       └─ L2: Sony hypervisor / EPT (VMMCALL boundary)          [existence: proven below]
            └─ L3: SoC fabric / Syshub routing (x86 DRAM controller side)
                 └─ L4: physical DRAM — shared with the A53, or separate?
```

### L1 — x86 MMU page tables (proven, partially)

- The kernel has a direct map. The constant `MOV RAX, -0x80000000000`
  (= `0xfffff80000000000`) exists at `0xffffffff80c4450a`, `0xc46fe7`, `0xc4747a`
  (static, verified) — in code clusters that also touch `caddr1`/fixed-map logic.
- The runtime dmap base **has been measured** on the captured boot using
  `pm_pml4_VA − pm_cr3` (`DMAP_FINDINGS_REPORT_EN.md`). It is randomized per
  boot; `0xfffff80000000000` is not the measured base for that run.
- Measured so far:
  - PA `0x1c000000` is mapped and `kernel_copyout()` returned non-zero data on
    the measured run.
  - Low candidate PAs `0x88100000` and `0x88400000` have present identity-map
    entries, but reads returned all `0xFF`.
  - The raw `physmap`/`phys_avail` arrays are allocator/memory-list coverage,
    not the x86 page-table dump: low `0x88100000` can be absent from those lists
    while still having a dmap PTE.
  - Candidate high PA `0x800000000` returned a 64 KiB mixed-content read. This
    confirms the host PA is readable, not that it aliases A53 G6/LMA
    `0x80000000`.
- **What L1 can explain:** whether a host PA has a dmap PTE. A present PTE plus
  a successful read of all `0xFF` does not identify the backing device or prove
  an A53 alias.
- The all-`0xFF` reads do **not** by themselves prove an EPT block; the current
  data does not localize that value to the x86 MMU, hypervisor, fabric, or an
  unpopulated aperture.

### L2 — the Sony hypervisor / EPT (existence: proven by static evidence)

- The 13.60 kernel **talks to a hypervisor via VMMCALLs**: the hv_* cluster —
  `hv_iommu_restore_pt_tmr`, `hv_iommu_unmap_pt_tmr` (selectors 0x1e/0x1f),
  `hv_iommu_nptxo_load_area_map/unmap` (from the 11.60↔13.60↔14.10 comparison).
  VMMCALL = the guest kernel calling a higher-privileged layer. **There IS a
  hypervisor on retail** (Sony's supervisor).
- VMMCALLs establish a higher-privilege interface, but no evidence in the
  current memory-map probes attributes the `0xFF` results specifically to EPT.
  Treat EPT restriction as one hypothesis among possible fabric/aperture or
  backing-region explanations.
- The scene path to the HV exists: **Byepervisor-Reborn** (the 13.60 HV exploit,
  on disk, already adapted by us into `byepervisor_a53dumper.elf`). "Getting HV
  access" = running the HV-level payload — the user said he can ask for this.

### L3 — SoC fabric / Syshub (x86 DRAM controller side)

- The Syshub TLB translates **G6 ↔ physical** for the A53's accesses (its own
  view). Per the user's axiom, this governs A53→host-DRAM, not x86→A53.
- Kernel-side programming paths for it (decoded, 13.60):
  - secure-mail service 2: selector **0x16** = SetTlbs (0x20-byte records),
    **0x17** = DumpTlbs (0x18-byte records), **0x19** = DVM/SDP control.
  - boot template: the WAC binary loader (`FUN_80e430d0(1, 0x3d, …)`) programs
    one entry **id=0x15** from binary fields `{+0x18, +0x20, 0, +0x28}`.
  - IOMMU command buffer at **host PA 0x15e40000** (0x2000) — host RAM the
    kernel manages; PTE command format decoded (`0x1d1 | phys(14-bit granule)`).
- EL3 log anchors: `m_offSyshubIfDramPriv4K = 0x18000 (PA:0x1c000000)` —
  the A53's "private DRAM" has a **host physical address** → L4 says the memory
  is (at least partly) shared host DRAM.

### L4 — physical topology

- Evidence the A53 DRAM is host DRAM: the DramPriv PA anchor (above), the
  x86-style MSI address (`0xfee00000`) in the mm4p params, the IOMMU command
  buffer being ordinary host RAM.
- `0x88100000` / `0x88400000` are absent from the raw allocator lists but have
  present identity dmap entries on the measured boot. The high candidate range
  around `0x800000000` is in the high `physmap` interval; its relation to A53
  G6 is not established by list membership.
- **Most likely topology `[H]`:** the A53's G6 DRAM window maps onto host
  physical ranges via the Syshub TLB; the x86 boot (kernel or HV) removes those
  host ranges from the kernel's visible memory lists. The bytes are physical
  RAM reachable by the CPU **if** a page table entry and the EPT both allow.

## 3. Firmware history (user-provided + docs)

- **Before FW 5.00:** the x86 could read the A53 RAM (worked).
- **FW 5.00 = first patch:** the DVM/SDP import (secure-mail selector 0x19 path
  appears) — the docs call it "The 5.00 DVM/SDP import".
- **FW 11.60 = second patch:** the page-table/IOMMU helpers appear
  (`mp4_map_iommu_full_discont`, `mp4_system_page_table_ktr_on/off`).
- **13.60 adds:** the whole WAC system (`mp4_map_system_page_table_wac`,
  `mp4_wac_index/info`, `a53mm_mem_mapped_init`, the `MM_CODE_WAC` cross
  mapping at VA 0x04C80000) and `mm4p_flags` 0→1 ("QAF").
- We hold the kernels around both patches on disk (`oldkernel/`: 4.50, 4.51,
  5.00, 10.60, 11.00–11.60, 14.10) → **the diffs are executable work**, not
  guesswork. They would show exactly which mechanism each patch introduced.

## 4. What each observed failure is explained by (current state)

| Observation | Explained by | Confidence |
|---|---|---|
| SDBGP refuses DRAM addresses (silence) | A53-side/fabric routing for the debug port (L3) — the routing table at SRAM 0x6f200 routes registers only | high |
| Low `0x88100000` / `0x88400000` absent from raw allocator lists but present in dmap | memory-list coverage differs from x86 page-table coverage; their dmap reads returned all `0xFF` | measured; backing source unresolved |
| privdram PA `0x1c000000` mapped and readable | measured dmap read returned non-zero data | high for this boot |
| Candidate high PA `0x800000000` returns mixed bytes | host PA readable; relation to A53 LMA/G6 remains unproven | measured read; alias hypothesis |
| Whether all-`0xFF` reads are caused by EPT | current observations do not localize the cause | open |
| `/dev/a53mm` EBUSY with idle state + empty context list + devkit ON | an open-handler check not yet decoded | open |
| Indirect-call mailbox kick gated by devkit selector | static + runtime byte-match of the gate call | high (static), untested end-to-end |
| SDBGP SRAM write: not confirmed (rc=-1 clean this run) | the mirrored write encoding may be wrong, or writes are gated A53-side | open |

## 5. The decisive experiments, ranked (they produce the 100% picture)

1. **Completed for the recorded boot:** measure the runtime dmap base and walk
   selected candidate PAs; retain the exact boot-specific values in
   `DMAP_FINDINGS_REPORT_EN.md`.
2. **Next offline:** reconcile the high candidate reads with the capture manifest,
   A53 log, Syshub entry format, and firmware data-flow. Do not equate a present
   x86 PTE or non-FF read with an A53 mapping.
3. Keep the cause of the all-`0xFF` reads open until evidence distinguishes the
   x86 mapping, hypervisor, fabric/aperture, and backing-memory possibilities.
4. **Kernel diffs 4.50↔5.00 and 11.40↔11.60** — what each patch introduced in
   the memory-list/dmap construction and the mp4/A53MM path. This turns "the
   firmware patched it" into a named function and offset to revert.
5. **`/dev/a53mm` open handler decode** — the EBUSY condition (mapper path
   still blocked behind it).

## 6. Current position (one paragraph)

The runtime dmap base and selected PTE walks have been measured on one boot.
The low candidate G6-valued PAs were mapped but returned all `0xFF`; a high
candidate PA `0x800000000` returned mixed data. These reads do not yet establish
the G6→host-PA relation or identify the layer responsible for the observed
content. The next step is offline reconciliation of capture provenance and the
Syshub mapping fields, not assuming that PTE presence proves an A53 alias.

## 7. Rule going forward (agreed with the user)

No further front opens until the x86→A53 RAM path is fully understood
(this document's §5 list). Devkit-mode and mapper probes are paused except as
they serve §5. The doc is updated after every decisive run.
