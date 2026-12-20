# A53 / x86 Dual-Side Memory Map — Golden Reference

**Created:** 2026-11-16 · **Updated:** 2026-11-17 (memory-map evidence audit, mmu0 read results, IOC subsystem notes)  
**Scope:** Offline reference for the memory addresses visible in the supplied x86-side dump and the A53 EL3/EL0 boot log. This document distinguishes address spaces and labels evidence strength; it does not assume that equal numeric addresses in different spaces denote the same storage.

## 1. Executive summary

There are at least four address domains in this evidence set:

1. **x86 host physical address (host PA):** addresses in `physmap` and the allocation manifest used by the x86 kernel capture code.
2. **x86 kernel virtual address (kernel VA / dmap):** the host kernel's mapping of host physical memory. The runtime base and selected page-table walks were measured on the captured 13.60 boot; the base changes across boots.
3. **A53 G6 address:** the address labels used by the A53 loader / Syshub layout for firmware and controller regions.
4. **A53 CPU virtual address (A53 VA):** the stage-1 VA used by A53 code. The EL3 log explicitly reports selected VA-to-G6 mappings.

The mapper/IOMMU adds another address domain: **IOMA** (the address supplied to the mapper). The log reports the mapper page-table IOMA base, but the evidence assembled here does not establish a general IOMA-to-host-PA translation for every allocation.

**What is established:** the x86-side memory map is available here: raw `physmap`/`physavail`, named allocation PA ranges, the measured runtime dmap base, and selected dmap walks. We also have selected A53 VA → G6 mappings for controller segments.

**What is not established:** a complete chain `x86 host PA → mapper IOMA → A53 VA`, a confirmed general `G6 → host PA` conversion, or the active A53 CPU translation-table root. A read-only hardware run returned nonuniform data at one candidate high host PA (`0x800000000`), but that proves only that the host PA is readable; it does not prove that the bytes alias the A53 LMA at `0x80000000`.

## 2. Address-space model

```text
x86 kernel VA (dmap) ──measured x86 page tables──> x86 host PA ──host/fabric routing──> DRAM bytes
                                                               ▲
                                                               │ mapping not fully recovered
A53 CPU VA ──A53 stage-1 MMU──> A53 G6 address ──Syshub/IOMMU───┘
                                      ▲
                                      │ distinct mapper input domain
                                  mapper IOMA
```

The arrows are separate translations. Do not infer one from another solely because two printed values happen to match. In particular, a G6 address is not automatically an x86 PA, and a mapper page-table pool is not automatically the A53 CPU's active stage-1 tables.

## 3. x86-side physical map

The supplied `a53-physmap.txt` and `a53-physavail.txt` are binary arrays of little-endian 64-bit `(base, end)` pairs. The intervals below are half-open: `[base, end)`.

### 3.1 `physmap` — ranges represented in the x86 physical map

| Host PA interval | Size | Notes |
|---|---:|---|
| `[0x00040000, 0x0006c000)` | 0x2c000 | low memory |
| `[0x00100000, 0x60800000)` | 0x60700000 | includes the captured page-table pools and MMPrivate |
| `[0x60c00000, 0x64000000)` | 0x03400000 | |
| `[0x64829000, 0x7a200000)` | 0x159d7000 | |
| `[0x7f800000, 0x7f9d0000)` | 0x1d0000 | includes the rings allocation |
| `[0x474600000, 0x47f300000)` | 0x0ad00000 | includes MMDriverParam |
| `[0x880000000, 0x894380000)` | 0x14380000 | high physical range |
| `[0x895040000, 0x8e0000000)` | 0x4afc0000 | high physical range |
| `[0x8e2000000, 0x8e3200000)` | 0x01200000 | high physical range |
| `[0x8f4000000, 0x900000000)` | 0x0c000000 | high physical range |

This records the raw host physical map. `physmap` is not the same thing as `physavail`, nor is either one by itself a guarantee that bytes read at an address will contain the expected A53 data.

### 3.1.1 Measured x86 dmap for the recorded boot

The hardware report `DMAP_FINDINGS_REPORT_EN.md` measured the randomized dmap base for this boot:

```text
dmap_base = 0xffffc8e500000000
x86 dmap VA = dmap_base + host PA
```

The base is per-boot; do not reuse it after reboot. The recorded page-table walks found 2 MiB identity mappings for the following PAs:

| Host PA | dmap VA in this boot | x86 page-table walk | Read result |
|---:|---:|---|---|
| `0x04000000` | `0xffffc8e504000000` | present, 2 MiB identity page | read succeeded |
| `0x15e40000` | `0xffffc8e515e40000` | present, 2 MiB identity page | read succeeded; live IOMMU command-buffer bytes |
| `0x1c000000` | `0xffffc8e51c000000` | present, 2 MiB identity page | read succeeded; non-zero private-DRAM bytes |
| `0x88100000` | `0xffffc8e588100000` | present, 2 MiB identity page | read succeeded, but returned `0xff` bytes |
| `0x88400000` | `0xffffc8e588400000` | present, 2 MiB identity page | read succeeded, but returned `0xff` bytes |
| `0x88420000` | `0xffffc8e588420000` | covered by the mapped 2 MiB page | read succeeded, but returned `0xff` bytes |
| `0x60000000`, `0x64000000` | `0xffffc8e560000000`, `0xffffc8e564000000` | not-present PDEs | read failed |

This establishes the x86 CPU-side dmap for these probes. It also separates **translation success** from **useful data**: the low G6 aperture reads as `0xff`, so a present x86 PTE does not mean that aperture contains the A53 firmware bytes.

### 3.2 `physavail` — ranges marked available by the capture

| Host PA interval | Size |
|---|---:|
| `[0x00040000, 0x0006c000)` | 0x2c000 |
| `[0x00100000, 0x34c00000)` | 0x34b00000 |
| `[0x60c00000, 0x64000000)` | 0x03400000 |
| `[0x6482c000, 0x7a200000)` | 0x159d4000 |
| `[0x7f800000, 0x7f9d0000)` | 0x1d0000 |
| `[0x47f200000, 0x47f2e8000)` | 0x0e8000 |

`physavail` and `physmap` answer different questions: a range can be represented in `physmap` but not listed as available. For example, the page-table pool at `0x54000000` is in `physmap`, while it is outside the listed `physavail` intervals.

## 4. x86 dump files → host PA

The capture manifest in `a53_kernel_lib/main_pt1.c` defines each allocation's base and size. A chunk filename `a53-pt-<name>-<offset>.bin` records an offset within that allocation; therefore:

```text
host PA of chunk = allocation base PA + filename offset
```

| Allocation / file family | Base host PA | Allocated size | Capture notes |
|---|---:|---:|---|
| `pagetable` | `0x54000000` | 0x04000000 (64 MiB) | 31 × 2 MiB chunks present; final chunk at offset `0x03e00000` is absent (62 MiB captured) |
| `pagetable2nd` | `0x58000000` | 0x0c000000 (192 MiB) | 85 × 2 MiB chunks present; initial 20 MiB and internal chunk at offset `0x03200000` are absent (170 MiB captured) |
| `rings` | `0x7f800000` | 0x10000 (64 KiB) | captured |
| `mmprivate` | `0x06800000` | 0x850000 | captured from offset `0x00200000`; allocation prefix absent |
| `mmdriverparam` | `0x47f200000` | 0x50000 (320 KiB) | captured; high entropy, interpretation unresolved |
| `iommummio` | `0xfdd88000` | 0x4000 (16 KiB) | captured |
| `iommurb` | `0x8a3420000` | 0x2000 (8 KiB) | present in manifest; no corresponding file listed in this dump inventory |
| `sdma0mmio` | `0x027f8000` | 0x4000 (16 KiB) | present in manifest; no corresponding file listed in this dump inventory |
| `sdma0rb` | `0x64844000` | 0x1000 (4 KiB) | present in manifest; no corresponding file listed in this dump inventory |
| `admincmdbuf` | `0x0a200000` | 0x4000 (16 KiB) | present in manifest; no corresponding file listed in this dump inventory |
| `mmtrctail` | `0x0ba00000` | 0x4000 (16 KiB) | captured |

**Worked example:** `a53-pt-pagetable2nd-03400000.bin` starts at host PA `0x58000000 + 0x03400000 = 0x5b400000`. The 2 MiB chunk occupies `[0x5b400000, 0x5b600000)`, inside the listed x86 `physmap` interval `[0x00100000, 0x60800000)`.

### 4.1 Mapper/IOMA anchors

The EL3 log reports:

| Parameter | Value | Evidence / limit |
|---|---:|---|
| `mm4p_mapper_page_table_ioma` | `0x54000000` | same numeric value as the `pagetable` allocation's host PA base; this is a notable anchor, but numeric equality alone does not prove the complete IOMA-to-host-PA mapping |
| `mm4p_mm_rings_ioma` | `0x50c00000` | mapper/ring address reported by EL3; do not equate to an x86 PA without the bridge mapping |
| IOMMU command buffer host PA | `0x15e40000` | logged as host memory, size 0x2000 in the campaign notes |

The pool names and matching `0x54000000` value support a relationship between the captured pool and mapper setup. The actual active root, entry format, and every translated target still need to be tied together before claiming a full mapper map.

## 5. A53-side segment map from the EL3 log

The EL3 log's layout entries explicitly pair **A53 VA ranges** with **G6 bases**. The following are the logged controller segments. Sizes here are the reserved/mapped ranges from the log; the binary payload sizes can be smaller.

| Segment | A53 VA range | G6 range | Permissions in stage-1 map |
|---|---|---|---|
| Controller dev text | `[0x06000000, 0x06010000)` | `[0x88400000, 0x88410000)` | R-X |
| Controller dev data | `[0x06010000, 0x06020000)` | `[0x88410000, 0x88420000)` | RW- |
| MM controller DRAM text | `[0x06400000, 0x06419000)` | `[0x88420000, 0x88439000)` | R-X |
| IO controller DRAM text | `[0x06419000, 0x06460000)` | `[0x88440000, 0x88487000)` | R-X |
| Controller DRAM text | `[0x06460000, 0x06483000)` | `[0x88490000, 0x884b3000)` | R-X |
| MM controller DRAM data | `[0x06483000, 0x06484000)` | `[0x884c0000, 0x884c1000)` | RW- |
| IO controller DRAM data | `[0x06484000, 0x06485000)` | `[0x884d0000, 0x884d1000)` | RW- |
| Controller DRAM data | `[0x06485000, 0x06495000)` | `[0x884e0000, 0x884f0000)` | RW- |

For these entries, the A53 VA-to-G6 relationship is linear within each range: `G6 = logged G6 base + (A53 VA - logged A53 VA base)`. This is a relationship **within the A53 address model**. It does not supply a host PA.

Other log anchors:

| Region | A53 VA / source address | G6 target | Notes |
|---|---:|---:|---|
| MM fixed code | `0x04c00000` | `0x00000000` | logged segment mapping; not an x86 PA assertion |
| IO code cross-mapping | `0x04e28000` | `0x885b7000` | logged as `IO_CODE CROSS MAPPING` |
| Shared code | `0x0501b000` | `0x885aa000` | logged shared-code segment |
| EL3 Syshub page | — | `0x88000000 + 0x00400000` | layout window |
| EL0 Syshub page | — | `0x88400000 + 0x00400000` | layout window containing the controller segments above |
| A53 private DRAM anchor | — | host PA `0x1c000000` | `m_offSyshubIfDramPriv4K = 0x18000`; one explicit host-PA anchor, not a general G6 translation rule |

## 6. What the `a53-ctrl-*` files do and do not tell us

The entropy analysis identifies the three `a53-ctrl-*` payloads as repeated live game-process allocation records (record stride `0x178`), containing names and address fields including kernel VAs and PA-like values. This makes them useful as a **process-allocation index**: they can associate names such as heaps/modules with recorded addresses.

They are not, by themselves, the A53 CPU's stage-1 page tables, and their filenames are not proof that the bytes were read from the correspondingly named G6 segment. The separate `a53-dump-1360.txt` run records direct reads of G6 `0x88100000` and `0x88400000+` as failed (`st=0x20`). Until acquisition provenance for the three files is tied to a successful read path, keep their contents and the logged G6 layout as separate evidence.

Treat any game-process names or address records as sensitive capture content; this reference intentionally does not reproduce the full record list.

## 7. Content summary of the supplied dump

| Data family | Observed content | Map status |
|---|---|---|
| `pagetable` | sparse mapper/page-table-like pages, zeros, and `0x12` poison regions | host PA is known; active CPU root is not established |
| `pagetable2nd` | mixed sparse pages plus a large high-entropy region | host PA is known; high-entropy region is not identified as compressed plaintext |
| `mmprivate` | zero/sparse areas, changing controller counters, and high-entropy data | host PA is known; inner structures only partly classified |
| `mmdriverparam` | 320 KiB, high entropy throughout; no standard compression header found | host PA is known; content identity and transform are unresolved; compression/encryption/scrubbing are unproven |
| `rings`, `iommummio`, `mmtrctail` | mostly idle/near-empty at capture | host PA is known where captured |
| `a53-el3-region.bin` | 160 KiB largely byte-matching the beginning of the SRAM capture, with small runtime-data differences | SRAM/EL3 image overlap; not a DRAM-to-SRAM decompression result |
| `a53-ctrl-*` | repeated allocation records per entropy analysis | process allocation index; not an A53 MMU root |

The measured entropy does not distinguish encryption from an entropy-coded compressed stream. No standard container/header was found, and a 320 KiB allocation size is not proof of a compression ratio or output size. The candidate must remain **unclassified** without a verified format or an independently validated decode.

## 8. 13.60 SRAM → DRAM references found in Ghidra

The 13.60 SRAM reconstruction `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf` was analyzed separately from the symbolized 1.00 reference. Ghidra reports **508 references** from the loaded SRAM code into the A53 VA interval `[0x06400000, 0x06495000)`, which the 13.60 EL3 log maps across the controller DRAM segments:

| Target A53 VA range | Logged region | Ghidra refs from SRAM |
|---|---|---:|
| `[0x06400000, 0x06419000)` | MM controller DRAM text | 71 (53 calls, 6 jumps, 11 data refs, 1 computed call) |
| `[0x06419000, 0x06460000)` | IO controller DRAM text | 118 (107 calls, 7 jumps, 4 reads) |
| `[0x06460000, 0x06483000)` | controller DRAM text | 310 (307 calls, 3 jumps) |
| `[0x06483000, 0x06484000)` | MM controller DRAM data | 0 |
| `[0x06484000, 0x06485000)` | IO controller DRAM data | 9 reads |
| `[0x06485000, 0x06495000)` | controller DRAM data | 0 |

These are direct code/reference edges to the **A53 VA** mappings recorded at boot. For example, `FUN_04c010f0` in SRAM has direct calls into `0x0647xxxx` and `0x06402xxx`; these land in the logged controller-text and MM-controller-text VA ranges. This is a concrete SRAM-to-DRAM *address* link, independent of the x16 host-PA hypothesis.

### 8.1 Candidate DRAM files loaded into a separate Ghidra analysis project

The three files `a53-ctrl-mm_ctrl_dram_text.bin`, `a53-ctrl-io_ctrl_dram_text.bin`, and `a53-ctrl-ctrl_dram_text.bin` have sizes exactly matching the logged ranges (`0x19000`, `0x47000`, and `0x23000`). `main_firmware6.c` records their candidate x86 read addresses as `0x884200000`, `0x884400000`, and `0x884900000`. A separate Ghidra project was created at `C:\tmp\ghidra_projects\A53_LINK_GHIDRA.gpr`; it contains distinct memory blocks at those candidate host-PA values and diagnostic copies at the A53-VA values. The A53-VA blocks are named `A53VA_X16_CAND_*` and explicitly marked as **unverified x16 aliases**.

There is a significant consistency warning: the three candidate files contain allocation-record/table data, not recognizable AArch64 controller text (the existing census found no `STP x29,x30` prologues). For example, SRAM branches target `0x06471f58` and `0x0647bd48`, which fall inside the logged controller-text VA range. The latter corresponds to file offset `0x1bd48`; those bytes begin `28 00 00 4c 40 00 00 00 48 bb 94 00 f0 ee bf 00`, which looks like a record, not an AArch64 function body. Therefore the file lengths and numeric ranges line up, but the bytes do **not yet validate** that these files are the backing bytes executed at those A53 VAs. Keep the VA alias diagnostic, not asserted as the real CPU mapping.

### 8.2 What the 1.00 symbols contribute

The symbolized 1.00 ELF names the corresponding code family (`mm_controller_dram_entry`, `io_controller_dram_entry`, `controller_dram`, `mmu_el0_common_phase2`, and page-table/Syshub helpers). Those names help interpret the 13.60 SRAM call pattern, but their 1.00 addresses must not be copied onto 13.60 by fixed offset. The 13.60 SRAM snapshot has different function addresses/layout; only three functions had exact whole-function byte matches in the initial cross-image scan, so broad symbol transfer has not been established.

## 9. Current cross-map and unresolved links

| Link | Status | Why |
|---|---|---|
| dump filename + offset → x86 host PA | **Established for manifest-listed allocations** | base/size manifest in `main_pt1.c` and filename convention |
| host PA → raw x86 `physmap` coverage | **Established for listed intervals** | binary interval arrays decoded in the entropy report |
| host PA → x86 dmap VA / PTE | **Established for measured probes on the recorded boot** | runtime base and selected walks are in `DMAP_FINDINGS_REPORT_EN.md`; the base is randomized per boot |
| x86 dmap read → expected A53 bytes | **Not implied by a present PTE** | several mapped low G6-window probes returned only `0xff` |
| A53 VA → G6 for listed controller segments | **Established by EL3 log** | explicit segment layout and stage-1 map entries |
| 13.60 SRAM code → A53 controller DRAM VA ranges | **Established as static references** | 508 Ghidra refs into the logged controller ranges; target bytes are not present in the SRAM ELF |
| G6 → host PA, generally | **Unknown** | no complete Syshub translation table in this evidence set; `GET_SYSHUB_TLB` was empty in the recorded production run |
| Candidate host PA `0x800000000` for A53 LMA `0x80000000` | **Read confirmed; alias unresolved** | the x86 dmap returned 64 KiB of mixed bytes (4 KiB zero, remainder high entropy); this does not establish that it backs the A53 LMA or that it is ciphertext. Candidate sibling reads were ALL-FF at `0x880000000` and ALL-00 at `0x802000000` |
| mapper IOMA → host PA for every allocation | **Unknown / partial anchors only** | IOMA anchors exist, but no validated full live mapper page-table walk is included here |
| captured `pagetable` pages → active A53 CPU translation root | **Unknown** | active TTBR/root and table ownership are not demonstrated |
| x86 allocation record → A53 VA alias | **Unknown per record** | game allocation records and controller VA maps are different structures |

The ×16 arithmetic produces these candidate host PAs (diagnostic hypotheses, not accepted translations):

| A53 VA | Logged G6 | Candidate host PA (numeric `G6 × 16`) | Status |
|---:|---:|---:|---|
| `0x06400000` | `0x88420000` | `0x884200000` | numerically inside high x86 `physmap`; alias not verified |
| `0x06000000` | `0x88400000` | `0x884000000` | numerically inside high x86 `physmap`; alias not verified |
| — | `0x88100000` (A53 ELF load address) | `0x881000000` | numerically inside high x86 `physmap`; alias not verified |

This mapping remains unresolved. The unscaled x86 probes at `0x88100000`/`0x88400000` returned `0xff`; one numeric ×16 candidate returned data, but its contents and backing relationship to the A53 are unidentified. The `a53-ctrl-*` captures contain structured allocation records, not recognizable controller instructions; neither that fact nor the absence of a common `STP x29,x30` prologue pattern proves hardware scrambling or encryption.

**Hardware update (STRIKE 4 / `a53_mmu0`, 2026-11-17, tester Axelv):** the dmap probe of six candidate PAs returned:
- `0x800000000` (numeric ×16 candidate for LMA `0x80000000`): **readable** — 64 KiB captured (`a53-mmu0-el3loader_x16.bin`): 4 KiB zeros then 60 KiB high-entropy data, with no `STP x29,x30` matches. This is the first read of non-FF bytes at that candidate PA. The bytes have not been identified as firmware, ciphertext, or an A53 alias; a prologue-pattern count alone cannot classify them.
- `0x88000000` and `0x880000000` (the TTBR0_EL3 root from the 1.00 reset code, both views): mapped but ALL-FF — the root remains unreadable from the x86.
- `0x80000000` (direct): ALL-FF; `0x802000000` (x16 of ctrl.dev LMA): ALL-00 (mapped, empty); `0x80200000` (direct): ALL-FF.
- Syshub TLB registers `0x03230000` via the debug transport: **refused on all three tested mem_types** (0x020000/0x020200/0x020100, status 0xffffffff) — the tested debug windows do not reach A53 MMIO.
- SRAM `0x2180..0x21e0` on 13.60: runtime code, NOT the 1.00 reset MMU-setup encoding (`mov x1,#0x88000000` absent) — the 1.00 section layout does not carry over to the 13.60 SRAM window offsets.

Also note: the 1.00 reference's `.text.el3.loader` section head (file off 0x40000) is itself **page-table data** — descriptors `0x88001003…0x88005003` (tables → `0x88001000..0x88005000`) plus block entries `0x80000001` (→ PA `0x80000000`) and `0xc0000001` — i.e. the loader ships its own stage-1 table image for installation at the TTBR0 root `0x88000000`. This links the root, the sub-tables, and the firmware-image block `0x80000000` in one structure.

**Audit note on the Claude cross-reference artifacts (2026-11-17):** `workbench/a53_crossref.py::map_g6_to_host_pa()` now explicitly returns `None` until the live Syshub fields and granularity are decoded. An earlier generated report incorrectly labeled a G6-to-host relation “CONFIRMED”; both the report and generator have been corrected to mark the chain unresolved. The ×16 values in `main_firmware6.c` remain capture assumptions; `a53_mmu0` establishes read results at candidate host PAs, not a general translation. The firmware DMA helper's bit-19 address transform is also not evidence that x86 `kernel_copyout()` output is hardware-scrambled.

## 10. Claude handoff: offline investigation plan (2026-11-17)

**Handoff status (2026-11-17):** Claude produced `workbench/A53_CROSSREF_EVIDENCE.md`
and added IOC/ZCN analysis. This audit incorporated the useful allocation-record
classification and function labels, while downgrading the unsupported general
G6→host-PA/×16 and hardware-scrambling claims. One candidate host PA was read
successfully, but the alias remains unverified.

### Objective

Resolve which captured x86-side files, if any, back the 13.60 A53 controller DRAM VA ranges referenced by the SRAM image. Use the symbol-rich `a53_dwarf` ELF to understand the loader and identify relevant code paths, then validate every proposed 13.60 address correspondence against the actual bytes and capture provenance. A secondary question is whether the 320 KiB `mmdriverparam` blob is a compressed image, encrypted data, or another allocation; its size and entropy alone do not decide this.

### Starting evidence in this workspace

| Artifact | Location | Role / limitation |
|---|---|---|
| Symbol-rich A53 reference | `a53_dwarf` | ELF64 little-endian AArch64 reference image; strings include `Install Image from SRAM to G6`, `boot_config_dram_entry`, `mm_controller_dram_entry`, `io_controller_dram_entry`, and `controller_dram`. Treat as a symbol/name and behavior reference, not as the 13.60 image or proof that addresses carry over. |
| 13.60 SRAM reconstruction | `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf` (also snapshot B) | Target-version SRAM image; static analysis found 508 references into the logged A53 controller DRAM VA ranges. |
| Captured x86 allocations | `E:\Download\Nouveau dossier\dump\` | Includes `a53-ctrl-{mm,io,ctrl}_dram_text.bin`, `a53-el3-region.bin`, and `a53-pt-mmdriverparam-00000000.bin`; check sizes, hashes, capture metadata, and whether files are complete before treating their contents as firmware. |
| Capture source and address assumptions | `a53_kernel_lib/main_firmware6.c`, `a53_kernel_lib/main_firmware3.c` | Shows that the `a53-ctrl-*` extents were read at candidate host PAs obtained by multiplying logged G6 addresses by 16. This is the hypothesis under investigation, not a validated translation. |
| Boot log and 13.60 segment layout | `workbench/hw-capture/a53-el3-log.txt` | Source for the A53 VA/G6 segment ranges and boot-time mappings. |
| Ghidra cross-reference outputs | `C:\tmp\a53_1360_refs.csv`, `C:\tmp\a53_1360_functions.jsonl`; project `C:\tmp\ghidra_projects\A53_LINK_GHIDRA.gpr` | Prior analysis artifacts, if still present. The project contains diagnostic candidate blocks; `A53VA_X16_CAND_*` are explicitly unverified and must not be cited as real mappings. |

### Recommended analysis sequence

1. **Inventory and preserve provenance.** Record size and SHA-256 for each relevant dump and ELF. Re-read the manifest/capture code to derive each file's exact source PA, requested length, actual transferred length, and memory type. Distinguish successful captures from zero-filled or failed-read outputs.
2. **Mine `a53_dwarf` for the load/decode path.** Inspect its ELF sections, symbols, relocations, and cross-references in Ghidra. Start from the `Install Image from SRAM to G6` string and the loader/boot symbols above; find the referencing functions and trace buffer pointers, source/destination ranges, lengths, and calls to copy, relocation, crypto, or decompression routines. Record what the code proves for this reference image and what still needs confirmation in 13.60. Search for Kraken/ZDE/A53IO paths only where callers and arguments support that interpretation.
3. **Use the reference symbols to label behavior, not transplant addresses.** Match 1.00 functions to 13.60 SRAM by instruction/function similarity, control-flow shape, constants, and call relationships. Do not apply a global or fixed address delta. Report exact matches separately from tentative semantic matches.
4. **Resolve the 508 outgoing references.** Group the SRAM call/jump/data references by target and caller. For direct branch targets in `[0x06400000, 0x06495000)`, extract expected target-relative offsets and determine whether each target is an entry point, an interior call target, or data. Check any candidate bytes at the corresponding segment offset as AArch64 instructions and follow their control flow. The current `0x0647bd48` → file offset `0x1bd48` example currently lands on record-like bytes; explain whether this disproves the candidate capture, indicates a wrong segment/file/offset, or reflects capture corruption/staleness.
5. **Reconcile data captures with the address domains.** Parse allocation records and captured page-table/mapper data using structure definitions recovered from code. Keep host PA, x86 dmap VA, A53 VA, G6, and mapper IOMA separate. Accept a host-PA↔G6 alias only after a validated translation or byte-for-byte/semantic evidence tied to the same boot and capture.
6. **Assess the 320 KiB blob independently.** Compare it with known SRAM/ELF regions and any loader source/destination spans. Test candidate decoders only when code evidence identifies a format or hardware path; high entropy, exact allocation size, and approximate 2:1 ratios are not proof of compression. Distinguish raw compression, compression followed by encryption, and unrelated data.

### Required result

Return a concise evidence table with: claim, source file and offset/address, method, result, confidence, and next dependency. Explicitly state whether any candidate file can be loaded at its logged 13.60 A53 VA in Ghidra as backed bytes. If not, identify the first contradiction and the most likely missing capture or translation step. Keep hypotheses labeled, and do not modify firmware images or produce/run a hardware payload as part of this offline task.

### Paste-ready task for Claude

> Continue the offline A53 13.60 SRAM-to-DRAM memory-map investigation in `E:\Projects\github\secret`. Read `docs/A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` first. Use `a53_dwarf` as a symbol-rich AArch64 reference to trace the “Install Image from SRAM to G6” loader path and relevant DRAM controller setup, then compare behavior to `A53_RECONSTRUCTED/a53_sram_snapshot_A_13.60.elf`. Investigate the 508 SRAM references into A53 VA `[0x06400000,0x06495000)` and the candidate captures in `E:\Download\Nouveau dossier\dump\`. In particular, resolve why the candidate x16 file offset `0x1bd48` contains record-like bytes where a direct SRAM call target at VA `0x0647bd48` appears to require code. Verify capture provenance and actual translations; do not assume G6×16, transfer 1.00 symbols by fixed delta, or classify `mmdriverparam` as compressed from entropy/size alone. Provide a source-and-offset evidence table, confidence labels, and the most useful next step. Keep the work offline; do not modify firmware images or run a console payload. Update the document with findings and preserve unresolved claims as unresolved.

## 11. IOC subsystem memory map and hardware registers (2026-11-17)

### 11.1 IOC DRAM text segment — confirmed function identification

The IOC (IO Controller / NVMe flash) subsystem occupies the second DRAM text segment:

| Segment | A53 VA range | G6 range | Size | Function count |
|---|---|---|---|---|
| IO controller DRAM text | `[0x06419000, 0x06460000)` | `[0x88440000, 0x88487000)` | 0x47000 (284 KiB) | 118 refs from SRAM |

SRAM functions in `[0x04C16000, 0x04C1BFFF]` contain the IOC controller code. The HW dump at `[0x04E28000, 0x04E28FFF]` contains IOC helper functions loaded via the `IO_CODE CROSS MAPPING` at G6 `0x885B7000`.

### 11.2 NVMe controller hardware registers

Identified from decompilation of IOC functions in the 13.60 SRAM:

| Register address | Width | Function | Identified in |
|---|---|---|---|
| `0x04468800` | 32-bit | NVMe controller config 1 | `IOC_nvmControllerEnable` (0x04C16994) |
| `0x04468804` | 32-bit | NVMe controller config 2 (disable) | `IOC_nvmControllerEnable` |
| `0x04468808` | 32-bit | NVMe controller config 3 | `IOC_nvmControllerEnable` |
| `0x0446880C` | 32-bit | NVMe controller config 4 | `IOC_nvmControllerEnable` |
| `0x04468810` | 32-bit | NVMe controller status | `IOC_execute` (0x04C18710) |
| `0x04468814` | 32-bit | NVMe controller config 5 | `IOC_nvmControllerEnable` |

These registers are in the Syshub-mapped MMIO space. The base `0x04468800` does not appear in the existing Syshub TLB table (Section 1 of the cross-reference report), suggesting it is mapped through a TLB entry not captured in the `syshub_init_all` decompilation, or through a fixed hardware aperture.

### 11.3 MMC/IOMMU engine hardware registers (updated)

Previously identified registers, now with confirmed function attribution:

| Register address | Width | Function | Identified in |
|---|---|---|---|
| `0x02010058` | 32-bit | 64-bit timer (low word) | `hw_timer_read_64` (0x04C014AC), `IOC_hwTimerRead64` (0x04C184AC) |
| `0x0201005C` | 32-bit | 64-bit timer (high word) | Same |
| `0x02001000` | 32-bit | DMA status (bit 1 = completion) | `engine_polling_loop` (0x04C0C9B8) |
| `0x02002000` | 32-bit | Engine status (bit 1 = needs service) | `engine_polling_loop` |
| `0x02060010` | 32-bit | Completion counter 2 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x02060018` | 32-bit | Doorbell / CQ head index | `engine_polling_loop`, `IOC_processNvmCompletions` |
| `0x020C1000` | 32-bit | Config register (bit 31) | `hw_register_setup` (0x04C02044) |
| `0x020C7000` | 32-bit | Completion counter 1 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x02290298` | 32-bit | Completion counter 3 | `engine_polling_loop`, `IOC_updateForNvmIoCompletions` |
| `0x022902F8` | 32-bit | Error flags (0x800C0000 pattern) | `engine_polling_loop` |
| `0x10271880` | 32-bit | Base register | `hw_register_setup`, `IOC_execute`, `IOC_executeCommands` |

**Note**: Three completion counters (`0x020C7000`, `0x02060010`, `0x02290298`) are shared between the MMC engine polling loop and the IOC NVMe IO completion processing. The `min()` of all three determines the actual completion index. This confirms the two subsystems share the same hardware completion mechanism.

### 11.4 AUTHID authorization — softc structure memory layout

The `softc` structure is shared between MMC and IOC subsystems and contains the per-process security authorization state:

| Offset | Size | Field | Usage |
|---|---|---|---|
| `+0x4A8` | 4 | Executing command bitmap | 11-bit field (mask 0x7FF) |
| `+0x4B0` | 8 | Channel permission bitmap | 26-bit mask (& 0x3FFFFFF) — per-channel access gate |
| `+0x4B8` | 8 | AUTHID / capability flags | MMC: AUTHID from ucred+0xBC at open(); IOC: 0x1000=read, 0x2000=write |
| `+0x4D0` | 8 | Channel active bitmap | Tracks which channels have pending work |
| `+0x4D8` | 8 | NVMe completion ring state | Used by IOC_processNvmCompletions |
| `+0x4EC` | 4 | NVMe completion base address | Physical base of NVMe CQ |
| `+0x4FC` | 8 | Configuration parameter | Passed to IOC execute context |
| `+0x504` | 4 | Configuration parameter 2 | Passed to IOC execute context |

The authorization gate at `softc+0x4B0`/`+0x4B8` is checked by **4 AUTHID gates** (confirmed 2026-11-17):
- MMC dispatch: `authid_gate_cmd_dispatch` (0x04C02458) — gates IOMMU map/unmap/remap
- MMC completion: `MMC_completionAuthidGate` (0x04C02328) — gates completion path (TOCTOU risk: same unprotected softc, no lock between dispatch and completion)
- IOC dispatch: `IOC_authidGatedFlashDispatch` (0x04C19124) — gates NVMe flash read/write
- IOC pipeline: `IOC_executePipelineLoop` (0x04C19254) — pipeline-level gate

This structure resides in memory accessible to the A53 at EL3. No integrity protection (HMAC, checksum) was observed in the decompiled code.

### 11.5 IOC controller object memory layout (from DRAM HW dump decompilation)

The IoController object spans at least 0x3EDC+ bytes:

| Offset range | Contents |
|---|---|
| `+0x0140 — +0x02C0` | Context fields referenced by IOC_execute |
| `+0x02C0 — +0x02E4` | NVMe controller state input |
| `+0x0300 — +0x03B0` | Ring control structures, command rings, pipeline state arrays |
| `+0x03B0 — +0x0410` | Ring contexts (A, B, C) |
| `+0x0410 — +0x0480` | DMA transfer, completion ring, control flags, auxiliary ring |
| `+0x0480 — +0x0508` | Authorization context, AUTHID bitmap, capability flags, pipeline state |
| `+0x0508 — +0x076C` | Error/audit context |
| `+0x076C` | Pipeline halt state (& 7, value 5 stops loop) |
| `+0x11BF — +0x11E0` | NVMe queue config, NSID partition bitmap |
| `+0x1304 — +0x1556` | Bandwidth counter data (stride 0xC) and indices (stride 2) |
| `+0x3C8C — +0x3C96` | NVMe queue capacity pairs |
| `+0x3EDC` | Flash range validation flags (bit 2 = enable) |

### 11.6 SRAM function map — IOC subsystem (36 functions)

| SRAM address | el3_dump overlay | Named symbol | Subsystem |
|---|---|---|---|
| `0x04C16994` | `0x116994` | IOC_nvmControllerEnable | NVMe init |
| `0x04C169F0` | `0x1169F0` | io_controller_dram_entry | Boot |
| `0x04C17098` | `0x117098` | IOC_ringInit | Ring buffer |
| `0x04C1712C` | `0x11712C` | IOC_ringInsertFreeElement | Ring buffer |
| `0x04C17168` | `0x117168` | IOC_hashTableInsert | Hash table |
| `0x04C17244` | `0x117244` | IOC_ringRemoveFreeElement | Ring buffer |
| `0x04C17280` | `0x117280` | IOC_hashTableLookup | Hash table |
| `0x04C172F4` | `0x1172F4` | IOC_hashTableFind | Hash table |
| `0x04C173B0` | `0x1173B0` | IOC_hashTableRemove | Hash table |
| `0x04C184AC` | `0x1184AC` | IOC_hwTimerRead64 | Timer |
| `0x04C184D0` | `0x1184D0` | IOC_processNvmCompletions | NVMe CQ |
| `0x04C185F0` | `0x1185F0` | IOC_updateForNvmIoCompletions | NVMe CQ |
| `0x04C18710` | `0x118710` | IOC_execute | **Main tick** |
| `0x04C1882C` | `0x11882C` | IOC_executeCommands | **Command loop** |
| `0x04C18FFC` | `0x118FFC` | IOC_ringReadEntry | Ring buffer |
| `0x04C19028` | `0x119028` | IOC_ptdmaVqProcessCompletions | PTDMA |
| `0x04C19124` | `0x119124` | IOC_authidGatedFlashDispatch | **Security** |
| `0x04C19254` | `0x119254` | IOC_executePipelineLoop | Pipeline |
| `0x04C1ABA4` | `0x11ABA4` | IOC_commandDispatch10way | Dispatch |
| `0x04E28110` | (HW dump) | IOC_nvmDriverIsSqSpaceAvailable | NVMe SQ |
| `0x04E281C4` | (HW dump) | IOC_ptdmaPutCommandCopy | PTDMA |
| `0x04E28264` | (HW dump) | IOC_clearNsidPartitionBit | Partition |
| `0x04E2829C` | (HW dump) | IOC_dmaReadCmdDiscard | DMA |
| `0x04E282C4` | (HW dump) | IOC_NvmSubmissionQueue_putSqe | NVMe SQ |
| `0x04E282D0` | (HW dump) | IOC_setCommandRingExecutingCommandCompleted | Command |
| `0x04E28334` | (HW dump) | IOC_setPipelineCommandDataHeaderState | Pipeline |
| `0x04E28398` | (HW dump) | IOC_validateFlashRange | **Security** |
| `0x04E28444` | (HW dump) | IOC_setIoDeviceOpBitmap | Device ops |
| `0x04E284C8` | (HW dump) | IOC_sramCacheRefDecrement | Cache |
| `0x04E28510` | (HW dump) | IOC_ringElementAddress | Ring buffer |
| `0x04E28540` | (HW dump) | IOC_flashBlockSizeDecode | Flash |
| `0x04E285B8` | (HW dump) | IOC_isNvmQueueSpaceAvailable | NVMe queue |
| `0x04E28618` | (HW dump) | IOC_isDeviceChannelReady | Device |
| `0x04E28658` | (HW dump) | IOC_getCommandRingEntryPipelineId | Pipeline |
| `0x04E28688` | (HW dump) | IOC_allocateFlashCommand | Flash |
| `0x04E286CC` | (HW dump) | IOC_bandwidthCounterUpdate | Bandwidth |

## 12. Recommended offline continuation

1. Reconcile actual file offsets and missing chunks against the allocation manifest, then annotate each file with its host-PA interval.
2. Parse the captured mapper tables using a format confirmed from the corresponding firmware code; identify the live root/context before interpreting entries as mappings.
3. Correlate each decoded mapper entry with the controller allocation records and the x86 physical intervals.
4. Keep A53 CPU stage-1 walks separate; identify the relevant TTBR/root and context rather than assuming the mapper pool is that root.
5. Resolve the contradiction between direct SRAM calls into controller VA ranges and the table-like bytes in the x16 candidate files before assigning those bytes as the backing content of the A53 VA segments.

No hardware action is required for this reference. The current document is an offline synthesis of existing captures and logs.

## 13. Source evidence

- `E:\Download\Nouveau dossier\dump\a53-physmap.txt` and `a53-physavail.txt` — x86 physical range pairs.
- `E:\Download\Nouveau dossier\dump\a53-pt-*.bin` — captured allocation chunks.
- `a53_kernel_lib/main_pt1.c` — allocation bases, sizes, and chunk naming convention.
- `a53_kernel_lib/main_firmware6.c` — candidate x16 high-PA extents used for the three `a53-ctrl-*` captures.
- `a53_dwarf` — symbol-rich AArch64 reference ELF used to trace loader/install behavior; not the 13.60 target image.
- `workbench/hw-capture/a53-el3-log.txt` — EL3 parameters, segment layout, and selected MMU mappings.
- `workbench/hw-capture/a53-dump-1360.txt` — observed failed direct G6 reads in that run.
- `docs/DMAP_FINDINGS_REPORT_EN.md` — measured per-boot x86 dmap base, selected PTE walks, and probe read outcomes.
- `A53_RECONSTRUCTED/README.md` and `workbench/entropy_keyhunt/report.txt` — 13.60 SRAM reconstruction limits and the `a53-ctrl-*` content census.
- `docs/A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` — dump inventory and content classification.
- `docs/TEST_LOG_13.60_EN.md` and `docs/X86_A53_RAM_ACCESS_MODEL_EN.md` — host/A53 access observations and unresolved translation boundaries.
- `E:\Download\Nouveau dossier\Nueva carpeta\a53-mmu0-el3loader_x16.bin` and `docs/TEST_LOG_13.60_EN.md` §S6 — recorded 64 KiB read at candidate host PA `0x800000000`; readability is established, alias identity is not.

**Evidence labels:** “established” means explicitly encoded in a capture/source or directly measured in the cited log; “unknown” means the present evidence does not resolve the translation; hypotheses are not promoted to mappings in this document.
