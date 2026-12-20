# PS5 A53 Secure Co-Processor -- Dump Files Inventory

**Date**: 2026-11-17  
**Firmware**: 13.60  
**Target**: PS5 Aeolia (A53) secure co-processor  
**Dump location**: `E:\Download\Nouveau dossier\dump`  
**Total files**: 130  
**Total size**: 239.39 MB  

---

## 1. Executive Summary

This document inventories 130 binary files captured from the PS5's ARM Cortex-A53 secure co-processor memory via the SDBGP debug protocol. These files represent raw memory regions -- not firmware binaries in the traditional sense -- obtained through kernel_copyout from the FreeBSD direct-map (dmap) address space, translated through the A53's IOMMU page table infrastructure.

The dump set covers:

- **62 MB** of IOMMU page table entries (primary set)
- **170 MB** of secondary page-table allocation, including a ~60 MB high-entropy span of unresolved identity
- **6.3 MB** of MMC private controller memory (live state)
- **524 KB** of controller DRAM records (running game's memory map)
- **160 KB** of EL3 firmware code (the only executable in the set)
- **320 KB** high-entropy `mmdriverparam` allocation of unresolved identity
- **64 KB** of DMA ring buffer descriptors
- **16 KB** of IOMMU MMIO register space
- **16 KB** of MMC trace tail pointer
- **256 bytes** of x86-side physical memory layout

Together, these files provide the most comprehensive view of the A53's runtime memory state ever captured from a production PS5 console on firmware 13.60.

---

## 2. Capture Method

### 2.1 Protocol

All captures were performed using the **SDBGP** (System Debug Protocol) interface exposed through `/dev/mp4/dump` on the x86 (FreeBSD) side of the PS5. The protocol allows the x86 kernel to issue read requests to A53-managed memory regions.

### 2.2 Translation Chain

```
x86 kernel_copyout(dmap_va)
       |
       v
  FreeBSD dmap: VA = 0xFFFFFE0000000000 + PA
       |
       v
  Host Physical Address (PA)
       |
       v
  A53 IOMMU translates G6 VA -> Host PA
       |
       v
  A53 controller memory (the actual data)
```

The x86 side sees A53 memory regions as host physical addresses within its `physmap` ranges. The `kernel_copyout` primitive copies data from these PAs through the FreeBSD direct-map virtual address window.

### 2.3 Naming Convention

Files follow the pattern:

```
a53-pt-<region_name>-<hex_offset>.bin    -- Page-table-dumped region chunks
a53-ctrl-<controller_name>.bin           -- Controller DRAM records
a53-el3-region.bin                       -- EL3 firmware SRAM
a53-phys*.txt                            -- x86-side physical memory layout
```

The `pt-` prefix indicates the region was identified through the IOMMU page table walk. The hex offset is the byte offset from the region's PA base address. Each chunk is typically 2 MB (0x200000 bytes) except for shorter tail chunks.

---

## 3. Complete File Inventory

### 3.1 Summary by Category

| Category | Prefix | Files | Size | PA Base | Content Type |
|---|---|---|---|---|---|
| Page Tables (primary) | `a53-pt-pagetable-` | 31 | 62.00 MB | 0x54000000 | IOMMU PTEs + poison + zeros |
| Page Tables (secondary) | `a53-pt-pagetable2nd-` | 85 | 170.00 MB | 0x58000000 | PTE/poison/zero regions plus ~60 MB high-entropy span of unresolved identity |
| MMC Private Memory | `a53-pt-mmprivate-` | 4 | 6.31 MB | 0x06800000 | Counters/structured bytes plus high-entropy span of unresolved identity |
| Controller DRAM | `a53-ctrl-*` | 3 | 0.51 MB | G6 0x88400000+ | Live game memory map records |
| `mmdriverparam` allocation | `a53-pt-mmdriverparam-` | 1 | 0.31 MB | 0x47F200000 | High entropy; content identity/transform unresolved |
| EL3 Firmware | `a53-el3-region` | 1 | 0.16 MB | SRAM | Executable ARM64 code |
| DMA Ring Buffers | `a53-pt-rings-` | 1 | 0.06 MB | 0x7F800000 | Command/response ring descriptors |
| IOMMU MMIO | `a53-pt-iommummio-` | 1 | 0.02 MB | 0xFDD88000 | Hardware register space |
| MMC Trace Tail | `a53-pt-mmtrctail-` | 1 | 0.02 MB | 0x0BA00000 | Trace buffer pointer |
| Physical Map (x86) | `a53-physmap` | 1 | 160 B | n/a | Host physmap ranges |
| Physical Available (x86) | `a53-physavail` | 1 | 96 B | n/a | Host free memory ranges |
| **Total** | | **130** | **239.39 MB** | | |

### 3.2 Complete File List

#### Page Tables -- Primary Set (31 files, 62 MB)

| # | Filename | Offset | Size | PA Range |
|---|---|---|---|---|
| 1 | `a53-pt-pagetable-00000000.bin` | 0x0000000 | 2 MB | 0x54000000-0x541FFFFF |
| 2 | `a53-pt-pagetable-00200000.bin` | 0x0200000 | 2 MB | 0x54200000-0x543FFFFF |
| 3 | `a53-pt-pagetable-00400000.bin` | 0x0400000 | 2 MB | 0x54400000-0x545FFFFF |
| 4 | `a53-pt-pagetable-00600000.bin` | 0x0600000 | 2 MB | 0x54600000-0x547FFFFF |
| 5 | `a53-pt-pagetable-00800000.bin` | 0x0800000 | 2 MB | 0x54800000-0x549FFFFF |
| 6 | `a53-pt-pagetable-00a00000.bin` | 0x0A00000 | 2 MB | 0x54A00000-0x54BFFFFF |
| 7 | `a53-pt-pagetable-00c00000.bin` | 0x0C00000 | 2 MB | 0x54C00000-0x54DFFFFF |
| 8 | `a53-pt-pagetable-00e00000.bin` | 0x0E00000 | 2 MB | 0x54E00000-0x54FFFFFF |
| 9 | `a53-pt-pagetable-01000000.bin` | 0x1000000 | 2 MB | 0x55000000-0x551FFFFF |
| 10 | `a53-pt-pagetable-01200000.bin` | 0x1200000 | 2 MB | 0x55200000-0x553FFFFF |
| 11 | `a53-pt-pagetable-01400000.bin` | 0x1400000 | 2 MB | 0x55400000-0x555FFFFF |
| 12 | `a53-pt-pagetable-01600000.bin` | 0x1600000 | 2 MB | 0x55600000-0x557FFFFF |
| 13 | `a53-pt-pagetable-01800000.bin` | 0x1800000 | 2 MB | 0x55800000-0x559FFFFF |
| 14 | `a53-pt-pagetable-01a00000.bin` | 0x1A00000 | 2 MB | 0x55A00000-0x55BFFFFF |
| 15 | `a53-pt-pagetable-01c00000.bin` | 0x1C00000 | 2 MB | 0x55C00000-0x55DFFFFF |
| 16 | `a53-pt-pagetable-01e00000.bin` | 0x1E00000 | 2 MB | 0x55E00000-0x55FFFFFF |
| 17 | `a53-pt-pagetable-02000000.bin` | 0x2000000 | 2 MB | 0x56000000-0x561FFFFF |
| 18 | `a53-pt-pagetable-02200000.bin` | 0x2200000 | 2 MB | 0x56200000-0x563FFFFF |
| 19 | `a53-pt-pagetable-02400000.bin` | 0x2400000 | 2 MB | 0x56400000-0x565FFFFF |
| 20 | `a53-pt-pagetable-02600000.bin` | 0x2600000 | 2 MB | 0x56600000-0x567FFFFF |
| 21 | `a53-pt-pagetable-02800000.bin` | 0x2800000 | 2 MB | 0x56800000-0x569FFFFF |
| 22 | `a53-pt-pagetable-02a00000.bin` | 0x2A00000 | 2 MB | 0x56A00000-0x56BFFFFF |
| 23 | `a53-pt-pagetable-02c00000.bin` | 0x2C00000 | 2 MB | 0x56C00000-0x56DFFFFF |
| 24 | `a53-pt-pagetable-02e00000.bin` | 0x2E00000 | 2 MB | 0x56E00000-0x56FFFFFF |
| 25 | `a53-pt-pagetable-03000000.bin` | 0x3000000 | 2 MB | 0x57000000-0x571FFFFF |
| 26 | `a53-pt-pagetable-03200000.bin` | 0x3200000 | 2 MB | 0x57200000-0x573FFFFF |
| 27 | `a53-pt-pagetable-03400000.bin` | 0x3400000 | 2 MB | 0x57400000-0x575FFFFF |
| 28 | `a53-pt-pagetable-03600000.bin` | 0x3600000 | 2 MB | 0x57600000-0x577FFFFF |
| 29 | `a53-pt-pagetable-03800000.bin` | 0x3800000 | 2 MB | 0x57800000-0x579FFFFF |
| 30 | `a53-pt-pagetable-03a00000.bin` | 0x3A00000 | 2 MB | 0x57A00000-0x57BFFFFF |
| 31 | `a53-pt-pagetable-03c00000.bin` | 0x3C00000 | 2 MB | 0x57C00000-0x57DFFFFF |

**Coverage**: Contiguous, 0x54000000-0x57DFFFFF (62 MB). No gaps.

#### Page Tables -- Secondary Set (85 files, 170 MB)

| # | Filename | Offset | Size | PA Range |
|---|---|---|---|---|
| 1 | `a53-pt-pagetable2nd-01400000.bin` | 0x1400000 | 2 MB | 0x59400000-0x595FFFFF |
| 2 | `a53-pt-pagetable2nd-01600000.bin` | 0x1600000 | 2 MB | 0x59600000-0x597FFFFF |
| 3 | `a53-pt-pagetable2nd-01800000.bin` | 0x1800000 | 2 MB | 0x59800000-0x599FFFFF |
| 4 | `a53-pt-pagetable2nd-01a00000.bin` | 0x1A00000 | 2 MB | 0x59A00000-0x59BFFFFF |
| 5 | `a53-pt-pagetable2nd-01c00000.bin` | 0x1C00000 | 2 MB | 0x59C00000-0x59DFFFFF |
| 6 | `a53-pt-pagetable2nd-01e00000.bin` | 0x1E00000 | 2 MB | 0x59E00000-0x59FFFFFF |
| 7 | `a53-pt-pagetable2nd-02000000.bin` | 0x2000000 | 2 MB | 0x5A000000-0x5A1FFFFF |
| 8 | `a53-pt-pagetable2nd-02200000.bin` | 0x2200000 | 2 MB | 0x5A200000-0x5A3FFFFF |
| 9 | `a53-pt-pagetable2nd-02400000.bin` | 0x2400000 | 2 MB | 0x5A400000-0x5A5FFFFF |
| 10 | `a53-pt-pagetable2nd-02600000.bin` | 0x2600000 | 2 MB | 0x5A600000-0x5A7FFFFF |
| 11 | `a53-pt-pagetable2nd-02800000.bin` | 0x2800000 | 2 MB | 0x5A800000-0x5A9FFFFF |
| 12 | `a53-pt-pagetable2nd-02a00000.bin` | 0x2A00000 | 2 MB | 0x5AA00000-0x5ABFFFFF |
| 13 | `a53-pt-pagetable2nd-02c00000.bin` | 0x2C00000 | 2 MB | 0x5AC00000-0x5ADFFFFF |
| 14 | `a53-pt-pagetable2nd-02e00000.bin` | 0x2E00000 | 2 MB | 0x5AE00000-0x5AFFFFFF |
| 15 | `a53-pt-pagetable2nd-03000000.bin` | 0x3000000 | 2 MB | 0x5B000000-0x5B1FFFFF |
| -- | *(gap: offset 0x3200000 missing)* | 0x3200000 | -- | 0x5B200000-0x5B3FFFFF |
| 16 | `a53-pt-pagetable2nd-03400000.bin` | 0x3400000 | 2 MB | 0x5B400000-0x5B5FFFFF |
| 17 | `a53-pt-pagetable2nd-03600000.bin` | 0x3600000 | 2 MB | 0x5B600000-0x5B7FFFFF |
| 18 | `a53-pt-pagetable2nd-03800000.bin` | 0x3800000 | 2 MB | 0x5B800000-0x5B9FFFFF |
| 19 | `a53-pt-pagetable2nd-03a00000.bin` | 0x3A00000 | 2 MB | 0x5BA00000-0x5BBFFFFF |
| 20 | `a53-pt-pagetable2nd-03c00000.bin` | 0x3C00000 | 2 MB | 0x5BC00000-0x5BDFFFFF |
| 21 | `a53-pt-pagetable2nd-03e00000.bin` | 0x3E00000 | 2 MB | 0x5BE00000-0x5BFFFFFF |
| 22-85 | `a53-pt-pagetable2nd-04000000.bin` through `a53-pt-pagetable2nd-0be00000.bin` | 0x4000000-0xBE00000 | 2 MB each | 0x5C000000-0x63FFFFFF |

**Coverage**: 0x59400000-0x63FFFFFF (170 MB captured out of 192 MB total range).  
**Gaps**: First 20 MB missing (offsets 0x0000000-0x13FFFFF), 2 MB gap at offset 0x3200000.

#### MMC Private Memory (4 files, 6.31 MB)

| # | Filename | Offset | Size | PA Range |
|---|---|---|---|---|
| 1 | `a53-pt-mmprivate-00200000.bin` | 0x200000 | 2 MB | 0x06A00000-0x06BFFFFF |
| 2 | `a53-pt-mmprivate-00400000.bin` | 0x400000 | 2 MB | 0x06C00000-0x06DFFFFF |
| 3 | `a53-pt-mmprivate-00600000.bin` | 0x600000 | 2 MB | 0x06E00000-0x06FFFFFF |
| 4 | `a53-pt-mmprivate-00800000.bin` | 0x800000 | 320 KB | 0x07000000-0x0704FFFF |

**Coverage**: 0x06A00000-0x0704FFFF (6.31 MB). First 2 MB not captured (offset 0x0-0x1FFFFF).

#### Controller DRAM Records (3 files, 524 KB)

| # | Filename | Size |
|---|---|---|
| 1 | `a53-ctrl-ctrl_dram_text.bin` | 140 KB |
| 2 | `a53-ctrl-io_ctrl_dram_text.bin` | 284 KB |
| 3 | `a53-ctrl-mm_ctrl_dram_text.bin` | 100 KB |

**Address space**: G6 base 0x88400000+. These are virtual addresses in the A53 G6 (guest) address space, not host PAs.

#### Singleton Files

| # | Filename | Size | PA |
|---|---|---|---|
| 1 | `a53-pt-mmdriverparam-00000000.bin` | 320 KB | 0x47F200000 |
| 2 | `a53-el3-region.bin` | 160 KB | SRAM (local) |
| 3 | `a53-pt-rings-00000000.bin` | 64 KB | 0x7F800000 |
| 4 | `a53-pt-iommummio-00000000.bin` | 16 KB | 0xFDD88000 |
| 5 | `a53-pt-mmtrctail-00000000.bin` | 16 KB | 0x0BA00000 |
| 6 | `a53-physmap.txt` | 160 B | n/a (x86 side) |
| 7 | `a53-physavail.txt` | 96 B | n/a (x86 side) |

---

## 4. Detailed Region Analysis

### 4.1 IOMMU Page Tables -- Primary Set (`a53-pt-pagetable-*`)

**Files**: 31 chunks, 62 MB  
**PA range**: 0x54000000-0x57DFFFFF  
**Entropy**: Mixed -- low (zeros/poison) and medium (valid PTEs)

#### What It Is

The primary set of A53 IOMMU page table entries. The IOMMU (branded "Syshub" by AMD/Sony) is the address translation layer that maps G6 virtual addresses (the A53's view of memory) to host physical addresses (where data actually lives in DRAM). These 62 MB contain the full translation table infrastructure for the primary address space.

#### Content Breakdown

The 62 MB region contains a mix of three content types:

| Content Type | Byte Value | Meaning |
|---|---|---|
| Valid PTE entries | Structured u64 | Real page table translations (G6 VA -> Host PA) |
| Poison bytes | 0x12 repeated | Freed/deallocated pages (slab allocator poison marker) |
| Zero bytes | 0x00 | Unused/unallocated page table slots |

Earlier campaign analysis identified **356 pages** containing **29,584 valid PTE entries** across the full 62 MB. The rest is poison (freed pages) and zeros (never allocated).

#### Security Relevance

These PTEs define what host memory the A53 can access. Reconstructing the full translation map from these entries reveals:
- Every host PA the A53 is authorized to touch
- The permission bits on each mapping (read/write/execute)
- Which G6 virtual ranges are live vs. freed
- The memory isolation boundary between A53 and x86

#### Use In Bounty Report

Critical for proving the scope of A53's memory access and identifying whether any host-side security-sensitive regions are reachable through the IOMMU mappings.

---

### 4.2 IOMMU Page Tables -- Secondary Set (`a53-pt-pagetable2nd-*`)

**Files**: 85 chunks, 170 MB  
**PA range**: 0x58000000-0x63FFFFFF (192 MB total range, 20 MB + 2 MB uncaptured)  
**Entropy**: Mixed -- zeros/poison/PTE-like entries in low range, **near-perfect entropy (H=7.996-8.000) in a ~60 MB span whose identity is unresolved**

#### What It Is

The secondary page table set occupies the PA range immediately above the primary set. The lower portion (offsets 0x1400000-0x3200000) contains PTE-like data; a large contiguous block (offsets ~0x3400000-0x8600000, approximately 60 MB) is high entropy, but its content and producer are unresolved. No evidence currently identifies it as AES-XTS output or as page data.

#### Content Zones

| Offset Range | PA Range | Content | Entropy |
|---|---|---|---|
| 0x0000000-0x13FFFFF | 0x58000000-0x593FFFFF | **Not captured** (first 20 MB) | Unknown |
| 0x1400000-0x31FFFFF | 0x59400000-0x5B1FFFFF | PTEs + poison + zeros | Low-Medium |
| 0x3200000-0x33FFFFF | 0x5B200000-0x5B3FFFFF | **Gap** (not captured) | Unknown |
| 0x3400000-0x85FFFFF | 0x5B400000-0x603FFFFF | **Unclassified high-entropy span (~60 MB)** | H = 7.996-8.000 |
| 0x8600000-0xBFFFFFF | 0x60400000-0x63FFFFFF | Mixed PTE-like/poison/high-entropy | Variable |

#### The High-Entropy Span (identity unresolved)

The 60 MB span has Shannon entropy 7.996-8.000 bits/byte, close to the maximum for byte-uniform data. Entropy does not distinguish encryption from compressed-and-encrypted data, random/uninitialized content, or other sources. No verified address or data-flow link attributes it to the ZCN AES-XTS pipeline or the IOC path.

Key properties:
- **No matching AES key schedules found** in the documented scan; this does not determine where keys reside
- **No headers or magic bytes** were found; this does not establish ciphertext
- No decryption route can be prescribed until the span is identified and its format/transform is established

#### Security Relevance

The evidence establishes a high-entropy captured span only. It does not prove encrypted storage I/O, hardware-bound keys, or an FPKG/game-data relationship.

#### Use In Bounty Report

Documents measured dump ranges and entropy, while keeping content identity, crypto attribution, and key-storage claims unresolved.

---

### 4.3 MMC Private Controller Memory (`a53-pt-mmprivate-*`)

**Files**: 4 chunks, 6.31 MB  
**PA range**: 0x06A00000-0x0704FFFF (first 2 MB at 0x06800000 not captured)  
**Entropy**: Mixed -- zeros/poison, live counters, then a high-entropy span of unresolved identity

#### What It Is

The dump label suggests MMC private memory, but acquisition provenance and ownership should be kept distinct from content. The region contains structured counter-like bytes and a high-entropy span whose producer and identity are unresolved.

#### Content Zones

| Offset Range | PA Range | Content | Description |
|---|---|---|---|
| 0x200000-0x3FFFFF | 0x06A00000-0x06BFFFFF | Zeros + poison | Freed/unused controller pages |
| 0x400000-0x400FFF | 0x06C00000-0x06C00FFF | **Live controller counters** | 42 nonzero u64 values in a 512-entry array |
| 0x400000-0x5FFFFF | 0x06C00000-0x06DFFFFF | Mixed zeros + counter region | Active controller record ring |
| 0x600000-0x84FFFF | 0x06E00000-0x0704FFFF | **High-entropy span (~2.7 MB; unclassified)** | H ≈ 8; producer unresolved |

#### Live Controller Counters

At offset 0x400000 (PA 0x06C00000), the dump captured a 512-entry array of u64 values:
- **476 entries**: zero (idle/unused slots)
- **42 entries**: nonzero, with **+0xC0** and **+0x20** stride patterns
- This is an **active ring of controller records** -- live A53 operational state

This memory is both **readable AND writable** from the x86 side, making it a potential probe point for monitoring or influencing A53 controller behavior.

#### Security Relevance

The writable live counters represent a read-write interface to captured state. The 2.7 MB high-entropy portion is unclassified; it is not established as controller state or ZCN AES-XTS output.

#### Use In Bounty Report

Documents a live read-write channel to A53 controller state, with operational counters that can be monitored for activity correlation and potentially manipulated for state probing.

---

### 4.4 Controller DRAM Records (`a53-ctrl-*`)

**Files**: 3 files, 524 KB total  
**Address space**: G6 virtual base 0x88400000+  
**Entropy**: Low-Medium (structured records with ASCII strings)

#### What It Is

These three files contain the A53 controllers' **live view of the running game's memory map**. Despite their original label suggesting "mapper state," they are actually record tables maintained by the A53's three controllers showing every memory region the current game process has mapped through the A53 subsystem.

#### File Details

| File | Size | Controller |
|---|---|---|
| `a53-ctrl-ctrl_dram_text.bin` | 140 KB | Main controller |
| `a53-ctrl-io_ctrl_dram_text.bin` | 284 KB | I/O controller |
| `a53-ctrl-mm_ctrl_dram_text.bin` | 100 KB | Memory management controller |

#### Record Structure

Each record uses a **0x178-byte stride** and contains:

| Field Offset | Type | Content | Example |
|---|---|---|---|
| +0x00 | u32 | Record ID | 0xD409, 0xD40E |
| +0x20 | char[] | Region name string | "CompositorShmPooledMem", "SysCore.elf", "mono local heap" |
| +0x40 | u64 | Mask | 0xFFFF000000000000 |
| +0x48 | u64 | Kernel VA #1 | 0xFFFFfd0f84403db0 |
| +0x50 | u64 | Kernel VA #2 | (varies) |
| various | u64 | Game-budget PAs | 0x8xxxxxxxxx range |

Approximately **19.4% of u64 values** in these files are game-budget physical addresses in the 0x8xxxxxxxxx range.

#### Cross-Controller Duplication

All three controllers share the **same record set** -- the same named regions appear across all three files. This confirms that the three A53 controllers have a unified view of the game's memory layout.

#### Security Relevance

Exposes the A53's internal view of a running game's memory map, including named region identifiers (CompositorShmPooledMem, SysCore.elf, etc.), kernel virtual addresses, and game-budget physical addresses.

#### Use In Bounty Report

Critical for correlating FPKG-decrypted buffer locations, targeting specific mapper reads, and understanding what the game process has mapped through the A53 subsystem.

---

### 4.5 `mmdriverparam` Allocation (`a53-pt-mmdriverparam-*`; content unclassified)

**File**: 1 file, 320 KB  
**PA**: 0x47F200000  
**Entropy**: H ~ 8.000 (high entropy from byte 0; classification unresolved)

#### What It Is

The name `mmdriverparam` and DWARF class `A53::ZCN::MMDriverParam` are suggestive, but no verified pointer or data-flow link identifies this capture as that class's instance or as ZCN configuration. The ZCN firmware exposes AES-XTS-related interfaces; their relationship to all A53 storage I/O is not established here.

#### Content

The file is **high entropy from byte 0**. No standard header or recognizable plaintext structure was found; encryption, compression, random fill, and other interpretations remain unresolved.

The lack of a standard header or recognizable structure does not establish monolithic encryption; compression, random fill, and other formats remain possible.

#### Security Relevance

If this allocation is eventually tied to the `MMDriverParam` class, it may describe driver parameters; the contents and any relationship to encryption policy are not currently established.

#### Decryption Requirements

No decryption method is established for this unclassified region. KMB-related interfaces exist in firmware, but this does not show that the region is encrypted with a KMB-held key or establish universal key invisibility.

---

### 4.6 EL3 Firmware Code (`a53-el3-region.bin`)

**File**: 1 file, 160 KB  
**Location**: A53 SRAM (processor-local, not host PA)  
**Entropy**: Low-Medium (executable ARM64 code + data sections)

#### What It Is

The A53's Exception Level 3 (EL3) firmware -- the **highest-privilege code** running on the ARM Cortex-A53 secure co-processor. This is the **only executable code** in the entire dump set; all other files are data regions.

This binary is **byte-identical** to the SRAM content at offsets [0:160K], which is the same code loaded in Ghidra as `a53-reconstructed.elf`.

#### Content Breakdown

| Offset Range | Content |
|---|---|
| 0x00000-0x16B17 | Code + read-only data (identical to SRAM) |
| 0x16B18-0x16FFF | **Runtime data** (counters/log -- differs from SRAM snapshot) |
| 0x17000-0x27257 | Code + read-only data (identical to SRAM) |
| 0x27258-0x27FFF | **Runtime data** (counters/log -- differs from SRAM snapshot) |

The two runtime-data regions (4,752 bytes total at 0x16B18-0x16FFF and 0x27258-0x27FFF) contain live counters and log entries that differ between capture snapshots, confirming they are actively written by the running firmware.

#### External Branch Targets

The EL3 code contains `BL` (Branch with Link) instructions targeting addresses **outside** the SRAM window:

| Target Address | Significance |
|---|---|
| 0x18145EC | Outside SRAM -- calls into non-resident firmware |
| 0x1871F58 | Outside SRAM -- calls into non-resident firmware |
| 0x1877038 | Outside SRAM -- calls into non-resident firmware |
| 0x41B09C | Outside SRAM -- calls into non-resident firmware |

These branch targets indicate that the 160 KB SRAM capture does not contain all code reached by those references. The destination backing and whether code is resident, loaded, encrypted, or captured elsewhere remain unresolved.

#### Analysis Status

Fully analyzed in Ghidra with **~210+ named functions**, including:
- SDBGP protocol handlers
- MMC controller initialization
- DMA ring management
- IOMMU page table setup
- ZCN crypto engine configuration
- AUTHID-based access control enforcement

#### Security Relevance

This is the trust root -- the highest-privilege code on the A53. Its control flow, access control decisions, and crypto key management define the entire security posture of the A53 subsystem.

---

### 4.7 DMA Ring Buffers (`a53-pt-rings-*`)

**File**: 1 file, 64 KB  
**PA**: 0x7F800000  
**Entropy**: Very low (nearly empty)

#### What It Is

DMA ring buffer descriptors for the command/response transport between the MMC controller and the A53 kernel. These rings carry storage I/O commands from the x86 side through the A53 and back.

#### Content

The 64 KB region is nearly empty -- only **6 nonzero u64 values** were found:

| Value | Count | Meaning |
|---|---|---|
| 0xC0000000 | 4 | Ring base address pointers |
| 0xC0010000 | 1 | Ring with offset (likely response ring) |
| 0x40000001 | 1 | Ring status/control word |

This represents the **idle state** of the command ring infrastructure. The rings are initialized but no commands were in flight at capture time.

#### Security Relevance

The ring descriptors show the DMA command transport mechanism. Active capture during storage I/O would reveal command structures, potentially including pre-encryption data buffers or key references.

#### Use In Bounty Report

Documents the command transport architecture. A targeted capture during active I/O (e.g., game loading) would yield significantly richer data.

---

### 4.8 IOMMU MMIO Registers (`a53-pt-iommummio-*`)

**File**: 1 file, 16 KB  
**PA**: 0xFDD88000  
**Entropy**: Very low (nearly empty)

#### What It Is

The IOMMU (Syshub) MMIO register space -- the hardware registers that control the address translation unit. This is the configuration interface for the same IOMMU whose page tables are captured in the `pagetable` and `pagetable2nd` files.

#### Content

Only **2 nonzero values** in the entire 16 KB:

| Offset | Value | Likely Meaning |
|---|---|---|
| +0x0018 | 0x1000 | Page table base register (4 KB alignment) |
| +0x2020 | 0x10 | Control/status register |

#### Security Relevance

The IOMMU MMIO registers control address translation policy. The sparse content suggests most translation control is done through the page tables themselves rather than through MMIO register manipulation.

---

### 4.9 MMC Trace Buffer Tail (`a53-pt-mmtrctail-*`)

**File**: 1 file, 16 KB  
**PA**: 0x0BA00000  
**Entropy**: Very low (single nonzero value)

#### What It Is

The tail pointer for the MMC trace/debug buffer. The A53's MMC controller maintains a circular trace buffer for diagnostic purposes; this region holds the write pointer indicating where the next trace entry will be written.

#### Content

A single value at offset 0:

| Offset | Value | Meaning |
|---|---|---|
| +0x0000 | 0x40000000 | Trace buffer tail pointer |

The value 0x40000000 (1 GB offset) suggests the trace buffer itself resides at a different physical address, and this region only stores the write pointer.

#### Security Relevance

Part of the A53's debug/trace infrastructure. The trace buffer itself (at the address this pointer references) would contain detailed controller operation logs if captured.

---

### 4.10 x86-Side Physical Memory Layout (`a53-physmap.txt`, `a53-physavail.txt`)

**Files**: 2 text files, 256 bytes total  
**Format**: Binary u64 (base, end) pairs

#### What It Is

The x86 (FreeBSD) side's view of physical memory, as reported by the kernel's `physmap` and `physavail` arrays. These are the same data structures the FreeBSD kernel uses to manage physical memory allocation.

#### physmap (160 bytes = 10 ranges)

The `physmap` array lists all physical memory regions visible to the x86 kernel:

| Range # | Base | End | Size |
|---|---|---|---|
| 1-10 | 0x40000 | 0x900000000 | ~36 GB total range |

This covers the entire host physical address space from 256 KB to 36 GB.

#### physavail (96 bytes = 6 ranges)

The `physavail` array lists memory ranges available for allocation (free memory):

| Range # | Top | Note |
|---|---|---|
| 1-6 | 0x34C00000 | Free memory ceiling at ~845 MB |

#### Key Finding

**Every A53 allocation we dumped falls within the physmap ranges** -- this is the fundamental reason `kernel_copyout` works. The A53's memory regions are host physical addresses that the x86 kernel can see and copy from.

The carve-outs at **0x88100000** and **0x88400000** (where the controller DRAM records live) are **absent from both physmap and physavail**. This confirms the x86-side exclusion model: these addresses are reserved for the A53 and explicitly carved out of the x86 kernel's physical memory management. The x86 kernel can still read them through dmap, but they are not managed or allocated by FreeBSD.

---

## 5. Physical Address Map

The following diagram shows all dumped regions laid out in host physical address space, from low to high:

```
Host Physical Address Space
===========================

0x06800000 +--------------------------+
           | (not captured - 2 MB)    |   MMC Private Memory
0x06A00000 +--------------------------+   PA base: 0x06800000
           | mmprivate chunks         |   6.31 MB captured
           | (zeros/poison/counters/  |
           |  high entropy; unknown)  |
0x0704FFFF +--------------------------+

0x0BA00000 +--------------------------+
           | mmtrctail (16 KB)        |   Trace tail pointer
0x0BA03FFF +--------------------------+

           ... (gap) ...

0x54000000 +--------------------------+
           | pagetable (primary)      |   IOMMU Page Tables
           | 31 chunks, contiguous    |   62 MB
           | (PTEs + poison + zeros)  |
0x57DFFFFF +--------------------------+

0x58000000 +--------------------------+
           | (not captured - 20 MB)   |   IOMMU Page Tables (2nd)
0x593FFFFF |                          |   + High-entropy span (unclassified)
0x59400000 +--------------------------+   170 MB captured
           | pagetable2nd chunks      |
           | (PTEs, low range)        |
0x5B1FFFFF +--------------------------+
           | (gap - 2 MB)             |
0x5B400000 +--------------------------+
           | HIGH-ENTROPY SPAN (~60 MB)|
           | identity unresolved      |
0x603FFFFF +--------------------------+
           | mixed PTE-like/high-H    |
0x63FFFFFF +--------------------------+

0x7F800000 +--------------------------+
           | rings (64 KB)            |   DMA Ring Descriptors
0x7F80FFFF +--------------------------+

           ... (gap to >4 GB) ...

0x47F200000+-------------------------+
           | mmdriverparam (320 KB)   |   allocation label only
           | 100% high entropy        |   (Unknown)
0x47F24FFFF+-------------------------+

           ... (G6 virtual space) ...

G6 0x88400000+                            Controller DRAM
           | ctrl-ctrl_dram_text      |   (G6 addresses,
           | ctrl-io_ctrl_dram_text   |    not host PA)
           | ctrl-mm_ctrl_dram_text   |
           +-------------------------+

0xFDD88000 +--------------------------+
           | iommummio (16 KB)        |   IOMMU MMIO Registers
0xFDD8BFFF +--------------------------+

SRAM (local)+-------------------------+
           | el3-region (160 KB)      |   EL3 Firmware Code
           +-------------------------+   (processor-local)
```

---

## 6. High-Entropy Regions Summary (classification unresolved)

Three prominent high-entropy regions were identified in the dump set; their identities and transforms are unresolved:

| Region | Size | Classification | Entropy | Attribution |
|---|---|---|---|---|
| pagetable2nd high-entropy span | ~60 MB | Unknown | H = 7.996-8.000 | No producer/consumer or key-slot link established |
| mmprivate high-entropy span | ~2.7 MB | Unknown | H ~ 8.000 | No producer/consumer or key-slot link established |
| mmdriverparam (entire file) | 320 KB | Unknown | H ~ 8.000 | Content identity and transform unresolved |

**Total high-entropy data in these spans**: ~63 MB (~26% of the dump set). Entropy alone does not classify it as encrypted.

### Candidate Encryption Mechanism: ZCN AES-XTS (not attributed to these spans)

The firmware exposes a ZCN cryptographic pipeline that includes AES-XTS, but the available evidence does not link these captured spans to its input or output. The following is a candidate mechanism, not a classification of the dump data:

1. The **ZCN crypto engine** (a hardware accelerator on the A53) implements AES-XTS mode encryption
2. KMB (Key Management Block) interfaces appear in the firmware; the reviewed evidence does not establish every key's storage or readback behavior
3. A complete key provisioning path and whether key material is ever software-visible remain unresolved
4. No matching AES key schedules were found by the documented scan; this does not classify the high-entropy spans or prove keys never appear in software-accessible memory

### What Would Be Needed to Decrypt

| Approach | Method | Feasibility |
|---|---|---|
| KMB extraction | Hardware attack on key storage registers | Requires physical silicon-level access |
| ZCN oracle | Use the crypto engine itself to decrypt via AUTHID manipulation | Requires gaining a privileged AUTHID (the current research vector) |
| Key derivation | Reconstruct keys from known-plaintext/ciphertext pairs | No known-plaintext pairs available; AES-XTS is resistant to this |

Using the ZCN engine as a decryption oracle is a possible research path, conditional on independently establishing command access, key-slot selection, and observable output. The cited TMR field alone does not establish those conditions.

---

## 7. Cross-References

This inventory document relates to several companion analysis documents:

| Document | Relationship |
|---|---|
| [A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md](A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md) | Entropy measurements and content-classification limits for the dump regions |
| [A53_ZCN_CRYPTO_ENGINE_EN.md](A53_ZCN_CRYPTO_ENGINE_EN.md) | ZCN crypto interfaces and the evidence limits on attributing dump content or key behavior |
| [A53_FLASH_STORAGE_ARCHITECTURE_EN.md](A53_FLASH_STORAGE_ARCHITECTURE_EN.md) | IOC firmware interfaces and storage-flow hypotheses; no proven producer link to the high-entropy captures |
| [A53_KERNEL_INTERFACE_MAP_EN.md](A53_KERNEL_INTERFACE_MAP_EN.md) | SDBGP protocol documentation -- the transport layer used to perform these captures via /dev/mp4/dump |
| [A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md](A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md) | Master physical address map for both x86 and A53 sides, showing where every region lives in the unified address space |
| [X86_A53_RAM_ACCESS_MODEL_EN.md](X86_A53_RAM_ACCESS_MODEL_EN.md) | Analysis of physmap/physavail data, explaining the dmap-based kernel_copyout mechanism and the x86-side exclusion model for A53 memory |
| [A53_CAMPAIGN_STATE_20261116_EN.md](A53_CAMPAIGN_STATE_20261116_EN.md) | Current campaign status including the AUTHID/TMR research vector that could unlock ZCN crypto oracle access |
| [A53_SECURITY_FINDINGS_EN.md](A53_SECURITY_FINDINGS_EN.md) | Security-relevant findings from firmware analysis, including AUTHID-based access control and DVM/SDP control mechanisms |

---

## 8. Appendix: File Sizes Reference

Complete listing of all 130 files with exact byte counts:

| Filename | Bytes | Human |
|---|---|---|
| `a53-ctrl-ctrl_dram_text.bin` | 143,360 | 140 KB |
| `a53-ctrl-io_ctrl_dram_text.bin` | 290,816 | 284 KB |
| `a53-ctrl-mm_ctrl_dram_text.bin` | 102,400 | 100 KB |
| `a53-el3-region.bin` | 163,840 | 160 KB |
| `a53-physavail.txt` | 96 | 96 B |
| `a53-physmap.txt` | 160 | 160 B |
| `a53-pt-iommummio-00000000.bin` | 16,384 | 16 KB |
| `a53-pt-mmdriverparam-00000000.bin` | 327,680 | 320 KB |
| `a53-pt-mmprivate-00200000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00400000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00600000.bin` | 2,097,152 | 2 MB |
| `a53-pt-mmprivate-00800000.bin` | 327,680 | 320 KB |
| `a53-pt-mmtrctail-00000000.bin` | 16,384 | 16 KB |
| `a53-pt-pagetable-00000000.bin` .. `-03c00000.bin` | 2,097,152 each | 2 MB each (x31) |
| `a53-pt-pagetable2nd-01400000.bin` .. `-0be00000.bin` | 2,097,152 each | 2 MB each (x85) |
| `a53-pt-rings-00000000.bin` | 65,536 | 64 KB |
| **Total** | **251,015,424** | **239.39 MB** |
