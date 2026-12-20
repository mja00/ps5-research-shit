# A53 Secure Processor — Security Findings Report

**Target**: PlayStation 5 A53 (Aeolia/Belize) Secure Co-Processor Firmware 13.60  
**Analysis basis**: EL3 live SRAM dump + DRAM HW dump + DWARF symbols (FW 01.00)  
**Date**: 2026-11-17  
**Classification**: Bug Bounty Report — Security Analysis

---

## Executive Summary

Analysis of the PS5 A53 secure co-processor firmware (13.60) through a live EL3
SRAM dump, DRAM hardware dumps, and cross-reference with DWARF debug symbols from
firmware 01.00 reveals the complete security architecture of the A53's three main
subsystems: **MMC** (Memory Management Controller / IOMMU), **IOC** (IO
Controller / NVMe flash), and **ZCN** (Zcrypt/Compression engine / crypto). Over
125 functions were decompiled and named, plus 50+ ZCN DWARF functions cataloged,
exposing the authorization model, DMA protections, address translation mechanisms,
hardware register interfaces, and the full flash encryption pipeline. Four distinct
AUTHID authorization gates were identified across MMC and IOC subsystems (2 each),
and the ZCN crypto engine's PASID-based isolation mechanism was fully analyzed.

The A53 runs at ARM Exception Level 3 (EL3) — the highest privilege level — and
serves as the security gatekeeper between the x86 host CPU and GPU hardware
resources. All GPU memory mappings and NVMe flash operations pass through it.

### Severity Summary

| # | Finding | Severity | Category |
|---|---------|----------|----------|
| S-01 | Unified AUTHID authorization — single identity gates IOMMU + NVMe | **High** | Access Control |
| S-04 | IOMMU PTE poison — TOCTOU race between Stage 3 and Stage 5 (phys page UAF) | **High** | Memory Safety |
| S-10 | Shared softc — no integrity protection, single corruption = full access | **High** | Architecture |
| S-03 | DMA write range validation — bit 48 bypass flag | **Medium** | Input Validation |
| S-05 | IOC flash range validation — config flag master switch | **Medium** | Input Validation |
| S-07 | 500ms engine timeout — panic handler in writable DRAM (code exec path) | **Medium** | Availability |
| S-02 | Firmware DMA address transform — conditional XOR of bit 19 | Informational | Address Translation |
| S-06 | NVMe hardware register map — complete MMIO catalog | Informational | Hardware Interface |
| S-08 | Dual DMA write paths — metadata vs data address separation | Informational | DMA Architecture |
| S-09 | 26-bit channel bitmap — static, no revocation | Informational | Design Observation |
| S-11 | Unbounded hash table collision chain walk (MMC + IOC) | **Medium** | Availability |
| S-12 | Non-atomic SRAM cache ref count — race on decrement | **Medium** | Memory Safety |
| S-13 | Audit log suppression via AUTHID capability flags | **Medium** | Accountability |
| S-14 | Privileged DMA mapping bypasses all address validation | Informational | DMA Architecture |
| S-15 | ZCN crypto PASID bypass via command bit 26 | **High** | Access Control |
| S-16 | ZCN request ID configuration zeroed at initialization | **Medium** | Configuration |
| S-17 | Illegal Key Management Block access is recoverable | **Medium** | Crypto Key Mgmt |
| S-18 | SHA-256 used for flash integrity despite "SHA-3" naming | Informational | Crypto Design |

**4 High / 8 Medium / 6 Informational**

---

## Table of Contents

1. [Finding S-01: Unified AUTHID Authorization Model](#s-01)
2. [Finding S-02: Firmware DMA Address Transform — Scope and Limits](#s-02)
3. [Finding S-03: DMA Write Range Validation Bypass Vector](#s-03)
4. [Finding S-04: IOMMU PTE Poison Value — Stale TLB Risk](#s-04)
5. [Finding S-05: IOC Flash Range Validation](#s-05)
6. [Finding S-06: NVMe Controller Hardware Register Exposure](#s-06)
7. [Finding S-07: 500ms Engine Timeout — DoS to Panic Path](#s-07)
8. [Finding S-08: Dual DMA Write Paths — Metadata vs Data](#s-08)
9. [Finding S-09: 26-Bit Channel Permission Bitmap — Static Authorization](#s-09)
10. [Finding S-10: Shared softc Structure Layout Across Subsystems](#s-10)
11. [Finding S-11: Unbounded Hash Table Collision Chain Walk](#s-11)
12. [Finding S-12: Non-Atomic SRAM Cache Ref Count — Race on Decrement](#s-12)
13. [Finding S-13: Audit Log Suppression via AUTHID Capability](#s-13)
14. [Finding S-14: Privileged DMA Mapping Without Address Validation](#s-14)
15. [Finding S-15: ZCN Crypto PASID Bypass via Command Bit 26](#s-15)
16. [Finding S-16: ZCN Request ID Configuration Zeroed](#s-16)
17. [Finding S-17: Illegal KMB Access Is Recoverable](#s-17)
18. [Finding S-18: SHA-256 Used Despite "SHA-3" Naming](#s-18)
19. [Architecture Overview](#architecture)
20. [Hardware Register Catalog](#hw-registers)
21. [Methodology](#methodology)

---

<a id="s-01"></a>
## S-01: Unified AUTHID Authorization Model

**Severity**: High  
**Category**: Access Control Architecture  
**Functions**: `authid_gate_cmd_dispatch` (0x04C02458), `MMC_completionAuthidGate` (0x04C02328), `IOC_authidGatedFlashDispatch` (0x04C19124), `IOC_executePipelineLoop` (0x04C19254)

### Description

Both the MMC (IOMMU) and IOC (NVMe flash) subsystems enforce access control through
a shared AUTHID-based authorization model. The AUTHID is captured from the
requesting process's `ucred+0xBC` at device-open time and stored in the `softc`
structure. All subsequent operations are gated against this identity.

### Mechanism

```
softc structure layout (shared between MMC and IOC):
  +0x4B0: uint64  — 26-bit channel permission bitmap (& 0x3FFFFFF)
  +0x4B8: uint64  — AUTHID / capability flags

MMC Authorization Gate (authid_gate_cmd_dispatch, 0x04C02458):
  authid = *(softc + 0x4B8)        // captured at open()
  bitmap = *(softc + 0x4B0)        // per-process channel bitmap
  
  // DVM (Distributed Virtual Memory) and SDP control is
  // deterministic function of AUTHID:
  dvm_control = f(authid)
  sdp_control = f(authid)
  
  // Per-channel gate:
  if ((1 << channel) & bitmap) == 0: DENY command

IOC Authorization Gate (IOC_authidGatedFlashDispatch, 0x04C19124):
  channel   = (param >> 27) & 0x1F     // 5-bit channel index
  bitmap    = *(obj + 0x4B0) & 0x3FFFFFF
  cap_flags = *(obj + 0x4B8)
  
  // Capability check: 0x1000 = flash-read, 0x2000 = flash-write
  required = (param & 0x200) ? 0x2000 : 0x1000
  
  if (required & cap_flags) == 0: DENY
  if ((1 << channel) & bitmap) == 0: DENY

MMC Completion Gate (MMC_completionAuthidGate, 0x04C02328):
  // Called as callback from MMC_processDmaCompletions
  channel = (completion_word >> 27) & 0x1F
  direction = (completion_word & 0x200) ? WRITE : READ
  
  cap_required = direction ? 0x2000 : 0x1000
  if (cap_required & *(softc + 0x4B8)) == 0: DENY
  if ((1 << channel) & *(softc + 0x4B0) & 0x3FFFFFF) == 0: DENY
  
  // Note: SAME check on BOTH submit (dispatch) and complete paths
```

### Security Implications

1. **Single point of identity**: The AUTHID captured at device open is the sole
   identity for all subsequent authorization decisions across both subsystems.
   Compromise of the AUTHID grants access to both IOMMU mappings AND flash I/O.

2. **Static bitmap**: The 26-bit permission bitmap at `softc+0x4B0` is set once
   and not revoked during the session. There is no dynamic re-evaluation.

3. **Deterministic control**: DVM/SDP control values are deterministic functions
   of the AUTHID — if the AUTHID-to-control mapping function is known, any
   AUTHID's access scope can be predicted.

4. **Dual subsystem access**: A single compromised `softc` structure would grant
   the attacker both GPU memory mapping capability AND NVMe flash read/write.

5. **Defense-in-depth with shared weakness**: AUTHID is checked on both the
   command submit path (`authid_gate_cmd_dispatch`) and the completion callback
   path (`MMC_completionAuthidGate`). However, both gates read the same
   unprotected `softc+0x4B0/0x4B8` fields with no locking or integrity
   verification. If the softc is corrupted between dispatch and completion,
   the two gates may reach inconsistent authorization decisions (TOCTOU).

### Evidence

- MMC dispatch gate at `authid_gate_cmd_dispatch` (el3_dump 0x102458 / SRAM 0x04C02458)
- MMC completion gate at `MMC_completionAuthidGate` (SRAM 0x04C02328) — **NEW**
- IOC gate confirmed at `IOC_authidGatedFlashDispatch` (SRAM 0x04C19124)
- IOC pipeline gate confirmed at `IOC_executePipelineLoop` (SRAM 0x04C19254)
- Bitmap mask `& 0x3FFFFFF` identical in all gates
- Same `softc` offsets (+0x4B0, +0x4B8) used in all gates
- 4 total AUTHID gates found: 2 MMC (dispatch + completion), 2 IOC (dispatch + pipeline)

---

<a id="s-02"></a>
## S-02: Firmware DMA Address Transform — Scope and Limits

**Severity**: Informational (obfuscation, not a security boundary)  
**Category**: Address Translation  
**Functions**: `MmControllerPipelineRwRing_issueDmaRead` (0x04C0C168), `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294)

### Description

The analyzed A53 firmware DMA helper paths conditionally XOR bit 19 in the
address value submitted to the DMA path. This is a firmware-side address
transform in those call paths; it is not evidence that DRAM contents are
scrambled/encrypted at rest or that x86 CPU reads use the transform.

### Mechanism

```
Firmware DMA address transform (observed in 4 functions):

  if (physical_addr >> 19) >= 0x99:
      scrambled_addr = physical_addr ^ 0x80000    // XOR bit 19
  else:
      scrambled_addr = physical_addr               // no change

Threshold: 0x99 << 19 = 0x04C80000
  → Address values at/above ~0x04C80000 enter the transformed path
  → The bit-19 XOR is part of the analyzed DMA helper code
  → This condition does not classify bytes returned by x86 `kernel_copyout()`
```

### Security Implications

1. **Trivially reversible**: XOR with a fixed constant provides no meaningful
   security against an attacker who has read the firmware.

2. **Threshold-based**: The 0x99 threshold creates a predictable boundary —
   addresses below the threshold are unscrambled, those above are XOR'd.

3. **Data-only scrambling**: The direct DMA write path (`dma_write_direct`,
   0x04C0C348) skips scrambling entirely for page table metadata writes,
creating two address-handling paths for those firmware DMA operations.

### Evidence

- Scrambling confirmed in `dma_read_scrambled`, `dma_write_scrambled`,
  `dma_read_error_track`, `page_range_dma_init`
- Direct path confirmed in `dma_write_direct` (0x04C0C348) — calls
  DRAM 0x0051BE34 instead of 0x0051B000
- No evidence in this analysis shows the transform applied to x86 direct-map
  reads or to the `a53-ctrl-*`/`mmdriverparam` dump contents.

---

<a id="s-03"></a>
## S-03: DMA Write Range Validation Bypass Vector

**Severity**: Medium  
**Category**: Input Validation  
**Functions**: `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294), `MmControllerPipelineRwRing_issueDmaWriteDirect` (0x04C0C348)

### Description

DMA write operations enforce a physical address range check that restricts writes
to [0x04000000, 0xFC000000]. However, a special flag bit (bit 48) bypasses the
range check entirely.

### Mechanism

```
DMA Write Range Validation:

  if (addr & 0xFFFF000000000000) == 0x1000000000000:
      // BIT 48 SET → BYPASS range check, allow write
      proceed_with_dma_write()
      
  else if (addr + size < 0xFC000001) AND (addr >> 0x1A != 0):
      // Normal range: [0x04000000, 0xFC000000]
      proceed_with_dma_write()
      
  else:
      return 0xFFFFFFFF   // DENIED
```

### Security Implications

1. **Bit 48 bypass**: Setting bit 48 of the address (`0x0001XXXXXXXXXXXX`)
   bypasses the [0x04000000, 0xFC000000] range restriction. The origin and
   intended purpose of this flag needs investigation — it may be a privileged
   DMA mode for internal operations.

2. **SRAM exclusion**: Addresses below 0x04000000 (which includes the A53 SRAM
   at 0x04C00000 in the host PA space... see note) are excluded by the
   `addr >> 0x1A != 0` check. However, the SRAM region as seen by the A53's
   own address space starts at 0x04C00000 which IS within the allowed range.
   The validation operates on the target physical address, not the A53 VA.

3. **Upper bound**: The 0xFC000000 ceiling excludes the top of the 4GB address
   space (0xFC000000-0xFFFFFFFF), which likely contains MMIO registers.

### Evidence

- Range validation confirmed identical in both `dma_write_scrambled` (0x10C294)
  and `dma_write_direct` (0x10C348)
- DMA read has NO range restriction — only writes are range-checked
- Reference count enforcement at descriptor+0x2E (writes) and descriptor+0x0E
  (reads) prevents use-after-free of DMA descriptors

---

<a id="s-04"></a>
## S-04: IOMMU PTE Poison Value — Stale TLB Risk

**Severity**: High (TOCTOU in IOMMU — physical page use-after-free)  
**Category**: Memory Safety  
**Functions**: `MmPipelineApp_updateUnmap` (0x04C15AD8), `iommu_2ndlvl_pt_mapper` (0x04C06640)

### Description

When IOMMU page table entries (PTEs) are freed during unmap operations, they are
overwritten with a **poison value** `0xC8000000000486`. This poison is detected
by subsequent operations to prevent double-free, but does NOT prevent stale TLB
entries from being used if TLB invalidation fails or is delayed.

### Mechanism

```
PTE Lifecycle:
  1. MAP:   PTE = physical_addr | flags        (e.g., 0x200000000000003)
  2. UNMAP: PTE = 0xC8000000000486              (poison sentinel)
  3. FREE:  PA range returned to allocator

Poison detection in unmap path:
  if (pte & 0xC8000000000007) == 0xC8000000000006:
      → ERROR 0xA7 (double-free detected)

Valid PTE formats observed:
  0x200000000000003  — Valid leaf (read/write, non-cached)
  0x200000000000103  — Cached leaf (read/write, cached)
  0x200000000002003  — Second-level table pointer
  0xC8000000000486   — POISON (freed entry)
```

### Security Implications

1. **TLB race window**: Between the PTE being poisoned and the TLB invalidation
   completing (via `MmPipelineApp_submitDvmTlbi`), a stale TLB entry could allow
   access to the freed physical page. The TLB invalidation is Stage 5 of the
   5-stage pipeline, meaning 4 stages of work occur before invalidation.

2. **Poison as valid PTE**: If the poison value `0xC8000000000486` were
   interpreted as a valid PTE (bypassing the sentinel check), it would map:
   - PA = 0 (physical address bits are zero)
   - Flags = 0x486 (specific attribute bits)
   This could create a mapping to physical address 0 with specific permissions.

3. **5-stage pipeline latency**: The unmap operation proceeds through:
   Stage 1 (PDE) → Stage 2 (PtPresent) → Stage 3 (PTE write) → 
   Stage 4 (Final work) → Stage 5 (DVM TLBI)
   
   The PTE is poisoned at Stage 3, but TLB invalidation occurs at Stage 5.
   During Stages 4-5, the old TLB entry may still be active.

### Evidence

- Poison value confirmed in decompilation of `MmPipelineApp_updateUnmap`
- 5-stage pipeline confirmed by DWARF method names and decompilation
- Double-free detection (error 0xA7) confirmed in unmap handler
- TLB invalidation at Stage 5 via `MmPipelineApp_submitDvmTlbi` (0x04C113F8)

---

<a id="s-05"></a>
## S-05: IOC Flash Range Validation

**Severity**: Medium  
**Category**: Input Validation  
**Functions**: `IOC_validateFlashRange` (0x04E28398)

### Description

The IOC subsystem validates flash access ranges before issuing NVMe commands.
The validation enforces page-aligned boundaries and a maximum range size, but
relies on a configuration flag that could be manipulated.

### Mechanism

```
IOC Flash Range Validation (IOC_validateFlashRange, 0x04E28398):

  config_byte = *(obj + 0x3EDC)
  
  if (config_byte & 0x4) == 0:
      return DENY                // Flash access disabled
  
  // Page boundary check: must be 0x3FFF-aligned (16 KiB pages)
  if (offset & 0x3FFF) != 0:
      return DENY                // Misaligned access
  
  // Range size check
  if (0x3FFFF + size) >= 0x40000:
      return DENY                // Exceeds maximum range (256 KiB)
  
  return ALLOW
```

### Security Implications

1. **Configuration flag**: Bit 2 of `obj+0x3EDC` acts as a master switch for
   flash access. If this byte can be corrupted (e.g., via a DRAM write
   primitive), all flash range validation can be bypassed.

2. **16 KiB alignment**: Flash operations must be page-aligned (0x3FFF boundary),
   preventing sub-page access patterns that could leak cross-page data.

3. **256 KiB maximum**: Individual operations are capped at 256 KiB (0x40000
   bytes), limiting the blast radius of any single unauthorized read/write.

### Evidence

- Validation confirmed in decompilation of `IOC_validateFlashRange` (0x04E28398)
- 16 KiB page size matches IOMMU page granularity
- NSID partition management uses separate 17-bit bitmaps at obj+0x11E0

---

<a id="s-06"></a>
## S-06: NVMe Controller Hardware Register Exposure

**Severity**: Informational  
**Category**: Hardware Interface  
**Functions**: `IOC_nvmControllerEnable` (0x04C16994), `IOC_execute` (0x04C18710), `IOC_processNvmCompletions` (0x04C184D0), `IOC_updateForNvmIoCompletions` (0x04C185F0)

### Description

The A53 firmware directly accesses NVMe controller hardware registers through
memory-mapped I/O. The complete register map has been identified from decompilation.

### NVMe Hardware Register Map

| Register Address | Width | Function | Access |
|-----------------|-------|----------|--------|
| 0x04468800 | 32-bit | NVMe controller config register 1 | R/W |
| 0x04468804 | 32-bit | NVMe controller config register 2 | R/W |
| 0x04468808 | 32-bit | NVMe controller config register 3 | R/W |
| 0x0446880C | 32-bit | NVMe controller config register 4 | R/W |
| 0x04468810 | 32-bit | NVMe controller status | Read |
| 0x04468814 | 32-bit | NVMe controller config register 5 | R/W |
| 0x02060018 | 32-bit | NVMe completion queue head index | Read |
| 0x020C7000 | 32-bit | NVMe IO completion counter 1 | Read |
| 0x02060010 | 32-bit | NVMe IO completion counter 2 | Read |
| 0x02290298 | 32-bit | NVMe IO completion counter 3 | Read |

### NVMe Controller Enable Sequence

```
IOC_nvmControllerEnable (0x04C16994):

  if (enable_flag & 1):
      *(0x04468800) = config_value
      *(0x04468808) = status_value
      *(0x0446880C) = flags
      *(0x04468810) = control
      *(0x04468814) = ext_config
  else:
      *(0x04468804) = disable_config
```

### Security Implications

These registers are accessed directly from A53 SRAM code (EL3). The register
addresses are in the Syshub TLB mapped space, meaning they are accessible only
from the A53. However, any code execution primitive on the A53 at EL3 would have
direct access to enable/disable the NVMe controller and manipulate completion
queues.

---

<a id="s-07"></a>
## S-07: 500ms Engine Timeout — DoS to Panic Path

**Severity**: Medium (panic handler in writable DRAM — code execution escalation)  
**Category**: Availability  
**Functions**: `engine_polling_loop` (0x04C0C9B8)

### Description

The main engine polling loop implements a 500ms hardware watchdog. If the
completion counters do not advance within 500ms, the firmware falls through to
a DRAM panic handler.

### Mechanism

```
engine_polling_loop (0x04C0C9B8):

  while (true):
      timer = read_hw_timer_64()         // 0x02010058/5C
      
      status = *(0x02002000)             // Engine status
      dma_status = *(0x02001000)         // DMA status
      
      // Process completions...
      completion_count = min(
          *(0x020C7000),                 // CQ 1
          *(0x02060010),                 // CQ 2
          *(0x02290298)                  // CQ 3
      )
      
      // Update doorbell
      *(0x02060018) = new_head
      
      // Check error flags
      if *(0x022902F8) & 0x800C0000:
          handle_error()
      
      // 500ms timeout
      if (current_time - start_time) > 500ms:
          → DRAM panic handler (0xFB622C68)
```

### Security Implications

1. **Denial of service**: If an attacker can prevent the completion counters
   from advancing (e.g., by blocking NVMe completions or corrupting the
   completion queue), the engine will panic within 500ms.

2. **Panic handler in DRAM**: The fallback handler is at DRAM address
   0xFB622C68. If DRAM is writable (via the DMA write primitive), the panic
   handler itself could be replaced, turning a DoS into code execution.

3. **Three-way sync**: The minimum of three completion counters means ALL
   three must advance — blocking any one counter triggers the timeout.

---

<a id="s-08"></a>
## S-08: Dual DMA Write Paths — Metadata vs Data Separation

**Severity**: Informational (architectural observation)  
**Category**: DMA Architecture  
**Functions**: `MmControllerPipelineRwRing_issueDmaWrite` (0x04C0C294), `MmControllerPipelineRwRing_issueDmaWriteDirect` (0x04C0C348)

### Description

The firmware maintains two distinct DMA write paths with different address
transformation behavior:

| Path | Function | Address Transform | DRAM Handler | Purpose |
|------|----------|------------------|--------------|---------|
| Scrambled | 0x04C0C294 | XOR bit 19 when addr>>19 >= 0x99 | 0x0051B000 | Data writes |
| Direct | 0x04C0C348 | None (passthrough) | 0x0051BE34 | Page table metadata |

### Security Implications

1. **Separate DRAM handlers**: The two paths call different DRAM-resident
   functions (0x0051B000 vs 0x0051BE34), suggesting they may have different
   permission checking or logging.

2. **Metadata writes bypass scrambling**: Page table updates use the direct
   path, meaning IOMMU PTEs are written to their true physical addresses
   without XOR transformation.

3. **Potential confusion**: If an attacker could redirect a metadata write
   through the scrambled path (or vice versa), the address would be incorrect,
   potentially corrupting page tables or writing data to unintended locations.

---

<a id="s-09"></a>
## S-09: 26-Bit Channel Permission Bitmap — Static Authorization

**Severity**: Informational (design choice, not a vulnerability)  
**Category**: Resource Management  
**Functions**: `authid_gate_cmd_dispatch` (0x04C02458), `IOC_authidGatedFlashDispatch` (0x04C19124)

### Description

Both MMC and IOC subsystems use a 26-bit channel permission bitmap at
`softc+0x4B0`. The bitmap supports up to 26 independent channels, with each
bit controlling access to one channel.

### Mechanism

```
Channel Authorization:
  bitmap = *(softc + 0x4B0) & 0x3FFFFFF    // 26-bit mask
  
  if ((1 << channel_id) & bitmap) == 0:
      DENY operation
```

### Security Implications

1. **26 channels maximum**: The 26-bit mask limits the system to 26 channels.
   The 6-channel per-pipeline-stage pattern observed in MMC uses only 6 of 26
   available channels.

2. **Bitmap not revokable**: Once set, the bitmap is not dynamically revoked.
   The only way to change permissions is to close and reopen the device.

3. **All-or-nothing per channel**: Each channel is either fully accessible or
   fully denied — there is no per-operation granularity within a channel.

4. **IOC extends capability check**: The IOC adds capability flags (0x1000
   for read, 0x2000 for write) at `obj+0x4B8`, providing operation-type
   granularity that MMC lacks.

---

<a id="s-10"></a>
## S-10: Shared softc Structure Layout Across Subsystems

**Severity**: High  
**Category**: Architecture  
**Functions**: All authorization gate functions

### Description

The MMC and IOC subsystems share the same `softc` structure layout for security-
critical fields. This means a single memory corruption targeting the `softc`
structure can compromise authorization for BOTH subsystems simultaneously.

### Shared Layout

```
softc (confirmed shared offsets):
  +0x4A8: Executing command bitmap (11-bit, 0x7FF mask)
  +0x4B0: Channel permission bitmap (26-bit, 0x3FFFFFF mask)
  +0x4B8: AUTHID / capability flags
  +0x4D0: Channel active bitmap
  +0x4D8: NVMe completion ring state
  +0x4EC: NVMe completion base address
  +0x4FC: Configuration parameter
  +0x504: Configuration parameter 2
  +0x508: Error/audit context
```

### Security Implications

1. **Single corruption target**: Corrupting 8 bytes at `softc+0x4B0` (setting
   all 26 bits) would grant access to all channels in both MMC and IOC.

2. **Capability escalation**: Modifying `softc+0x4B8` to include both 0x1000
   and 0x2000 flags would grant both read and write access to NVMe flash.

3. **No integrity protection observed**: The `softc` structure resides in
   writable memory with no HMAC, checksum, or other integrity verification
   observed in the decompiled code.

---

<a id="s-11"></a>
## S-11: Unbounded Hash Table Collision Chain Walk

**Severity**: Medium  
**Category**: Availability / Denial of Service  
**Functions**: `MMC_hashTableLookup` (0x04C00280), `IOC_hashTableLookup` (0x04C17280), `IOC_hashTableRemove` (0x04C173B0), `IOC_hashTableFind` (0x04C172F4)

### Description

Both MMC and IOC subsystems implement hash tables for mapping ring entry keys to
values. The collision chain traversal in all lookup, find, and remove operations
uses unbounded loops with no iteration limit and no cycle detection. A circular
chain — caused by memory corruption, fault injection, or adversarial insertion
patterns — would hang the A53 EL3 processor indefinitely.

### Mechanism

```c
// MMC_hashTableLookup (0x04C00280) — IDENTICAL pattern in IOC_hashTableLookup
do {
    entry = *(table_base + index * 8);
    index = bucket_count + (entry >> 48);    // follow chain link
} while ((int)entry != search_key && entry >> 48 != 0xFFFF);

// IOC_hashTableRemove (0x04C173B0) — even worse:
do {
    // ... traverse chain ...
} while (true);   // only exits via return statements
```

### Attack Scenario

1. Memory corruption (e.g., via S-04 PTE TOCTOU or S-10 softc corruption) modifies
   a hash table chain link to point back to an earlier entry, forming a cycle.
2. The next lookup for a key not in the cycle enters the `do-while` loop.
3. The loop never encounters 0xFFFF (end-of-chain) or the target key.
4. The A53 hangs at EL3, blocking ALL IOMMU and NVMe operations.
5. The GPU and host CPU lose access to memory mapping and flash I/O.

### Evidence

- `MMC_hashTableLookup` at 0x04C00280: `do { ... } while (key != match && next != 0xFFFF)`
- `IOC_hashTableLookup` at 0x04C17280: identical pattern
- `IOC_hashTableRemove` at 0x04C173B0: `do { ... } while (true)` with only `return` exits
- Chain links encoded in upper 16 bits of 64-bit entries (`entry >> 48`)
- Hash function called through function pointer (`*(code *)*param_1`) — pointer corruption
  would cause all keys to hash to one bucket, maximizing chain length

---

<a id="s-12"></a>
## S-12: Non-Atomic SRAM Cache Ref Count — Race on Decrement

**Severity**: Medium  
**Category**: Memory Safety / Race Condition  
**Functions**: `IOC_sramCacheRefDecrement` (0x04E284C8), cleanup `FUN_04e55928` (0x04E55928)

### Description

The IOC subsystem's SRAM cache uses a 7-bit reference count (bits 0–6 of a byte,
bit 7 is a flag) for cache entry lifetime management. The decrement operation
(`IOC_sramCacheRefDecrement`) performs a non-atomic read-modify-write sequence.
If an interrupt fires between the read and write, the ref count can be corrupted,
leading to use-after-free or double-free of cache entries.

### Mechanism

```c
// IOC_sramCacheRefDecrement (0x04E284C8)
byte *pbVar2 = (byte *)(param_1 + param_2 + 4);
byte bVar1 = *pbVar2;                    // READ ref count
if ((bVar1 & 0x7F) != 0) {
    if (bVar1 == 0x81) {                 // flag + last ref
        FUN_04e55928(param_1, param_2);  // cleanup / free
    } else {
        *pbVar2 = bVar1 - 1;            // WRITE decremented — NOT ATOMIC
    }
}
```

### Race Scenarios

1. **Double-free**: Two concurrent paths read `bVar1 = 0x81`. Both call
   `FUN_04e55928`, freeing the entry twice. The cleanup function zeroes the
   entry and updates a management bitmap with no re-entrancy guard.

2. **Ref count leak**: Two concurrent decrements from count=2 both read 2,
   both write 1. Result: ref count is 1 instead of 0. Entry is never freed.

3. **7-bit overflow**: Maximum ref count is 127 (0x7F). If more than 127
   references are taken (through rapid allocation), the count wraps to 0,
   freeing an in-use entry.

### Evidence

- Ref count is a plain byte at `param_1 + param_2 + 4`
- No LDREX/STREX (exclusive load/store) or other atomic operations observed
- No spinlock or disable-interrupts wrapper around the decrement
- `FUN_04e55928` modifies `param_1 + 2` (management byte) with bit manipulation
  that is also non-atomic

---

<a id="s-13"></a>
## S-13: Audit Log Suppression via AUTHID Capability Flags

**Severity**: Medium  
**Category**: Accountability / Logging  
**Functions**: `authid_gated_audit_log` (0x04C03464)

### Description

The A53 firmware's audit logging mechanism is itself gated by AUTHID capability
flags. This design allows privileged processes to operate without generating an
audit trail. Additionally, failed authorization attempts (channel bitmap mismatches)
produce no audit entry, and a flag in the softc structure can further truncate
logged command details.

### Mechanism

```c
// authid_gated_audit_log (0x04C03464)

// Gate 1: Capability bit 5 — entirely disables logging
if (((uint)*(softc + 0x4B8) >> 5 & 1) == 0) {
    return;   // NO LOG GENERATED
}

// Gate 2: Channel bitmap — unauthorized channels are not logged
if (((1 << channel) & *(softc + 0x4B0) & 0x3FFFFFF) == 0) {
    return;   // UNAUTHORIZED ACCESS NOT LOGGED
}

// Gate 3: Session ID check at softc+0x4B4
if (*(softc + 0x4B4) != -1 && local_session_id != *(softc + 0x4B4)) {
    return;   // SESSION MISMATCH NOT LOGGED
}

// Gate 4: Detail suppression flag
if ((*(byte *)(softc + 0x4A3) >> 2 & 1) != 0) {
    command_param &= 0xFFF;    // truncate to 12 bits
    sub_cmd_count = 0;         // suppress sub-command details
}
```

### Security Implications

1. **Invisible privilege escalation**: An attacker who corrupts `softc+0x4B8` to
   clear bit 5 can perform subsequent operations without any audit record.

2. **Silent unauthorized access**: When a process attempts to access a channel it
   is not authorized for (bitmap check fails), the attempt is not logged, making
   brute-force channel probing undetectable.

3. **Detail suppression**: The flag at `softc+0x4A3` bit 2, if set through
   corruption, truncates command parameters to 12 bits and zeroes the sub-command
   count, making logged entries useless for forensics.

4. **Layered suppression**: An attacker with write access to softc can combine
   clearing bit 5 at +0x4B8, setting bit 2 at +0x4A3, and manipulating +0x4B4
   to effectively eliminate all audit evidence.

---

<a id="s-14"></a>
## S-14: Privileged DMA Mapping Without Address Validation

**Severity**: Informational (by-design for privileged path)  
**Category**: DMA Architecture  
**Functions**: `dma_map_privileged` (0x04C05EC4)

### Description

The firmware contains a privileged DMA mapping function that deliberately sets
bit 48 on both source and destination addresses, bypassing the normal DMA write
range validation ([0x04000000, 0xFC000000]). This function performs no address
validation of its own, trusting the caller completely.

### Mechanism

```c
// dma_map_privileged (0x04C05EC4)
MMC_commandAllocate(
    0x10271880,                            // base register
    *(param_1 + 0x10),                     // descriptor ring
    param_3 | 0x1000000000000,             // source: bit 48 SET
    param_4 + param_3 | 0x1000000000000,   // dest: bit 48 SET (sum of src + base)
    0xE0010001,                            // command flags
    0x180000,                              // size flags
    computed_perms,                        // from param_5 field
    param_2 & 0x7FFF | 0xD6000000         // 15-bit param + command prefix
);
```

### Security Implications

1. **Bit 48 bypass documented**: This confirms S-03's finding that bit 48 bypasses
   DMA write range validation. `dma_map_privileged` is the intended consumer of
   this bypass — it needs unrestricted access for its operations.

2. **No address sanitization**: Neither `param_3` (source address) nor `param_4`
   (base address) is validated. An attacker who can reach this function through
   the command ring could map arbitrary physical memory.

3. **Integer overflow potential**: The destination is computed as `param_4 + param_3`.
   If both are large 64-bit values, the sum could wrap, mapping to an unintended
   physical address (though bit 48 is then OR'd, mitigating some scenarios).

4. **Reachability**: This function is called from the MMC command processing path,
   which is AUTHID-gated. Direct exploitation requires either a valid privileged
   AUTHID or corruption of the AUTHID gates (S-01, S-10).

---

<a id="s-15"></a>
## S-15: ZCN Crypto Engine — PASID Bypass via Command Bit 26

**Severity**: High  
**Category**: Access Control — Crypto Engine

### Description

The ZCN (Zcrypt/Compression) engine on the Titania chip handles all flash
encrypt/decrypt operations via AES-XTS, SHA-256 hashing, and CMAC authentication.
Each ZCN command carries a PASID (Process Address Space ID) for DMA address space
isolation. However, the PASID extraction function `zcnGetCommandPasid` (DWARF
0x0602D020) contains a privilege flag: **when bit 26 of the command's first dword
is set, the PASID is forced to 0** — the kernel's own PASID.

### Evidence

```c
// From zcnGetCommandPasid decompilation (DWARF 0x0602D020):
if ((cmd[0] >> 26) & 1) {
    *out_pasid = 0;  // PASID forced to kernel PASID
}
```

If an attacker can craft ZCN commands with bit 26 set (e.g., through a corrupted
pipeline command or by gaining write access to the SRAM command queue), they can
bypass PASID-based address space isolation and issue DMA operations against kernel
memory regions through the crypto engine.

### Impact

PASID isolation is the primary boundary between different command sources in the
ZCN engine. Bypassing it allows cross-address-space DMA: a command from one
context could read/write memory belonging to another. Combined with S-01 (unified
AUTHID) and the AES-XTS key management, this could allow decryption of data
belonging to other processes or the kernel itself.

---

<a id="s-16"></a>
## S-16: ZCN Request ID Configuration Zeroed at Initialization

**Severity**: Medium  
**Category**: Configuration — Crypto Engine

### Description

During `zcnDriverStartup` (DWARF 0x06033654), both `Mp4ZcnReqID_Config0`
(0x022E000C) and `Mp4ZcnReqID_Config1` (0x022E0010) registers are set to zero.
These registers are expected to control request ID filtering/validation for DMA
transactions issued by the ZCN engine. Zeroed configuration disables request ID
checking, potentially allowing any bus master to issue ZCN commands.

### Evidence

```c
// From zcnDriverStartup decompilation:
_DAT_022e000c = 0;  // Mp4ZcnReqID_Config0
_DAT_022e0010 = 0;  // Mp4ZcnReqID_Config1
```

### Impact

Without request ID filtering, the hardware does not validate the source of ZCN
command submissions at the bus level. This reduces defense-in-depth: if an attacker
gains the ability to write to the ZCN command queues in SRAM, the hardware will
not reject commands based on the requester's bus identity.

---

<a id="s-17"></a>
## S-17: Illegal Key Management Block Access Is Recoverable

**Severity**: Medium  
**Category**: Crypto Key Management

### Description

The ZCN error handler `handleAllZcnErrors` (DWARF 0x0602C9BC) treats
`kZcnError_ILLEGAL_KMB_ACCESS` as a usage error
(`kIoControllerSysError_UsageError_IllegalKmbIndex`) rather than triggering an
immediate halt. After handling the error notification, the IOC continues processing
the next command. In a secure crypto design, illegal access to the Key Management
Block should be treated as a fatal security violation requiring a full halt to
prevent key material exposure or brute-force probing.

### Evidence

In the `handleAllZcnErrors` switch statement, the ILLEGAL_KMB_ACCESS case maps to
`kIoControllerSysError_UsageError_IllegalKmbIndex` and falls through to
`handleDeviceOpSourceErrorNotifyCommand` — a notification, not a halt. Only if
the notification handler itself fails does the function fall to
`ioControllerHaltAndError`.

### Impact

An attacker who can submit ZCN commands could probe KMB key slot indices without
triggering a system halt. Each probe reveals whether a key index is valid (no error)
or invalid (ILLEGAL_KMB_ACCESS), enabling key slot enumeration. The error code also
encodes the failing address and other diagnostic information.

---

<a id="s-18"></a>
## S-18: SHA-256 Used for Flash Integrity Despite "SHA-3" Naming

**Severity**: Informational  
**Category**: Cryptographic Design

### Description

The function `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) writes
standard SHA-256 initial hash values into the ZCN engine's SRAM hash context,
not SHA-3 (Keccak) values. The IV constants (0x6a09e667, 0xbb67ae85, 0x3c6ef372,
0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19) are the FIPS 180-4
SHA-256 initialization vectors.

### Evidence

The "Sha3" in the function name is misleading. The actual hash algorithm is SHA-256,
which is cryptographically sound but older than SHA-3. This naming discrepancy may
indicate either an internal version numbering convention ("v3") or that the hardware
was designed to support SHA-3 but is configured for SHA-256 mode in production.

### Impact

No direct security impact — SHA-256 remains cryptographically secure. However, the
naming mismatch could lead to incorrect security assessments and documentation.

---

<a id="architecture"></a>
## Architecture Overview

### A53 Subsystem Architecture

```
                        PS5 A53 Secure Processor (ARM Cortex-A53, EL3)
                        ═══════════════════════════════════════════════
                                           │
                    ┌──────────────────────┴──────────────────────┐
                    │                                              │
            ┌───────▼────────┐                          ┌──────────▼─────────┐
            │  MMC Subsystem │                          │  IOC Subsystem     │
            │  (IOMMU)       │                          │  (NVMe Flash)      │
            └───────┬────────┘                          └──────────┬─────────┘
                    │                                              │
        ┌───────────┼───────────┐               ┌─────────────────┼──────────┐
        │           │           │               │                 │          │
   ┌────▼───┐  ┌───▼───┐  ┌───▼────┐    ┌─────▼─────┐  ┌───────▼──┐  ┌───▼───┐
   │5-Stage │  │DMA    │  │TLB     │    │NVMe       │  │ZCN      │  │PTDMA │
   │Pipeline│  │Engine │  │Mgmt    │    │Driver     │  │Crypto   │  │VQ    │
   └────┬───┘  └───┬───┘  └───┬────┘    └─────┬─────┘  └───┬─────┘  └───┬──┘
        │          │           │               │            │            │
        └──────────┴───────────┘               └────────────┴────────────┘
                    │                                        │
            ┌───────▼────────┐                    ┌──────────▼─────────┐
            │ AUTHID Gate    │                    │ AUTHID Gate        │
            │ softc+0x4B0   │                    │ softc+0x4B0       │
            │ softc+0x4B8   │                    │ softc+0x4B8       │
            │ 26-bit bitmap │                    │ 26-bit bitmap     │
            └───────┬────────┘                    │ + 0x1000/0x2000  │
                    │                             └──────────┬────────┘
                    │                                        │
            ┌───────▼────────────────────────────────────────▼───────┐
            │                  softc structure                       │
            │          Single point of authorization                 │
            └───────────────────────────────────────────────────────┘
```

### Address Domain Model

The A53 operates across 5 address domains:

| Domain | Range | Description |
|--------|-------|-------------|
| A53 CPU VA | 0x00100000+ | Virtual addresses used by A53 code |
| A53 G6 | 0x80000000+ | Syshub G6 bus addresses |
| Host PA | 0x000000000-0xFFFFFFFFF | x86 host physical addresses |
| IOMA | Per-mapping | IOMMU-translated GPU virtual addresses |
| NVMe LBA | Per-namespace | Flash logical block addresses |

### Syshub TLB Translation (G6 → Host PA)

29 TLB entries map the A53's view of system memory:

| TLB | G6 Address | Host PA | Size | Purpose |
|-----|-----------|---------|------|---------|
| 0x30 | 0x80000000 | 0x080000000 | 64M | SRAM main |
| 0x34-0x3B | — | 0x880000000+ | 8×64M | DRAM (512M total) |
| 0x08 | — | 0x053A00000 | 2M | IOMMU registers |
| 0x0D | — | 0x0C4000000 | 64M | Core region 1 |

**Translation limit (2026-11-17):** this table is a partial inventory, not a
decoded G6-to-host-PA map. A separate cross-reference script contains a stub
for `map_g6_to_host_pa()` and cannot validate a general ×16 rule. The hardware
probe at candidate host PA `0x800000000` returned mixed bytes, but did not
establish that it backs G6/LMA `0x80000000`. The low candidate addresses
`0x88100000` and `0x88400000` were present in the measured x86 dmap yet returned
all `0xFF`; keep these address observations distinct.

---

<a id="hw-registers"></a>
## Hardware Register Catalog

### MMC (IOMMU Engine) Registers

| Address | Register | Function | Access |
|---------|----------|----------|--------|
| 0x02002000 | Engine Status | Bit 1 = needs service | Read |
| 0x02001000 | DMA Status | Bit 1 = completion ready | Read |
| 0x02060018 | Doorbell | Command ring head pointer | R/W |
| 0x020C1000 | Config | Configuration (bit 31 extraction) | R/W |
| 0x020C7000 | Completion 1 | Completion counter (3-way sync) | Read |
| 0x02060010 | Completion 2 | Completion counter (3-way sync) | Read |
| 0x02290298 | Completion 3 | Completion counter (3-way sync) | Read |
| 0x022902F8 | Error Flags | Error/status (0x800C0000 pattern) | Read |
| 0x10271880 | Base Reg | Base register for address computation | R/W |

### IOC (NVMe Controller) Registers

| Address | Register | Function | Access |
|---------|----------|----------|--------|
| 0x04468800 | NVMe Config 1 | Controller configuration | R/W |
| 0x04468804 | NVMe Config 2 | Controller disable config | Write |
| 0x04468808 | NVMe Config 3 | Status value | Write |
| 0x0446880C | NVMe Config 4 | Flags | Write |
| 0x04468810 | NVMe Status | Controller status (read by IOC_execute) | Read |
| 0x04468814 | NVMe Config 5 | Extended config | Write |

### System Registers

| Address | Register | Function | Access |
|---------|----------|----------|--------|
| 0x02010058 | Timer LO | 64-bit hardware timer (low word) | Read |
| 0x0201005C | Timer HI | 64-bit hardware timer (high word) | Read |

---

<a id="methodology"></a>
## Methodology

### Data Sources

1. **EL3 SRAM Live Dump**: 128 KiB from 0x04C00000, captured from firmware
   13.60 at runtime via the A53 kernel library DMA read primitive.

2. **DRAM HW Dump**: 238 MB dump covering 0x04E28000+ (IOC function region)
   and 0x06000000+ (controller development text).

3. **DWARF Debug Symbols**: Full debug info from firmware 01.00
   (`a53_dwarf` / `a53_0100.elf`), containing 1858 named functions and
   159 A53-namespaced C++ classes.

### Cross-Reference Approach

Since direct address mapping between FW 01.00 and FW 13.60 is impossible,
functional equivalence was established through:

1. **Behavioral pattern matching**: parameter counts, calling conventions,
   register usage patterns
2. **Structural analysis**: class hierarchy, vtable layout, pipeline stage
   ordering within the 6-channel architecture
3. **Call graph similarity**: caller/callee relationships, dispatch table
   patterns, function pointer chains
4. **Constant matching**: hardware register addresses, magic values (e.g.,
   0x10271880, 0x54263CD0), bitmap sizes, stride values

### Tools

- **Ghidra 11.x** with MCP server for remote analysis
- **Custom a53_crossref.py** for automated symbol matching
- **a53_kernel_lib** for live dump acquisition via DMA primitives

### Analysis Scope

| Metric | Value |
|--------|-------|
| Total functions in EL3 SRAM | ~225 |
| Functions decompiled | 125+ |
| Functions named in Ghidra | 125+ |
| Sony class-qualified names | 27 (MMC) |
| IOC functions identified | 40 |
| ZCN DWARF functions cataloged | 50+ |
| DWARF classes discovered | 159 |
| Hardware registers cataloged | 26 (19 NVMe + 7 ZCN) |
| Security findings | 18 (4 High / 8 Medium / 6 Info) |

---

*This report documents security-relevant findings from static and dynamic
analysis of existing firmware dump data. No exploitation tools were developed.
All analysis is based on data legitimately acquired through bug bounty research.*
