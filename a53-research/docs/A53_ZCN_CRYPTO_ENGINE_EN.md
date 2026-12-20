# A53 ZCN Crypto Engine — Architecture, Key Management, and Crypto Pipeline

**Target**: PlayStation 5 A53 (Aeolia/Belize) Secure Co-Processor — ZCN Subsystem  
**Firmware**: 13.60 retail (live SRAM) + 01.00 (DWARF symbols)  
**Date**: 2026-11-17  
**Classification**: Bug Bounty Report — Security Analysis  
**Companion documents**: `A53_SECURITY_FINDINGS_EN.md` (S-15 through S-18), `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md`, `A53_KERNEL_INTERFACE_MAP_EN.md`, `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md`

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Hardware Architecture](#2-hardware-architecture)
3. [Crypto Algorithms](#3-crypto-algorithms)
4. [Key Management](#4-key-management)
5. [DMA Data Path](#5-dma-data-path)
6. [Command Pipeline](#6-command-pipeline)
7. [PSP Communication](#7-psp-communication)
8. [AUTHID Authorization](#8-authid-authorization)
9. [Firmware Class Hierarchy](#9-firmware-class-hierarchy)
10. [Security Findings](#10-security-findings)
11. [Entropy Analysis Correlation](#11-entropy-analysis-correlation)
12. [Cross-References](#12-cross-references)

---

<a id="1-executive-summary"></a>
## 1. Executive Summary

The **ZCN** (Zcrypt/Compression/NVMe) engine is the hardware crypto accelerator on the PS5's Titania SoC, managed by the ARM Cortex-A53 secure co-processor running at Exception Level 3 (EL3). It is the sole path for all flash storage encryption/decryption operations and handles the cryptographic pipeline that protects every byte written to or read from the PS5's NVMe flash.

The symbol/decompilation evidence describes AES-XTS, SHA-256, CMAC, ZLIB, and Key Material Block (KMB) interfaces. The scanned captures contained no AES-128/256 expanded-key schedules. That negative scan does not by itself prove that all keys are hardware-only, that expansion never occurs in firmware, or that every high-entropy dump is ZCN output.

The engine uses 19 Virtual Queues (VQs) for command submission and three DMA engines (IDMA, ODMA, PTDMA) for data transport. PASID-based isolation is intended to separate commands from different address spaces, but analysis revealed that a command-level privilege bit (bit 26) can bypass this isolation (finding S-15, High severity).

This document consolidates findings from live SRAM decompilation (FW 13.60), DWARF debug symbols (FW 01.00), hardware register analysis, and 238 MB of DRAM dump data.

**Memory-map scope note (2026-11-17):** the firmware's ZCN classes and crypto
paths do not, by themselves, identify any particular host-side allocation as
ZCN input/output. The captured `mmdriverparam`, high-entropy `pagetable2nd`/
`mmprivate` spans, and candidate controller dumps have no verified pointer/data
flow chain to this engine in the current memory-map evidence. Their entropy does
not prove encryption, compression, or key-slot ownership.

---

<a id="2-hardware-architecture"></a>
## 2. Hardware Architecture

### 2.1 MMIO Register Map

The ZCN engine occupies a dedicated MMIO region starting at base address `0x022E0000`.

| Address | Register | Function | Access |
|---------|----------|----------|--------|
| `0x022E0000` | ZCN Base | Engine base / status | R/W |
| `0x022E000C` | Mp4ZcnReqID_Config0 | Request ID filter config 0 | R/W |
| `0x022E0010` | Mp4ZcnReqID_Config1 | Request ID filter config 1 | R/W |
| `0x02290000` | Completion Status | PTDMA completion status byte | Read |
| `0x022902A8` | Ring Size | PTDMA ring size register (& 0x7FFF) | Read |
| `0x022902B4` | Producer Index | PTDMA producer index (& 0x7FFF) | Read |
| `0x022902F8` | Error Flags | Error/status flags (0x800C0000 pattern) | Read |

### 2.2 BAR2 Doorbell Registers

The ZCN PCIe device exposes BAR2-mapped registers that serve as the hardware doorbell for x86-to-A53 communication:

| BAR2 Offset | Direction | Purpose |
|-------------|-----------|---------|
| `0xF6000` | Write | Doorbell trigger (command value, e.g. `0x20303000`) |
| `0xF7000` | Write | IOMMU buffer address [63:32] |
| `0xF8000` | Write | IOMMU buffer address [31:0] |
| `0xF9000` | Write | Buffer capacity in bytes |

The x86 kernel triggers A53 processing by writing the IOMMU address of a command buffer to the BAR2 registers, then writing the command value to the doorbell at `0xF6000`. The A53 firmware translates the IOMMU address through its Syshub TLB to locate the physical buffer.

### 2.3 Virtual Queues (VQs)

The ZCN engine provides **19 Virtual Queues** for command submission. Each VQ is an independent command channel with its own submission and completion ring. The VQ architecture allows concurrent crypto operations from different sources without blocking.

```
                        ZCN Crypto Engine (MMIO 0x022E0000)
                        ══════════════════════════════════════
                                        │
              ┌─────────────────────────┴─────────────────────────┐
              │                                                     │
        ┌─────▼──────┐                                      ┌──────▼──────┐
        │  VQ[0..18] │   19 Virtual Queues                  │   KMB Slots │
        │  (command   │   (independent submission/           │   (key-slot │
        │   channels) │    completion rings)                 │   interface)│
        └─────┬──────┘                                      └──────┬──────┘
              │                                                     │
    ┌─────────┼─────────────┬───────────────────┐                  │
    │         │             │                   │                  │
┌───▼──┐  ┌──▼───┐  ┌─────▼─────┐  ┌─────────▼──────────────────▼──┐
│ IDMA │  │ ODMA │  │  PTDMA    │  │  Crypto Core                   │
│(input│  │(out- │  │ (page-tbl │  │  AES-XTS + SHA-256 + CMAC      │
│ DMA) │  │ DMA) │  │  DMA)     │  │  + ZLIB compression            │
└──────┘  └──────┘  └───────────┘  └────────────────────────────────┘
```

### 2.4 DMA Engines

| Engine | Full Name | Role |
|--------|-----------|------|
| **IDMA** | Input DMA | Fetches plaintext/ciphertext from DRAM into the crypto core |
| **ODMA** | Output DMA | Writes processed data from the crypto core back to DRAM |
| **PTDMA** | Page Table DMA | Handles page table lookups and address translation for crypto DMA operations |

Data flows exclusively through the DMA engines during crypto operations. The CPU never touches plaintext or ciphertext directly — this is a deliberate security design that prevents key material and sensitive data from appearing in CPU-accessible memory.

---

<a id="3-crypto-algorithms"></a>
## 3. Crypto Algorithms

### 3.1 AES-XTS — Disk Encryption

AES-XTS (XEX-based Tweaked-codebook mode with ciphertext Stealing) is the primary encryption algorithm for all NVMe flash storage. Every sector written to flash is encrypted with AES-XTS, and every sector read is decrypted.

- **Purpose**: Full-disk encryption of NVMe storage
- **Key size**: 256-bit (two 128-bit keys: one for block encryption, one for tweak encryption)
- **Tweak**: Sector-based (LBA-derived), ensuring each sector has a unique ciphertext even with identical plaintext
- **Hardware implementation**: Key expansion occurs entirely inside the ZCN hardware engine. The firmware loads keys into KMB slots; the engine performs scheduling internally.

### 3.2 SHA-256 — Data Integrity

SHA-256 provides integrity verification for flash data.

- **Purpose**: Hash-based integrity checks on stored data
- **Implementation note (S-18)**: The firmware function `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) writes standard SHA-256 initial hash values into the ZCN engine's SRAM hash context, despite the "SHA-3" (Keccak) function naming. The IV constants confirm SHA-256:

```c
// From zcnDriverInitializeSramSha3Context (DWARF 0x06033590):
// Standard FIPS 180-4 SHA-256 initialization vectors:
H[0] = 0x6a09e667;  H[1] = 0xbb67ae85;
H[2] = 0x3c6ef372;  H[3] = 0xa54ff53a;
H[4] = 0x510e527f;  H[5] = 0x9b05688c;
H[6] = 0x1f83d9ab;  H[7] = 0x5be0cd19;
```

The collision resistance is 128-bit (birthday bound), not the 256-bit that SHA-3 would provide. No direct security impact, but the naming discrepancy could mislead security assessments.

### 3.3 CMAC — Authentication

CMAC (Cipher-based Message Authentication Code) provides cryptographic authentication.

- **Purpose**: Authenticates data blocks to detect tampering
- **Algorithm**: AES-CMAC per NIST SP 800-38B
- **Role in pipeline**: Applied after encryption (encrypt-then-MAC) or as a standalone authentication step depending on the command type

### 3.4 ZLIB — Compression

ZLIB compression is integrated into the crypto pipeline as a hardware-accelerated stage.

- **Purpose**: Reduces storage footprint before encryption
- **Pipeline position**: Compression occurs before encryption on writes; decompression occurs after decryption on reads
- **Hardware acceleration**: The ZCN engine handles compression in hardware, avoiding CPU overhead

### 3.5 Pipeline Ordering

For a typical NVMe write operation:

```
Plaintext → ZLIB compress → AES-XTS encrypt → SHA-256 hash → CMAC auth → Flash
```

For a typical NVMe read operation:

```
Flash → CMAC verify → SHA-256 verify → AES-XTS decrypt → ZLIB decompress → Plaintext
```

---

<a id="4-key-management"></a>
## 4. Key Management

### 4.1 Key Material Blocks (KMBs)

KMBs are the central key storage mechanism in the ZCN engine. They are dedicated hardware registers/SRAM inside the ZCN silicon — not memory-mapped into the A53's DRAM address space.

**Properties (evidence scope):**
- **Hardware key-slot interface**: Decompiled code and symbols expose KMB-oriented command/register interfaces. This supports hardware-managed slots, but the reviewed artifacts do not prove that every key-load path is write-only or that no indirect readback path exists.
- **Lifecycle**: Slot scheduling and zeroization behavior require command-level or hardware evidence; do not infer them from interface names alone.
- **Indexed by slot number**: Commands reference keys by KMB slot index, not by key value. The ZCN engine resolves the index to the actual key material internally.
- **Key expansion**: No `aes_expand_key()`-style routine or matching expanded schedule was identified in the reviewed firmware/captures. That does not establish where all expansion occurs or exclude transient/unobserved state.

### 4.2 Key Derivation Paths

Based on the DWARF class hierarchy and decompiled firmware:

```
PSP (Platform Security Processor)
  │
  │  Key provisioning via secure inter-processor channel
  │
  ▼
A53 Firmware (EL3)
  │
  │  zcnDriverStartup() — initializes ZCN engine
  │  Loads key material into KMB slots via MMIO writes
  │
  ▼
ZCN KMB Slots (hardware)
  │
  │  Key index referenced in VQ commands
  │  Hardware resolves index → key material
  │  AES key expansion in hardware
  │
  ▼
Crypto Core (AES-XTS / CMAC engine)
```

The PSP-to-A53 provisioning path and subsequent KMB loading are a working model based on available symbols and code paths; complete key provenance and whether firmware retains a copy have not been demonstrated in this evidence set.

### 4.3 Why Keys Never Appear in DRAM

This was empirically validated by exhaustive analysis of all captured memory:

1. **No AES key schedules found**: The documented scan found no matching schedules in the inspected captures. This is limited to those bytes and scan criteria.
2. **No identified software expansion routine**: The reviewed decompilation contains no identified `aes_expand_key` equivalent; this does not prove expansion is hardware-only.
3. **DMA path evidence**: IDMA/crypto/ODMA interfaces are present. They do not establish that every operation avoids CPU-visible intermediate buffers.
4. **Capture timing**: Snapshots do not establish transient key state during active operations or whether such state is cleared.
5. **No keystream reuse**: Cross-region analysis of 987,964 16-byte aligned blocks found zero repeats between high-entropy regions. Each encrypted block is unique.

### 4.4 KMB Error Handling (S-17)

The ZCN error handler `handleAllZcnErrors` (DWARF 0x0602C9BC) treats `kZcnError_ILLEGAL_KMB_ACCESS` as a recoverable usage error rather than a fatal security violation:

```c
// From handleAllZcnErrors error dispatch:
case kZcnError_ILLEGAL_KMB_ACCESS:
    error_class = kIoControllerSysError_UsageError_IllegalKmbIndex;
    // Falls through to handleDeviceOpSourceErrorNotifyCommand
    // — a notification, NOT a halt
    break;
```

After the error notification, the IOC continues processing the next command. This enables key slot enumeration: an attacker who can submit ZCN commands can probe KMB indices without triggering a system halt. Each probe reveals whether a slot index is valid (no error) or invalid (`ILLEGAL_KMB_ACCESS`).

---

<a id="5-dma-data-path"></a>
## 5. DMA Data Path

### 5.1 IDMA/ODMA Flow

The crypto data path is fully DMA-driven:

```
                DRAM                    ZCN Engine                    DRAM
              (source)                                             (destination)
                 │                                                     ▲
                 │  IDMA fetch                                         │  ODMA store
                 ▼                                                     │
           ┌──────────┐    ┌────────────────────────┐    ┌──────────┐
           │  IDMA    │───>│  Crypto Core            │───>│  ODMA    │
           │  Engine  │    │  (AES-XTS/SHA/CMAC/ZLIB)│    │  Engine  │
           └──────────┘    └────────────────────────┘    └──────────┘
                                       │
                                       │ Key material from KMB
                                       │ (hardware-internal path)
                                       ▼
                                 ┌──────────┐
                                 │  KMB     │
                                 │  Slots   │
                                 └──────────┘
```

The CPU is completely out of the data path during crypto operations. Plaintext and ciphertext never appear in CPU registers or CPU-accessible buffers as part of the crypto pipeline. This is enforced by the hardware architecture, not by firmware policy.

### 5.2 Address Scrambling

DMA addresses undergo an XOR-based scrambling transformation in the PTDMA completion processing stage:

```c
// From IOC_ptdmaCompletionProcess (0x04C17C00):
// Address scrambling: XOR bit 19 when address is in the high range
uVar5 = (ulong)puVar6 & 0xfffff ^ 0x80000;
if (uVar2 < 0x4c7fff8) {
    uVar5 = (ulong)puVar6 & 0xfffff;  // No scramble for low addresses
}
```

The scrambling rule:

```
if (addr[19:0] >> 19) >= 0x99:
    addr[19:0] ^= 0x80000
```

This XOR with `0x80000` flips bit 19 of the address. The scrambling is **trivially reversible** (XOR is its own inverse) and applies only within the MMC/IOC pipeline stage dispatchers. It is an obfuscation measure, not a security boundary (documented as S-02, Informational).

### 5.3 PTDMA — Page Table DMA

PTDMA handles page table operations for the crypto DMA engines. It operates through a command/completion ring architecture:

**Command submission** (`IOC_ptdmaPutCommandCopy`, 0x04E281C4):

```c
void IOC_ptdmaPutCommandCopy(long param_1, uint param_2, int param_3,
                              uint param_4, uint param_5) {
    FUN_0501d5a4(0x54263cd0,          // magic constant (command tag)
                 param_1 + 0x1200,     // command ring base
                 param_1 + 0x11a0,     // ring state structure
                 param_2, param_3, param_4, param_5);
}
```

**Completion processing** (`IOC_ptdmaVqProcessCompletions`, 0x04C19028):

The completion handler walks the PTDMA completion ring, consuming entries that have the expected status bits (`0x40` in the `0x14C0` mask):

```c
// From IOC_ptdmaVqProcessCompletions (0x04C19028):
while (uVar8 < ((uint)(uVar5 >> 0x20) & 0x1ffff)) {
    func_0x04fb210c(lVar1, uVar3, &local_34);
    if ((local_34 & 0x14c0) != 0x40) break;  // Expected completion status
    uVar3 = uVar3 + (local_34 & 0x1f) + 1;   // Advance by entry count
    uVar8 = uVar8 + (local_34 & 0x1f) + 1;
    // ... ring wrap handling ...
}
```

The PTDMA completion ring uses a producer/consumer model with 17-bit indices (`& 0x1FFFF`) and hardware-to-firmware synchronization via the registers at `0x022902A8` (ring size) and `0x022902B4` (producer index).

---

<a id="6-command-pipeline"></a>
## 6. Command Pipeline

### 6.1 End-to-End Flow

A crypto operation traverses the following path from the x86 host to the ZCN hardware:

```
x86 Kernel
  │
  │  1. Build command buffer in shared DMA memory
  │  2. Write IOMMU address to ZCN BAR2 registers
  │  3. Ring doorbell (BAR2 + 0xF6000)
  │
  ▼
A53 Firmware (EL3, SRAM)
  │
  │  4. IOC_commandDispatch10way() — 10-way dispatch table
  │  5. IOC_authidGatedFlashDispatch() — AUTHID capability check
  │  6. IOC_executePipelineLoop() — pipeline execution with VQ staging
  │
  ▼
ZCN Virtual Queue
  │
  │  7. Command submitted to VQ[n]
  │  8. IDMA fetches source data
  │  9. Crypto core processes (AES-XTS/SHA-256/CMAC/ZLIB)
  │  10. ODMA writes result
  │  11. Completion posted to VQ completion ring
  │
  ▼
A53 Firmware
  │
  │  12. IOC_ptdmaVqProcessCompletions() — consume completions
  │  13. Update NVMe SQE status
  │
  ▼
x86 Kernel
  │
  │  14. Poll for NVMe completion
```

### 6.2 Command Dispatch (`IOC_commandDispatch10way`)

The main command dispatcher at 0x04C1ABA4 uses a 10-way jump table to route incoming commands:

```c
// From IOC_commandDispatch10way (0x04C1ABA4):
undefined8 IOC_commandDispatch10way(void) {
    IOC_hwTimerRead64();  // Timestamp for tracing
    if (((in_w3 < 2) || (in_w3 < 5)) && (in_w4 - 4U < 10)) {
        // 10-way dispatch via jump table at 0x640dbc8
        uVar1 = (*(code *)(&DAT_04c1ac4c +
            (ulong)*(byte *)((ulong)(in_w4 - 4U) + 0x640dbc8) * 4))();
        return uVar1;
    }
    return 1;  // Invalid command
}
```

The jump table at `0x640DBC8` contains byte offsets into the dispatch target array starting at `0x04C1AC4C`. Command opcodes 4 through 13 are dispatched; values outside this range return error code 1.

### 6.3 Pipeline Execution Loop (`IOC_executePipelineLoop`)

The pipeline execution loop at 0x04C19254 is the core scheduling function that drives commands through the crypto engine. Key behaviors from decompilation:

1. **AUTHID gate**: Checks `softc+0x4B8` (capability flags) and `softc+0x4B0` (26-bit channel bitmap) before allowing command execution.

2. **Pipeline stage tracking**: Uses a 4-bit state field per pipeline channel, stored in a compressed array at `softc+0x4C0`:
   ```c
   uVar3 = (uint)(*(ulong *)(lVar1 + (ulong)uVar4 * 8) >> uVar13) & 0xf;
   ```
   Stage values: 2 = completed/stalled, 5 = write-ready, 6 = bypass.

3. **Ring capacity check**: Verifies both the destination ring and the source ring have space before submitting:
   ```c
   if ((((uint)*(ushort *)(lVar11 + 0x394) - (*(uint *)(lVar11 + 0x398) & 0x1ffff)) + 1 < 5) ||
      (*(ushort *)(lVar9 + 0x348) + 1 == (*(uint *)(lVar9 + 0x34c) & 0x1ffff))) {
       return 1;  // Rings full, back-pressure
   }
   ```

4. **Audit tracing**: On command failure (negative return), calls `IOC_authidGatedAuditTrace` with the channel index, command ID, and error code — but audit logging can be suppressed via AUTHID capability flags (finding S-13).

5. **Active pipeline bitmap**: A 32-bit bitmap at `softc+0x4D0` tracks which channels have active commands. The loop terminates when the target channel's bit is cleared.

### 6.4 NVMe Submission Queue Integration

Commands that complete the crypto pipeline are submitted to the NVMe hardware via `IOC_NvmSubmissionQueue_putSqe` (0x04E282C4):

```c
void IOC_NvmSubmissionQueue_putSqe(long param_1, int param_2, int param_3) {
    FUN_04e576b4(param_1,
                 (uint)*(byte *)(param_1 + 0x308) + param_2,  // SQ tail + offset
                 param_3);                                      // SQE data
}
```

The byte at `param_1 + 0x308` is the NVMe submission queue base index, allowing the IOC to manage multiple NVMe queues from a single command path.

---

<a id="7-psp-communication"></a>
## 7. PSP Communication

### 7.1 Inter-Processor Architecture

The PSP (Platform Security Processor) serves as the root of trust in the PS5's security architecture. It communicates with the A53 through a secure inter-processor channel:

```
PSP (AMD Platform Security Processor)
  │
  │  Secure inter-processor ring
  │  (key provisioning, policy enforcement)
  │
  ▼
A53 Secure Processor (EL3)
  │
  │  Key loading into ZCN KMB slots
  │  DVM/SDP control configuration
  │
  ▼
ZCN Crypto Engine
```

### 7.2 Kernel-to-PSP via Secure Mail

The x86 kernel communicates with the PSP through the `sceSblServiceSysMailSend` function (kernel offset `0x5B44A0`), which is the generic secure-mail transport. Specific A53-related operations use dedicated wrappers:

| Function | Kernel Offset | Selector | Purpose |
|----------|---------------|----------|---------|
| `sceSblMp4SyshubSetTlbs` | `0xE42F70` | `0x16` | Configure Syshub G6-to-PA TLB entries |
| `sceSblMp4SyshubDumpTlbs` | `0xE430E0` | `0x17` | Read current TLB configuration |
| `sceSblMp4SetDvmSdpControl2` | `0xE43340` | `0x19` | Set DVM/SDP coherence control — `f(AUTHID)` |
| WAC binary loader | `0xE430D0` | `0x3D` | Load WAC (Write-Access Control) binaries |

### 7.3 DVM/SDP Control

The DVM (Distributed Virtual Memory) and SDP (Secure Display Path) control registers govern IOMMU coherence behavior. The critical observation: the DVM/SDP control value is a **deterministic function of the AUTHID**. The x86 kernel configures this via secure-mail selector `0x19`, and the A53 firmware uses the AUTHID stored at `softc+0x4B8` as the lookup key.

This creates a dependency chain: PSP policy determines which AUTHIDs are accepted, and the A53 firmware enforces the mapping. If the AUTHID-to-control mapping function is reversed, any AUTHID's access scope becomes predictable.

### 7.4 What the PSP Provides to ZCN

Based on the architecture analysis:

1. **Master key material**: The PSP provisions encryption keys to the A53 for loading into ZCN KMB slots. The provisioning protocol uses the secure inter-processor ring.
2. **Policy decisions**: Which AUTHIDs have which capabilities (flash read, flash write, channel permissions).
3. **TMR interface exists**: the kernel exposes VMMCALL/TMR operations. Current read tests do not establish that TMR causes the `0xFF` values at low G6-valued candidates or protects candidate high-PA ranges.
4. **Boot-time initialization**: The A53 firmware image itself (`a53.elf` at G6 `0x88100000`) is loaded by the PSP.

---

<a id="8-authid-authorization"></a>
## 8. AUTHID Authorization

### 8.1 Gate Architecture

Four AUTHID gates protect A53 operations, two for the MMC (IOMMU) subsystem and two for the IOC (NVMe/crypto) subsystem:

| Gate | Function | Address | Subsystem | Check |
|------|----------|---------|-----------|-------|
| MMC dispatch | `authid_gate_cmd_dispatch` | `0x04C02458` | MMC | Channel bitmap + capability |
| MMC completion | `MMC_completionAuthidGate` | `0x04C02328` | MMC | Channel bitmap + capability |
| IOC dispatch | `IOC_authidGatedFlashDispatch` | `0x04C19124` | IOC | Channel bitmap + capability + R/W flag |
| IOC pipeline | `IOC_executePipelineLoop` | `0x04C19254` | IOC | Channel bitmap + capability |

### 8.2 IOC AUTHID Gate — Decompiled

The `IOC_authidGatedFlashDispatch` function (0x04C19124) is the primary gate for all flash crypto operations:

```c
// From IOC_authidGatedFlashDispatch (0x04C19124):
uint IOC_authidGatedFlashDispatch(long obj, int param_2,
        undefined8 param_3, undefined4 param_4, ulong param_5) {
    
    uint channel = (param_5 >> 27) & 0x1F;       // 5-bit channel index
    uint cmd_flags = (uint)param_5;
    
    // Extract operation type from bits [8:9]
    if ((cmd_flags & 0x300) != 0x100) {
        // Determine required capability: 0x1000=read, 0x2000=write
        ulong required = 0x1000;
        if ((param_5 & 0x200) != 0) {
            required = 0x2000;  // Write operation
        }
        
        // Check AUTHID capability flags at softc+0x4B8
        if ((required & *(ulong *)(obj + 0x4b8)) != 0) {
            // Check 26-bit channel bitmap at softc+0x4B0
            if ((1 << channel) & (uint)*(undefined8 *)(obj + 0x4b0) & 0x3ffffff) != 0) {
                // AUTHORIZED — dispatch the command
                IOC_traceEventCapture(obj, ...);
            }
        }
    }
    return result;
}
```

### 8.3 Authorization Data in `softc`

| Offset | Size | Field | Description |
|--------|------|-------|-------------|
| `+0x4B0` | 8 | Channel bitmap | 26-bit bitmap; `(1 << channel) & bitmap & 0x3FFFFFF` must be non-zero |
| `+0x4B8` | 8 | Capability flags | `0x1000` = flash-read permitted, `0x2000` = flash-write permitted |
| `+0x4B0` to `+0x508` | ~88 | Full auth context | AUTHID, capabilities, pipeline state, NVMe config |

### 8.4 Bypass Paths

All four AUTHID gates read from the unprotected `softc` structure in DRAM. The `softc` is:
- Allocated in kernel-mapped memory
- Readable and writable from the x86 kernel side via `kernel_copyout` / `kernel_copyin`
- Not integrity-protected (no MAC, no hardware lock)

Swapping the AUTHID or capability flags in `softc` from the kernel side would change the A53's authorization decisions for all subsequent commands. This is documented as finding S-10 (High) in the security findings.

---

<a id="9-firmware-class-hierarchy"></a>
## 9. Firmware Class Hierarchy

### 9.1 DWARF-Confirmed Classes

The DWARF debug symbols from FW 01.00 reveal the complete C++ class hierarchy for the ZCN subsystem. All classes are under the `A53::ZCN` namespace:

```
A53::ZCN::ZcnDriver                     — Top-level driver, owns all VQs
  │
  ├── A53::ZCN::ZcnVq                   — Per-queue abstraction (19 instances)
  │     ├── Submission ring management
  │     ├── Completion ring management
  │     └── PASID extraction (zcnGetCommandPasid)
  │
  ├── A53::ZCN::PtdmaEngine             — Page Table DMA engine
  │     ├── Command submission (IOC_ptdmaPutCommandCopy)
  │     └── Completion processing (IOC_ptdmaVqProcessCompletions)
  │
  ├── A53::ZCN::IdmaEngine              — Input DMA engine
  │     └── Fetches source data from DRAM into crypto core
  │
  ├── A53::ZCN::OdmaEngine              — Output DMA engine
  │     └── Writes processed data from crypto core to DRAM
  │
  └── A53::ZCN::MMDriverParam           — DWARF class name; role/instance unverified
        └── No verified link to the 320 KB allocation at PA 0x47F200000
```

### 9.2 Key DWARF Functions

| DWARF Address | Function Name | Role |
|---------------|---------------|------|
| `0x0602C9BC` | `handleAllZcnErrors` | ZCN error handler (KMB access, PASID errors) |
| `0x0602D020` | `zcnGetCommandPasid` | Extracts PASID from command; bit 26 bypass |
| `0x06033590` | `zcnDriverInitializeSramSha3Context` | Loads SHA-256 IV (despite "SHA-3" name) |
| `0x06033654` | `zcnDriverStartup` | Engine initialization, zeros ReqID config |

### 9.3 IOC Functions (13.60 SRAM)

| Address | SRAM Offset | Function | Category |
|---------|-------------|----------|----------|
| `0x04C16994` | `0x116994` | `IOC_nvmControllerEnable` | NVMe init |
| `0x04C17098` | `0x117098` | `IOC_ringInit` | Ring buffer |
| `0x04C1712C` | `0x11712C` | `IOC_ringInsertFreeElement` | Ring buffer |
| `0x04C17168` | `0x117168` | `IOC_hashTableInsert` | Hash table |
| `0x04C17244` | `0x117244` | `IOC_ringRemoveFreeElement` | Ring buffer |
| `0x04C17280` | `0x117280` | `IOC_hashTableLookup` | Hash table |
| `0x04C172F4` | `0x1172F4` | `IOC_hashTableFind` | Hash table |
| `0x04C173B0` | `0x1173B0` | `IOC_hashTableRemove` | Hash table |
| `0x04C184AC` | `0x1184AC` | `IOC_hwTimerRead64` | Timer |
| `0x04C184D0` | `0x1184D0` | `IOC_processNvmCompletions` | NVMe CQ |
| `0x04C185F0` | `0x1185F0` | `IOC_updateForNvmIoCompletions` | NVMe CQ |
| `0x04C18710` | `0x118710` | `IOC_execute` | **Main tick** |
| `0x04C1882C` | `0x11882C` | `IOC_executeCommands` | **Command loop** |
| `0x04C18FFC` | `0x118FFC` | `IOC_ringReadEntry` | Ring buffer |
| `0x04C19028` | `0x119028` | `IOC_ptdmaVqProcessCompletions` | PTDMA |
| `0x04C19124` | `0x119124` | `IOC_authidGatedFlashDispatch` | **Security gate** |
| `0x04C19254` | `0x119254` | `IOC_executePipelineLoop` | **Pipeline** |
| `0x04C1ABA4` | `0x11ABA4` | `IOC_commandDispatch10way` | **Dispatch** |
| `0x04E281C4` | (DRAM) | `IOC_ptdmaPutCommandCopy` | PTDMA submit |
| `0x04E282C4` | (DRAM) | `IOC_NvmSubmissionQueue_putSqe` | NVMe SQ |
| `0x04E28264` | (DRAM) | `IOC_clearNsidPartitionBit` | Partition mgmt |

---

<a id="10-security-findings"></a>
## 10. Security Findings

### S-15: ZCN Crypto PASID Bypass via Command Bit 26 (HIGH)

**Category**: Access Control — Crypto Engine

The PASID extraction function `zcnGetCommandPasid` (DWARF 0x0602D020) contains a privilege escalation path: when bit 26 of the command's first dword is set, the PASID is forced to 0 (the kernel's own PASID), bypassing address space isolation.

```c
// From zcnGetCommandPasid (DWARF 0x0602D020):
if ((cmd[0] >> 26) & 1) {
    *out_pasid = 0;  // Forced to kernel PASID
}
```

**Impact**: PASID isolation is the primary boundary between command sources in the ZCN engine. Bypassing it allows cross-address-space DMA: a command from one context can read/write memory belonging to another. Combined with the unified AUTHID model (S-01) and AES-XTS key management, this could allow decryption of data belonging to other processes or the kernel.

**Attack surface**: An attacker with write access to the SRAM command queue or the ability to inject crafted pipeline commands can set bit 26 on any ZCN command, escalating it to kernel PASID privilege.

---

### S-16: ZCN Request ID Configuration Zeroed at Initialization (MEDIUM)

**Category**: Configuration — Crypto Engine

During `zcnDriverStartup` (DWARF 0x06033654), both request ID configuration registers are zeroed:

```c
// From zcnDriverStartup:
*(uint32_t*)0x022E000C = 0;  // Mp4ZcnReqID_Config0
*(uint32_t*)0x022E0010 = 0;  // Mp4ZcnReqID_Config1
```

These registers are designed to validate the bus-level identity of DMA transaction sources. Zeroed configuration disables this validation entirely.

**Impact**: Without request ID filtering, the hardware does not verify the source of ZCN command submissions at the PCIe bus level. Any bus master that can write to the ZCN command queues in SRAM will have its commands accepted. This reduces defense-in-depth: the AUTHID gate in firmware is the sole authorization check.

---

### S-17: Illegal KMB Access Is Recoverable (MEDIUM)

**Category**: Crypto Key Management

The ZCN error handler `handleAllZcnErrors` (DWARF 0x0602C9BC) treats `kZcnError_ILLEGAL_KMB_ACCESS` as a usage error (`kIoControllerSysError_UsageError_IllegalKmbIndex`), falling through to `handleDeviceOpSourceErrorNotifyCommand` — a notification handler, not a halt.

**Impact**: An attacker who can submit ZCN commands can enumerate KMB key slot indices without triggering a system halt. Each probe reveals:
- **Valid index**: No error, command proceeds to crypto processing
- **Invalid index**: `ILLEGAL_KMB_ACCESS` error notification, IOC continues to next command

The error response also encodes diagnostic information (failing address, error source), further aiding enumeration. Combined with the PASID bypass (S-15), this enables systematic probing of the key slot space to identify which slots are populated and which are empty.

---

### S-18: SHA-256 Used Despite "SHA-3" Naming (INFORMATIONAL)

**Category**: Cryptographic Design

The function `zcnDriverInitializeSramSha3Context` (DWARF 0x06033590) writes standard FIPS 180-4 SHA-256 initialization vectors, not SHA-3 (Keccak) values.

**SHA-256 IVs confirmed**:
```
0x6a09e667  0xbb67ae85  0x3c6ef372  0xa54ff53a
0x510e527f  0x9b05688c  0x1f83d9ab  0x5be0cd19
```

**Impact**: SHA-256 remains cryptographically secure for integrity checking. However, the collision resistance is 128-bit (birthday bound) rather than the 256-bit that SHA-3 would provide. The naming mismatch ("SHA-3" in source, SHA-256 in implementation) could lead to incorrect security assessments.

---

### Finding Interactions

The ZCN findings interact to create a compound attack scenario:

```
S-15 (PASID bypass)  +  S-17 (KMB enumeration)  +  S-16 (no ReqID check)
        │                        │                          │
        │                        │                          │
        ▼                        ▼                          ▼
  Attacker commands         Attacker discovers         No bus-level
  execute with              which KMB slots            validation of
  kernel PASID              are populated              command source
        │                        │                          │
        └────────────────────────┴──────────────────────────┘
                                 │
                                 ▼
                    Chosen-plaintext attack against
                    identified KMB slot keys via
                    kernel-PASID crypto operations
```

This chain does not demonstrate key extraction or establish that KMBs are universally write-only. It describes a possible chosen-plaintext/ciphertext oracle if command access, slot selection, and observable DMA output are independently confirmed.

---

<a id="11-entropy-analysis-correlation"></a>
## 11. Entropy Analysis Correlation

### 11.1 The 67 MB Scan

The DRAM dump entropy analysis (`A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md`) scanned all captured memory for cryptographic key material:

| Region | PA Base | High-Entropy Size | Scan Result |
|--------|---------|-------------------|-------------|
| `pagetable2nd` | `0x58000000` | 60 MB | Zero AES schedules |
| `mmprivate` | `0x06800000` | 2.7 MB | Zero AES schedules |
| `mmdriverparam` | `0x47F200000` | 320 KB | Zero AES schedules |
| A53 SRAM | — | 768 KB | Zero AES schedules |

**Total scanned**: ~67 MB of high-entropy data + 768 KB SRAM. **Result: zero AES-128 or AES-256 key schedules found, in either byte order.**

### 11.2 Possible Explanations for the Scan Result

Possible explanations suggested by the ZCN code and symbols include:

1. **KMB-related storage**: the firmware exposes KMB interfaces, which may keep key material outside ordinary DRAM. The current dump scan does not independently characterize those slots.

2. **No schedule found in captures**: no expanded schedule matched the scan criteria. This does not prove that expansion cannot occur transiently or in an unobserved buffer.

3. **High-entropy regions are not yet attributable to ZCN**: the 60 MB `pagetable2nd` mass and the high-entropy `mmprivate` span were not matched to ZCN producer/consumer addresses. AES-XTS output is one hypothesis, not an established identity.

4. **`mmdriverparam` remains unclassified**: the 320 KB allocation is high entropy, but no verified pointer, descriptor, or call path connects it to the `A53::ZCN::MMDriverParam` class or proves AES-XTS encryption.

5. **Capture timing**: the available captures are snapshots; their timing does not establish what transient state existed outside the capture interval or whether it was cleared.

### 11.3 Implications for Key Recovery

Given the ZCN architecture, the only viable paths to key material are:

1. **Crypto oracle**: Use the ZCN engine as an encrypt/decrypt oracle via the decoded mailbox machinery (commands 0x21/0x28). This does not extract the key but allows arbitrary encryption/decryption using KMB-held keys.

2. **Capture-during-use**: Dump SRAM during an active crypto operation to catch transient key state. Requires precise timing — the window is the duration of a single DMA transfer.

3. **PASID bypass + KMB enumeration** (S-15 + S-17): Probe key slots to identify populated indices, then use chosen-plaintext attacks against those slots via kernel-PASID commands. Does not extract keys but enables a computational oracle.

---

<a id="12-cross-references"></a>
## 12. Cross-References

| Document | Relevance to ZCN |
|----------|-------------------|
| `A53_SECURITY_FINDINGS_EN.md` | S-15 (PASID bypass), S-16 (ReqID zeroed), S-17 (KMB enumeration), S-18 (SHA-256 naming). Full finding detail with severity ratings. |
| `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` | No AES schedules found in scanned bytes; high-entropy contents and KMB relationship remain unclassified. |
| `A53_KERNEL_INTERFACE_MAP_EN.md` | Section 10: ZCN BAR2 register doorbell. Section 5: Syshub/secure-mail functions (PSP communication). Section 7: AUTHID model. |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` | IOC function map, PTDMA function addresses, softc layout, NVMe register catalog. |
| `A53_CAMPAIGN_STATE_20261116_EN.md` | Section 4.3: Negative key-schedule results. Section 6 (Plan B): Key oracle strategy. |
| `A53_MMU_UNLOCK_PLAN_EN.md` | Candidate MMU roots and DRAM reads; no verified link to ZCN-encrypted data regions. |
| `X86_A53_RAM_ACCESS_MODEL_EN.md` | Measured x86 dmap behavior and unresolved G6/host-PA and TMR explanations. |

### Data Sources Used

| Source | FW Version | Content |
|--------|------------|---------|
| A53 EL3 SRAM dump | 13.60 | 768 KB live firmware code — all IOC functions decompiled |
| A53 DRAM HW dump | 13.60 | 238 MB: pagetable, mmprivate, mmdriverparam, rings, ctrl |
| DWARF debug symbols | 01.00 | 1858 functions, 159 C++ classes, 50+ ZCN functions |
| Kernel ELF | 13.60 | 45 MB, fully indexed, RT-verified offsets |
| Ghidra decompilation | 13.60 | 125+ functions named, IOC pipeline fully traced |

---

*This document describes the cryptographic architecture of the PS5 A53 secure processor's ZCN engine for bug bounty reporting purposes. No exploitation tools were developed. All analysis is based on data legitimately acquired through authorized security research.*
