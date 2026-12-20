# A53 Flash Storage Architecture -- IOC Subsystem and NVMe Controller

**Target**: PlayStation 5 A53 (Aeolia/Belize) Secure Co-Processor Firmware 13.60  
**Analysis basis**: EL3 live SRAM dump + DRAM HW dump + DWARF symbols (FW 01.00)  
**Date**: 2026-11-17  
**Classification**: Bug Bounty Report -- Security Analysis

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [NVMe Controller Hardware](#2-nvme-controller-hardware)
3. [IOC Subsystem Overview](#3-ioc-subsystem-overview)
4. [Command Pipeline](#4-command-pipeline)
5. [10-Way Command Dispatch](#5-10-way-command-dispatch)
6. [Flash Read Path](#6-flash-read-path)
7. [Flash Write Path](#7-flash-write-path)
8. [NVMe Submission/Completion Queues](#8-nvme-submissioncompletion-queues)
9. [Ring Buffer Infrastructure](#9-ring-buffer-infrastructure)
10. [Hash Table Infrastructure](#10-hash-table-infrastructure)
11. [SRAM Cache Layer](#11-sram-cache-layer)
12. [Flash Range Validation](#12-flash-range-validation)
13. [AUTHID Authorization for Flash](#13-authid-authorization-for-flash)
14. [Bandwidth and Performance](#14-bandwidth-and-performance)
15. [Security Findings](#15-security-findings)
16. [Cross-References](#16-cross-references)

---

## 1. Executive Summary

The PS5 A53 secure co-processor (ARM Cortex-A53, running at EL3) manages all NVMe flash storage operations through the **IOC** (I/O Controller) subsystem. The IOC is one of three main A53 subsystems:

- **MMC** (Memory Management Controller) -- IOMMU / GPU page tables
- **IOC** (I/O Controller) -- NVMe flash read/write
- **ZCN** (Zcrypt/Compression) -- crypto and compression engine

The IOC acts as the security gatekeeper between the x86 host CPU and the internal flash storage. Every flash read and write from the FreeBSD kernel transits the A53, where AUTHID-based authorization gates determine whether the requesting process is permitted to access flash. The IOC subsystem manages:

- NVMe controller initialization and lifecycle
- Command queueing via ring buffers and hash tables for in-flight command tracking
- SRAM caching of flash data with reference-counted entries
- Multi-stage pipeline execution (dispatch, allocate, submit, complete)
- Flash range validation (page alignment, size limits, config gating)
- Bandwidth monitoring and hardware timer instrumentation

The class `A53::IOC::IoController` (confirmed by DWARF symbols) owns the IOC controller object, a structure exceeding 0x3EDC bytes, with sub-structures for rings, hash tables, NVMe queues, channel bitmaps, and AUTHID capability fields.

**Key dimensions**: 36 SRAM functions, 17 DRAM functions, 118 DRAM references from SRAM code. The SRAM/DRAM split creates a two-tier architecture where hot-path dispatch runs from tightly coupled SRAM while bulk data-path code and validation logic reside in slower DRAM.

**Memory-map evidence limit (2026-11-17):** these function/range labels come
from firmware analysis and the EL3 layout. They do not establish that the
`a53-ctrl-*` x86 capture files contain the backing bytes for those DRAM
functions. Those files currently parse as allocation-record data, and the
candidate host-PA↔G6 translation remains unresolved (see the dual-side memory
map ledger).

---

## 2. NVMe Controller Hardware

### 2.1 Register Map

The IOC accesses NVMe controller hardware through memory-mapped I/O registers. These are in the Syshub TLB-mapped space, accessible only from the A53 at EL3.

| Address | Width | Register | Standard NVMe Name | Access |
|---------|-------|----------|--------------------|--------|
| `0x04468800` | 32-bit | NVMe Controller Configuration | CC (Controller Configuration) | R/W |
| `0x04468804` | 32-bit | NVMe Controller Status | CSTS (Controller Status) | R |
| `0x04468808` | 32-bit | Admin Queue Attributes | AQA (Admin Queue Attributes) | R/W |
| `0x0446880C` | 32-bit | Admin SQ Base Address Low | ASQ low 32 bits | R/W |
| `0x04468810` | 32-bit | Admin SQ Base Address High | ASQ high 32 bits | R/W |
| `0x04468814` | 32-bit | Admin CQ Base Address | ACQ base | R/W |
| `0x02060018` | 32-bit | Completion Queue Head Pointer | CQ head index | R |
| `0x020C7000` | 32-bit | I/O Completion Counter 1 | Vendor-specific | R |
| `0x02060010` | 32-bit | I/O Completion Counter 2 | Vendor-specific | R |
| `0x02290298` | 32-bit | I/O Completion Counter 3 | Vendor-specific | R |

### 2.2 Hardware Timer

| Address | Width | Function |
|---------|-------|----------|
| `0x0201005C` | 32-bit | Timer low 32 bits |
| `0x02010058` | 32-bit | Timer high 32 bits |

The timer is read as a 64-bit value by `IOC_hwTimerRead64`:

```c
// IOC_hwTimerRead64 (0x04C184AC)
undefined8 IOC_hwTimerRead64(void) {
    return CONCAT44(DAT_02010058, DAT_0201005C);  // {high, low}
}
```

This timer is sampled at the entry of `IOC_commandDispatch10way` to timestamp every command dispatch.

### 2.3 NVMe Controller Enable Sequence

The function `IOC_nvmControllerEnable` (0x04C16994) handles controller enable/disable:

```c
void IOC_nvmControllerEnable(undefined8 param_1, uint param_2) {
    if ((param_2 & 1) == 0) {
        // DISABLE path: set AQA high bits (0xC0000000 = SQ/CQ size fields)
        func_0x00122c68(0x641861e);       // trace/log call
        DAT_04468808 = DAT_04468808 | 0xC0000000;
    } else {
        // ENABLE path: zero all controller registers (full reset)
        func_0x00122c68(0x6418119);       // trace/log call
        DAT_04468800 = 0;   // CC = 0 (controller disable)
        DAT_04468808 = 0;   // AQA = 0
        DAT_04468810 = 0;   // ASQ high = 0
        DAT_04468814 = 0;   // ACQ = 0
    }
}
```

**Observation**: The enable path zeroes all registers, then other initialization code (not shown here) writes the proper configuration values. The disable path sets bits [31:30] of the AQA register. This two-phase enable (zero then configure) is a common NVMe bring-up pattern. The parameter `param_2 & 1` acts as the enable/disable toggle -- `1` triggers a full reset, `0` modifies AQA only.

---

## 3. IOC Subsystem Overview

### 3.1 Controller Object Layout

The IOC controller object (passed as `param_1` in most functions) is a structure exceeding `0x3EDC` bytes. Key offsets derived from decompilation:

| Offset | Size | Field | Purpose |
|--------|------|-------|---------|
| `+0x0017` | byte | Channel flags | Device channel state bits |
| `+0x001A` | byte | Channel mask | Expected channel readiness mask |
| `+0x0140` | struct | Ring structure 1 | Pipeline ring (sub-structure) |
| `+0x0200` | struct | Ring structure 2 | I/O ring (sub-structure) |
| `+0x02C0` | struct | NVMe SQ state | Submission queue tracking |
| `+0x02E4` | u32 | SQ tail pointer | Last known SQ tail |
| `+0x0300` | struct | Command ring A | Pipeline command source |
| `+0x0310` | struct | Command ring B | Secondary command source |
| `+0x0344` | array | Per-channel stats (12 bytes each) | Channel-indexed, up to 26 channels |
| `+0x0380` | struct | Hash table A | Command tracking |
| `+0x038C` | struct | Hash table B | Secondary tracking |
| `+0x0390` | struct | Command ring C | Main command ring for dispatch |
| `+0x0394` | u64 | Ring metadata | Head/tail/count packed fields |
| `+0x039C` | struct | Flash command ring | Flash-specific command ring |
| `+0x03A8` | struct | Completion state A | Completion tracking |
| `+0x03B0` | struct | Completion state B | Secondary completion state |
| `+0x0410` | struct | PTDMA VQ state | PT-DMA virtual queue |
| `+0x0468` | struct | NVMe config A | NVMe configuration block |
| `+0x0474` | u32 | Control flags | Execution control (bit 11 = stop) |
| `+0x0475` | byte | Pipeline flags | Bit 3 = pipeline disabled |
| `+0x0478` | struct | NVMe config B | Additional NVMe config |
| `+0x0480` | struct | Master ring | Main dispatch ring structure |
| `+0x04A3` | byte | Audit flags | Bit 2 = detail suppression (S-13) |
| `+0x04A8` | u64 | Executing command bitmap | Bit per active command slot |
| `+0x04B0` | u64 | Channel permission bitmap | 26-bit mask (& 0x3FFFFFF) |
| `+0x04B8` | u64 | AUTHID / capability flags | 0x1000=read, 0x2000=write, bit5=audit |
| `+0x04C0` | array | Pipeline stage state | 4-bit per-stage status, packed |
| `+0x04D0` | u64 | Pipeline active mask | Bit per active pipeline channel |
| `+0x04D8` | u64 | NVMe CQ state | Completion queue head/tail/phase |
| `+0x04EC` | u32 | CQ base address | Completion queue memory base |
| `+0x04FC` | u64 | NVMe config C | Additional NVMe parameters |
| `+0x0504` | u32 | NVMe config D | NVMe configuration word |
| `+0x0508` | struct | Execution context | Per-execution batch state |
| `+0x076C` | u32 | Priority level | Lower 3 bits = current priority |
| `+0x11BF` | byte | Queue feature flags | Bit 1 = queue mode enabled |
| `+0x1304` | array | Bandwidth limits | Per-channel bandwidth caps (12-byte stride) |
| `+0x1556` | array | Bandwidth counters | Per-channel 16-bit counters (2-byte stride) |
| `+0x3C8C` | u32 | Queue mode | 0 = single-queue, nonzero = multi-queue |
| `+0x3C90` | u16 | Queue counter A | SQ space tracking |
| `+0x3C92` | u16 | Queue counter B | CQ space tracking |
| `+0x3C94` | u16 | Queue counter C | SQ threshold |
| `+0x3C96` | u16 | Queue counter D | CQ threshold |
| `+0x3EDC` | byte | Flash config | Bit 2 = flash validation enabled |

### 3.2 SRAM vs DRAM Function Split

The IOC code is split between two memory regions:

| Region | Address Range | Function Count | Role |
|--------|--------------|----------------|------|
| SRAM | `0x04C16994`--`0x04C1D288` | 36 | Hot-path: dispatch, pipeline, ring/hash ops, NVMe completion |
| DRAM | `0x04E28110`--`0x04E5C51C` | 17 | Bulk: validation, allocation, block decode, bandwidth, cache mgmt |

**SRAM functions** are time-critical: command dispatch, hash table operations, ring buffer management, NVMe completion processing, and pipeline loop execution all run from tightly coupled SRAM to minimize latency.

**DRAM functions** handle less time-sensitive operations: flash range validation, block size decoding, NVMe queue space checks, command allocation, device readiness checks, SRAM cache reference counting, and bandwidth accounting.

### 3.3 IOC Function Catalog

#### SRAM Functions (Hot Path)

| Address | Name | Purpose |
|---------|------|---------|
| `0x04C16994` | `IOC_nvmControllerEnable` | NVMe controller enable/disable |
| `0x04C169F0` | `io_controller_dram_entry` | IOC DRAM initialization entry point |
| `0x04C17098` | `IOC_ringInit` | Ring buffer initialization |
| `0x04C1712C` | `IOC_ringInsertFreeElement` | Return element to ring free list |
| `0x04C17168` | `IOC_hashTableInsert` | Insert key-value into hash table |
| `0x04C17244` | `IOC_ringRemoveFreeElement` | Remove element from ring free list |
| `0x04C17280` | `IOC_hashTableLookup` | Look up value by key |
| `0x04C172F4` | `IOC_hashTableFind` | Find entry with iterator state |
| `0x04C173B0` | `IOC_hashTableRemove` | Remove entry by key and value |
| `0x04C184AC` | `IOC_hwTimerRead64` | Read 64-bit hardware timer |
| `0x04C184D0` | `IOC_processNvmCompletions` | Process NVMe completion queue entries |
| `0x04C18710` | `IOC_execute` | Main execution entry point |
| `0x04C1882C` | `IOC_executeCommands` | Batch command execution loop |
| `0x04C19124` | `IOC_authidGatedFlashDispatch` | AUTHID gate for flash operations |
| `0x04C19254` | `IOC_executePipelineLoop` | Pipeline stage execution loop |
| `0x04C1ABA4` | `IOC_commandDispatch10way` | 10-way command router |

#### DRAM Functions (Validation/Allocation)

| Address | Name | Purpose |
|---------|------|---------|
| `0x04E28110` | `IOC_nvmDriverIsSqSpaceAvailable` | Check NVMe SQ has room |
| `0x04E282D0` | `IOC_setCommandRingExecutingCommandCompleted` | Mark command slot completed |
| `0x04E28398` | `IOC_validateFlashRange` | Validate flash offset + size |
| `0x04E284C8` | `IOC_sramCacheRefDecrement` | Decrement SRAM cache ref count |
| `0x04E28510` | `IOC_ringElementAddress` | Compute ring element physical address |
| `0x04E28540` | `IOC_flashBlockSizeDecode` | Decode flash block size from packed field |
| `0x04E285B8` | `IOC_isNvmQueueSpaceAvailable` | Check NVMe queue capacity |
| `0x04E28618` | `IOC_isDeviceChannelReady` | Check device channel readiness |
| `0x04E28688` | `IOC_allocateFlashCommand` | Allocate and initialize flash command |
| `0x04E286CC` | `IOC_bandwidthCounterUpdate` | Update per-channel bandwidth counter |

---

## 4. Command Pipeline

### 4.1 End-to-End Flow

A flash I/O request traverses the following path from the x86 kernel to the physical flash:

```
x86 FreeBSD kernel
    |
    |-- ioctl(0xC030AC03) on /dev/a53mm
    |   (call_indirect: kernel -> shared ring buffer)
    |
    v
Shared command ring buffer (host PA, e.g. 0x15E40000)
    |
    |-- A53 polls or is notified via ZCN BAR2 doorbell
    |
    v
A53 EL3: IOC_execute (0x04C18710)
    |-- Reads SQ base address from DAT_04468810
    |-- Detects new commands (SQ tail pointer changed)
    |-- Sets up execution context (12+ ring/config references)
    |
    v
IOC_executeCommands (0x04C1882C)
    |-- Processes PTDMA VQ completions (channels 1-4)
    |-- Walks command ring entries
    |-- Decodes command opcode (7-bit field, bits 0-6)
    |-- Routes to appropriate handler
    |
    +-- [opcode 0x21-0x43] -> IOC pipeline commands
    |       |
    |       v
    |   IOC_executePipelineLoop (0x04C19254)
    |       |-- Checks AUTHID capability (obj+0x4B8)
    |       |-- Checks channel permission bitmap (obj+0x4B0)
    |       |-- Verifies pipeline stage readiness
    |       |-- Dispatches through function pointer table
    |       |-- On error: IOC_authidGatedAuditTrace
    |       |-- Pipeline stage transitions via 4-bit state machine
    |       |
    |       v
    |   IOC_authidGatedFlashDispatch (0x04C19124)
    |       |-- Extracts channel (bits 27-31)
    |       |-- Checks capability flags: 0x1000=read, 0x2000=write
    |       |-- Checks channel bitmap at obj+0x4B0
    |       |-- Traces event if authorized
    |       |
    |       v
    |   [DRAM] IOC_validateFlashRange (0x04E28398)
    |       |-- Checks master enable (obj+0x3EDC bit 2)
    |       |-- Validates 18-bit page alignment
    |       |-- Validates range does not cross 256 KiB boundary
    |       |
    |       v
    |   [DRAM] IOC_allocateFlashCommand (0x04E28688)
    |       |-- Allocates NVMe command descriptor
    |       |-- Sets up DMA addresses, sizes, flags
    |       |
    |       v
    |   [DRAM] IOC_isNvmQueueSpaceAvailable (0x04E285B8)
    |       |-- Checks SQ/CQ have room
    |       |
    |       v
    |   NVMe Submission Queue (SQ) write
    |       |-- SQE written to SQ memory
    |       |-- Doorbell ring (SQ tail update)
    |
    +-- [opcode 0x75] -> Direct NVMe path
    |
    +-- [opcode 0x05-0x06] -> No-op / acknowledge
    |
    +-- [opcode 0x08] -> Conditional on direction bit
    |
    +-- [opcode 0x04] -> Direction-gated status
    |
    v
NVMe Controller (hardware)
    |-- Processes SQE (read or write flash)
    |-- Posts CQE (Completion Queue Entry)
    |
    v
IOC_processNvmCompletions (0x04C184D0)
    |-- Reads CQ head from DAT_02060018
    |-- Walks CQ entries
    |-- Extracts status and command ID
    |-- Calls completion handler
    |-- Updates CQ consumer index
    |
    v
Response propagated back to x86 kernel
```

### 4.2 Execution Entry

`IOC_execute` (0x04C18710) is the main entry point, invoked when the A53 detects new commands:

```c
void IOC_execute(long param_1) {
    int prev_tail = *(int *)(param_1 + 0x2E4);     // saved SQ tail
    
    // Read current SQ base address from NVMe hardware
    func_0x04fbdefc(param_1 + 0x2C0, DAT_04468810 & 0x3FFFFFFF);
    
    // Check if tail pointer changed (new commands arrived)
    if (prev_tail != *(int *)(param_1 + 0x2E4)) {
        // Set up execution context: 12+ structure references
        // from the IOC controller object at known offsets
        long ctx = func_0x04fba530(
            param_1 + 0x480,    // master ring
            param_1 + 0x3B0,    // completion state
            param_1 + 0x2C0,    // SQ state
            2                    // mode
        );
        if (ctx != 0) {
            // Build local execution frame with all ring/config pointers
            // then dispatch to command processing
            func_0x04fb6a3c(&config, &context, ctx);
        }
    }
}
```

The mask `& 0x3FFFFFFF` applied to `DAT_04468810` strips the upper 2 bits from the SQ base address, suggesting a 30-bit physical address space for the NVMe controller's view.

### 4.3 Batch Execution

`IOC_executeCommands` (0x04C1882C) is the main processing loop:

1. First processes PTDMA Virtual Queue completions for channels 1-4
2. Walks the command ring at `param_1 + 0x390`
3. For each ring entry:
   - Reads the entry's flags and opcode
   - Checks priority level against `obj+0x76C` (3-bit priority, 0-7)
   - Decodes 7-bit opcode from bits [6:0] of the entry
   - Routes to the appropriate handler
4. After processing all ready commands:
   - Runs the pipeline loop for each channel (1-4)
   - Processes flash commands via `IOC_authidGatedFlashDispatch`
   - Runs final pipeline stage for channel 0

---

## 5. 10-Way Command Dispatch

`IOC_commandDispatch10way` (0x04C1ABA4) routes commands through a 10-entry jump table:

```c
undefined8 IOC_commandDispatch10way(void) {
    IOC_hwTimerRead64();                // timestamp the dispatch
    
    if (((in_w3 < 2) || (in_w3 < 5)) && (in_w4 - 4U < 10)) {
        // Jump table at 0x640DBC8, indexed by (command_type - 4)
        // 10 valid entries: command types 4 through 13
        return jump_table[in_w4 - 4]();
    }
    return 1;   // invalid command type
}
```

The jump table at `0x640DBC8` holds 10 byte offsets that index into code starting at `0x04C1AC4C`. The parameter `in_w3` appears to encode a priority/class value (must be < 5, with special handling for < 2). Command types 4-13 are valid; all others return error code 1.

**Inferred command types** (10-way, indices 0-9 corresponding to command codes 4-13):

| Index | Code | Likely Function |
|-------|------|-----------------|
| 0 | 4 | Status/query |
| 1 | 5 | No-op/acknowledge |
| 2 | 6 | No-op/acknowledge |
| 3 | 7 | Control/config |
| 4 | 8 | Direction-gated operation |
| 5 | 9 | Pipeline operation |
| 6 | 10 | Flash read |
| 7 | 11 | Flash write |
| 8 | 12 | Flash erase/trim |
| 9 | 13 | Flash admin/control |

The exact semantics of each slot require further trace analysis. The 10-way dispatch feeds into the pipeline loop where AUTHID gates and flash range validation occur.

---

## 6. Flash Read Path

### 6.1 Step-by-Step

A flash read request traverses these stages:

1. **Kernel request**: x86 kernel issues an ioctl on `/dev/a53mm`, placing a read command in the shared ring buffer.

2. **Command detection**: `IOC_execute` reads the NVMe SQ base address register (`0x04468810 & 0x3FFFFFFF`) and detects the SQ tail pointer has changed at `obj+0x2E4`.

3. **Command decode**: `IOC_executeCommands` extracts the 7-bit opcode. Flash read commands have opcodes in the range `0x21`-`0x43`.

4. **Priority check**: The command's priority (bits from the entry) is compared against `obj+0x76C & 7`. Commands below the current priority threshold are deferred.

5. **AUTHID check -- dispatch gate**: `IOC_authidGatedFlashDispatch` extracts:
   - Channel index: bits [31:27] of the command parameter (5-bit, up to 26 channels)
   - Direction: bit 9 of the command parameter (0 = read)
   - Required capability: `0x1000` for reads
   - Checks `(0x1000 & *(obj+0x4B8)) != 0` -- capability flag must be set
   - Checks `(1 << channel) & *(obj+0x4B0) & 0x3FFFFFF` -- channel must be authorized

6. **AUTHID check -- pipeline gate**: `IOC_executePipelineLoop` performs a second authorization check:
   - Reads `*(obj+0x4B8)` -- if zero, no pipeline operations are permitted
   - Checks `(1 << channel) & *(obj+0x4B0) & 0x3FFFFFF` -- channel bitmap
   - If authorized, sets the trace handler to `0x04C1A234`

7. **Flash range validation**: `IOC_validateFlashRange` (DRAM):
   - Master enable check: `obj+0x3EDC` bit 2 must be set
   - Page alignment: offset bits [17:0] must have bits [17:14] clear (18-bit page granularity check)
   - Range check: `(offset & 0x3FFFF) + (size - 1) < 0x40000` -- must not exceed 256 KiB
   - Cross-boundary: if the range crosses a 256 KiB boundary, both sides are validated

8. **Queue space check**: `IOC_isNvmQueueSpaceAvailable` checks the NVMe SQ/CQ counters to ensure room exists. In multi-queue mode (`obj+0x3C8C != 0`), the check selects between SQ and CQ counters based on command direction.

9. **Command allocation**: `IOC_allocateFlashCommand` allocates an NVMe SQE descriptor, populating the LBA address, transfer length, and flags (read direction = `0x10000` base flag).

10. **NVMe submission**: The SQE is written to the NVMe submission queue and the doorbell is rung (SQ tail update).

11. **Hardware execution**: The NVMe controller reads from flash.

12. **Completion**: `IOC_processNvmCompletions` reads the CQ head from `DAT_02060018`, walks completion entries, extracts command ID and status, and routes to the completion handler. Data is DMA'd to the destination buffer.

13. **Response**: The completion propagates back through the pipeline and ring infrastructure to the x86 kernel.

### 6.2 Data Path Characteristics

- **Page granularity**: 16 KiB (0x4000) alignment enforced by validation
- **Maximum single transfer**: 256 KiB (0x40000)
- **Caching**: Read data may be cached in SRAM cache layer (Section 11)
- **Bandwidth limiting**: Per-channel counters (Section 14) may throttle reads

---

## 7. Flash Write Path

### 7.1 Step-by-Step

The write path follows the same pipeline stages as reads with these differences:

1. **Direction bit**: Bit 9 of the command parameter is set (`param & 0x200 != 0`), indicating a write operation.

2. **Capability check**: The required capability flag is `0x2000` (flash-write) instead of `0x1000` (flash-read):

```c
// From IOC_authidGatedFlashDispatch:
uVar2 = 0x1000;                      // default = read
if ((param_5 & 0x200) != 0) {
    uVar2 = 0x2000;                   // write flag
}
if (((uVar2 & *(ulong *)(param_1 + 0x4B8)) != 0) && ...)
```

3. **Flash range validation**: Identical to the read path -- same page alignment and 256 KiB maximum enforced.

4. **Command allocation**: `IOC_allocateFlashCommand` is called with write-direction flags. The DMA direction is reversed: data flows from host memory to flash.

5. **NVMe write command**: The SQE encodes a write opcode. The NVMe controller writes to flash.

6. **Completion**: Write completion includes status indicating success/failure and any error codes from the flash controller.

### 7.2 Write-Specific Security Controls

- **Separate capability flag**: Write requires `0x2000` at `obj+0x4B8`, distinct from the read flag `0x1000`. A process authorized for reads is not necessarily authorized for writes.
- **Same channel bitmap**: The 26-bit channel bitmap at `obj+0x4B0` is shared between read and write authorization.
- **Same validation**: Flash range validation is direction-agnostic -- both reads and writes pass through `IOC_validateFlashRange`.

---

## 8. NVMe Submission/Completion Queues

### 8.1 Submission Queue Architecture

The NVMe SQ state lives at `obj+0x2C0` with the tail pointer at `obj+0x2E4`. The SQ base address is read from hardware register `0x04468810`.

```c
// From IOC_execute:
func_0x04fbdefc(param_1 + 0x2C0, DAT_04468810 & 0x3FFFFFFF);
```

The mask `& 0x3FFFFFFF` indicates a 30-bit physical address (1 GiB addressable range from the NVMe controller's perspective).

**SQ space check** (`IOC_nvmDriverIsSqSpaceAvailable`, 0x04E28110):

```c
undefined4 IOC_nvmDriverIsSqSpaceAvailable(uint *param_1, uint param_2) {
    uVar1 = FUN_0501b118(param_1, param_2 & 0xFFFF, 2, &local_14);
    if ((int)uVar1 != 1) {
        local_14 = 0xFFFFFFFF;    // no space available
    }
    return local_14;
}
```

The SQ space check delegates to `FUN_0501b118` with a request for 2 slots. If space is unavailable, it returns `0xFFFFFFFF` (sentinel for "no space").

### 8.2 Completion Queue Processing

`IOC_processNvmCompletions` (0x04C184D0) processes NVMe CQ entries:

```c
void IOC_processNvmCompletions(long param_1) {
    uVar4 = *(ulong *)(param_1 + 0x4D8);     // CQ state: phase/head/tail packed
    uVar3 = (uint)uVar4;
    
    // Phase bit check: (head ^ (head >> 8)) & 0xFF != 0 means entries pending
    if (((uVar3 ^ uVar3 >> 8) & 0xFF) != 0) {
        uVar8 = uVar4 >> 0x30;               // consumer index (upper 16 bits)
        uVar5 = (ulong)DAT_02060018;         // hardware CQ head pointer
        uVar6 = DAT_02060018 & 0xFFFF;
        
        if (uVar6 != (ushort)(uVar4 >> 0x30)) {
            // Walk CQ entries from software head to hardware head
            while (true) {
                uVar1 = (uint)uVar4 & 0xFF;      // current index
                if (uVar1 == (uVar3 & 0xFF) || uVar7 == uVar6) break;
                
                // Read CQE: base + (index * entry_size) + 0x10
                // entry_size = (2 << (queue_depth_bits)) * 4
                uVar2 = *(uint *)(CQ_base + index_offset + 0x10);
                
                if ((2 < uVar2 >> 0x1E)) {       // status check (upper 2 bits)
                    // Process completion
                    func_0x04c1d090(param_1 + 0x508,
                                   param_1 + 0x390,
                                   uVar2 & 0x7FFF);  // command ID (15 bits)
                    
                    if ((uVar2 >> 0x19 & 1) != 0) {
                        // Advance consumer index
                        uVar8 = (ulong)(uVar7 + 1 & 0xFFFF);
                    }
                }
                uVar4 = (ulong)(uVar1 + 1);       // next entry
            }
            
            // Update CQ state: preserve flags, update head index
            *(ulong *)(param_1 + 0x4D8) =
                *(ulong *)(param_1 + 0x4D8) & 0xFFFFFFFF00FF
                | (ulong)((new_head & 0xFF) << 8)
                | new_consumer_idx << 0x30;
        }
    }
}
```

**CQ state word** at `obj+0x4D8` (packed 64-bit):

| Bits | Field |
|------|-------|
| [7:0] | Phase/status byte |
| [15:8] | Software CQ head index |
| [47:16] | Reserved/flags |
| [63:48] | Consumer index |

**CQ entry format** (at offset +0x10 within the entry):

| Bits | Field |
|------|-------|
| [14:0] | Command ID (15 bits) |
| [25] | Consumer advance flag |
| [31:30] | Status code (must be > 2 for processing) |

The CQ depth is encoded in bits [23:21] of the state word as `2 << depth_bits`, creating CQ sizes of 4, 8, 16, 32, etc. entries.

### 8.3 Command Completion Routing

When a completion is processed, `func_0x04c1d090` looks up the original command by its 15-bit command ID (`& 0x7FFF`) in the command ring at `obj+0x390`. The command ID links the completion back to the original request, enabling the IOC to route the response to the correct caller.

The function `IOC_setCommandRingExecutingCommandCompleted` (0x04E282D0) clears the command's bit in the executing bitmap:

```c
void IOC_setCommandRingExecutingCommandCompleted(long param_1, uint param_2) {
    // Clear bit for this command slot in the 11-bit executing bitmap
    *(ulong *)(param_1 + 0x4A8) =
        (uint)*(ulong *)(param_1 + 0x4A8)
        & (1 << (param_2 & 0x1F) ^ 0xFFFFFFFF)
        & 0x7FF;
    
    // Clear bits [27:24] of command ring B status
    *(ulong *)(param_1 + 0x310) =
        *(ulong *)(param_1 + 0x310) & 0xFFFFFFFFF0FFFFFF;
}
```

The 11-bit executing bitmap at `obj+0x4A8` limits concurrent in-flight commands to 11 slots (bits 0-10, masked by `& 0x7FF`).

---

## 9. Ring Buffer Infrastructure

### 9.1 Ring Structure Layout

Each ring buffer uses a 24-byte (0x18) header:

| Offset | Size | Field |
|--------|------|-------|
| `+0x00` | u64 | Configuration / function pointer |
| `+0x08` | u64 | Data base address (pointer to ring memory) |
| `+0x10` | u16 | Element count (capacity) |
| `+0x12` | u16 | (padding) |
| `+0x14` | u32 | Free list offset = (count * 16) - 8 |

### 9.2 Initialization

`IOC_ringInit` (0x04C17098):

```c
void IOC_ringInit(undefined8 *param_1, undefined8 param_2,
                  ushort param_3, undefined8 param_4) {
    *(ushort *)(param_1 + 2) = param_3;        // element count
    *param_1 = param_4;                         // config / hash function
    param_1[1] = param_2;                       // data base address
    
    // Free list starts at offset (count * 16 - 8) from data base
    *(uint *)((long)param_1 + 0x14) = (uint)param_3 * 0x10 + -8;
    
    // Fill data area with 0xFF (all entries free)
    memset(param_2, (ulong)param_3 << 3, 0xFF);
    
    // Initialize last element's prev/next to self
    uVar1 = *(ushort *)(param_1 + 2) - 1;
    *(last_element) = uVar1 | (uVar1 * 0x10000);
    
    // Insert all elements into free list
    for (uVar2 = 0; uVar2 < param_3 - 1; uVar2++) {
        IOC_ringInsertFreeElement((long)param_1, uVar2);
    }
}
```

Each ring entry occupies 8 bytes in the hash table portion (key-value pairs) and 4 bytes in the free list portion. The free list uses a doubly-linked list with 16-bit prev/next indices packed into 32-bit words:

```
Free list entry (4 bytes): [prev:16][next:16]
```

### 9.3 Free List Operations

**Insert free element** (`IOC_ringInsertFreeElement`, 0x04C1712C):

```c
void IOC_ringInsertFreeElement(long param_1, ushort param_2) {
    ushort tail = *(short *)(param_1 + 0x10) - 1;     // last slot
    long free_base = *(long *)(param_1 + 8) + *(uint *)(param_1 + 0x14);
    
    uint *tail_entry = (uint *)(free_base + tail * 4);
    uint old_tail = *tail_entry;
    
    // Update tail's next to point to new element
    *(ushort *)((long)tail_entry + 2) = param_2;
    
    // Update old_tail's prev entry to point to new element
    *(ushort *)(free_base + ((old_tail >> 14) & 0x3FFFC)) = param_2;
    
    // New element: prev=old_tail_next, next=tail
    *(uint *)(free_base + param_2 * 4) = (old_tail & 0xFFFF0000) | (uint)tail;
}
```

**Remove free element** (`IOC_ringRemoveFreeElement`, 0x04C17244):

```c
void IOC_ringRemoveFreeElement(long param_1, ulong param_2) {
    long free_base = *(long *)(param_1 + 8) + *(uint *)(param_1 + 0x14);
    uint entry = *(uint *)(free_base + (param_2 & 0xFFFF) * 4);
    
    ushort next = (ushort)entry;
    ushort prev = (ushort)(entry >> 16);
    
    // Unlink: next.prev = prev
    *(short *)(free_base + next * 4 + 2) = prev;
    // Unlink: prev.next = next
    *(short *)(free_base + prev * 4) = next;
    
    // Self-link removed element (marks as not in list)
    *(uint *)(free_base + (param_2 & 0xFFFF) * 4) =
        (uint)param_2 & 0xFFFF | (uint)param_2 << 16;
}
```

### 9.4 Ring Element Addressing

`IOC_ringElementAddress` (0x04E28510) computes the physical address of data for a given ring element:

```c
long IOC_ringElementAddress(uint *param_1, long param_2, int param_3) {
    uint uVar1 = *param_1;
    int block_size = IOC_flashBlockSizeDecode(param_1);
    return (ulong)(ushort)uVar1 + param_2 + (ulong)(uint)(block_size * param_3);
}
```

The address is computed as: `base_offset + data_base + (block_size * element_index)`. The block size is decoded from the packed field in the first word of the descriptor (Section 12.2).

---

## 10. Hash Table Infrastructure

The IOC uses hash tables to track in-flight commands, mapping command IDs to values (such as ring slot indices). The hash table shares the ring buffer's data memory, with the first `bucket_count` entries serving as hash buckets and the overflow area using the ring's free list for collision chain nodes.

### 10.1 Hash Table Entry Format

Each entry is 8 bytes (64 bits), packed as:

| Bits | Field |
|------|-------|
| [31:0] | Key (command ID / search key) |
| [47:32] | Value (16 bits -- ring slot, command tag, etc.) |
| [63:48] | Chain link (16-bit index; `0xFFFF` = end of chain) |

### 10.2 Hash Function

The hash function is called through a function pointer stored at offset `+0x00` of the ring/hash structure:

```c
uVar4 = (*(code *)*param_1)((ulong)param_2);    // hash(key)
```

The result is reduced to a bucket index via integer division modulo `bucket_count`:

```c
ushort bucket_count = *(ushort *)(param_1 + 2);
uint bucket = (hash & 0xFFFF) % bucket_count;
```

Since the hash function is called through a pointer, corruption of the structure at offset 0 would redirect to an arbitrary function -- effectively a vtable corruption scenario.

### 10.3 Insert

`IOC_hashTableInsert` (0x04C17168):

```c
void IOC_hashTableInsert(undefined8 *param_1, uint key, uint value) {
    uint bucket = hash(key) % bucket_count;
    uint64_t existing = table[bucket];
    
    if ((int)existing == -1) {
        // Empty bucket: store directly
        table[bucket] = (key) | (value << 32) | 0xFFFF000000000000;
    } else {
        // Collision: allocate overflow node from free list
        ushort node = IOC_ringPeekLastElement(ring);
        IOC_ringRemoveFreeElement(ring, node);
        
        // New bucket head points to overflow, old entry moves to overflow
        table[bucket] = key | (value << 32) | ((uint64_t)node << 48);
        overflow[node] = existing;    // old entry becomes chain tail
    }
}
```

**Collision resolution**: Open chaining with linked list. New entries go at the bucket head; existing entries are pushed into the overflow area. The chain link in bits [63:48] points to the next overflow node. `0xFFFF` terminates the chain.

### 10.4 Lookup

`IOC_hashTableLookup` (0x04C17280):

```c
undefined4 IOC_hashTableLookup(undefined8 *param_1, int search_key) {
    uint bucket = hash(search_key) % bucket_count;
    
    do {
        entry = table[index];
        index = bucket_count + (entry >> 48);    // follow chain
    } while ((int)entry != search_key && entry >> 48 != 0xFFFF);
    
    if ((int)entry == search_key)
        return (uint)(entry >> 32);    // value field
    else
        return 0xFFFFFFFF;             // not found
}
```

**Security note (S-11)**: The loop has no iteration counter or cycle detection. A corrupted chain link that creates a cycle will hang the A53 at EL3 indefinitely.

### 10.5 Find (Iterator)

`IOC_hashTableFind` (0x04C172F4) is a stateful find that stores iterator state for subsequent operations:

```c
void IOC_hashTableFind(long *state, undefined8 *table, int search_key) {
    uint bucket = hash(search_key) % bucket_count;
    
    state[1] = search_key;                                // save search key
    *state = table_base + bucket_count * 8;               // overflow base
    state[2] = table[bucket];                             // current entry
    
    if ((int)state[2] == search_key) return;              // found in bucket
    
    // Walk chain
    do {
        if (chain_link == 0xFFFF) {
            *(uint *)(state + 2) = 0x8FFFFFFF;            // sentinel: not found
            return;
        }
        entry = overflow[chain_link];
        state[2] = entry;
    } while ((int)entry != search_key);
}
```

The sentinel value `0x8FFFFFFF` indicates "not found" and is distinguishable from valid entries by having bit 31 set.

### 10.6 Remove

`IOC_hashTableRemove` (0x04C173B0) removes an entry matching both key and value:

```c
void IOC_hashTableRemove(undefined8 *param_1, int key, uint value) {
    uint bucket = hash(key) % bucket_count;
    
    // Walk chain, tracking previous entry for unlinking
    do {
        if ((int)entry == key && (entry >> 32 & 0xFFFF) == (value & 0xFFFF)) {
            // Match found -- unlink
            if (is_bucket_head) {
                if (chain_link == 0xFFFF) {
                    // Only entry in bucket: clear to -1
                    table[bucket] = 0xFFFFFFFFFFFFFFFF;
                } else {
                    // Promote next chain entry to bucket head
                    table[bucket] = overflow[chain_link];
                    IOC_ringInsertFreeElement(ring, chain_node);
                }
            } else {
                // Middle/tail of chain: unlink and free node
                IOC_ringInsertFreeElement(ring, current_node);
                // Update previous entry's chain link
                prev.chain_link = current.chain_link;
            }
            return;
        }
    } while (true);    // !! unbounded -- S-11
}
```

**Security note**: The `do { ... } while (true)` with only `return` exits means this function can never terminate if the key is not found and the chain is circular.

---

## 11. SRAM Cache Layer

### 11.1 Reference Counting

The SRAM cache uses byte-sized reference counts with the upper bit as a flag:

| Bit | Field |
|-----|-------|
| [6:0] | Reference count (0-127) |
| [7] | Management flag (set = entry is managed/tracked) |

**Decrement** (`IOC_sramCacheRefDecrement`, 0x04E284C8):

```c
bool IOC_sramCacheRefDecrement(uint *param_1, uint param_2) {
    byte *ref_ptr = (byte *)(param_1 + param_2 + 4);  // ref at base + offset + 4
    byte ref = *ref_ptr;                                // READ
    
    if ((ref & 0x7F) != 0) {
        if (ref == 0x81) {
            // Flag set + last reference: trigger cleanup
            FUN_04e55928(param_1, param_2);
        } else {
            *ref_ptr = ref - 1;                         // WRITE (not atomic!)
        }
    }
    return (ref & 0x7F) != 0;    // true if was non-zero
}
```

**Critical path analysis**:

- `ref == 0x81`: Flag (0x80) + count=1 triggers `FUN_04e55928` (cleanup function). This frees the cache entry and updates management bitmaps.
- `ref == 0x01`: Count=1, no flag. Decremented to 0x00 (count=0, no flag). Entry becomes reclaimable.
- `ref == 0x80`: Flag set, count=0. The `(ref & 0x7F) != 0` check is false, so nothing happens -- a managed entry at count 0 is a no-op on decrement.

**Security vulnerability (S-12)**: The read-modify-write sequence (`read ref` then `write ref-1`) is not atomic. No LDREX/STREX exclusive load/store pair, no spinlock, no interrupt disable. Two concurrent decrements can:
- Both read `ref=0x81`, both call cleanup -> double-free
- Both read `ref=2`, both write `1` -> leaked reference

### 11.2 Block Management

Cache blocks are addressed through `IOC_ringElementAddress`:

```c
address = base_offset + data_base + (block_size * element_index)
```

Where `block_size` is decoded from a packed configuration word (Section 12.2). This gives each cache entry a fixed-size slot in a contiguous SRAM region.

### 11.3 Eviction

When a cache entry's reference count reaches zero (or zero with flag cleared), it becomes eligible for eviction. The cleanup function `FUN_04e55928` (called when `ref == 0x81`):
- Zeroes the cache entry contents
- Updates a management bitmap at `param_1 + 2`
- Returns the entry's slot to the free pool

The bitmap manipulation in the cleanup function is also non-atomic, compounding the race condition risk from S-12.

---

## 12. Flash Range Validation

### 12.1 Validation Logic

`IOC_validateFlashRange` (0x04E28398) enforces three checks:

```c
int IOC_validateFlashRange(long param_1, ulong offset, ulong size,
                           uint param_4, uint param_5) {
    // CHECK 1: Master enable switch
    if ((*(byte *)(param_1 + 0x3EDC) >> 2 & 1) == 0) {
        return 0;    // Flash access disabled -- deny silently
    }
    
    // CHECK 2: Page alignment (18-bit boundary)
    if ((size >> 18 & 0x3FFF) != 0) {
        return 5;    // Misaligned -- error code 5
    }
    
    // CHECK 3: Range boundary
    ulong last_byte = (ulong)((int)size - 1);
    int result1 = FUN_04e337dc(param_1, offset, param_4, param_5);
    
    if ((offset & 0x3FFFF) + last_byte < 0x40000) {
        result2 = 0;    // Within single 256 KiB block
    } else {
        // Crosses 256 KiB boundary: validate end address too
        result2 = FUN_04e337dc(param_1, last_byte + offset, param_4, param_5);
    }
    
    if (result1 != 0) result2 = result1;
    return result2;
}
```

**Validation parameters**:

| Check | Condition | Limit |
|-------|-----------|-------|
| Master enable | `obj+0x3EDC` bit 2 | On/off gate |
| Page alignment | `size >> 18 & 0x3FFF == 0` | 256 KiB alignment (bits [31:18] must be zero) |
| Range size | `(offset & 0x3FFFF) + (size-1) < 0x40000` | 256 KiB maximum per operation |
| Cross-boundary | Both start and end validated | Via `FUN_04e337dc` |

The function `FUN_04e337dc` performs additional per-block validation (likely NSID/partition checks) using `param_4` and `param_5`.

### 12.2 Block Size Decoding

`IOC_flashBlockSizeDecode` (0x04E28540) interprets a packed configuration word to determine the flash block size:

```c
int IOC_flashBlockSizeDecode(uint *param_1) {
    uint field = *param_1 >> 24 & 0xF;        // 4-bit size code (bits [27:24])
    int size = 1 << field;                     // power-of-2 base size
    
    if ((*param_1 & 0x10000000) != 0) {        // bit 28 = non-power-of-2 flag
        size = 9 << ((field - 3) & 0x1F);     // 9 * 2^(field-3)
    }
    return size;
}
```

**Block size table** (inferred):

| Bits [27:24] | Bit 28=0 (power-of-2) | Bit 28=1 (non-power-of-2) |
|--------------|------------------------|---------------------------|
| 0 | 1 | 9 >> 3 (invalid) |
| 1 | 2 | 9 >> 2 (invalid) |
| 2 | 4 | 9 >> 1 (invalid) |
| 3 | 8 | 9 |
| 4 | 16 | 18 |
| 5 | 32 | 36 |
| 6 | 64 | 72 |
| 7 | 128 | 144 |
| 8 | 256 | 288 |
| 9 | 512 | 576 |
| 10 | 1024 | 1152 |
| 11 | 2048 | 2304 |
| 12 | 4096 | 4608 |

The non-power-of-2 mode (`bit 28 = 1`) produces sizes that are multiples of 9, which likely corresponds to sectors with metadata (512-byte sector + overhead = 576 bytes, etc.).

---

## 13. AUTHID Authorization for Flash

### 13.1 Gate Architecture

Flash operations pass through **two** AUTHID gates, plus an audit gate:

```
Incoming flash command
       |
       v
  [Gate 1] IOC_authidGatedFlashDispatch (0x04C19124)
       |-- Check capability flags (0x1000 or 0x2000)
       |-- Check channel bitmap
       |
       v
  [Gate 2] IOC_executePipelineLoop (0x04C19254)
       |-- Check obj+0x4B8 != 0 (any capability)
       |-- Check channel bitmap
       |
       v
  [Audit] IOC_authidGatedAuditTrace
       |-- Log command if audit enabled
       |
       v
  Flash operation proceeds
```

### 13.2 Gate 1: Flash Dispatch

`IOC_authidGatedFlashDispatch` (0x04C19124) is the primary authorization check:

```c
uint IOC_authidGatedFlashDispatch(long param_1, int param_2,
    undefined8 param_3, undefined4 param_4, ulong param_5) {
    
    uint channel = (param_5 >> 27) & 0x1F;     // 5-bit channel (0-25)
    uint flags = (uint)(param_5 >> 9) & 0x7FFFFF
                 & ((uint)param_5 >> 14 ^ 0xFFFFFFFF);
    
    // Update per-channel statistics
    func_0x04fb28e4(param_1 + channel * 12 + 0x344,
                    (uint)param_5 >> 16 & 0x7FF,
                    flags & 1);
    
    // Skip authorization for certain command sub-types
    if ((param_5 & 0x300) == 0x100) {
        return flags & 1;
    }
    
    // Determine required capability
    uint64_t required = 0x1000;         // flash-read
    if ((param_5 & 0x200) != 0) {
        required = 0x2000;              // flash-write
    }
    
    // Authorization check
    if (((required & *(uint64_t *)(param_1 + 0x4B8)) != 0) &&
        ((1 << channel & (uint)*(uint64_t *)(param_1 + 0x4B0) & 0x3FFFFFF) != 0)) {
        // AUTHORIZED: trace the event
        IOC_traceEventCapture(param_1, &config, param_2, param_3, param_4, param_5);
    }
    
    return flags & 1;
}
```

**Key observations**:

- **Command bits [9:8]**: Value `0x100` (bit 8 set, bit 9 clear) bypasses the authorization check entirely. This appears to be a status/metadata operation that does not require flash capability flags.
- **Bit 9**: Determines read (0) vs. write (1) direction.
- **Channel**: Encoded in bits [31:27], supporting up to 26 channels (masked by `& 0x3FFFFFF`).
- **Statistics update**: Every command, authorized or not, updates per-channel statistics at `obj + channel*12 + 0x344`.

### 13.3 Gate 2: Pipeline Loop

`IOC_executePipelineLoop` (0x04C19254) performs a secondary authorization check:

```c
// From IOC_executePipelineLoop:
if (*(long *)(param_1 + 0x4B8) == 0) {
    puVar17 = NULL;    // no capabilities -> no pipeline operations
} else {
    puVar17 = NULL;
    if (((uint)(1L << (channel & 0x3F)) &
         (uint)*(uint64_t *)(param_1 + 0x4B0) & 0x3FFFFFF) != 0) {
        puVar17 = &LAB_04c1a234;    // set trace handler
    }
}
```

This check gates the entire pipeline loop. If `obj+0x4B8` is zero (no capabilities at all), the pipeline returns a null handler and effectively no operations execute. If the channel is not in the bitmap, the trace handler remains null (no event tracing for unauthorized channels).

### 13.4 Capability Flag Layout

The `obj+0x4B8` word serves double duty as both AUTHID identity and capability flags:

| Bit(s) | Capability |
|--------|------------|
| 5 | Audit log enable (S-13: clearing this suppresses all audit) |
| 12 (0x1000) | Flash read authorization |
| 13 (0x2000) | Flash write authorization |
| Other | AUTHID identity bits (checked by kernel-side gates) |

### 13.5 Bypass Analysis

The AUTHID gates read from `obj+0x4B0` and `obj+0x4B8` -- fields in the shared `softc` structure that resides in unprotected memory (see S-01, S-10). The specific bypass vectors are:

1. **softc corruption**: If a DMA write primitive (S-03, S-14) can target the softc structure, an attacker can set `obj+0x4B8 |= 0x3000` (enable both read and write) and `obj+0x4B0 = 0x3FFFFFF` (all channels).

2. **Command bit manipulation**: Commands with bits [9:8] = `0b01` (value `0x100`) skip the authorization check in Gate 1 entirely.

3. **TOCTOU between gates**: The softc values could change between Gate 1 (dispatch) and Gate 2 (pipeline). This is a time-of-check/time-of-use window -- the same values may not be read consistently.

4. **No revocation**: The 26-bit bitmap is static. Once granted, channel access persists for the entire session with no mechanism for the kernel to revoke individual channels.

---

## 14. Bandwidth and Performance

### 14.1 Bandwidth Counter

`IOC_bandwidthCounterUpdate` (0x04E286CC) tracks per-channel throughput:

```c
void IOC_bandwidthCounterUpdate(long param_1, ulong channel, uint *param_3) {
    ushort *counter = (ushort *)(param_1 + channel * 2 + 0x1556);
    uint limit = *(uint *)(param_1 + channel * 12 + 0x1304);
    
    uint new_count = (uint)*counter + (*param_3 & 0xF) + 1;
    
    ushort adjustment = 0;
    if ((limit & 0xFFFF) < new_count) {
        adjustment = ~(ushort)limit;    // saturate at limit
    }
    *counter = adjustment + (short)new_count;
}
```

**Per-channel bandwidth tracking**:

| Offset | Size | Stride | Field |
|--------|------|--------|-------|
| `obj+0x1304` | u32 | 12 bytes | Bandwidth limit (lower 16 bits) |
| `obj+0x1556` | u16 | 2 bytes | Current bandwidth counter |

The counter increments by `(command_field & 0xF) + 1` for each operation. When the counter exceeds the limit, it saturates by adding `~limit` (effectively wrapping to zero or near-zero). This provides a sliding-window throttling mechanism.

The `& 0xF` extraction from the command parameter suggests a 4-bit transfer size encoding: each increment represents a unit of bandwidth (likely a block or page of flash I/O). The 16-bit counter range (0-65535) and per-channel limits allow fine-grained throughput control per channel.

### 14.2 Hardware Timer Integration

The hardware timer (`IOC_hwTimerRead64`, reading registers `0x0201005C`/`0x02010058`) is sampled at the entry of `IOC_commandDispatch10way`, providing microsecond-resolution timestamps for every command dispatch. This enables:

- **Latency measurement**: Time between command dispatch and completion
- **Rate limiting**: Timer-based enforcement in conjunction with bandwidth counters
- **Debugging**: Command timeline reconstruction

### 14.3 Device Channel Readiness

`IOC_isDeviceChannelReady` (0x04E28618) checks whether a specific device channel can accept new commands:

```c
byte IOC_isDeviceChannelReady(long param_1) {
    if (1 << (*(byte *)(param_1 + 0x17) & 0x1F)
        == (uint)*(byte *)(param_1 + 0x1A)) {
        return 0;    // channel at capacity
    } else {
        bool busy = FUN_04e50edc(param_1);
        return (busy ^ 0xFF) & 1;    // 1 if ready, 0 if busy
    }
}
```

The check compares a bit-shifted channel index (`1 << channel_id`) against a readiness mask at offset `+0x1A`. If they match, the channel is at capacity. Otherwise, an additional hardware/firmware check (`FUN_04e50edc`) determines if the channel is busy.

---

## 15. Security Findings

### 15.1 S-01 (High): AUTHID Gates Read Unprotected softc

**Functions**: `IOC_authidGatedFlashDispatch` (0x04C19124), `IOC_executePipelineLoop` (0x04C19254)

Both IOC AUTHID gates read capability flags from `obj+0x4B8` and the channel bitmap from `obj+0x4B0`. These fields reside in the `softc` (driver private data) structure, which is allocated in unprotected kernel memory. The kernel has full read/write access to these fields.

**Impact for flash**: An attacker with a kernel write primitive can:
- Set `obj+0x4B8 |= 0x3000` to grant both flash-read and flash-write capability
- Set `obj+0x4B0 = 0x3FFFFFF` to authorize all 26 channels
- Both Gate 1 and Gate 2 will then pass for any flash command

The decompiled code confirms no integrity check (MAC, signature, or sealed memory) protects these fields. The A53 trusts the values as-is.

### 15.2 S-11 (Medium): Unbounded Hash Table Collision Chains

**Functions**: `IOC_hashTableLookup` (0x04C17280), `IOC_hashTableRemove` (0x04C173B0), `IOC_hashTableFind` (0x04C172F4)

All three hash table traversal functions use unbounded loops:

```c
// IOC_hashTableLookup
do {
    entry = *(table_base + index * 8);
    index = bucket_count + (entry >> 48);
} while ((int)entry != search_key && entry >> 48 != 0xFFFF);
```

```c
// IOC_hashTableRemove
do {
    // traverse chain, compare key AND value
} while (true);   // only return statements exit
```

**Attack vector**: If a hash chain is corrupted into a cycle (e.g., via S-04 PTE TOCTOU causing DRAM corruption, or via S-10 softc corruption targeting the hash table's data area), the loop never terminates. Since the A53 runs at EL3 (highest ARM privilege), a hang here blocks all IOMMU and NVMe operations system-wide.

**Additional vector**: The hash function is called through a function pointer (`*(code *)*param_1`). Corrupting this pointer would redirect hashing to an attacker-controlled function, which could force all keys to the same bucket, maximizing chain length even without circular links.

### 15.3 S-12 (Medium): Non-Atomic SRAM Cache Ref Count

**Function**: `IOC_sramCacheRefDecrement` (0x04E284C8)

The decompiled code reveals a classic non-atomic read-modify-write:

```c
byte *ref_ptr = (byte *)(param_1 + param_2 + 4);
byte ref = *ref_ptr;         // READ
if ((ref & 0x7F) != 0) {
    if (ref == 0x81) {
        FUN_04e55928(param_1, param_2);    // cleanup
    } else {
        *ref_ptr = ref - 1;               // WRITE (not atomic)
    }
}
```

No LDREX/STREX (ARM exclusive access) instructions are used. No spinlock or interrupt-disable wrapper is present. The 7-bit counter (maximum 127) is insufficient for systems with many concurrent references.

**Race conditions**:

| Scenario | Initial | Thread A reads | Thread B reads | Thread A writes | Thread B writes | Result |
|----------|---------|----------------|----------------|-----------------|-----------------|--------|
| Double-free | 0x81 | 0x81 | 0x81 | cleanup() | cleanup() | Double free |
| Lost decrement | 0x02 | 0x02 | 0x02 | 0x01 | 0x01 | Count=1, should be 0 |
| Overflow | 0x7F | - | - | +1 = 0x80 | - | Flag set, count=0 |

The cleanup function `FUN_04e55928` modifies management bitmaps, which are also unprotected against concurrent access, amplifying the race condition.

### 15.4 S-13 (Medium): Audit Log Suppression

**Function**: `IOC_authidGatedAuditTrace` (called from `IOC_executePipelineLoop`)

The pipeline loop calls `IOC_authidGatedAuditTrace` on both success and failure paths:

```c
// On pipeline error:
IOC_authidGatedAuditTrace(param_1, (long)param_2,
    channel, target_channel, local_64, error_code);

// On specific success condition (0x2000000000007FFF):
IOC_authidGatedAuditTrace(param_1, (long)param_2,
    channel, target_channel, local_64, result);
```

However, the audit function itself is gated by AUTHID capability flags (see S-13 in the main security findings). An attacker who corrupts `obj+0x4B8` to clear bit 5 can:
1. Grant themselves flash read/write capability (bits 12-13)
2. Simultaneously suppress all audit logging (bit 5)
3. Perform arbitrary flash operations with no trace

The combination of S-01 (softc corruption) + S-13 (audit suppression) enables stealthy flash manipulation.

---

## 16. Cross-References

### 16.1 Related Documents

| Document | Relevance |
|----------|-----------|
| `A53_SECURITY_FINDINGS_EN.md` | Master security findings report (S-01 through S-18) |
| `A53_KERNEL_INTERFACE_MAP_EN.md` | Kernel-side `/dev/a53mm` and SDBGP interfaces |
| `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` | Physical address space layout (NVMe register mapping) |
| `A53_CAMPAIGN_STATE_20261116_EN.md` | Research progress and next steps |
| `X86_A53_RAM_ACCESS_MODEL_EN.md` | Host-side memory access to A53 regions |
| `DMAP_FINDINGS_REPORT_EN.md` | dmap base measurement and page-table walks |
| `A53_MMU_UNLOCK_PLAN_EN.md` | A53 MMU analysis (stage-1 translation tables) |
| `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` | DRAM dump entropy analysis |

### 16.2 Key Cross-Reference Points

**IOC <-> MMC shared infrastructure**:
- Both subsystems share the same `softc` structure (offsets +0x4B0, +0x4B8)
- Both use identical hash table implementations (same collision chain structure)
- Both are subject to S-01 (AUTHID from unprotected softc) and S-11 (unbounded chains)

**IOC <-> Kernel interface**:
- Kernel communicates via shared ring buffer at measured host PA `0x15E40000`
- Commands enter through `/dev/a53mm` ioctl `0xC030AC03` (call_indirect)
- AUTHID captured at device-open from `ucred+0xBC` -> stored in `softc+0x4B8`

**IOC <-> NVMe hardware**:
- Controller registers at `0x04468800`-`0x04468814` (Syshub TLB mapped)
- Completion queue head at `0x02060018`
- Hardware timer at `0x0201005C`/`0x02010058`

**IOC <-> ZCN crypto**:
- Flash data is encrypted/decrypted through ZCN before/after NVMe operations
- ZCN PASID isolation (S-15) is a separate gate from IOC AUTHID gates
- Flash integrity uses SHA-256 (S-18) despite naming conventions suggesting SHA-3

---

*End of document.*
