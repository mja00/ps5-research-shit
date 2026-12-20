# A53 secure processor ↔ FreeBSD kernel interface map

**Created:** 2026-11-17
**Firmware:** PS5 system software 13.60 (retail)
**Scope:** Every kernel-side mechanism that communicates with, controls, or exposes the ARM Cortex-A53 secure co-processor (MP4)

---

## Table of contents

1. [Architecture overview](#1-architecture-overview)
2. [Kernel device nodes](#2-kernel-device-nodes)
3. [The SDBGP/DECI5S debug transport](#3-the-sdbgpdeci5s-debug-transport)
4. [The a53mm IOMMU mapper interface](#4-the-a53mm-iommu-mapper-interface)
5. [Syshub/secure-mail kernel functions](#5-syshubsecure-mail-kernel-functions)
6. [Hypervisor TMR enforcement layer](#6-hypervisor-tmr-enforcement-layer)
7. [AUTHID authorization model](#7-authid-authorization-model)
8. [The softc driver structure (mp4sc)](#8-the-softc-driver-structure-mp4sc)
9. [Kernel global state: a53mm_context](#9-kernel-global-state-a53mm_context)
10. [ZCN BAR2 register doorbell](#10-zcn-bar2-register-doorbell)
11. [Physical address domains and dmap](#11-physical-address-domains-and-dmap)
12. [Kernel offset index (13.60)](#12-kernel-offset-index-1360)
13. [Data flow diagrams](#13-data-flow-diagrams)
14. [Cross-reference: kernel functions → A53 firmware handlers](#14-cross-reference-kernel-functions--a53-firmware-handlers)
15. [Security-relevant observations](#15-security-relevant-observations)

---

## 1. Architecture overview

The PS5 contains an ARM Cortex-A53 co-processor (Sony designation **MP4**) running at EL3 (the highest ARM privilege level). It manages the GPU's IOMMU page tables and the NVMe flash controller. The x86 FreeBSD kernel communicates with it through two independent channels:

```
x86 FreeBSD kernel
  │
  ├── [Channel A] SDBGP/DECI5S debug transport
  │     • Device: /dev/mp4/dump
  │     • Protocol: DECI5S packet framing + SDBGP command layer
  │     • Trigger: ZCN BAR2 register doorbell (0xf6000..0xf9000)
  │     • Commands: READ_MEMORY, GET_CONF, GET_MSGBUF, GET_SYSHUB_TLB,
  │                 ADDRESS_TRANSLATION, WRITE_MEMORY (evidence-gated)
  │     • Direction: x86 → A53 request → A53 → x86 response (synchronous)
  │
  └── [Channel B] a53mm mapper / indirect-call interface
        • Device: /dev/a53mm
        • Protocol: kernel ioctl → shared ring buffer → A53 command ring
        • Trigger: kernel function call_indirect (ioctl 0xC030AC03)
        • Commands: IOMMU map/unmap/remap, fence, DVM TLBI
        • Direction: x86 → A53 command ring → A53 processes → completion poll
```

Both channels require AUTHID authorization (the A53 checks the opener's credential) and both are gated by the kernel's hardware selector (devkit/retail mode switch).

---

## 2. Kernel device nodes

### 2.1 `/dev/mp4/dump` — debug/diagnostic channel

| Property | Value |
|---|---|
| Open gate | AUTHID check on opener's ucred (requires SYSCORE: `0x4800000000000007`) |
| Read semantics | Returns the last published coredump stream (SDBGP response buffer) |
| Exclusive open | Yes — `revoke()` clears stale holders |
| kqueue support | EVFILT_READ fires when the A53 publishes a response |
| ioctls used | `IOCTL_START` (0x800C410B), `IOCTL_FINISH` (0x8008410F), `IOCTL_ALTER_STATE` (0x40184115) |

**Lifecycle:**

```
1. auth_scope_begin()          — swap ucred AUTHID to SYSCORE
2. revoke("/dev/mp4/dump")     — evict any previous holder
3. open("/dev/mp4/dump", O_RDONLY)
4. kqueue() + EVFILT_READ      — set up async notification
5. ioctl(IOCTL_START)          — begin session (12-byte context)
6. wait_for_device_event()     — wait for A53 session ACK
7. ioctl(IOCTL_ALTER_STATE)    — transition state machine
8. kernel_copyout(mp4sc)       — snapshot softc to find mailbox slots
9. ... (issue commands, see Section 3) ...
10. ioctl(IOCTL_FINISH)        — end session (8-byte context)
11. close(fd)
12. auth_scope_end()           — restore original AUTHID
```

### 2.2 `/dev/a53mm` — IOMMU mapper channel

| Property | Value |
|---|---|
| Open gate | Hardware selector must be devkit mode (selector = 3 or 4) |
| Exclusive open | Yes — single-open lock at a53mm_context+0x790 |
| State machine | a53mm_context.state at +0x118 |
| Per-process tracking | Linked list at a53mm_context+0x120 (entries: `{next, obj}`, obj+0xBC = pid) |

**Key ioctls:**

| ioctl | Code | Function |
|---|---|---|
| `give_direct_mem_to_mapper` | `0xC030AC02` | Maps host-owned physical memory for A53 DMA access |
| `call_indirect` (submit) | `0xC030AC03` | Submit a command buffer to the A53's input ring |
| `poll_completion` | `0xC004AC0D` | Check if the A53 has completed a submitted command |

**Safety invariant:** The kernel maintains a per-PID context list. `give_dmem` and `call_indirect` assert that a context exists for the caller's PID before proceeding — a missing context would trigger a kernel panic.

---

## 3. The SDBGP/DECI5S debug transport

This is the protocol layer used by all `/dev/mp4/dump` commands. The kernel constructs packets in a shared DMA buffer and signals the A53 via the ZCN BAR2 doorbell.

### 3.1 Packet structure

```
┌──────────────────────────────────────────────────────────┐
│ deci5s_hdr (40 bytes)                                    │
│   magic       = 0x73354450 ("PD5s")                      │
│   self_size   = 40                                       │
│   packet_size = total packet length                      │
│   src         = 0x80FF0180 (DECI5S_SRC_KERNEL)           │
│   dst         = 0x80FF0201 (DECI5S_DST_MP4)              │
│   protocol_id = 0x20000201 (DECI5S_PROTO_SDBGP)          │
│   timestamp   = 0 (unused)                               │
├──────────────────────────────────────────────────────────┤
│ deci5s_cmd_hdr (24 bytes, appended to above)             │
│   dcmp        = 0x18                                     │
│   code        = packet_size - 40                         │
│   sequence_no = incrementing counter (from mp4sc+0x160)  │
│   attr        = 1                                        │
│   num_commands = number of SDBGP commands following       │
├──────────────────────────────────────────────────────────┤
│ sdbgp_command[0] (variable size)                         │
│   self_size, total_size, type, command_no                │
│   ... command-specific payload ...                        │
├──────────────────────────────────────────────────────────┤
│ sdbgp_command[1] (variable size)                         │
│   ...                                                     │
└──────────────────────────────────────────────────────────┘
```

### 3.2 SDBGP command types

| Command | Type code | Request | Response | Description |
|---|---|---|---|---|
| GET_CONF | `0x01010010` | (empty) | Configuration blob | Preamble — always sent before READ; each call emits one line to the A53 serial log |
| READ_MEMORY | `0x01040021` | mem_arg{access,addr,size} | mem_result + data | Read A53 physical address space. Window: `[0, 0xC0000)` = 768 KiB SRAM |
| WRITE_MEMORY | `0x0104xxxx` | mem_arg + data | mem_result | Write to A53 address space (evidence-gated; command_no from spec table scan) |
| GET_MSGBUF | `0x01190201` | (2 u32 args, ignored) | NUL-terminated text | Read the EL3 serial boot log ring (at PA 0xEC000000, capacity 0xF0000) |
| GET_SYSHUB_TLB | `0x01200111` | {start, count} as 2 u64 | 0x20-byte TLB records | Read the A53's Syshub TLB entries (G6↔PA translation table) |
| ADDRESS_TRANSLATION | `0x01200011` | VA (u64) | 4× PAR_EL1 (u64) | Ask A53 to translate a virtual address through its own EL0/EL1/EL3 MMU |

**Response pattern:** Response type = `(request_type & 0x00FFFFFF) | 0x02000000`. Example: `0x01040021` → `0x02040021`.

### 3.3 Memory access encoding

The `access_and_type` field in `deci5s_mem_arg`:

```
Bits [31:8]  = memory type (address space selector)
Bits [7:0]   = access size encoding (derived from address | length alignment)
```

| Memory type | Meaning | Observed |
|---|---|---|
| `0x020100` | PA_TO_EL3 (physical → A53 EL3 view) | Default for SRAM reads |
| `0x020000` | (alternate physical space) | Seen in kernel-accepted responses |
| `0x020200` | (alternate physical space) | Seen in kernel-accepted responses |
| `0x400000` | (undocumented space) | Seen in kernel-accepted responses |
| `0x430000` | (undocumented space) | Seen in kernel-accepted responses |

**Access size encoding** (from address | length alignment):

| Condition | Encoding |
|---|---|
| `(addr \| len) & 1` | `0x01` (byte) |
| `(addr \| len) & 2` | `0x03` (halfword) |
| `(addr \| len) & 4` | `0x04` (word) |
| `(addr \| len) & 8` | `0x05` (doubleword) |
| else | `0x06` (quadword aligned) |

---

## 4. The a53mm IOMMU mapper interface

The `/dev/a53mm` device provides direct access to the A53's IOMMU command ring. This is the production interface used by the GPU driver to manage virtual-to-physical address translations.

### 4.1 give_direct_mem_to_mapper (ioctl 0xC030AC02)

Maps host-owned physical memory into the A53's address space for DMA:

```
Input:  6 × u64 slots
  slot[0] = PID (must be nonnegative)
  slot[1] = host VA (must < 0x5000000000)
  slot[2] = size (2 MiB aligned, 0 = treated as 2 MiB)
  slot[3] = alignment constraint (2 MiB aligned)
  slot[4] = flags (0 or 1)
  slot[5] = user pointer for 8-byte result

Output: 8-byte mapped offset (A53-visible address for the shared region)
```

### 4.2 call_indirect / submit (ioctl 0xC030AC03)

Submits a command buffer to the A53's input ring:

```
Input:  6 × u64 slots
  in[0] = controller index (0..5 for the 6-channel pipeline)
  in[1] = mapped buffer address (from give_dmem result)
  in[2] = buffer length in bytes
  in[3] = pointer to 8-byte completion result area
  in[4] = pointer to u32 handle output
  in[5] = tag

The buffer contains A53 command ring words:
  0xC084 = fence (benign no-op)
  Other opcodes = IOMMU map/unmap/remap (see Section 14)
```

### 4.3 poll_completion (ioctl 0xC004AC0D)

```
Input:  u32 handle (from submit)
Output: writes to the completion area specified at submit time
```

The kernel observes an 8-byte completion: `{u32 status, u32 info}`. A change from the initial `0xCCCCCCCC` sentinel indicates the A53 processed the command.

---

## 5. Syshub/secure-mail kernel functions

These functions operate at the kernel↔hypervisor↔A53 boundary:

| Kernel function | Image offset | Selector | Description |
|---|---|---|---|
| `sceSblMp4SyshubSetTlbs` | `0xE42F70` | `0x16` | Write Syshub TLB entries (0x20-byte records). Configures the G6↔PA address translation. |
| `sceSblMp4SyshubDumpTlbs` | `0xE430E0` | `0x17` | Read Syshub TLB entries (0x18-byte records). Called 4× per coredump cycle. |
| `sceSblMp4SetDvmSdpControl2` | `0xE43340` | `0x19` | Write DVM/SDP control register. This is the IOMMU coherence configuration. |
| WAC binary loader | `0xE430D0` | id `0x3D` | Loads WAC (Write-Access Control?) binary blobs. |
| `sceSblServiceSysMailSend` | `0x5B44A0` | — | Generic secure-mail send: `(service, msg, len, reply, &rlen, flags)`. |
| AMM-WAC info dump | `0xC31530` | — | Dumps AMM-WAC loader-side state. BAR2 base = zcn_bar2 (RT-verified). |

**Critical observation:** `sceSblMp4SetDvmSdpControl2` (selector 0x19) writes the DVM/SDP control register that governs IOMMU coherence behavior. The decompiled A53 firmware shows that the DVM/SDP control value is a deterministic `f(AUTHID)` — the x86 kernel configures this via the selector, and the A53 uses the AUTHID stored in softc+0x4B8 as the lookup key.

---

## 6. Hypervisor TMR interface (scope of evidence)

The kernel has a VMMCALL interface and TMR-related state slots. This establishes
that TMR operations exist; it does **not** establish that TMR is what causes the
observed all-`0xFF` reads from A53/G6-valued candidate addresses.

### 6.1 VMMCALL interface

| Service | EAX | Description |
|---|---|---|
| TMR operations | `0x14` | Manage trusted memory region protection |

The kernel passes TMR structures to the hypervisor via:

```c
// kernel_offsets_1360.h
KOFF_VMMCALL_DISPATCH = 0xE26F10  // mov rcx,rsi; mov eax,0x14; mov ebx,edi; vmmcall
```

### 6.2 TMR state slots

| Slot | Selector | Offset | Layout |
|---|---|---|---|
| TMR slot 0x1E | restore | `0x2C193C0` | `{..., u64 ptr @ +0x10, u64 len @ +0x18}` |
| TMR slot 0x1F | unmap | `0x2C193D8` | `{..., u64 ptr @ +0x10, u64 len @ +0x18}` |

The `hv_restore_pt_tmr` wrapper at `0x647220` and the TMR query function at `0xEC5A50` manage these structures.

**Impact on A53 access:** unresolved. On the measured 13.60 run, selected low
candidate PAs had present identity dmap entries but returned all `0xFF`, while
another numeric high-PA candidate returned mixed bytes. The recorded TMR table
did not contain the tested low G6-valued addresses. These observations do not
attribute the read contents to TMR, EPT, the fabric, or a particular backing
region. See `DMAP_FINDINGS_REPORT_EN.md`, `TEST_LOG_13.60_EN.md` §S5.3/§S6, and
the dual-side memory-map ledger.

---

## 7. AUTHID authorization model

AUTHID is the central authorization credential for all A53 interactions. It is a 64-bit value stored in the FreeBSD `ucred` structure and checked by both the kernel device drivers and the A53 firmware itself.

### 7.1 Kernel-side AUTHID management

```c
// From a53_kernel_lib.c — the AUTHID swap pattern
static void auth_scope_begin(struct auth_scope *scope) {
    pid_t pid = getpid();
    scope->previous_auth_id = kernel_get_ucred_authid(pid);
    kernel_set_ucred_authid(pid, SYSCORE_AUTH_ID);  // 0x4800000000000007
    scope->active = 1;
}
```

The kernel stores the AUTHID in the process credential structure at `ucred+0xBC`. The `kernel_get_ucred_authid()` and `kernel_set_ucred_authid()` functions in the ps5-payload-sdk manipulate this field.

### 7.2 A53 firmware-side AUTHID check

When `/dev/mp4/dump` is opened, the kernel captures the opener's AUTHID and stores it in the softc driver structure. The A53 firmware then uses this AUTHID for all subsequent authorization decisions:

```
Device open  →  kernel copies ucred+0xBC → softc+0x4B8
                kernel copies per-channel bitmap → softc+0x4B0

A53 firmware reads softc+0x4B8 for:
  • MMC: authid_gate_cmd_dispatch (0x04C02458) — gates IOMMU map/unmap
  • IOC: IOC_authidGatedFlashDispatch (0x04C19124) — gates flash read/write
  • IOC: IOC_executePipelineLoop (0x04C19254) — pipeline-level gate

Authorization check pattern (decompiled from both MMC and IOC):
  bitmap = *(uint64_t *)(softc + 0x4B0) & 0x3FFFFFF;
  authid = *(uint64_t *)(softc + 0x4B8);
  if ((bitmap >> channel) & 1) == 0) → reject
```

### 7.3 Known AUTHID values

| AUTHID | Purpose | Source |
|---|---|---|
| `0x4800000000000007` | SYSCORE — full access to `/dev/mp4/dump` | Kernel static analysis + runtime verification |
| (per-process) | The opener's production AUTHID | From ucred at device open time |

### 7.4 IOC capability flags (in softc+0x4B8 for IOC path)

| Flag | Meaning |
|---|---|
| `0x1000` | Flash read permission |
| `0x2000` | Flash write permission |

---

## 8. The softc driver structure (mp4sc)

The `mp4sc` structure is the kernel's per-device softc for the MP4 driver. It is allocated in kernel memory and contains the mailbox state, command buffers, and authorization context.

### 8.1 Location

Found by walking the kernel's bus device list:

```
bus_data_devices (image + 0x2D58228)
  → linked list via dev+0x18
  → dev+0x58 = nameunit pointer → "mp40" (0x3034706D)
  → dev+0x88 = mp4sc pointer
```

### 8.2 Key offsets

| Offset | Type | Field | Description |
|---|---|---|---|
| `+0x18` | u64 | Resource list | Pointer to BAR resource array |
| `+0x18 → +0x10` | u64 | zcn_bar2 | PCIe BAR2 base for ZCN register access |
| `+0x160` | u32 | Sequence number | Incrementing SDBGP request counter |
| `+0x164` | u32 | Coredump command | Written to trigger the MP4_COREDUMP_CMD (0x20303000) |
| `+0x4A8` | u32 | Executing cmd bitmap | 11-bit field (mask 0x7FF) |
| `+0x4B0` | u64 | Channel permission bitmap | 26-bit mask — per-channel access gate for A53 firmware |
| `+0x4B8` | u64 | AUTHID / capability | MMC: AUTHID from ucred; IOC: capability flags (0x1000/0x2000) |
| `+0x4D0` | u64 | Channel active bitmap | Tracks which channels have pending work |
| `+0x4D8` | u64 | NVMe completion state | Used by IOC_processNvmCompletions |
| `+0x4EC` | u32 | NVMe CQ physical base | Physical base of NVMe completion queue |
| `+0x4FC` | u64 | Config parameter | Passed to IOC execute context |

### 8.3 Mailbox slot discovery

The `initialize_mailbox()` function discovers the SDBGP mailbox layout within mp4sc by pattern matching:

```
1. Open /dev/mp4/dump, start a session via IOCTL_START
2. Wait for device event (A53 acknowledges session)
3. kernel_copyout(mp4sc, snapshot, 0x1000)  — snapshot 4 KiB
4. Scan for flags pattern 0x212 (session-active marker)
5. Walk backwards to find state machine field (phase 3, 7, or 0xF)
6. Walk forward to find buffer slot (kernel VA pattern: top bytes 0xFFFFFF, 
   bottom 20 bits zero = page-aligned)
7. Derive:
     buffer_slot = mp4sc + offset_of_buffer_va
     iommu_slot  = buffer_slot - 8   (IOMMU address for A53 DMA)
     size_slot   = buffer_slot - 16  (buffer capacity)
```

### 8.4 Security observation

The softc structure resides in ordinary kernel memory with no integrity protection (no HMAC, no hardware seal). With kernel read/write, any field can be modified — including the AUTHID and permission bitmap. This is finding **S-10** in the security report.

---

## 9. Kernel global state: a53mm_context

The `a53mm` module maintains global state for the IOMMU mapper interface:

| Offset from image base | Field | Size | Description |
|---|---|---|---|
| `0x3A88318` | a53mm_context | 0x9A0 | Full context structure (memset at module load) |
| `0x3A88340` | Mutex | — | "a53mm state mtx" |
| `0x3A88350` | modify_priv_td | 8 | Thread descriptor for privilege modification |
| `0x3A88430` | State machine | 8 | Current state (0 = idle, nonzero = active) |
| `0x3A88438` | Context list head | 8 | Linked list of per-PID contexts (`{next, obj}`, obj+0xBC = pid) |
| `0x3A88638` | current_owner | 4 | PID of current owner, -1 = free |
| `0x3A884D8` | indirect IRS base | 8 | Per-controller indirect input ring state |
| `0x3A88AA8` | Single-open lock | — | Prevents concurrent opens of /dev/a53mm |
| `0x3A88B68` | Opened flag | 4 | 1 = device is held |
| `0x3A88440` | PTE ring state | — | IOMMU page table entry ring |

---

## 10. ZCN BAR2 register doorbell

The ZCN (Zeroize/Crypto/NVMe) PCIe device provides BAR2-mapped registers that serve as the hardware doorbell for A53 communication.

### 10.1 BAR2 discovery

```
mp4sc + 0x18 → resource list → resource + 0x10 → zcn_bar2
```

### 10.2 Doorbell sequence

To trigger the A53 to process a SDBGP command buffer:

```c
// 1. Write buffer IOMMU address (split high/low)
kernel_write32(zcn_bar2 + 0xf7000, (uint32_t)(iommu >> 32));  // IOMMU addr high
kernel_write32(zcn_bar2 + 0xf8000, (uint32_t)iommu);          // IOMMU addr low

// 2. Write buffer size
kernel_write32(zcn_bar2 + 0xf9000, (uint32_t)raw_size);       // buffer capacity

// 3. Write sequence number and command to mp4sc
kernel_write32(mp4sc + 0x160, request_sequence);               // sequence counter
kernel_write32(mp4sc + 0x164, MP4_COREDUMP_CMD);               // 0x20303000

// 4. Ring the doorbell
kernel_write32(zcn_bar2 + 0xf6000, MP4_COREDUMP_CMD);         // triggers A53
```

The A53 firmware reads the IOMMU address from these registers, translates it through its Syshub TLB to find the physical buffer, processes the SDBGP commands, and writes the response into the same buffer. The kernel then `kernel_copyout()`s the response.

### 10.3 Register map

| BAR2 offset | Direction | Purpose |
|---|---|---|
| `0xF6000` | Write | Doorbell trigger (command value) |
| `0xF7000` | Write | IOMMU buffer address [63:32] |
| `0xF8000` | Write | IOMMU buffer address [31:0] |
| `0xF9000` | Write | Buffer capacity in bytes |

---

## 11. Physical address domains and dmap

The x86 kernel and A53 processor use different physical address spaces. Understanding their mapping is essential to interpreting dump data.

### 11.1 Address domain table

| Domain | Range example | Used by | Notes |
|---|---|---|---|
| x86 host PA | `0x0` — observed values through `0x900000000` | x86 MMU, DMA | Includes low RAM and high candidate regions; check the captured physmap and per-boot dmap evidence |
| x86 kernel VA | `0xFFFFFFFF80200000`+ | Kernel text/data | image_base = kdata_base - 0xCC0000 |
| x86 dmap VA | per-boot randomized | Direct physical mapping | measured base = `pml4_VA - cr3`; do not use the static `0xFFFFF80000000000` as the captured runtime base |
| A53 G6 | `0x88000000`+ | Syshub TLB mapped | Syshub translates A53 accesses; the exact general G6→host-PA formula is not established in this evidence set |
| A53 CPU VA | `0x04C00000` (SRAM) | A53 EL3 code execution | Mapped by A53 internal MMU |
| IOMMU VA | Per-process | GPU virtual addresses | A53 manages the page tables |

### 11.2 Key physical address ranges

| PA range | Contents | Accessible from x86? |
|---|---|---|
| `0x1C000000` | A53 `privdram` anchor | Mapped and non-zero data was returned by `kernel_copyout()` on the measured boot |
| `0x88100000` | Low candidate G6/LMA-valued address | Present in the measured x86 dmap; read returned all `0xFF` |
| `0x88400000` | Low candidate controller/G6-valued address | Present in the measured x86 dmap; read returned all `0xFF` |
| `0x800000000` | Candidate numeric ×16 of reference LMA `0x80000000` | 64 KiB read returned mixed bytes; relation to A53 firmware is unverified |
| `0x884200000`–`0x884900000` | Candidate high PAs used for `a53-ctrl-*` captures | Captures contain allocation records; mapping to A53 controller DRAM code is unresolved |

**Interpretation:** page-table presence, `physmap`/`phys_avail` membership, successful x86 reads, and A53 G6 backing are distinct observations. An all-`0xFF` read is not proof of an absent PTE, and a non-`0xFF` high-PA read is not proof of an A53 alias. The current Syshub table in `workbench/a53_crossref.py` is partly hard-coded, and its `map_g6_to_host_pa()` function is unimplemented; do not use that report as a validated general translation.

### 11.3 dmap measurement

The runtime dmap base is derived (not hardcoded):

```c
dmap_base = pml4_VA - cr3
// where pml4_VA = vmspace+0x308, cr3 = vmspace+0x310
// vmspace found via allproc walk → proc+0x200
```

The constant `0xFFFFF80000000000` appears in kernel text but the actual runtime value may differ (depends on KASLR).

---

## 12. Kernel offset index (13.60)

All offsets are from the runtime image base (`kdata_base - 0xCC0000`, typically `0xFFFFFFFF80200000`).

### 12.1 Code offsets

| Offset | Symbol | Tag | Description |
|---|---|---|---|
| `0x834340` | `a53mm_ioctl_dispatch` | RT | Main a53mm ioctl handler |
| `0x819AA0` | `a53mm_call_indirect_buffer` | RT | Submit command to A53 input ring |
| `0x8196B0` | `a53mm_give_direct_mem_to_mapper` | ST | Map host memory for A53 DMA |
| `0xB95A20` | Input ring append | ST | Enqueue command to A53 ring |
| `0xD95890` | Input ring submit | ST | Trigger A53 ring processing |
| `0xE42F70` | `sceSblMp4SyshubSetTlbs` | ST | Write Syshub TLB entries (selector 0x16) |
| `0xE430E0` | `sceSblMp4SyshubDumpTlbs` | ST | Read Syshub TLB entries (selector 0x17) |
| `0xE430D0` | WAC binary loader | ST | WAC blob loader (index 1, id 0x3D) |
| `0xE43340` | `sceSblMp4SetDvmSdpControl2` | ST | DVM/SDP control (selector 0x19) |
| `0x5B44A0` | `sceSblServiceSysMailSend` | ST | Generic secure-mail send |
| `0xE26F10` | VMMCALL dispatch | ST | `mov eax,0x14; vmmcall` TMR management |
| `0xEC5A50` | TMR query function | ST | Query TMR state |
| `0x647220` | `hv_restore_pt_tmr` wrapper | ST | Restore TMR page table state |
| `0xC31530` | AMM-WAC info dump | ST | AMM-WAC loader diagnostics |

### 12.2 Data offsets

| Offset | Symbol | Tag | Description |
|---|---|---|---|
| `0x18F446C` | HW selector | RT | Devkit/retail mode dword (read+written) |
| `0xB178B0` | Gate selector==2 | RT | Returns (sel == 2) |
| `0xB178D0` | Gate devkit | RT | Returns (sel == 3 \|\| sel == 4) — gates a53mm indirect-call |
| `0x3A88318` | a53mm_context | RT | 0x9A0-byte global state |
| `0x2C193C0` | TMR slot 0x1E | ST | TMR restore state |
| `0x2C193D8` | TMR slot 0x1F | ST | TMR unmap state |
| `0x3BD8B80` | phys_avail[] | ST | Physical memory availability pairs |
| `0x3BC5310` | s4_preserved_physmap[] | ST | Preserved physical map for S4 |
| `0x3599E80` | allproc | ST | Process list head |
| `0x2D58228` | bus_data_devices | RT | Bus device linked list |

### 12.3 Constants

| Name | Value | Description |
|---|---|---|
| DMAP base | `0xFFFFF80000000000` | Static constant (runtime may differ) |
| SYSCORE_AUTH_ID | `0x4800000000000007` | AUTHID granting full A53 debug access |
| MP4_COREDUMP_CMD | `0x20303000` | Command value for A53 doorbell trigger |
| A53 SRAM window | `[0, 0xC0000)` = 768 KiB | Readable via SDBGP READ_MEMORY |

---

## 13. Data flow diagrams

### 13.1 SDBGP read flow (Channel A)

```
x86 userland                 x86 kernel                   A53 (EL3)
     │                           │                           │
     │  open("/dev/mp4/dump")    │                           │
     │  with SYSCORE AUTHID      │                           │
     │ ─────────────────────────>│                           │
     │                           │  IOCTL_START              │
     │                           │  (session handshake)      │
     │                           │ ─────────────────────────>│
     │                           │  <── session ACK ─────────│
     │                           │                           │
     │  build DECI5S packet      │                           │
     │  in kernel buffer         │                           │
     │   • GET_CONF preamble     │                           │
     │   • READ_MEMORY cmd       │                           │
     │                           │                           │
     │  kernel_copyin(packet     │                           │
     │    → shared DMA buffer)   │                           │
     │                           │                           │
     │  Write ZCN BAR2 doorbell: │                           │
     │   0xF7000 = IOMMU hi     │                           │
     │   0xF8000 = IOMMU lo     │  ───── doorbell ─────────>│
     │   0xF9000 = size          │                           │
     │   mp4sc+0x164 = 0x20303000│                          │
     │   0xF6000 = 0x20303000   │                           │
     │                           │                           │
     │  kevent(EVFILT_READ)      │                           │
     │  ─── wait ────────────────│  A53 reads buffer via     │
     │                           │  Syshub TLB (G6→PA)       │
     │                           │  Processes SDBGP commands  │
     │                           │  Writes response to buffer │
     │                           │  <── event notification ──│
     │                           │                           │
     │  kernel_copyout(buffer    │                           │
     │    → response)            │                           │
     │  parse response:          │                           │
     │   validate magic, seq,    │                           │
     │   find mem_result record, │                           │
     │   extract data payload    │                           │
```

### 13.2 a53mm command flow (Channel B)

```
x86 GPU driver              x86 kernel (a53mm)            A53 (EL3)
     │                           │                           │
     │  open("/dev/a53mm")       │  devkit gate check        │
     │ ─────────────────────────>│  single-open lock         │
     │                           │  per-PID context create   │
     │                           │                           │
     │  give_dmem(0xC030AC02)    │  validate slots           │
     │ ─────────────────────────>│  map host PA for DMA      │
     │                           │  return mapped offset     │
     │                           │                           │
     │  Build command buffer:    │                           │
     │   [IOMMU map/unmap cmds]  │                           │
     │   [fence 0xC084]          │                           │
     │                           │                           │
     │  submit(0xC030AC03)       │  verify PID has context   │
     │ ─────────────────────────>│  append to input ring     │
     │                           │  signal A53               │
     │                           │  ──────────────────────> │
     │                           │                           │
     │                           │  A53 reads input ring     │
     │                           │  authid_gate_cmd_dispatch │
     │                           │   checks softc+0x4B0/4B8 │
     │                           │  Processes IOMMU commands │
     │                           │  Writes completion        │
     │                           │                           │
     │  poll(0xC004AC0D)         │                           │
     │ ─────────────────────────>│  check completion area    │
     │  <── completion status ───│                           │
```

---

## 14. Cross-reference: kernel functions → A53 firmware handlers

| Kernel function | Kernel offset | A53 firmware handler | A53 SRAM address | Subsystem |
|---|---|---|---|---|
| a53mm_ioctl_dispatch | `0x834340` | authid_gate_cmd_dispatch | `0x04C02458` | MMC auth |
| a53mm_call_indirect (input ring) | `0x819AA0` | MmPipelineApp_updateRings | `0x04C0397C` | MMC pipeline |
| sceSblMp4SyshubSetTlbs (sel 0x16) | `0xE42F70` | syshub_init_all (via TLB write) | — | Syshub config |
| sceSblMp4SyshubDumpTlbs (sel 0x17) | `0xE430E0` | (Syshub TLB read handler) | — | Syshub query |
| sceSblMp4SetDvmSdpControl2 (sel 0x19) | `0xE43340` | MmPipelineApp_submitDvmTlbi | `0x04C113F8` | DVM coherence |
| /dev/mp4/dump read (SDBGP) | — | READ_MEMORY dispatcher | (spec table) | Debug |
| /dev/mp4/dump read (GET_MSGBUF) | — | EL3 boot log ring handler | — | Diagnostics |
| /dev/mp4/dump read (ADDRESS_TRANSLATION) | — | MMU AT instruction executor | — | Debug |
| Coredump cycle (4× DumpTlbs) | — | Syshub TLB serializer | — | Diagnostics |
| IOC flash commands (via IOC path) | — | IOC_authidGatedFlashDispatch | `0x04C19124` | NVMe flash |
| IOC pipeline processing | — | IOC_executePipelineLoop | `0x04C19254` | IOC pipeline |

---

## 15. Security-relevant observations

### 15.1 Shared authorization state without integrity protection

The softc structure (mp4sc) contains the AUTHID and permission bitmap in ordinary kernel memory. With kernel read/write, an attacker can:
- Read the current AUTHID and permission bitmap
- Modify the AUTHID to gain elevated A53 permissions
- Modify the permission bitmap to unlock additional channels

No HMAC, hardware seal, or integrity check protects these fields.

### 15.2 Devkit gate bypass

The hardware selector at `image+0x18F446C` controls the devkit/retail mode gate. Changing this dword from 2 (retail) to 3 or 4 (devkit) enables:
- Opening `/dev/a53mm` (the IOMMU mapper interface)
- Submitting arbitrary commands to the A53's input ring

This requires kernel write, which is a prerequisite for all A53 interactions.

### 15.3 AUTHID swap pattern

Every A53 interaction begins by swapping the caller's AUTHID to SYSCORE (`0x4800000000000007`), performing the operation, and restoring the original. This pattern is atomic per-operation but not locked — a concurrent operation could observe an unexpected AUTHID.

### 15.4 Dual-channel security model

The A53 firmware enforces authorization on **both** channels independently:
- Channel A (SDBGP): The A53 reads the AUTHID from the SDBGP session context
- Channel B (a53mm): The A53 reads the AUTHID/bitmap from softc+0x4B0/0x4B8

Both use the same 26-bit bitmap mask (`& 0x3FFFFFF`) and the same softc offsets. This suggests the A53 firmware does not distinguish between the two kernel interfaces — it trusts whatever authorization state is in softc.

### 15.5 TMR as the final defense

Even with kernel read/write and devkit mode, the cause of the all-`0xFF`
candidate reads remains unresolved. The kernel exposes TMR-related state
(slots at `0x2C193C0` / `0x2C193D8`), but no current evidence ties those active
slots to the tested G6-valued ranges. Do not treat TMR as the established
blocker without a range-level match and a controlled read comparison.

---

*This document is part of the PS5 A53 security analysis for bug bounty report submission.*
*All findings are derived from analysis of existing dump data — no exploitation tools are included.*
