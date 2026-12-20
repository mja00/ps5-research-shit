# Test Log — PS5 13.60 (hardware + static analysis)

**Last updated:** 2026-11-16 (afternoon session 3)
**Objective:** read the A53's DRAM from the x86 side (firmware, keys), then native PS5 FPKG.
**Scope:** everything tested so far, everything that FAILED (important), everything decoded, and the pending test queue.

---

## 1. Environment

- Consoles: retail FW 13.60 units (tester 🌚; one more unit on the partner's side). 3 units total have been used for kernel runs.
- Payloads: ring-0 ELF via the scene chain (loader → payload). Build: `prospero-clang --target=x86_64-sie-ps5` (SCE SDK 10.000 + ps5-payload-sdk v0.45 sysroot).
- Output: console `/data/*` + notifications. Captures in `workbench/hw-capture/`.
- Static: Ghidra, project `secret` — `kernel_13.60.elf` (kernel) and the SRAM capture; **`a53_0100.elf` = firmware 1.00, closed, deemed unusable as a 13.60 reference (Senior's decision)**.

## 2. Hardware runs (chronological)

### Run 1 — 4-site patches (repeated, 5+ runs, 3 units)
- Test: apply the 4-site patch set (`0xC428CF`, `0xC42613`, `0xC42624`, `0xC4262B`, relative to the image base; idempotent, with read-back verification).
- **Result: GREEN.** "patches active" notification on every run; read-back conforms; no side effects observed (console stable).
- Consequence: `/dev/mp4` unlocked (all 4 `mp4_device_open` gates fall).

### Run 2 — Full SRAM dump + MDSR (payload `A53-1360?by_witchking.elf`, log `a53-dump-1360.txt`)
- Test: SDBGP transport via `mp40` (MDSR staging), dump of the `[0, 0xC0000)` window, then G6 DRAM segments.
- **Result: GREEN for SRAM.** 768 KB captured (8 chunks, 0 refusals). Files: `a53-sram-full.bin`, `io_mdsr.txt`, `mm_mdsr.txt`.
- **Result: RED for DRAM.** All G6 segments (`0x88100000` a53.elf, `0x88400000+` controllers) → **FAILED st=0x20** (transport silence, not even a structured error status).
- Cross-validation: dump repeated on a 2nd unit → **121/192 4K blocks byte-identical**; the diffs cleanly separate firmware code (deterministic) from boot state (variable).

### Run 3 — EL3 boot log (GET_MSGBUF, 2 units)
- Test: `MP4_GET_MSGBUF` before any GET_CONF traffic (each GET_CONF evicts one log line).
- **Result: GREEN.** 36 KB (fresh boot, size = reference) / 87 KB (worn unit). File: `a53-el3-log.txt`.
- The log contains the **A53's own memory map** (see §4).

### Run 4 — Spec enumeration + memory probes
- Test: scan for the spec table (opcodes) inside the SRAM window + mem_type matrix + DRAM probes.
- **Result: RED.** Zero written-opcode patterns in the 768 KB (the spec table lives outside the readable window — loader data pointed at G6 `0x8801f000`). 3 readable mem_types: `0x020100`, `0x020000`, `0x020200`; 5 refused.
- **GET_SYSHUB_TLB (`0x01200111`): empty response** (8-byte file).
- **ADDRESS_TRANSLATION (`0x01200011`): no response** on production 13.60.

### Run 5 — authid sweep (TMR/DVM-SDP lever)
- Test: open the device under different authids (`0x4800000000000007`, `0x03`, `0x04`, `0x05`), then re-probe DRAM (hypothesis: TMR policy follows the opener's authid, `softc+0x4b8`).
- **Result: RED.** 0/6 for all — the authid hypothesis unlocks nothing via SDBGP. (The theory may still matter for the install path, not the debug transport.)

### Run 6 — SDBGP write probe (closed loop)
- Test: write a 16-byte pattern into SRAM + read back.
- **Result: AMBER.** A `status=0` response arrived, but the parser demanded `transferred == requested` and rejected. Parser fixed (accept `status=0` regardless of transferred).
- **State: to be rerun** — the read-back decides. Best signal so far for an A53 write primitive.

### Run 7 — DevKit mode (selector → 3)
- Test: write the hardware selector to 3 (`0xffffffff81af446c`, 1 dword, reversible) in the combined payload.
- **State: implemented; effect on the install path NOT tested** (next run: attempt a real package install in devkit mode).

### Run 8 — Combined payload `a53_full_psd.elf` (release `full-run`) — **AWAITING TESTER**
- Contents: patches + devkit mode + EL3 log + full SRAM + DRAM probes + direct-map hunt (`[dm]`) + final patch re-check.
- **The direct-map test NEVER ran on hardware** — that is the missing decisive test (see §5).

## 3. PROVEN negative results (do not re-test as-is)

1. SDBGP cannot read beyond `[0, 0xC0000)` — across all mem_types, silence mode (no structured 0x20 status for DRAM).
2. The SDBGP spec table is not inside the readable SRAM window.
3. GET_SYSHUB_TLB: empty in production.
4. ADDRESS_TRANSLATION: does not answer in production.
5. **Updated by S6:** the x86 dmap was measured and six direct/high candidate PAs were probed. Low candidates `0x88100000`/`0x88400000` returned all `0xFF`; candidate host PA `0x800000000` returned mixed bytes. This proves a readable host PA, not an A53 alias.
6. authid sweep: no effect on the debug transport.
7. The x86 dmap contains present identity entries for low candidates `0x88100000`/`0x88400000` on the measured boot, but reads returned all `0xFF`. The backing relationship to A53 G6 remains unresolved.

## 4. EL3 boot log decode (our map of the A53)

Source: `workbench/hw-capture/a53-el3-log.txt` (2 units).

### mm4p parameters (lines 91-107)
| Parameter | Value |
|---|---|
| `mm4p_flags` | 1 (0 in 11.60 — fail0verflow labels it "QAF") |
| `mm4p_msi_address` | `0xfee00000` |
| MSI vectors | loader0 `0x58`, io `0x59`, mm `0x5a`, loader1 `0x5b` |
| `mm4p_pasid_kernel` | 1 |
| `mm4p_mm_rings_ioma` | `0x50c00000` |
| `mm4p_mapper_page_table_ioma` | `0x54000000` |
| `mm4p_iommu_command_buffer_pa` | `0x15e40000` (host!) + size `0x2000` |
| `[WAC] mm4p_amm_wac_ctrl` | 0 |

### EL3 layout (format: `host PA/VA + size -> G6`)
- a53.elf: G6 `0x88100000`, 0x171140 bytes, loaded by PSP (backing unknown, `[0x0 + 0x0]`).
- Controllers (G6 `0x88400000..0x884F0000`): dev text/data, mm/io/controller dram text/data.
- `MAP:` (A53 MMU, stage 1): VA `0x6400000` → G6 `0x88420000` R-X, VA `0x6483000+` → RW, etc. **Controller code runs at VA 0x6400000 and physically lives in G6.**
- `m_offSyshubIfDramPriv4K = 0x18000 (PA:0x1c000000)` — Syshub private DRAM, host side.
- `MP4_EL0_MM_VADDR_SHARED_HEAP_BASE = 0x04426000`.
- TMR protect range: `0x0 + 0x5f0000`.

## 5. Static kernel 13.60 decodes (Ghidra, 2026-11-16)

### A53MM ABI (all verified in `kernel_13.60.elf`)
- Dispatcher: `a53mm_ioctl_dispatch` `0xffffffff80a34340`.
- `0xC030AC03` (indirect buffer call, `0xffffffff80a19aa0`) — 48 bytes, 6 u64 slots:
  `[0x00]` u32 controller (<3) · `[0x08]` u64 buffer address · `[0x10]` u32 length (1..0x1000000) · `[0x18]` u64 completion pointer (future+8; 8 result bytes are copied there) · `[0x20]` u64 handle-out ptr (optional) · `[0x28]` u32 tag. **No address validation whatsoever.**
- Completion poll: **`0xC004AC0D`** (arg u32 handle) → dest + 8 result bytes.
- `0xC030AC02` (give_dmem, `0xffffffff80a196b0`): submitted PTE = dword0 fixed `0x1d1`, dword1 `(mode<<28) | ((len>>7)&0xfffc000) | ((phys>>21)&0x3fff)` — **phys = 14-bit 2 MB granule index (< 32 GB)**; mode 1 marks the bitmap at `proc+0x3130`.
- Input-ring ISA (`FUN_ffffffff80d95890`, append `FUN_ffffffff80d95a20`): header bits 8-11 = **payload dword count**. Three known commands: `0x1d1` PTE-map (1 payload), `0x20c` indirect-call (2 payloads: addr_lo, len24), `0xc084` fence (0 payload). Sequence read at `ir+0x50` BEFORE the append.
- Buffers: indirect irs `0xffffffff83c884d8 + i*0x68`; PTE ring `0xffffffff83c88440`.
- `0xC018AC0B`: mapper offset = pa − gameBudgetPA.

### Kernel anchors (offsets from the image base `kdata_base − 0xED0000`)
| Object | Static address | Offset |
|---|---|---|
| DMAP base | constant `MOV RAX,-0x80000000000` @ `0xffffffff80c4450a` (+2 sites) | — |
| `phys_avail[]` | `0xffffffff83dd8b80` | `0x3dd8b80` |
| `s4_preserved_physmap[]` | `0xffffffff83dc5310` | `0x3c5310` |
| its counter | `0xffffffff83dc5300` | `0x3c5300` |
| `mp4_ioctl_8014410d_gate` | called at boot (getmemsize) AND in the a53mm dispatch (gated mailbox kick) | TBD |

### What the docs say about the block (synthesis of `A53_KERNEL_API_13.60_AUDIT.md` + comparison)
- The kernel read handlers exist in **all** firmwares 5.00→13.60; the coredump (address,size) pairs are hardcoded ≤ 0xC0000 (`mp4_coredump_entry`).
- The 1.00 reference spec table has **no** `0x01040021 READ_MEMORY` entry; public 13.60 measurements confirm reads work inside the window → the block is the **window**, not the opcode.
- **WAC is the 13.60 addition**: `mp4_map_system_page_table_wac`, `mp4_wac_index`, `mp4_wac_info`, `a53mm_mem_mapped_init`, the `MM_CODE_WAC CROSS MAPPING` region VA `0x04C80000` (0x12F58 bytes), `MmcBootConfig → mm_fixed_code_wac` copies. Absent from 11.60 logs. **This is the leading candidate for Senior's "hardware thing".**
- Kernel levers identified: `dumpTlbs` (secure-mail selector **0x17**, `0xffffffff80e42f70`); DVM/SDP control (selector **0x19**, `0xffffffff80e43340`, control = `v|v<<20|v<<40`, `v = softc+0x4b8*8+4` = function of the opener's authid); `hv_iommu_restore_pt_tmr/unmap` (VMMCALL 0x1e/0x1f); mapper PT IOMA `0x54000000`; IOMMU command buffer in host RAM `0x15e40000`.
- A53-side ISA (1.00 reference, DWARF — **lead, not production**): `updateCommand_App` `0x060050f4` dispatches app opcodes `0x21..0x25` = Map/Unmap/Remap/MultiMap/MapDirect.

## 6. Working theory (Senior, supported by the evidence above)

> Inside the A53, at boot, a layer initializes (MMU/Syshub/WAC) that blocks reads of its DRAM — not a code check, a hardware thing. The kernel knows how to program that layer. If we read the WAC / Syshub TLBs via the kernel and understand where it is, we can unlock it → direct DRAM reads → firmware + keys.

Concrete unlock chain (in cost order):
1. **physmap/dmap** (no patch, zero risk): is the A53 carve-out RAM visible to the kernel? If yes → read EVERYTHING directly, question closed.
2. **WAC state**: read `mp4_wac_index`/`mp4_wac_info` in kernel data (our RW).
3. **`dumpTlbs` (0x17)**: read the Syshub TLBs the way the kernel does.
4. **IOMMU command buffer**: PA `0x15e40000` = host RAM; the PTE format is decoded; if TLBs are programmed via that buffer, we write our own entries (DRAM window) → closed-loop SDBGP re-probes.
5. In parallel: rerun the SDBGP write probe (fixed parser).

## 7. Pending test queue

| # | Test | Payload | Expected decision |
|---|---|---|---|
| T1 | physmap + phys_avail dump, classify the A53 PAs | **a53_dram2.elf (BUILT, awaiting run)** | carve-out visible/invisible to the kernel |
| T2 | dmap read `0xfffff80000000000 \| PA` if T1 visible (ELF beacon @ `0x88100000`) | **a53_dram2.elf** | direct DRAM read = YES → full dump, or NO → §6.2 |
| T3 | WAC recon (softc+0x18 → regbase, FW_DEBUG_* registers) | **a53_dram2.elf** | production WAC state |
| T5 | SDBGP DRAM re-probe baseline (3 probes) | **a53_dram2.elf** | reference for the unlock loop |
| T4 | Syshub TLB read (secure-mail selector 0x17) | blocked on the `sceSblServiceMailbox` stub offset (find_sbl_* tools, workbench/sbl13/) | Syshub TLB contents |
| T6 | real package install in devkit mode | a53_full_psd | Node 1 of the FPKG path |
| T7 | mapper indirect (0xC030AC03 + poll 0xC004AC0D) | v3 if T2 negative | does the A53 parser execute indirect buffers |

### dram v2 build notes (2026-11-16)
- Runner: `a53_kernel_lib/main_dram2.c` → `a53_dram2.elf` (147 KB), build via
  `build.ps1 -Main main_dram2.c -OutElf a53_dram2.elf` (link flags fixed: SCE libc.a
  provides the crt + kernel_copyout/copyin/payload_get_args; no explicit crt1.o).
- Proven primitives only: kernel_copyout, the 4-site patches, mp4 ioctls. The
  secure-mail path (T4) waits for the userland `sceSblServiceMailbox` stub.
- Expected outputs: `/data/a53-physmap.txt`, `/data/a53-physavail.txt`,
  `/data/a53-*dmap.bin`, `/data/a53-wac-regs.txt`.

## 8. Method corrections (remember)

- **Do NOT reopen `a53_0100.elf`** as a reference: firmware 1.00, out of scope (Senior's decision). If A53-side static work is needed: our SRAM capture (768 KB, production) is the version-correct source.
- SRAM is not the target — DRAM is. SRAM only serves as the validated transport for closed-loop tests.
- Never guess an encoding: every payload value comes from a static decode or a measured response.
- Any kernel write: idempotent, read-back, reversible.


---

# SESSION 3 — 2026-11-16 afternoon (the dmap breakthrough + the TLB hunt)

## S3.1 — Runs 9..17 (chronological)

### Run 9 — a53_dram2.elf v2 (physmap, tester-fixed offsets)
- Senior's original offsets had a transcription typo (0x3c5310 vs 0x3BC5310 image-relative).
  The tester fixed T1 himself; results:
  - **raw physmap count=18** — 10 regions, raw total ~3.8 GB; regions include high-PA
    ranges (0x474600000 'hi-17G', 0x880000000 'hi-34G')
  - **a53elf PA 0x88100000 / controllers 0x88400000: NOT in any physmap region**
  - privdram 0x1c000000 and iommu-cmdbuf 0x15e40000: COVERED (inside the main region)
- Verdict: GREEN for the physmap read; classification validated.

### Run 10 — a53_dram2 T2/T3 (dmap + WAC)
- T2 dmap reads at the static base 0xfffff80000000000: **FAILED for everything** (rc=-1)
- T3 WAC recon: **GREEN** — softc+0x18 -> regbase == bar2 confirmed on hardware;
  FW_DEBUG_SIGNAL0 = 0x000160f6 (wac_index=0), SIGNAL1 = 0x0002cabe, CNT0..3 = 0x80,
  PUB_ECO0..3 captured. io_flag=1 (MMIO mode).

### Run 11 — a53_mapper.elf (the doorbell probe)
- **EBUSY DIAGNOSIS:** a53mm_context.state = 0x0 (IDLE), modify_priv_td = 0x0, and the
  per-PID context list is EMPTY -> the /dev/a53mm EBUSY is NOT a held state
- devkit mode ON (selector 0->3->restored 0) works cleanly, but **the open stays EBUSY**
  -> the open gate is not the selector
- SDBGP write probe (T7): **NOT confirmed** (rc=-1 clean)
- Consequence: the a53mm open handler decode = open task; the devkit-gate theory
  (kick gating) remains static-only.

### Run 12 — a53_dmaptry.elf v1 (static base) — DECISIVE NEGATIVE
- ALL 10 reads failed INCLUDING the witnesses (PA 0x0/0x1000/64M = plain host RAM)
- Verdict: **the static constant 0xfffff80000000000 is NOT the kernel's dmap base**.

### Run 13 — a53_dmaptry.elf v2 (runtime base measurement) — **THE BREAKTHROUGH**
- dmap base measured: pm_pml4(0xffffc8e522fad000) - pm_cr3(0x22fad000) =
  **0xffffc8e500000000** — MATCH: NO vs the static constant
- witness reads: static FAILED / **derived READ OK**
- **PML4 dump (4 entries only)**: [0] user low, [309] PT self-map, [401] = THE DMAP,
  [511] kernel image — saved /data/a53-pml4.txt
- Page-table walks: privdram 0x1c000000 -> PDE 0x1c0001e3 (2 MB identity), iommu
  0x15e40000 -> 0x15e001e3, **a53elf 0x88100000 -> 0x880001e3 (MAPPED)**,
  controllers -> 0x884001e3 (MAPPED); 0x60000000/0x64000000 NOT-PRESENT
- Ungated reads: witnesses OK, **privdram = REAL DATA**, iommu-cmdbuf = live ring
  state, **G6 window (0x88100000/0x88400000/0x88420000) = 0xFF everywhere**
- Verdict: **the kernel does NOT exclude the A53 PA ranges from its page tables**;
  the x86 portique-1 is OPEN; the G6->PA translation lives in the A53 Syshub.
- Note: the walk's 'phys=0x0' print = a 1GB mask used for 2MB pages (cosmetic).

### Run 14 — a53_dramdump.elf — the 8 MB dump
- dumped PA 0x1c000000..0x1c800000 (8 MB, ~30 s): **19 ELF headers found** —
  ALL are x86-64 kernel modules (machine=0x003E, SCE type 0xFE18) ->
  **the region = the x86 kernel-MODULE staging area**, NOT the A53 firmware
- G6 window probe: **0/192 64K slots non-0xFF** (fully dead for the x86)
- beyond-carveout probes (0x1c800000..0x20000000): live data at every 1 MB step
  (incl. the ASCII string 'STATUS' @ 0x1f900000) — ordinary host RAM content
- Two dumps from two boots: **2048/2048 4K blocks byte-identical** (deterministic
  module staging)

### Run 15 — a53_fwscan.elf — CRASH (the MCE lesson)
- Scanned the full raw physmap (~3.8 GB) for the AArch64 ELF signature
- **The console CRASHED** (auto-reboot) — cause: the physmap's high-PA regions
  (hi-17G/hi-34G etc.) are NOT readable RAM; a successful page-table walk +
  a physical access to an unpopulated target = **machine check**, unrecoverable
  by kernel_copyout
- Verdict: full-RAM x86 scanning = CANCELLED permanently. The physmap list is a
  boot memory LIST, not a readability guarantee.

### Run 16 — a53_coredump.elf (x3 attempts) — the /dev/mp4/dump saga
- Trigger (a53_read) works (rc=0, status=0x0); the dump node:
  - v1: open EPERM -> cause found: **the node checks the opener's authid** —
    dump_1360.c swaps to SYSCORE_AUTH_ID 0x4800000000000007 before open
  - v2 (swap added): open OK but **read() = ENODEV (errno 19), 4 retries identical**
  - v3 (revoke + retries + fd-leak fix): same ENODEV, plus cycle-2 EMFILE
    (leaked fds from earlier runs in the same boot persist across payloads)
- **ROOT CAUSE (static decode):** /dev/mp4/dump is an IOCTL TRANSPORT for the
  mailbox init (IOCTL_START 0x800c410b / ALTER_STATE 0x40184115 / FINISH
  0x80084115->0x8008410f + kqueue), NOT a data source. read() on it is
  structurally ENODEV. The approach is dead BY DESIGN, not by bug.
- Extra evidence: the loader agent process persists across payloads in one boot
  (same image delta + EMFILE carry-over).

### Run 17 — a53_respdump.elf — the raw mailbox response buffer
- buffer_slot = 0xffff88150193d6b8; two 8 KB snapshots saved (c1/c2)
- Content: the two known command headers (kernel pointers) + a 256-entry table
  of pointers to 0xffffd8043930 — **NO TLB records, no mDBG/PD5s tags**
- Verdict: the mailbox response buffer ≠ the coredump buffer. The TLBs live in
  the COREDUMP buffer (2 MB, allocated by mp4_coredump_entry), populated only by
  the coredump STATE MACHINE (multi-phase: each entry advances flags bit0..3 and
  fires a different doorbell — 0xf6000 then 0xfb000; our single a53_read never
  participates in it).

## S3.2 — Static decodes of the afternoon (all in kernel_13.60.elf)

1. **DMAP base**: constant 0xfffff80000000000 exists in the image (3 sites) but
   is NOT the runtime dmap. The real base = pm_pml4 - pm_cr3, randomized per boot.
2. **The coredump builder** (mp4_coredump_entry, 2982 lines): a multi-phase state
   machine (flags @ +0x4ec bits 0..3). Phase packets built as
   {self=0x20, total=0x20, type, cmd_no, u64 arg0, u64 arg1} records.
   **GET_SYSHUB_TLB (0x1200111) x2 with args (0,0) and (1,3)** — our lib sent
   self=0x10 with NO args: the empty response explained.
3. The phase-2 packet embeds a **Syshub register-address list** (families
   0x3d29xxxx, 0x3d01xxxx, 0x3c00xxxx, 0x3a00xxxx, 0x3b00xxxx, 0x3f03xxxx) and
   variants 0x1200113/0x2200113 never seen elsewhere — the register map lead.
4. **Kernel lib fix (2026-11-16 ~16:00)**: a53_single_cmd_exchange gained a
   cmd_self_size parameter; a53_get_syshub_tlb_range(start, count) now mirrors
   the kernel EXACTLY ({self=0x20, total=0x20, args inline as u64s}).
5. p_pid=0xBC and p_vmspace=0x200, vm_cr3=0x310 confirmed at runtime (dram10 +
   dmaptry walks). allproc image-relative = 0x3599E80 (the data-relative value
   0x28C9E80 caused the 'pid not found' bug — fixed in kernel_offsets_1360.h).

## S3.3 — Method corrections (new ones)

- **ONE payload file per test cycle** (the team rule after the naming confusion).
- **Full reboot after any payload that fails with a resource error** (fd leaks in
  the loader's persistent agent process poison later runs).
- **NEVER scan unverified physical ranges** (the MCE crash). kernel_copyout
  survives missing PTEs, NOT missing physical memory.
- A 'dead' payload still buys a proven negative — log it, archive the file,
  never re-run it as-is.


---

# SESSION 4 — 2026-11-16 evening (the HV VMMCALL interface — the goal reframed)

**Frame (Senior):** the sdbgp/debug path is DEAD since ~12.40 — closed permanently, never
re-test. The NEW variable: we can now reach the HYPERVISOR (Byepervisor). Before 5.00 the
x86 direct access worked because the HV did not enforce it; 5.00 = the TMR strengthening.
The goal: understand WHAT the HV enforces on the x86->A53-DRAM path, and unblock it
through the sanctioned channel.

## S4.1 — The hv_restore_pt_tmr machinery (kernel_13.60, decoded)

**Wrapper FUN_ffffffff80647220** (strings 'hv_restore_pt_tmr failed'):
`
for selector in {0x1e, 0x1f}:
    FUN_ffffffff80ec5a50(sel, &ptr_out, &len_out)   // QUERY the saved TMR state
    if ok: FUN_ffffffff80e26f10(sel, ptr)           // DISPATCH the VMMCALL to the HV
    on failure: log 'hv_restore_pt_tmr[%d] failed: %d'
`
Selectors: **0x1e = restore** (called on resume), **0x1f = unmap** (on close).

**THE VMMCALL ABI** (FUN_ffffffff80e26f10, 9 instructions, disassembly-verified):
`
    mov rcx, rsi        ; RCX = pointer to the TMR structure
    mov eax, 0x14       ; EAX = 0x14 = the VMMCALL service number (HV TMR management)
    mov ebx, edi        ; EBX = the selector (0x1e / 0x1f)
    vmmcall             ; -> THE HYPERVISOR
`
**The HV is callable from ring 0 with a 3-register interface** — and our payloads run in
the kernel's guest context: the same VMMCALL is issueable from payload code.

**The TMR state query** (FUN_ffffffff80ec5a50): two GLOBAL SLOTS in kernel memory:
`
slot[0x1e] @ 0xffffffff82e193c0   (image+0x2C193C0)
slot[0x1f] @ 0xffffffff82e193d8   (image+0x2C193D8)
each slot: { u64 ptr @ +0x10, u64 len @ +0x18 }   // the SAVED TMR structure
`
The query returns (ptr, len) for the requested selector. **The TMR structures the HV
enforces are kernel-memory-resident and runtime-readable** (kernel_copyout at the slot's
ptr) — the HV-enforced memory policy is dumpable BEFORE touching the HV.

## S4.2 — Implications for the goal

1. The TMR policy = structures held in kernel memory, passed to the HV by pointer via
   the EAX=0x14 VMMCALL. Dumping them = reading the HV-enforced memory policy.
2. The kernel itself RESTORES the TMR mappings on resume — the sanctioned path exists
   and is callable; the parameters are dumpable first.
3. It was a hypothesis that a TMR mapping might cover an A53-related range. The
   later S5.3 TMR dump found no tested G6 ranges in the three active entries;
   current evidence does not identify TMR as the cause of the `0xFF` reads.

## S4.3 — Next steps (static first, then ONE run)

1. Runtime dump: the two TMR slots (ptr+len) -> the pointed structures -> offline decode.
2. Cross-reference: which structure entries cover the A53 PA ranges (0x88440000 etc.).
3. The kernel diff 11.40<->11.60 resumed (the changed region may touch this machinery).

---

# SESSION 5 — 2026-11-16 evening 2 (the TMR machinery fully decoded)

## S5.1 — The master API: sceSblTmrMap(id, paddr, size) @ 0xffffffff80808080

- Validates: size >= 0x10000, paddr/size 64K-aligned, the id must be set in the
  validity bitmap 0xf1e0000656.
- Registers the region in the **TMR region table @ image+0x36E10E0**
  (0xffffffff838e10e0): 32 slots x 0x28 stride = {u32 id, u64 paddr @+8,
  u64 size @+0x10, u32 state @+0x18, u32 err @+0x1c}; state 2 = mapped.
- Then: gate FUN_80ec5a90 -> tmrMap FUN_80ec5b20 ->
  **DUAL NOTIFICATION**: VMMCALL to the HV (EAX=0x14, EBX=selector, RCX=ptr)
  + secure-mail service 2 to the PSP ('SecReg(map TMR)') + the slots cache
  update. The rollback dispatcher FUN_80e26f30(selector) = the built-in unmap.

## S5.2 — The extended VMMCALL ABI (via sceSblSvpMapPrdyTeeArea, FUN_80ec61a0)

`
VMMCALL: EAX=0x14, EBX=selector, RCX=arg1, RDX=arg2 (callers set RDX)
selectors seen: 0x12 (PRDY TEE area, args paddr+len), 0x1e (restore pt_tmr),
                0x1f (unmap), 0x24-0x27 (a gated range)
validation: (paddr | len) & 0xffff == 0  (64K-aligned both)
secure-mail codes: 1 (map TMR), 3 (map PRDY TEE area)
`

## S5.3 — The TMR table dump (a53_tmr_3, hardware 17:18)

`
slot[00] id=1   paddr=0x1e120000 size=0x20a0000 (32 MiB) state=2
slot[01] id=6   paddr=0x20400000 size=0x2010000 (32 MiB) state=2
slot[02] id=10  paddr=0x1d830000 size=0x10000   (64 KB)  state=2
3/32 slots used; NO A53 G6 ranges in the table
`
- Verdict: **the TMR does not hide the A53 firmware** (theory eliminated cleanly).
  The 3 regions sit at host PA 467-544 MB — near the privdram cluster — and the
  dramdump probes already showed LIVE data at their edges (0x1e200000 = the
  repeating pattern 04 90 07 90..., 0x1e300000 = data). The regions are
  dmap-readable (inside the main physmap region).
- KATIO's hypothesis: the A53 firmware/keystore may live inside these TMR
  regions — testable by reading them via the dmap with signature scans.

## S5.4 — The x16 hypothesis (Senior)

The physmap's HIGH region 0x880000000..0x894380000 (32-36 GB) contains numeric
×16 candidates for some logged G6 values:
- G6 0x88440000 (cragson's ELF beacon) x16 = 0x884400000 <- inside
- G6 0x88100000 (a53.elf load) x16 = 0x881000000 <- inside
- the L2 PT 0x88001000 x16 = 0x880001000 <- inside
This is an address-alignment hypothesis, not a decoded Syshub translation. The
high interval's membership in `physmap`, successful reads at one candidate PA,
and all-`0xFF` reads at other candidates do not prove a uniform shift or alias.

## S5.5 — a53_firmware_3 (merged test, built, pending run)

One run, both hypotheses:
1. the x16 anchors: walks + 16B probes + the firmware span dump if the ELF
   magic appears (0x881000000..0x884E00000, ~3 MB)
2. the TMR regions: re-read from the live table, dump 1 MiB head of each with
   ELF/AArch64 density scans -> /data/a53-tmr-region-<id>.bin

## S5.6 — Method notes (session 5)

- The polling-during-suspend approach CRASHED 3 consoles (tester 1 x2, Axelv) -
  the payload is frozen during suspend and the wake is already fragile with the
  HV hook (Huevo's 'system error' note). Cold reads > live catches on this setup.
- One console KP without MahsaVisor, stable with it (unconfirmed correlation -
  logged for pattern-building).
- The naming convention (Senior's rule): one base name per test + an
  incrementing number (a53_tmr_1 -> _2 -> _3...); the tester always takes the
  HIGHEST number; one payload per test cycle; the zip follows the same name.

## S6 — STRIKE 4: a53_mmu0 (hardware, tester Axelv, 2026-11-17)

Read-only G6-unlock recon, 5 parts. Payload + sources in `workbench/dl/` (mmu0).
Build: public toolchain; console stable, patches auto-verified, no writes.

**Results (GREEN run, all parts read-only):**

| Part | Test | Result |
|---|---|---|
| 1 | dmap probe root/firmware PAs (direct+x16, 64 KiB) | root direct+x16 ALL-FF; el3.loader direct ALL-FF; **el3.loader x16 `0x800000000` LIVE** (4 KiB zeros + 60 KiB high-entropy, 0 prologues); ctrl.dev direct ALL-FF, x16 ALL-00 |
| 2 | Syshub TLB regs `0x03230000` × mem_types 0x020000/0x020200/0x020100 | **refused on all three** (status 0xffffffff) — tested debug windows do not reach A53 MMIO |
| 3 | SRAM `0x2180..0x21e0` vs 1.00 reset MMU encoding | runtime code — `mov x1,#0x88000000` ABSENT → 1.00 SRAM offsets do not carry over to 13.60 |
| 4 | FULL SRAM dump via debug API `[0,0xC0000)` | GREEN baseline re-captured (`a53-mmu0-sram-full.bin`, 768 KB) |
| 5 | DRAM via debug API (root/el3.loader/ctrl.dev × 3 mem_types) | all refused/all-FF — **the block baseline** (nothing saved) |

**Key findings:**
1. **First read of non-FF bytes at a numeric ×16 candidate PA** — host PA
   `0x800000000` returned 64 KiB (4 KiB zeroes + 60 KiB high entropy). This
   confirms the candidate host PA is readable; it does not prove that it aliases
   G6/LMA `0x80000000`, identify the bytes as firmware, or prove encryption.
   The 0-prologue result is only a pattern scan, not a complete code classifier.
2. **The 1.00 ref's `.text.el3.loader` section head = the loader's own stage-1
   MMU table image** (descriptors → `0x88001000..0x88005000`, blocks →
   `0x80000000`/`0xc0000000`) — root, sub-tables and firmware block linked in one
   shipped structure. The section is NOT the loader's code (0 prologues in head).
3. **The lever needs the mem_type enum:** the three tested types don't reach
   MMIO. The valid-type list = in the 1.00 symbolized `deci5s_sdbgp_context`
   handlers — next offline decode, then mmu1 (save → modify one routing entry
   via the sanctioned path → re-run Parts 2/5 → measure the delta → restore).
4. **SRAM baseline moved:** old vs new capture = 3386×64B blocks differ (~217 KB,
   9 page ranges `0x016000..0x0c0000` — the live data regions; code regions
   stable). NOTE: a parallel session (Claude) may have modified console state
   between captures — tests must be serialized for clean baselines.

**Files:** `E:\Download\Nouveau dossier\Nueva carpeta\` — a53-mmu0-el3loader_x16.bin,
a53-mmu0-reset.bin, a53-mmu0-sram-full.bin (+ a53-span-884.bin from earlier).

**Docs updated:** golden reference (x16 alias row + STRIKE 4 hardware update),
MMU unlock plan (section 5 status update), campaign state, this log.

## S6.1 — STRIKE 5: a53_memtype (hardware, tester Axelv, 2026-11-17)

The mem_type SWEEP — the decisive experiment for the "mem_type enum" lever.

**Result: the mem_type field is IGNORED by the 13.60 read handler.**
- Part 1 (witness @ SRAM 0x0): **256/256** mem_types `0x02XX00` (byte1 = 0x00..0xFF)
  returned LIVE content — byte-identical (`00 1a 05 00`) for every value.
- Part 2 (Syshub MMIO `0x03230000` + G6 `0x80000000`, all 256 types): **512/512 refused**
  (status 0xffffffff). No lever candidate.

**Interpretation (model update):** the debug gate is NOT a mem_type/window-index
check — it is an **ADDRESS-range check inside the A53's read handler** (refuse
everything outside `[0, 0xC0000)` regardless of the type field). The handler's code
lives in the non-resident G6 image (the high-entropy bytes read at host PA
`0x800000000` are the likely ciphertext of exactly that image).

**Consequence:** the mem_type-enum lever is dead (added to the proven-dead list).
The gate can only be opened from the A53's side: the **write primitive** (Run 6
was AMBER, parser fixed, never rerun) → `a53_write2.elf` rerun = the next strike
(closed loop, 16 B, reversible, 4 evidence-sourced encodings). A confirmed A53
write opens the A53-side patching path = the route to patch the read handler's
own address check.

## S6.2 — STRIKE 5b: a53_write2 v1+v2 + the 1.00 spec table decode (2026-11-17)

**write2 v1:** aborted safely — target `0x5f0000` was a transcription bug (the
main.c probe address is `0x05F000`; `0x5f0000` is OUTSIDE the `[0,0xC0000)`
window). v2 targets = verified empty/stable 4K zones (`0x62000` first).

**write2 v2 results (tester Axelv, target `0x62000`, all-00 ✓):**
| candidate | rc | meaning |
|---|---|---|
| cmd `0x01040031` acc `0x02010002` | EPROTO (92) | no valid write-result record — the response doesn't parse as a write result |
| cmd `0x01040031` acc `0x02010001` | EPROTO (92) | same |
| cmd `0x01040021` acc `0x02010002` | EIO (5) | **the result record PARSED (status=0!) but memory unchanged** — the A53 executed it as a READ: routing is by command number, the access byte is ignored |
| cmd `0x01040021` acc `0x02010001` | EIO (5) | same |

**Model confirmed:** the A53 routes sdbgp by COMMAND NUMBER; the access/type and
mem_type fields are decorative. Read/write paths = strictly separated at the
command layer. No write opcode found yet.

**The 1.00 spec table DECODED** (VA `0x01151b0`, stride 0x20, `{hash, cmd,
argsize, handler}` — every handler matches the DWARF symbols):
GET_CONF `0x01010010`/0x38/`0x10cf7c` · GET_REG `0x01050020`/0x28/`0x10d264` ·
GET_BACKTRACE `0x01050030`/0x28/`0x10d39c` · ADDRESS_TRANSLATION
`0x01200011`/0x48/`0x10d50c` · GET_MMU `0x01200021`/0x30/`0x10d644` · GET_PMU
`0x01200031`/0x20/`0x10d6a8` · GET_SYSHUB_TLB `0x01200111`/0x20/`0x10d8b8` · TEST
`0x01ff0001`/0x68/`0x10d9b4` · END `0x01ffffff`.
**No READ_MEMORY, no WRITE in 1.00** — the `0x0104xxxx` family = post-1.00.

**GET_REG decoded = the sanctioned A53-mediated state read.** Per-id call to
`mp4_debug_status_get_reg(id)` (VA `0x110138`): ids `0x00..0x1e` → `ctx+0x10+id*8`
(31 u64 slots), `0x1f`→`+0x108`, `0x21`→`+0x128`, `0x1001/02/0a`→`+0x130/138/140`,
`0xc010/b/c`→`+0x148/150/158`, default → -1. It does NOT touch MMIO — it reads the
A53 debug driver's OWN context structure = the gatekeeper's state, through a
command with no window check. Each response record = `{0x10, id, 0x800000000, value}`.

**a53-span-884.bin analyzed:** zero ELF magic, zero ARM64 prologues in 16 MB → the
high-physmap region reads as ordinary host RAM; the x16 "alias" is NOT established.
The A53's DRAM is reachable only through the A53 itself.

**Next:** (1) lib patched — the write parser now dumps the RAW response on
EPROTO/EIO (tester ask), write2 rebuilt; (2) build the GET_REG live probe
(31 slots + 7 special ids on 13.60) — the sanctioned read of the debug state;
(3) the 13.60 spec table stays in the encrypted G6 image (not statically decodable).

## S6.3 — the GET_REG saga (v1→v7, 2026-11-17, tester Axelv)

**v1/v2:** EPROTO silent — our assumed response framing was wrong.
**v3 (with the exchange raw dump):** the response EXISTS — the real 13.60
framing is NOT our assumed struct: magic = ASCII **"PD5s"**, header = 0x44
bytes, and the buffer contains the GET_REG result block `{self=0x28,
total=0x28, type=0x02050020, cmd_no=1}` at +0x44, followed by the A53's OWN
register-id inventory (`0x12..0x1e` tagged `0xff0100xx`) and the **Syshub
register-address list** (`0x3f03c201, 0x3f03c208, 0x3f03c212, 0x3f03da11,
0x3f03da10, 0x3f03c200, 0x3f03c290, 0x3f03c300, 0x3f03f200, 0x3f03f290,
0x3f03f300` — the SAME `0x3f03xxxx` family the coredump builder embeds).
**The A53 teaches its register map through the sanctioned door.**

**Lib fixes unlocked by v3:**
- `DECI5S_MAGIC = 0x7` is wrong for responses (the real one = ASCII "PD5s").
- A **C precedence bug** in the exchange (`==` binding tighter than `|`) made
  "found" true for the FIRST response command regardless of type — the reads
  worked by accident. Fixed: strict `SDBGP_RESULT_OF(cmd_type)` match.
- The exchange now LOCATES the result by scanning for the expected result
  type (robust to the framing), with full debug dumps on both failure paths.

**v5/v6 (the format sweep):** the result block returns 16 zero bytes = "0
records" with our plain AND tagged ids — **the handler ignores our id array
entirely**. But `echo={1,0}` returned total=0x40 with **ONE REAL RECORD**:
`{tag=0x10, id=0x27, marker=0, value=0xffffffffffffffff}` at cmd+40.

**The decoded 13.60 GET_REG response format:**
```
response command = header 40 B + N × 0x18-byte records
  header: {self, total, type=0x02050020, 0, 1(status), 0, 0, 0,
           echo_a_echo, records_returned, records...}
  record: {tag=0x10, id, marker=0, value}
echo_a (the request arg +0x08) = the REQUESTED record count
  (0 -> 0 records; 1 -> 1 record — confirmed v6)
cmd+36 = the RETURNED record count
The handler walks ITS OWN inventory (first entry = id 0x27, value -1 =
invalid/unreadable); our id array and the 0xff01 tag are both ignored.
```

**v7 (built, awaiting run):** echo_a sweep {4, 16, 64, 256} + echo_b
start-index probes {1,1} {1,2} {64,1} — walk the A53's own debug-register
inventory and dump every id/value. The inventory values = the debug state
(the gatekeeper's brain), read through the sanctioned door.

## 9. Artifacts

- `workbench/hw-capture/a53-sram-full.bin` — 768 KB SRAM, 2 units, cross-validated
- `workbench/hw-capture/a53-el3-log.txt` — EL3 boot log (×2)
- `workbench/hw-capture/a53-dump-1360.txt` — MDSR/DRAM run log (st=0x20)
- `workbench/hw-capture/a53-syshub-tlb.bin` — 8 bytes (empty response)
- `a53_kernel_lib/` — lib (read/msgbuf/syshub/translation/write-probe) + runners (`main.c`, `main_dram.c`, `main_full.c`)
- `a53_full_psd.elf` — combined payload (release `full-run`, awaiting run)
- `byepervisor-reborn_kenrel_hv_a53_dumper_enjoy/byepervisor-reborn/` — scene HV dumper (release `a53-dumper`)
- Ghidra project `secret`: 13.60 kernel labels saved
- `docs/PS5_FPKG_CRITICAL_PATH_13.60_EN.md` — FPKG critical path (node by node)



