# A53 CAMPAIGN — STATE OF THE ART
**Date:** 2026-11-17 · **Firmware:** 13.60 retail · **Status: mid-campaign; memory-map claims under evidence review**

---

## 1. OBJECTIVE

Read the A53 coprocessor's world on retail PS5 FW 13.60 — its firmware, its memory,
its configuration — and understand why the x86→A53 path is blocked. Then use that
understanding to reach the shared bridge (mapper) for the FPKG end-goal.

---

## 2. WHAT WE HOLD (captured material)

| Material | Size | Source | State |
|---|---|---|---|
| **A53 SRAM capture** | 768 KB | a53-sram-full.bin (hw-capture) | **1338 ARM64 functions decoded-ready** — the A53's firmware CODE, in plaintext |
| **A53 DRAM dump (its world)** | 238 MB | a53_pt1 run (`/data/a53-pt-*.bin`) | pagetable (64 MB) + pagetable2nd (192 MB) + rings + mmprivate + iommummio + mmdriverparam + mmtrctail |
| **a53mm_context (live)** | 2 464 B | a53_open1 run | The x86 driver's global state, read at runtime |
| **Controller DRAM "text" captures** | ~536 KB | a53_firmware_6 run | Structured allocation-record tables; not controller instructions. Their backing relationship to the A53 DRAM VA ranges is unresolved. |
| **PUP chain tools** | — | pup-decrypt + pup-unpacker | Ready for the boot chain study |
| **Kernel 13.60 + Ghidra** | 45 MB | Dump-Kernel-13.60/kernel_13.60.elf | Fully indexed, offset list RT-verified |

---

## 3. WHAT WE DECODED (kernel side, FW 13.60)

### 3.1 The a53mm driver (compiled INTO the kernel)
- **a53mm_context** @ image+`0x3A88318` (VA `0xffffffff83c88318`), 0x9a0 bytes:
  - `+0x028` state mutex · `+0x118` state machine (0=DORMANT, live value **2**) ·
  - `+0x320` current_owner (int, −1 = free) · `+0x790` single-open lock ·
  - `+0x850` "opened" flag
- **Allocation records** (name/PA/size/KVA) live in the context — read from hardware:
  `pagetable` PA 0x54000000 64 MB · `pagetable_2nd` PA 0x58000000 192 MB ·
  `rings` PA 0x7f800000 · `MMPrivate` PA 0x06800000 · `MMDriverParam` PA 0x47f200000 ·
  `iommummio` PA 0xfdd88000 · `admincmdbuf` PA 0x0a200000 · `MMTrcTail` PA 0x0ba00000 ·
  `iommurb` PA 0x8a3420000 · `sdma0` PA 0x027f8000/0x64844000
- **Device opens:** both `a53mm` and `a53mmsys` cdevsw have `d_open = NULL` and a
  `d_fdopen` stub that **returns 0 unconditionally**. The EBUSY on `/dev/a53mm`
  comes from the policy layer ABOVE the driver (`mp4_device_open`: credential check
  → EPERM, capability 0x7d → EPERM, single-open flag → busy). Not from the driver.

### 3.2 The mapper commands (decoded)
- **`a53mm_give_direct_mem_to_mapper`** @ VA `0xffffffff80a196b0` — args
  `(pid, va, len, align, mode, out)`; pins host pages, builds a PTE
  `{0x1d1|flags, mode<<28 | len<<7 | offset>>21}`, submits to the **PTE ring**
  (context+`0x440`), then secure-mail **"AmmGiveDmem" (code 0x51)**.
- **Ioctl 0xC030AC02 on /dev/a53mm** maps a host VA range into the A53 mapper —
  "the host retains its VA and can access the same bytes directly."
- **a53mmsys ioctl dispatch** (opens fine): `0xC004B50C` read current_owner,
  `0xC010B504` a53mm_unmap_shared_memory, `0xC018B507` list controller records
  (0x28-byte entries from MMPrivate), `0xC018B508` A53↔host PA translation
  (`m_gameBudgetPA_2M << 21 <= pa <= +num2MiBPaPages<<21`).

### 3.3 Verified primitives
- `kernel_copyout` (dmap) works on any RAM the kernel maps — 238 MB proven.
- 4 patch sites RT-verified (mp4 validator family), auto-revert check in every payload.
- `resolve_kernel_base` works under KASLR (image delta measured per boot).

---

## 4. WHAT WE DECODED (A53 side)

### 4.1 SRAM capture and the 1.00 reference
The 768 KiB SRAM capture is the available 13.60 SRAM image, not the complete
A53 firmware image. The symbolized FW 1.00 ELF is useful for names and behavior,
but its addresses/layout cannot be transferred by a fixed offset. The initial
cross-image scan found only three exact whole-function matches; semantic
correspondences must be reported separately from exact matches.

### 4.2 Captured page-table allocations — active root unresolved
- 356 real PT pages found inside the "pagetable" pool (rest = poison `0x12` +
  high-entropy private blobs).
- **29 584 valid entries / 1 871 unique target PAs.** Dominant ranges:
  - `0x80100000000` (21 915 entries) — the A53's I/O space
  - `0x00000000-0x00ffffff` (1 854) — low memory incl. EL3 region
  - `0x200000000` (1 246), `0x100000000` (591)
  - `0xff00000000`/`0xfd00000000` (599) — high MMIO
  - `0x61/0x63/0x6f000000` (216) — private regions never probed
- These are pages from allocations named `pagetable`/`pagetable2nd`; the dump
  contains PTE-like, poison, zero, and high-entropy pages. Their association
  with the active A53 CPU stage-1 root or a specific live mapper root has not
  been established. Do not treat the allocation name or PTE-like values as
  proof that they control the A53 execution MMU.
- x86 page-table presence, a successful read, and an address being an active
  A53 mapping are separate claims. See the measured dmap walks and read values
  in `DMAP_FINDINGS_REPORT_EN.md` and the address-domain ledger.

### 4.3 Negative results (honest)
- **No AES-128/256 key schedules anywhere** — SRAM (768 KB) and all 238 MB DRAM
  scanned (keyfind tool, both key sizes, full schedule verification). This
  establishes no matching schedules in the scanned captures; key location and
  transient register state remain unresolved.
- High-entropy regions: byte histogram near-uniform (max ≈1.3× mean), no 16-byte
  block repetition → consistent with strong encryption or per-block keystream,
  NOT a short-key XOR, NOT a plaintext key pool.
- mmdriverparam (320 KB) is high entropy from byte 0; content identity is
  unresolved. Encryption, compression followed by encryption, random fill, and
  other interpretations are not distinguished by the current evidence.

---

## 5. WHY THE BRIDGE IS THE KEY

The current model has several distinct address and access-control layers. The
captures establish that some host allocations are readable from x86; they do
not yet establish a complete mapper/IOMA/G6/host-PA chain or prove that the
controller DRAM captures back A53 execution ranges.

- The x86 can read some host allocations, but this alone does not identify them
  as A53-private DRAM or active mapper tables.
- The active mapper root, its address domain, and its relationship to the
  captured page-table allocations remain to be demonstrated.
- The sanctioned path in: ioctl 0xC030AC02 (a53mm) or calling
  `a53mm_give_direct_mem_to_mapper` in-kernel (no open/owner gate needed —
  the dispatch is just a wrapper).

---

## 6. THE PLANS

### Plan A — identify the relevant translation tables (offline priority)
The captured `pagetable` allocations contain candidate PTE-like pages, but
their ownership and active root are unknown. Identify the table set, address
domain, and update/invalidation path before proposing any write or remap.

```
Step 1 (offline): find the 13.60 TTBR writers and prove the active root/table
                  ownership from code references and captured bytes
Step 2: derive the actual G6/host-PA and mapper-IOMA paths from code and data
Step 3: only after these facts and a supported reversible path are established,
        review whether a hardware canary is justified
```
Managed risks: TLB caching (flush windows = suspend/resume moments, decoded);
integrity behavior and TLB caching must be established from code before any live
remap. A canary is not presumed safe or reversible; prove a restoration path first.

### Plan B — Key oracle
Keyfind negative → no matching expanded AES schedules were found in the scanned
captures; it does not show where keys are stored. A crypto-oracle path through
the mailbox is a separate hypothesis and remains secondary to resolving the map.

### Plan C — give_dmem injection
Call `a53mm_give_direct_mem_to_mapper` directly in-kernel (the "code injection we
know how to call"). Fully decoded, buildable on demand. The shortcut to the bridge
bypassing the a53mm open gate entirely.

---

## 7. LESSONS LOCKED IN (do not re-learn)

1. dmap reads: walk-gate every chunk (MCE = machine check on holes), exact sizes only.
2. One payload per cycle, numbered; tester takes the highest number; ship as zip WITH sources.
3. Cold reads > live catches. No timing-dependent payloads.
4. Full reboot after any resource-error payload (fd leaks persist in-boot).
5. Public payloads = 100% non-official toolchain (`-UseSonyClang` = private only).
6. sdbgp as a *bug* died at 12.40 — but as a *consumed service* it still exists;
   the gate is upstream policy, which Plan A/C bypass.
7. Docs in English, in `/docs/`. Kernel offsets live in `src/kernel_offsets_1360.h`
   (RT-verified values only — the old ST cluster was 32 MB off, fixed 2026-11-16).

---

## 8. NEXT SESSION AGENDA

1. Audit the 13.60 code and captured tables to identify the active root and table owner.
2. Resolve the candidate high host-PA reads and the G6→host-PA relation.
3. Keep any write/canary idea gated until the translation and restore path are proven.
4. Treat crypto-oracle and security findings as separate hypotheses pending their own evidence review.

---

## 9. STRIKE 4 UPDATE (a53_mmu0, hardware 2026-11-17)

Read-only recon run (tester Axelv). Full details: `A53_MMU_UNLOCK_PLAN_EN.md §5`
and `TEST_LOG_13.60_EN.md §S6`.

**The headline:** a read-only hardware run returned non-FF bytes at candidate host
PA `0x800000000` (numeric ×16 of reference LMA `0x80000000`), while the direct
candidate PA returned all FF. This confirms that the candidate host PA is readable;
it does **not** prove an A53 alias or encryption. Sibling views (root
`0x88000000` both views, direct views) = ALL-FF; Syshub MMIO refused on all tested
mem_types; 1.00 SRAM offsets do not carry over to 13.60.

**New reference layer (overnight session docs):**
- `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` — the address-domain model
  (x86 PA / dmap / A53 G6 / A53 VA / mapper IOMA) + evidence-strength table
- `A53_KERNEL_INTERFACE_MAP_EN.md` — the complete kernel↔A53 interface catalog
  (SDBGP transport, a53mm mapper, Syshub/secure-mail, TMR, AUTHID, ZCN BAR2 doorbell)
- `A53_SECURITY_FINDINGS_EN.md` — research findings requiring evidence-level
  review before any severity or exploitability label is treated as established
- `A53_DRAM_DUMP_ENTROPY_ANALYSIS_20261116_EN.md` — no AES key schedules found;
  high-entropy region identities and transforms remain unresolved

**Revised next actions:**
1. Offline: decode the mem_type enum from the 1.00 `deci5s_sdbgp_context` handlers
   → the full debug-window menu → the type that reaches A53 MMIO (`0x03230000`)
   and the G6 DRAM (the lever).
2. Build `a53_mmu1` = save → modify ONE routing entry (sanctioned path) → re-run
   the mmu0 dump (Parts 2/5) → measure the delta → restore. THE dump-via-debug goal.
3. Evaluate finding S-15 (ZCN PASID bypass) as the parallel key/flash path.
4. Serialize test sessions (the SRAM baseline moved between captures; a parallel
   session may have modified console state).
