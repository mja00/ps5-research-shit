# A53 FIRMWARE EXTRACTION — MMU UNLOCK PLAN
**Date:** 2026-11-17 · **FW:** 13.60 retail · **Owner:** Senior · **Status: proposed, gated; translation evidence still incomplete**

---

## 0. THE FINDINGS THAT SHAPE THIS PLAN (verified on the 1.00 symbolized ref)

### 0.1 The SRAM capture is NOT the full firmware
`a53-sram-full.bin` = the SDBGP `PA_TO_EL3` window `[0, 0xC0000)` (768 KB).
Disassembly finds only **2 MSR/MRS** in it (vs **489** in the real firmware) and a
data header (magic `0xfedcba98` @ +0x28). It is the **reset stub + resident data +
command spec table** (`[0,0x28000)`), NOT the main executable firmware.

### 0.2 Where the real firmware lives (a53_0100.elf section map)
| Section | VMA (exec) | LMA (load/physical) |
|---|---|---|
| `.reset.text` | 0x0 | 0x100000 |
| `.text.el3.loader` | 0x100000 | **0x80000000** |
| `.text.controller.dev` | 0x6000000 | **0x80200000** |
| `.text.mm` / `.text.io` | 0x4c00000 / 0x4e0c000 | (controller code) |

The main firmware is loaded from **G6 DRAM `0x80000000` / `0x80200000`**.

### 0.3 Firmware 01.00 execution-MMU candidate — not confirmed on 13.60
```
0x2174: bl  el3_sram_boot        (VMA 0x6069430)
0x2194: mov x1, #0x88000000      ← PAGE TABLE ROOT PA
0x2198: msr ttbr0_el3, x1        ← TTBR0_EL3 = 0x88000000
0x21a0: msr mair_el3, x0
0x21a8: msr tcr_el3, x0          (value loaded from literal @0x22c0)
0x21c4: msr sctlr_el3, x0        ← 0x100F: MMU + I/D caches ON
```
For the **01.00 reference only**, the reset sequence sets TTBR0_EL3 to
`0x88000000`. The 13.60 `a53_mmu0` SRAM probe did not find the same reset
encoding at those offsets, so the 13.60 active root remains unknown.

### 0.4 THE BLOCK, precisely
The reference candidates `0x88000000`, `0x80000000`, and `0x80200000` returned
all `0xFF` in direct low-PA x86 probes. A numeric ×16 candidate at high host PA
`0x800000000` returned mixed bytes; its relation to 13.60 A53 memory is unknown.
Do not call these observations one confirmed G6 window or an identified root.

### 0.5 Two DIFFERENT table sets — do not confuse them
- **Mapper/bridge tables** @ PA `0x54000000` (the writable "pagetable" pool, 356 real
  PT pages): map HOST memory into the A53 (`give_dmem`), dominant target
  `0x80100000000`. These are x86-readable/writable TODAY.
- **A53 execution MMU root** @ PA `0x88000000`: the A53's own VMA→PA. In blocked G6.

**The unlock lever = the Syshub/IOMMU routing** that gates G6 from the x86 — either
the writable mapper tables or the Syshub TLB registers @ `0x03230000` (62 entries,
decoded from `syshub_tlb_get`), writable via secure-mail SetTlbs (selector 0x16).

---

## 1. GOAL

Extract the complete A53 firmware = the G6-DRAM code at `0x80000000` (el3.loader)
and `0x80200000` (controller.dev), plus the execution-MMU root `0x88000000`.
These read `0xFF` from the x86 today. Unlock = make G6 readable (Syshub/IOMMU
routing), then dump. The SRAM reset stub is already captured.

---

## 2. PHASES (each with a go/no-go gate)

### PHASE 0 — Offline decode of the boot/MMU path (ZERO console risk)
On `a53_0100.elf` (symbolized) + `a53-sram-full.bin`:
- Decode `el3_sram_boot` (VMA 0x6069430): what it copies where, and how G6 is set up.
- Read the TCR_EL3 literal (@0x22c0) → granule + VA width → how to walk root 0x88000000.
- Decode the Syshub/IOMMU routing setup: which register/table gates G6 from the x86,
  and the sanctioned write path (SetTlbs selector 0x16 / mapper PTE ring).
- **GATE 0:** we can name (a) the exact G6-gating register/table, (b) its write path,
  (c) the firmware PA extents to dump. If no writable lever exists → stop, report.

### PHASE 1 — Offline: confirm the target is really blocked & locate the lever
- Re-confirm G6 `0x88000000`/`0x80000000` reads 0xFF from x86 (existing measurements).
- From the writable mapper pool + Syshub TLB layout, identify the entry/register that
  would route G6 to a host-readable window.
- **GATE 1:** a concrete {lever, value-to-write, expected-effect} triple. If the only
  lever is a non-writable register → the plan needs the secure-mail path (Plan C help).

### PHASE 2 — Canary (console, REVERSIBLE, single entry/register)
Payload `a53_mmu1`:
1. Save the original Syshub TLB entry / mapper PTE / register value (backup file).
2. Write ONE change routing a small, known G6 sub-range to a host-readable alias.
3. Read that sub-range from the x86 via dmap: did 0xFF become real bytes?
4. Restore the original immediately; verify revert.
- **GATE 2:** the x86 reads real G6 bytes through the changed routing. If still 0xFF →
  the gate is elsewhere (re-decode, do NOT escalate). TLB flush timing confirmed here.
- **Safety:** one entry, backed up, restored; reboot available; no flash writes.

### PHASE 3 — The unlock + firmware dump (console, only if GATE 2 passed)
Payload `a53_mmu2`:
- Extend the routing to the full firmware extents (0x80000000 el3.loader size 0x14c60;
  0x80200000 controller.dev size 0x699c0; root 0x88000000).
- Chunked, walk-gated, exact-size dmap reads (MCE-safe); save per region.
- Restore all modified entries/registers; verify revert.
- **GATE 3:** clean firmware dump + all routing restored.

---

## 3. HARD RULES (locked)

1. **Offline before console.** Phases 0–1 cost nothing and may make 2–3 unnecessary.
2. **One change at a time.** Canary = single PTE, backed up, restored.
3. **Reversibility everywhere.** Save originals; verify revert; reboot is the reset.
4. **MCE safety.** Walk-gate every chunk; exact sizes; never read unverified PA holes.
5. **No escalation on a failed gate.** If the canary fails, re-decode — don't push.
6. One payload per cycle, numbered, shipped as zip WITH sources.

---

## 4. HONEST UNKNOWNS

- Which exact Syshub register / mapper entry gates G6 from the x86? (Phase 0–1.)
- Is that lever writable from our current primitives, or only via secure-mail? (Gate 1.)
- Does the A53 validate its routing tables? (Canary reveals it for free.)
- TLB/routing flush timing — when does a change take effect? (Canary confirms.)
- FW 13.60 may differ from the 1.00 ref: root PA / firmware LMA must be re-confirmed
  on 13.60 (the reset code is byte-comparable; verify before writing).

**If Phase 0–1 show no writable lever for the G6 gate, we do NOT guess-write. We
report and route through the secure-mail / give_dmem path (Plan C) instead.**

---

## 5. STRIKE 4 RESULTS (a53_mmu0, 2026-11-17, tester Axelv) — status update

**Confirmed on hardware (13.60):**
- G6 block: root `0x88000000` (direct AND x16) = ALL-FF; el3.loader direct `0x80000000` = ALL-FF; ctrl.dev direct `0x80200000` = ALL-FF → **all direct G6 views blocked.**
- **Candidate host PA `0x800000000` returned mixed data** (64 KiB: 4 KiB zeros + 60 KiB high-entropy; no `STP x29,x30` matches). This proves that the candidate PA is readable, not that it aliases the A53 LMA or that its contents are ciphertext. `0x802000000` returned all zeroes; the candidate mapping remains unverified.
- **Syshub TLB registers `0x03230000`: refused on ALL three tested mem_types** (status 0xffffffff) → the tested debug windows do NOT reach A53 MMIO. The lever cannot be read with the current mem_type set.
- 13.60 SRAM `0x2180..0x21e0` = runtime code, NOT the 1.00 reset MMU encoding → **1.00 offsets do not carry over to the 13.60 SRAM window**; re-locate the MMU-setup code on 13.60 before relying on it.

**New structural fact (offline, 1.00 ref):** `.text.el3.loader` section head = the loader's own stage-1 table image: table descriptors → `0x88001000..0x88005000`, block entries → `0x80000000` (the firmware image) and `0xc0000000`. Root, sub-tables, and firmware-image block are linked in one shipped structure.

**What this changes in the plan:**
1. **Phase 0/1 lever work moves to the mem_type enum:** the debug transport has MORE mem_types than the three tested — the valid type list lives in the 1.00 symbolized `deci5s_sdbgp_context` handlers (decode → full window menu → find the type that reaches `0x03230000` and the G6 DRAM). This is the concrete lever-identification step.
2. **Phase 2/3 redefined:** reading the routing state needs the right mem_type; the modification (canary) then targets the Syshub TLB via its sanctioned write path (secure-mail SetTlbs selector 0x16 / mapper PTE ring), NOT a dmap write to the root (root = ALL-FF, not writable from x86).
3. **The firmware plaintext path remains a question:** neither the candidate host-PA read nor the current debug-API failures identify the bytes or prove encryption. If a later, fully justified routing change enables a read, compare that result to independently identified firmware bytes before calling it plaintext or ciphertext. The mmu0 Part-5 baseline is the read-only baseline.
4. **Coordinate sessions:** the SRAM baseline moved between captures (3386×64B blocks, ~217 KB, 9 page ranges 0x016000..0x0c0000 — data regions live; code regions stable). If a parallel session (Claude) modifies console state, tests must be serialized — a contaminated baseline invalidates the delta measurement.

**Next offline action:** decode the mem_type enum from the 1.00 `deci5s_sdbgp_context_*` handlers and compare behavior with 13.60 before proposing another read window. The three tested types were refused at `0x03230000`; this does not prove another type reaches it. Do not build or run a write/canary payload until the target table, address translation, supported write path, and reversible restore have each been independently established. The ×16 candidate remains a hypothesis, not a write target.
