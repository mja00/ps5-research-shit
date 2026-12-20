# PS5 FPKG Critical Path — Firmware 13.60 (retail)

**Date:** 2026-11-16 (night session synthesis)
**Objective:** install and run a native PS5 FPKG title on retail 13.60.
**Scope:** the exact chain, tonight's hardware-verified data per node, the open blockers, and the prioritized next actions.

---

## 1. The chain

```
[PKG file] ──1──> [Package validation] ──2──> [Mount: DevPFS metadata build/push]
                                                       │
                 ┌─────────────────────────────────────┘
                 ▼
[Game runtime reads] ──3──> [PFS decrypt: A53 XTS type 0x21 / Kraken 0x28]
                                                       │
                 ┌─────────────────────────────────────┘
                 ▼
[TMR / media policy] ──4──> [SELF load & launch]
```

## 2. Node-by-node state (all data hardware-verified 2026-11-15/16)

### Node 1 — Package validation
- **Verified:** kernel RW on retail 13.60 (4-site patch set, idempotent, write/read-back verified across 5+ runs and 3 units). DevKit mode implemented: hardware-type selector write (`0xffffffff81af446c` → 3, one dword, reversible).
- **Hypothesis under test:** DevKit-mode selector makes the kernel take Sony's own install paths (a real DevKit installs unsigned packages by design). **Untested on hardware** — the next run's first check.
- **Fallback:** locate the 13.60 retail FPKG check (the 11.60-era offset `0x36e971` lineage) by static analysis; the old dump and the 13.60 dump are both in the Ghidra project.
- **Note:** the public scene chain (Relapse → Byepervisor-Reborn → kstuff-lite 1.13 "fpkg" → ShadowMountPlus → Debug Package Installer) has PS4 FPKG titles installed and running on 13.60 with trophies (public video evidence). PS4 FPKG = solved by the scene. **PS5 native FPKG = open** — that is the actual frontier.

### Node 2 — Mount / DevPFS metadata
- **Verified:** `devpfs_bind_packages` fully decompiled (`0xffffffff80855060`); flow = open package vnode → `APR_BUILD_G6METADATA` (`0x2048bd01`, fills the 0x80 descriptor) → `DEVPFS_A53IOC_BUILDMETADATA` (`0x2080b068`, pushes to A53). Helpers implemented in `src/main.c` (`devpfs_build_g6metadata`, `devpfs_a53ioc_buildmetadata`, `run_devpfs_stage`).
- **Verified:** the descriptor struct layout (0x80 bytes, field roles recovered), and that a second build path exists (workspace-overlay retry, zero+flags=1).
- **Open:** whether the A53 accepts metadata from a fake package in devkit mode. Test: after Node 1, run `run_devpfs_stage()` against a test package and read the return.

### Node 3 — PFS decrypt (A53 pipeline)
- **Verified on hardware:**
  - The mp4 device path is unlocked by our patches; the SDBGP transport is fully characterized (packet format, access-size encoding = width code 1/3/4/5/6, response framing, GET_CONF/READ/GET_MSGBUF lifecycle).
  - Three readable memory-type spaces: `0x020100` (default), `0x020000`, `0x020200` (discovery — the known tooling hardcoded one).
  - The SRAM window `[0, 0xC0000)` reads fully; the complete 768 KB image is captured twice on two units and cross-validated (121/192 4K blocks byte-identical; the diff cleanly separates deterministic firmware code from boot-varying state).
  - The EL3 boot log captured on two units (36 KB fresh-boot size matches the reference; 87 KB on a session-worn unit). It contains the A53's own layout tables: segment map, EL3 page maps, TMR protect range (`0x0 + 0x5f0000`), `a53.elf` load address (G6 `0x88100000`, 0x171140), MM_MDSR/IO_MDSR (`0x88700000`/`0x88780000`), IOMMU command buffer (PA `0x1c8f0000`, 0x2000), mapper page-table IOMA (`0x54000000`), private DRAM (PA `0x1c00000`, 4 MB).
  - The decrypt helper `a53io_decrypt_run()` is implemented (XTS acquire → submit → wait → two-step release) against kernel-internal functions (`0xffffffff8089ac30` et al.) — untested pending Node 1/2.
- **Open:** the keys. A fake PS5 package's PFS must be decryptable by the A53 pipeline. Where the title keys live (A53 keystore / PFS node fields at `+0x474`) and which keys a patched system accepts for a re-encrypted package — this is the core PS5-FPKG-specific unknown.
- **Negative results (scoped to tested paths):** SDBGP cannot read beyond the SRAM window in the tested production runs; GET_SYSHUB_TLB returned empty and ADDRESS_TRANSLATION did not answer. The x86 dmap has present low identity PTEs for `0x88100000`/`0x88400000`, but reads returned `0xFF`. Candidate high PA `0x800000000` returned mixed bytes, without proof that it aliases A53 G6/LMA `0x80000000`. The tested evidence therefore does not establish a usable A53 alias or identify the layer responsible for the returned content.

### Node 4b — The mapper architecture (statically mapped 2026-11-16)

The A53MM mapper is an **IOMMU whose command set is PTE writes through a host-memory ring**:

- **Per-process state** (from `a53mm_give_direct_mem_to_mapper`, `0xffffffff80a196b0`): allocation bitmap at `proc+0x3130` (`FUN_ffffffff80a19a10` marks 2 MB granules used), mapper context at `proc+0xa560` (restored on context swap via `FUN_ffffffff80ec6090`).
- **Host VA→PA resolution**: `FUN_ffffffff805d4c80(vmspace, 0, 0, pid, va, len, align, 0, &offset)` returns the 2 MB-aligned **physical offset** of the pinned host pages — the mapper offset handed to the A53 is a *physical* offset of host RAM.
- **Command format** (built in `give_direct_mem`, appended by the input-ring append `FUN_ffffffff80d95a20` into the ring at `ir+0x20`, cursor `ir+0x36`, wrap-aware; length nibble at command dword bits 8–11):
  - `dword[0]` = an x86-style PTE: `0x1d1 | phys` — present, **2 MB page (PS bit)**, accessed, global; the W bit depends on the ioctl `mode` argument (mode 0 = read-only → the A53 sees granted host memory read-only unless mode 1).
  - `dword[1]` = packed `(phys >> 21 & 0x3fff) | (len fields) | (mode << 28)`.
- **Submission**: the ring is flushed and the A53's IOMMU consumes commands from the host-memory command buffer (PA `0x1c8f0000`, 0x2000, per the EL3 log's mm4p boot params). `a53mm_restore_context_locked` uses the same submission path (`FUN_ffffffff80d95890`) for full-context restore.
- **The mapper page tables live in IOMA space** (`0x54000000` per the EL3 log) — reachable by the A53's IOMMU, not host-mapped.

**Implication for the DRAM question:** the command ISA is PTE-shaped, which means the x86 side *programs translations*. If the IOMMU accepts PTEs for granules outside granted host pages — i.e., if nothing validates the physical target — a crafted ring command could map an A53 address space window onto *arbitrary* physical memory, including the pages behind the `a53.elf` (G6 `0x88100000`). That validation question is the next static target: the A53-side IOMMU command consumer lives in `a53.elf` (unreachable), but the x86-side entry points (`a53mm_call_indirect_buffer`, `0xffffffff80a19aa0`, for `0xC030AC03`) accept caller-shaped command buffers — the closed-loop test would submit a crafted mapping through the legitimate ioctl and read back through it.

### Node 4 — TMR / DVM-SDP policy

- **Verified statically:** `sceSblMp4SetDvmSdpControl2` (`0xffffffff80e43340`) sends a 16-byte SysMail request (service 2, selector `0x19`) with a control value derived from MP4 context: `control = v | v<<20 | v<<40` where `v = *(int*)(softc+0x4b8)*8 + 4` — i.e. a 20-bit policy field replicated into three slots (three engines: MM/IO/SHARED, matching the fixed-code layout). Two call sites in MP4 init/reset (`0xffffffff80e3446a`, `0xffffffff80e353a2`).
- **Verified statically (the origin — 2026-11-16):** `softc+0x4b8` is **the authid of the process that opened the device**, captured at device open (`mp4_device_open` path, `FUN_ffffffff8073f8f0` → `FUN_ffffffff80e476d0`: `softc->0x4b8 = *(int*)(ucred+0xbc)`; a sibling `FUN_ffffffff80e47730` clones it with the dev-type flags at `softc+0x580`). The DVM/SDP control is therefore a **deterministic function of the opener's authid**: with the payload's `SYSCORE_AUTH_ID` (`0x4800000000000007`), `v = 0x7*8+4 = 0x3c`.
- **Tester intel:** *"the problem was TMR only"* — in the game-installation context. TMR is the suspected blocker for Node 3/4 media reads.
- **The lever:** the TMR/DVM-SDP policy follows the opener's authid. The payload already opens the device under a swapped authid (`auth_scope`); a probe that opens the device under a *different* authid (dev-kit authid candidates) and reruns the DRAM reads would show whether the policy follows. The authid field is signed — candidates are testable one by one, closed-loop via the existing DRAM probes.
- **Open:** the semantics of the three replicated 20-bit slots (engine mapping), which authid values the PSP policy accepts, and the PSP-side response handling. The deliberate caution stands: derive values from the same math, never guess.

### Node 5 — SELF load & launch
- **Open entirely.** Running unsigned game code as the game on retail 13.60 is the scene-wide unsolved piece. DevKit mode is the first hypothesis to test (DevKits load dev-SELFs natively).

## 3. The PC branch (separate goal, same groundwork)

- **Decrypted dump in days, not years — two routes:**
  - Route A (keys): extract title keys from the A53 keystore (requires the memory research chain — mapper/write).
  - **Route B (no keys): the console decrypts for us.** Hook `ppfs_a53io_decrypt_test` (`0xffffffff80da3be0`, buffer of the decrypted output passing through) with kernel RW; drain decrypted buffers through the validated transport while the system reads the game normally. A hook + dump loop, built on tonight's verified stack.
- PS5 emulation on PC exists (community emulators already run titles); a decrypted dump is the content they need.

## 4. Prioritized next actions

1. **Run the DevKit-mode test** (selector=3 write is in the current payload) → then attempt a real package install in devkit mode. Every failure mode maps one policy layer.
2. **Rerun the closed-loop write probe** (parser fixed to accept the `status=0` result; the read-back decides). A confirmed SRAM write opens the A53-side patching path (EL3 page tables at known coordinates).
3. **Static: resolve the `softc+0x4b8` field** (writers, semantics) → determines the DVM/SDP control values → the TMR lever, with the tester's confirmation that TMR is the blocker.
4. **Static: locate the 13.60 retail FPKG check** (11.60 `0x36e971` counterpart) as the fallback if devkit mode does not cover package validation.
5. **Route B hook design** (decrypted-read capture) — ready to implement once Nodes 1–3 are proven on a real package.

## 5. Artifacts index

- `a53-sram-full.bin` (768 KB, two units, cross-validated) — the A53 SRAM image
- `a53-el3-log.txt` (×2 units) — the A53's own memory map
- `a53-el3-region.bin`, `a53-probe-*.bin` — region captures
- `liba53kernel.a` — read/msgbuf/syshub/translation/write-probe library
- `a53_full_psd.elf` — combined payload (patches + devkit mode + dumps + probes)
- `src/patch_engine.h` — verified patch engine (idempotent, context-aware)
- Ghidra project `secret` / `kernel_13.60.elf` — all labels saved
