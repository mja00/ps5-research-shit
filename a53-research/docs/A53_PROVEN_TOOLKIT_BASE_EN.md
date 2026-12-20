# A53 CAMPAIGN — PROVEN TOOLKIT BASE
**Date:** 2026-11-17 · **FW:** 13.60 retail · **Purpose:** the ONE clean reference of every tool/path that is PROVEN to work, per attack path. Use this before building anything new. Anything unproven is tagged `[U]`, anything dead is in §6 (do NOT retest).

---

## 1. THE PROVEN PATHS

### Path A — x86 → host DRAM (the dmap read path) ✅ PROVEN
The strongest primitive we have. Kernel-ring0 read of any RAM the kernel maps.

| Primitive | Where | Status |
|---|---|---|
| `resolve_kernel_base()` | patch_engine.h | ✅ KASLR-safe, measured per boot |
| `apply_nolock_patches()` | patch_engine.h | ✅ 4 sites, idempotent, auto-revert check |
| `kread(addr, buf, n)` / `kwrite` | patch_engine.h | ✅ kernel RW anywhere |
| `measure_dmap_base(mypid, &pml4_pa)` | runners | ✅ `pm_pml4 - pm_cr3`, randomized per boot |
| `walk_present(base, pml4_pa, va)` | runners | ✅ MCE-safety gate (mandatory before any dmap read) |
| `kernel_copyout(base \| pa, buf, len)` | lib | ✅ **238 MB proven** (pt1 run) |

**Proven-readable host PAs (13.60, one boot):**
| PA | What | Status |
|---|---|---|
| `0x1c000000` (4 MB) | privdram = x86 kernel-MODULE staging | ✅ non-zero data |
| `0x06800000` (8.3 MB) | MMPrivate — live controller counters ring | ✅ (0x200000-0x8080000 dumped) |
| `0x0a200000` / `0x0ba00000` | admincmdbuf / MMTrcTail | ✅ small live values |
| `0x54000000` (64 MB) | "pagetable" pool — 356 real PT pages + poison `0x12` | ✅ full dump |
| `0x58000000` (192 MB) | "pagetable2nd" — PT pages + **60 MB high-entropy mass** | ✅ full dump |
| `0x7f800000` (64 KB) | rings | ✅ descriptors at rest |
| `0x47f200000` (320 KB) | MMDriverParam — 100% high-entropy blob | ✅ |
| `0xfdd88000` (16 KB) | iommummio — IOMMU register shadow | ✅ |
| **`0x800000000`** | x16 view of A53 LMA `0x80000000` | ✅ **LIVE** (4 KB zeros + 60 KB high-entropy, 0 prologues) — content NOT plaintext code |

### Path B — x86 → A53 SRAM (SDBGP debug transport) ✅ PROVEN
| Primitive | Where | Status |
|---|---|---|
| `a53_context_init()` / `a53_read_raw(ctx, off, dst, len)` | a53_kernel_lib.c | ✅ window `[0, 0xC0000)`, default mem_type `PA_TO_EL3` |
| 4 KB chunk loop → full capture | runners | ✅ 768 KB captured ×3 (two units, cross-validated) |
| spec/command table | SRAM `[0, 0x28000)` | ✅ decoded structure {sram_offset, cmd, handler} |
| `a53_write` (16B verify loop) | lib | `[U]` rc=-1 clean in last run — encoding or A53-side gate |

### Path C — mem_type matrix (debug transport windows) ⚠️ PARTIAL
| mem_type | What it reached | Status |
|---|---|---|
| `0x020100` (PA_TO_EL3) | SRAM `[0,0xC0000)` only | ✅ proven |
| `0x020000` | readable at low addresses; **refused at Syshub MMIO `0x03230000` and G6 DRAM** | ⚠️ partial |
| `0x020200` | same profile | ⚠️ partial |
| unknown types | **the lever** — full enum lives in the 1.00 symbolized `deci5s_sdbgp_context_*` handlers | `[U]` next decode |

### Path D — ring-0 kernel function calls ✅ DECODED, ready to drive
| Target | VA (13.60) | Gate |
|---|---|---|
| `a53io_decrypt_run` chain (XTS type `0x21`) | `a53io_decrypt_block_submit` `0xffffffff8089ac30` | **NO owner check** — proven by 81-ref audit |
| Kraken decompress (type `0x28`) | `a53io_decompress_kblocks` `0xffffffff8089b2e0` | no owner check |
| `a53mm_give_direct_mem_to_mapper(pid,va,len,align,mode,out)` | `0xffffffff80a196b0` | PTE ring + secure-mail "AmmGiveDmem" 0x51 |
| ioctl `0xC030AC02` on /dev/a53mm | host-VA range → A53 mapper | "host retains its VA and can access the same bytes directly" |
| a53mmsys ioctls | `0xC004B50C` owner, `0xC010B504` unmap, `0xC018B507` list (0x28-rec from MMPrivate), `0xC018B508` A53↔host PA translate | owner-gated where noted |
| DevPFS stage | build `0x2048bd01` → push `0x2080b068` (`run_devpfs_stage()`) | implemented in src/main.c |

### Path E — proven payload runners (what each run established)
| Payload | What it proved | Files |
|---|---|---|
| `dram2` / `dramdump` | dmap matrix; phys_avail gating; privdram 19 x86 module ELFs | a53-*dmap.bin |
| `pt1` | 238 MB allocations dump (the A53 world) | a53-pt-*.bin |
| `open1` | a53mm_context live read → the allocation map {name, PA, size, KVA} | a53mm-ctx-*.bin |
| `mmu0` | 6-PA probe matrix; Syshub refusal baseline; SRAM baseline; el3loader_x16 LIVE | a53-mmu0-*.bin |
| `firmware_6` | ctrl DRAM extents (allocation-record tables, stride 0x178) | a53-ctrl-*.bin |
| `tlb`/`tlb2` | GET_SYSHUB_TLB = structurally empty response | a53-tlb-*.bin |
| `coredump` ×3 | /dev/mp4/dump = ioctl transport only (START/ALTER_STATE/FINISH) | a53-dump-*.bin |

## 2. KEY OFFSETS (13.60, RT-verified — master list: `src/kernel_offsets_1360.h`)

```
image base: kdata_base - 0xCC0000 (runtime; resolve_kernel_base() handles KASLR)
a53mm_context        image+0x3A88318  (0x9a0 B: +0x118 state, +0x320 owner, +0x790 lock, +0x850 opened-flag)
A53MM_GIVE_DMEM      image+0xA196B0   (Ghidra VA 0xffffffff80a196b0)
A53MM_DISPATCH       image+0xA34340   A53MM_CALL_IND 0xA19AA0
mp4_device_open      VA 0xffffffff80e428a0  patch pt 0xC428CF (74 3B -> EB 3B)
4 patch sites        0xC42613 / 0xC42624 / 0xC4262B / 0xC428D1 (see patch_engine.h)
HW selector          image+0x18F446C  (devkit = 3)
Syshub TLB regs      A53 PA 0x03230000 (62 entries x0x10; status +0x3e0; attr +0x4d8)
TMR: sceSblTmrMap    VA 0xffffffff80808080; live table image+0x36E10E0 (32 slots x0x28)
PTE ring (mapper)    a53mm_context+0x440
allproc              image+0x3599E80 (walk: +0xBC pid, +0x200 vmspace, +0x308 pml4, +0x310 cr3)
```

## 3. BUILD & SHIP (the loop that works)

```powershell
# build (public toolchain — the rule for shipped payloads)
cd a53_kernel_lib
powershell -ExecutionPolicy Bypass -File build.ps1 -Main main_X.c -OutElf a53_X.elf

# package (dl/ convention: elf RAW + zip SOURCES-ONLY)
Copy-Item a53_X.elf ..\workbench\dl\a53_X.elf
Compress-Archive main_X.c, a53_kernel_lib.h, a53_kernel_lib.c, ..\src\patch_engine.h, ..\src\kernel_offsets_1360.h -> ..\workbench\dl\a53_X.zip

# run (tester)
ncat 192.168.1.73 9021 < a53_X.elf
# output: full console + /data/*.bin captures
```
Rules: one payload per cycle, numbered (family_N, tester takes highest); zip = sources only; ELF raw in `dl/`; full reboot after any resource-error payload.

## 4. THE ACTIVE LEVERS (ranked, with their gate)

1. **mem_type enum decode** (offline, 1.00 `deci5s_sdbgp_context_*` handlers) → the debug window that reaches A53 MMIO `0x03230000` + G6 DRAM. *Gate: name the type, then probe.* — THE lever for the dump-via-debug goal.
2. **mmu1 canary** = save → modify ONE routing entry via the sanctioned path (secure-mail SetTlbs sel 0x16 / mapper PTE ring) → re-run mmu0 Parts 2/5 → measure delta → restore. *Gate: only after lever 1 names the writable path.*
3. **S-15 ZCN PASID bypass probe** (security findings) — command bit 26 overrides PASID; + S-17 KMB enumeration (illegal-access errors recoverable) = chosen-plaintext channel to the key slots. *Gate: static decode first.*
4. **Plan C injection** — call `a53mm_give_direct_mem_to_mapper` in-kernel; fully decoded, buildable on demand. Backup path, no dependency.

## 5. KNOW BEFORE YOU BUILD (state of the map)

- G6 DRAM bytes visible to x86 are **NOT plaintext** (el3loader_x16 = high-entropy, no ARM64) — encrypted-at-rest candidate or region-identity mismatch. Reading more G6 through dmap gives ciphertext, not firmware.
- The 1.00 ref `.text.el3.loader` head = the loader's stage-1 MMU table image (descriptors → `0x88001000..0x88005000`, blocks → `0x80000000`/`0xc0000000`).
- `pagetable` pool (0x54000000) = mapper/bridge tables (host↔A53), NOT the A53 execution MMU; dominant target `0x80100000000`.
- a53mm open gate: driver fdopen returns 0 unconditionally; EBUSY = upstream policy layer.
- SRAM: code regions stable; ~9 page ranges (0x016000..0x0c0000) = live runtime data (changed between captures). **Serialize test sessions** — a parallel session may modify console state.

## 6. PROVEN DEAD — DO NOT RETEST ❌

| Path | Result | When |
|---|---|---|
| G6 direct views (`0x88100000`, `0x88400000`, `0x884200000`+ direct) | ALL-FF | measured ×many |
| Root `0x88000000` (direct AND x16) via dmap | ALL-FF | mmu0 |
| Syshub MMIO via mem_types 0x020000/0x020200/0x020100 | refused (0xffffffff) | mmu0 |
| GET_SYSHUB_TLB command | structurally empty `{0x10, 0}` | tlb/tlb2 |
| AES key schedules anywhere (SRAM + 238 MB DRAM, both byte orders) | negative | keyfind ×2 |
| a53mm open EBUSY as a driver problem | gate is upstream (fdopen returns 0) | static + open1 |
| sdbgp DRAM reads in production runs | transport silence | Run 2 |
| Timing-dependent (polling/suspend) payloads | 3 consoles crashed | session 5 |
| mem_type enum sweep (256 types `0x02XX00`) | field IGNORED — gate = address check in the A53 read handler | STRIKE 5 (mmu0 follow-up) |

## 7. WORKFLOW BOOKS (the references to read first)

- `A53_MMU_UNLOCK_PLAN_EN.md` — the unlock plan + STRIKE 4 status
- `A53_DUAL_SIDE_MEMORY_MAP_GOLDEN_REFERENCE_EN.md` — the address-domain ledger
- `A53_KERNEL_INTERFACE_MAP_EN.md` — every kernel↔A53 interface
- `A53_SECURITY_FINDINGS_EN.md` — 18 findings (S-15/S-17 = the crypto lever)
- `TEST_LOG_13.60_EN.md` — everything tested, failed, decoded (S1-S6)
- `docs/*_FR.md`, `docs/*_FA.md` — French/Persian versions of the core docs
