# Sandbox-reachable /dev ioctl bug hunt — PS5 14.22 kernel.elf (static only)

2026-12-17. Authorized Sony HackerOne audit. Static analysis of `14.22/kernel.elf`
(unslid base `0xffffffff80210000`) via the named IDA 9.4 DB `kernel_named.i64`
(Hex-Rays, 25,152 funcs). NO ioctls issued (console-hang discipline). Goal: a
sandbox-reachable device ioctl memory-safety bug toward kernel R/W.

## Method
1. Enumerated the **complete cdevsw table** by scanning for the FreeBSD d_version
   magic `0x17122009` → **147 named devices**, extracting `d_name`, `d_open`,
   `d_ioctl`, `d_mmap` (thunks resolved to real handlers).
2. Classified the d_open / command gate of each candidate (authid, cap62,
   sandbox-flag, debug-level, or none).
3. Decompiled the ioctl dispatchers and leaf copy routines of the ungated /
   reachable devices; checked each copyin/copyout/memcpy for an unchecked length,
   caller-controlled kernel pointer, OOB table index, or mapping-of-controlled-phys.

## Reachability model (the step-1 answer)
- **Open-level gate** is the kernel-code gate I can prove statically. Final
  **devfs-ruleset visibility** of each node inside the *WebProcess* /dev is
  profile-driven (userland sandbox profile), NOT in the kernel image, so it must
  be confirmed on-console with a bare `open()` probe. Below, "reachable" =
  d_open/command gate permits a non-system (WebProcess) authid; nodes the GPU
  arsenal already proves open (`/dev/gc`, GPU VM) are marked CONFIRMED-reachable.
- The system authid test used across GPU drivers is
  `proc_is_kind_… @0x80811e10`: `ucred+0x58 ∈ {0x4800000000000009,
  0x480100000000002c}`. WebProcess authid is **not** in this set → it is the
  **non-system** branch everywhere.

## Verdict
**No NEW clean kernel-RAM memory-corruption ioctl bug found on the reachable
surface.** Every ungated+reachable copy path is length-bounded; every powerful
path (gbase, scanin, idata, dce-flip, sdma, sbl_srv, gvmlog) is cap62- /
sandbox- / debug-level-gated. This matches the prior corpus (`finding-sweep-devices.md`,
`dmem-audit-*`, `uninit-audit-dev.md`). The three best standing leads toward
kernel R/W are below, ranked, each with its single decisive open question.

---

## #1 — /dev/gc d_mmap: unchecked-prot map of a global 16 KiB physical window  (CONFIRMED mechanics)
- **Device / reachability:** `/dev/gc`. d_open `0x8092eab0` is **ungated**
  (`gc_enter_exit_driver`, per-pid ctx). **CONFIRMED-reachable from WebProcess**
  (the GPU-DMA arsenal already holds a gc/gvmsw context).
- **Handler:** `gc` d_mmap `0xffffffff80930150`. Not an ioctl — an `mmap` offset.
- **Gate (verified this session):** denies **only** system authid
  (`proc_is_kind_… 0x80811e10`); the non-system WebProcess passes.
- **Logic (decompiled):**
  ```c
  if ( proc_is_kind(ucred@+0x58) == 0 )          // non-system only
    if ( offset <= 0x3FFF ) {
      *paddr  = *(*(softc+0xA8) + 0x41148) + offset + 0x4000;  // 266568 = 0x41148
      *memattr = 0;                               // UNCACHED
      return 0;                                   // nprot (a4) NEVER read
    }
  ```
- **Trigger:** `mmap(gc_fd, 0x4000, PROT_READ|PROT_WRITE, MAP_SHARED, offset∈[0,0x3fff])`.
- **Primitive:** a user **RW, uncached mapping of a 16 KiB physical window** at
  `*(gcdev+0x41148)+0x4000`, prot unchecked, and the **same global window for
  every non-system process** (`gcdev = *(softc+0xA8)`, the shared GPU device
  struct that also holds ring-ownership `+0x41294` and HQD-list `+0x41338`).
- **Evidence the target is a physical base, never written by code:** a byte-scan
  for displacement/immediate `0x41148` across all code returns **exactly one
  site — this d_mmap read**. `gcdev` is populated in gc attach (`0x80683113`,
  "GC Attach for : deviceID") which uses `pmap_mapdev_wc` (MMIO, write-combining)
  and `pmap_alloc_range_default`/`pmap_kextract`.
- **Toward kernel R/W:** the layout (fixed +0x4000, 16 KiB, UC/WC, adjacent to
  ring/doorbell state) is **most consistent with the GPU doorbell/register
  aperture** (mapping doorbells RW is by-design for GPU submission) → GPU MMIO,
  not kernel RAM. If instead the 16 KiB overlaps a kernel-consumed shared page or
  a `pmap_alloc_range_default` kernel allocation, it is **direct kernel-RAM RW**.
- **Decisive next step (console, per project mandate):** open /dev/gc, `mmap`
  this window, read the first dwords and compare against known GPU doorbell
  signatures; and read `*(gcdev+0x41148)` to classify the physical range
  (MMIO BAR vs system RAM). This single read settles whether #1 is a kernel-RAM
  primitive or "only" an MMIO/doorbell primitive (still a GPU-DMA stepping stone).
- **Rank #1** (confirmed, ungated, reachable; identity is the one open question).

## #2 — /dev/dmem1 map-time ownership bypass  (console-proven, CONFINED)
- **Device / reachability:** `/dev/dmem1`. d_open `0x805dac00` ungated. Prior
  work console-proved reachability from the game sandbox; WebProcess visibility
  TBD on-console.
- **Handlers:** `vm_dmem_map_segment_locked 0x805d4340` → `dmem_pmap_enter
  0x805d5380` → `pmap_enter_mapping`.
- **Trigger:** `ioctl(0xC0288011 AllocateMainDirectMemory)` to learn the global
  high-water, then `mmap(0, len, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ALIGNED(n),
  dmem_fd, offset=raw_phys)` where `offset` is **not** checked against the
  caller's own allocations — only against the global allocation high-water.
- **Primitive:** unprivileged **physical R/W of any offset in the ~4.25 GB DMEM
  carve** (another process's GPU memory, the system PM4 context block at offset 0).
  Read+write confirmed on console (`finding-dmem-ownership-gap.md`).
- **Toward kernel R/W:** **NO** — the carve is hard-bounded to `< 0x5000000000`
  with an overflow-safe subtraction at every entry (`dmem-audit-mapbounds.md`,
  `dmem-audit-handle.md`); it cannot address kernel RAM. Value = GPU-memory R/W,
  a pivot for GPU-DMA setups, not a kernel primitive by itself.
- **Rank #2** (best *confirmed* physical R/W, but confined to GPU memory).

## #3 — gc/dce comm-area DMAP alias  (latent physical UAF, needs a page-free pairing)
- **Devices / reachability:** `/dev/gc` (CONFIRMED) ioctl **0xC008811B**
  (`_IOWR` len=8 group=0x81 num=0x1b, inline handler, busy-gate only) and the
  dce pool init `0x80e1c170` — both cache DMAP pointers to the app comm-area
  pages (`0xc80000000..`) **without holding a wiring reference**.
- **Primitive:** a stale kernel DMAP alias that writes a fixed dword / bzeroes
  0x200 slots into those physical pages. If the comm-area physical pages are ever
  **freed**, that alias writes into whatever reclaims them → a physical UAF that
  can be steered toward kernel R/W.
- **Blocker:** `munmap` of the comm area panics first (D1: `vm_map_delete`
  unwire-timeout, `finding-sweep-devices.md`), so a non-panicking page-free VM
  path is still required to weaponize. Hand-off item, not a standalone bug.
- **Rank #3** (latent; needs a page-free primitive to fire).

---

## Cleared this session (negatives, so the bound is defensible)
- **camera `luke` ioctl `0xC0468E02` (ctrl_xfer write), handler 0x80cd6ef0:**
  memcpy `softc+0x1B8 ← user+6` len `user[4]` is **guarded** by
  `if (user[4] >= 0xF) reject "too many length"` → ≤14 bytes into a USB
  control-transfer buffer. Not an overflow. (~40 cmds; most others cap62-gated.)
- **/dev/s3da ioctl `0x8018A601`, d_open returns 0 (fully ungated):**
  `gbase_pipe_copyin_buffer(pipe,user_src,user_len)` — pipe bounded `≤1`, len
  bounded `≤0xA000` into the matching 0xA000 s3daTempBuff/USB-xfer buffers. Exact
  bound, no overflow.
- **hmd_3da ioctl `0x8010A03C` (ungated):** `hmd_copyin_temp_buf_and_process`
  bounded (prior + same pattern as s3da).
- **gbase `0x80a40610`, scanin `0x80a44b20`, idata `0x809210c0`:** every command
  gated by `ctx_flag_test_bit62` → not WebProcess-reachable.
- **sdma `0x80d0cb10`:** d_open `0x80d0c9f0` gated by
  `proc_flags128_check_sandbox_state` + `ctx_desc_type_eq_0x4800000000000003`
  ("sdmamini not openable") → sandboxed processes blocked.
- **gvmlog `0x809d3d30` cmd `0xC010BA05` (4 MB copyout):** whole device gated by
  a global debug level `dword_83C70510 <= 12/8` (GPU VM debug log, retail-off).
- **dce `0x808a1cf0` ungated cmds (`event_wakeup 0x80088209`,
  `usereop_dequeue 0xC0588212`, `event_dispatch 0x80288208`):** kqueue/knote
  event plumbing, kernel-bounded rings, user supplies only a queue selector/hint;
  no corruption primitive. (Flip/scanout cmds are cap62-gated.)
- **mas `0x809f7110`:** copyout loop count is kernel-controlled, source is a fixed
  kernel-object offset; writes land in the user's own buffer — no kernel OOB.
