# Finding — DMEM map-time ownership-check bypass (unprivileged physical-DMEM read/write beyond own allocations)

**FW:** 14.00 (console-proven) / 14.22 (ABI byte-identical) — both affected.
**Reach:** unprivileged, from the game process sandbox (remote_lua_loader, pid 147). `/dev/dmem1` only.
**Class:** access-control bypass → unprivileged physical-memory read + write within the DMEM carve.
**Impact bound:** confined to the DMEM (GPU-visible unified-memory) carve, ~4.25 GB. **NOT** kernel RAM; **NOT** a kernel R/W primitive.

## Summary
On PS5, Direct Memory (DMEM) is physical, GPU-visible unified memory carved into containers; an application
opens its container device (`/dev/dmem1` for the game), allocates a physical range via an ioctl, and maps it
into its address space. The **per-allocation ownership check is enforced only at ALLOCATE time, never at MAP
time.** As a result an unprivileged process can `mmap` (prot READ|WRITE) and then read **and write** *any*
physical DMEM offset in `[0, global-allocation-high-water)` — not just the offsets it allocated — including
ranges allocated/initialized by the system graphics stack.

## Working ABI (console-verified)
- Device: `open("/dev/dmem1", O_RDWR)` → fd. (`/dev/dmem0` EPERM, `/dev/dmem2` EINVAL.)
- Allocate (to extend/learn the high-water): `ioctl(fd, 0xC0288011 /*AllocateMainDirectMemory*/, args40)`
  with `args[0x10]=size, args[0x18]=align, args[0x20]=memtype`; `directMemStart` written back to `args[0]`.
- **Map (the bug): regular `mmap(addr=0, len, prot=READ|WRITE, flags=MAP_SHARED|MAP_ALIGNED(n), fd, offset)`**
  where `offset` is a raw physical DMEM offset. No check that `offset` was allocated to the caller.
- `set_chicken_switches(1)` (syscall 0x283, ungated) additionally OR-sets proc+0xA34 bit0, bypassing the
  "multiple VA mappings to the same physical page are detected" guard — but is **not required** for the
  ownership bypass; a single map of an unowned offset already succeeds.

## Evidence (this session, lua-probes/)
1. **ACL is at ALLOCATE, not MAP** (`dmem_charac.lua`): mappable range = `[0, high_water)` where
   `high_water` = top of *all* currently-allocated DMEM (global, not per-process). Pre-alloc top was
   `0x110000000`; a fresh `AllocateMainDirectMemory` landed `P1 = 0x110010000..0x110110000` and **extended**
   the mappable ceiling — `P1+size` (`0x110110000`, first byte past the last allocation) became the new
   first-EPERM offset. The ceiling *tracks allocations*; it is not a fixed aperture.
2. **Uniform bypass, no per-page holes**: 136/136 32MB windows across `0..0x110000000` mapped successfully.
   Adjacent-to-own-allocation: `P1-0x8000`, `P1-0x4000`, `P1` all map; `P1+size` and beyond EPERM (the
   high-water edge, not an ACL hole).
3. **Ownership bypass — read of system memory we never allocated**: offset `0` returns a stable system GPU
   PM4 context/command block (`+0x00 = 0x80000000c0012800`, `+0x08 = 0xc000120080000000`, dense type-3 PM4
   packets across 256KB). The game process never allocated offset 0 through its fd.
4. **Unprivileged WRITE to an unowned offset hits real shared backing** (`dmem_rwconfirm.lua`): offset
   `0x20000000` (unallocated, zero) mapped twice (independent VAs A,B); `write(A)=0xCAFEBABEDEADBEEF` →
   `read(B)=0xCAFEBABEDEADBEEF`; rewrite `0x1122334455667788` → read-back matches; restore 0 → read-back 0.
   Shared physical backing, not a private/COW page.
5. **Mapping top / carve size**: first-EPERM at `0x110100000`; offsets `≥0x118000000 … 0x800000000` all EPERM.
   Carve ≈ 4.25 GB. The bound means the bug cannot address kernel RAM.

## What it is / is not
- **IS:** an unprivileged, sandbox-reachable access-control bypass giving physical-DMEM **read** (disclose
  other-owner/system GPU command & context memory — potential address/state leak) and **write** (corrupt
  another owner's DMEM / live GPU state → crash / DoS / rendering corruption) across the ~4.25 GB carve.
- **IS NOT:** a kernel read/write primitive. The mappable range is bounded to the DMEM carve and does not
  include kernel text/heap physical. Escalation attempts were exhausted (see below).

## Escalation attempts (all negative — documented so the bound is defensible)
- **Direct CPU kernel R/W via high offset:** impossible — aperture bounded to the carve (first-EPERM
  `0x110100000`; all offsets ≥6 GB EPERM).
- **GPU confused-deputy (inject PM4 DMA_DATA so the GPU does kernel R/W):** the one reachable GPU block
  (offset 0, and an identical second block at `0x10000000`) is **static** (no qword changed over 1.5–2 s of
  sampling) = dead init memory, not a live-executed ring. A dense scan of the whole carve (2176×2MB) found
  only 12 small **static** blocks, **zero kernel pointers, zero GPU page-table (PTE) pages** — the GPU page
  tables and system framebuffer live in the system container (`/dev/dmem0`, EPERM). Direct `/dev/gc` submit
  is authid-walled (system-graphics-service authid only). No deputy to confuse.
- **Phys-UAF:** falsified — `ReleaseDirectMemory` cleanly tears down all CPU mappings before reuse.
- **Higher physical via window-extension:** dead — allocating with a high `searchStart` yields only our own
  zeroed physical; ≥6 GB is ENOMEM. No system structures exposed.
- **System container (`/dev/dmem0`):** opens fresh from the game but maps the **identical** 4.25 GB carve as
  dmem1/dmem2 (same offset-0 GPU block, same content). No separate system physical reachable.
- **Inherited fds:** the loader runs inside the game process; its 35 open fds (gc×3, dce, dmem0/2, camera,
  hid, files, sockets, pipes) are all sandbox-openable fresh — none sits past a gate. No privilege inheritance.
- **Privileged DMEM-descriptor readers (ajm, camera):** both follow the GPU containment model. AJM batch
  submit user-range-validates the batch pointer and consumes it via audio-DSP DMA (IOMMU/GART-bounded, zero
  kernel `copyin` of fragment addresses); camera (`luke`) maps capture buffers via `gbase_map_to_vmid0`
  (GART) and uses copyin/copyout. Neither trusts a raw kernel pointer/length from DMEM. The arbitrary-write
  primitive cannot be escalated to kernel R/W through a game-reachable device ioctl.

## Repro probes
`lua-probes/dmem_charac.lua` (ACL model + boundary), `dmem_rwconfirm.lua` (unowned write proof),
`dmem_aperture.lua` / `dmem_dense.lua` (boundary + full-carve content scan), `dmem_livehot.lua` /
`dmem_live2.lua` (static-vs-live), `dmem_gpu0.lua` (offset-0 GPU block dump).

## Suggested remediation
Enforce the allocation-ownership check at map time: `mmap` on a dmem container fd must validate that the
requested `[offset, offset+len)` lies within a range the calling process actually allocated (and holds), not
merely within the global allocation high-water.
