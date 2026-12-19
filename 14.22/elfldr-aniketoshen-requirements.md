# elfldr v0.28 + AniketosHEN on 14.00 — requirements & blockers (SpecificSnake)

Full transcript: `agent://SpecificSnake`.

## Verdict
1. **elfldr IS 14.00-aware** — SDK 14.00/14.10 offsets landed 2026-10-12; elfldr's
   spawn logic has a `>= 0x14000000` branch. Our elfldr-ps5.elf = v0.28.
2. **AniketosHEN v0.04w is NOT 14.00-supported** — stated range 4.03–13.60 (tested
   11.40/13.42/13.60); README/notes never mention 14.x. Its private :9020 loader
   uses the pre-14.00 spawn recipe → **likely blocks AniketosHEN bring-up on 14.00**.
   elfldr on :9021 should still run OTHER 14.00 payloads (ftpsrv, etc.).

## What elfldr needs from payload_args (beyond the 6 fields)
- **kdata_base** = `0xffffffff80ef0000 + slide`. SDK 14.00 derives: allproc `+0x28D9EA0`,
  security_flags `+0xDA4064` (✓ matches our DBG_S), rootvnode `+0x315B510`,
  VMSPACE_P_ROOT `0x1d0`, VMSPACE_VM_PMAP `0x2e8`. Only security_flags verified so far;
  a bad allproc makes `kernel_get_proc` walk garbage.
- `__kernel_init` also derives **dmap base** (via kernel_get_proc(0)→vmspace→pmap) and
  **IOMMU softc** (scan down from allproc to DATA_BASE+8 for a ptr whose +0x48==0xfdd80000;
  up to ~5M reads — but runs at NATIVE pipe/pktopts speed in the payload, not our slow
  GPU-DMA, so it's fine). If either fails → init returns -ENOSYS, elfldr dies silently.
- **fw_version must read 0x14000000** via syscall 649 (dynlib_get_obj_member, handle 0x2
  = libc, member 8). Else __kernel_init → -ENOSYS.
- **dlsym field (+0x00) is a syscall trampoline**: __crt_syscall_init calls it; if result
  != field0 it sets ptr_syscall = field0+0xa. Must be a libkernel stub whose `syscall`
  insn sits at +0xa (`mov rax,imm32; mov r10,rcx; syscall`). Upstream passes the getpid
  stub there. **probe731: verify the first 12 bytes of whatever stub we pass.**
- `patch_init` runs in WebProcess, trusts proc offsets 0x3e8/0x40/0x48/0xBC/0x200 and sets
  ucred caps + widens syscall range. A wrong offset = blind kernel write.
- **payload_terminate / any crt init failure calls exit() → kills WebProcess.** Send a
  beacon BEFORE calling elfldr, so a silent death is visible.
- elfldr has 24 imports (libkernel/libc only), **no DT_NEEDED** → nothing extra loads.

## KEY de-risk: the argtest milestone covers most of this
If `argtest.elf` returns **0x17**, then crt init + dmap + softc + allproc + the pipe/pktopts
R/W + dlsym trampoline are ALL proven working on 14.00 at payload speed. elfldr then only
adds: GLOB_DAT relocs (its own crt resolves via our dlsym) + ptrace into SceRedisServer.

## ptrace into SceRedisServer (14.00)
- [INFERENCE] SceRedisServer exists on 14.00 (14.00 spawn commit + 14.23 SDK keep the name).
- elfldr finds it via sysctl {1,14,8}, matches ki_tdname at kinfo+447, ki_pid at +72.
- Needs debug mode (qa flags — already set) + raised privs (elfldr does via our R/W).

## Bottom line
- **argtest → elfldr on :9021** is the solid, de-risked goal for 14.00.
- **AniketosHEN specifically may not work on 14.00** (unsupported range). Confirm by trying,
  but have ftpsrv / a known 14.00 payload as the proof-of-:9021 fallback.
