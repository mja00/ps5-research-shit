# kstuff 14.00 swarm synthesis (2026-12-20)

Reports: `swarm-hv-db-semantics.md` (HvDbRe), `swarm-nondr-fself-syscallfix.md` (NonDrFself),
`swarm-nondr-fpkg.md` (FpkgHookMap). Code: `mja00/kstuff-ng` `feat/14.00-no-tf` (89be9ef, 98751bc).
All static; nothing below has run on the console unless marked.

## HV: CPL0 #DB is rewritten to #SX, not swallowed
- Retail HV injects `#SX` (vector 30, error code -22) for any CPL0 #DB (TF step or DR hit); CPL3
  #DB is reflected normally. The "NMI emulation" resume path is dev-mode only.
- Every guest DR write (exits 0x30-0x3f) also gets `#SX/-22` and is NOT performed. So kernel DR
  breakpoints cannot even be armed on retail 14.xx. DR-based hooks are dead for good.
- RIK2's panic = the kernel's own IDT[30] handler receiving that #SX [INFERENCE].
- TF stepping is recoverable in principle by hooking IDT[30] (error-code frame) — low value now that
  the KELF/UELF/r0gdb paths no longer need TF. Cheap confirmation probe if ever wanted: RIK2 with
  IDT[30] → add_rsp_iret on an IST whose frame lands 8 bytes lower.

## Done in code (no-TF build, `KSTUFF_KELF_NO_TF=1`)
- UELF gadgets return by `ret` → `syscall_cfi_table_jmp_int3` (#BP back to UELF); CR0/MSR reads via
  savectx (only MSRs savectx stores); fast CR0-enter chain uses savectx instead of a TF step.
- DR read returns the reset state, DR write accepts disabled DR7 (no-op) and refuses arming, so the
  REMOTE_SYSCALL kekcall's snapshot/restore round-trips. Fire 10 died in
  `install_shellcore_fpkg_hook` (remote syscalls) — likely this, now fixed.
- Next fire: `elfldr-bootstrap/kstuff_1400_safe2.elf`.

## Fire 11 (`kstuff_1400_safe2.elf`): FIRST CLEAN KSTUFF INSTALL ON 14.00, console survived
- "Welcome To Kstuff NG 1.05 / PlayStation 5 FW: 14.00 (Retail)", loader still up.
- All 35 ShellCore patches applied; ShellCore FPKG mount wrapper NOT installed ("fpkg scope: wrapper
  mprotect failed" — remote mprotect of ShellCore code is refused without the DR mprotect fix, W4).
- ShellUI patch thread (src/ldr/shellui_patch.c) loops on `userland_copyin: mprotect` failures (same
  cause); its "FPKG patch installed successfully (1/0)" toast is misleading.
- Launching a game afterwards: CE-100096-6 ("problem loading the application"). Suspects: ShellCore
  launch patches that assume the fself kernel hooks (0x6995ba sys-dir debug path, 0x820abd launch
  title ID, 0x81f660 RIF activation callback, category checks), or the ShellUI patcher.
  Next bisect: `kstuff_1400_safe2_noshell.elf` (same, minus ShellCore patches).
- UPDATE: the game was a backup PKG (fake package), so CE-100096-6 is the expected FPKG failure
  (mount wrapper missing, no pfs/crypto hooks), not a launch regression.
- **Fire 12 (`kstuff_1400_safe3.elf`, `klogtail/safe3_klog.txt.cumulative`): FULL INSTALL, console
  survived, loader up.** ShellCore FPKG mount wrapper installed (S5), suspend/resume gates + power
  hooks (S6), app db patched, "Successfully patched SceShellUI (pid 59)", and the **A53 FPKG patch
  installed on 14.00**: "Worker check passed: 74/74 records ... FPKG patch installed successfully
  (1/0)", validation rc=0 (lane1 GET_BACKTRACE stock response, retried on lane0). max_protection
  widening was the fix: ShellCore anon mappings max=0x3f3 (no X), ShellUI text max=0x4 (no W).
  Still missing for FPKG launch: kernel nmount/unmount/npdrm ioctl hooks, pfs key hooks, crypt #GP
  hooks (all DR-based upstream; see ranked plan).
- Fire 12 staged (`kstuff_1400_safe3.elf`, commit b2c2a05): before every remote mprotect (core
  ShellCore wrappers + ldr ShellUI patcher) widen vm_map_entry max_protection (u16 +0x66, 14.22
  vm_map_protect 0x804d4584) via SDK kernel_get_vmem_entry; logs `DIAG MP` entry prot/max/flags
  (+0x140 bits 0/1 override max) and any remote mprotect failure.

## Kernel FPKG hooks: step 1, P1 probe (`kstuff_1400_gpprobe.elf`, commit 2baac95)
- SblPfs:sx verified in the 14.00 .data dump at kdata+0x2091250 (name "SblPfs:sx", flags 0x2330000,
  adaptive, word +0x18 == 1 free) = same offset as 14.22 0xffffffff82f81250.
- At the end of core_main, plant 0xdeb6c0ffee000000 as the owner. UELF (handle_kernel_trap_fast)
  matches any GPR == poison, cmpxchg-restores the word to 1 through the DMEM alias, sets that GPR to
  curthread, resumes, and records rip/reg/rbx/rbp/rsp + 6 rbp-chain return addresses once.
  kstuff's main thread relays it as `DIAG GP hit` / `DIAG GP ret` klog lines.
- Trigger: launch anything that mounts a PFS (game, PKG). Expect rip inside 14.00 sx_xlock_hard,
  reg=R13 (14.22 shape), and a return chain containing verifyImage's sx_xlock return
  (14.22/14.00 0xffffffff8048ec8e = kdata-0xa61372) or SetKeys/ClearKey's.
- Next: P2 (return-address hijack at that slot) + verifyImage emulation at the lock return.
- BUG in 2baac95 (fixed fa9681e): `virt2phys` returns nonzero on success; the handler had it inverted,
  so a hit would have gone unhandled → panic. `kstuff_1400_gpprobe.elf` was fired with the bug
  (armed, not hit) → rebooted. Use `kstuff_1400_gpprobe2.elf`.
- P2 implemented (ceb9959, `KSTUFF_FPKG_P2=1`, `kstuff_1400_p2.elf`): poison armed only during FPKG
  nmounts (ShellCore nmount/unmount hooks re-enabled, DR-free exit frame disarms), hijack
  verifyImage's sx_xlock return (lr_verifyImage-0x1b6 = kdata-0xa61372), emulate at the return and
  resume at no_key_success. klog `DIAG P2 armed= hijacks= pending= emulated= last_fail=`.
  Expected to still fail the mount: get_xts/cmac_index hooks (step 6) not done yet.
  Order: gpprobe2 (launch anything pfs) → p2 (normal game first, then the backup PKG).
- **Fire 13 (`kstuff_1400_p2.elf`, `klogtail/p2launch_klog.txt.cumulative`): verifyImage hook WORKS.**
  Minecraft launched normally. Backup PKG: `DIAG GP hit rip=kdata-0x7a646 reg=12 (R13) rbx=SblPfs:sx`,
  `hijacks=1 emulated=1 last_fail=0x0`. Error moved CE-100096-6 → CE-100002-3; kernel log stops at
  `ppfs_get_xts_index() line=817 error=-2 / keyid[0x70] engine[0x1]` → `mountppfs() line=3481` →
  `ppr_pfs_mount() line=648`, i.e. exactly the next missing hook (get_xts/cmac_index).
- 14.00 index-allocator sx "kms" in the dump at kdata+0x2821968 (word +0x18 = 1); 14.22 swarm address
  was kdata+0x2821978 (.bss, may be 0x10 off). Agent XtsCmacIndex implementing step 6.
- p2idx (4f01535) died deterministically between H10 and H11 (twice). p2idx3 with pool markers:
  refills during H7-H8 fine, then `DIAG KB add slot=4` right after H10 → panic. Root cause: KELF's
  #GP entry uses TSS IST3 (INT13_IST_INDEX 3), the same IST as r0gdb's int9 gate, so any r0gdb kernel
  call after H9 runs on the wrong stack. Larger P2 UELF images made the pool refill land after H9.
  Fix b59bce2: grow the pool before H9 and freeze it (die() with a klog line instead of panicking).
  Next: `kstuff_1400_p2idx_kb2.elf`.
- **Fire 16 (`kstuff_1400_p2idx_kb2.elf`): FIRST FAKE-PACKAGE MOUNT ON 14.00.** Backup PKG (Blue
  Prince PPSA25009) mounted and the game started (its art shows), then "Your access to this game might
  need to be refreshed..." (license/RIF). Counters: verifyImage `hijacks=3 emulated=1 last_fail=0x0`,
  index `gp_hits=2 emulated=2 last_fail=0x0`. Unmount then retry-storms (~600k lines):
  `sceSblPfsClearKey(510) ret -2` / `ppr_pfs_unmount() line=4254` / `force unmount ...PPSA25009-app0-nest`.
  Next: ClearKey H6 via P2 (agent ClearKeyP2), license via npdrm research (agent NpdrmLicense).
- ClearKey H6 merged (8464011, `kstuff_1400_p2clear.elf`): SblPfs:sx poison also armed for FPKG
  unmounts; hijack ClearKey's sx_xlock return (clear_key_missing-0x259 = 0x80490088), return 0 for the
  FD/FC pair via clear_key_missing+0xa. Relay `DIAG P2 clear emulated= stock=`.
- p2clear on console: inner unmount clean (`clear emulated=1`), but `armed` stuck at 1, outer mount
  never unmounted, second launch frozen (forced power-off x2). Same in an independent tester's report.
  Root cause (ArmedLeak): emulated ClearKey lets ppr_pfs_unmount reach cleanup_a53io_pkg_keys; A53
  rejects the synthetic 0xfe/0xff puts (-40), so ctx+0x38/0x3c never become -1 and cleanup and the
  a53io worker sleep on each other forever. Fix cc68dc8: one-shot ctx-mutex poison writes the -1s;
  per-scope idempotent arming, short windows, waiter-safe restores, relay `DIAG P2 cleanup/life/locks`.
  961d9bc: SblPfs:sx name/type check before publishing. Next: `kstuff_1400_p2heal.elf`.
- License (report `npdrm-license-14.00.md`): ShellCore `SetEndTime() ret = 80e9000f` (process_mount.cpp
  :5361) — the RIF that SAMU accepted is time-limited and past its end time [INFERENCE: a real PS Plus /
  trial entitlement for PPSA25009 on this account, console offline]. Not a fake-RIF failure yet. Ranked
  fix if needed: emulate npdrm ioctls 0xC0204E0D/0E/16 at the int3 ioctl hook (integer-only crypto).

## Replacement designs (ranked)
1. Stable base: kekcall + ShellCore patches only (safe2).
2. mprotect fix (W4) at syscall level: widen vm_map_entry max_prot (+0x66) for the range before the
   real syscall (proc+0x200 → map; entry next +0x08, start +0x20). No kernel-internal hook.
3. CR0 write via resumectx entered at its CR0 load (kdata-0xa95a3d) — removes 4 high-region,
   unverifiable cr0_* offsets.
4. A53 install tested on its own (no #DB dependency; never exercised on 14.00).
5. FPKG verifyImage/ClearKey/verifySuperBlock via lock-owner poisoning (P1) on 0x82f81250 (14.22) +
   return-address hijack (P2); get_*_index via the index-allocator lock.
6. FSELF LS/decrypt via poison-and-skip from the existing get_info #GP; SmIsLoadable2 via kva_A
   poison; verifyHeader unresolved. Probably skip FSELF entirely (AniketosHEN covers homebrew).
- Offset bug found: `decryptSelfBlock_watchpoint_lr` off by 9 in 14_22.h/14_00.h (NonDrFself §7).
