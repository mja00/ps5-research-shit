# swarm-GameplayMounts: can P2 touch mounts made after the game starts?

Verdict: **no gap. Nothing was built, and there is no `dist/swarm/GameplayMounts.patch`.**

P2 only acts on the ShellCore thread that is inside `sceFsMountPprPkg`/`sceFsUmountPprPkg`. For a mount it also requires that the kernel itself validated the image as a kstuff plaintext fPKG (`PPRPLAIN-NOAUTH!` seed marker plus the FIH and superblock shape). Savedata, download data, trophy data, addcont and patch mounts never get the poison armed.

These mounts can still meet the global poison if they overlap the fPKG app mount. In that case they are restored and run natively. The only emulations that could rewrite state for them check the synthetic FD/FC handles first.

The live logs agree:
- Katamari made 15 encrypted savedata PFS mounts and unmounts during play under the same build. Afterwards the counters were `sbl_foreign=0 kms_foreign=0` and ClearKey `stock=0`.
- None of the four Blue Prince hang captures shows any mount after `EXEC`.

Base: kstuff-ng `feat/14.00-no-tf` 1b4e0d9 plus the fself8 working tree, copied to `/tmp/kswarm/GameplayMounts`. Line numbers below refer to that tree.

## 1. Where P2 arms (code proof)

### 1.1 Gate 1: per-thread ShellCore scope
- `uelf/main.c:96/106`: `nmount`/`unmount` reach `handle_fpkg_syscall` only if `current_fpkg_syscall_scope()` (`fpkg.c:378`) returns 1.
- That function returns 1 only if the **calling td** occupies a `shared_area.fpkg_scopes[]` slot whose kind is GAME_MOUNT/FPKG_MOUNT (nmount) or GAME_UNMOUNT/FPKG_UNMOUNT (unmount).
- Slots are entered and left only by the ShellCore wrappers in `core/shellcore_hooks/fpkg_mount.asm`, which are installed on these GOT imports (`include/shellcore-imports.h`):
  - `sceFsMountGamePkg` (FtGP5aXKFQU)
  - `sceFsUmountGamePkg` (UQTSykySQ40)
  - `sceFsMountPprPkg` (MiUxeleLYUc)
  - `sceFsUmountPprPkg` (S5+bpaH0TWk)
- `leave_fpkg_scope` (`fpkg.c:369`) calls `fpkg_p2_release_scope` when the wrapper returns. Every arm is therefore bounded by that one ShellCore API call.
- Mounts not made through those four APIs never pass gate 1, whatever thread makes them. That covers libSceSaveData savedata mounts, `MountDownloadData` (download0.dat), trophy data and the PS5 savedata `[PFS] mount` path.

### 1.2 Gate 2: the image is a kstuff plaintext fPKG
- `handle_fpkg_syscall` (`fpkg.c:2885-2890`): an nmount arms SblPfs:sx and kms only if `is_fpkg` (an FPKG_MOUNT scope, meaning `sceFsMountPprPkg`) **and** `current_fpkg_plaintext_session_pending()` hold.
- The session latch is armed only through this ShellCore hook sequence (`fpkg_mount.asm:195-236`):
  1. BEGIN
  2. WRITE: snapshot of the FIH and superblock that ShellCore `pread` from the pkg
  3. CHECK: `validate_fpkg_plaintext_staging`, `fpkg.c:251`, run in kernel
  4. ARM

  CHECK requires all of these:
  - `\x7fFIH` with 0x10000 at +0x10, +0x28 and +0x60
  - sblock version 2 and sblock+8 > 0x01332a0a
  - mode at sblock+0x1c equal to NATIVE_ENCRYPTED
  - 0x10000 at sblock+0x20
  - **`PPRPLAIN-NOAUTH!` at sblock+0x370**

  Any failed step jumps to `.abort_protocol` and calls the stock mount with no latch.
- A retail-encrypted PPR image (a real PSN game, real addcont or a real patch mounted through `sceFsMountPprPkg`) has no such marker. Its nmount is therefore **never armed**. This is the plaintext discriminator the task asked for, and it is already in place.
- A GAME_MOUNT/GAME_UNMOUNT scope (`sceFsMountGamePkg`) reaches `handle_fpkg_syscall` with `is_fpkg=0`. Under `KSTUFF_KELF_NO_TF` that path does nothing (`fpkg.c:2885-2907`): no arm and no exit hook.

### 1.3 Unmounts
- Every FPKG_UNMOUNT (`sceFsUmountPprPkg`) arms SblPfs:sx, with no plaintext check (`fpkg.c` around 2894). This is the only arm that can cover a retail image: a real PPR app or addcont being unmounted.
- For that image:
  - `fpkg_p2_hijack_lock_return` (`fpkg.c:2499`) plants the ClearKey return tag.
  - `fpkg_p2_emulate_clear_key` (`fpkg.c:2738`) **checks `r14==FPKG_PFS_PLAINTEXT_XTS_HANDLE && r15==..._CMAC_HANDLE` first**. For any real handle pair it only does `p2_clear.stock++` and returns 0.
  - `try_handle_fpkg_p2_return` has already set RIP to the genuine return address, so ClearKey continues natively with the lock it holds.
  - `fpkg_p2_plant_cleanup` runs only after a synthetic emulation.
- The log shows this pass-through running cleanly on the console: `DIAG P2 clear emulated=0 stock=1` in fself2launch, fself3 and fself4launch.

### 1.4 Threads that hit the poison while it is armed
P2's lock words are global, so another thread can touch them while an fPKG nmount or unmount is in flight.
- **SblPfs:sx**: `fpkg_p2_handle_sbl_gp` (`fpkg.c:2575`) counts `sbl_foreign`. `fpkg_p2_hijack_lock_return` returns 0 because the td has no FPKG scope, so no tag is planted. `fpkg_p2_restore_sx` puts back the free word 1, keeping any waiter bits. The thread then takes the lock natively.
- **kms**: `fpkg_p2_handle_idx_lock_gp` counts `idx_foreign`. `fpkg_p2_hijack_idx_return` (`fpkg.c:2531`) requires FPKG_MOUNT scope plus an active plaintext session, so it returns 0. The word is restored.
- **Key-index emulation**: `fpkg_p2_emulate_key_index` also returns `FAIL_HANDLE` unless the pfs handle is the synthetic FD/FC (`fpkg.c:2713`).
- **verifyImage emulation** (`fpkg.c:2609`) requires the staging to be ready and consumes the per-td latch. Nothing else can consume it.

Neither handler emulates verifyImage, key index or ClearKey for a real retail-key image.

### 1.5 After the scope closes
- `fpkg_p2_rearm` (`fpkg.c:2089`) runs on every UELF entry. It plants poison only while `gp_probe.armed` or `idx_armed` is non-zero.
- Those counts drop on the syscall exit hook (`fpkg_p2_syscall_exit`) and again, idempotently, on scope leave.
- Once the app0 mount returns, no poison exists, so savedata `SetKeys`/`ClearKey` during play never fault into UELF.

### 1.6 kms index reservation
- `fpkg_p2_reserve_indices` (`fpkg.c:2115`) permanently takes kms indices 0xfe, 0xff and 0x100: bits 62 and 63 of bitmap qword 3 and bit 0 of qword 4.
- It only clears bits that are free (set). A bit some native mount already holds is reported as `FAIL_FOREIGN`, never stolen.
- The HELD owner tag lives only inside one UELF call.
- Effect on savedata: three fewer key slots. No sharing and no wedge.

## 2. 14.22 and 14.00 cross-check of what savedata mounts touch
- SblPfs:sx in 14.22 is at 0xffffffff82f81250. A RIP-relative `lea` scan of 14.22/kernel.elf `.text` (VA 0xffffffff80210000, file offset 0x10000) finds **25 references, all in 0x8048ec7c-0x80491c19**. That range is the sceSblPfs function cluster: verifyImage 0x8048eb20 (lock at 0x8048ec7c), SetKeys 0x8048f720 (0x8048f74c), ClearKey 0x80490040 (0x8049005e), and others.
- A real savedata PFS mount or unmount uses SetKeys and ClearKey, so it **does** take SblPfs:sx. The zero `sbl_foreign` and `stock` counts in section 3 therefore mean something: those operations ran while no poison was planted.
- 14.00 .data dump (`dumps/14.00/kernel_14.00.bin`, 8-byte header, so file offset = kdata offset + 8):

  | Lock | kdata offset | name ptr | flags | word |
  |---|---|---|---|---|
  | SblPfs:sx | +0x2091250 | 0xffffffffe0a79d51 | 0x2330000 | 1 |
  | kms | +0x2821968 | 0xffffffffe0b01760 | 0x2330000 | 1 |
  | auth sm sx | +0x20a4648 | 0xffffffffe0a79d93 = SblPfs name + 0x42 | | |

  These match `fself-notf-14.00.md`. No new .data addresses are introduced by this audit.

## 3. Log evidence

### 3.1 Katamari (fself5launch_klog.txt.cumulative; line numbers in that file)
| Step | Lines | What the log shows |
|---|---|---|
| App mount | 62452-64127 | `DIAG P2 armed=1 hijacks=1 emulated=1 last_fail=0x0`, `life arm=1 ... sbl_armed=1 kms_armed=1`, `locks sbl_gp=1 sbl_foreign=0 ... sbl_word=0xdeb6c0ffee000000`, `scope[0] ... p2=0xd` |
| Exec | 97662 | `sys_execve(PPSA21906)` |
| Gameplay | 199862-459499 | **15 distinct `[PFS] mount [...] finished 0 1 1 1 0 3 0 1`** (encrypted savedata PFS). Includes `Mounted > dirName=SystemData.bin / NKDSaveDataBAN.bin / NKDSaveDataDAI.bin / NKDSaveDataNAM.bin, mountPoint=/savedata0`, remounted repeatedly (each remount implies an unmount and ClearKey). Also `unmountAllForShellCoreInternal()` (228934-230640). |
| After play | 518614-520274 | `DIAG P2 armed=0 hijacks=3 ... last_fail=0x0`, `idx ... gp_hits=2 emulated=2`, `life arm=2 disarm=3 exit=2 sbl_armed=0 kms_armed=0`, **`locks sbl_gp=1 sbl_foreign=0 kms_gp=2 kms_foreign=0 heals=0 sbl_word=0x1 kms_word=0x1`**, `scope[0] td=0x0` |
| After app unmount | 564591-574623 | `DIAG P2 clear emulated=1 stock=0`, `locks sbl_gp=2 sbl_foreign=0 ...`, `cleanup planted=1 emulated=1 last_fail=0x0` |

Across all of those savedata SetKeys and ClearKey calls, SblPfs:sx and kms never faulted (`sbl_gp` is still the app mount's single hit, and both foreign counters are 0). ClearKey was never hijacked for a real pair (`stock=0`).

### 3.2 Blue Prince (fself5launch cumulative 996295-1036226, plus fself4launch, fself3, fself2launch)
- **App mount**: same shape as Katamari:
  - `check_mount_option_ppr_pkg sblock_offset[0x85ae0000]`
  - `verify_ppr_sblock_100 ekey[0xfffffffd] skey[0xfffffffc]` (FD/FC synthetic pair)
  - `ppfs_get_xts_index error=-2` / `keyid[0x70]`, same for cmac
  - `[PPR PFS] mount ... finished 1 1 1 1 0 1 0`
  - `mountppfs() NOT SIGNED MODE !!`
  - inner `finished 1 0 0 1 0 1 0`

  fself4launch 722142-722144 caught the arm in flight: `sbl_word=0xdeb6c0ffee000000 kms_word=0xdeb4c0ffee000000`, `scope[0] ... p2=0x3`.
- **Download data**: `[sceProcessStarter] MountDownloadData() ... download0.dat` reports `need fsck`, then `sce_checkfilesys ... MARKED CLEAN`. This is a UFS image mounted by process_starter outside every hooked API, so it fails gate 1.
- **After exec**: the final msgbuf snapshots end 9 to 46 lines after `sys_execve(PPSA25009)`:

  | Capture | Lines after exec |
  |---|---|
  | fself2launch_klog.txt | 46 |
  | fself3_klog.txt | 42 |
  | fself4launch_klog.txt | 13 |
  | fself5launch_klog.txt | 9 |

  None of them contains `[libSceSaveData]`, `[PFS] mount`, `[PPR PFS] mount`, unmount, addcont or trophy activity. For comparison, Katamari's first gameplay savedata mount appears about 100k log lines after its exec. Blue Prince hangs before it reaches any post-exec mount.
- **Last kstuff events before the fself5 hang**: P3 events, not P2: `ev 3196 segment emulated id=2`, `ev 3197-3199 multi emulated id=2 n=6/8/8` at t=55451351-371, i.e. post-exec module loads from an FSELF context.
- **Why no P2 line after the mount**: the userland status loop stalls once Power Mode goes to BIG_APP, which happens before `begin_app_mount`. The same gap exists in the Katamari run, which did disarm cleanly (3.1).

## 4. Ranked hypotheses for "P2 causes the Blue Prince hang"
| # | Hypothesis | Verdict |
|---|---|---|
| 1 | Gameplay savedata, addcont, patch or download mount poisoned or emulated by P2 | **Excluded.** Both gates prevent it (1.1, 1.2), real pairs pass through ClearKey (1.3), the Katamari counters show it doesn't happen (3.1), and Blue Prince hangs before any such mount (3.2). |
| 2 | Armed count leaks past the app mount, so every later SetKeys/ClearKey #GPs into UELF | Not observed. Katamari: `sbl_armed=0 kms_armed=0` and `disarm >= arm`. Even if it leaked, foreign threads are restored and run natively; it would cost time, not wedge. Blue Prince's mount path is identical to Katamari's. |
| 3 | kms reservation starves savedata key slots | Excluded. Only 3 indices are reserved, and Katamari's 15 savedata mounts succeeded. |
| 4 | The hang lies outside P2 | Most likely. The last events before the hang are P3 FSELF segment/multi emulation for post-exec module loads (ev 3196-3199). This is for the P3 and PRX-path agents. |

## 5. What a future run can use to confirm (existing DIAG, no new build)
After a game has run, kstuff resumes printing once the game is suspended. Expected lines:

- **Healthy, P2 not involved in gameplay mounts:**
  - `DIAG P2 locks sbl_gp=<N_fpkg> sbl_foreign=0 kms_gp=<2*N_fpkg_mounts> kms_foreign=0 heals=0 sbl_word=0x1 kms_word=0x1`
  - `DIAG P2 life ... sbl_armed=0 kms_armed=0`
  - `DIAG P2 clear ... stock=<count of retail PPR unmounts only>`
- **Would indicate a P2 gameplay-mount problem** (never seen so far):
  - `sbl_foreign` or `kms_foreign` above 0 after the app mount
  - `sbl_armed` or `kms_armed` non-zero with `scope[*] td=0x0`
  - `stock` increasing during play without a PPR unmount
  - `sbl_word` or `kms_word` left at `0xdeb6c0ffee…` / `0xdeb4c0ffee…`

## 6. Residual risks (not fixed, nothing to gate)
- FPKG_UNMOUNT arms SblPfs:sx for any `sceFsUmountPprPkg`, retail images included. This is deliberate (`fpkg.c` comment: a lost count must not cause a ClearKey -2 retry storm). It is pass-through for real handles (`stock` path) and has been seen on the console.
- A ShellCore thread killed inside `sceFsMountPprPkg` would leave its scope slot set until td reuse. That is theoretical, has not been seen, and is unrelated to gameplay mounts.
