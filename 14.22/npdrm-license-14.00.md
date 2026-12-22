# FPKG license failure on 14.00 ("access might need to be refreshed") and a DR-free npdrm replacement

Scope: read-only research for kstuff-ng `feat/14.00-no-tf` @ b59bce2. Sources: decrypted 14.00
`dumps/14.00/system/vsh/SceShellCore.elf` (text vaddr = file offset - 0x4000, same coordinates as the
kstuff ShellCore patch table), `14.22/kernel.elf` (logic proxy), `dumps/14.00/kernel_14.00.bin`
(.data dump, 8-byte header, offsets relative to kdata), and
`elfldr-bootstrap/klogtail/p2idx_launch_klog.filtered.txt`. Kernel addresses below use the
unslid reference `kdata = 0xffffffff80ef0000`. Unverified claims are tagged [INFERENCE].

## 1. What produces the message

### Log evidence (filtered launch log)

The file is a ring-buffer replay (about 230 `=== [resync ...] ===` copies of one launch), so the
order is approximate but every launch copy contains the same sequence:

| line | message | meaning |
|---|---|---|
| 22438 | `launchApp(PPSA25009)` | launch starts |
| 41399 | `process_mount.cpp at 4778` / `sceRifManagerEntitlementRegisterEEKcOnDisc() ret = 0x80e90003` | disc-entitlement probe fails; benign for a digital title, the code continues |
| 60200-60270 | `mountppfs() ... NOT SIGNED MODE !!`, `bind OK`, `MountDownloadData()` | P2 plaintext mount works |
| 62002 / 63720 | `DIAG P2 armed=0 hijacks=3 emulated=1`, `DIAG P2 idx ... emulated=2` | verifyImage + key-index hooks fired |
| 60278 | `process_mount.cpp at 5361` / `SetEndTime() ret = 80e9000f` | **the failure** |
| 60279+ | `UnMountDownloadData()`, `APR_FREE_G6METADATA`, `umount`, `pfsUnMount() ret = 80020016` | cleanup of the failed launch (this is what starts the ClearKey(510)/force-unmount storm) |
| 67155 | `PrepareProcessLaunchPkg() ret = 80e9000f` | launch aborted |
| 68864 / 73943 | `launchApp: LNC_ISOK::0x80e9000f`, `LaunchFlowError.PPSA25009` | ShellUI error dialog = the "refresh access" text |

No npdrm, RIF, or SAMU error lines are logged, and there is no `EXEC` of an app0 `eboot.bin`: the game
process never starts. The background art is ShellUI's `TransitionType=LaunchingGame` (`pic1.dds`),
not the game.

### ShellCore code (14.00)

- Call site: `0x7fb708` `sceRifManagerRegisterActivationCallback(0x81f660)` (the callback kstuff
  already patches to `ret`), then `0x7fb74a` `cmp byte [rbp-0x823a],0`, then
  `0x7fb761 call 0x80e360` (`SetEndTime(launch_ctx, &license_info)` with `license_info = rbp-0x2d0`).
  On failure it jumps to `0x7fbb45` and logs line `0x14f1` = 5361.
- `SetEndTime` `0x80e360`:
  - `0x80e381 cmp byte [rsi+0x7e],0; 0x80e385 jz 0x80e48c` (bytes `0f 84 01 01 00 00`): no expiry flag,
    so it returns 0.
  - Otherwise `0x17c1a00` = `sceSblNpDrmGetCurrentDebugTick` (ioctl `0xC0344E18` on /dev/npdrm) gives
    "now", `0x197b150(info+0x68)` gives the end time, and `0x80e3c5 mov eax,0x80e9000f; jb` means **end
    time < now, so the license has expired**.
- The license info struct is filled only by `0xdd6400` (it is the only writer of `+0x68`/`+0x7e` on
  every launch path; the other `+0x7e` writers, `0xd7c980`/`0xd7cba0`, are reached only from the
  `0x26xxxx` IPC server code). Relevant lines in `0xdd6400`:
  - The RifOutput comes from `0xd503d0` (verify, ioctl 0D), `0xdd4c80` (decrypt, ioctl 0E) or `0xdd5020`
    (decrypt, ioctl 16); `0xdd5450` is a fallback that also ends in `0xd503d0`. Any failure returns
    **before** the struct is filled (`js 0xdd674d`).
  - `info+0x68 = RifOutput.endTimestamp(+0x18) * 1e6 + 62135596800e6`, and
    `info+0x7e = (RifOutput.endTimestamp != 0x7fffffffffffffff)` (`0xdd6740 setne`).
  - Also filled: `info+0x58` = start time (+0x10), `+0x50` = extraFlags (+0x20), `+0x7d` = extraFlags
    bit 9, `+0x48/+0x11` = skuFlag (+0x30; 7 maps to 3 and sets +0x11, 5 maps to 3), `+0x4c` = unk34,
    `+0x14` = unk38, `+0x7f` = unk88 class, and content ID checks at +0x48.
- The launch-path callers: `0xd54060`/`0xd54200` (EntitlementStat via `0xd54080`), then the
  kstuff-patched `0xd53820` (selector 0x12) and `0xd54040` (selector 6, i.e. `0xd53850`). These reach
  `0xdd6400` directly or through `0xd54910`/`0xdd6b30`/`0xd5cd30` (license DB
  `/system_data/priv/license/entitlement4.db`).

### Conclusion

The dialog is ShellCore's **license-expiry gate**: `SetEndTime` returns `0x80E9000F` because the
license info has an end time that is not `INT64_MAX` and is in the past. That end time comes
straight from the `RifOutput.endTimestamp` returned by the **/dev/npdrm verify/decrypt ioctls**
(`0xC0204E0D` / `0xC0204E0E` / `0xC0204E16`, which go to SAMU mailbox msg 5/6). There is no separate
userland license check in ShellCore or the game here; the game never runs.

There is one subtlety. Because `0xdd6400` fills the info only after a *successful* ioctl, and this
build has no npdrm emulation, the kernel/SAMU must have accepted *some* RIF for
`EP2187-PPSA25009_00-BLUEPRINCE000000` natively. A debug/fake RIF cannot pass retail SAMU, so
[INFERENCE] the RIF ShellCore used is Sony-signed and time-limited (a PS Plus/trial/rental-style
entitlement in `entitlement4.db`), and it has lapsed while the console is offline. The log's SSL
failures to `*.np.playstation.net` fit this, and so does the exact wording "connect to the internet or
purchase the game". If no such RIF existed and only a fake RIF were installed, the RIF lookup or ioctl
would fail and the launch would die earlier with a different `0x8087xxxx`/`0x80e9xxxx` code, not at
`SetEndTime`.

Either way the fix is the same layer: the fake package's debug RIF has to verify (npdrm emulation),
and it must yield `endTimestamp = INT64_MAX` (or a future time). If a genuine expired RIF shadows the
fake one in the license DB, emulation alone will not help (see §4, step 0).

## 2. What the DR-era hook did (src/uelf/npdrm.c)

- `handle_ioctl_syscall` (ioctl, ShellCore sysentvec only): prefilters `((com>>8)&0xff)=='N'` and arms
  DR0 = exec breakpoint on `sceSblServiceMailbox` (`dbgregs_for_ioctl`, DR7 = 0x401) for the syscall.
- `try_handle_npdrm_mailbox` on the #DB at mailbox entry, filtered by `[rsp]` ==
  `sceSblServiceMailbox_lr_npdrm_cmd_5` (14.00 `kdata-0x37120a` = 0x80b7edf6) or `_cmd_6`
  (`kdata-0x370fd5` = 0x80b7f02b):
  - It reads the request `{u32 cmd; u32 res; u64 rif_pa; ...}` at `rdx` (kernel stack) and the RIF at
    `DMEM + rif_pa` (the kernel's static buffer).
  - It accepts only `rif->type == 0x0002` (LE; that is BE 0x0200) and
    `SHA-256(contentId[0x30])[0:16] == rifIv`, so it only handles debug RIFs.
  - cmd 6: AES-128-CBC decrypt `rifSecret[0x90]` with `rif_debug_key`
    (`96C2268D69261C8B1E3B6BFF2FE04E12`), IV = `rifIv`. It requires `dec[0:16] == sha[16:32]`, then copies
    `dec[0x70:0x90]` into the request's `unk10`/`unk20` (`rdx+0x10`, 0x20 bytes).
  - It builds a `RifOutput` (byte-swapped RIF fields, `skuFlag 2 -> 1`, unk3C/40/44 = 0) and writes it to
    `DMEM + rif_pa + 0x400`. It then writes `res = 0` at `rdx+4` and skips the mailbox:
    `rip = lr, rax = 0, rsp += 8`.
- It needs the FPU only because the crypto is isa-l (SHA-NI `sha256_ni_x1`, AVX `cbc_dec_128_x8`)
  wrapped in `uelf_fpu_enter` (CR0.TS clear + XSAVE).
- On 14.00 no-TF: `SYS_ioctl` is **not** in the ShellCore hook list (`core_main.c` no-TF block hooks
  `getppid, nmount, unmount`), and `start_syscall_with_dbgregs` cannot be used (DRs are dead). So no
  npdrm emulation runs today.

## 3. Kernel npdrm ABI (14.22 proxy, cross-checked against the 14.00 ShellCore callers)

/dev/npdrm `cdevsw` at `kdata+0x18a7570` (0x82797570). `d_ioctl` thunk: 14.22 `0x80473d90` (jumps to
`0x80b7f6c0`); 14.00 `kdata-0xa7bf10` = 0x804740f0 (read from the 14.00 .data dump). The handler
takes **`SblNpDrm:s_npdrmCdev`** (sx) for every command:
14.22 `0x80b7f741 call _sx_xlock(0x83dd68a0,0,0,0)` and `0x80b80268 call _sx_xunlock`.

The 14.00 .data dump has the same sx at **`kdata+0x2EE68A0`** (name pointer to "SblNpDrm:s_npdrmCdev",
flags `0x2330000`, the same class/flags as `SblPfs:sx`, word = 1 = unlocked). Also verified in the
dump at identical offsets: the init flag `kdata+0x2EEC008` = 1, the cdev pointer `kdata+0x2EE68C0`,
and the static RIF buffer `kdata+0x2EF0000` (0x4000 bytes; RIF at +0, RifOutput at +0x400, SAMU
table at +0x4a8).

ShellCore 14.00 wrappers (npdrm fd at `[0x20a7000]`; `ioctl() != 0` gives `0x800f0a05`; `fd < 0` gives
`0x800f0a13`; the result is the struct's status word; `0xd50270` maps `0x800f0a01..3d` to
`0x8087xxxx`):

| ioctl | ShellCore | kernel (14.22) | mailbox |
|---|---|---|---|
| `0xC0204E0D` verify | `0x17c1550(out, rif, f1, f2)` via `0xd503d0` | case at `0x80b7fc81` | msg 5 (lr_cmd_5) |
| `0xC0204E0E` decrypt | `0x17c15d0(keys, out, rif)` via `0xd50480` | `0x80b80610(data, 0)` | msg 6, unk30 = 0 (lr_cmd_6) |
| `0xC0204E16` decrypt | `0x17c1650(out, rif)` (keys = NULL) via `0xd50520` | `0x80b80610(data, 1)` | msg 6, unk30 = 1 |
| `0xC0344E18` debug tick | `0x17c1a00` | no cred check | (not emulated) |

Argument layouts (0x20 bytes, IOC_INOUT, so the kernel works on a kernel copy):

```
0xC0204E0D                                  0xC0204E0E / 0xC0204E16
+0x00 u64 RifOutput* out (0xa8, may be 0)   +0x00 u64 keys* out (0x40, may be 0; 0 for 0x16)
+0x08 u64 Rif* in (0x400)                   +0x08 u64 RifOutput* out (0xa8, may be 0)
+0x10 u32 f1 (!=0 -> mbox flags bit0)       +0x10 u64 Rif* in (0x400)
+0x14 u32 f2 (!=0 -> mbox flags bit1)       +0x18 u32 status out
+0x18 u32 status out
```

- status: 0 = OK, `0x800f0a32` = npdrm not initialized, `0x800f0a0e` = copyin/copyout fault, otherwise
  the SAMU result. The ioctl itself returns 0 on these paths.
- Kernel gates: `init flag == 1`. The RIF type is `movbe u16 [rif+0x50]`: `0x200..0x202` uses SAMU table
  `0x81a56820`, `0x102` uses `0x81a56930`, anything else zeroes the table.
- RifOutput copyout (`0xa8` from `kbuf+0x400`) happens **whenever the pointer is non-NULL, even on
  failure**. The keys copyout happens only on success. Its layout is
  `{0[0x20], resp.unk10[16], resp.unk20[16]}` (`0x80b80747-0x80b807b0`).
- Mailbox request (`rbp-0xb0`): `u16 cmd; u32 res @+4; u64 rif_pa @+8 = vtophys(kbuf)`, then msg 5:
  `u32 flags @+0x10`, msg 6: `unk10[16] @+0x10, unk20[16] @+0x20, u32 unk30 @+0x30`. This matches
  `struct NpDrmCmd5/6` and `RifCmd56MemoryLayout` (`sizeof(Rif)=0x400`, `sizeof(RifOutput)=0xa8`).

14.00 kernel code addresses (text is XOM; derived from the existing `14_00.h` lrs. The 14.22 to 14.00
delta is exactly `0x1700` for **both** `lr_npdrm_cmd_5` and `lr_npdrm_cmd_6`, which supports an
identical function body) [INFERENCE]:

| what | 14.22 | 14.00 expression | 14.00 VA |
|---|---|---|---|
| d_ioctl handler entry | 0x80b7f6c0 | `lr_npdrm_cmd_5 - 0xe36` | 0x80b7dfc0 |
| `_sx_xlock` return (thread owns the sx; r15 = com, rbx = kernel arg copy) | 0x80b7f746 | `lr_npdrm_cmd_5 - 0xdb0` | 0x80b7e046 |
| common exit (`xor r14d,r14d; _sx_xunlock; canary; ret 0`) | 0x80b8025a | `lr_npdrm_cmd_5 - 0x29c` | 0x80b7eb5a |
| msg-6 function | 0x80b80610 | `lr_npdrm_cmd_6 - 0x11b` | 0x80b7ef10 |

## 4. Options, ranked

### Step 0 (diagnostic, no kstuff code): find out which RIF ShellCore used

When the loader and FTP are up, pull `/system_data/priv/license/entitlement4.db` (and
`nobackup/subscription.db`) and inspect the row(s) for `EP2187-PPSA25009_00-BLUEPRINCE000000`:
- RIF BE u16 at +0x50: 0x0200 = debug/fake.
- BE u64 at +0x18: endTimestamp.

- If only a debug RIF is present, implementing (a) is the whole fix.
- If a genuine time-limited RIF is present (the likely reading of §1), it shadows the fake license.
  Remove or replace that entry, or reinstall the PKG so its fake RIF is the one registered, before
  testing (a).
- A one-instruction probe that confirms the gate is `0x80e385`: `0f 84 01 01 00 00` to
  `e9 02 01 00 00 90` (always take the no-expiry branch). It only removes this one gate and does not make
  RifManager trust a debug RIF, so treat it as a probe, not the solution.

### Step 0 result (2026-12-21)

`entitlement4.db` pulled over FTP to `dumps/14.00/license/`. User `0322357703` has a **genuine PS Plus
entitlement** for Blue Prince: `EP2187-PPSA25009_00-BLUEPRINCE000000`, `Entitlement_type=5`,
`branding=PS_PLUS_DOWNLOAD`, `Active_flag=0`, `Inactive_date=1781550794` (2026-06-15). User
`0322357704` has no Blue Prince row. So `SetEndTime() ret = 80e9000f` is the expired PS Plus license
shadowing the fake one, as §1 suspected. Next: launch from user `0322357704` (or a never-owned title) to
see the real fake-license wall, then implement (a).

### (a) RECOMMENDED: emulate the npdrm 'N' ioctls at the int3 syscall hook (UELF)

Why it ranks first:
- It needs **zero kernel code addresses** (no high-region offsets, no lock poisoning, no shared-area
  growth).
- It uses only the already-proven jmp_int3 sysent hook (the same path as nmount/unmount and the
  getppid kekcall). It never touches the npdrm sx or the static buffer, and it falls back to the native
  ioctl on any doubt.
- It matches the DR-era scope (ShellCore only).

Steps (all under `#if KSTUFF_KELF_NO_TF && KSTUFF_FPKG_P2`):
1. `core_main.c` no-TF block: add `SYS_ioctl` to `extra_syscalls_to_hook_for_shellcore`.
2. `utils.c`: add a user-VA walker on `cr3_phys` (the trapping thread's CR3, which is ShellCore's
   pmap in the syscall hook). It returns phys/limit plus the AND of the P/RW/US bits over all levels.
   Add `copy_from_user_va` (requires `uva + size <= 0x800000000000`, no overflow, P+US) and
   `copy_to_user_va` (also requires RW on every page, so COW-shared or read-only pages are never written
   physically). [INFERENCE] Kernel-mode CR3 maps the user half (AMD, no PTI split in kernel mode);
   `fself.c` already keys caches by `cr3_phys` per process.
3. `npdrm.c`: factor the RifOutput construction out of `try_handle_npdrm_mailbox` into
   `build_rif_output(const struct Rif*, struct RifOutput*)`. Set
   `endTimestamp = 0x7fffffffffffffff` for debug RIFs. This is a deliberate deviation from the DR era,
   because the observed gate is exactly `endTimestamp != INT64_MAX`. Add
   `try_emulate_npdrm_ioctl(regs)`:
   - `uap = copy_from_kernel(regs[RSI])`; match `com` exactly against 0D/0E/16 and leave everything
     else, including `0xC0344E18`, to the native ioctl.
   - Copy the 0x20-byte argument and the 0x400-byte RIF from user memory into per-CPU UELF static
     buffers. Check type (LE 0x0002) and SHA-256. For 0E/16, AES-CBC decrypt and check `dec[0:16]`.
   - Before writing anything, translate every destination and require RW. Then write RifOutput
     (0xa8) if its pointer is non-NULL, for 0E write keys `{0[0x20], dec[0x70:0x90]}` if non-NULL, and
     finally `status = 0` at arg+0x18.
   - Complete the syscall the same way as the kekcall path (`main.c:76-83`):
     `copy_u64_to_kernel(regs[RDI]+td_retval, 0)`, `regs[RAX]=0`, `regs[RSP]+=8`,
     `regs[RIP]=syscall_after`.
   - Any failure before the first write returns without touching `regs`, so the native ioctl runs and
     fails exactly as today.
4. `handle_ioctl_syscall`: under no-TF, call the emulator after the 'N' prefilter and **never** call
   `start_syscall_with_dbgregs`.
5. Counters: `METRIC_INC` for emulated, not-debug, and user-fault cases. If you want them in the DIAG
   kekcall line, pack two u32 counters into an existing 8-byte shared-area slot, or grow
   `SHARED_AREA_SIZE` consistently, since the P2 build sits at 8192.
6. Check on console: launch PPSA25009; `SetEndTime` should not log; counters `ioctl emulated >= 2`
   (verify + decrypt). Also read `syscall_ioctl_dispatches` against `ioctl_prefilter_skipped` to see how
   many extra ShellCore traps the hook costs (DR-era kstuff ran this hook in production).

### (b) Fallback: lock-owner poison (P1) on SblNpDrm:s_npdrmCdev plus a return hijack (P2)

Use this only if (a)'s trap on every ShellCore ioctl proves too costly or game processes need npdrm
emulation too. (b) catches npdrm ioctls from every process and traps only on them.
- Lock word PA: `virt2phys(kdata + 0x2EE68A0 + 0x18)`. The sx type is the same as `SblPfs:sx`, so the
  existing `try_handle_gp_probe` spin-on-owner #GP and the `fpkg_p2_find_return_slot` /
  `try_handle_fpkg_p2_return` machinery apply unchanged. It needs a third poison tag (not
  0xdeb2-0xdeb7) and a lock slot (shared area, see the limit above).
- Return to hijack: `lr_npdrm_cmd_5 - 0xdb0`. At that point the thread owns the sx, `r15` = com and
  `rbx` = the **kernel** copy of the 0x20-byte argument, so the status write goes to kernel memory.
  The RIF and output pointers are still user VAs, so (b) needs the same helpers as (a). Emulate as in
  (a), write `status = 0` to `rbx+0x18`, and resume at `lr_npdrm_cmd_5 - 0x29c`. That path does
  `_sx_xunlock` and returns 0 with the frame intact.
- Costs over (a):
  - It depends on 14.00 high-region deltas that cannot be checked statically (XOM).
  - It needs a re-arm point after the native unlock. A one-shot poison is consumed by the first npdrm
    ioctl, including the frequent debug-tick `0xC0344E18`, so you also have to hijack the d_ioctl
    handler's own return to re-poison once the word is free again.
- A variant that lets the kernel do the user copies (redirect the owning thread into
  `copyin(user_rif, kbuf, 0x400)` / `copyout` with `doreti_iret` + MKTRAP return frames, as
  `start_syscall_with_exit_hook` does) avoids user-PTE walking entirely. It is worth considering only if
  step 2's user-VA walk turns out unreliable.
- Rejected: redirecting `cdevsw.d_ioctl` (`kdata+0x18a7570+0x38`) to `syscall_cfi_table_jmp_int3`. The
  kernel's CFI type-checks indirect calls by jump table, and that slot belongs to the sysent table.
  Mailbox-internal locks are also rejected: they need slot/lock rollback (see `kstuff-fpkg-fself.md`).

### (c) ShellCore-side only

The `0x80e385` patch from step 0, or patching `0xdd6400`'s inputs, could hide the gate. But every
RifManager consumer (`0xdd6400` from `0xd53850`/`0xd54910`/`0xd54080`, and in-game entitlement queries
that go back to ShellCore) still needs a successful npdrm verify/decrypt for the debug RIF. Keep it as
a probe or belt-and-braces patch, not the fix.

## 5. FPU and crypto

The emulation needs SHA-256 of 48 bytes (one block) and AES-128-CBC **decrypt** of 9 blocks with a
**constant** key. Use integer-only code in UELF:
- UELF C is already built with `-mgeneral-regs-only`, so a portable FIPS-180 SHA-256 plus a
  byte-oriented inverse AES compile without XMM. The decryption round keys for `rif_debug_key` can be a
  precomputed 176-byte const table, so only InvSubBytes (256-byte table), InvShiftRows and InvMixColumns
  (xtime) are needed. That is about 150 lines and costs a few microseconds per ioctl.
- Do not reuse the linked BearSSL objects as they are: they are built with `-O3 -march=znver2` without
  `-mgeneral-regs-only` and may contain vector code.
- This avoids the CR0.TS path entirely. Today that path still goes through four unverified
  high-region gadgets (`cr0_load`, `cr0_clear_store`, `cr0_write_ret`, `store_rax_rdi` in `14_00.h`).
  The TF-free savectx/resumectx CR0 design is [INFERENCE: not console-proven] and would make npdrm the
  first no-TF FPU user. It would also have to XSAVE the ShellCore thread's live user XMM state at
  syscall entry.
- Keep the isa-l path for the DR builds.

## 6. Notes

- The ClearKey(510)/force-unmount storm in the same log starts in the failed launch's cleanup
  (`UnMountDownloadData`, `pfsUnMount` right after `SetEndTime`). Fixing the license removes this
  trigger, but a normal game exit will still need the ClearKey work.
- Kernel 14.00 constants confirmed from the .data dump: npdrm sx `kdata+0x2EE68A0`, cdevsw
  `kdata+0x18A7570` (d_ioctl `kdata-0xa7bf10`, d_open `kdata-0xa7af88`, d_close `kdata-0xa7af80`), init
  flag `kdata+0x2EEC008`, static RIF buffer `kdata+0x2EF0000`. ShellCore 14.00 is identical to the
  layout used by `shellcore_patches/14_00.h` (`0x81f660` is a function start; `0xD54053` and `0xD53836`
  hold the unpatched bytes the patches expect).
