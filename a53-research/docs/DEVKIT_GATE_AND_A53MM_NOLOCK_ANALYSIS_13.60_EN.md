# DevKit Gate and A53MM Lock Analysis — Firmware 13.60 (kernel_13.60.elf)

## Executive summary

This report extends the earlier PPR/PFS and A53 kernel-path analysis. It answers the payload-design question: *"what must be patched so the paths work without locking?"* Static review of the loaded `kernel_13.60.elf` (Ghidra project `secret`, via GhydraMCP API 3000) establishes:

1. The DevKit gate at `0xffffffff80d178d0` is a two-comparison selector check. A 2-byte patch makes it always return true.
2. The MP4 buffer ioctl branch (`0x8014410d`) in `mp4_ioctl_dispatch` depends only on that gate and one range validator. It never touches the A53MM owner state.
3. The A53IO task paths (XTS decrypt type `0x21`, Kraken decompress type `0x28`) do not check the A53MM privilege owner at any point in the enqueue/submit/wait chain.
4. The A53MM privilege owner global (`DAT_ffffffff83c88638`) is written by the A53MM context restore path, not by any ioctl. The "lock" function requires the caller to already be the owner; it does not unlock anything.
5. Therefore the minimal no-lock configuration is: one 2-byte code patch (the gate) plus one dword data write (the owner global). No patch inside `a53mm_lock_region_with_pid` is required.

## Scope and method

All findings derive from the open Ghidra project containing `kernel_13.60.elf` (x86:LE:64, image base `0xffffffff80200000`). Decomilations and disassembly were pulled through the GhydraMCP bridge (v3.0.0-rc.1, HTTP API 3000 on port 8193). Address convention used by the team's raw dumps: `file offset = VA - 0xffffffff80200000`. No dynamic testing was performed.

## 1. The DevKit gate (`0xffffffff80d178d0`)

The earlier decompilation of this function misleadingly rendered as `return 0`. Instruction-level disassembly is ground truth:

```
ffffffff80d178d0  55                 PUSH     RBP
ffffffff80d178d1  48 89 E5           MOV      RBP, RSP
ffffffff80d178d4  8B 0D 92 CB DD 00  MOV      ECX, dword ptr [0xffffffff81af446c]   ; hardware-type selector
ffffffff80d178da  B8 01 00 00 00     MOV      EAX, 1
ffffffff80d178df  83 F9 03           CMP      ECX, 3                                ; 3 = DevKit
ffffffff80d178e2  74 0E               JZ       0xffffffff80d178f2                    ; return 1
ffffffff80d178e4  8B 0D 82 CB DD 00  MOV      ECX, dword ptr [0xffffffff81af446c]
ffffffff80d178ea  31 C0              XOR      EAX, EAX
ffffffff80d178ec  83 F9 04           CMP      ECX, 4                                ; 4 = DevKit Intdev
ffffffff80d178ef  0F 94 C0           SETZ     AL                                    ; 1 only if selector==4
ffffffff80d178f2  5D                 POP      RBP
ffffffff80d178f3  C3                 RET
```

Effective semantics: `return (sel == 3) || (sel == 4)`. CEX retail (selector 1) falls through both comparisons and returns 0.

The same selector global is read by a family of tiny sibling predicates around `0xffffffff80d17900`–`0xffffffff80d179a0` (`sel == 3`, `sel == 4`, `sel == 5`, etc.) and by `FUN_ffffffff80d16b20`, a bitmask-driven module-region range validator (5 reads).

### Gate patch

| | VA | File offset | Original bytes | Patch bytes | Effect |
|---|---|---|---|---|---|
| Minimal | `0xffffffff80d178df` | `0xB178DF` | `83 F9 03` | `EB 10` | unconditional `JMP` to `POP RBP`; function always returns 1 |

An equivalent alternative: replace `SETZ AL` at `0xffffffff80d178ef` (`0F 94 C0`) with `MOV AL,1` (`B0 01`).

The gate has ~100 call sites across the kernel (development-mode predicates throughout the MP4, A53MM and SBL modules), so a single patch point is high-leverage.

## 2. MP4 ioctl dispatch (`mp4_ioctl_dispatch`, entry `0xffffffff80e42430`)

The `0x8014410d` branch (scalar found only at `0xffffffff80e425d8` inside this function) requires:

- ioctl arg length `0x14` (`*param_3 == 0x14`),
- a non-NULL buffer pointer at arg offset +16 (`piVar4[4]`),
- the DevKit gate to return non-zero,
- validator `FUN_ffffffff802b86b0(...)` to return true (see caveats).

On success it stores the ring/base/size fields and signals the completion object (`FUN_ffffffff806fa9b0`). **No A53MM call, no owner read, no lock anywhere in this dispatch.** The TMR lock and the SysMail path are not touched by this branch.

## 3. A53MM privilege-owner model

### Owner global

`DAT_ffffffff83c88638` is the "current owner" PID of the A53MM privilege state (`a53mm_context.current_owner`, source file `sys/mp4/x86/kernel/modules/a53mm/a53mm.c`).

- **Writes** (from 81 references): `a53mm_module_load` (`0xffffffff80a2f9f7`), `FUN_ffffffff80a30220` (`0xffffffff80a30604`), `FUN_ffffffff80a33610` (`0xffffffff80a33834`), `a53mm_restore_context_locked` (`0xffffffff80a33cdc`), `FUN_ffffffff80a33da0` (`0xffffffff80a340c8`).
- `a53mm_restore_context_locked` (`0xffffffff80a33da0`, diagnostics `@@@ a53mm_restore_context_locked @@@`, `A53MM_STATE_SWAPPING_IN`) sets `DAT_ffffffff83c88638 = *(int *)(*(long *)(proc + 8) + 0xbc)` — i.e. the owner becomes the PID of the process whose A53MM context is being swapped in. This is a process-lifecycle path, not an ioctl.

### `a53mm_lock_region_with_pid` (`0xffffffff80837680`)

Corrected semantics (earlier report's plan inverted this):

1. Requires 16 KiB page alignment of `addr`/`size` (`& 0x3fff == 0`), else `EINVAL`.
2. Requires the caller's PID to already equal `DAT_ffffffff83c88638`:

```
ffffffff80837753  44 39 3D DE 0E 45 03  CMP  dword ptr [0xffffffff83c88638], R15D
ffffffff8083775a  75 3E                 JNZ  0xffffffff8083779a        ; "pid is not current owner" -> EINVAL
```

3. Looks up the process, rejects if `proc + 0x3150` (priv_on_exit_done) is non-zero, validates the VA range against the process's VM bounds, then invokes the mapper-internal lock (`FUN_ffffffff80837900`).

**Conclusion: the function is a no-op without prior ownership. Calling it with the payload's PID as-is returns `EINVAL`.** To bypass the ownership check without touching the owner global, patch the `JNZ` at `0xffffffff8083775a` (file offset `0x63775A`) to `90 90`.

### A53MMSYS ioctl dispatcher (`a53mmsys_ioctl_dispatch`)

Branches that read and enforce the owner global (`DAT_ffffffff83c88638 == curpid`, error `0x23` otherwise):

| Command | Effect |
|---|---|
| `0xc008b509` | mapper suspend/resume toggle for owner |
| `0xc010b50b` | 0x200-byte mapper snapshot copyout (owner-gated) |
| `0xc018b508` | PA translation for owner (uses `m_gameBudgetPA_2M` budget fields) |
| `0xc020b501` | region lock/unlock wrapper → `a53mm_lock_region_with_pid` / `a53mm_unlock_region_with_pid` |

Other commands (`0xc004b50c` read owner, `0xc018b506`/`0xc018b507`/`0xc020b506`/`0xc020b50a`/`0xc028b502`/`0xc028b505`/`0xc070b503`) are status/metadata/admin paths without the owner comparison.

## 4. A53IO task paths require no lock

Cross-reference audit of `DAT_ffffffff83c88638` shows **zero references** from the A53IO module (`a53io_enqueue_async_request` at `0xffffffff807c0670`, `a53io_wait_completion` at `0xffffffff807c0080`, `a53io_decrypt_block_submit` at `0xffffffff8089ac30`, `a53io_decompress_kblocks` at `0xffffffff8089b2e0`). The decrypt (`0x21`) and Kraken (`0x28`) submit chains can therefore be driven without any A53MM ownership.

## 5. SysMail `0x19` — do not touch

`sceSblMp4SetDvmSdpControl2` (`0xffffffff80e43340`) builds a 16-byte message with selector `0x19` and sends it through `FUN_ffffffff807b44a0` (SecReg/SysMail, transport 2), then wipes the buffer. NOP-ing this call risks PSP-side state divergence (possible panic). Recommendation stands: leave it in place.

## 6. Minimal no-lock configuration

| # | Action | VA | File offset | Bytes |
|---|---|---|---|---|
| 1 | Gate → always true | `0xffffffff80d178df` | `0xB178DF` | `83 F9 03` → `EB 10` |
| 2 | Owner global → payload PID | `0xffffffff83c88638` | `0x1C88638` | dword write (data, not code) |

### Surgical alternative for `0x8014410d` only (no gate patch, zero blast radius)

The validator `FUN_ffffffff802b86b0` was resolved (see §7): the function body is **INT3 padding in the shipped 13.60 image** (verified against the raw ELF at file offset `0xB86B0`, not a Ghidra import artifact). The `CALL` from `mp4_ioctl_dispatch` therefore points at INT3 — the `0x8014410d` path is dead code as shipped on every hardware type. The surgical patch replaces three instructions inside `mp4_ioctl_dispatch` and leaves the shared gate untouched:

| # | Instruction | VA | File offset | Original | Patch | Effect |
|---|---|---|---|---|---|---|
| 1 | gate-result `JZ EINVAL` | `0xffffffff80e42613` | `0xC42613` | `0F 84 B3 01 00 00` | `90` ×6 | gate result ignored |
| 2 | `CALL` validator | `0xffffffff80e42624` | `0xC42624` | `E8 87 60 47 FF` | `90` ×5 | INT3 call removed (mandatory — see §7) |
| 3 | validator-result `JZ EINVAL` | `0xffffffff80e4262b` | `0xC4262B` | `0F 84 9B 01 00 00` | `90` ×6 | stale `AL` no longer fatal (`EAX` reloaded at `0xffffffff80e42631`) |

With only these three NOPs, the `0x8014410d` branch is fully unlocked **without** patching the shared DevKit gate and **without** any A53MM owner write. The owner write (action #2 in the main table) remains required only if the payload also drives A53MMSYS mapper ioctls.

### `mp4_device_open` gate (`0xffffffff80e428a0`)

`mp4_dispatch_log.txt` (partner objdump) surfaced a fourth patch point upstream of the dispatcher: the device open path. Flow:

```
0xffffffff80e428b8  call FUN_ffffffff80819080     ; cred/priv check (rcx+0x140)
0xffffffff80e428c2  je   fail (return 1)
0xffffffff80e428ca  call FUN_ffffffff807f2cc0     ; kernel debug-flags check (0x8102 / 0xA202)
0xffffffff80e428cf  je   0xffffffff80e4290e       ; debug enabled -> skip all HW gates
0xffffffff80e428d3  call FUN_ffffffff807f3050
0xffffffff80e428d8  jne  fail
0xffffffff80e428dc  call FUN_ffffffff807f30c0
0xffffffff80e428e5  call FUN_ffffffff80d17920     ; sel == 4
0xffffffff80e428ee  call mp4_ioctl_8014410d_gate  ; sel == 3 || 4
0xffffffff80e428f7  call FUN_ffffffff80d178b0     ; sel == 2 (third HW type)
0xffffffff80e42900  call FUN_ffffffff80cdc9a0(0x7d)  ; priv check
0xffffffff80e4290e  <success: set softc 0x850 = 1, byte 0x4e1 = 1, return 0>
```

Verified gate semantics: `FUN_ffffffff80d178b0` = `return (sel == 2)`; `FUN_ffffffff807f2cc0` = debug-flags check against `0xffffffff81c6c068` (`== 0x8102 || == 0xA202`). On retail every HW gate rejects.

Patch (1 byte): `0xffffffff80e428cf`, file offset `0xC428CF`: `74 3B` → `EB 3B` — always take the debug-enabled path, skipping the cred check and all three hardware gates plus the priv check. Original bytes verified in `mp4_dispatch_log.txt`; included in `src/main.c` (`apply_nolock_patches`, restore supported).

Optional: owner-check bypass inside `a53mm_lock_region_with_pid` (`0xffffffff8083775a`, `75 3E` → `90 90`) if the payload prefers a code patch over the data write. Note the data write is re-clobbered on A53MM context swap-out; if the payload runs long-lived mapper work, prefer hooking `a53mm_restore_context_locked` or re-writing the global after each swap.

### What NOT to patch

| Target | Reason |
|---|---|
| `sceSblMp4SetDvmSdpControl2` / SysMail selector `0x19` (`0xffffffff80e43340`) | PSP-side state divergence; possible panic |
| TMR hardware interface | x86-side write lock since 5.00; old `pwn_mp4` approach no longer viable |
| Gate `JNZ` path itself | Redundant — the `EB 10` patch already forces return 1 |

## 7. Open items / caveats

- `FUN_ffffffff802b86b0` (validator called between gate and ring setup in the `0x8014410d` branch) — **resolved**: the address contains only `0xCC` bytes in the loaded image, and the raw ELF at file offset `0xB86B0` confirms it (mapping sanity-checked against `a53mm_lock_region_with_pid` at `0x637680`, which matches Ghidra exactly). The function was stripped from the 13.60 build while its call site remains. Consequence: the `0x8014410d` path is dead as shipped; the validator `CALL` must be NOP-ed for the branch to work (surgical patch table in §6).
- `FUN_ffffffff8085a970` is `build_g6metadata_pkg`: a thin wrapper issuing vnode ioctl `0x2048bd01` (`APR_BUILD_G6METADATA`) through the DevPFS vnode op, which fills the `0x80`-byte descriptor. Plan B ("send the ioctls ourselves") therefore requires two calls through the DevPFS vnode: build (`0x2048bd01`) then push-to-A53 (`0x2080b068`).
- The `DEVPFS_A53IOC_BUILDMETADATA` (`0x2080b068`) "always success" patch leaves the `0x80`-byte output buffer uninitialized on the fake success path; downstream code reads those output fields (`local_b0`, sizes `local_b8`/`local_a8`/`local_98` in `devpfs_bind_packages`). Validate before shipping that path.
- The earlier report's caution remains: `devpfs_bind_packages` results (`FUN_ffffffff8089c230`/`FUN_ffffffff8089c5f0` bind calls) are separate from the ioctl branch.

## Key addresses

| Object | VA | File offset* |
|---|---|---|
| DevKit gate | `0xffffffff80d178d0` | `0xB178D0` |
| Gate patch point (`CMP ECX,3`) | `0xffffffff80d178df` | `0xB178DF` |
| Hardware-type selector | `0xffffffff81af446c` | `0x1AF446C` |
| MP4 ioctl dispatch | `0xffffffff80e42430` | `0xC42430` |
| `0x8014410d` scalar | `0xffffffff80e425d8` | `0xC425D8` |
| A53MM owner global | `0xffffffff83c88638` | `0x1C88638` |
| Owner-write (context restore) | `0xffffffff80a33da0` / write at `0xffffffff80a340c8` | `0x833DA0` / `0x8340C8` |
| Owner CMP in lock_region | `0xffffffff80837753` | `0x637753` |
| Owner JNZ patch point | `0xffffffff8083775a` | `0x63775A` |
| `a53mmsys_ioctl_dispatch` | `0xffffffff80a35640` (approx. entry) | — |
| `sceSblMp4SetDvmSdpControl2` | `0xffffffff80e43340` | `0xC43340` |
| `a53io_decrypt_block_submit` | `0xffffffff8089ac30` | `0x69AC30` |
| `a53io_enqueue_async_request` | `0xffffffff807c0670` | `0x5C0670` |
| `a53io_wait_completion` | `0xffffffff807c0080` | `0x5C0080` |

\* file offset = VA − `0xffffffff80200000`.

## Evidence limits

- Static analysis only; no runtime verification, no payload execution, no protected-memory access.
- `FUN_ffffffff802b86b0` remains unresolved (bad function bounds in Ghidra).
- The sibling DevKit predicates (`0xffffffff80d17900` family) are not patched by the recommended configuration; other gates elsewhere in the kernel will still reject CEX. Scope of the 2-byte patch is the `mp4_ioctl_dispatch` `0x8014410d` path and the ~100 generic gate callers that only need "is devkit" true.
