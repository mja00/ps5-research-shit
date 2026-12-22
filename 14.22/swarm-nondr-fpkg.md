# kstuff-ng FPKG on 14.00 without #DB (no DR watchpoints, no TF)

Scope: `kstuff-ng/src` branch `feat/14.00-no-tf` @ 89be9ef. Static analysis of `14.22/kernel.elf`
(capstone/rizin) plus kstuff sources. Addresses: 14.00 = `kdata 0xffffffff80ef0000 + offset` from
`src/core/offsets/14_00.h`; 14.22 addresses are from the ELF. Unverified claims are tagged [INFERENCE].

## 0. Ground facts that shape every proposal

- My 14.22 identifications match kstuff's own `offsets/14_22.h` (mailbox `-0x742960`=0x807ad6a0,
  get_xts_index `-0x131400`=0x80dbec00, get_xts_return `-0x970ee7`=0x8057f119, cleanup_keys
  `-0x97c230`=0x80573dd0), so the ELF is the right 14.22 image.
- 14_00.h vs 14_22.h: every **data** offset is equal (allproc, idt, gdt, tss, pcpu, kernel_pmap_store,
  crypt_singleton_array, M_something), and every **low-region PFS** text offset is equal
  (verifyImage lr, verifySuperBlock lr, ClearKey lr 1/2, SetKeys, clear_key_missing, no_key_success).
  So low-region code layout and .data/.bss layout are the same on 14.00. [INFERENCE: .data identity is
  inferred from those ~9 equal offsets, not from a dump.]
- Correction to "byte-identical": the low region is **layout**-identical, not byte-identical. Its
  `call rel32` into the high region must differ (the mailbox moved 0x807acf10 → 0x807ad6a0 but both
  firmwares call it from 0x8048ee3f), and the CFI thunk table moved (jmp_int3 `-0xa7e300` vs
  `-0xa80e30`). Gadgets with no rel32 operand (savectx/resumectx) are safe to reuse.
- #GP delivery into KELF/UELF on 14.00 is proven: Fire 10's S1-S2 (remote `dynlib_get_info_ex` through
  kekcall 5) returns through a `doreti_iret` + `MKTRAP(TRAP_KEKCALL,2)` frame, which is a #GP.
  #BP delivery (int3) is proven by Fire 8. #DB is the only dead vector.
- `start_syscall_with_dbgregs` (utils.c:1160) does two things: pushes a `doreti_iret`+`MKTRAP(TRAP_UTILS,1)`
  **syscall-exit frame** (#GP-based, keep it) and installs DRs (dead; under NO_TF `write_dbgregs_checked`
  returns EFAULT so the hooks silently never fire).
- UELF's generic #GP fixer (`handle_generic_decrypt_trap`) ORs 0xffff into any GPR whose top 16 bits
  are 0xdeb7. Any new poison below must use a **different tag** (e.g. 0xdeb6), or the fixer turns it into
  a bogus canonical pointer and the next dereference #PFs.

## 1. Every DR watchpoint / TF gadget on the FPKG path

DR set armed by `handle_fpkg_syscall` (fpkg.c:1872) on nmount/unmount in FPKG scope, by
`handle_ioctl_syscall` (npdrm.c:235) on ioctl group 'N'. Hits arrive as #DB → `handle_kernel_trap_fast`.

| # | Hook (DR slot) | 14.00 addr | 14.22 addr | Code at hit | State change |
|---|---|---|---|---|---|
| H1 | `sceSblServiceMailbox` entry (DR0, exec) | 0xffffffff807acf10 | 0xffffffff807ad6a0 | `try_handle_mailbox_trap` → filters by `[rsp]` lr | see H1a-H1d |
| H1a | lr `verifyImage` (14.x plaintext) | lr 0x8048ee44 (call 0x8048ee3f in fn 0x8048eb20) | same | fpkg.c:1386-1750 | copies staged FIH/superblock into request PA buffers, writes 32-byte fake response to `rdx`, writes packed FC/FD handles to `[rbp-0x150]`, skips the mailbox: `rip=no_key_success 0x8048f19f`, `rax=0`, `rsp+=8` |
| H1b | lr `verifySuperBlock` (legacy fake-key) | 0x80490a8c (fn 0x804907f0) | same | RSA unwrap of EEKPFS (`pfs_derive_fake_keys`, needs FPU) | fakes key handles, returns to lr |
| H1c | lr `sceSblPfsClearKey` 1/2 | 0x8049040e / 0x80490473 | same | `zero_clear_key_response` | zeroes response for fake handles, returns to lr |
| H1d | lr `npdrm_cmd_5/6` (ioctl 'N') | 0x80b7edf6 / 0x80b7f02b | ≈0x80b7fdf6.. (high, shifted) | npdrm.c:91-228 (SHA-256 + AES-128-CBC, needs FPU) | writes RifOutput into DMEM rif PA, response status 0, returns to lr |
| H2 | `get_xts_index` entry (DR1, nmount) | 0x80dbc1b0 | 0x80dbec00 | `try_emulate_plaintext_key_index` | checks handle 0x..FC/FD and `[rsp]==get_xts_return (0x8057ecf9)`, writes index 0xff to `*rsi`, returns 0 |
| H3 | `get_cmac_index` entry (DR2, nmount) | 0x80dbc310 | 0x80dbed60 | same, cmac | writes 0xfe, return 0x8057ed44 |
| H4 | `cleanup_a53io_pkg_keys`+0x12b put_cmac call (DR1, unmount) | 0x80573adb | 0x80573efb | `try_emulate_plaintext_cleanup_put` | if `edi==0xfe`: skip the 5-byte call, `rax=0` (stock then sets ctx+0x3c=-1) |
| H5 | `cleanup_a53io_pkg_keys`+0x15b put_xts call (DR2, unmount) | 0x80573b0b | 0x80573f2b | same | `edi==0xff` → skip, `rax=0` |
| H6 | `sceSblPfsClearKey` not-found branch (DR3) | 0x804902e1 | same | `try_emulate_plaintext_clear_key_missing` | if pair==FC/FD: release pair bookkeeping, `rbx=0`, `rip=0x804902eb` (skips error log) |
| G1 | crypt_singleton_array xts/hmac slots (already #GP, not DR) | array 0x83ccde70, poison bytes +0x6e, +0xa6; trap RIP 0x804f10aa | array same | `handle_crypto_request` (XTS/HMAC, needs FPU) | emulates CryptAsync for fake key idx 0x133741xx |
| T1 | `read_cr0_clear_ts_*` / fast CR0 enter (TF on 13.x; ret-chain under NO_TF) | savectx 0x8045a3f3 + cr0_load 0x804bb8f4, cr0_clear_store 0x8090332d, cr0_write_ret 0x8093d95d, store_rax_rdi 0x80cf131e (high, contributed) | 0x804bbae4 / 0x809045dd / 0x8093f36d / 0x80cf38ae | `uelf_fpu_enter` | clears CR0.TS so UELF (CPL3) can xsave and run AVX/SHA-NI crypto |
| T2 | `write_cr0_checked` (TF, 0x102) | cr0_write_ret | | failure restore of TS | |
| T3 | `snapshot/install/read_dbgregs_checked` (TF gadgets dr2gpr/cpu_switch tail) | | | every DR arm/disarm above | |

Fire 9/10 conclusion stands: any of H1-H6 armed means a #DB that never comes back.

## 2. Replacements without #DB

Two primitives replace a DR execute-breakpoint:

**P1, sx lock-owner poisoning (function-entry trap).** An `sx` lock word at `lock+0x18` is `1` when
free; `sx_xlock` fast path does `cmp rax,1; lock cmpxchg [rbx+0x18],r15` (14.22 0x80e78f83). On
mismatch the hard path spins on the owner: `and r13,~0xf; mov eax,[r13+0x400]` (14.22
**0xffffffff80e7910a**, taken when `[lock+8]&0x10==0` (adaptive), spin count <10, word bit0 clear).
Setting a free lock word (cmpxchg 1→P, P = tagged non-canonical, low 4 bits 0) makes the next acquirer
#GP at that load with `rbx=lock`, `r13=P`, in the acquiring thread, with the caller's frame live.
Handler: cmpxchg `[lock+0x18]` P→1, set `r13 = curthread`, resume at the same RIP; the loop re-reads the
word and takes the lock normally. No 14.00 text address is needed (the RIP is learned from the first
fault). [INFERENCE: 14.00 sx_xlock_hard has the 14.22 shape; high region, not statically checkable.
Runtime check: the fault has exactly one GPR == P and `rbx == lock`.]

**P2, return-address hijack (function-exit trap / resume-at-callsite).** From inside P1's #GP, walk the
`rbp` chain (every function here uses `push rbp; mov rbp,rsp`) to the frame whose `[rbp+8]` equals a
known return address, and replace that slot with a tagged non-canonical MAGIC (save the original per
thread). `ret` to a non-canonical address raises #GP with RIP at the `ret` and `[rsp]==MAGIC`; restore,
`rsp+=8`, and the registers are exactly the architectural state at the return site. No CET on Zen 2;
kernel CFI covers indirect calls only. [INFERENCE: not yet console-exercised; same #GP vector as the
proven doreti_iret path.]

All PFS key functions take the same lock: **sx `0xffffffff82f81250`** (14.22; same .data on 14.00
[INFERENCE]) is acquired by verifyImage (0x8048eb20), SetKeys (0x8048f720), ClearKey (0x80490040),
verifySuperBlock (0x804907f0) and 0x8048f1e0 / 0x80490630 / 0x80490bf0 / 0x80490fb0, all in the
low region. Its `call sx_xlock` return addresses are fixed and identical on 14.00:

| Function | sx_xlock return addr | Pre-lock state already set (so emulation is consistent) |
|---|---|---|
| verifyImage | 0xffffffff8048ec8e | canary `[rbp-0x30]`, handle `[rbp-0x138]=-1`, sg `[rbp-0x140/-0x148]=0`; `r15`=output buffer (rdx arg) |
| sceSblPfsClearKey | 0xffffffff80490088 | canary, `[rbp-0xb8]=-1`; `r14d`=a1, `r15d`=a2 |
| verifySuperBlock | 0xffffffff8049090f | (legacy path) |

### Per-hook table

| Hook | Purpose | No-#DB replacement | Kernel object / address |
|---|---|---|---|
| H1a verifyImage mailbox | fake signature success, hand out FC/FD plaintext handles | P1 on lock 0x82f81250 (armed at nmount entry for FPKG scope) + P2 on sx_xlock's return slot 0x8048ec8e. At the resume, the thread holds the lock with nothing allocated; do the existing emulation there: write staged output into the `r15` kernel buffer (pre-bswap form), set `[rbp-0x150]`=packed FC/FD, `[rbp-0x120]`/`[rbp-0x118]` (the fake response words req[2]/req[3] the stock path reads), `rip=0x8048f19f`. The stock tail (0x8048ecdb) then skips handle/sg frees, unlocks, stores FC/FD into pfs+0x474/0x478, bswaps `ebx>>3` qwords, writes `*r9`. The mailbox is never sent. | lock 0xffffffff82f81250; resume 0x8048ec8e; no_key_success 0x8048f19f (low, verified layout) |
| H1b verifySuperBlock | legacy fake-key fPKG | Same P1/P2 at 0x8049090f, port the existing emulation. Only needed for pre-14 style fPKGs; also needs crypto (§3). Recommend dropping on 14.00. | lock 0x82f81250 |
| H1c ClearKey mailboxes | zero response for fake handles | Only reached when a fake handle is found in the key tree (legacy). In plaintext mode FC/FD are never inserted. Drop on 14.00, or P1/P2 at 0x80490088 and skip. | |
| H6 clear_key_missing | release pair bookkeeping, suppress -2 | P1/P2 at ClearKey's lock return 0x80490088: if `(r14d,r15d)` is the FC/FD pair, run `release_fpkg_plaintext_key_pair`, `rbx=0`, `rip=0x804902eb` (same resume point as today; `[rbp-0xb8]==-1` so the handle free is skipped, then unlock and canary). Simpler fallback: the sampled ClearKey callers (0x808141bc, 0x80816174, ...) ignore its return value, so do the bookkeeping in the unmount syscall-exit frame and let ClearKey log -2. [INFERENCE: unmount-path caller not individually checked.] | lock 0x82f81250; key RB-tree root `0xffffffff82f81278` |
| H2/H3 get_xts/cmac_index | translate FC/FD to A53 indices 0xff/0xfe | Caller (14.22 0x8057f0c6..0x8057f19b) does `r15=[ctx+0x20]` (pfs); `get_xts_index([r15+0x474], &[rbp-0x24])`; `get_cmac_index([r15+0x478], ctx+0x3c)`; on success `[ctx+0x38]=[rbp-0x24]`. Both callees start with the index allocator (14.22 0x805df6b0), which takes sx `0xffffffff83711978` first. P1 on that lock (armed during FPKG nmount), walk 3 frames to the slot whose value is `get_xts_return 0x8057ecf9` / `get_cmac_return 0x8057ed44`, P2 it. Let the native call run (alloc, A53 bind of FC fails, frees, returns error), then at the hijacked `ret`: `rax=0`, xts: `[rbp-0x24]=0xff`; cmac: `[rbx+0x3c]=0xfe`. [INFERENCE: native bind of an unknown handle only logs; the allocator lock's .data address is the same on 14.00.] | lock 0x83711978 (14.22); returns 0x8057ecf9/0x8057ed44 (14.00) |
| H4/H5 cleanup puts | avoid freeing 0xfe/0xff that were never allocated | Stock (14.22 0x80573eec): `cmp dword [ctx+0x38],-1; je 0x80573fbe` skips **both** puts, but also skips the `mtx_lock(ctx+0x188)` / `wakeup(ctx)` / `msleep(ctx+0x170)` worker handshake (0x80573f57-0x80573fb9). Options: (a) reserve bitmap bits 0xfe/0xff once at FPKG enable so a native put frees only kstuff's own reservation, re-reserve in the unmount exit frame [INFERENCE: native put also sends an A53 unbind (0x807f0b40) for 0xfe/0xff; must be harmless with the A53 patch]; (b) set `[ctx+0x38]=-1` at unmount entry and do the worker wake via the existing resume-worker kekcall [INFERENCE: handshake semantics unverified]; (c) P1 on the allocator lock again (free path) + P2 on the put's return, but the A53 unbind has already run by then. Prefer (a). | ctx = `[mount+0x878]` (14.22 0x80573dee); ctx+0x38/+0x3c |
| H1d npdrm cmd5/6 | accept debug RIFs | Not lock-mapped yet (high region). Options: P2 post-hoc fix at the cmd5/6 callers' return after the native mailbox fails, trap source still to be found; or emulate the whole 'N' ioctl at the int3 syscall hook (kstuff already parses `uap.com`). Needs RE of the npdrm ioctl ABI on 14.22 as a logic proxy. | callers near 14.22 0x80b7f4fb..0x80b80901 |
| G1 crypt singleton | CryptAsync XTS/HMAC emulation | Already #GP. Disabled under NO_TF only because of T1 (core_main.c:2101). Re-enable after §3. Not on the 14.x plaintext path (verifyImage returns before the legacy branch, fpkg.c:1752-1754), so it can stay off for 14.00 FPKG. | 0xffffffff83ccde70 +0x6e/+0xa6 |
| T3 DR snapshot/install | | Delete from all 14.00 paths. Keep the syscall-exit frame from `start_syscall_with_dbgregs`, replace the DR install with "arm P1 locks", disarm (cmpxchg P→1) in `handle_utils_trap`. | |

Rejected data-pointer sites (checked):
- `[0x82f81270]` loaded by verifyImage at 0x8048ed96: only fed to `pmap_kextract` (0x80aee3b0), which masks
  the VA and never faults.
- Key RB-tree root `0x82f81278`: read by ClearKey at 0x8049009c then `cmp r13,[r12]` (would #GP cleanly),
  but the insert/rebalance code compares and stores it by value (0x8048e820 `cmp rsi,[root]`, plus 10 stores in
  0x8048e6f0 / 0x8048fc60). Poisoning it corrupts concurrent inserts, and a NULL root cannot be tagged
  safely. Use P1 on the lock that guards it instead.
- Mailbox internals (0x809c0640, send 0x8063e6e0): only static locks; the one global pointer
  (`[0x83739a20]` at 0x8063e7bb) is read after the slot bitmap and an sx lock are taken, so emulating
  from there needs lock and slot rollback.
- Every caller of the mailbox, verifyImage, ClearKey, get_*_index is a direct `call rel32` (189 mailbox
  callers); none of them is reachable through a function-pointer slot, so jmp_int3 slot redirection does
  not apply.

## 3. CR0.TS without TF

Ret-terminated CR0 writers found:

| Address (14.22) | 14.00 | Bytes | Notes |
|---|---|---|---|
| **0xffffffff8045a5c3** resumectx CR0 entry (`kdata-0xa95a3d`) | same (low region, no rel32) | `mov rax,[rdi+0x58]; mov cr0,rax; mov rax,[rdi+0x60]; mov cr2,rax; mov rax,[rdi+0x70]; mov cr4,rax; mov rax,[rdi+0x68]; mov cr3,rax; lidt [rdi+0xea]; lldt [rdi+0xf4]; (TSS busy clear) ltr [rdi+0xfe]; DR reload iff [rdi+0x110]&2; restore r15..rbx, rsp=[rdi+0x28]; [rsp]=[rdi+0x38]; xor eax,eax; ret` | 0x15 bytes before kstuff's current `resumectx_cr3` entry (0x8045a5d8, already used by `write_cr3_from_ctx`). The savectx layout matches: savectx at 0x8045a3f3 stores cr0→+0x58, cr2→+0x60, cr3→+0x68, cr4→+0x70. |
| 0x8093f36d `mov cr0,rax; pop rbp; ret` | 14.00 `cr0_write_ret` 0x8093d95d (contributed) | | high region; 14.00 value is a plausible shift (14.20 → 14.22 deltas are consistent) but cannot be checked statically (XOM). |
| 0x8093ed58 / 0x8093eda6 `mov cr0,rcx/rsi; pop rbp; ret`, 0x80c1aadd, 0x80c20155 | unknown | | high region |

No `clts; ret` exists (the only `clts` in the low region is cpu_switch's FPU save at 0x80459dd6,
followed by xsave and `mov rax,cr0; or al,8; mov cr0,rax`, so it sets TS). 14.00 `mov_rax_cr0` (0x80459dff)
is in that same sequence and is usable only with TF.

**Recommended CR0 path (replaces 4 unverified high-region gadgets: cr0_load, cr0_clear_store,
cr0_write_ret, store_rax_rdi):** UELF reads CR0 with the existing ret-only `savectx_read_checked(0x58)`,
computes `cr0 & ~8`, and stores it in a KELF slot. The fast-enter chain does `savectx(cr3_ctx)` (refreshes
cr2/cr4/IDT/GDT/TR for this CPU, as `fpu_cr0_fast_enter_notf` already does), `memcpy cr3_ctx+0x58 ←
slot`, sets +0x68/+0x28/+0x38 like `return_to_uelf_chain`, then enters resumectx at **0x8045a5c3**, not
0x8045a5d8. That writes the cleared CR0 and switches to the UELF CR3 in one step. The terminal restore
(`fpu_cr0_exit_stack`) does the same with the deferred TS-set value. CR0 is per-CPU and the chain runs on
the trapping CPU with IF=0. [INFERENCE: the HV allows guest CR0.TS writes; cpu_switch toggles TS
itself.] Caveat: savectx reads DR0-7 if curthread's pcb has PCB_DBREGS; that is already true of today's
read-CR0 path.

**FPU-free alternative.** On the 14.x plaintext path the only x86 crypto is npdrm debug-RIF
(SHA-256 of the RIF contentId, AES-128-CBC of the 0x90-byte rifSecret). XTS/HMAC (G1) and RSA
(H1b) belong to the legacy fake-key path only. UELF is already `-mgeneral-regs-only`; the FPU need comes
from ISA-L (AVX/SHA-NI asm) and BearSSL built `-march=znver2 -O3`. Rebuild BearSSL with
`-mgeneral-regs-only` (no `-march`) and use `br_sha256` + `br_aes_ct64_cbcdec` (or `br_aes_big`) for npdrm.
Then `uelf_fpu_enter`/CR0 is not needed for 14.00 FPKG at all. For legacy XTS, BearSSL ct64 ECB + GF(2^128)
tweak doubling also works FPU-free, at roughly 100-200 MB/s vs GB/s for AES-NI [INFERENCE from BearSSL's
published speeds].

## 4. A53 transport (src/fpkg/a53_transport.c): does it block FPKG regardless?

- It is **not** a #DB problem. It uses userland ioctls on `/dev/mp4/dump`, SDK kernel R/W
  (`kernel_copyout`/`kwrite32`, a scan of `bus_data_devices` for the "mp40" device), SDBGP/MSGBUF packets to
  the A53, and the getppid kekcall (nr 7, fpkg control; resume worker), none of which touch DRs or TF.
- On 14.x it is **required**: plaintext FPKG works only because the A53 IO module is patched to serve
  indices 0xfe/0xff (fpkg.c comments; `fpkg_patch.c` plaintext/aes/sha caves). 14.00 (≥0x11600000) takes
  `install_msgbuf` (fpkg_manager.c:676); `msgbuf_firmware_supported` lists 0x14000000 explicitly.
- Its 14.00 data looks deliberate and guarded: the MSGBUF entry for 14.00 equals 13.60's
  (worker 0x88011860, ...), and the 14.00 A53 patch profile is 13.60's shifted by -4 bytes in one IO-module
  range, with stock-instruction fields checked before writing (`*_stock`, memcmp guard). The live A53
  release string is read and overrides the system firmware number when selecting the profile.
- The earlier `fpkg-14.00-verdict.md` blamed A53 for the panic. The RIK/NO_TF fires show the panics are
  #DB/TF (Fire 10 died in `install_shellcore_fpkg_hook`, before any A53 traffic). The A53 path has
  **never run on 14.00**. It is an independent, untested risk whose failure mode is "reboot required", not
  a proven blocker. [INFERENCE: whether the guarded writes are correct is only provable on the console.]

## 5. Blockers

1. P1 depends on 14.00 `sx_xlock_hard` keeping the 14.22 owner-spin shape and on both locks being
   adaptive (`[lock+8]&0x10==0`). Read both flag words over kernel R/W before arming. The RIP is learned
   at runtime.
2. P2 (ret to a non-canonical address → #GP) is architectural but has not run on the console yet.
3. A new poison tag and a dedicated handler branch are needed before the generic 0xdeb7 fixer, plus a
   per-thread table of hijacked return slots.
4. Contention: other threads (other game mounts) also trap on the poisoned locks. The handler must be
   transparent for them (unpoison + resume) and re-arm for our thread. Re-arming after a non-target
   acquisition by our own thread needs P2 on that function's return (lock released by then).
5. H4/H5 option (a) needs the type-1/type-2 index bitmap addresses (14.22 near 0x837119c0) and the A53 patch's
   behaviour for unbind(0xfe/0xff). Option (b) needs the worker handshake understood.
6. npdrm (H1d) has no trap site identified yet.
7. The A53/MSGBUF install has never run on 14.00 (§4).
8. Other DR users still kill the console if hooked (mprotect/mdbg_call syscall fixes, FSELF). Keep them
   unhooked on 14.00 builds.

## 6. Ranked plan

1. **Stop all #DB sources on 14.00 builds:** no `start_syscall_with_dbgregs` DR install anywhere. Keep its
   syscall-exit frame as the per-syscall cleanup hook. (Unblocks hooking nmount/unmount at all.)
2. **CR0 via resumectx 0x8045a5c3** (or drop the FPU: BearSSL `-mgeneral-regs-only` for npdrm). Then
   re-enable the crypt #GP poison if legacy fPKGs matter.
3. **Console-test the A53 MSGBUF install alone** (FPKG hooks off): it is required anyway and independent
   of #DB.
4. **P1 probe:** arm lock-owner poison on sx 0x82f81250 from a kekcall, trigger any PFS key operation,
   and log fault RIP, register map, and lock flags. Confirms the trap shape on 14.00 with no emulation.
5. **verifyImage (H1a) via P1+P2 at 0x8048ec8e → no_key_success 0x8048f19f.** This is the core of 14.x
   FPKG, and all of it is low-region code with verified layout.
6. **get_*_index (H2/H3)** via allocator-lock P1 + P2 at returns 0x8057ecf9/0x8057ed44.
7. **ClearKey (H6)** via P1+P2 at 0x80490088, or just bookkeeping in the unmount exit frame.
8. **Cleanup puts (H4/H5)** via index-bitmap reservation.
9. **npdrm (H1d)**: find a trap site or emulate at the ioctl level.
10. Legacy verifySuperBlock/ClearKey-mailbox/XTS (H1b, H1c, G1): only if pre-14 fPKGs are wanted.
