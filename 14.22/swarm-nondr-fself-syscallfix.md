# Non-#DB replacements for the fself and mprotect/aslr DR watchpoints (14.00)

Notation: `K = 0xffffffff80ef0000` is the 14.22 kdata base. 14.22 absolute addresses were read from `kernel.elf`. 14.00 addresses use the existing `14_00.h` values, which look like fixed per-cluster shifts of the 14.22 ones (see §6). Tags: **[V]** verified in 14.22 disassembly or the 14.00 dump; **[I]** inference, needs on-console confirmation.

## 1. Which DR watchpoints exist today

| # | DR | Armed by (`main.c handle_syscall`, `utils.c start_syscall_with_dbgregs`) | Kernel point caught |
|---|---|---|---|
| W1 | DR0 = `sceSblServiceMailbox` entry | `dbgregs_for_fself` (DR7 0x415): execve, dynlib_load_prx, get_self_auth_info, get_sdk_compiled_version, get_fpkg_sdk_compiled_version. Also the nested sets `dbgregs_for_{loadSelfSegment,decryptSelfBlock,decryptMultipleSelfBlocks}` (DR7 0x405). | 14.22 `0x807ad6a0` (`-0x742960`); 14.00 `-0x7430f0` |
| W2 | DR1 = `sceSblAuthMgrSmIsLoadable2` entry | `dbgregs_for_fself` only | 14.22 `0x80540360`; 14.00 `-0x9b0000` |
| W3 | DR2 = `aslr_fix_start` | `dbgregs_for_fself`, and DR1 of `dbgregs_for_syscall_fix` | 14.22 `0x8059869a`; 14.00 `-0x957deb` |
| W4 | DR0 = `mprotect_fix_start` | `dbgregs_for_syscall_fix` (mprotect, mdbg_call) | 14.22 `0x804d45dd`; 14.00 `-0xa1bd13` |
| W5 | DR1 = `loadSelfSegment_epilogue` / `decryptSelfBlock_epilogue` / `decryptMultipleSelfBlocks_epilogue` | nested sets | 14.22 `0x80540a64` / `0x80540bfc` / `0x8054132d` **[V]** (`add rsp,N; pop rbx..r15; pop rbp; ret`) |

The existing non-DR hook is the `get_info` #GP poison. SmIsLoadable2 emulation writes `0xdeb7` into ctx+62, which is the top 16 bits of the header pointer at ctx+56. Later `get_info` at `0x80bd2930` faults on `movzx r10d,[rax+0x18]` at `0x80bd294c` **[V]**. That address equals `loadSelfSegment_watchpoint`, `rax=[rdi+0x38]`, and the handler ORs `0xffff<<48` into RAX. This part already works without DR. It is also where the nested DR0/DR1 sets get armed, so those are the DR dependency to remove.

## 2. Verified kernel facts (14.22)

**Mailbox.** `sceSblServiceMailbox(rdi=[K+0xDEC490], rsi=req, rdx=resp)`. The global at `K+0xDEC490` is the integer 3 in the 14.00 dump **[V]**, so it is not a pointer and cannot be poisoned. The function packs `{0x80008000000006, 0, rdi}` on its stack and calls `0x809c0610(msg, rsi, rdx, ecx=0)`.

- `0x809c0610` dispatches on ecx to `0x809c0640`. That function takes the `0x83c6e890` mutex, uses a static slot table at `0x83c6e610`, and calls `0x8063e6e0`.
- `0x8063e6e0` returns -37 if `[0x83739ff8]==0`; the 14.00 dump has 1 there **[V]**. Otherwise it allocates a slot from the bitmask at `0x81d01700` and takes the sx lock at `0x8373a028`. It then memcpys the message into `[0x8373a020] + ((slot|0x10)<<11)`, which is the command ring base (kdata+0x284A020). It then waits for the SAMU response.
- Result: no data pointer inside the mailbox path can be poisoned without leaving the ring bitmask or locks inconsistent.
- All callers (`0x80540677`, `0x805409f2`, `0x80540f6d`, `0x8054046b`) call it directly with `call rel32`. A search for function-pointer references to LS (`0x805407c0`), decrypt (`0x80540b10`), DM (`0x80541220`), SmIsLoadable2 (`0x80540360`), the wrapper (`0x80bd1f30`) and the mailbox found none in the kernel image. A broader search over 0x80bd0000–0x80bdffff in .data only hit an unrelated sysctl-style table.

**SBL authmgr globals.** The 14.00 dump matches the 14.22 layout:

| Address | Meaning | 14.00 dump value |
|---|---|---|
| `K+0x20A4620` | kva_A, the SAMU staging buffer; SmIsLoadable2 does `memcpy(kva_A, in, 0x88)` | `0xffffff8007ab8000` |
| `K+0x20A4628` | kva_B | `0xffffff80999d4000` |
| `K+0x20A4630` | pa_A; verifyHeader computes `(idx<<12)+pa_A` | `0x6bcb0000` |
| `K+0x20A4638` | pa_B | `0x6bcb8000` |
| `K+0x20A4648`, `K+0x20A4668` | sx locks (name pointers `0xffffffffe0a79d93`, `0xffffffffe0a707f0`) | — |

All SM* functions take the `0x82f94648` lock, call the mailbox, then unlock.

**Call graph around the fself functions (14.22):**
- `get_info(0x80bd2930)` is called from `0x80540814` (inside LS at `0x805407c0`), `0x80540b7d` (inside decrypt at `0x80540b10`) and `0x80541282` (inside DM at `0x80541220`).
- LS is called from `0x80bd2264` and `0x80bd27c7`. Decrypt is called from `0x805569ba` and `0x80bd233c`. DM is called from `0x80bd28e4`.
- SmIsLoadable2 has one caller, `0x80bd1f4a`, inside the wrapper at `0x80bd1f30`. The wrapper passes `rdi=ctx` through unchanged and does not keep ctx.
- In SmIsLoadable2, `r14=rdi` (ctx) is overwritten with `[0x82f94620]` at `0x805403fe`. So after that point the ctx pointer is gone from registers.

**Mailbox return addresses** `(call-site, lr)` match the `14_22.h` entries:
- verifyHeader `(0x80540677, 0x8054067c)`
- LS `(0x805409f2, 0x805409f7)`
- decrypt `(0x80540f6d, 0x80540f72)`
- SmIsLoadable2's inner call `(0x8054046b, 0x80540470)`, which has no DEF

**Mprotect (W4).**
- `sys_mprotect` is at `0x80ce0850`. Its sysent entry (nr 74) is at `0x810ab730` with `narg=3`, and `sy_call=0x8046dc78` is a CFI thunk `jmp 0x80ce0850`.
- It reads `uap = {addr+0, len+8, prot+0x10}`, uses 16 KiB pages (mask `0x3fff`), and `map=[[td+8]+0x200]` (td_proc, then p_vmspace; the map is the first member of vmspace). It calls `vm_map_protect(map, start, end, newprot, set_max=0)` at `0x804d4170`.
- Per-entry loop **[V]**:
  - entry fields: next `+0x08`, start `+0x20`, eflags `+0x60`, **max_prot u16 `+0x66`** (`+0x128` and `+0x14c` are only read in the allowed-set computation), aux flags `+0x140`
  - allowed set: `esi = max_prot` (default `r9d` if 0); if `[+0x140]&2` then `esi&0x30`; if `[+0x140]&1` then `r11d`
  - check: `test newprot, ~allowed; jnz fail`
- The DR site `0x804d45dd` is that `jnz` (6 bytes), and `mprotect_fix_end = start+6` matches **[V]**.

**ASLR (W3).**
- `0x8059869a` is the `jz` target of the ASLR branch in the ET_SCE_EXEC path (`cmp word [e_hdr+0x10],0xfe10`).
- The non-ASLR path `0x8059868c` does `mov rax,[rbp-0x58]; mov [rax+0x30],0x400000`; `aslr_fix_end = start-0xE` matches **[V]**.
- The ASLR path calls `0x808ef020(proc)` (sets `proc+0xca0=1`, ORs 2 depending on `[proc+0x40]`'s check) and `0x80599200(imgp)`. The latter calls `0x804d2d30(0x400000, 0x80000000, size, align)` and stores the result in `[[imgp+0x150]+0x30]`.
- Branch inputs **[V]**: `0x80d0f0a0(0x78028b00, &v48)` and `0x80d0f0a0(0x78028600, &v50)`. These look like registry-style getters [I]. The other inputs are `0x80cf4720(0)` and `0x80cf4720(0xd)` (bitmap lookup, below) and `0x807ae1c0()`.
- `0x80cf4720(bit)` is: if `0x80cf4570()` then `!(bitmap[bit>>3]>>(bit&7)&1)`, with bitmap = `0x83f017f0` (`K+0x2F117F0`; 14.00 dump: all zero **[V]**).
- `0x807ae1c0` first tests `byte [0x81c94064]&4` (`K+0xDA4064`; 14.00 dump: `0x17`, bit set **[V]**).
- Reconstructed condition **[I]**: no-ASLR iff (`0x807ae1c0() != 0` and `cf4720(0xd) != 0`) or (`0x807ae1c0() == 0` and `v50 != 0`), gated on `cf4720(0) && v48`.

## 3. Techniques

- **S, syscall-level.** The syscall is already int3-hooked through sysent, so UELF has `td` and `uap` before the kernel runs. It can do pre/post work with kernel memory reads and writes.
- **P, poison-and-skip.** Plant a non-canonical high-16 (`0xdeb7`) in a stack slot, register or struct field that kernel code dereferences immediately before the point to hook. The #GP arrives at a known RIP with full state. The handler fixes the register or slot, then either resumes (observe only) or sets RIP/RAX to skip an instruction range. This generalises `crypt_singleton_array` and the existing `get_info` poison, and #GP at CPL0 is proven to be delivered.
- **T, pointer-table swap.** Not available for any of the SBL, authmgr or mailbox functions (§2, all direct calls). Only sysent applies, and that is already used.
- **D, data knob.** Flip kernel data the kernel itself consults, so no hook runs at all.
- **X, guest PTE NX.** Mark the page containing the target NX and take #PF at CPL0. Not recommended (§5).

## 4. Per-watchpoint replacements

| WP | UELF action today | Replacement | Exact data object | Risk |
|---|---|---|---|---|
| **W4 mprotect_fix** | Skip the max_prot `jnz` once. | **S+D.** In `handle_syscall` for `IS(mprotect)`: walk `[[td+8]+0x200]` entries overlapping `[addr, addr+len)` (page = 0x4000). For each entry set `max_prot(+0x66) |= newprot` (use the same prot mapping as the kernel: `(p&0x3f7)|((p>>1)&0x141)`), then run the real syscall. Same for mdbg_call after confirming its args. | proc+0x200 (p_vmspace), vmspace+0 (map header), entry+0x08/+0x20/+0x66 | Entries with `[+0x140]&2` (allowed = `max&0x30`) or `&1` (allowed = `r11d`) cannot be fixed by widening max_prot; the DR skip handled those too. Races with other threads in the same process (low, same as DR). mprotect is hot, so cost is int3 round-trip plus an entry walk; only write when the request exceeds current max_prot. Layout assumed equal on 14.00 [I]. |
| **W3 aslr_fix** | Set `rip=aslr_fix_end`, plus `fix_app_wire_flag`. | **D first**: write the two knobs that make the kernel choose no-ASLR itself (§2). Candidates: registry-style keys `0x78028600` and `0x78028b00` set to non-zero (probably writable from userland via `regmgr_call` with a jailbroken ucred [I]), or the bitmap/flag bytes at `K+0x2F117F0` and `K+0xDA4064`. Verify by reading the same values first. **P fallback**: `[rbp-0x50]` is the output slot of the `0x78028600` getter and is read by `mov r15d,[rbp-0x50]`. Clearing the poison on that slot is not enough; the same trigger point applies as in W1 (§4.1). Wire flag: do it at execve entry. | `K+0x2F117F0`, `K+0xDA4064`, regmgr keys | Whole-system side effects of changing those knobs are unknown [I]. Only matters if fself `.self` launch is kept; homebrew loaded via elfldr never reaches this path. |
| **W3 wire flag** (`fix_app_wire_flag`) | Set `appinfo+0x140 |= 0x100` for `/app0/eboot.bin` or `/app0/eboot2.bin` (proc+0x578 for fw ≥ 0x1200). | **S**: at execve entry, resolve the user path from `uap` (needs a user-VA read in UELF) and write the flag on `td_proc`'s appinfo. Alternative: bake the bit into `s_auth_info_for_exec` if it originates from authinfo [I, untested]. | appinfo as in `syscall_fixes.c:30-34` | User-memory read from UELF is not currently used; otherwise the flag would have to be set for every execve of an app process. |
| **W2 SmIsLoadable2** | Emulate: write authinfo to `r8`, poison ctx+62, return 0. | **P** on `[K+0x20A4620]` (kva_A): poison it with `0xdeb7`. The `memcpy(kva_A, r15, 0x88)` at `0x80540440` faults in `rep movsb`, with return address `0x80540445` on the stack. Because it is a shared buffer, other authmgr functions that write kva_A also fault. For those, fix RDI (`|= 0xffff<<48`) and resume. For the SmIsLoadable2 call, emulate as today and unwind with the epilogue (SmIsLoadable2 saved r15,r14,r13,r12,rbx at `[rbp-8..-0x28]`, then `rbp`, ret at `[rbp+8]`). ctx is lost by then (`r14` overwritten), so take it from `s_context_cache.ctx` (filled by verifyHeader) and validate with the snapshot compare; heuristic fallback is a ctx-shaped qword in the saved wrapper frames. | `K+0x20A4620` (14.00 dump value `0xffffff8007ab8000`) | Not verified who else writes kva_A (rizin `/ad` does not match rip-relative operands; use a capstone scan). A permanently poisoned pointer costs one extra trap per authmgr message. If verifyHeader did not run before on that ctx, there is no ctx. |
| **W1 mailbox: LS** | Skip the call, `rax=0`. | **P with the existing `get_info` hook.** At the #GP in `get_info` (caller identified by return address `0x80540819`), compute the caller `rbp` from the chain and poison the stack slot `[rbp-0xe8]`. It is dereferenced at `0x805409bf` (`mov eax,[rax+0x1c]`), three instructions before the `sx_xlock(0x82f94648)` and the mailbox call. At that second #GP, fix RAX, then set `rbx=0` and `rip` to the `test ebx,ebx` at `0x80540a00`, skipping the lock, mailbox and unlock. | `[LS_rbp-0xe8]` | Skipped stores at `0x805409c2..0x805409d9` only fill the request fields; the success path reads the response status at `[rbp-0xac]`, which is untouched. The exact post-mailbox resume address (`0x80540a00`) is from `pd` of `0x805409f7`; confirm the unlock call end before using it. |
| **W1 mailbox: decrypt** | memmove src to dst from `request[1],[2],[6]`, return 0. | **P**: r14 and rbx hold pointer arguments that are only used in `memcpy(rbp-0x50,r14,8)` at `0x80540f2c` and `memcpy(rbp-0x70,rbx,0x20)` at `0x80540f42`. Poison the registers at the `get_info` fault. The #GP lands in memcpy with lr `0x80540f31` or `0x80540f47`. At the second one, emulate the memcpy, set `rbx=0x82f94648`-equivalent as the code would, and resume after the unlock. The request (`[rbp-0xb0]`) is then complete, so the existing `request[1..6]` emulation applies. | `r14`, `rbx` in decrypt | Not verified that r14/rbx are unused in `0x80540b8b..0x80540f2c` (not disassembled). The post-unlock resume address was not captured. |
| **W1 mailbox: DM** | memmove list of blocks. | Same recipe as LS/decrypt. Stack slot or register candidates not yet extracted (function at `0x80541220`, get_info at `0x80541282`, return `0x80541287` matches DEF). | — | Not analysed; needs one more disassembly pass. |
| **W1 mailbox: verifyHeader** | Swap the header for `mini_syscore_header`, push a TRAP_FSELF restore frame, let the real mailbox run. | **Unresolved.** verifyHeader (`0x80540677`) is the first fself step; the earlier `get_info` poison does not exist yet and ctx has just been created. Candidates: (a) if the caller copies the header into the SAMU pool via kva_A, poison kva_A and redirect `rsi` at that memcpy to the mini header, then restore after; (b) hook `exec_self_imgact` through `execsw` (not located); (c) X (PTE NX on the mailbox page). Not recommended to attempt until (a) is checked. | — | This is the hardest remaining watchpoint. |
| **W5 epilogues** | Restore DRs on function exit. | Disappears with the DR design. | — | — |

### 4.1 Why the function-level early return is not the same as the mailbox emulation

At the `get_info` fault one could return from the whole LS, decrypt or DM function via the rbp chain (`rsp=rbp+16, rip=[rbp+8], rbx,r12..r15` from `[rbp-0x28..-8]`, `rax=0`). Do not do that for LS: after the mailbox the success path at `0x80540a76` reads the response status and continues, so skipping it is not equivalent. The poison-and-skip recipe above lands at the same post-mailbox state the current DR emulation produces.

## 5. Not recommended

- **PTE-NX page trap (X):** every call into the page faults, other CPUs keep stale TLB entries, and the guest/HV behaviour for kernel-text #PF is untested.
- **Hardware-level poison inside the mailbox path** (ring pointer `K+0x284A020`): the fault would hit with the sx lock `0x8373a028`, a ring slot and the mailbox mutex all held; unwinding them by hand is fragile.
- **Zeroing `K+0x2849FF8`** to make every mailbox call return -37: global, racy with real fpkg/pfs/crypt users.

## 6. Locating the 14.00 equivalents

14.00 `.text` is not available; only the `.data` dump is. The existing `14_00.h` values look like per-cluster shifts of the 14.22 ones **[I]**:

| Cluster | 14.00 = 14.22 − |
|---|---|
| SBL authmgr (SmIsLoadable2, LS, decrypt, DM, epilogues, return addresses) | `0x360` |
| mailbox | `0x790` |
| mprotect site | `0x2f0` |
| aslr site | `0x485` |
| `get_info` / watchpoint | `0x16f0` |

Do not trust them without an oracle. Every poison-and-skip hit reports its RIP, so the first #GP at the expected address confirms the shift; log the fault RIP and the stack words on the first few hits. Anchors in the dump (sysent `sy_call`, which points to CFI thunks, sysctl handler tables, `.data` pointers into each cluster) give independent cluster shifts. Data globals used above (`K+0x20A4620..0x20A4668`, `K+0xDEC490`, `K+0x2849FF8`, `K+0x2DDDE70`) already match the 14.22 offsets in the 14.00 dump **[V]**.

## 7. Existing offset discrepancy

`decryptSelfBlock_watchpoint_lr` is `-0x9af475` (14.22, `0x80540b8b`) and `-0x9af7d5` (14.00). The real return address of the `get_info` call in decrypt is `0x80540b82` (call at `0x80540b7d`), so the table is off by 9 **[V]**. `0x80540b8b` is the `jz` target after `test eax,eax`. LS (`0x80540819`) and DM (`0x80541287`) match exactly. As written, `try_handle_fself_trap` would not recognise the decrypt caller. Correct values would be `-0x9af47e` (14.22) and, by the same shift, `-0x9af7de` (14.00) [I]. Unexplained: kstuff compares `frame[3] = [rsp+24]`, but by my count the return address is at `[rsp+40]`; either `regs[RSP]` is offset by 16 or the handler works differently. Log `frame[3]` on the first hit to settle it.

## 8. Ranked implementation plan

1. **Remove every DR user from the live path** (`start_syscall_with_dbgregs` callers, nested `set_dbgregs_for_watchpoint`, W5). Keep the getppid kekcall. This should give the stable base that Fire 10 (`kstuff_1400_safe.elf`) is testing.
2. **W4 mprotect, S+D.** Lowest risk and highest value, no kernel-internal pointer needed beyond `proc+0x200` and the entry offsets above. Add a log of every widened entry.
3. **Decide whether fself `.self` launch is needed at all.** If homebrew goes through elfldr, drop W1/W2/W3/W5 entirely.
4. **Wire flag + ASLR:** try the D knobs first (read them via the same getters, change one at a time, observe `eboot` load base); then move the wire flag to execve entry.
5. **LS poison-and-skip** (smallest analysed case), then **decrypt** after one more disassembly of `0x80540b8b..0x80540f72` and the post-unlock code.
6. **SmIsLoadable2 via kva_A poison**, after checking all writers of `K+0x20A4620`.
7. **DM**, then **verifyHeader** last; both need new analysis.
8. Fix the decrypt return-address DEF (§7) in 14.22 and 14.00.

## 9. Unverified or open

- `/ad` searches for rip-relative globals did not match, so users of kva_A/kva_B and `0x8373a020` are not enumerated.
- Disassembly of the code between `get_info` and the mailbox call was only taken for LS (partly) and decrypt (last ~25 instructions); DM and verifyHeader's callers were not analysed.
- The mdbg_call path through `aslr_fix_start` (it is armed in `dbgregs_for_syscall_fix`) was not traced.
- `0x80d0f0a0`, `0x80cf4570`, `0x80811d80` are not decoded; the ASLR condition is a reconstruction.
- Why get_self_auth_info, get_sdk_compiled_version and dynlib_load_prx arm DRs is not traced; I assume they reach the same SmIsLoadable2 path.
