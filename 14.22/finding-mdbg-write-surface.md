# mdbg syscall 601 `dbg_thread_command_dispatch` — complete write-surface map (14.22)

Date: 2026-12-12. Kernel: KIMUNAKI_PS5_kernel_1422.elf (14.22 static image; 14.00 logic assumed equal, addresses NOT portable).
Function: `dbg_thread_command_dispatch` @ 0xffffffff80ecdbf0 (decomp: `14.22/mdbg_dispatch_decomp.c`).

## Bottom line

**No BUG.** I checked every case in the switch, which runs 0x00–0x27, not just 0x00–0x21. None of them lets an unprivileged caller put an attacker value into a field that a reachable consumer later uses as a kernel pointer, a length for a kernel buffer, an index into a kernel buffer, or a privilege bit. Every attacker-controlled value ends up in one of five sinks:

1. It is echoed back to user space as data.
2. It is used as a **user** VA through `proc_rwmem`. `proc_mem_copy_user_range` @0x809b88e0 rejects `addr + len > 0x800000000000`.
3. It is compared or bounds-checked as a stop-reason code.
4. It becomes a length that always matches the size of its own kernel allocation.
5. It goes into a correctly wrapped log ring.

The pointer slots that the kernel does dereference, `td+0x578` and `td+0x580`, are protected by an invariant that every writer keeps (see §3).

The best lead is still a dead end for writes: a flag-then-pointer TOCTOU in the thread-info consumer (§4.1). It gives a racy kernel **read**, the window is about 3 instructions under a spinlock, and it needs the target thread to finish two syscalls inside that window. It is not a cap-62 path.

Two corrections to the shared premises came out of this work (§5): cmd 0 is not a pointer leak, and the debug-register lead is dead on this image.

## 1. Object map (resolved from the decompile and from rizin scans of the full .text)

| Field | Meaning | Writers inside 601 |
|---|---|---|
| `a1` | curthread. Every command acts on the **caller's own** td and proc. | — |
| `td+0x528` (qword) | mdbg thread flags. 0x100 = debug-handler thread, 0x200 = syscall allow-list (only 432/601/634; checked @0x805f8665), 0x400 = "context buffer owned", 0x800 = ?, 0x1000000 = "user stop-info", 0x2000000 = "aux buffer owned". The high dword is the stop reason. | 8, 0x0D, 0x11, 0x12, 0x13, 0x14, 0x1C, 0x1E, 0x27 |
| `td+0x578/0x580/0x588/0x590` | Stop-info slots. Meaning depends on the flags: with 0x400 set, 0x578 = kmalloc(0x480) context and 0x580 = kmalloc(0x40) aux. With 0x400 clear, the kernel writes signal-code/aux values (`orbis_mdbg_map_signal_to_stop_reason` @0x80ecb67e/6cf/6de) and `trap` writes the LBR from/to MSRs 0x1db/0x1dc into 0x588/0x590 (@0x805f721c/7238). | 0x11, 0x12, 0x1C, 0x1E, 0x27 |
| `proc+0x36C` | Last stop reason (p_xsig-like). | 0x11, 0x1E (directly); 3/0x1B/0x1C/0x27 through `orbis_mdbg_set_stop_state` |
| `proc+0x560` | mdbg proc **flags** qword (see §5.1). | 0x10 (bit 0x10000000), the suspend paths (bits 0x4000, 0x2, 0x800000, `0xFFFFFFFF80000000`) |
| `proc+0x562` bit 0x10 | Coredump-mode-upgraded flag. Its only writer is @0x80ed03ff. | 0x10 (v8==1) |
| `proc+0x568` | pevt: `malloc(0x1F0)` in `mdbg_pevt_init_mtx_and_event` @0x80ec8600. | many |
| `pevt+0xF0` | dbginfo record, `malloc(0xD8)`. | 1 |

## 2. Full command table

The default result is 78 (ENOSYS). Cases 0x02, 0x05, 0x06, 0x16 and 0x22 are not implemented.

| cmd | Gate (from the sandbox) | What it writes (field ← source) | Consumer(s) of the written field | Verdict |
|---|---|---|---|---|
| 0x00 | none | nothing. Copies out the 8-byte qword at `proc+0x560` (@0x80ece4a8). | — | read-only. A **flags** word, not a pointer (§5.1). |
| 0x01 | none | `pevt+0xF0` = malloc(0xD8). The record gets user qwords and a flag at +0xD4/+0xD5, selected by name: AppName +0..0x18, SdbInfo +0x20/28, LogArea +0x30..48, UserObjArray +0x50/58, Gnm +0x60/68, Gn2 +0x70..88, Gn3 +0x90..A8, Gn4/"LogArea" getter +0xB0..C8, KPNoverride dword +0xD0. | `mdbg_get_proc_area_info` @0x80ecd200 and `get_ptrace_state` echo the values back. The GPU fault/dump paths (`mdbg_gnm_debug_info_refresh_tables` @0x80ce96b0, `gc_fault_report_dump_packet` @0x80532200, `gbase_dump_wave_info` @0x806088b0, `gbase_push_gc_info_to_user`, `stream_writer_flush`) use them only as the **user destination** of `proc_mem_copy_user_range`. That function builds a UIO_SYSSPACE/UIO_WRITE uio through `proc_rwmem_safe_window_io`, and the range check is `addr >= 0 && addr+len <= 0x800000000000`. The user size only bounds the user side. The kernel copy lengths come from kernel buffers (for example 49152 in the wave dump). | SAFE |
| 0x03 | none | stop reason ← user dword (a2[1] low). Goes through `mdbg_process_suspend_ph` → `dbg_process_set_state` (pevt+0x108 = reason, data only) and `orbis_mdbg_set_stop_state` (`proc+0x36C` and the td high dword). | The reason is only compared or bounds-checked: `>0x7E`, `(r-1)>>5 ∈ [-1,3]` used only for **reads** of the sigset at td+0x3B0; `bittest(0x80201,r)` when r≤0x13; the hook `proc_exception_signal_dispatch_save_ctx` @0x809b85a0 → `mdbg_map_exception_to_stop_reason` (comparisons only). Side effect: **SIGSTOPs the caller's process** (`proc_sig_send_thread_signal(p,0x11)`). | SAFE |
| 0x04 | `proc+0x464`&1, and only if dipsw is NOT enabled / mode NOT set | same as 3 | same | SAFE |
| 0x07 | none | user string (copyinstr, 0x1000) → `mdbg_privlog_ring_write` @0x809bfcc0, a 0x20000 ring | The ring math is correct: `len<=0x20000` and the wrap split is right. The position can reach exactly 0x20000; the next write then copies 0 bytes there and wraps. | SAFE |
| 0x08 | none | `td+0x528 |= 0x100` (the debug-handler flag); `pevt+0x94` = tid; pevt state +0x34; then blocks. Copies out pevt+0x60..0x80 (40 bytes, bzeroed). | The 0x100 flag skips the cap-62 check in 0xA, the 0x100 gate in 0x15, the "target must be stopped" check in `sys_thr_get_ucontext` @0x80642002 (own-pid threads only, `tdfind(tid, own pid)`), and the sigmask test in `orbis_mdbg_map_signal_to_stop_reason`. None of these is a kernel write. Nothing clears 0x100: the reset masks 0xFE8CCFFD/0xFE8CCDFD keep it. | known bypass; no write primitive |
| 0x09 | none | `pevt+0x60` = user dword, +0x64 |= 1, +0x88 = 1 | Delivered to the cmd-8 waiter as data. Then waits for all 0x100 threads (DoS only). | SAFE |
| 0x0A | cap-62 **or** `td 0x100` (cmd 8) | event records. See the 0xA row-group below. | see below | SAFE (spray primitive) |
| 0x0B | none | allocates pevt | — | — |
| 0x0C | none | none (waits on the pevt cv) | — | — |
| 0x0D | none | clears `td 0x200` (if 0x100 and `proc+0x36C==0`); `pevt+0x64 &= ~1`; `pevt+0x34 = 3` if arg≠0 | state machine | SAFE |
| 0x0E | console type (see §5.2) | none. Copies out 0 on retail. | — | dead |
| 0x0F | console type | HW breakpoint set → `dbg_set_hw_breakpoint` | — | **dead** (EPERM). The DR lead is closed. |
| 0x10 | none (v7==0, v8∈{1,2}) | v8==2: `proc+0x560 |= 0x10000000`. v8==1: `dbg_coredump_mode_upgrade` sets `proc+0x562 |= 0x10`. | Bit 28 is reported by `dbg_copyout_thread_vtotal_info`. Bit 20 (0x562&0x10) has no byte/test reader in .text; it is presumably read by the privileged coredump service. | inert / UNRESOLVED-low |
| 0x11 | none (a2[1]==0) | copyin 0x18 {reason, uctx_ptr, …}. If uctx_ptr≠0: K = kmalloc(0x480) ← user 0x480; `proc+0x36C` = reason; `td+0x528 = (flags & 0xFEFFFBFF) + reason<<32 + 0x400`; `td+0x578`=K; `td+0x580/588/590`=0 (asm @0x80ecf316–0x80ecf351). Then suspends the process with that reason. | K contents (attacker data in a kernel buffer) are read by: phase2 handler @0x80ecb910 (rip/rsp/rbp taken from K+0xA0/+0x48/+0xB8, then used only as addresses for `debug_rwmem_window_io`, i.e. own user memory); the thread-info query @0x809b95d0 (K+0xE0..0xF8 echoed); the privileged mdbg service case 0x1C @0x809b3860 (ctx type 0x48..06/36 or secure-video only). `cmd 0x12` copies K out and frees it. The old K is **leaked** if 0x11 runs twice. | SAFE (data only) |
| 0x12 | none (a2[1]==0) | if `td 0x400`: clear 0x400 (under proc lock), then copyout(K,user,0x480), free(K), `td+0x578=0`; if `td+0x580`≠0: free it, set it to 0, clear 0x2000000 | — | SAFE (K is always a kmalloc'd 0x480, §3) |
| 0x13 | none | `td |= 0x200` if 0x100 | syscall allow-list in the syscall path @0x805f8665. Restricts the caller only. | SAFE |
| 0x14 | none | `td+0x529 |= 8` (0x800) | **No reader found.** Not a byte test on 0x529&8 anywhere in .text, and not a `test reg,0x800` after any of the 56 qword loads of `+0x528`. Only the a53mm thread-info query copies the whole flags word out. | inert |
| 0x15 | `td 0x100` | none. `tdfind(pevt+0x8C)`, then `fuword(*(td+0x3F8)+0x40 + 0x10)` in the caller's own vmspace, then copies out 0x70 bytes. | — | read (user memory) |
| 0x17 | gate byte @0x81c94064 bit 2 (0 in image) | crash-test triggers | — | dead (78) |
| 0x18 | cap-62 | — | — | gated |
| 0x19 | ctx type ==0x4800000000000010 | stop the debug-handler pid | — | gated |
| 0x1A | none | none (copies out pevt+0xE8) | — | read |
| 0x1B | none (dipsw only chooses a constant reason) | suspend with a fixed reason | — | SAFE |
| 0x1C | none | copyin **0x20**, but only 2 qwords are stored: if `td 0x400` is clear → `td |= 0x1000000`, `td+0x578`=u0, `td+0x580`=u1 (asm @0x80ece3df–0x80ece413). Then suspends the process with the user reason (a2[1]). | Every **dereference or free** of `td+0x578/0x580` is gated on `td 0x400`: phase2 handler @0x80ecba88; `orbis_mdbg_get_pending_event_data` @0x80ecc094; `dbg_kevent_post_extended` free loop @0x80ed0d29–0x80ed0d77; cmd 0x12; the thread-info query @0x809b9904. When 0x1000000 is set, the thread-info query **echoes** u0/u1 (it jumps past the kernel-address scrub @0x809b9916). | SAFE (§3) |
| 0x1D | none | `pevt+0xEC` = user dword | `mdbg_copyout_process_status` echoes it (+36) | SAFE |
| 0x1E | none (len==24, sub==8) | like 0x11, but also allocates kmalloc(0x40) ← user, stores it at `td+0x580`, and sets 0x400 and 0x2000000 | same as 0x11 | SAFE |
| 0x1F | cap-62 (inside `copyin_fpd_flip_buffer` @0x80b6fb90) | — | — | gated |
| 0x20 | ctx type ==0x4800000000000007 | global `dword_8404D954` | — | gated |
| 0x21 | none | none (`debug_rwmem` user-only oracle, already settled) | — | read |
| 0x23 | none (q0==1) | sub 1: `pevt+0x170` = own tid (once). Sub 2: `pevt+0x180/+0x178` = user qwords. Sub 3/4: `pevt+0x188/+0x190` = kmalloc(done) copy of a copyinstr string, with `pevt+0x168/+0x16C` = done (≤0x1000). | Only reader: `gpu_dsp_mode_ioctl_copyin_handler` @0x809bb7f0. It echoes the raw qwords and copies the strings into a 0x1000 buffer only if `len<=0xFFF`. | SAFE |
| 0x24/0x25 | console type | HW breakpoint set or clear | — | **dead** (EPERM) |
| 0x26 | console type | — | — | dead |
| 0x27 | magic `(arg&~4)==0xA0020102`, otherwise a fixed reason | same as 0x1C, but stores 4 qwords: `td+0x578..0x590` (asm @0x80eceac9–0x80eceb15) | Same gating as 0x1C. 0x588/0x590 are the LBR slots that `trap` overwrites. Only the thread-info query reads them (echo, with the kernel-address scrub when 0x1000000 is not set). | SAFE |

### cmd 0xA (debug-event descriptors), resolved request layout (0x3C bytes, asm @0x80ecf92b–0x80ecffa8)
`+0x00 q0 | +0x08 u32 idx | +0x0C u64 uptr | +0x14 u32 len | +0x18 u64 uptr2 | +0x20 u32 len2 | +0x24 u32 type | +0x28.. q`.
The IDA labels `HIDWORD(v385)` / `*(v385+4)` are mis-split; the real length field is +0x14.

| Type | Write | Bound |
|---|---|---|
| 1 | Appends user bytes to the 0x80000 log buffer at `pevt+0x58`, at offset `pevt+0x50`. | `len ≤ 0x80000-off` is computed, then rechecked under the lock as `(int)(off+len) < 0x80001`. `off` is only ever increased by a checked amount. Safe. (The `pevt+0x58` malloc-if-NULL runs without a lock; at worst one 512 KB buffer leaks.) |
| 3/4 | record buffer = malloc(len2+1, M_ZERO) ← copyin(len2) | len2 ≤ 0x10000. Record +0x50 = len2+1, which matches the allocation. Type 3 also runs `vfs_lookup_nameidata_check_path`, a path-existence oracle. |
| 5/6 | record with no buffer | — |
| 7 | buffer = malloc(len) ← copyin | len ≤ 0x100, idx ≤ 0xF; `pevt+0x1E8 |= 1<<idx` (at most 16 records) |
| 100 | malloc(min(len,4096)+1) → privlog ring, then freed | safe |

Records are 0x58 bytes: +0x48 = kbuf, +0x50 = its exact size. The consumer `mdbg_copyout_process_string_data` @0x80ecc520 clamps the copy to `min(rec+0x50, user len ≤ 0x80000)` into a buffer of that size. Safe.

Removal (types 4/5 with len==0) and the 0x100-free restrictions run only when the thread does **not** have 0x100. That path needs cap-62, so a sandbox can only **add** records. The +0x30/+0xF8 counters can be desynchronised only by that privileged removal path, and the result is DoS at most. `mdbg_pevt_preserve_events` walks `+0xF8` steps, which is always ≤ the real list length.

## 3. Why the td+0x578/0x580 pointer slots cannot be poisoned

A full .text scan of every access to `+0x528/0x529/0x52a/0x52b/0x578/0x580/0x588/0x590` gives this invariant: **`td 0x400` set ⇒ `td+0x578` is a kernel kmalloc(0x480), and `td+0x580` is 0 or a kmalloc(0x40).** It holds for these reasons:

- **Writers that set 0x400:** `mdbg_process_debug_init` @0x80ecd176, cmd 0x11 @0x80ecf32d, cmd 0x1E @0x80ecf888. Each one also stores fresh kmalloc pointers in the same proc-locked region. No other `|0x400` / `+0x400` store to `td+0x528` exists. Every other writer's mask keeps bit 10 untouched: `sig_suspend_threads` (0xffe8ffff/0xffebffff), `orbis_mdbg_set_stop_state` (&0xFFFFFFFD), `mdbg_pevt_reset_state` (0xFE8CCFFD), `orbis_mdbg_map_signal_to_stop_reason` (|0x2000/|0x1000), suspend paths (&~0x200, |0x100000).
- **Writers that store attacker values** (cmd 0x1C/0x27) check `test eax,0x400; jnz skip` under the proc lock (@0x80ece3e6, @0x80ecead0).
- **Clearers of 0x400** free the buffer and zero the slot (cmd 0x12, `dbg_kevent_post_extended`).
- Every dereferencing or freeing consumer re-tests 0x400 first.

So a 0x1C-written u0/u1 is only ever treated as an opaque value.

## 4. Leads that remain

### 4.1 Flag-then-pointer TOCTOU in the thread-info query (READ only, impractical)
`a53mm_util_display_flip_dispatch` @0x809b95d0 (the name is LLM-generated; this is a per-tid thread-info query) holds only the **thread spinlock**, while every writer holds the **proc lock**. It loads the flags @0x809b98fd, tests 0x400, and then loads `td+0x578` @0x809b9996. If the target thread completes cmd 0x12 (clears 0x400 and frees K) and then cmd 0x1C (stores X) between those loads, the query dereferences X: `X[0xE0..0xF8]`, plus `Y[0..0x38]` from `td+0x580`, as long as each is ≥0x800000000001. That is an arbitrary kernel read of up to 96 bytes.

It is not workable:
- The window is 3 instructions with interrupts off.
- Both 0x12 and 0x1C are full syscalls.
- 0x1C SIGSTOPs the process.
- It is a read. We already have KASLR from the fault-context oracle, and it gives no write.

### 4.2 cmd 0xA as a reclaim and spray primitive (already known)
Via cmd 8, an unprivileged caller can create up to 256 persistent kernel allocations: malloc(n+1) with n ≤ 0x10000, M_ZERO, fully user contents, on malloc type 0x82E44A90. The constraints:
- They cannot be freed one at a time from the sandbox; removal needs cap-62.
- They are freed only by pevt reset (`mdbg_pevt_preserve_events`) or process exit.

This is useful only as the **reclaim half** of an external malloc-zone UAF (consistent with the earlier "needs a new bug" conclusion).

### 4.3 UNRESOLVED-low
- `proc+0x562` bit 0x10, set by cmd 0x10 sub 1. There is no direct reader in .text. It is presumably consumed by the privileged coredump service, and it is not on a kernel-write path.
- `td` flag 0x800, set by cmd 0x14. No reader found (it is only echoed). To close it, trace `bt`/`shr` uses of the `+0x528` qword that are not adjacent to the load.

## 5. Corrections to shared premises

### 5.1 cmd 0 is NOT a kernel pointer leak (CORRECTION, please re-verify on console)
cmd 0 copies the **value** of `proc+0x560` (asm @0x80ece4a8 `mov rax,[rax+0x560]` → stack → copyout 8). `proc+0x560` is a flags word, for these reasons:
- cmd 0x10 ORs 0x10000000 into it.
- `dbg_set_hw_breakpoint_slot` tests 0x220/0x440/0x880/0x1100/0x1000000000.
- The suspend paths OR in 0x4000, 0x2 and 0x800000.
- **`dbg_process_set_state` @0x80cb6735 ORs in `0xFFFFFFFF80000000`**, and @0x8076aa3c it is masked back with `&0x7fffffff`.

So while the process has a pending mdbg state, the value reads as `0xffffffff8000xxxx | flags`. That looks like a kernel .text address but is a constant bit pattern.

Test: read cmd 0 across two boots. A pointer moves with KASLR; this value will not. Any KASLR base derived from cmd 0 should be re-checked against the fault-context oracle slide.

### 5.2 The HW-breakpoint / debug-register lead is dead on this image
cmds 0x0E, 0x0F, 0x24, 0x25 and 0x26, and `dbg_set_hw_breakpoint_slot` itself, all require `return_zero_stub_first()` @0x80d2f940 to return true. That function is **not** a stub: it is `return g_console_type@0x81b1be0c == 3 || == 4`, and the value in the image is **1** (IDA folded it to `return 0`). These commands return EPERM, or 0 bytes in the case of 0xE, on this console class.

### 5.3 Other premise fixes
- cmd 0x1C stores the 0x20-byte copyin's first **2** qwords into `td+0x578/0x580`; the full 4-qword store is cmd 0x27. Neither is a DR0–3 load. `td+0x588/0x590` are the LBR from/to slots that `trap` writes.
- cmd 0xA allocates only `malloc(0x58)` records plus their data buffers; there is no malloc(0x30) in the dispatcher.

## Verdict
The syscall-601 write surface is **closed** as a kernel-write or cap-62 vector. Every attacker-controlled store goes into data-only, user-VA, or invariant-protected slots, and each consumer is bounded. The most useful remaining facts are:
- §4.2: a persistent spray of up to 256 × 64 KB with chosen contents, needing cmd 8.
- §5.1: the cmd 0 pointer-leak claim needs re-verification.

A cap-62 path needs a bug outside mdbg.
