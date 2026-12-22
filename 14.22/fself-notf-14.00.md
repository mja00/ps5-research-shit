# FSELF without debug registers on 14.00 (kstuff-ng `KSTUFF_FSELF_P3`)

Scope: make fake-signed SELFs (FSELF eboot/sprx inside backup fPKGs and pkgkit homebrew) load on
retail 14.00 in the no-TF kstuff build. Sources: `14.22/kernel.elf` (code, VA = 0xffffffff80200000 +
file offset, unslid kdata = 0xffffffff80ef0000), `dumps/14.00/kernel_14.00.bin` (.data dump, 8-byte
header, file offset = 8 + kdata offset), `kstuff-ng/src/src/core/offsets/14_00.h`. All disassembly is
rizin on the 14.22 ELF. Claims that were not checked against bytes are tagged [INFERENCE].

## 1. Failure being fixed

Live log (exec8, second profile, Blue Prince PPSA25009 backup; tester's pkgkit fPKGs show the same):

```
ERROR: sceSblAuthMgrAuthHeader(365) sceSblAuthMgrAuthHeader ffffffdb
[KERNEL] self_pager_activate:2007: sceSblAuthMgrAuthHeader returned unexpected error 46
[KERNEL] kern_get_self_auth_info: error 46
[SceLncService] sceSblACMgrGetFsSandboxType(.../eboot.bin) failed. 0x80020008
```

`sceSblAuthMgrAuthHeader` (14.22 ~0x8049a9f0) logs `%08x` = 0xffffffdb (-37) after its verifyHeader
wrapper (0x80bd1f90 -> 0x80540540) returns: SAMU rejected the fake-signed header. Nothing in the no-TF
build intercepts authmgr, because every stock FSELF hook (`dbgregs_for_fself`, the loadSelfSegment /
decryptSelfBlock watchpoints, the mailbox breakpoint) needs a debug register, and the 14.xx HV turns any
DR write or CPL0 #DB into #SX.

## 2. The trap point: `auth sm sx`

Every authmgr SAMU call is bracketed by the same sx:

```
lea   rX, [auth sm sx]          ; 14.22 0xffffffff82f94648 = kdata+0x20a4648
xor esi,esi / xor edx,edx / xor ecx,ecx
mov   rdi, rX
call  sx_xlock                  ; 14.22 0x80e78f30
mov   rdi, qword [mailbox handle]   ; 14.22 0x81cdc490 = kdata+0xdec490
lea/mov rdx, <request>  ; mov rsi, rdx
call  sceSblServiceMailbox      ; 14.22 0x807ad6a0 = kdata-0x742960 (14.00 kdata-0x7430f0)
mov   rdi, rX
mov   <res>d, eax
xor esi,esi / xor edx,edx
call  sx_xunlock                ; 14.22 0x80e798b0
```

Xrefs to 0x82f94648 (RIP-relative scan of the whole .text): sx_init (0x8049be07), sx_destroy
(0x8049bee4) and 12 users, all in the authmgr module 0x80540240..0x805421a0. Nothing else in the
kernel touches it, so poisoning it costs nothing outside authmgr.

### 2.1 Lock verification (14.00 dump vs 14.22)

| field | 14.00 dump @ kdata+0x20a4648 | meaning |
|---|---|---|
| +0x00 lo_name | 0xffffffffe0a79d93 | `SblPfs:sx` name (kdata+0x2091250) is at ...d51; +0x42 is exactly `"SblPfs:sx\0[HDMI] Notice! DTD_TABLE%d supported but flag is wrong\n\0"`, and in the 14.22 ELF the string following it is `auth sm sx` (0x812aa197). Runtime check in core: first 8 name bytes == `"auth sm "` (0x206d732068747561). |
| +0x08 lo_flags | 0x02330000 | same class/flags as `SblPfs:sx` and `SblNpDrm:s_npdrmCdev` (adaptive sx, bit 0x10 NOADAPTIVE clear) |
| +0x18 sx_lock | 0x1 | unlocked |

Other .data used, all read from the 14.00 dump and identical to 14.22's offsets:

| what | kdata offset | 14.00 value |
|---|---|---|
| mailbox handle (`mov rdi,[..]`) | +0xdec490 | 3 |
| stack-protector guard | +0x2c6c310 | 0xfaba28e53082f646 (random) |
| authmgr DMAP buffer (IsLoadable2 response) | +0x20a4620 | 0xffffff8007ab8000 |
| header buffer PA base | +0x20a4630 | 0x6bcb0000 |
| second sx (IsLoadable2 only) | +0x20a4668 | word 1 |

### 2.2 Sites (deltas from `sceSblAuthMgrSmIsLoadable2`, 14.22 0x80540360, 14.00 kdata-0x9b0000)

The five existing `sceSblServiceMailbox_lr_*` offsets keep identical deltas from IsLoadable2 in every
14_xx.h (14.00/10/20/22/23: -0x78, +0x31c, +0x697, +0xc12, +0x13ce), so the module is a pure shift
(0x360 between 14.00 and 14.22). UELF re-checks those five equalities at runtime and disables P3 if any
fails. Sites 7..11 lie past the last anchor (+0x13ce) and rely on the same shift [INFERENCE]; an
unmatched return address only degrades to a handover (section 4.4), it is never guessed.

| # | function (14.22) | lock_ret | mailbox lr | after unlock | result reg | request | cmd | P3 action |
|---|---|---|---|---|---|---|---|---|
| 0 | 0x80540240 barrier (lock;unlock) | -0x105 | - | tail jmp | - | - | - | return from the function |
| 1 | SmFinalize 0x80540270 | -0x8a | -0x78 | -0x6a | ebx | r15 (=rbp-0xb0) | 5 | pass-through, drop ctx id |
| 2 | SmIsLoadable2 0x80540360 | +0xfa | +0x110 | +0x11f | r15d | rbp-0xb0 | 0x16 | FSELF: emulate auth info |
| 3 | verifyHeader 0x80540540 | +0x306 | +0x31c | +0x32b | r14d | rbp-0xb0 | 1 | FSELF: mini-syscore header swap, real call |
| 4 | loadSelfSegment 0x805407c0 | +0x685 | +0x697 | +0x6a5 | ebx | r15 (=rbp-0xb0) | 2 | FSELF: emulate (status 0) |
| 5 | decryptSelfBlock 0x80540e00 | +0xbfc | +0xc12 | +0xc21 | r13d | rbp-0xb0 | 6 | FSELF: emulate copy |
| 6 | decryptMultipleSelfBlocks 0x805414c0 | +0x13bc | +0x13ce | +0x13dd | r14d | r12 (=rbp-0xb0) | 0x1a | FSELF: emulate copies |
| 7 | 0x80541800 | +0x1806 | +0x181c | +0x182b | r12d | rbp-0xf0 | 0x400 | pass-through |
| 8 | 0x80541800 | +0x1927 | +0x193d | +0x194c | r15d | rbp-0xf0 | 0x401 | pass-through |
| 9 | 0x80541d60 | +0x1b20 | +0x1b32 | +0x1b41 | r12d | r12 (=rbp-0xb0) | 0x600 | pass-through |
| 10 | 0x80541f60 | +0x1c50 | +0x1c62 | +0x1c70 | ebx | rbx | 0x601 | pass-through |
| 11 | 0x80542070 | +0x1e18 | +0x1e2e | +0x1e3d | r15d | rbp-0xb0 | 0x700 | pass-through |

Between lock_ret and the mailbox call only rdi/rsi/rdx are loaded; between the mailbox lr and after-unlock
only `mov rdi,rX; mov res,eax; xor esi,esi; xor edx,edx; call sx_xunlock`. So "skip the call and the
unlock" is exactly: result register = eax (zero-extended), rip = after-unlock.

### 2.3 Request layouts and SELF context recovery (14.22, all relative to the request base)

* verifyHeader (site 3): ctx = rbx (= rdi). +0x08 = header PA = ([ctx+0x30]<<12) + [kdata+0x20a4630],
  +0x10 = header size = [ctx+8]. Response: +0x04 status, +0x1c SAMU context id (copied to [ctx+0x1c]
  at 0x8054078e). Header VA = [ctx+0x38] (the pager helper 0x80bd2948 `mov rax,[rdi+0x38]; movzx
  r10d,word [rax+0x18]` reads n_entries from it). P3 checks virt2phys([ctx+0x38]) == +0x08 before
  touching the header.
* IsLoadable2 (site 2): the ctx pointer is gone at lock_ret (r14 was reloaded with [kdata+0x20a4620] at
  0x805403fe), but +0x10 = [ctx+0x1c] (context id), rbx = output buffer (r8 arg). After a 0 return the
  stock tail (0x8054050c) checks +0x00 word == 0x16, +0x04 == 0, +0x28 == 0, then copies 0x88 bytes from
  r14+0x88 to rbx. P3 writes the auth info to r14+0x88 (the caller holds sx2 kdata+0x20a4668, which
  guards that buffer) and lets the stock tail copy it.
* loadSelfSegment (site 4): ctx = [rbp-0xe8]; +0x30 = context id. Success needs +0x04 == 0 and word
  +0x00 == 2 (0x80540a76..0x80540ad8). The stock emulation returned 0 without copying; P3 does the same.
* decryptSelfBlock (site 5): ctx = r12 (= rdi). +0x08 = PA of the output page (r9 arg of 0x80540b10),
  +0x10 = PA of the staging buffer that 0x80540e00 filled with the file bytes, +0x28 = output size,
  +0x2c = staged size, +0x3c = context id. **The stock code copies `(uint32)request[6]` (+0x30), which on
  14.xx is written as 0 at 0x80540ebd**, so it would copy nothing; P3 copies the +0x2c staged bytes and
  requires +0x28 == +0x2c <= 0x4000 (uncompressed FSELF blocks), otherwise passes the call through.
* decryptMultipleSelfBlocks (site 6): ctx = [rbp-0xd0] (= rdi); +0x08 = PA of the input-PA list,
  +0x10 = PA of the output-PA list (list buffer +0x40, so count <= 8), +0x28 = count, +0x2c = context id.
  Same as stock: copy 0x4000 bytes per entry (`copy_decrypted_self_blocks`).
* SmFinalize (site 1): +0x08 = context id ([rbx+0x1c]).

Context ids are SAMU-global, so P3 keys its FSELF table by id and, where the call still has it, also
by the ctx pointer.

## 3. sx_xlock internals the hook relies on (14.22 0x80e78f30)

Single frame, no separate hard function:

```
push rbp; mov rbp,rsp; push r15; push r14; push r13; push r12; push rbx; sub rsp,0x68
[rbp-0x30] = guard copy (lea r14,[kdata+0x2c6c310])
rbx = sx, r15 = r12 = curthread (gs:0)
fast path: cmp [rbx+0x18],1; lock cmpxchg [rbx+0x18],r15
hard loop top 0x80e790ba: rax=[rbx+0x18]; ==1 -> cmpxchg
  r13 = word; if (!(lo_flags&0x10) && [rbp-0x48] < 10) { [rbp-0x48]++;
    0x80e79106: and r13,~0xf
    0x80e7910a: mov eax,[r13+0x400]      ; td_state of the owner  <-- #GP on a poisoned word, no lock held
    ... Giant drop loop counts in r14d ...
  }
  0x80e79250: sleepq_lock(sx) ... 0x80e79282: and rcx,~0xf
  0x80e79286: mov ecx,[rcx+0x400]        ; second owner read, sleepq chain lock HELD
  ... after 10 adaptive rounds: set waiter bit 0x4, sleepq_add/wait
success: 0x80e79461 inc word [td+0x112] (td_locks); canary check; pops; ret
```

Sleep path and the slots the parking design (4.4) uses, all 14.22:

```
0x80e78f87 mov [rbp-0x50],r15            ; curthread copy
0x80e79175 / 0x80e79323 / 0x80e7932c / 0x80e791c6 / 0x80e7937c  mov r15,[rbp-0x50]   ; reloaded after every spin exit and every sleep
0x80e790c9 lock cmpxchg [rbx+0x18],r15   ; owner value written on a successful take = r15
0x80e79250 call sleepq_lock(rbx)
0x80e79258 rax=[rbx+0x18]; ==1 -> sleepq_release, loop top
           budget<10: rcx=rax&~0xf; ecx=[rcx+0x400]; ==4 (TDS_RUNNING) -> release, retry
0x80e792a0 rax==5 -> take as td|4; else if !(al&4): lock cmpxchg [rbx+0x18], rax|4 (fail -> retry)
0x80e79339 sleepq_add(rbx, 0, [rbx] (lo_name), flags, 0); sleepq_wait(rbx, 0)   ; not interruptible (esi=0 at every site)
0x80e7937c after wakeup: r15=[rbp-0x50]; loop top
0x80e793a9 mov r15d,eax (r15 dead from here)
0x80e793f2 lea r13,[guard]; 0x80e79459 mov r14,r13
0x80e79461 mov rax,[rbp-0x50]
0x80e79465 inc word [rax+0x112]          ; td_locks++  <-- #GP when [rbp-0x50] holds a non-canonical tag
```

sx_xunlock (0x80e798b0): `cmp word [td+0x114],0` (scheduler stopped) -> return; fast `cmpxchg
[sx+0x18], 1` with rax = curthread; else `(word & ~0xe) == curthread` and recursion `[sx+0xc]` == 0 ->
hard unlock: sleepq_lock(sx); value = 1 (or `(word&4)+1` when shared waiters exist); `mov [sx+0x18],
value`; `sleepq_broadcast(sx, 3, 0, queue)`; sleepq_release; `dec word [td+0x112]; js panic`. It never
dereferences the owner, so it cannot be trapped. `unlock_sx` (lock_class_sx at kdata+0x1f507f0, lc_flags
0x1d, name "sx", same in the 14.00 dump; lc_unlock 14.22 stub 0x80474b28 -> 0x80e785e0) is
`(word&~0xe)==curthread ? sx_xunlock : sx_sunlock`; P3 does not need it, because every site's own
unlock call is reusable (4.4).

Verified for all 12 sites in the 14.22 bytes: `lock_ret - 5` is `e8 rel32 -> sx_xlock`, preceded by
`xor esi,esi; xor edx,edx; xor ecx,ecx; mov rdi,<lock reg>`; `after_unlock - 5` is `e8 rel32 ->
sx_xunlock`, preceded by `31 f6 31 d2` (xor esi,esi; xor edx,edx) with rdi loaded earlier. The barrier
(0x80540240) has `48 89 df 31 f6 31 d2 48 83 c4 08 5b 5d e9 ..` at lock_ret: mov rdi,rbx; xor esi;
xor edx; add rsp,8; pop rbx; pop rbp; jmp sx_xunlock.

## 4. Design

### 4.1 Lock states (word at auth sm sx + 0x18)

* `KSTUFF_FSELF_P3_FREE` 0xdeb0c0ffee000000: free and hooked. Any acquirer faults at 0x80e7910a.
* `KSTUFF_FSELF_P3_HELD` 0xdeafc0ffee000000: UELF holds the lock for `fself_p3.holder`. Contenders fault
  too and are parked on the shadow sx (4.4).
* 1 / a real owner: only after a handover (4.4) or heal; the next UELF entry re-plants FREE with a
  CAS from exactly 1.

Both tags differ from the 0xdeb1..0xdeb7 tags already in use. The faulting register holds the masked
word, which equals the tag exactly (low nibble 0).

### 4.2 Arming scope: always armed

decryptSelfBlock / decryptMultipleSelfBlocks run in `vm_pager` getpages of the SELF object at page-fault
time, in whatever thread faults, for the whole life of the process, and loadSelfSegment / IsLoadable2
also run from `kern_get_self_auth_info` and dynlib loads. A per-syscall (execve / dynlib_load_prx)
scope misses every later page-in, and a per-process scope would need a per-call identity check that the
lock hook already gives for free. So the lock is poisoned from kstuff init onwards and every authmgr call
is classified at the hook. Hook correctness must not depend on a race window, so the word is never left
at 1 while armed: acquisition is done by UELF (FREE -> HELD), release by UELF (HELD -> FREE), and the
stock lock/unlock calls of hooked sites never run.

Cost: authmgr calls are serialized by this sx anyway (one SAMU request at a time). Each emulated FSELF
call costs one #GP round trip and no SAMU call (cheaper than stock). Each non-FSELF call costs two
(#GP at the lock, #GP from the `iretq` of the return frame). A contender costs one #GP to park and
sleeps natively; each wakeup costs one #GP plus, when the real lock is taken again, a restart and a
re-park (two more). A release that finds sleepers runs one native sx_xunlock on the shadow, which
broadcasts to all of them (thundering herd, bounded by the number of contending threads).

### 4.3 Acquisition (#GP, faulting reg = r13 = FREE)

Checks, all from registers and stack data (14.00 .text is execute-only, so nothing reads code):
rbx == auth sm sx, r12 == curthread, r14 == 0 (no Giant drops), [rbp-0x30] == guard, [rbp+8] == a
known lock_ret. Then CAS FREE -> HELD, `holder = td`, and unwind sx_xlock (it saved every callee-saved
register):

```
rbx=[P-0x28] r12=[P-0x20] r13=[P-0x18] r14=[P-0x10] r15=[P-8] rbp=[P] rsp=P+16 rip=[P+8]
```

The thread is now at the authmgr function's lock_ret with the lock logically held and td_locks
untouched (the skipped unlock would have decremented it). Then per site:

* emulate: write the response (2.3), release (HELD -> FREE), result reg = 0, rip = after-unlock.
* pass-through: rdi = [mailbox handle], rsi = rdx = request, push

  ```
  rsp -> doreti_iret, MKTRAP(TRAP_FSELF, 2), 0 (cs), 0 (rflags), site, td, swapped, [header backup 0x6a0]
  ```

  (56 or 56+0x6a0 bytes, so the mailbox is entered with rsp = 8 mod 16 as after a `call`), rip =
  sceSblServiceMailbox. Its `ret` lands on `iretq` with CS=0, which #GPs at doreti_iret; UELF
  (`handle_fself_trap(regs, 2)`) restores the header if swapped, records/drops the context id,
  sets result reg = eax, pops the frame, releases and resumes at after-unlock. The doreti_iret
  return path is already proven live by P2's syscall exit hook (`DIAG P2 life ... exit=N`).
* barrier (site 0): release and return from 0x80540240 (rbx=[rbp-8], rsp=rbp+16, rbp=[rbp], rip=[rbp+8]).

verifyHeader for an FSELF (parse_header_fself sees the FSELF extended-info type 1): back up the first
`mini_syscore_header_size` (0x6a0) bytes of the header onto the frame above, copy the kernel's signed
`mini_syscore_header` (kdata+0xf55168) over it, set request +0x10 to 0x6a0, pass through. SAMU creates a
real context for mini-syscore; IsLoadable2/loadSelfSegment/decrypt* for that context id are then
emulated, SmFinalize is real. This is the stock scheme, minus the debug registers.

### 4.4 Contenders: native sleep on a shadow sx

fself2 (spin design) livelocked the console ~3 s into Blue Prince: contenders' owner read was pointed at
curthread (RUNNING) and the spin budget was reset on every fault, so during the game's page-in every
core sat in #GP spin storms while the holder slept in a SAMU mailbox wait. Making contenders sleep on the
real lock's own sleepqueue would need a native `sx_xunlock(real)` to wake them, which stores 1 and opens
the lock to unhooked native acquisition. P3 therefore parks contenders on a **shadow sx** in the shared
area and keeps the real word in FREE/HELD only.

Shadow (`fself_p3.shadow`, kernel VA published as `shadow_va`): `{lo_name = real name ptr, lo_flags =
0x2330000, recurse 0, witness 0, word}`. `fake_owner` = a 16-aligned kernel VA whose `+0x400` is a zero
dword in the shared area (TDS_INACTIVE), so an owner read of it is "not running" and sx_xlock goes to
sleep instead of spinning. Shadow word states:

| word | meaning |
|---|---|
| 1 | real lock free or being freed; a parked thread that sees it takes the shadow |
| fake[\|4] | real lock HELD; bit 2 = sleepers |
| td\|4 | a releasing holder owns it for the native unlock that wakes the sleepers |
| WOKEN[\|4] | a woken thread took it (`KSTUFF_FSELF_P3_WOKEN` 0xdeaec0ffee000000) |

* Park (real r13 fault, word HELD, known site): write WOKEN to `[rbp-0x50]` and r15, set rbx = shadow,
  r13 = fake. `cmp eax,4` fails, the thread enters the sleep path on the shadow, CASes bit 2 onto
  `fake` and sleeps natively (`sleeps`). One #GP per contender, then no CPU use.
* Wake: whoever takes the shadow (CAS 1 -> r15, where r15 = WOKEN after the reload) faults at
  `inc word [WOKEN+0x112]` before td_locks changes (`wakes`). UELF puts the shadow back to
  `fake | (bit 2)`, unwinds sx_xlock like an acquisition, then: real FREE -> take it (HELD) and dispatch
  the site; otherwise restart the caller's `call sx_xlock` (rip = lock_ret - 5, rdi = real lock,
  esi = edx = ecx = 0) so it re-faults and parks again (`restarts`).
* Owner reads of a WOKEN shadow (r13 or rcx with rbx = shadow) are redirected to `fake`: the reader sleeps.
* Release (holder): real HELD -> FREE first, then the shadow: `fake` -> 1; `fake|4` -> `td|4`,
  `td_locks++` (u16 at td+0x112, read before the CAS so the commit cannot fail half-way) and the holder
  resumes at its own `call sx_xunlock` (after_unlock - 5; barrier: lock_ret + 3) with rdi = shadow.
  The native hard unlock stores 1 on the shadow, broadcasts its exclusive queue and decrements td_locks
  back (`handoffs`). The real word is never natively unlocked.
* Acquire (real FREE -> HELD) also CASes the shadow 1 -> fake.

No lost wakeup: a sleeper can only flag a `fake` or `td` owner (1 and 5 are taken, not slept on). `td|4`
is woken by the native unlock. `fake|4` is only produced while the real lock is HELD (acquire, or the
woken path when it takes the real lock) or by a woken thread that will itself retry; every release that
sees `fake|4` wakes. The order (real first, then shadow, both by CAS against sleepers' bit CAS) covers a
thread that parks while the holder releases: either its bit lands first and the holder wakes it, or the
holder's `fake -> 1` lands first and the sleeper's CAS fails, it re-reads 1 and takes the shadow.

Other faults:
* real lock, rcx (sleepq chain lock held) reads FREE/HELD: rcx = curthread (RUNNING) -> retry, the
  next round faults at the r13 read and acquires or parks. Real-lock sleepers can then only come from
  native-owner periods (handovers).
* FREE with any check failing (unknown return address, wrong frame, Giant): handover. CAS FREE -> 1,
  register = curthread, the thread takes the lock natively; `handovers` / `handover_ret` record it and
  the next UELF entry re-plants FREE. This keeps an unexpected 14.00 difference from wedging authmgr.
* HELD at an unknown return address (cannot be restarted): falls back to the old spin (r13 = curthread,
  `spins`). All 12 xrefs to the lock are known sites, so this is not expected.
* release with waiter bits on the real word (only from native-owner periods): word = 1 | bits, so the next
  native owner's unlock wakes them (`heals`).

### 4.5 FSELF context table

`shared_area.fself_p3.ctxs[64]` = {ctx, id}. Added after a successful swapped verifyHeader, removed by
SmFinalize and by any later successful verifyHeader that returns the same id. Accessed only while
UELF holds the lock, so all updates are serialized. UELF images are per-CPU, which is why this lives in
the shared area rather than in UELF statics.

## 5. Where the code lives

* `Makefile`: `KSTUFF_FSELF_P3 ?= 0`, requires `KSTUFF_KELF_NO_TF=1`.
* `src/uelf/shared_area.h`: tags, `struct kstuff_fself_p3`, size accounting.
* `src/core/core_main.c`: name/flags/handle check, publishes lock, mailbox handle and guard addresses,
  then a getppid() so UELF plants the first FREE.
* `src/uelf/fself.c`: site table, acquisition, emulation, return trap, rearm (reuses
  `is_header_fself`, `get_context_fself_info`, `copy_decrypted_self_blocks`, the auth info tables).
* `src/uelf/main.c`: #GP dispatch for the two tags, rearm on every UELF entry.
* `src/main.c`: relays the counters to klog from a real-time-priority thread (100 ms poll) and calls getppid() every poll (rearm after handovers).
* `src/core/core_main.c` also initialises the shadow sx and publishes `shadow_va` / `fake_owner`.

## 6. DIAG lines

The relay is kstuff's main thread, set to `rtprio_thread(RTP_SET, 0, {RTP_PRIO_REALTIME, 10})` (result
in `DIAG P3 relay rtprio -> 0`) and polling every 100 ms. The fself line and the one-shot first-event line
are checked every poll; the lock line and the P2 lines at most once per second.

* `DIAG P3 first FSELF event (lock acquired=A sleeps=S handoffs=H)`: printed once, at the first poll that
  sees any FSELF emulation counter non-zero.
* `DIAG P3 lock ... sleeps=S wakes=W restarts=T handoffs=O ... shadow=0x..`: S = contenders parked on the
  shadow, W = parked threads that took the shadow (woken), T = woken threads sent back to retry their
  sx_xlock call, O = releases that woke shadow sleepers through a native sx_xunlock; `shadow` is the
  shadow word (1, fake owner [|4], td|4 or 0xdeaec0ffee000000[|4]). `spins` now only counts HELD
  contenders at an unknown return address. last_fail adds 0x200 (td_locks write failed, handoff undone)
  and 0x400 (woken shadow owner or site unexpected).

* `DIAG FSELF P3 lock auth sm sx 0x<va> handle=3 word=0xdeb0c0ffee000000 (always armed)`: core verified
  the lock and published it; the word shows FREE after the init getppid() entered UELF. `word=0x1` here
  means UELF rejected the layout (FW outside 14.00..14.23 or an lr delta mismatch): FSELF hooks are off.
* `DIAG FSELF P3 auth sm sx not found ...`: name/class/handle check failed, hooks off.
* `DIAG P3 lock acquired=A pass=P returns=R spins=S handovers=H handover_ret=0x.. heals=E rearms=M word=0x..`:
  A = authmgr calls taken by UELF, P = real mailbox calls issued from UELF, R = their return traps
  (R lags P only while a call is in flight), S = contender faults, H = calls handed to the native lock
  (handover_ret is the unmatched return address, or sx_xlock's faulting RIP if the frame did not
  validate), E = releases that found waiter bits, M = FREE re-plants on a native free word (1 at init).
* `DIAG P3 fself hdr=V auth=L seg=S blk=B mblk=M fin=F live=N last_fail=0x..`: V = FSELF verifyHeaders
  run with the mini-syscore header, L = IsLoadable2 auth infos returned, S/B/M = loadSelfSegment /
  decryptSelfBlock / decryptMultipleSelfBlocks emulated, F = FSELF contexts finalized, N = live FSELF
  contexts. last_fail bits: 0x1 release found no HELD word, 0x2 return frame push failed (call failed
  with -5), 0x4 bad return frame or wrong releasing thread, 0x8 header swap/restore copy, 0x10 ctx+0x38
  does not map the request PA, 0x20 context table full, 0x40 decrypt request out of range or
  compressed, 0x80 IsLoadable2 header no longer parses, 0x100 barrier frame shape.

Expected for one FSELF eboot launch: at init the armed line; then `hdr` +1 (eboot), `auth` +1, a `seg`
count per loadable segment (only if the exec path uses loadSelfSegment), `blk`/`mblk` growing with
every page-in of the eboot, `live` 1 (+1 per FSELF sprx) and `last_fail=0x0`; the lock line shows
`handovers=0` and `returns == pass`. On exit `fin` rises and `live` drops. The kernel's
`sceSblAuthMgrAuthHeader ffffffdb` / `error 46` lines must be gone.

## 7. Residual risks

* 14.00 sx_xlock is assumed to match 14.22 (one frame, five saves, owner read through r13). Wrong
  layout fails the frame checks and degrades to handovers (FSELF fails, system keeps running), except
  for a different register at the safe read, which would spin that thread. [INFERENCE] the code is the
  same (`malloc` moved by a constant 0x3710 between the two builds).
* Sites 7..11 rely on the module shift past the last anchor [INFERENCE]; a mismatch shows as
  `handover_ret`.
* td_locks at `td+0x112` and td_state at `td+0x400` are read from 14.22 code. A wrong td_locks offset
  panics at the first handoff (`dec word [td+0x112]; js panic` in sx_xunlock); a wrong td_state offset
  makes `fake_owner` read some other shared-area dword (sleep if != 4, spin if == 4). [INFERENCE] both
  hold on 14.00: the 14.00 sx_xlock matched 14.22's frame and register use exactly for 7226 live
  acquisitions (guard at rbp-0x30, saves at -0x28..-8, lock in rbx, curthread in r12, owner in r13), so
  it is the same compiled code over the same struct thread.
* Resuming at `lock_ret - 5`, `after_unlock - 5` and barrier `lock_ret + 3` relies on the 14.22 byte
  layout of those sites (verified there, 4.4) carrying over with the module shift, the same assumption
  the site table already makes.
* Sleepers are stranded if the only releases after they flag the shadow are give-up releases (bad return
  frame, wrong thread: `last_fail` 0x4) or a failed td_locks write (0x200); the next normal release
  wakes them.
* Herd wakeups: every release with sleepers wakes all of them; each re-parks with up to three #GPs.
* Real-lock sleepers from native-owner periods are only woken by the next native owner (`heals`).
* `aslr_fix_start` (stock execve DR2 on the exec path that wires /app0/eboot.bin) is still not
  reproduced; if exec fails after auth succeeds, that is the next wall.
* Compressed FSELF blocks (+0x28 != +0x2c) are passed to SAMU and will fail.
* The PAID gate after IsLoadable2 (0x80bd1f4f: lookup of authinfo[0] in the table at kdata+0x2ec8028;
  version >= 0x14090002 -> -46) still applies to the returned auth info.

## 8. fself2 Blue Prince run: why no `DIAG P3 fself` line

Log `elfldr-bootstrap/klogtail/fself2launch_klog.txt.cumulative`: the last P3 line (acquired=7226) is
before `launchApp(PPSA25009)`; then `EXEC /app0/eboot.bin ... native_game`, GFX queue, `Power Mode
Change: BIG_APP`, and no `sceSblAuthMgrAuthHeader ffffffdb` / `error 46`. The relay printed nothing for
the remaining ~3 s before the lock-up.

This does not mean `is_header_fself` missed the eboot. Without P3 (exec8) the same eboot failed with
`sceSblAuthMgrAuthHeader ... ffffffdb`: SAMU rejected the header itself. Under fself2 the header passed
and exec reached `native_game`, which needs verifyHeader to succeed and IsLoadable2 to return auth info
that passes the PAID gate. The only P3 path that changes SAMU's verdict on a header it rejected is the
mini-syscore swap, which runs only after `is_header_fself` matched; IsLoadable2 for that context is then
emulated, since SAMU has no real auth info for it. [INFERENCE] `hdr` and `auth` were at least 1 and the
counters were never relayed because the relay thread was starved by the #GP spin storm, the same storm
that took the console down.

What the header is: `parse_header_fself` takes the SCE header's entry count (+0x18), skips to the ELF
header, steps past the program headers to the 16-aligned extended info, and requires its second qword
(program type) to be 1 (fake). A retail NPDRM-signed eboot has a different program type and SAMU would
accept it without the swap (with a valid license). A "backup" fPKG made from a dump contains the dumper's
decrypted ELF re-wrapped as a fake-signed SELF (make_fself style, type 1, plaintext and usually
uncompressed segments), which is exactly what SAMU rejected in exec8. So matching is expected for this
title. If a future run shows `hdr=0` with the error gone, the eboot was retail-signed and P3 correctly
stayed out of the way.

## 9. fself3 hang (Blue Prince) — root-cause analysis

Log `elfldr-bootstrap/klogtail/fself3_klog.txt.cumulative` (lines ~846706-846935):

```
launchApp(PPSA25009) ... spawnApp ... dipsw(161) == 0 NPTXO Path Enabled
DIAG P3 first FSELF event (lock acquired=7163 sleeps=36 handoffs=38)
DIAG P3 fself hdr=4 auth=2 seg=1 blk=1 mblk=0 fin=3 live=0 last_fail=0x0
DIAG P3 fself hdr=4 auth=3 seg=1 blk=1 mblk=0 fin=3 live=1 last_fail=0x0
[NPTXO] ==== stats /app0/eboot.bin ====
[XO]  sbl-load-multiple count=0196 sum=0.0619 min=0.0000436 max=0.000626 mean=0.000316 [sec]
[XO]  sbl-load-block    count=0001 sum=0.0000098 [sec]
... EXEC /app0/eboot.bin [user] ... native_game; sys_execve end; gfx queue; SetControllerFocus; hard hang
```

Reading: three probe contexts (verifyHeader, IsLoadable2, one loadSelfSegment and one decryptSelfBlock,
finalize) were emulated before exec; the 4th verifyHeader is the eboot's, its IsLoadable2 (`auth=3`,
keyed by SAMU context id only) was emulated, and then the eboot's 196 multi-block loads and one block load
ran (kernel NPTXO stats) while `mblk` stayed 0 and `blk` stayed 1. The relay was alive afterwards (the
console printed EXEC, gfx and focus lines; the fself line is polled every 100 ms), so those loads were not
emulated: they went to SAMU with the mini-syscore context, at SAMU-like latency (43-626 µs per 8-block
call; the one emulated block before exec took 9.8 µs).

### Hypotheses, ranked

1. **(Most likely) FSELF loads sent to SAMU.** fself3 recognised a load as FSELF only if both the SAMU
   context id and the context pointer matched what verifyHeader saw (`fself_p3_is_fself_ctx`). The
   self-pager's load path (0x80bd2530 -> 0x80541220 -> 0x805414c0 for multi, 0x80bd233c -> 0x80540b10
   for single blocks, 0x80bd2264/0x80bd27c7 -> 0x805407c0 for segments; ctx from the pager's own frame,
   `[rbp-0x150]` / `[rbp-0x70]`) evidently passes a different context struct carrying the same id: the
   id-only IsLoadable2 matched the eboot, the id+pointer loads did not, while the pre-exec probes (which
   reuse one ctx) matched both. Stock fself.c never compares pointers: it classifies any ctx by parsing
   `[ctx+0x38]` (header) / `[ctx+8]` (size). With an unmatched pointer P3 passed every eboot load to
   SAMU, which "decrypted" plaintext under the mini-syscore context: the game's text and data are
   garbage, and whatever SAMU or the hypervisor does with an inconsistent context afterwards is
   unknown. A user-mode crash alone should not take the network down, so the hard hang most likely
   comes from SAMU/HV state rather than the game. [INFERENCE] for the hang mechanism; the
   not-emulated part is evidenced.
2. **CPU writes into NPTXO-protected text pages.** On this path SAMU writes decrypted text by DMA and
   the kernel asks the hypervisor for execute-only NPT mappings (`[KERNEL][NPTPROT] text range init`,
   `dipsw(161) == 0 NPTXO Path Enabled` at 0x80597ee3; the NPTXO predicate 0x80cbc9c0 reads dipsw 161
   through 0x80cf4720, bitmap kdata+0x30117f0, stored inverted, all 0xff in the 14.00 dump; it has 12
   callers in vm/pmap code). If output pages are already guest-inaccessible when the decrypt is issued,
   P3's emulated copy (a CPU write through UELF's direct map) is an NPT violation, which on 14.xx is
   fatal like reading XOM .text was. fself3 never reached this case for text (mblk=0). The only
   emulated copy so far (one pre-exec block) did not hang, so non-text outputs are writable; text
   outputs are unverified. fself4 tests this directly.
3. **Lock/handoff machinery.** Minecraft under fself3: sleeps=36 wakes=36 restarts=8 handoffs=38,
   heals=0, handovers=0, last_fail=0. Each handoff does `td_locks++` at td+0x112 followed by sx_xunlock's
   `dec word [td+0x112]; js panic`; 38 handoffs without a panic confirm the offset on 14.00. Low.
4. **#GP handler waiting in page-fault context.** UELF handlers take no kernel locks, never sleep and
   never fault: all kernel reads/writes are page walks on CR3 plus DMEM accesses. A parked contender
   sleeps natively exactly where stock sx_xlock would. Low.
5. **Stock semantics not reproduced.** Stock IsLoadable2 emulation also poisons `[ctx+0x38]` with 0xdeb7
   (high 16 bits) so every later pager use of the header #GPs and arms the loadSelfSegment /
   decryptSelfBlock / decryptMultipleSelfBlocks DR windows (`loadSelfSegment_watchpoint`, 14.22
   0x80bd294c `movzx r10d,word [rax+0x18]`, rax = header). P3 does not need that: the lock hook sees
   every call. Stock `aslr_fix_start` (fix_app_wire_flag) sets appinfo flag 0x100 so the eboot is wired
   at exec, because stock hooks are armed only inside execve. P3 is always armed, so lazy page-ins are
   covered; not a hang cause. Stock decryptSelfBlock copied `request[6]` (+0x30), which 14.xx sets to 0
   at 0x80540ebd, so stock would copy nothing here; P3 copies +0x2c bytes. Low.

### Fix in fself4

* FSELF = SAMU context id in the table (`fself_p3_is_fself_ctx` ignores the pointer, counting
  differences as `alias`).
* An FSELF request is never passed to SAMU. If it cannot be emulated (compressed block, list out of
  range, auth-info parse failure) it fails in place with status -5 (`deny`).
* New counters: `tries` (copies started, counted before the memmove), `native` (load/decrypt requests
  SAMU ran because the id was not FSELF), `deny`, `alias`.
* `fself4deny` (`KSTUFF_FSELF_P3_DENY=1`): every FSELF loadSelfSegment / decryptSelfBlock /
  decryptMultipleSelfBlocks fails in place with -5 (no copy, no SAMU); verifyHeader swap and IsLoadable2
  emulation are unchanged.
* Relay: every P3 line also goes to `/data/kstuff_p3.log` (monotonic timestamp, `fsync` per line). The
  rtprio call was dropped: `rtprio_thread(RTP_SET, 0, {RTP_PRIO_REALTIME,10})` returned -1 (errno not
  logged; real-time class is privileged and likely refused for payload threads [INFERENCE]), and with
  contenders sleeping the relay no longer competes with spin storms.

### What each variant should show for Blue Prince

* fself4deny: `first FSELF event`, `hdr` and `auth` as before, then `deny` rising (at least 1) with
  `native=0`, `tries=0`. exec fails (or the game dies on its first page-in) with an error dialog; no
  hang. A hang here clears hypothesis 2 and points at hypothesis 3/4 or at the verifyHeader/IsLoadable2
  emulation itself.
* fself4: `mblk` ~196 and `blk` >= 1 at exec, `native=0`, `deny=0` (or small, with last_fail 0x40 for
  compressed blocks), `alias` > 0 confirming hypothesis 1. A hang with `tries` > `blk + mblk` in the last
  synced line means an emulated copy itself hung (hypothesis 2). If the game boots, FSELF works.

## 10. fself4 Blue Prince: is the NPTXO load route outside `auth sm sx`? (no, statically)

fself4 evidence: klog and the fsync'd `/data/kstuff_p3.log` (copy `elfldr-bootstrap/klogtail/fself4_p3_data.log`)
both end with `fself hdr=4 auth=3 seg=1 blk=1 mblk=0 tries=1 deny=0 native=6402 ...` (relay clock
712.930). The kernel then printed `[XO] sbl-load-multiple count=0196 sum=0.0609 min=0.000044
max=0.000645`, `sbl-load-block count=0001`, EXEC, gfx and BIG_APP lines, and panicked.

### Where "sbl-load-multiple" / "sbl-load-block" come from (14.22 kernel.elf)

* Stats table kdata+0x2f46b80 (14.22 VA 0x83e36b80), 7 entries x 0x30, recorded by 0x80cbb0b0(index, tsc
  delta). Index = print order: 0 reserve-memory, 1 pin-exec, 2 sbl-load-multiple, 3 sbl-load-block,
  4 load-area-map, 5 load-area-unmap, 6 tlb-flush. Recorders (immediate index): 0x80db80cd (0, after
  0x8049bc50 -> jmp 0x80541d60 = cmd 0x600, site 9), 0x80db8161 (1, after 0x8049bca0 -> jmp 0x80541f60
  = cmd 0x601, site 10), 0x8083b598 and 0x80916624 (2, both right after `call 0x8049b420`), 0x8083abc6
  (3, after `call 0x8049b1d0`), 0x80db8113 (4), 0x80e43794/0x80e43904 (5), 0x80db8240/82ca/8358/8c1c (6).
* sbl-load-multiple: 0x8049b420 (sceSblAuthMgrLoadMultipleBlocks: ctx index <= 3, slot table
  kdata+0x20a4d10 stride 0x60, slot state must be 2) -> `call 0x80bd2530` -> `call 0x80541220`
  (`_sceSblAuthMgrSmLoadMultipleSelfBlocks`) -> `call 0x805414c0` -> `lea rbx,[auth sm sx]; call sx_xlock`
  (site 6, 0x80541717), mailbox cmd 0x1a. The only silent exit on the way is in 0x80bd2530: a segment
  entry with `(flags & 0x808) != 0x800` (not SF_BFLG, or SF_DFLG) returns -35 with no log and no SAMU call.
  The stats sample is taken after the call whatever it returned.
* sbl-load-block: 0x8049b1d0 -> 0x80556940 -> 0x80540b10 -> 0x80540e00 (site 5, cmd 6).
* reserve-memory / pin-exec: cmd 0x600 / 0x601 (sites 9 / 10); load-area-map/unmap:
  hv_iommu_nptxo_load_area_map/unmap (0x80db81c0..0x80db8990, strings 0x814f0b1a / 0x81525ab8).

The direct callers of sceSblServiceMailbox in the authmgr module (0x80540160..0x80542189) are the 11
mailbox calls of the hooked sites (the barrier has none) plus 0x805401a6 (init). The NPTXO path changes where output pages live (load area mapped
for the SAMU IOMMU, then pinned execute-only), not how the request reaches SAMU.

The 14.00 dump matches: kdata+0x20a4d10 holds four 0x60-byte slots, state 2, SAMU ids at +0x1c (0, 1, 3,
2), header VA at +0x38 (0xffffff8007ab0000 + i*0x1000), header index at +0x30 = i (verifyHeader's header
PA is `([ctx+0x30]<<12) + [kdata+0x20a4630]`). The self contexts are these slots.

### Blue Prince took the non-XO path

Every other exec in the fself4 log prints `reserve-memory`, `pin-exec`, `load-area-map/unmap`,
`tlb-flush` (XO path; Minecraft: sbl-load-multiple count=1972 per exec). Blue Prince prints only the two
sbl-load lines, so the pager chose the non-XO path. The choice (0x8083a681..0x8083a730) needs NPTXO on
(0x80cbc9c0) and an XO-capable image per 0x8049b7d0, which reads the slot header's dword +8
(`((v>>8)&0xff) + ((v>>20)&0xf00) - 0x101 <= 1`); the restored FSELF header does not qualify.

### On 14.00 the loads do pass the hook (Minecraft)

During the Minecraft launches of the same session `native` went 338 -> 6390, about 2000 per exec, matching
`sbl-load-multiple count=1972`. Those are XO-path loads seen at sites 4/5/6.

### What the fself4 silence does and does not show

The relay prints the lock line only when counters change (it was silent 699.6 -> 706.6 while authmgr was
idle) and the fself line only on change. Nothing after 712.930 is explained equally by "nothing took the
lock" and by "the relay stopped" (or the console died before the next poll). The load timing argues for
real work: 196 calls, min 44 µs, max 645 µs, stddev 240 µs, about half of Minecraft's SAMU latency; the
silent -35 exit would cost a few µs each with no spread. fself3 shows nearly the same numbers (sum
0.0619 s). [INFERENCE] the 196 calls reached site 6 and the relay did not get to report them, until a
heartbeat proves the relay was alive.

### Option (b), dipsw 161: not available on retail

dipsw reads go through 0x80cf4720 -> gate 0x80cf4570. Id 161 takes jump-table case 0x80cf45bc (`call
0x807ae8f0`); the gate otherwise asks 0x807eb640 / 0x807eb560 / 0x807eb960 (kit-type queries). When they
deny, 0x80cf4720 returns 0, so 0x80cbc9c0 returns 1 (NPTXO enabled) whatever the bitmap at
kdata+0x30117f0 holds (all 0xff in the 14.00 dump). Flipping the bitmap has no effect on retail, and
Blue Prince is already on the non-XO path.

### fself5

* Per-call trace ring in the shared area (`trace[128]`, `trace_seq`): one event per verifyHeader (swapped or
  native, header size), verifyHeader / finalize return (status, id), and every IsLoadable2 / segment /
  block / multi call while an FSELF context is live (outcome native / emulated / denied, SAMU id from the
  request, block count). The relay prints them as `DIAG P3 ev <seq> t=<tsc>>16> <site> <outcome> id= n= v=`.
* Relay: 10 ms polls for 2 s after any trace event (100 ms otherwise), one fsync per poll, and a heartbeat
  `DIAG P3 hb acquired= pass= returns= sleeps= trace= native= mblk= blk= deny= live=` every 250 ms for 15 s
  after the first FSELF event.
* The 0x6a0-byte FSELF header backup moved from the kernel stack (it was pushed on top of the mailbox call,
  i.e. under trap -> vm_fault -> pager -> AuthHeader when a page-in activates a context) into the shared
  area; one verifyHeader is in flight at a time because UELF holds `auth sm sx` across it.

Reading a Blue Prince run with fself5:
* heartbeats continue with `trace` and `mblk` rising during exec: the loads are hooked and emulated; a
  later panic is post-exec, and the last `ev` lines show what was being paged in;
* heartbeats continue with `acquired` and `trace` flat while `[XO] sbl-load-multiple` prints: the loads
  bypass the lock after all (then compare segment flags against the -35 exit above);
* heartbeats stop right after a `multi emulated` event: the emulated copy itself is the fault.
