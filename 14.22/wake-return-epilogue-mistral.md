# Wake-return epilogue: complete stack-offset cross-check

Target: `14.22/kernel.elf`, read-only static RE. Unslid VAs below are 14.22 addresses; running VAs are `VA+SLIDE`. `S` is the cpu_switch saved-RA slot: the final ROP `ret` at `0xffffffff8049974b` consumes `[S]=0xffffffff80e32b24+SLIDE`, and the later natural `ret` at `0xffffffff80e32b52` consumes `[S+0x30]`.

For the current probe, `WOFF=0x34b8`, so the original qword for any frame offset `off` is available in the existing 0x40000-byte DMA capture as:

```text
orig(off) = qword [DST + 0x34b8 + off]       // use the appropriate dword/word width for sub-qword locals
```

No console was fired and no probe file was modified.

## Verdict

1. **`[S+0x30..S+0x80]` is not the complete wake-return frame.** The normal select wake reads parked state below the window at `[S+0x00..S+0x28]` and far above it through `[S+0x88..S+0x578]`. There are **three** stack-canary checks on the normal C return path, at `[S+0x2d8]`, `[S+0x328]`, and `[S+0x438]`, followed by the assembly `sysretq` trapframe reads through `[S+0x578]`.
2. **The current plant nevertheless does not clobber those outer slots.** The present ENTRY DMA writes only 0x10 bytes at `[S+0x30..S+0x3f]`; the BODY DMA writes 0x2f0 bytes at `[S-0x400..S-0x111]`; the ROP restore writes 11 qwords at `[S+0x30..S+0x87]`. Thus, **if the reclaimed page is an intact parked-select frame, the present write spans do not explain the panic as a missing outer-slot restore**.
3. **The CLEAN gate does not prove that intact-frame premise.** It checks only `[S]` and `[S+0x80]`. Garbage in `[S+0x10]`, `[S+0x60]`, the outer return addresses, frame pointers, canaries, or user trapframe would still pass that gate. The first high-value checks are the return/frame-pointer chains below and especially **`[S+0x60]==TD`**: the ROP body dereferences `[S+0x60]` as `TD` *before* the restore runs.
4. Therefore the defensible conclusion is: **the restore range is sufficient only for the slots intentionally clobbered by the current plant, conditional on every other slot remaining pristine. It is not a complete frame-restoration scheme. For this panic, inspect reclaim/frame integrity and plant mapping rather than blindly lengthening the restore.**

## 1. Pivot semantics: two different `pop rsp; ret` uses

The actual gadget is confirmed at `0xffffffff8049974a`:

```asm
0xffffffff8049974a  5c       pop rsp
0xffffffff8049974b  c3       ret
```

`0xffffffff80e4603a` is **not** this gadget; decoding from that address starts with `11 e9` (`adc ecx,ebp`). The supplied beacon values also resolve exactly to the real gadget: gate saved-RIP `0xffffffffd711f414` minus `0xffffffff80e32b24` gives `SLIDE=0x562ec8f0`, and `0xffffffff8049974a+SLIDE=0xffffffffd678603a`, the reported `WBUF[0]`.

The two uses must not be conflated:

| Use | Before `pop rsp` | Value popped into RSP | Following `ret` |
|---|---|---|---|
| ENTRY `[S+0x30]`, reached by `ret` at `0xffffffff80e32b52` | `rsp=S+0x38` | `[S+0x38]=C=S-0x400` | reads `[C]=BODY[0]`; `rsp=C+8` |
| Final BODY `G_POPRSP,SVA_MAGIC` | `rsp` points at the `SVA_MAGIC` cell | `S` | reads `[S]=0xffffffff80e32b24+SLIDE`; `rsp=S+8` |

So **the ENTRY pop-rsp does not land at `S`; it lands at `C`. Only the final BODY pop-rsp lands exactly at `S`**, and its following `ret` leaves `rsp=S+8`. This is internally consistent with `G_LEARAX` at BODY[0]: with `rsp=C+8`, `lea rax,[rsp+8]` produces `C+0x10=S-0x3f0`; adding `0x450` then addresses `[S+0x60]` for the TD fetch.

## 2. Normal select path used for the offset derivation

The native sysent proof selects the correct wrapper (not the slot-522 timeout variant):

```text
sysent base 0xffffffff810a20c0, stride 0x30, sy_call at +8
slot 93 entry 0xffffffff810a3230: narg=5, sy_call=0xffffffff8046dcb8
0xffffffff8046dcb8: jmp 0xffffffff806f74e0       // sys_select_copyin_args
slot 522 entry 0xffffffff810a82a0: narg=6, sy_call=0xffffffff8046e070
0xffffffff8046e070: jmp 0xffffffff806f63f0       // different wrapper, not select(2)
```

The second sysent at `0xffffffff810aa950` has the same slot-93 thunk at `0xffffffff810abac8`.

The normal infinite-timeout select chain is:

```text
0xffffffff806f74e0 sys_select_copyin_args
  -> 0xffffffff806f6580 kern_select
     -> 0xffffffff8094c500 seltdwait       (call at 0xffffffff806f6f88; NULL timeout takes the rdx=-1 branch at 0xffffffff806f6f42/0xffffffff806f6f7c)
        -> 0xffffffff80e47100 sleepq_wait_thread_resume_status
           -> 0xffffffff80e47180 sleepq_catch_signals
              -> 0xffffffff80e46fd0 sleepq_wait_block_thread_switch
                 -> tail jmp 0xffffffff80e32a30 sched_mi_switch_accounting at 0xffffffff80e4705c
                    -> call 0xffffffff808c1db0 thread_switch_to_next at 0xffffffff80e32b1f
```

The post-wake normal return chain derived below is:

```text
[S]      = 0xffffffff80e32b24+SLIDE
[S+0x30] = 0xffffffff80e472c7+SLIDE       // 0xffffffff80e473da is the alternate call-site RA
[S+0x80] = 0xffffffff80e4710c+SLIDE
[S+0xa0] = 0xffffffff8094c6a2+SLIDE
[S+0x100]= 0xffffffff806f6f8d+SLIDE
[S+0x310]= 0xffffffff806f755d+SLIDE
[S+0x360]= 0xffffffff805f8a76+SLIDE       // native sy_call return
[S+0x470]= 0xffffffff8045fbc4+SLIDE       // assembly dispatcher return
```

The native `sy_call` site is explicit: `0xffffffff805f8a50` loads the current sysent entry from `[rbp-0x80]`, `0xffffffff805f8a54` loads `r12=[rax+8]` (`sy_call`), and `0xffffffff805f8a73` executes `call r12`, whose return address is `0xffffffff805f8a76`. The only direct caller of the native dispatcher is `0xffffffff8045fbbf call 0xffffffff805f8460`, with return address `0xffffffff8045fbc4`.

## 3. Complete parked-frame unwind set

“Required original” means the value that must survive if that slot was clobbered. For register/local state without a universal constant, the required value is exactly `orig(offset)` from the pre-plant DMA capture. New post-wake call frames are separated in §5; they do not need parked-frame restoration.

### 3.1 `sched_mi_switch_accounting` resume and `sleepq_catch_signals`

Normal `pc_deadthread==0` path:

```asm
0xffffffff80e32b24  mov rdi, qword gs:[0x18]
0xffffffff80e32b2d  test rdi, rdi
0xffffffff80e32b30  jz  0xffffffff80e32b4a
0xffffffff80e32b4a  pop rbx                 ; [S+0x08]
0xffffffff80e32b4b  pop r12                 ; [S+0x10]
0xffffffff80e32b4d  pop r14                 ; [S+0x18]
0xffffffff80e32b4f  pop r15                 ; [S+0x20]
0xffffffff80e32b51  pop rbp                 ; [S+0x28]
0xffffffff80e32b52  ret                     ; [S+0x30], rsp becomes S+0x38
0xffffffff80e472c7  jmp 0xffffffff80e473bd
0xffffffff80e473bd  mov eax, r12d            ; consumes C.r12d from [S+0x10]
0xffffffff80e473c0  add rsp, 0x18            ; skips [S+0x38],[S+0x40],[S+0x48]
0xffffffff80e473c4  pop rbx                 ; [S+0x50]
0xffffffff80e473c5  pop r12                 ; [S+0x58]
0xffffffff80e473c7  pop r13                 ; [S+0x60]
0xffffffff80e473c9  pop r14                 ; [S+0x68]
0xffffffff80e473cb  pop r15                 ; [S+0x70]
0xffffffff80e473cd  pop rbp                 ; [S+0x78]
0xffffffff80e473ce  ret                     ; [S+0x80], rsp becomes S+0x88
```

| Offset | Consumer | Required original / observation | In restore window? |
|---|---|---|---|
| `S+0x00` | final ROP `ret` | `0xffffffff80e32b24+SLIDE`; CLEAN checks this | **No, below** |
| `S+0x08` | `pop rbx` at `0xffffffff80e32b4a` | C.rbx (C sets it to TD at `0xffffffff80e4719b`); replaced at `0xffffffff80e473c4` before a deref on the `0x80e472c7` path | **No, below** |
| `S+0x10` | `pop r12`, then `mov eax,r12d` at `0xffffffff80e473bd` | **C.r12/C status**, not D.r12; low 32 bits become the sleepq return value | **No, below** |
| `S+0x18` | `pop r14` | C.r14 (sleepq hash pointer); replaced at `0xffffffff80e473c9` | **No, below** |
| `S+0x20` | `pop r15` | C.r15 (C's first argument/wchan from `0xffffffff80e47191`); replaced at `0xffffffff80e473cb` | **No, below** |
| `S+0x28` | `pop rbp` | **C.rbp=`S+0x78`**; also the value currently used to derive `S=bb(0x34e0)-0x78` | **No, below** |
| `S+0x30` | `ret` at `0xffffffff80e32b52` | normally `0xffffffff80e472c7+SLIDE`; alternate `0xffffffff80e473da+SLIDE` | yes |
| `S+0x38,0x40,0x48` | `add rsp,0x18` | skipped, never loaded on this unwind; `[S+0x40]=0xc0de` marker is therefore harmless | yes |
| `S+0x50` | `pop rbx` at `0xffffffff80e473c4` | D.rbx at the C call (0x20 on the infinite-select path); overwritten by `mov ebx,eax` at `0xffffffff80e4710c` before use | yes |
| `S+0x58` | `pop r12` at `0xffffffff80e473c5` | D.r12 = seltdwait's wchan pointer; distinct from C status at `[S+0x10]` | yes |
| `S+0x60` | `pop r13` at `0xffffffff80e473c7` | **D.r13=TD=`*(gs:0)`** | yes |
| `S+0x68` | `pop r14` at `0xffffffff80e473c9` | D.r14 = seltdwait sellock depth, commonly 0; zeroed at `0xffffffff80e4712e`, while the caller's depth is separately restored from `[S+0x90]` | yes |
| `S+0x70` | `pop r15` at `0xffffffff80e473cb` | D.r15 = seltdwait callback result (`rax` from `0xffffffff8094c673`), later passed as `rsi` to the teardown call at `0xffffffff8094c71f/0xffffffff8094c722` | yes |
| `S+0x78` | `pop rbp` at `0xffffffff80e473cd` | **D.rbp=`S+0x98`**; the wrapper does not use rbp-relative locals before its own `pop rbp` at `0xffffffff80e4716f` | yes |
| `S+0x80` | `ret` at `0xffffffff80e473ce` | `0xffffffff80e4710c+SLIDE` | yes |

The prologues prove why the two register sets differ: C saves D's registers at `[S+0x50..S+0x78]`; B tail-jumps to A after restoring C's registers, and A then saves C's registers at `[S+0x08..S+0x28]`.

### 3.2 `0xffffffff80e4710c` wrapper and seltdwait

```asm
0xffffffff80e4715e  call 0xffffffff806d03f0   ; pushes new RA [S+0x80]=0xffffffff80e47163
0xffffffff8094c6a2  ...                       ; target of the following wrapper ret
0xffffffff80e4716c  pop rbx                  ; [S+0x88]
0xffffffff80e4716d  pop r14                  ; [S+0x90]
0xffffffff80e4716f  pop rbp                  ; [S+0x98]
0xffffffff80e47170  ret                      ; [S+0xa0]=0xffffffff8094c6a2+SLIDE
```

| Offset | Consumer | Required original | In restore window? |
|---|---|---|---|
| `S+0x88` | wrapper `pop rbx` | seltdwait.rbx; **0x20** for the infinite-select path | **No, first qword above window** |
| `S+0x90` | wrapper `pop r14` | seltdwait.r14 = sellock recursion depth, commonly 0 | **No** |
| `S+0x98` | wrapper `pop rbp` | **seltdwait.rbp=`S+0xf8`** | **No** |
| `S+0xa0` | wrapper `ret` | `0xffffffff8094c6a2+SLIDE` | **No** |

Seltdwait's post-wake local accesses (`rbp=S+0xf8`) are exactly:

```text
[S+0xa8]  qword  0xffffffff8094c703  mov rax,[rbp-0x50]   ; original ABI/teardown pointer
[S+0xb4]  dword  0xffffffff8094c725  mov edi,[rbp-0x44]   ; original flags; 0 on this infinite path
[S+0xb8]  qword  0xffffffff8094c6f3  mov rdi,[rbp-0x40]   ; original seltd pointer
[S+0xcc]  dword  0xffffffff8094c6a2  mov [rbp-0x2c],eax   ; new post-wake return code
[S+0xcc]  dword  0xffffffff8094c73d  mov eax,[rbp-0x2c]   ; reads that new code
```

Its epilogue starts with `rsp=S+0xa8`:

```asm
0xffffffff8094c740  add rsp, 0x28            ; traverses [S+0xa8..S+0xc8]
0xffffffff8094c744  pop rbx                  ; [S+0xd0]
0xffffffff8094c745  pop r12                  ; [S+0xd8]
0xffffffff8094c747  pop r13                  ; [S+0xe0]
0xffffffff8094c749  pop r14                  ; [S+0xe8]
0xffffffff8094c74b  pop r15                  ; [S+0xf0]
0xffffffff8094c74d  pop rbp                  ; [S+0xf8] = S+0x308
0xffffffff8094c74e  ret                      ; [S+0x100]=0xffffffff806f6f8d+SLIDE
```

All of `[S+0xd0..S+0x100]` are **outside** the restore window. Required values are the captured kern_select register state, except `[S+0xf8]=S+0x308` and the return RA above.

### 3.3 `kern_select` cleanup, canary, and unwind

At entry to this stage `rbp=S+0x308` and `rsp=S+0x108`. The union of all post-wake cleanup branches in `0xffffffff806f6f8d..0xffffffff806f7412` reads these **pre-existing local offsets** (a conservative superset of the particular pipe-fd path):

```text
S+0x118  S+0x120  S+0x128  S+0x130  S+0x138  S+0x140  S+0x148
S+0x150  S+0x158  S+0x170  S+0x178  S+0x180  S+0x188  S+0x194
S+0x198  S+0x1a0  S+0x1a8  S+0x1b0  S+0x1b8  S+0x1c0  S+0x1c8
S+0x2c8  S+0x2d8
```

Examples tying the set to instructions include `[S+0x1a0]` at `0xffffffff806f6fa7` (`mov rax,[rbp-0x168]`), `[S+0x178]` at `0xffffffff806f6fb5` (`mov [rbp-0x190],rcx`), `[S+0x158]` at `0xffffffff806f73d1` (`mov rdi,[rbp-0x1b0]`), and `[S+0x2c8]` at `0xffffffff806f7026` (`lea r14,[rbp-0x40]`). Any location read before being rewritten needs `orig(offset)`; locations first written by post-wake cleanup are new state and need no restore.

The canary and final unwind are explicit:

```asm
; prologue: r13 = 0xffffffff83b5c310+SLIDE; [rbp-0x30] = [r13]
0xffffffff806f73f0  mov rax, qword [r13]
0xffffffff806f73f4  cmp rax, qword [rbp-0x30]    ; [S+0x2d8]
0xffffffff806f73f8  jnz 0xffffffff806f74ca
0xffffffff806f7401  add rsp, 0x1d8               ; from S+0x108 to S+0x2e0
0xffffffff806f7408  pop rbx                      ; [S+0x2e0]
0xffffffff806f7409  pop r12                      ; [S+0x2e8]
0xffffffff806f740b  pop r13                      ; [S+0x2f0]
0xffffffff806f740d  pop r14                      ; [S+0x2f8]
0xffffffff806f740f  pop r15                      ; [S+0x300]
0xffffffff806f7411  pop rbp                      ; [S+0x308] = S+0x358
0xffffffff806f7412  ret                          ; [S+0x310]=0xffffffff806f755d+SLIDE
0xffffffff806f74ca  call 0xffffffff80909b60      ; canary failure
0xffffffff806f74cf  ud2
```

Thus the complete `add rsp` traversal is the qword grid **`[S+0x108..S+0x2d8]`**, and the saved-register/RA reads are **`[S+0x2e0..S+0x310]`**. Every one is outside `[S+0x30..S+0x80]`. The required canary qword is `qword [0xffffffff83b5c310+SLIDE]`; required frame pointer is `[S+0x308]=S+0x358`; other saved registers use `orig(offset)`.

### 3.4 `sys_select_copyin_args` canary and unwind

Here `rbp=S+0x358`, with `rsp=S+0x318` on return from `kern_select`:

```asm
0xffffffff806f755d  mov rcx, qword [r13]
0xffffffff806f7561  cmp rcx, qword [rbp-0x30]    ; [S+0x328]
0xffffffff806f7565  jnz 0xffffffff806f7576
0xffffffff806f7567  add rsp, 0x18                ; traverses [S+0x318..S+0x328]
0xffffffff806f756b  pop rbx                      ; [S+0x330]
0xffffffff806f756c  pop r12                      ; [S+0x338]
0xffffffff806f756e  pop r13                      ; [S+0x340]
0xffffffff806f7570  pop r14                      ; [S+0x348]
0xffffffff806f7572  pop r15                      ; [S+0x350]
0xffffffff806f7574  pop rbp                      ; [S+0x358] = S+0x468
0xffffffff806f7575  ret                          ; [S+0x360]=0xffffffff805f8a76+SLIDE
0xffffffff806f7576  call 0xffffffff80909b60      ; canary failure
0xffffffff806f757b  ud2
```

All are outside the restore window. Required values are:

```text
[S+0x328] = qword [0xffffffff83b5c310+SLIDE]
[S+0x340] = 0xffffffff83b5c310+SLIDE             ; wrapper r13 used by the check
[S+0x358] = S+0x468
[S+0x360] = 0xffffffff805f8a76+SLIDE
[S+0x330,0x338,0x348,0x350] = orig(offset)        ; dispatcher's saved register state
```

### 3.5 Native dispatcher post-handler locals, canary, and final C `ret`

The native dispatcher prologue at `0xffffffff805f8460` is `push rbp; mov rbp,rsp; push r15,r14,r13,r12,rbx; sub rsp,0xd8`. At the `sy_call` its `rbp=S+0x468` and `rsp=S+0x368`.

Post-wake local accesses outside the window are:

```text
[S+0x36c] dword  0xffffffff805f897e  cmp dword [rbp-0xfc],0
[S+0x370]        0xffffffff805f8b04  lea r14,[rbp-0xf8]       ; alternate post path
[S+0x380] dword  0xffffffff805f8b2a  mov dword [rbp-0xe8],5  ; new write
[S+0x388] dword  0xffffffff805f8b34  mov dword [rbp-0xe0],2  ; new write
[S+0x398] qword  0xffffffff805f8b52  mov [rbp-0xd0],rax      ; new write
[S+0x3d0] byte   0xffffffff805f8b23  or byte [rbp-0x98],1    ; read/modify/write
[S+0x3e0]        0xffffffff805f8996  lea rdx,[rbp-0x88]       ; syscall-args frame pointer
[S+0x3e0]        0xffffffff805f8ad4  lea rdi,[rbp-0x88]
[S+0x3e8] qword  0xffffffff805f8ae3  mov rsi,[rbp-0x80]       ; current sysent entry pointer
[S+0x438] qword  0xffffffff805f89d4  cmp rax,[rbp-0x30]       ; canary
```

The normal final C epilogue is:

```asm
0xffffffff805f89ca  lea rax, [0xffffffff83b5c310]
0xffffffff805f89d1  mov rax, qword [rax]
0xffffffff805f89d4  cmp rax, qword [rbp-0x30]    ; [S+0x438]
0xffffffff805f89d8  jnz 0xffffffff805f8b8b
0xffffffff805f89de  add rsp, 0xd8                ; traverses [S+0x368..S+0x438]
0xffffffff805f89e5  pop rbx                      ; [S+0x440]
0xffffffff805f89e6  pop r12                      ; [S+0x448]
0xffffffff805f89e8  pop r13                      ; [S+0x450]
0xffffffff805f89ea  pop r14                      ; [S+0x458]
0xffffffff805f89ec  pop r15                      ; [S+0x460]
0xffffffff805f89ee  pop rbp                      ; [S+0x468]
0xffffffff805f89ef  ret                          ; [S+0x470]=0xffffffff8045fbc4+SLIDE
0xffffffff805f8b8b  call 0xffffffff80909b60      ; canary failure
0xffffffff805f8b90  ud2
```

The complete local traversal is **`[S+0x368..S+0x438]`**, followed by saved-state reads **`[S+0x440..S+0x470]`**, all outside the restore window. Required canary value is `qword [0xffffffff83b5c310+SLIDE]`; `[S+0x470]` is `0xffffffff8045fbc4+SLIDE`; other live locals/saved registers require `orig(offset)`.

### 3.6 Assembly return to userland

After the final C `ret`, `rsp=S+0x478`. The assembly at `0xffffffff8045fbab` had saved exactly this `rsp` to `td+0x460`, which independently confirms the frame-base derivation. The normal fast path reaches:

```asm
0xffffffff8045fbf7  test dword [rsp+0x88], 8     ; [S+0x500]
0xffffffff8045fc02  je  0xffffffff8045fce0
; optional MSR branch reads [S+0x518,0x520,0x528,0x530,0x538,0x540,0x548,0x550]
0xffffffff8045fce0  mov rdi, qword [rsp]         ; [S+0x478]
0xffffffff8045fce4  mov rsi, qword [rsp+0x08]    ; [S+0x480]
0xffffffff8045fce9  mov rdx, qword [rsp+0x10]    ; [S+0x488]
0xffffffff8045fcee  mov rax, qword [rsp+0x30]    ; [S+0x4a8]
0xffffffff8045fcf3  mov r11, qword [rsp+0xf8]    ; [S+0x570] = user RFLAGS
0xffffffff8045fcfb  mov rcx, qword [rsp+0xe8]    ; [S+0x560] = user RIP
0xffffffff8045fd03  mov rsp, qword [rsp+0x100]   ; [S+0x578] = user RSP
0xffffffff8045fd14  swapgs
0xffffffff8045fd17  sysretq
```

The separate `td+0xe4 & 0x10800` branch at `0xffffffff8045fbf1` goes through `0xffffffff8045fd1a call 0xffffffff806f3290` and back to `0xffffffff8045fbc4`; that is the alternate trap-return path, not the ordinary fast `sysretq` path derived here.

These are all parked trapframe state and all are outside the restore window. Required values are the original user register/RIP/RSP/RFLAGS qwords from `orig(offset)`, plus the original MSR qwords if the `[S+0x500]` bit-3 branch is taken. Corruption here can survive every C epilogue and still panic/fault at `sysretq`.

## 4. Canary and callee-saved-register answers

### Canary checks

| Frame | Slot | Check | Failure |
|---|---:|---|---|
| `kern_select` | `S+0x2d8` | `0xffffffff806f73f0..0xffffffff806f73f8` | call `0xffffffff80909b60` at `0xffffffff806f74ca`, `ud2` at `0xffffffff806f74cf` |
| `sys_select_copyin_args` | `S+0x328` | `0xffffffff806f755d..0xffffffff806f7565` | call at `0xffffffff806f7576`, `ud2` at `0xffffffff806f757b` |
| native dispatcher | `S+0x438` | `0xffffffff805f89ca..0xffffffff805f89d8` | call at `0xffffffff805f8b8b`, `ud2` at `0xffffffff805f8b90` |

`0xffffffff80909b60` is the stack-overflow panic routine (`cpumode_stack_overflow_panic` in the local name map); `0xffffffff80909b90` initializes the guard at `0xffffffff83b5c310` using `rdrand`. None of these three slots is in `[S+0x30..S+0x80]`.

### Where callee-saved registers come from

| Register | Inside `[S+0x30..S+0x80]` | Outside that must also remain pristine |
|---|---|---|
| C/A-stage rbx,r12,r14,r15,rbp | D-stage copies at `S+0x50,0x58,0x68,0x70,0x78` | C-stage copies at `S+0x08,0x10,0x18,0x20,0x28` |
| r13 | **`S+0x60`**, popped at `0xffffffff80e473c7` | seltdwait's caller r13 is later popped from `S+0xe0` |
| wrapper rbx,r14,rbp | none | `S+0x88,0x90,0x98` |
| seltdwait rbx,r12,r13,r14,r15,rbp | none | `S+0xd0,0xd8,0xe0,0xe8,0xf0,0xf8` |
| kern_select saved registers | none | `S+0x2e0,0x2e8,0x2f0,0x2f8,0x300,0x308` |
| sys_select saved registers | none | `S+0x330,0x338,0x340,0x348,0x350,0x358` |
| native dispatcher saved registers | none | `S+0x440,0x448,0x450,0x458,0x460,0x468` |

**r13 is genuinely consumed.** In addition to the natural `pop r13` at `0xffffffff80e473c7`, the current BODY's Phase C explicitly computes `rax=*(S+0x60)` and then dereferences `TD+0x140`. Therefore `[S+0x60]` must contain TD **before the BODY starts**, not merely be restored later. On the natural path, seltdwait resumes with that r13; its conditional post-signal path dereferences `[r13+0x08]` at `0xffffffff8094c6ae` and `[r13+0xec]` at `0xffffffff8094c6bb`.

## 5. New post-wake call frames versus parked state

The direct call-pushed RA slots on the normal return path are:

| Call site | New RA slot and value | Why no parked restore is needed |
|---|---|---|
| `0xffffffff80e4715e call 0xffffffff806d03f0` | `[S+0x80]=0xffffffff80e47163` | C already consumed the old `[S+0x80]`; unlock's prologue then writes `[S+0x78,0x70,0x68,0x60,0x58]` after C consumed them |
| seltdwait post-wake calls at `0xffffffff8094c6a5`, `0xffffffff8094c6e9`, `0xffffffff8094c722`, `0xffffffff8094c738` | `[S+0xa0]` with each call's next-IP | wrapper already returned through the old `[S+0xa0]` |
| kern_select cleanup calls, e.g. `0xffffffff806f6f99`, `0xffffffff806f701c` | `[S+0x100]` with each next-IP | seltdwait already returned through the old `[S+0x100]` |
| native dispatcher `0xffffffff805f89a3 call 0xffffffff805f8bf0` | `[S+0x360]=0xffffffff805f89a8` | sys_select already returned through the old `[S+0x360]` |
| return helper `0xffffffff805f8c50 call 0xffffffff806f30a0 userret` | `[S+0x310]=0xffffffff805f8c55` | kern_select already returned; this reuses its old frame area |
| userret calls, first at `0xffffffff806f30b5` | `[S+0x2d8]=0xffffffff806f30ba` and subsequent next-IPs | kern_select and its canary check have already completed |

The return helper prologue at `0xffffffff805f8bf0` reuses `[S+0x318..S+0x360]`; its normal `0xffffffff805f8ecc` epilogue pops `[S+0x330,0x338,0x340,0x348,0x350,0x358]` and rets through `[S+0x360]` to `0xffffffff805f89a8`. The branch to `0xffffffff805f8ecc` is the normal one: `0xffffffff80d2f990` returns `(dword [0xffffffff81b1be0c]==4)`, the ELF dword is 1, and therefore the `jz` at `0xffffffff805f8ead` is taken. `userret` at `0xffffffff806f30a0` reuses `[S+0x2e0..S+0x310]`; its normal `0xffffffff806f317e..0xffffffff806f3186` path pops `[S+0x2e8,0x2f0,0x2f8,0x300,0x308]` and rets through `[S+0x310]`. These are **new frames constructed after the wake**, not additional parked qwords that the pre-fire restore must supply. Recursive callee-local frames likewise grow below the listed call-pushed RA slots and are initialized by the callees.

For completeness, the nonzero-`pc_deadthread` branch at `0xffffffff80e32b32` pops the same `[S+0x08..S+0x28]`, then jumps to `0xffffffff80dbbb40` with `rsp=S+0x30`. That routine writes a new frame at `[S+0x28,0x20,0x18]`, pushes a call RA at `[S+0x10]`, and tail-enters the unlock path before rejoining the C unwind through `[S+0x30]`. It changes no conclusion about the restore window; it is not the ordinary select-wake branch.

## 6. Current plant/write-span comparison

Static counting of the current arrays in `dce_cap62.js` gives `ENTRY.length=2` and `BODY.length=94`:

| Writer | Target | Exact span | Relation to restore window |
|---|---|---|---|
| ENTRY DMA (`CMDW`) | `P+WOFF+0x30` | 0x10 bytes, `[S+0x30..S+0x3f]` | clobbers only saved0/saved1 |
| BODY DMA (`CMDW2`) | `P+WOFF-0x400` | 0x2f0 bytes, `[S-0x400..S-0x111]` | entirely below S; exclusive end `S-0x110` |
| StableEpilogue ROP | GST loop from `rax=S-0x30`, `[rax+0x60]` | 11 qwords, `[S+0x30..S+0x87]` | last qword is `[S+0x80..S+0x87]`; first outer qword is `S+0x88` |

The beacon's `restores=12` is `nr=12` placeholders: ten `SAVEDk` values (k=0,1,3..10), plus `SVA_MAGIC` and `SVA_M30_MAGIC`. It is **not** twelve restored frame qwords. There are eleven GST frame writes because k=2 is replaced by the skipped `0xc0de` marker. The current template gate requires only `nc!=0 && nr!=0`, not the exact full-template counts `nc==1 && nr==12`; the observed `nr=12` is the expected full count.

### Frame-validation chain for the next static/capture cross-check

These values are all readable from the existing DMA capture and provide a much stronger CLEAN test than the current two qwords:

```text
[S+0x28] = S+0x78       [S+0x78] = S+0x98       [S+0x98] = S+0xf8
[S+0xf8] = S+0x308      [S+0x308] = S+0x358     [S+0x358] = S+0x468

[S+0x00] = 0xffffffff80e32b24+SLIDE
[S+0x30] = 0xffffffff80e472c7+SLIDE             // or captured alternate 0xffffffff80e473da
[S+0x80] = 0xffffffff80e4710c+SLIDE
[S+0xa0] = 0xffffffff8094c6a2+SLIDE
[S+0x100]= 0xffffffff806f6f8d+SLIDE
[S+0x310]= 0xffffffff806f755d+SLIDE
[S+0x360]= 0xffffffff805f8a76+SLIDE
[S+0x470]= 0xffffffff8045fbc4+SLIDE
[S+0x60] = TD
[S+0x2d8] = [S+0x328] = [S+0x438] = stack guard
```

**Final determination:** the complete wake path touches substantial state outside `[S+0x30..S+0x80]`; the range is not intrinsically sufficient. But the current ENTRY/BODY/ROP write spans leave that outer state untouched. Consequently, an outer-slot panic requires a bad reclaim, an out-of-span DMA/ROP write, or a wrong `S`/mapping—not merely the absence of additional restore entries. Validate the chains above and the actual post-plant readback before attributing the panic to frame-range completeness.
