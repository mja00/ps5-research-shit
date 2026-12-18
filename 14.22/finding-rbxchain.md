# FloodWrite target cell — rbx preservation chain for pipe_read/pipe_write copy sink

**Target:** PS5 14.00 kernel (kernel.elf 14.22, base `0xffffffff80210000`, delta 0 vs 14.00).
**Question:** Which exact kstack/PCB cell controls the `rbx` value that `pipe_read`/`pipe_write`
dereference for their `copyout`/`copyin` *after the thread wakes from sleep* — i.e. where must
the GPU‑DMA write land to redirect the pipe pointer to a fake `pipe_buffer`?

---

## VERDICT  (confidence: HIGH — fully disassembly‑grounded)

**Answer is (b): a STACK SLOT, not `cpu_switch` pcb+0x30.**

The controlling cell is **`_sleep`'s own pushed‑`rbx` slot** on the parked thread's kstack.

- `_sleep` = `0xffffffff80e322f0` (the function `pipe_write`/`pipe_read` call at every sleep site).
- Its saved‑`rbx` slot holds the *original* `rbx` of the pipe function (= `wpipe` for write,
  `rpipe` for read), because `_sleep` pushes `rbx` **before** overwriting it with the lock arg.
- `_sleep`'s epilogue `pop rbx` @`0xffffffff80e3265f` is the **LAST** write to `rbx` before control
  returns to the pipe function's post‑sleep code, and the pipe function **never reloads** the pipe
  pointer — it assumes `rbx` is preserved. So `_sleep`'s slot is the sole deciding cell.

**`cpu_switch` pcb+0x30 is the WRONG target, twice over:**
1. Whatever `cpu_switch` restores into `rbx` from pcb+0x30 on resume is **overwritten** by the
   `pop rbx` in every outer frame it unwinds through (`sched_switch` → `mi_switch` →
   `sleepq_wait` → `_sleep`). The last of those, `_sleep`'s `pop rbx`, wins.
2. The value stored at pcb+0x30 is **not the pipe pointer** anyway — `sched_switch` sets
   `rbx = rdi = curthread` (`mov rbx,rdi` @`0xffffffff808c1dd0`) *before* calling `cpu_switch`, so
   pcb+0x30 holds the sleeping thread's own `td` pointer. (This explains the "0xffff93f6… heap ptr"
   seen at block+0x30 — it is the **`td`**, mis‑read as a pipe pointer.)

### Exact cell to GPU‑corrupt

> **The qword at `(saved_pipe_return_address_cell − 0x30)`** on the parked thread's kstack.
>
> Equivalently: **`RSP_SLEEP + 0x110`**, where `RSP_SLEEP` = the saved kernel `rsp`
> (= `cpu_switch` entry rsp = pcb+0x28), for the confirmed plain `sleepq_wait` path.

The `−0x30` anchor is **variant‑independent** (it depends only on `_sleep`'s own prologue); the
`+0x110` figure assumes the plain `sleepq_wait` chain, which both pipe sleeps actually take
(verified below).

With the observed `RSP_SLEEP` at frame offset **0x3558**, the controlling cell is at frame offset
**0x3668** — comfortably **inside** the 0x4000 GPU read/write window. The out‑of‑window PCB at
~0x4310 is **irrelevant to this technique.**

---

## Sub‑question 1 — does the pipe function reload the pointer after waking?  → NO.

Both functions keep the pipe pointer live in `rbx` across `_sleep` and use it directly in the copy.

**pipe_write `0xffffffff80a10760`** — `rbx = wpipe`:
```
0xffffffff80a1076c  push rbx                 ; save CALLER's rbx (not wpipe)
0xffffffff80a10783  mov  rbx, r15            ; rbx = pipepair
0xffffffff80a10788  mov  rbx, [r15+0xe0]     ; rbx = wpipe   (the only load of wpipe)
... sleep loop ...
0xffffffff80a107fa  call _sleep              ; lock wait   -> ret 0x80a107ff
0xffffffff80a10801  jz   0x80a107c0          ; on wake: loop back, next insn uses rbx:
0xffffffff80a107c0  mov  eax,[rbx+0xf0]       ; <-- rbx USED, NOT reloaded
0xffffffff80a109ba  call _sleep              ; space wait  -> ret 0x80a109bf
0xffffffff80a109d9  mov  eax,[rbx+0xf0]       ; <-- rbx USED, NOT reloaded
0xffffffff80a10a36  call _sleep              ; space wait  -> ret 0x80a10a3b
0xffffffff80a10a3f  mov  eax,[rbx+0xf0]       ; <-- rbx USED, NOT reloaded
... copy sink (NO reload of rbx anywhere above it) ...
0xffffffff80a10b24  mov  edi,[rbx+0x04]       ; pipe_buffer.in
0xffffffff80a10b27  add  rdi,[rbx+0x10]       ; + pipe_buffer.buffer  => copyin dest
0xffffffff80a10b31  call uiomove (0x809916b0)
```

**pipe_read `0xffffffff80a10250`** — `rbx = rpipe`:
```
0xffffffff80a1025c  push rbx                 ; save CALLER's rbx
0xffffffff80a10261  mov  rbx, [rdi]          ; rbx = rpipe (pipepair base; only load)
0xffffffff80a102da  call _sleep              ;            -> ret 0x80a102df
0xffffffff80a102e6  dec  dword [rbx+0xf4]     ; <-- rbx USED, NOT reloaded
... copy sink ...
0xffffffff80a10405  mov  edi,[rbx+0x08]       ; pipe_buffer.out
0xffffffff80a10408  add  rdi,[rbx+0x10]       ; + pipe_buffer.buffer => copyout src
0xffffffff80a10456  mov  qword [rbx+0x04],0   ; post‑copy zero‑write
```

Conclusion: `rbx` is **assumed callee‑saved across `_sleep`**. The value delivered by the sleep
chain's final `pop rbx` *is* the pointer dereferenced by the copy. Redirect that value → fake pipe.

---

## The full call chain and every rbx push/pop/reload

Call chain (both pipes, plain path):
`pipe_write / pipe_read → _sleep(0x80e322f0) → sleepq_wait(0x80e46f70) → sleepq_switch(0x80e46fd0)
→ mi_switch(0x80e32a30) → sched_switch(0x808c1db0) → cpu_switch(0x80459d60)`

`_sleep` dispatch picks the variant at `0xffffffff80e32565`; with `catch==0 && timo==0` it takes
`call 0xffffffff80e46f70` (plain `sleepq_wait`). Both pipe sleeps pass `edx=0x104c`
(no `PCATCH`=0x100) and `r8=r9=0` (`sbt=pr=0`, no timeout) → **plain `sleepq_wait`**, confirmed.
`sleepq_switch` is reached, then **tail‑jumps** (not calls) into `mi_switch`.

| Function | addr | saves rbx? | prologue | epilogue rbx restore | rbx value it carries |
|---|---|---|---|---|---|
| pipe_write | 0x80a10760 | yes (caller's) | `push rbx` @0x80a1076c; `sub rsp,0x38` | after copy sink | **wpipe** (live in reg across sleep) |
| pipe_read  | 0x80a10250 | yes (caller's) | `push rbx` @0x80a1025c; `sub rsp,0x28` | after copy sink | **rpipe** (live in reg across sleep) |
| **_sleep** | **0x80e322f0** | **yes = PIPE PTR** | `push rbx` @0x80e322fc then `mov rbx,rsi` @0x80e3230f; `sub rsp,0x58` | **`pop rbx` @0x80e3265f (after `add rsp,0x58`) — LAST before pipe fn** | pushes **wpipe/rpipe**, then uses lock ptr |
| sleepq_wait | 0x80e46f70 | yes | `push rbp/r15/r14/rbx/rax` (−0x28) | `pop rbx` @0x80e46fb9 | lock/queue ptr (not pipe) |
| sleepq_switch | 0x80e46fd0 | yes | `push rbp/r15/r14/rbx/rax` (−0x28) | tears down then `jmp mi_switch` @0x80e4705c | not pipe |
| mi_switch | 0x80e32a30 | yes | `push rbp/r15/r14/r12/rbx` (−0x28, no sub) | `pop rbx` @0x80e32b3d | `edi`‑derived (not pipe) |
| sched_switch | 0x808c1db0 | yes | `push rbp/r15/r14/r13/r12/rbx` (−0x30); `sub rsp,0x18` | `pop rbx` @0x808c220a | **`rbx=rdi=curthread`** @0x808c1dd0 |
| cpu_switch | 0x80459d60 | PCB, not stack | saves to td_pcb | restore `mov rbx,[r8+0x30]` @0x80459f40 then `ret` | pcb+0x30 = **td** (from sched_switch) |

Only **`_sleep`** pushes the pipe pointer. Every inner frame carries a different value.

---

## Sub‑question 2 — does mi_switch's `pop rbx` (and the others) overwrite cpu_switch's restore?  → YES.

Resume order after the GPU/scheduler wakes the thread (innermost → outermost), each step the
**later** writer of `rbx`:

1. `cpu_switch` restore @`0x80459f38`:
   ```
   0xffffffff80459f38  mov rbp,[r8+0x20]
   0xffffffff80459f3c  mov rsp,[r8+0x28]      ; restores RSP_SLEEP of this thread
   0xffffffff80459f40  mov rbx,[r8+0x30]      ; rbx <- pcb+0x30  (= td, not pipe)
   0xffffffff80459f4c  ret                    ; -> [rsp]=pcb+0x28 target = 0x808c20f2
   ```
2. returns to `sched_switch` @`0x808c20f2` (the insn after `call r15`, `r15=cpu_switch`
   `0xffffffff808c20cb mov r15,[0x83b55278]`; `call r15` @`0x808c20ef`). `sched_switch` runs to its
   epilogue → **`add rsp,0x18; pop rbx` @`0x808c220a`** → `rbx` = sched_switch's saved slot.
   **pcb+0x30's value is now gone.**
3. returns to `mi_switch` @`0x80e32b24` → **`pop rbx` @`0x80e32b3d`** → rbx = mi_switch's slot.
4. returns to `sleepq_wait` @`0x80e46fa8` (the tail‑call means `mi_switch` returns straight here,
   skipping sleepq_switch's already‑torn‑down frame) → **`pop rbx` @`0x80e46fb9`**.
5. returns to `_sleep` → **`add rsp,0x58; pop rbx` @`0x80e3265f`** → rbx = `_sleep`'s slot = **PIPE PTR**.  ← LAST
6. returns to `pipe_write`/`pipe_read`; the copy sink uses `rbx` directly.

Therefore **`cpu_switch` pcb+0x30 is fully overwritten**; the **last** `pop rbx` (step 5,
`_sleep`) is what reaches the copy sink. Controlling cell = `_sleep`'s pushed `rbx`.

---

## Sub‑question 3 — exact stack slot and offset vs the sleeping rsp

Frame arithmetic, `R` = `_sleep` entry rsp (return addr to pipe fn sits at `[R]`):

```
_sleep     prologue push rbp,r15,r14,r13,r12,rbx (−0x30) + sub 0x58 (−0x58)
           rbx slot = [R−0x30];  calls sleepq_wait at rsp=R−0x88  → W=[R−0x90]
sleepq_wait push rbp,r15,r14,rbx,rax (−0x28);  calls sleepq_switch → SW=[W−0x30]
sleepq_switch push …(−0x28); TAIL‑JMP mi_switch after full teardown → M = SW = W−0x30
mi_switch  push rbp,r15,r14,r12,rbx (−0x28, no sub); calls sched_switch → S = M−0x30
sched_switch push 6 (−0x30)+sub 0x18 (−0x18); `call r15`(cpu_switch) → RSP_SLEEP = S−0x50
```
Collapsing: **`RSP_SLEEP = R − 0x140`**  ⇒  `R = RSP_SLEEP + 0x140`.

Kstack map (high → low address), offsets relative to `RSP_SLEEP` (= pcb+0x28 = saved rsp):

| frame offset (rel RSP_SLEEP) | contents |
|---|---|
| +0x140 `[R]` | **return addr → pipe fn** (.text: `0x80a107ff`/`0x80a109bf`/`0x80a10a3b` write, `0x80a102df` read) ← ANCHOR |
| +0x138…+0x118 | `_sleep` saved rbp,r15(=pipepair+0xe8),r14,r13,r12 |
| **+0x110 `[R−0x30]`** | **`_sleep` saved rbx = wpipe/rpipe  ← CELL TO CORRUPT** |
| +0xB8…+0x110 | `_sleep` 0x58 locals |
| +0xB0 `[W]` | return addr → `_sleep` (`0x80e325b0`) |
| +0x90 `[W−0x20]` | sleepq_wait saved rbx (lock/queue ptr) |
| +0x80 `[M]` | return addr → sleepq_wait (`0x80e46fa8`) |
| +0x58 `[M−0x28]` | mi_switch saved rbx |
| +0x50 `[S]` | return addr → mi_switch (`0x80e32b24`) |
| +0x20 `[S−0x30]` | sched_switch saved rbx (= curthread/td) |
| +0x00 `[RSP_SLEEP]` | return addr → sched_switch (`0x808c20f2`) = cpu_switch resume target |
| (td_pcb, top of kstack, OUT of window) | pcb+0x28=rsp, **pcb+0x30 = rbx = td (NOT pipe)**, pcb+0x38=resume RIP |

**Primary GPU‑write target:** `RSP_SLEEP + 0x110`  (= `_sleep`'s saved rbx).
**Robust locator (variant‑proof):** find the kstack qword whose value is a `.text` pointer into
the pipe fn (`0x80a107ff`/`0x80a109bf`/`0x80a10a3b`/`0x80a102df`); the controlling cell is the
qword **0x30 below** it. Overwrite it with the address of the fake `pipe`/`pipe_buffer`
(`[fake+0x04]=0`, `[fake+0x10]=target_kva`; read uses `[fake+0x08]` instead of `+0x04`).

---

## Reconciliation with the hardware observation

- Observed saved `rsp` (`RSP_SLEEP`) at frame offset **0x3558** ⇒ controlling cell at
  **0x3668**, and the `_sleep` return‑addr anchor at **0x3698** (should read a `0x80a1xxxx` value).
  Both are `< 0x4000` → **in the GPU window and writable.**
- The pipe‑pointer‑bearing blocks at **0x3858** (`RSP_SLEEP+0x300`) and **0x3a40**
  (`RSP_SLEEP+0x4e8`) sit **above** the `_sleep` frame — i.e. inside `pipe_write`'s own frame and
  its syscall callers (`dofilewrite`/`sys_write`). Those hold live copies of the *pipepair*
  (`r15=pipepair+0xe8`) and the saved `rdi`/file arg, **not** the `rbx` consumed by the copy sink.
  Their `+0x38` `.text 0x808c4614` is a plain scheduler `.data` store
  (`mov word [0x83b55090],cx`), **not** a `cpu_switch` resume RIP — so these are scheduler/caller
  data, not our thread's context‑save blocks. **Corrupting 0x3858/0x3a40 does NOT redirect the copy.**
- The "0xffff93f6… heap ptr at block+0x30" matching `cpu_switch` PCB layout
  (`+0x20=rbp,+0x28=rsp,+0x30=rbx,+0x38=RIP`) is the thread's **`td`** (sched_switch's
  `rbx=curthread`), not the pipe — another reason pcb+0x30 is the wrong cell.

---

## pipe_read vs pipe_write

Identical register‑preservation structure and identical `_sleep` call. Same controlling cell
(`_sleep` saved rbx = `RSP_SLEEP+0x110` = anchor−0x30). Differences are only in the *value* and the
copy offsets:
- write: `rbx=wpipe`; copyin dest `= [rbx+0x10] + [rbx+0x04]` (`buffer + in`).
- read:  `rbx=rpipe`; copyout src  `= [rbx+0x10] + [rbx+0x08]` (`buffer + out`); zero‑write `[rbx+0x04]=0`.
Fake‑pipe layout must satisfy whichever path is parked (write uses `+0x04`, read uses `+0x08`,
both use `+0x10` as the kernel buffer VA, and `+0x0c`/`+0x00` as size/count gates).

---

## Caveats / open items
- `+0x110` is exact for the plain `sleepq_wait` chain, which both pipe sleeps provably take
  (`catch=0`, `timo=0`). If a future path sets `PCATCH`/timeout, the numeric offset shifts (the
  intermediate frames change) but the controlling cell is still `_sleep`'s saved rbx; use the
  **return‑address anchor (−0x30)**, which is immune to the variant.
- Frame sizes assume no transient `push`/`sub rsp` in the bodies of `_sleep`, `mi_switch`,
  `sched_switch` between prologue and the relevant call. Verified by each epilogue matching its
  prologue exactly (`add rsp,<n>` + symmetric pops; `sched_switch` and `mi_switch` have no extra
  net stack adjustment to the switch call site).
- Addresses are slide‑0 (14.22 == 14.00 per CLAUDE.md); all are `base + offset`, base
  `0xffffffff80210000`. On hardware, `RSP_SLEEP` is read from the dump (pcb+0x28 / the
  `0x808c20f2`‑bearing cell), then `+0x110` or anchor−0x30 locates the write target.

## Next step
Point FloodWrite at **`RSP_SLEEP + 0x110`** (locate via the `0x80a1xxxx` return‑addr anchor − 0x30,
≈ frame offset 0x3668, in‑window). Overwrite with the fake‑pipe pointer. Do **not** touch
`cpu_switch` pcb+0x30 (out of window, holds `td`, and is overwritten on unwind).
