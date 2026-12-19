# Wake-return epilogue — complete kstack touch map (14.22 `kernel.elf`, .text == 14.00)

Static RE only. Unslid base `0xffffffff80210000`. All addresses unslid unless marked `+slide`.
Target: the kstack slots the **natural select() wake-return** reads/writes, relative to the
StableEpilogue frame base **S** (= the slot holding `0x80e32b24+slide`).

---

## VERDICT

**`[S+0x30 .. S+0x80]` (11 qwords) is COMPLETE and SUFFICIENT.** It is *exactly*
`sleepq_catch_signals`' entire stack frame — its 3 locals, its 6 saved callee-saved registers, and
its return address — nothing more, nothing less. Restoring those 11 qwords fully repairs every
slot the pivot's blast radius can reach.

The wake-return path **does** read many slots outside the window (`[S-0x50 .. S-0x08]`,
`[S .. S+0x28]`, `[S+0x88 .. S+0x100]`, and upward), but **none of them is written by the current
plant geometry**, and the ones below `S` are provably **dead** (every value popped there is
overwritten before any use). So a missing-restore / frame-scope bug is **REFUTED** as the panic
cause.

Confidence: **high** — the model is independently confirmed on-console by three values in the fire
log (see §2.1).

The panic therefore lies in **plant mapping / body-input correctness**, not in the restore set.
The single highest-value in-scope defect I found is **`TD = *(S+0x60)` is caller-dependent**
(§6.1) — a wrong caller makes it a small integer, and the body's first `mov rax,[rax]` then faults
with IF=0 while holding the spin thread-lock → instant panic, console dark, no beacon. That is an
exact match for the observed symptom. A one-constant change to `TD = *(S+0x08)` makes it
path-independent (§6.1 fix).

---

## 1. The call chain that owns this stack

```
sys_select → kern_select → seltdwait → _cv_wait_sig (0x8094c500)
   → sleepq_wait_sig (0x80e47100)
      → sleepq_catch_signals (0x80e47180)
         → sleepq_switch (0x80e46fd0)   [tail-jmp]
            → mi_switch (0x80e32a30)
               → sched_switch (0x808c1db0)
                  → cpu_switch (0x80459d60)   ← thread parks here
```

Proof of each edge:

```
0x80e4705c  e9 cf b9 fe ff   jmp  0xffffffff80e32a30     ; sleepq_switch TAIL-JMPs to mi_switch
0x80e4704b  bf 04 01 00 00   mov  edi, 0x104             ;   mi_switch(flags=0x104,
0x80e47050  31 f6            xor  esi, esi               ;             newtd=NULL)
0x80e47052  48 83 c4 08      add  rsp, 8
0x80e47056  5b 41 5e 41 5f 5d  pop rbx/r14/r15/rbp        ; frame fully unwound BEFORE the jmp
```
Because `sleepq_switch` tail-jumps, **`mi_switch`'s `ret` returns to `sleepq_catch_signals`**, not
to `sleepq_switch`. That is why `[S+0x30] = 0x80e472c7` (the insn after
`0x80e472c2 call 0x80e46fd0`).

```
0x80e32b1f  e8 8c f2 a8 ff   call 0xffffffff808c1db0     ; mi_switch -> sched_switch; RA = 0x80e32b24 = [S]
0x808c21af  e8 ac 7b b9 ff   call 0xffffffff80459d60     ; sched_switch -> cpu_switch; RA = 0x808c21b4
0x80e47107  e8 74 00 00 00   call 0xffffffff80e47180     ; sleepq_wait_sig -> sleepq_catch_signals; RA = 0x80e4710c = [S+0x80]
0x8094c69d  e8 5e aa 4f 00   call 0xffffffff80e47100     ; _cv_wait_sig -> sleepq_wait_sig; RA = 0x8094c6a2 = [S+0xA0]
```

`0x8094c500` is `_cv_wait_sig`: `0x8094c625 call 0x80e46b20` passes `ecx = 0x101` =
`SLEEPQ_CONDVAR(0x1) | SLEEPQ_INTERRUPTIBLE(0x100)` with `rdx = [r12]` (= `cv_description`).

---

## 2. Frame arithmetic (how S is derived)

Prologues (byte-exact):

| function | prologue | frame |
|---|---|---|
| `sleepq_catch_signals` 0x80e47180 | `push rbp; mov rbp,rsp; push r15; push r14; push r13; push r12; push rbx; sub rsp,0x18` | RA, 6 saves, 3 locals = **0x58 below its RA** |
| `sleepq_switch` 0x80e46fd0 | `push rbp; mov rbp,rsp; push r15; push r14; push rbx; push rax` | 0x28, fully unwound before the tail-jmp |
| `mi_switch` 0x80e32a30 | `push rbp; mov rbp,rsp; push r15; push r14; push r12; push rbx` (**no `sub rsp`**) | 0x28 |
| `sched_switch` 0x808c1db0 | `push rbp; mov rbp,rsp; push r15; push r14; push r13; push r12; push rbx; sub rsp,0x18` | 0x48 |
| `sleepq_wait_sig` 0x80e47100 | `push rbp; mov rbp,rsp; push r14; push rbx` (no `sub rsp`) | 0x20 |
| `_cv_wait_sig` 0x8094c500 | `push rbp; mov rbp,rsp; push r15; push r14; push r13; push r12; push rbx; sub rsp,0x28` | 0x60 |

Chaining them from `sleepq_catch_signals`' RA (call it `A`):
`A − 0x50` = `sleepq_switch` RA; `sleepq_switch` unwinds to `A − 0x50`; `mi_switch` pushes 0x28 →
`call sched_switch` RA at `A − 0x80`. Hence **`A = S + 0x80`**, i.e. `[S+0x80] = 0x80e4710c` and
`[S+0x30] = 0x80e472c7`.

### 2.1 On-console confirmation (fire log, slide `0x562ec8f0`)

| log field | value | − slide | matches |
|---|---|---|---|
| `gate=CLEAN\|S=` | `ffffffffd711f414` | `0xffffffff80e32b24` | **`[S]`** = mi_switch RA ✔ |
| `[S+0x30]orig` | `ffffffffd7133bb7` | `0xffffffff80e472c7` | **`[S+0x30]`** ✔ |
| `[S+0x80]orig` | `ffffffffd71339fc` | `0xffffffff80e4710c` | **`[S+0x80]`** ✔ |
| `[S+0x28]` | `ffffff80abc97530` | — | `= S + 0x78` (S=`…974b8`) = `rbp_scs` ✔ |

Four independent confirmations. The frame model is **not** in doubt.

---

## 3. COMPLETE kstack touch map of the wake-return

Legend — **R** read, **W** written, **dead** = value is loaded then unconditionally overwritten
before any use on this path.

### 3.1 Below S — `cpu_switch` resume + `sched_switch` tail (runs BEFORE the pivot)

```
0x80459f2c  4d 8b 70 08      mov  r14, [r8+0x08]      ; all callee-saves come from the PCB,
0x80459f30  4d 8b 68 10      mov  r13, [r8+0x10]      ; NOT from the kstack
0x80459f34  4d 8b 60 18      mov  r12, [r8+0x18]
0x80459f38  49 8b 68 20      mov  rbp, [r8+0x20]
0x80459f3c  49 8b 60 28      mov  rsp, [r8+0x28]      ; rsp := pcb_rsp = S-0x50
0x80459f40  49 8b 58 30      mov  rbx, [r8+0x30]
0x80459f44  49 8b 40 38      mov  rax, [r8+0x38]      ; pcb_rip = 0x808c21b4
0x80459f48  48 89 04 24      mov  [rsp], rax          ; *** WRITES [S-0x50] ***
0x80459f4c  c3               ret                      ; consumes [S-0x50]; rsp = S-0x48
```

```
0x808c2206  48 83 c4 18      add  rsp, 0x18           ; discards locals [S-0x48..S-0x31]
0x808c220a  5b               pop  rbx   <- [S-0x30]
0x808c220b  41 5c            pop  r12   <- [S-0x28]
0x808c220d  41 5d            pop  r13   <- [S-0x20]
0x808c220f  41 5e            pop  r14   <- [S-0x18]
0x808c2211  41 5f            pop  r15   <- [S-0x10]
0x808c2213  5d               pop  rbp   <- [S-0x08]
0x808c2214  c3               ret        <- [S]
```

| offset | access | pristine value | live? |
|---|---|---|---|
| `S-0x68 … S-0x50` | **W** (scratch) | — | post-resume `call 0x808c1900` subtree, max depth **0x20** (measured) |
| `S-0x50` | **W then R** | overwritten by `cpu_switch` with `pcb_rip` | **self-healing — needs no pristine content** |
| `S-0x48 … S-0x31` | — | `sched_switch` locals (`[rbp-0x2c]`=mi_switch flags, `[rbp-0x38]`) | **dead** — `add rsp,0x18`; the only readers (`0x808c1ec8`, `0x808c20fb`, `0x808c2141`) are pre-switch blocks |
| `S-0x30` | R → rbx | `0x104` (mi_switch's `ebx`=flags) | **dead** — overwritten by `pop rbx <- [S+0x08]` @0x80e32b4a |
| `S-0x28` | R → r12 | mi_switch's sched-hook fnptr (`*0x82b0ccf0`) | **dead** — overwritten by `pop r12 <- [S+0x10]` |
| `S-0x20` | R → r13 | `td->td_proc` (set `0x80e471c9`, carried through) | **dead** — overwritten by `pop r13 <- [S+0x60]` @0x80e473c7 |
| `S-0x18` | R → r14 | `0` (newtd, `xor esi,esi` @0x80e47050) | **dead** — overwritten by `pop r14 <- [S+0x18]` |
| `S-0x10` | R → r15 | **`curthread`** (`mov r15,gs:0x0` @0x80e32a3b) | **dead** — overwritten by `pop r15 <- [S+0x20]` |
| `S-0x08` | R → rbp | `S+0x28` (mi_switch's rbp) | **dead** — overwritten by `pop rbp <- [S+0x28]` |

> **Result: the whole region `[S-0x50, S)` is don't-care on the wake-return path.** Every value
> read there is overwritten before it is used. Only `[S-0x68, S-0x48)` matters, as *scratch* that
> the post-resume code writes.

### 3.2 S … S+0x28 — `mi_switch`'s frame (read BEFORE and AGAIN during the replay)

```
0x80e32b24  65 48 8b 3c 25 18 00 00 00  mov  rdi, gs:0x18   ; PCPU deadthread (no stack access)
0x80e32b2d  48 85 ff                    test rdi, rdi
0x80e32b30  74 18                       je   0x80e32b4a
0x80e32b4a  5b        pop rbx  <- [S+0x08]
0x80e32b4b  41 5c     pop r12  <- [S+0x10]
0x80e32b4d  41 5e     pop r14  <- [S+0x18]
0x80e32b4f  41 5f     pop r15  <- [S+0x20]
0x80e32b51  5d        pop rbp  <- [S+0x28]
0x80e32b52  c3        ret      <- [S+0x30]      *** THE PIVOT CELL ***
```

| offset | pristine value (derived) | live after resume? |
|---|---|---|
| `S` | `0x80e32b24+slide` | **LIVE** — consumed by `ret` @0x808c2214 *and* by the chain-tail `ret` |
| `S+0x08` | **`curthread`** — `sleepq_catch_signals` sets `rbx=gs:[0]` @0x80e4719b and never reassigns it; `sleepq_switch`'s `pop rbx` restores it; `mi_switch` pushes it here | **LIVE** (feeds `rbx`, immediately re-set by `sleepq_catch_signals`' `pop rbx`, so functionally dead — but the *memory* is a reliable `curthread` oracle) |
| `S+0x10` | `sleepq_catch_signals`' `r12` (pending return code) | **LIVE** — `0x80e473bd mov eax,r12d` is the function's return value |
| `S+0x18` | `sleepq_catch_signals`' `r14` (sleepq hash bucket, `lea r14,[rcx+rax*8]` @0x80e471b4) | LIVE (re-popped @0x80e473c9) |
| `S+0x20` | `sleepq_catch_signals`' `r15` = **wchan** (`mov r15,rdi` @0x80e47191) | LIVE (re-popped @0x80e473cb) |
| `S+0x28` | **`S+0x78`** (= `rbp_scs`; verified on console) | LIVE (re-popped @0x80e473cd) |

**None of these is written by the plant.** They stay pristine; the replay through `[S]` re-pops
them, which is precisely why `r12` (the `sleepq_catch_signals` return value) survives the hijack.

### 3.3 `S+0x30 … S+0x80` — THE RESTORE WINDOW (= `sleepq_catch_signals`' complete frame)

```
0x80e472c7  e9 f1 00 00 00  jmp 0xffffffff80e473bd     ; resume entry -> straight to the epilogue
0x80e473bd  44 89 e0        mov  eax, r12d             ; return value from a REGISTER, not the stack
0x80e473c0  48 83 c4 18     add  rsp, 0x18             ; DISCARDS [S+0x38],[S+0x40],[S+0x48]
0x80e473c4  5b              pop  rbx  <- [S+0x50]
0x80e473c5  41 5c           pop  r12  <- [S+0x58]
0x80e473c7  41 5d           pop  r13  <- [S+0x60]
0x80e473c9  41 5e           pop  r14  <- [S+0x68]
0x80e473cb  41 5f           pop  r15  <- [S+0x70]
0x80e473cd  5d              pop  rbp  <- [S+0x78]
0x80e473ce  c3              ret       <- [S+0x80]      ; -> 0x80e4710c
```

| offset | role | pristine value | needed? |
|---|---|---|---|
| `S+0x30` | **RA** consumed by `ret` @0x80e32b52 | `0x80e472c7+slide` | **FATAL** |
| `S+0x38` | local `[rbp-0x40]` (a sleepq/thread ptr on other paths; read @0x80e47317 which is **not** on the resume path) | don't-care | dead — plant leaves `C` here |
| `S+0x40` | local `[rbp-0x38]` (`&p->…+0x148`, stored @0x80e47229) | don't-care | dead — gets `0xC0DE` marker |
| `S+0x48` | local; `[rbp-0x2c]` = `S+0x4C` = the sleepq flags dword | don't-care | dead |
| `S+0x50` | saved **rbx** of `sleepq_wait_sig` | — | restored (harmless; `0x80e4710c mov ebx,eax` kills it immediately) |
| `S+0x58` | saved **r12** of `_cv_wait_sig` (`struct cv *`) | — | **LIVE across the call** — `sleepq_wait_sig` never saves r12 |
| `S+0x60` | saved **r13** of `_cv_wait_sig` (`curthread`, `mov r13,gs:[0]` @0x8094c511) | `curthread` | **LIVE** — `0x8094c6ae mov rax,[r13+8]`, `0x8094c6bb test [r13+0xec],4` |
| `S+0x68` | saved **r14** of `_cv_wait_sig` | — | LIVE |
| `S+0x70` | saved **r15** of `_cv_wait_sig` | — | LIVE |
| `S+0x78` | saved **rbp** of `sleepq_catch_signals` | `S+0x78` self-pointer | **FATAL** |
| `S+0x80` | **RA** consumed by `ret` @0x80e473ce | `0x80e4710c+slide` | **FATAL** (Correction A — correctly included) |

**11 qwords. The window is exactly the frame. Nothing is missing at either edge:**
`S+0x28` below it belongs to `mi_switch` (never written), `S+0x88` above it belongs to
`sleepq_wait_sig` (never written).

### 3.4 Above the window — `sleepq_wait_sig` + `_cv_wait_sig` (NOT restored, NOT written)

```
0x80e4716c  5b        pop rbx  <- [S+0x88]
0x80e4716d  41 5e     pop r14  <- [S+0x90]
0x80e4716f  5d        pop rbp  <- [S+0x98]
0x80e47170  c3        ret      <- [S+0xA0]   -> 0x8094c6a2 (_cv_wait_sig)
```

| offset | content |
|---|---|
| `S+0x88` | `sleepq_wait_sig` saved rbx (= `_cv_wait_sig`'s rbx) — **LIVE** |
| `S+0x90` | saved r14 — **LIVE** |
| `S+0x98` | saved rbp — **LIVE** |
| `S+0xA0` | **RA `0x8094c6a2+slide`** — **FATAL** |
| `S+0xA8 … S+0xC8` | `_cv_wait_sig` locals (`sub rsp,0x28`; `[rbp-0x2c]`=`S+0xCC`) |
| `S+0xD0 … S+0xF8` | `_cv_wait_sig` saved rbx/r12/r13/r14/r15/rbp |
| `S+0x100` | **RA** into `seltdwait`/`kern_select` — **FATAL** |

These are the **first unrestored live slots above the window**. They matter only if the ENTRY DMA
write overruns its declared `0x10` bytes (see §5).

---

## 4. Direct answers to the three questions

### (a) Does the `pop rsp` land `rsp` exactly at `S`? — **YES, for the chain tail.**

Two different `pop rsp` events; don't conflate them:

1. **Pivot** (`[S+0x30]` = `G_POPRSP`): `mi_switch`'s `ret` @0x80e32b52 sets `rip=0x8049974a`,
   `rsp=S+0x38`. `0x8049974a: 5c c3` = `pop rsp; ret` → `rsp := [S+0x38] = C`; `ret` → `[C]` =
   `BODY[0]`, `rsp = C+8`. Lands at **C**, by design.
2. **Chain tail** (`g(G_POPRSP), SVA_MAGIC`): `pop rsp := S`, then `ret` consumes the **pristine**
   `[S] = 0x80e32b24+slide`, leaving `rsp = S+8`. That is **bit-identical to the natural
   post-`call sched_switch` state** (`sched_switch`'s own `ret` @0x808c2214 also leaves `rsp=S+8`
   at `0x80e32b24`). ✔ Correct.

`pop rsp` semantics verified: for `POP r64` with `r64 == RSP`, the final RSP is the loaded value;
the `+8` is discarded. Gadget bytes confirmed `5c c3` at `0x8049974a`.

### (b) Is `r13`-from-`[S+0x60]` consumed on this path? — **YES, and it is REQUIRED.**

`0x80e473c7: 41 5d  pop r13 <- [S+0x60]` is on the resume path
(`0x80e472c7 → jmp 0x80e473bd → add rsp,0x18 → pops`). The loaded `r13` is then **live** in
`_cv_wait_sig`:

```
0x8094c6ae  49 8b 45 08              mov   rax, [r13+0x08]        ; td->td_proc
0x8094c6bb  41 f6 85 ec 00 00 00 04  test  byte [r13+0xec], 4
```
`_cv_wait_sig` sets `r13 = gs:[0]` once (`0x8094c511`) and never reassigns it (only `pop r13` in
its epilogue @`0x8094c747`), so it legitimately expects `r13 == curthread` on return.
Restoring `[S+0x60]` satisfies Correction B with no extra gadget. **No out-of-window r13 source is
needed.**

Note the *in-register* r13 at the pivot is **not** `curthread`: it is `td->td_proc`
(`sched_switch`'s `pop r13 <- [S-0x20]`, whose pristine value comes from
`0x80e471c9 mov r13,[rbx+8]`). This matters only if a future body reads `r13` directly — it must
not.

### (c) Stack canary in this epilogue? — **NO.**

No `__stack_chk` / `gs:0x28` canary compare exists in `mi_switch`, `sleepq_switch`,
`sleepq_catch_signals`, `sleepq_wait_sig`, `sched_switch` or `cpu_switch`. The only `gs:0x28`
references in the whole path are `mi_switch`'s cputick accounting:

```
0x80e32acb  mov  rcx, gs:0x28     ; prev switchtime
0x80e32ad4  sub  rcx  …           ; delta -> td->td_runtime / td_incruntime
0x80e32ae5  mov  gs:0x28, rax     ; new switchtime
```
Both are **before** `call sched_switch` (i.e. before `[S]`), never on the resume path, and are a
read-modify-write of a PCPU field, not a stack cookie. **No canary slot exists to corrupt.**

---

## 5. Plant blast radius vs. the touched set

From `dce_cap62.js`:
```js
st(CMDW  + 0x10, P + WOFF + 0x30);  st(CMDW  + 0x18, ENTRY.length * 8);  // ENTRY -> [S+0x30], 2 cells = 0x10 B
st(CMDW2 + 0x10, P + WOFF - 0x400); st(CMDW2 + 0x18, BODY.length  * 8);  // BODY  -> [C=S-0x400]
```
`ENTRY` = 2 cells = **0x10 bytes** → writes `[S+0x30]`, `[S+0x38]` only.
`BODY` = 94 cells (counted: 27 Phase-C + 2 `G_POPRAX`/`SVA_M30` + 3 first `GST` + 10×6 restore
steps + 2 tail) = **0x2F0 bytes** → writes `[S-0x400, S-0x110)`.

| region | written by | touched by wake-return? | verdict |
|---|---|---|---|
| `[S-0x400, S-0x110)` | BODY | no — deepest live/scratch use is `S-0x68` | **safe, 0xA8 margin** |
| `[S-0x68, S-0x48)` | post-resume `call 0x808c1900` subtree (max depth **0x20**, measured) | W (scratch) | **safe** |
| `[S+0x30, S+0x40)` | ENTRY | `[S+0x30]` = pivot RA; `[S+0x38]` dead local | **both restored** |
| `[S+0x40, S+0x80]` | — | restored anyway | safe |
| `[S+0x88, S+0x100]` | — | **LIVE, unrestored** | safe **only while ENTRY stays ≤ 0x58 bytes** |

**First fatal slot if ENTRY overruns:** `[S+0x88]` (live `rbx`) at **+0x58** from the write start;
first unrecoverable is `[S+0xA0]` = RA `0x8094c6a2+slide` at **+0x70**.
**First fatal slot if BODY overruns:** none until `[S]` itself at **+0x400** — a 0x400-rounded
write ends *exactly* at `S` (exclusive) and is still survivable; a 0x500-rounded write clobbers
`[S .. S+0x100)` and is fatal.

So the plant geometry as written is **correct and has margin on both sides**. If the GPU SDMA
engine silently rounds the declared byte count up (0x10 → 0x100, or 0x2F0 → 0x400/0x500), that
margin is the thing that breaks — a NOWAKE dry-run read-back of `DST[0x3538..0x3560]`
(`[S+0x80..S+0xA8]`) after `iocW` settles it in one pass, zero console risk.

---

## 6. Remaining in-scope suspects, ranked

### 6.1 `TD = *(S+0x60)` is **caller-dependent** — HIGH, matches the symptom exactly

`[S+0x60]` is `sleepq_catch_signals`' **saved incoming** `r13`, i.e. `r13` inside whatever called
`sleepq_wait_sig` (`sleepq_wait_sig` itself has no `sub rsp` and never touches r13). The five
callers of `0x80e47100` and their `r13` at the call site:

| caller | r13 at `call 0x80e47100` | `[S+0x60]` | `[S+0xA0]` (RA) |
|---|---|---|---|
| `_cv_wait_sig` **0x8094c500** | `mov r13, gs:[0]` @0x8094c511, never reassigned | **`curthread`** ✔ | `0x8094c6a2+slide` |
| `_sleep` **0x80e1e050** | `mov r13d, esi` @0x80e1e067 — the **priority int** (tested `esi & 0x100` = PCATCH) | **small integer** ✘ | `0x80e1e1fc+slide` |
| sx sleep **0x80e78770** | `mov r13,[rbp-0x60]` @0x80e78a31, proven == lock owner == `curthread` | `curthread` | `0x80e78a89+slide` |
| sx sleep **0x80e78f30** | unverified | ? | `0x80e7936e+slide` |
| **0x8094c500** (2nd site) | — | — | — |

The probe parks with `select(…, NULL)` → `kern_select` → `seltdwait` → (NULL timeout ⇒
`sbt == -1`) → `cv_wait_sig`, so `[S+0x60]` *should* be `curthread`. But if the reclaimed kstack
ever belongs to a thread parked via `msleep/_sleep` instead (any background thread in the spray,
or a mis-identified frame), `TD` becomes e.g. `0x158`, and the body's **first** memory access

```
GPC 0x140 ; GADD ; GDEREF   →   mov rax, [rax]     ; *(0x158 + 0x140) = *0x298
```
faults on an unmapped address **with IF=0 and the spin thread-lock held** → immediate panic,
console dark, no beacon, nothing written. **Exactly the reported symptom.**

Two actions, both cheap:

1. **Zero-risk verification (no fire):** the BATCH1 GPU read already contains `[S+0xA0]` at
   `DST[0x3558]`. Beacon it. `0x8094c6a2+slide` ⇒ `_cv_wait_sig`, assumption holds.
   `0x80e1e1fc+slide` ⇒ `_sleep`, the body is dereferencing an integer and this *is* the panic.
2. **Path-independent fix (one constant):** take `TD` from **`[S+0x08]`** instead of `[S+0x60]`.
   `[S+0x08]` is `mi_switch`'s saved `rbx`, and `rbx == curthread` is set *inside*
   `sleepq_catch_signals` itself (`0x80e4719b mov rbx, gs:[0]`, never reassigned — verified by
   scanning every `rbx` write in `0x80e47180..0x80e473de`), carried through `sleepq_switch`'s
   `pop rbx` @0x80e47056 and pushed by `mi_switch` @0x80e32a3a. It is therefore `curthread`
   **for any caller whatsoever**, it is outside both DMA write ranges, and it is read-only on the
   resume path.
   Chain edit: `G_LEARAX` leaves `rax = S-0x3f0`; replace the first `GPC 0x450n` with
   **`GPC 0x3f8n`** → `rax = S+0x08`. Nothing else changes (one cell).
   Secondary cross-check source if ever wanted: `[S-0x10]` = `mi_switch`'s `r15` =
   `gs:0x0` = `curthread` (`0x80e32a3b`), though it sits inside the BODY-overrun shadow.

### 6.2 DMA write-size granularity — MEDIUM (plant mapping; `PlantMappingValues`' lane)
See §5. The ENTRY write has only **0x58 bytes** of headroom before it destroys `[S+0x88]`, and
**0x70** before it destroys the `_cv_wait_sig` return address `[S+0xA0]`.

### 6.3 Post-resume dtrace/SDT hook — LOW
`0x808c21e8 mov rdi,[0x824370a8]; test rdi,rdi; jne 0x808c22a7` → `call r12` (indirect, unbounded
depth) before the pivot. If that global is non-NULL the callee could descend past `S-0x110` and
eat the top of the chain. Normally NULL on retail; listed for completeness. The measured depth of
the *normal* post-resume path is `0x20` (`0x808c1900 → 0x80a4ccd0`), i.e. down to `S-0x68`.

### 6.4 Things explicitly CLEARED by this analysis
* All 8 gadgets byte-verified in 14.22 `.text`:
  `0x804993ba 59 c3` `pop rcx;ret` · `0x80b67b0d 48 01 c8 c3` `add rax,rcx;ret` ·
  `0x8063310f 48 8b 00 c3` `mov rax,[rax];ret` · `0x80a19154 48 09 08 c3` `or [rax],rcx;ret` ·
  `0x8058ea87 48 89 48 60 c3` `mov [rax+0x60],rcx;ret` · `0x80459440 48 8d 44 24 08 f3 c3`
  `lea rax,[rsp+8];rep ret` · `0x8049974a 5c c3` `pop rsp;ret` · `0x80498da9 58 c3` `pop rax;ret`.
* Restore arithmetic: `G_POPRAX S-0x30` then `GST` → `[S+0x30]`, then 10 × (`+8`, `GST`) →
  `[S+0x38] … [S+0x80]`. Exactly 11 slots, inclusive at both ends. ✔
* `restores=12` = `SVA_M30` + `SVA` + 10 × `SAVED_BASE|k` (k ∈ {0,1,3,…,10}; k=2 deliberately
  replaced by the `0xC0DE` marker on a dead local) plus `C_MAGIC ×1`. **No magic left unpatched.** ✔
* `r12` (the `sleepq_catch_signals` return value, `mov eax,r12d` @0x80e473bd) is correctly
  re-established by the replay's second pass through `mi_switch`'s `pop r12 <- [S+0x10]`. ✔
* The body clobbers only `rax`/`rcx`/`rsp`; neither is live at `0x80e32b24` (`rdi` is reloaded from
  `gs:0x18`, `rax` is overwritten by `mov eax,r12d`). ✔
* `*(td+0x140)` as `td_ucred`: 103 `mov rdi,[rdi+0x140]` + 216 `mov rdi,[rbx+0x140]` sites in
  `.text` — consistent with the documented offset.
* No stack canary anywhere on the path (§4c).
* `[S-0x50]` needs no pristine content — `cpu_switch` writes it from `pcb_rip` immediately before
  consuming it (`0x80459f48 mov [rsp],rax; 0x80459f4c ret`).

---

## 7. Single most decisive next action

Fire a **NOWAKE dry run** (plant only, no pipe-wake) and beacon three values straight out of the
existing GPU read window:

| what | DST offset | expect |
|---|---|---|
| `[S+0xA0]` — who called `sleepq_wait_sig` | `0x3558` | `0x8094c6a2+slide` (`_cv_wait_sig`). Anything else ⇒ §6.1 is the panic |
| `[S+0x60]` — the body's `TD` input | `0x3518` | a kernel heap pointer (`0xffffff8x……`), **not** a small int |
| `[S+0x88]`, `[S+0x90]`, `[S+0x98]` — ENTRY overrun witnesses | `0x3540/48/50` | unchanged vs. the BATCH1 pre-plant image ⇒ ENTRY wrote exactly 0x10 bytes |

If `[S+0xA0]` is right and `[S+0x88..0x98]` are unchanged, the frame and the plant geometry are
both proven clean and the fault is downstream of this analysis (GPU write targeting / `ucred`
offsets). If `[S+0x60]` is a small integer, apply the `0x450n → 0x3f8n` one-cell change in §6.1 and
re-fire.
