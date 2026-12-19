# FloodWrite EXACT target cell — pushed-rbx in _sleep's frame (on-hardware anchored)

**Target:** PS5 14.00 kernel (`kernel.elf` 14.22, base `0xffffffff80210000`, delta 0 vs 14.00).
**Live slide (dump):** `K = 0x1e20c8f0`. All `.T=X` dump values are static (`= live − K`).
**Input:** on-hardware parked-pipe-read kstack dump (`/tmp/rbxchain_followup.txt`) + static RE of `kernel.elf`.
**Question:** exact GPU-window frame offset of `_sleep`'s pushed caller-`rbx` (= the pipe pointer the
copyout/copyin sink dereferences), the function that owns it, the pipe-fn identity, and a
variant-proof runtime locator.

---

## VERDICT (confidence: VERY HIGH — frame fully pinned by 6 independent cells)

> **Corrupt the qword at frame offset `0x36a8`.**
> It is `_sleep`'s pushed caller-`rbx` = **`rpipe` (= dump "pipeB")**, the read pipe whose
> `pipe_buffer` the post-wake `copyout` dereferences via `[rbx+0x08]` (out) `+ [rbx+0x10]` (buffer).

- Parked function = **`pipe_read` @ `0xffffffff80a10250`**, empty-pipe data wait
  (`msleep(rpipe, PIPE_MTX, 0x104c, "piperd", 0)`), msleep-return `0x80a102df`.
- `_sleep` entry rsp `R0 = 0x36d8`; pushed rbx = `R0 − 0x30` = **`0x36a8`** (in-window, < 0x4000).
- This **corrects** the earlier estimate `0x3668` in `finding-rbxchain.md` by **+0x40** (that model's
  absolute `RSP_SLEEP=0x3558` guess was off by 0x40; the `pushed_rbx = R0−0x30` relation was right).

---

## 1. `_sleep` frame map → `R0 = 0x36d8`, pushed rbx = `0x36a8`

`_sleep = 0xffffffff80e322f0`. Prologue (from `kernel.elf`):

```
80e322f0 push rbp ; 80e322f1 mov rbp,rsp
80e322f4 push r15 ; f6 push r14 ; f8 push r13 ; fa push r12 ; fc push rbx   ; 6 pushes = 0x30
80e322fd sub rsp,0x58                                                       ; locals = 0x58
80e32301 mov [rbp-0x60],r8      (sbt)
80e32305 mov [rbp-0x50],rcx     (wmesg)
80e3230c mov r14d,edx           (priority)
80e3230f mov rbx,rsi            (lock)      <-- caller rbx already pushed @fc
80e32312 mov r15,rdi            (ident)
80e32315 mov r13,gs:[0]         (curthread)
```

With `R0` = entry rsp (`[R0]` = return into caller), `rbp = R0−8`, no further rsp change before the
sleepq calls:

| _sleep slot | addr | frame off | contents | dump cell | match |
|---|---|---|---|---|---|
| `[R0]`        | R0      | **0x36d8** | return → `pipe_read` (`0x80a102df`) | *(see §note)* | — |
| `[R0−8]`      | rbp     | 0x36d0 | saved rbp (caller) | — | |
| `[R0−0x10]`   | rbp−0x08| 0x36c8 | saved r15 | — | |
| `[R0−0x18]`   | rbp−0x10| 0x36c0 | saved r14 | — | |
| `[R0−0x20]`   | rbp−0x18| 0x36b8 | saved r13 (caller; curthread-class heap ptr) | `0x36b8 H ffff9f6de400` | ✔ |
| `[R0−0x28]`   | rbp−0x20| 0x36b0 | saved r12 (caller) | `0x36b0 = 0` | ✔ |
| **`[R0−0x30]`** | rbp−0x28| **0x36a8** | **pushed caller rbx = rpipe** | `0x36a8 H pipeB` | ✔ |
| `[rbp−0x40]`  | —       | 0x3690 | r15 = ident = rpipe | `0x3690 H pipeB` | ✔ |
| `[rbp−0x44]`  | —       | 0x368c | r14d = priority = **0x104c** | `0x3688 = 0x104c<<32` (hi dword @0x368c) | ✔ |
| `[rbp−0x48]`  | —       | 0x3688 | (low half of flags qword) | — | |
| `[rbp−0x50]`  | —       | 0x3680 | rcx = wmesg ("piperd") | `0x3680 .data ptr` | ✔ |
| `[rbp−0x58]`  | —       | 0x3678 | rbx(=lock) = PIPE_MTX | `0x3678 H pipeA` | ✔ |
| `[rbp−0x38]`  | —       | 0x3698 | lock_class ptr | `0x3698 .data ptr` | ✔ |
| `[R0−0x90]`   | —       | 0x3648 | **sleepq-call return** `0x80e325a2` | `0x3648 .T=80e325a2` | ✔ |

Every sleepq call (`80e32578/858b→e473e0`, `80e3259d→e47100`, `80e325ab→e46f70`, `80e32578→e474c0`)
runs at `rsp = rbp−0x80 = R0−0x88`, pushing its return at `R0−0x90`. The observed `0x80e325a2`
(= insn after `call 0xe47100` @`0x80e3259d`) therefore sits at `R0−0x90`:

```
R0 − 0x90 = 0x3648   ⇒   R0 = 0x36d8   ⇒   pushed_rbx = R0 − 0x30 = 0x36a8
```

**Six cross-checks (all give R0=0x36d8):** sleepq-return 0x3648 (−0x90), priority 0x104c @0x368c
(−0x4c), ident=rpipe @0x3690 (−0x48), wmesg @0x3680 (−0x58), lock_class @0x3698 (−0x40),
saved-rbx=pipeB @0x36a8 (−0x30). The frame is unambiguously pinned.

### Note on the `0x80a12f37` anomaly at `[R0]=0x36d8`
The dump's loose "above 0x36b8" map reads `0x36d8 = .T=80a12f37`. Decoded from the true function
start `0x80a12c90`, `0x80a12f37` is a `jmp 0x80a12e45` (loop back) immediately after a `jnz`
@`0x80a12f31`; its enclosing function (`fcn.80a12c90`, a `__stack_chk_guard` frame) **does not call
`_sleep` at all**. So `0x80a12f37` is **not** a valid call-return and **not** `_sleep`'s live return.
The live `[R0]` is pipe_read's msleep-return **`0x80a102df`** (proven in §2). The `0x80a12f37`
entry is a stale/adjacent-slot artifact in the dump's coarse upper map; it does **not** move the
target, which is anchored to `_sleep`'s own prologue (`R0−0x30`) and to the six data cells above.

---

## 2. The caller is `pipe_read` (0x80a10250); it derefs the restored rbx after wake

```
80a1025c push rbx                 ; save CALLER rbx  -> lands at 0x36a8
80a10261 mov  rbx,[rdi]           ; rbx = rpipe (fp->f_data)
... empty-pipe data wait setup ...
80a102b2 mov  rdi,rbx             ; ident  = rpipe
80a102b5 mov  edx,0x104c          ; priority = 0x104c   <-- EXACT match to frame 0x368c
80a102ba mov  rcx,r15             ; wmesg  = "piperd"  (.data)
80a102c9 mov  rsi,[rbx+0xe8]      ; lock   = PIPE_MTX(rpipe)  (heap -> "pipeA")
80a102d7 add  rsi,r14
80a102da call _sleep              ; -> RETURN 0x80a102df   (= live value of [R0]=0x36d8)
... on wake, rbx (=rpipe) USED WITHOUT RELOAD ...
80a10339 cmp  dword [rbx],0x4000  ; pipe_buffer.cnt
80a103c8 mov  eax,dword [rbx]     ; cnt
80a10405 mov  edi,dword [rbx+0x08]; pipe_buffer.out
80a10408 add  rdi,qword [rbx+0x10]; + pipe_buffer.buffer  => copyout SRC
80a10413 call uiomove (0x809916b0)
80a1044d sub  dword [rbx],r13d    ; cnt -= nread
```

`mov edx,0x104c` is pipe_read's unique priority and matches the frame's `0x104c` flags cell;
`mov rdi,rbx` makes **ident == rpipe == saved rbx** (why dump cells `0x3690` and `0x36a8` are the
same heap value). `_sleep`'s epilogue `pop rbx @0x80e3265f` (the LAST write to rbx before returning
to pipe_read) delivers whatever sits at `0x36a8` into rbx; pipe_read then dereferences it directly
for copyout. **Corrupting `0x36a8` ⇒ rbx is redirected ⇒ copyout reads from our fake `pipe_buffer`.**
(pipe_write is the mirror: saved rbx = wpipe, copyin dest = `[rbx+0x10]+[rbx+0x04]` (buffer+in).)

---

## 3. THE cell + fake-pipe field map

- **GPU-corrupt exactly one qword: frame offset `0x36a8`.**
- It is **`rpipe`** (the read end; dump "pipeB"). Overwrite with the KVA of a fake `struct pipe`
  (a `pipe_buffer` lives at its +0x00) that we control in writable kernel memory.

`pipe_buffer` field offsets (embedded at start of `struct pipe`):

| off | field | type | role (read path) |
|---|---|---|---|
| +0x00 | `cnt`    | u_int   | bytes available; must be > 0 and ≥ bytes to leak (decremented post-copy @`80a1044d`) |
| +0x04 | `in`     | u_int   | write index (write path copyin dest uses this) |
| +0x08 | `out`    | u_int   | read index → copyout src = `buffer + out` |
| +0x0c | `size`   | u_int   | buffer size; keep `out + cnt ≤ size` to pass bounds |
| +0x10 | `buffer` | caddr_t | **kernel VA to read** → set to `target_kva` |

**Arbitrary READ PoC (parked in pipe_read):** fake pipe with `buffer = target_kva`, `out = 0`,
`cnt = N`, `size ≥ N` ⇒ `read()` returns `N` bytes from `target_kva`. Caveat: the fake struct must
be writable (cnt/out get updated post-copy) and `[+0xe8]` must point at a benign unlocked mtx
(pipe_read touches `[rbx+0xe8]` @`80a10418` to unlock after copy).

**Arbitrary WRITE (later; park in pipe_write instead):** saved rbx = wpipe at the same `R0−0x30`
offset of that frame; copyin dest = `buffer + in`; set `buffer = target_kva`, `in = 0`, and satisfy
the space gate (`size − cnt ≥ len`) ⇒ `write()` copies user bytes to `target_kva`.

---

## 4. Variant-proof RUNTIME locator (do NOT hardcode 0x36a8)

The target is at a **fixed offset from `_sleep`'s own breadcrumbs**, independent of where the parked
frame lands and of which sleepq variant is active (all four sleepq call returns share `rsp=R0−0x88`).

**Locator A — caller-agnostic (preferred):**
1. Scan the GPU window for a qword `V` with `V − K ∈ { 0x80e3257d, 0x80e32590, 0x80e325a2, 0x80e325b0 }`
   (the four `_sleep`→sleepq call returns). Call its offset `A` (observed: `A = 0x3648`).
2. **Target (pushed rbx) = `A + 0x60`** (0x3648 + 0x60 = 0x36a8).
3. Validate before firing:
   - `qword[A+0x48]` is a kernel-heap ptr (ident), **and `qword[A+0x48] == qword[A+0x60]`**
     (ident == saved rbx == the pipe ptr — holds for both read `rpipe` and write `wpipe`);
   - `dword[A+0x44] == 0x104c` (pipe_read) or matches the parked pipe-fn's priority immediate;
   - `qword[A+0x30]` is a distinct kernel-heap ptr (the PIPE_MTX lock).

**Locator B — pipe_read self-validating (simplest for the read PoC):**
1. Find the qword `F` equal to `0x0000104c_00000000` (flags cell; `dword[F+4]==0x104c`,
   `dword[F]==0`). Offset `0x3688`.
2. **Target = `F + 0x20`** (0x3688 + 0x20 = 0x36a8).
3. Validate `qword[F+0x08] == qword[F+0x20]` and both are heap ptrs (ident == saved rbx == rpipe).

Both resolve to `0x36a8` on the current dump and need **no** hardcoded absolute offset or leaked
`RSP_SLEEP`.

---

## Caveats / slide
- All `.text` constants above are static (`+ K` for live comparisons); `K = 0x1e20c8f0` here but the
  probe must use the live slide at corrupt time.
- The pushed-rbx relation `R0−0x30` depends only on `_sleep`'s prologue (`push ...,rbx; sub 0x58`),
  so it is firmware-revision-robust as long as `_sleep`'s prologue is unchanged; the `+0x60`/`+0x20`
  anchor deltas likewise depend only on `_sleep`'s own body, not on the caller.
- Do **not** target `cpu_switch` pcb+0x30 (holds `td`, out of window, overwritten on unwind — see
  `finding-rbxchain.md`).

## Next step
Point FloodWrite at the cell located by **Locator A** (`sleepq-return slot + 0x60`, ≈ `0x36a8`),
overwrite with the fake-`pipe` KVA (`+0x08 out=0`, `+0x10 buffer=target_kva`, `+0x00 cnt=N`,
`+0x0c size≥N`, `+0xe8`=benign mtx), then `read()` the parked fd to copy out `target_kva` → first
arbitrary-read proof.
