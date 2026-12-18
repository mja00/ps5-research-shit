# FloodWrite — close(wfd) EOF-wake isolation & the landed-thread copyout/return path

Target: `14.22/kernel.elf`, base `0xffffffff80210000`, `.text` delta 0 vs 14.00. READ-ONLY static analysis.
All VAs below are the static base (short `0x80……` form = full `0xffffffff80……`); add this boot's slide
`K = running_base − 0x80210000` for live addresses. Functions touched:
`pipe_read = 0x80a10250`, `pipeclose = 0x80a11ef0`, `_sleep = 0x80e322f0`, `wakeup = 0x80e329b0`,
`uiomove = 0x809916b0`, `mtx_lock = 0x806cf8d0`, `mtx_unlock = 0x806cfe70`.

---

## VERDICT

**CONFIRMED: `close(wfd)` is a SAFE, survival-correct wake for FloodWrite — PROVIDED the fake-pipe mtx
pointer (`[fake+0xe8]`) is planted with the *real* `pipe_pair` of the flooded pipe, not an on-frame/benign
mtx.** With that one plant condition met:

- `close(wfd)` → `pipeclose(wpipe)` sets `PIPE_EOF` on the peer read pipe and `wakeup(rpipe)` **broadcasts to
  every** `pipe_read` sleeper parked on that one pipe.
- The **landed** thread (its saved `rbx` GPU-corrupted to the fake pipe) wakes, sees `fake cnt = 0x40 > 0`,
  does the `uiomove` **copyout (arbitrary read)**, and returns `cnt` bytes to userland **cleanly** (normal
  `read()` return — no `pcb_rip` touch, no ROP, no IF=0 window).
- The **N−1 non-landed** threads keep their real (uncorrupted) `rpipe`, see `cnt = 0` + `PIPE_EOF`, and
  `pipe_read` returns `0` (EOF) **with no copyout and touching only their own real pipe**. They are isolated.

**Only hazard that can crash is the mtx-ownership mismatch (Hazard A), and it is fully neutralised by the
real-pair plant.** confidence: HIGH (every step disasm-anchored in this image).

---

## 1. `close(wfd)` → EOF broadcast wake (pipeclose)

`pipeclose(cpipe)` operates on the closing write end `cpipe` (=`wpipe`), then reaches the **peer** (the read
pipe `rpipe`) and wakes its sleepers:

```
0x80a120ec  mov  r15, [rbx+0xe0]        ; r15 = cpipe->pipe_peer          (pipe_peer @ +0xe0)
0x80a120f3  cmp  dword [r15+0xf8], 0x01 ; peer->pipe_present == PIPE_ACTIVE (pipe_present @ +0xf8; 1/2/3)
0x80a120fb  jnz  0x80a12185             ;   if not ACTIVE, skip peer wake
 ... pipeselwakeup(peer): selinfo @ r15+0x58, pgsigio @ r15+0xd8, KNOTE @ r15+0x68 ...
0x80a12166  or   byte [r15+0xf0], 0x80  ; peer->pipe_state |= PIPE_EOF   (pipe_state @ +0xf0; EOF=0x80)
0x80a1216e  mov  rdi, r15
0x80a12171  call 0x80e329b0             ; wakeup(peer == rpipe)
```

`wakeup` (`0x80e329b0`) = `sleepq_lookup`(`0x80e46a70`) + `sleepq_broadcast`(`0x80e47ad0`): it wakes **all**
threads whose sleep `ident == rpipe`.

**Why that is exactly our sleepers.** `pipe_read`'s data-wait sleep passes `ident = rbx = rpipe`:

```
0x80a10585  or   byte [rbx+0xf0], 0x08  ; rpipe->pipe_state |= PIPE_WANTR
0x80a1058c  mov  rdi, rbx               ; _sleep ident = rpipe
0x80a1058f  mov  edx, 0x104c            ; priority = PRIBIO|PCATCH
0x80a10594  lea  rcx, [..]              ; wmesg "piperd"
0x80a105a1  mov  rsi, [rbx+0xe8]        ; lock_object base ...
0x80a105af  add  rsi, r15 (=0x210)      ; ... = rpipe->pipe_pair + 0x210  (PIPE_MTX)
0x80a105b2  call 0x80e322f0             ; _sleep(rpipe, &PIPE_MTX, PRIBIO|PCATCH, "piperd", 0)
```

All N parked readers share `fp->f_data = rpipe` (one empty pipe), so **one `close(wfd)` → one
`wakeup(rpipe)` → all N wake.** ✔

---

## 2. Isolation — the `cnt>0` gate is BEFORE any copyout

`pipe_read` main-loop body (`while (uio_resid)`):

```
0x80a103c8  mov  eax, [rbx]             ; eax = pipe_buffer.cnt   (+0x00)
0x80a103ca  test eax, eax
0x80a103cc  jz   0x80a10470            ; cnt == 0  -> NO-DATA branch (no copyout)
            ; cnt  > 0 falls through -> copyout:
0x80a10405  mov  edi, [rbx+0x08]        ; out   (+0x08)
0x80a10408  add  rdi, [rbx+0x10]        ; rdi = buffer + out   (buffer @ +0x10)
0x80a10410  mov  esi, r13d              ; len = min(size-out, cnt, uio_resid)
0x80a10413  call 0x809916b0             ; uiomove(buffer+out, len, uio)  -> COPYOUT to user
```

The `cnt` test gates the copyout. Both the landed and non-landed threads execute this same instruction with
**their own `rbx`** (the saved-rbx that `_sleep`'s epilogue `pop rbx` restores from each thread's own kstack):

| thread | `rbx` after wake | `[rbx]` = cnt | branch at 0x80a103cc |
|---|---|---|---|
| **landed** | fake pipe (GPU frame) | `0x40` (planted) | fall-through → **copyout** |
| **non-landed (×N−1)** | real `rpipe` (P) | `0` (empty) | **jz 0x80a10470** → no-data |

**No-data branch → EOF return (non-landed):**

```
0x80a10470  mov  rcx, [rbx+0x18]        ; direct-write cnt (pipe_map.cnt) = 0 for empty pipe
0x80a1047c  jz   0x80a10516            ;   (and PIPE_DIRECTW 0x400 clear) -> EOF/sleep decision
0x80a10516  xor  r12d, r12d             ; error = 0
0x80a10519  test al, al                 ; al = pipe_state low byte
0x80a1051b  js   0x80a1061b            ; PIPE_EOF (0x80 = sign bit) SET -> break to clean return
```

`pipeclose` already OR-ed `PIPE_EOF` into **P**'s state (step 1, `0x80a12166`), so each non-landed thread takes
`js 0x80a1061b` → clean return with `r12d = 0` → `read()` returns 0. **No copyout executed, no fake state
referenced.** ✔

**No shared mutable state touched by non-landed threads.** Non-landed threads reference only:
- **P** (the real pipe struct — shared, read-only here: they read `cnt`/`pipe_state`, no corrupting write), and
- **P's real mtx** (serialized, correct).
They never read the fake pipe (it lives at `pageBase+0x1000` on the *landed* thread's own kstack page) and never
read the landed thread's kstack. There is **no fake-pipe field, no shared lock, and no shared buffer** that a
non-landed thread dereferences. ✔

---

## 3. Landed thread returns to userland cleanly (no re-sleep)

Post-copyout the counters update **in the fake pipe** (`rbx = fake`):

```
0x80a1044a  mov  [rbx+0x08], eax        ; out += size (wrap)   -> fake pipe
0x80a1044d  sub  [rbx], r13d            ; cnt -= size          -> fake pipe
0x80a10450  jnz  0x80a103b0            ; if cnt != 0 keep looping
```

**Single-shot exit (recommended): size the userland read buffer == `cnt` (0x40).** Then
`r13 = min(size-out, cnt, uio_resid) = min(0x4000,0x40,0x40) = 0x40`; after copyout `cnt → 0`, and the loop's
resid recheck exits immediately:

```
0x80a103b0  add  [rbp-0x2c], r13d       ; nread += size
0x80a103b7  mov  rax, [rbp-0x38]        ; uio
0x80a103bb  mov  r15, [rax+0x18]        ; uio_resid (now 0)
0x80a103c2  jz   0x80a10618            ; resid == 0 -> exit (never re-enters no-data/sleep)
0x80a10618  xor  r12d, r12d             ; error = 0
 ...
0x80a10713  mov  edi, 0x228
0x80a10718  add  rdi, [rbx+0xe8]        ; final PIPE_UNLOCK target = fake_pair + 0x228
0x80a10725  call 0x806cfe70            ; PIPE_UNLOCK
0x80a1072a  mov  eax, r12d              ; return value = 0 (nread delivered via uio)
0x80a10731  pop  rbx / r12 / r13 / r14 / r15 / rbp
0x80a1073b  ret                         ; CLEAN return -> syscall layer -> userland
```

The landed thread returns normally; `read()` yields `0x40` bytes of `buffer_kva` → **the first-arbitrary-read
proof**. It does **not** loop or re-sleep. ✔ (If the user buffer is instead `> cnt`, after `cnt→0` the next
iteration hits the no-data branch; with the fake `pipe_state` lacking `PIPE_EOF` the `nread>0` test
`cmp [rbp-0x2c],0 ; jnle 0x80a1061b` at `0x80a10538/0x80a10542` still breaks to the same clean return — but the
`buf==cnt` sizing is the cleanest and avoids ever re-touching the no-data path.)

---

## 4. Hazards & mitigations

### A. PIPE_MTX ownership mismatch — the ONLY crash risk (decisive)

Layout proven from `mtx_unlock` (`0x806cfe70`: `lea r14,[rdi-0x18]` lock_object base, `cmp [rdi-0x0c]` lo_flags,
`cmp [rdi], curthread`) — the lock/unlock helpers take **`&mtx->mtx_lock`**:

- `PIPE_MTX` `struct mtx` base (lock_object) = `pipe_pair + 0x210` → used by `_sleep` (lock_object arg).
- `mtx_lock` word = `pipe_pair + 0x228` → used by `mtx_lock`/`mtx_unlock` (`[rbx+0xe8] + 0x228`).

`_sleep` captures its `lock_object` pointer at **sleep time**, from the **real** `rpipe`
(`rsi = [real_rpipe+0xe8] + 0x210`, `0x80a105a1`), and holds it in its own frame — **independent of `rbx`.**
The data-wait sleep is **not** `PDROP` (post-wake `pipe_read`'s first mtx op is an *unlock* at `0x80a103fd`,
which is only balanced if the thread already holds the lock). Therefore **on wake the landed thread holds P's
*real* mtx**, re-acquired by `_sleep`.

But immediately after, `rbx = fake`, so every `pipe_read` mtx op targets `[fake+0xe8] + 0x228`:

```
0x80a103fd  add  rdi, r15 (=0x228)      ; rdi = [fake+0xe8] + 0x228
0x80a10400  call 0x806cfe70            ; PIPE_UNLOCK around uiomove
0x80a1042b  call 0x806cf8d0            ; PIPE_LOCK  after uiomove
0x80a10725  call 0x806cfe70            ; final PIPE_UNLOCK
```

`mtx_unlock` fast path is `cmp [rdi], curthread ; jnz <not-owned slow path>` (`0x806cfebe/0x806cfec1`). If
`[fake+0xe8]` points at an **on-frame / benign / zeroed** mtx (lock word ≠ curthread):
1. the unlock of P's real mtx **never happens** → **P's mtx is leaked/held forever** (any later op on P hangs), and
2. the unlock of the fake mtx takes the **not-owned slow path** → assert/turnstile-handoff on a bogus lock →
   **hang or fault (console crash).**

**MITIGATION (REQUIRED):** plant `[fake+0xe8] = leaked (real `rpipe`->pipe_pair) = [P+0xe8]`. Recon-read
`[P+0xe8]` once (GPU-read recon, already working on HW) and write it into the fake at `+0xe8`. Then every
post-wake `mtx_unlock`/`mtx_lock`/final-unlock targets **P's real mtx**, whose lock word == curthread (we hold
it) → fast-path release/acquire succeed, all balanced, no leak, no slow path. This is the correct reading of the
plant recipe's `"+0xe8 = PIPE_MTX"`: it must be P's pair, **not** an on-frame mtx.

### B. copyout source = kernelbase → safe READ
`buffer+out = [fake+0x10] + [fake+0x08] = kernelbase + 0` (plant `buffer=kernelbase+K`, `out=0`). `uiomove`
reads kernel → user. Pure read of mapped `.text`/data; no fault, no side effect. ✔

### C. write-backs land in the fake pipe only → harmless
`out += size` (`0x80a1044a`) and `cnt -= size` (`0x80a1044d`) write to `[rbx+..] = fake pipe` on the landed
thread's own GPU frame page (`pageBase+0x1000`), **not** kernelbase and **not** P. No kernel corruption. ✔
(`buffer=kernelbase` is only ever a copyout *source*; it is never written.)

### D. exit-tail wakeups read fake selinfo/knlist/sigio → zero them
The return tail may call `selwakeup`(`0x806f8240`, on `fake+0x58`), `pgsigio`(`0x8076b150`, on `fake+0xd8`), and
an **unconditional** `KNOTE`(`0x8051c460`, on `fake+0x68`). All read fake fields. Plant them benign:
`pipe_state` (fake `+0xf0`) with `PIPE_SEL(0x40)` and `PIPE_ASYNC(0x04)` **clear**, and `selinfo(+0x58)=0`,
`sigio(+0xd8)=0`, `knlist(+0x68)=0`. Empty knlist → `KNOTE` iterates nothing → safe. Any writer-wakeups target
`wakeup(fake)` (chan = fake KVA) → wakes nobody. ✔

### E. pipe_busy accounting leak (non-fatal)
Entry `inc [real+0xf4]` (`0x80a10283`, on P) vs exit `dec [fake+0xf4]` (fake). P's `pipe_busy` is left +1 →
P can never be fully freed by a later `pipeclose`. Resource leak only; **no crash**, acceptable for a one-shot.
✔

---

## Trace (end-to-end, landed thread)

1. park: `read(readfd)` → `pipe_read` → data-sleep `_sleep(rpipe=P, &P.PIPE_MTX, …)` (`0x80a105b2`), rbx=P.
2. flood+GPU-corrupt: landed thread's saved-rbx cell (`frame 0x36a8`) → `fakeKVA = pageBase+0x1000`.
3. `close(wfd)` → `pipeclose(wpipe)` → `P->pipe_state |= PIPE_EOF` (`0x80a12166`), `wakeup(P)` (`0x80a12171`).
4. `_sleep` re-acquires **P's real mtx**, epilogue `pop rbx` → rbx = **fake**, returns into `pipe_read`
   `0x80a105b7`.
5. pipelock recheck (`0x80a105c0`→`0x80a10608`→`0x80a103b7`) using fake `pipe_state` (no lock call).
6. loop body `0x80a103c8`: `fake cnt = 0x40 > 0` → copyout: `PIPE_UNLOCK(P)` → `uiomove(kernelbase,0x40,uio)`
   → `PIPE_LOCK(P)` (balanced on P because `[fake+0xe8]=P_pair`).
7. `cnt→0`, `resid→0` → `0x80a103c2 jz 0x80a10618` → final `PIPE_UNLOCK(P)` (`0x80a10725`) → `ret`.
8. `read()` returns `0x40` bytes of `kernelbase` to userland. Thread alive, console alive.

Non-landed threads: step 4 pops **their own P**, step 6 sees `cnt=0`+`PIPE_EOF` → `0x80a1051b js 0x80a1061b`
→ `read()` returns 0. Isolated.

---

## Caveats / slide
- All constants static; apply live slide `K` at corrupt time.
- Struct-mtx split (`lock_object @ pair+0x210`, `mtx_lock @ pair+0x228`) proven from both callsite immediates
  and `mtx_unlock`'s `lea [rdi-0x18]`; robust as long as `struct mtx`/`_sleep` ABI is unchanged.
- The `[fake+0xe8] = real pipe_pair` requirement (Hazard A) is a **hard correctness gate** — an on-frame mtx
  plant will hang/panic. Verify `[P+0xe8]` is leaked and planted before `close(wfd)`.

## Next step
Make the probe plant `[fake+0xe8] = recon-leaked [P+0xe8]` (real pipe_pair) and size the userland read buffer to
exactly `cnt (0x40)`; then `close(wfd)` is the survival-safe trigger — landed thread copies out, the other
N−1 readers EOF-return harmlessly.
