# Finding 6 path B — holder sweep I2: /dev/gc and secondary sandbox devices

Independent second pass. Static only, capstone 5.0.7 / pyelftools direct against
`14.22/kernel.elf` (primary) and `13.60/kernel.elf` (cross-check), unslid link
base `0xffffffff80210000`. Scripts in `/tmp/kd`. No Ghidra.

---

## VERDICTS

**PRIMARY — /dev/gc as a pre-dispatch blocking holder: DEAD.**
The gc ioctl top handler *does* reach a pre-dispatch sleep that holds the live
`M_IOCTLOPS` copyin buffer, and that sleep is strictly before the dispatcher's
authid gate. But the sleep is **not sandbox-armable into a controllable
hold/release**: it fires only when the per-process gc state word
`proc+0x5c0 == 1`, a value that is set *only* by gc's own `d_open` and cleared
at the end of that same short `d_open` body. `d_open` contains no
attacker-signalable block while it holds state==1 (no `_sleep`; only a global
gc lock the sandbox cannot grab). The mode-3 sleep is additionally **timed**
(auto-waking, `sbt = tunable×1000`) and its wake is driven by the concurrent
`d_open` finishing, not by the attacker. There is no way to park the buffer
across a chosen later dce op-2 read and release on command. The killing gate is
quoted below (§P3–P4).

**SECONDARY sweep: DEAD across camera, hid, hmd_cmd, hmd_snsr, hmd_3da,
hmd2_cmd.** None has a sandbox-armable pre-dispatch block; four dispatch
immediately on `cmd` (unknown inflated-LEN cmd → `ENOTTY`), and the two with
pre-switch setup (camera, hmd2_cmd) only run short, self-releasing checks. No
handler retains an attacker-sized (2047–4094 B) copyin buffer in a softc/list
beyond the syscall (all their valid cmds carry small fixed IOCPARM sizes). §S.

**13.60 ↔ 14.22 stability:** the gc mechanism is structurally identical
(§P7). Console is 14.00 (no dump); the structure is stable on both flanking
firmwares, so the DEAD verdict is expected to hold on 14.00. Addresses are
14.22; 13.60 equivalents given where resolved.

---

## PRIMARY: /dev/gc

### P0. cdevsw and entry resolution (14.22)

gc cdevsw `0xffffffff824454b0`:
```
+0x00 d_version 0x0000000017122009   (Sony magic, confirmed)
+0x08 d_name    0xffffffff8157a774 -> "gc"
+0x10 d_open    0xffffffff80472430  (thunk: jmp 0xffffffff8092eab0)
+0x20 d_close   0xffffffff80472438  (thunk: jmp 0xffffffff80930090)
+0x38 d_ioctl   0xffffffff80473c50  (thunk: jmp 0xffffffff809300a0)
```
Thunks verified: `0x80472430: e9 7b c6 4b 00  jmp 0x8092eab0; cc cc cc`,
`0x80473c50: e9 4b c4 4b 00  jmp 0x809300a0; cc cc cc`.

So **gc d_ioctl top handler = `0x809300a0`** and, decisively,
**gc d_open = `0x8092eab0`**. They share one per-process state word.

### P1. Top handler `0x809300a0` control flow (entry → dispatcher)

Handler sig `(dev,cmd,data,fflag,td)=(rdi,rsi,rdx,rcx,r8)`.
```
0x809300aa  mov rax,[r8+8]          ; rax = td->td_proc
0x809300ae  mov r15,rsi             ; save cmd
0x809300b1  mov esi,3               ; mode = 3
0x809300b6  mov r14,r8              ; save td
0x809300b9  mov rbx,rdx             ; save data = copyin buffer  (held across sleep)
0x809300bc  mov edi,[rax+0xbc]      ; edi = proc->p_pid
0x809300c2  call 0x809301c0         ; CONTEXT ACQUIRE, mode 3  <-- sleep lives here
0x809300c7  mov ecx,eax
0x809300ce  test ecx,ecx
0x809300d0  jne 0x80930140          ; acquire!=0 -> return 1 (no dispatch)
0x809300db  call 0x80926970         ; DISPATCHER (cmd switch + authid gate)
... epilogue: re-lookup proc, dec [proc+0x5c4], if 0 -> [proc+0x5c0]=0 and
    wakeup(proc+0x5c0) via 0x80e329b0; return dispatcher result
```
No cmd/size validation and **no cred check** occurs before `call 0x809301c0`.
The copyin buffer (`rdx`, saved in `rbx`) is live and not yet freed across the
acquire/sleep (`sys_ioctl` frees it at ~`0x806f613f`, only after the handler
returns). So a block inside `0x809301c0` **does** hold our buffer — and does so
*before* the dispatcher and its authid gate. That part of the prior framing is
correct.

### P2. The authid gate is post-sleep (not the killer)

Dispatcher `0x80926970` is called only from `0x809300db` (xref: single caller).
It carries the authid gate `0x80811e10`, which is an inline
`cr_sceAuthID` compare (`[ucred+0x58] == 0x4800000000000009 || == 0x480100000000002c`)
— a Sony-system set WebKit lacks. This gate is reached only *after*
`0x809301c0` returns 0, i.e. after any sleep. Per the task's own rule a
post-sleep gate does not kill a holder, so this is **not** the reason gc fails.

### P3. The context state machine `0x809301c0` — where the sleep is, and its arm condition

`0x809301c0(edi = key = proc->p_pid, esi = mode)`. It `pfind`-looks-up the proc
by pid (`0x8053ddd0`, returns proc\*) and operates on three inline fields of
`struct proc`: state `+0x5c0`, refcount `+0x5c4`, flag `+0x5c8`. Three modes,
one per caller (xref of `0x809301c0` = exactly 3 sites):

| caller | mode (esi) | who |
|---|---|---|
| `0x809300c2` | 3 | gc **d_ioctl** top handler |
| `0x8092eae8` | 1 | gc **d_open** `0x8092eab0` |
| `0x80925b6f` | 2 | internal fn `0x80925b50` (also behind authid gate) |

Mode-3 path (`0x8093037d`), taken by the ioctl handler:
```
loop:
  r12 = pfind(pid)                         ; 0x80930393 call 0x8053ddd0
  if (!r12) return 1
  if ([r12+0x5c8] != 0) return 1           ; 0x809303a9
  ecx = [r12+0x5c0]                        ; state
  state==1 -> go sleep  (0x809303e0)
  state==2 -> return 1  (no sleep, no dispatch)
  state==3 -> acquire (refcount++)         ; shared with other mode-3 holders
  state==0 -> acquire (set state=3)
acquire (0x8093043f): [r12+0x5c0]=3 ; inc [r12+0x5c4] ; return 0
```
**The ioctl sleeps iff `proc+0x5c0 == 1` at the instant of the check.** State 0
or 3 acquire instantly (no block); state 2 errors out (no block). So the *only*
arming condition is state==1.

The sleep site (`0x809303e0`):
```
0x80930407  imul r8,[rip+0x322ffbe],0x3e8  ; r8 = tunable(@0x83b603d0) * 1000  -> sbt TIMEOUT
0x80930412  mov rdi,rbx                    ; ident = proc+0x5c0
0x80930415  mov rsi,r13                    ; lock
0x80930418  mov rcx,r15                    ; wmesg
0x8093041b  mov dword [rsp],0x100          ; flags = 0x100
0x80930422  xor edx,edx                    ; priority = 0  (no PCATCH in pri)
0x80930424  xor r9d,r9d                    ; pr = 0
0x80930427  call 0x80e322f0                ; _sleep
  after wake: re-read state; ==3 -> acquire; !=0 -> loop; ==0 -> acquire
```
`_sleep` ABI confirmed from its prologue (`0x80e322f0`): rdi=ident, rsi=lock,
edx=priority, rcx=wmesg, r8=sbt, r9=pr, [stack]=flags. **sbt is nonzero
(tunable×1000) → the sleep is TIMED and self-waking**; priority=0 (no PCATCH) →
not signal-interruptible. The tunable `0x83b603d0` sits in `.bss` (file offset
None), a runtime timeout value.

### P4. Why state==1 is not sandbox-armable into a controllable hold — THE KILLER

state==1 is written in exactly one place: gc **d_open** `0x8092eab0`
(mode-1 acquire at `0x8092eae8`). Flow:
```
0x8092eab0  d_open(dev,oflags,devtype,td=rcx)
0x8092eae2  edi = td->td_proc->p_pid
0x8092eae8  call 0x809301c0  (mode 1)        ; -> sets proc+0x5c0 = 1 (if it was 0)
0x8092eaed  test eax,eax ; jne 0x8092ebc5    ; acquire failed -> return
0x8092eb5a  call 0x80811a70                  ; authid check on ucred
0x8092eb67  test eax ; je 0x8092ebe5         ; -> normal body
            ... body under GLOBAL gc locks (0x806cf8d0/0x806cfe70) ...
release:    pfind(pid); [proc+0x5c0]=0; [proc+0x5c8]=0; wakeup(proc+0x5c0)
0x8092ebe4  ret
```

Four independent facts, each fatal to a controllable holder:

1. **state==1 exists only transiently inside d_open's own body.** It is set at
   `0x8092eae8` and cleared on every exit path (e.g. `0x8092eb9d
   mov dword [rcx+0x5c0],0`). There is no sandbox syscall that leaves
   `proc+0x5c0==1` parked across syscalls.

2. **d_open never blocks on an attacker-signalable condition while holding
   state==1.** Enumerated every call in `0x8092eab0`'s body: it contains **no
   `_sleep` (0x80e322f0)**. Its only potentially-blocking primitive is the
   sleepable *global* gc lock `0x806cf8d0` (verified: `cmpxchg [lock],curthread`
   against unlocked sentinel 4). That lock is a kernel GPU-internal object; the
   sandbox has no primitive to acquire and hold it, so it cannot freeze d_open
   mid-body. d_open therefore runs to completion in microseconds and drops
   state back to 0.

3. **You cannot stack openers to extend the window.** mode-1 (d_open) itself
   *sleeps* when state is 1 **or** 3 (mode-1 path `0x809302bc`). So while one
   thread holds state==1, every other same-process gc `open()` queues behind it
   instead of extending the hold; only one thread is ever in the state==1
   region per process.

4. **Release is not attacker-controlled.** A parked mode-3 ioctl wakes when the
   concurrent d_open finishes (`[proc+0x5c0]=0` + `wakeup`, release path
   `0x8092eb69`/epilogue) **or** when the timed `_sleep` expires. Neither is
   tied to the attacker's schedule, so the buffer cannot be held across a chosen
   dce op-2 read and freed afterward on command.

The gc d_open authid check `0x80811a70` does **not** rescue this: it only denies
authid `0x4800000000000003` (`sete al` on `[ucred+0x58]==0x4800000000000003`;
`je` taken when NOT equal → normal body). WebKit's authid differs, so WebKit
*can* enter d_open and does briefly hold state==1 — but per facts 1–4 that hold
is uncontrollable. (Note: devfs node permissions / sandbox devfs visibility of
`/dev/gc` are a separate, console-only gate not encoded in the ELF; even
granting open access, the holder is dead.)

### P5. Buffer handling across the (hypothetical) sleep

For completeness: if a mode-3 ioctl did sleep, it holds the raw `M_IOCTLOPS`
copyin buffer (`rdx`→`rbx`), not a softc copy — the dispatcher that might copy
`data` into a softc runs only *after* the acquire returns 0. So there is no
"stronger persistent softc holder" variant here either; the buffer is the raw
ioctl allocation, freed on handler return.

### P6. cmd/size reachability (favorable, but moot)

The top handler does no cmd/size validation before the acquire, so an
inflated-LEN `IOC_IN` cmd (LEN 0x801–0x1000 → 4096 malloc zone) on a gc fd would
`malloc`+`copyin` our content (`sys_ioctl` `0x80e34bd0`/`0x80460eb0`) and reach
the acquire/sleep regardless of cmd number (dispatch is post-sleep). The cmd
encoding mechanism is fine; it is the hold semantics (§P4) that fail.

### P7. 13.60 cross-check

13.60 gc top handler `0x809322c0` is structurally byte-identical: `mov rax,[r8+8]`,
`mov esi,3`, `mov edi,[rax+0xbc]` (p_pid), `call 0x809323e0` (13.60 context fn,
the equivalent of `0x809301c0`). Same mode-3, same per-proc-pid key, same
pre-dispatch acquire. The mechanism and its DEAD verdict carry across
13.60↔14.22 and are expected to hold on the 14.00 console.

---

## SECONDARY sweep

For each: (a) sandbox-armable pre-dispatch block? (b) persistent attacker-sized
(2047–4094 B) copyin buffer retained past the syscall? Scanned each entry for
`_sleep 0x80e322f0`, `malloc 0x80e34bd0`, `copyin 0x80460eb0`, and the sleepable
global lock `0x806cf8d0`, then read each prologue.

- **hid `0x808a5080`** — immediate `cmp rsi,<cmd const>` binary search
  (`0x80184807`, `0x800c4801`, `0x80084802`, …) → jump dispatch. No pre-dispatch
  call of any kind. Unknown inflated cmd → default (`0x803b0004`-style ENOTTY).
  Valid cmd sizes are tiny fixed (0x18/0x0c/0x08). **DEAD (a) and (b).**

- **hmd_cmd `0x80c18f70`** — reads p_pid into edi but then goes straight to a
  `cmp rsi` range check + `movsxd`/`jmp rsi` jump table (`0x80c18fd1-d8`).
  No pre-dispatch block; unknown cmd → `0x80c193e8` (ENOTTY). Cmd sizes
  0x8008/0x8010 (8/16 B). **DEAD.**

- **hmd_snsr `0x80c19580`** — reads p_pid, immediate `cmp rsi,<cmd>` chain →
  dispatch; unknown → `0x80c19676`. Cmd sizes 0x8004/0x8008/0x8010. **DEAD.**

- **hmd_3da `0x80c196b0`** — immediate `cmp rsi,<cmd>` chain → dispatch; unknown
  → `0x80c19722`. Small fixed sizes. **DEAD.**

- **hmd2_cmd `0x808dc430`** — one pre-switch gate `call 0x80e0c830`
  (`cmp eax,1 ; jne 0x808dc5d8` bail), then `cmp r15,<cmd>` jump dispatch.
  `0x80e0c830` takes the global lock `0x806cf8d0`, reads a global enable counter,
  **unlocks `0x806cfe70` and returns** within the gate (tail:
  `0x80e0c85c call 0x806cfe70 ; mov eax,r14d ; ret`). Short self-releasing
  critical section — not a held block across the handler, no buffer retained.
  **DEAD.**

- **camera `0x80cd5470`** — pre-switch setup calls `0x80c96220`, `0x80c95590`,
  `0x80c95e70` (`cmp al,1` device-ready/handle checks returning bools), then the
  cmd dispatch. One-level scan of all three: **no `_sleep`, no global lock
  `0x806cf8d0`, no `malloc`** in their first 0x300. No armable block and no
  retained attacker-sized alloc found. **DEAD** (checks were traced one call
  level deep; a deeper hidden sleep is not expected given the bool-return shape
  but is the only residual camera uncertainty).

No secondary device offers a sandbox-armable pre-dispatch block or a persistent
attacker-content 4096-zone allocation. Path B still lacks a 4096-zone holder
from this device set.

---

## Method / provenance
- `/tmp/kd/kdis.py` (capstone linear disasm, seg→file mapping), `xref.py`
  (e8/e9 rel32 xref scan), `rangecalls.py` (call-target enumeration),
  `rd.py` (qword dump). `python3 -I`.
- Load-bearing addresses verified by direct disassembly/bytes as quoted above.
