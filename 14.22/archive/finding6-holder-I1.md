# Finding 6 / holder I1 — gc as a 4096-zone blocking holder

**VERDICT (gc): DEAD.** gc's pre-dispatch sleep is real and *does* hold the
sys_ioctl M_IOCTLOPS copyin buffer, but it fires **only while the per-process gc
context is in state==1**, and the *sole* writer of state==1 is gc's own
`d_open`, which holds it for a bounded, non-blocking critical section and
unconditionally releases it (`state:=0` + `wakeup`) on every exit path. There is
no sandbox-reachable lever to pin state==1 across the dce op-2 read, and the
release wakes the sleeper. Not sandbox-armable as a durable, releasable hold.

**VERDICT (secondary sweep): no viable holder found.** camera / hid / hmd_cmd /
hmd_snsr / hmd_3da / hmd2_cmd all dispatch on the full cmd word within the first
~0x10–0x80 bytes; their pre-dispatch regions contain no `_sleep`-reachable block
(checked transitively to depth 4) and no general-malloc (0xffffffff80e34bd0)
call at all — so neither a pre-dispatch sandbox-armable block nor a persistent
content-controlled 4096-zone allocation. Pre-dispatch checks are bail-not-block
(the sce_zlib failure mode).

All addresses unslid (link base 0xffffffff80210000). Short `0x80…` =
`0xffffffff80…`. Disassembly: capstone 5.0.7 / pyelftools directly against
`14.22/kernel.elf`, cross-checked `13.60/kernel.elf`.

---

## 1. The gc ioctl path is genuinely pre-dispatch (confirmed)

gc cdevsw `0x824454b0` (d_version 0x17122009), fields:

| off | role | value | resolves to |
|-----|------|-------|-------------|
| +0x10 | d_open  | thunk `0x80472430` | `jmp 0x8092eab0` |
| +0x20 | d_close | thunk `0x80472438` | `jmp 0x80930090` |
| +0x38 | d_ioctl | `0x80473c50` | top handler `0x809300a0` |
| +0x48 | d_mmap  | `0x80474958` | — |

Top ioctl handler `0x809300a0`, signature `(dev,cmd,data,fflag,td)` =
(rdi,rsi,rdx,rcx,r8). It calls the acquire state-machine **before** the real
dispatcher:

```
0xffffffff809300aa: 49 8b 40 08       mov  rax,[r8+8]        ; td->td_proc (p)
0xffffffff809300ae: 49 89 f7          mov  r15,rsi           ; r15 = cmd
0xffffffff809300b1: be 03 00 00 00    mov  esi,3             ; mode = 3
0xffffffff809300b9: 48 89 d3          mov  rbx,rdx           ; rbx = data (copyin buf)
0xffffffff809300bc: 8b b8 bc 00 00 00 mov  edi,[rax+0xbc]    ; edi = p->p_pid
0xffffffff809300c2: e8 f9 00 00 00    call 0xffffffff809301c0 ; ACQUIRE (mode 3)  <-- sleeps here
0xffffffff809300c7: 89 c1             mov  ecx,eax
0xffffffff809300c9: b8 01 00 00 00    mov  eax,1
0xffffffff809300ce: 85 c9             test ecx,ecx
0xffffffff809300d0: 75 6e             jne  0xffffffff80930140 ; acquire!=0 -> return 1, NO dispatch
0xffffffff809300d2: 4c 89 ff          mov  rdi,r15           ; cmd
0xffffffff809300d5: 48 89 de          mov  rsi,rbx           ; data
0xffffffff809300d8: 4c 89 f2          mov  rdx,r14           ; td
0xffffffff809300db: e8 90 68 ff ff    call 0xffffffff80926970 ; real dispatcher (authid gate + cmd switch)
```

The acquire call `0x809300c2` precedes the dispatcher call `0x809300db`. The
acquire takes only `(pid, mode=3)` — **it never looks at `cmd` or `data`** — so
an inflated-LEN / unknown cmd reaches (and sleeps in) the acquire exactly like a
valid one. The authid gate (`0x80811e10`, see §2) and the cmd `switch` both live
inside the dispatcher `0x80926970` → strictly **post-sleep**. Pre-dispatch sleep:
**confirmed**.

The dispatcher `0x80926970` at `0x809269c8` calls authid `0x80811e10` on
`[td+0x140]` (ucred) but only *saves* the result (`ebx`) for per-op use; it is
not a hard entry gate, and the cmd `switch` (`0x809269f9+`, comparing r14=cmd to
`0x4004813a`, `0x4004813d`, `0x80088140`, `0xc0048113`, …) returns ENOTTY-style
for an inflated-LEN cmd — again post-sleep, irrelevant to the hold.

## 2. No priv/authid gate *before* the sleep

The top handler (§1) does nothing between entry and the acquire call except read
`p->p_pid`. The acquire `0x809301c0` is pure context bookkeeping. Both authid
checks are ucred-authid equality tests and are reached only *after* the sleep:

```
0xffffffff80811e10: mov rax,[rdi+0x58]                      ; ucred authid
  ... sete on 0x4800000000000009 / 0x480100000000002c       ; (dispatcher gate)
0xffffffff80811a70: cmp qword [rdi+0x58], 0x4800000000000003 ; (d_open check)
```

So no pre-sleep privilege gate exists. (Note: whether the WebKit sandbox devfs
ruleset even exposes `/dev/gc` is a profile question not answerable from the
kernel ELF — **console-only**. gc `d_open` itself takes the *continue* path for a
non-system authid — `0x8092eb5a call 0x80811a70; 0x8092eb67 je 0x8092ebe5` jumps
to the continue path when authid != 0x…3 — so d_open does not bounce a non-system
opener on authid.)

## 3. The sleep is NOT durably sandbox-armable — this is the killer

Acquire state-machine `0x809301c0(pid, mode)` operates on a **per-process**
context fetched by pid via `0x8053ddd0(pid)`. Context fields:
`+0x5c0` = state, `+0x5c4` = shared refcount, `+0x5c8` = byte flag.

The mode-3 path (`0x8093037d`, the path the top handler uses) decides purely on
state `[ctx+0x5c0]`:

```
0xffffffff809303a9: cmp byte [r12+0x5c8],0 ; jne -> return 1 (error, no sleep)
0xffffffff809303b8: mov ecx,[r12+0x5c0]    ; state
  state==1 -> 0x809303e0  SLEEP (loop)
  state==2 -> 0x8093046e  return 1 (error, no sleep)
  state==3 -> 0x8093043f  state:=3, inc refcount -> success (no sleep)
  state==0 -> 0x8093043f  state:=3, inc refcount -> success (no sleep)
```

So **state==1 is the one and only trigger for the sleep.** The sleep itself
(`0x80930427`):

```
0xffffffff8093041b: c7 04 24 00 01 00 00  mov dword [rsp], 0x100   ; flags = PCATCH
0xffffffff80930422: 31 d2                 xor edx,edx              ; priority = 0
0xffffffff80930424: 45 31 c9              xor r9d,r9d              ; pr = 0
0xffffffff80930427: e8 c4 1e 50 00        call 0xffffffff80e322f0  ; _sleep
```
`_sleep(ident=ctx+0x5c0, lock=<global lockobj>, pri=0, wmesg, sbt, pr=0,
flags=0x100)`. flags **0x100 = PCATCH** → interruptible by signal; sbt is a bss
timeout global (statically 0 → indefinite). (The task's "pri 0x100" is actually
the PCATCH flag, not priority.)

**Who sets state==1?** Scanning every caller of the acquire `0x809301c0`:
- `0x809300c2` — top ioctl handler, **mode 3** (→ state 3).
- `0x80925b6f` — mode **2** (→ state 2, terminal/cleanup; makes mode-3 *error*, not sleep).
- `0x8092eae8` — mode **1** (→ state 1). This is inside **gc d_open** (`0x8092eab0`,
  the only reference to which is `jmp from 0x80472430` = the d_open thunk).

So the exclusive state==1 is set **only by gc d_open**, as an open-serialization
lock. And d_open releases it on *every* exit through `0x8092eb69`:

```
0xffffffff8092eb85: e8 ..            call 0xffffffff8053ddd0   ; ctx = lookup(pid)
0xffffffff8092eb8c: test rax,rax ; je 0x8092ebb3               ; skip only if no ctx
0xffffffff8092eb9d: c7 81 c0 05 00 00 00000000 mov dword [rcx+0x5c0],0  ; state := 0
0xffffffff8092eba7: c6 81 c8 05 00 00 00         mov byte  [rcx+0x5c8],0  ; flag  := 0
0xffffffff8092ebae: e8 fd 3d 50 00               call 0xffffffff80e329b0  ; wakeup(ctx+0x5c0)
```

Every d_open exit (success and error: `0x8092eecd`, `0x8092ed90`, `0x8092ee46`,
`0x8092ee57`, `0x8092ef92`, `0x8092efa4`, …) jumps to `0x8092eb69`. The only
bypass is the acquire-*failed* early-out `0x8092eaef jne 0x8092ebc5`, which never
acquired state in the first place. **d_open never returns with state==1 held** —
it is not held for the fd lifetime.

Consequence: to make the top-handler mode-3 ioctl sleep, a *concurrent* d_open on
the same process must be parked mid-critical-section (state==1) for the entire
dce op-2 window. d_open's critical section is bounded, non-blocking device setup
(a `malloc(0x620, M_WAITOK)` at `0x8092eeea` plus refcount/mutex work); it offers
no sandbox-controllable indefinite stall. Pipelining opens does not help: each
completing d_open fires `wakeup` (`0x80e329b0`), waking the mode-3 sleeper, which
re-reads state and slips through as soon as it observes state 0/3. There is no
way to hold the sleeper across an attacker-timed read, and no clean
release-on-demand. **Dead, for the same class of reason as sce_zlib: the state
that gates the sleep is set only by a path we cannot pin, not by our own ioctl.**

## 4. Release / wake (for completeness)

Release is refcount-driven in the top handler tail (`0x809300e0`–`0x80930127`):
`dec [ctx+0x5c4]; if 0 { [ctx+0x5c0]:=0 }; wakeup(ctx+0x5c0)` via
`0x80e329b0`. Plus PCATCH means a signal to the blocked thread interrupts the
sleep. So *if* the sleep could be armed, it would be releasable; but it cannot be
durably armed (§3).

## 5. Buffer held across sleep (confirmed), blocking-not-persistent

The sleep is inside `0x809301c0`, called from the top handler, which has not yet
returned — so `sys_ioctl` has not reached its free at `0x806f613f`. The
M_IOCTLOPS copyin chunk (rdx=data, size = cmd LEN bits, independent of
group/num) is still live for the whole sleep. gc does **not** copy `data` into a
softc before the acquire (the handler saves rbx=data but passes only pid/mode to
the acquire) → it would be a *blocking* holder of the raw M_IOCTLOPS chunk, not a
persistent one. Moot given §3.

## 6. Direction / cmd validation

The acquire ignores cmd and data entirely (§1), so an inflated-LEN IOC_IN cmd
reaches the sleep with no pre-dispatch validation. A cmd with LEN in
[0x801,0x1000] and IOC_IN set would land a 4096-zone M_IOCTLOPS buffer with fully
controlled content — the mechanics are fine; only the arming (§3) fails.

---

## Secondary sweep (camera / hid / hmd_cmd / hmd_snsr / hmd_3da / hmd2_cmd)

All six d_ioctl targets are real functions (not thunks) at the given addresses.
Each dispatches on the full cmd word almost immediately and has no
pre-dispatch sleep and no 4096-zone general-malloc:

| handler | entry | first cmd-compare (`cmp esi/rsi,imm`) | pre-dispatch `_sleep` reachable? | general-malloc in body? |
|---------|-------|----------------------------------------|----------------------------------|--------------------------|
| camera d_ioctl | `0x80cd5470` | via sub-calls `0x80c96220`/`0x80c95590`/`0x80c95e70` then switch | no (depth-4) | none |
| camera d_open  | `0x80ccea00` | `0x80ccea07` (+7) | n/a | none |
| hid     | `0x808a5080` | `0x808a50dc` | no | none |
| hmd_cmd | `0x80c18f70` | `0x80c18fc0` | no | none |
| hmd_snsr| `0x80c19580` | `0x80c195e1` | no | none |
| hmd_3da | `0x80c196b0` | `0x80c196c8` | no | none |
| hmd2_cmd| `0x808dc430` | `0x808dc45f` (after pre-check) | no | none |

- **camera d_ioctl** runs three pre-dispatch sub-calls (`0x80c96220`,
  `0x80c95590`, `0x80c95e70`) on every ioctl; none reaches `_sleep 0x80e322f0`
  within depth 4. `0x80c95e70` returns a status byte and the handler *bails*
  (`cmp al,1`/`test`) rather than blocking — a check, not an armable block.
- **hmd2_cmd** opens with `call 0x80e0c830; cmp eax,1; jne 0x808dc5d8` — a
  pre-dispatch readiness/power check that bails if `!=1` (no `_sleep` reachable).
  This is structurally the sce_zlib dead-end (gated on external state, bail-not-block).
- No handler body contains a call to the general kernel malloc
  `0xffffffff80e34bd0` (the allocator that would land in the "4096" zone), so none
  stashes an attacker-content-controlled 2047–4094 B buffer in a softc/list that
  survives the syscall. (Per-op sub-handlers behind each cmd switch were not
  exhaustively walked; but a persistent 4096-zone holder would require a
  general-malloc of a 2047–4094 B chunk filled verbatim from ioctl `data` and
  retained — none is visible in the dispatch frontends, and device-private pools
  do not live in the malloc 4096 zone.)

No viable blocking or persistent holder in the secondary set.

---

## Firmware stability (13.60 ↔ 14.22)

The gc mechanism is firmware-stable. 13.60 top handler `0x809322c0` is
**instruction-identical** to 14.22 `0x809300a0` (same prologue, `mov esi,3`,
`mov edi,[[r8+8]+0xbc]`, acquire-then-check-then-dispatch), differing only in
call targets: acquire `0x809323e0`, dispatcher `0x809291f0`. 13.60 gc cdevsw
`0x82414d50`: d_open thunk `+0x10 = 0x8047cb40`, d_ioctl thunk `+0x38 =
0x8047d420`. The state semantics (state==1-only sleep; d_open as sole state==1
setter releasing on exit) therefore carry across both firmwares. The DEAD verdict
is structure-stable and does not depend on 14.00-specific addresses.

## Console caveats

- Whether `/dev/gc` is reachable from the WebKit sandbox devfs ruleset is not
  determinable from the kernel ELF (sandbox profile) — **console-only**. The
  verdict is DEAD regardless, because the arming failure (§3) is intrinsic to the
  state machine, not to reachability.
- No address-specific 14.00 claim is made; all load-bearing facts are
  byte/structure-identical across 13.60 and 14.22.
