# RED-TEAM review — Deliverable 2 (stable kernel-ROP epilogue)

Reviewer: ReviewEpilogue. Target: `14.22/kernel.elf` (unslid base `0xffffffff80210000`, LOAD1 .text
`0x80210000..0x80ef0000`, file-off = VA − `0xffffffff80200000`). Plan under review:
`finding-reliable-jailbreak-plan.md` §"DELIVERABLE 2". All VAs UNSLID; `+slide` at runtime
(`slide = 0xB62C8F0` this boot; `.text` delta 0 vs 14.00 per project premise — no 14.00 dump exists,
so every "undrifted 14.00" verdict is PASS *conditional on the delta-0 premise*, re-proven here only
against 14.22).

Every claim was disassembled from `kernel.elf` with capstone (`tools/kdis.py`) and cross-checked
against the live harness (`finding-lean-fire.md`, `finding-cap62-rop.md`).

---

## Bottom line

| # | Claim | Verdict |
|---|---|---|
| 1 | Frame layout: `S`@off, `[S]=0x80e32b24+slide`, `[S+0x30]` the only control cell, `[S+8..0x28]`=pop seq | **PASS** (with 1 doc correction) |
| 2 | `jmp 0x80e32b24` leaves no register/`gs`/`td`/`critnest` wrong; pops fully reload clobbered regs | **PASS** (one real risk — r13 — verified harmless; 1 runtime CAVEAT) |
| 3 | td_lock/spinlock/IF consistent; dangling-selfd UAF cured not moved | **PASS** but only under a **hard, under-stated constraint** |
| 4 | GPU-DMA save/restore of the window feasible; restore+resume gadgets undrifted | **PASS on gadgets; FAIL on the window boundary** — `[S+0x80]` is load-bearing (off-by-one) |

**Two things to fix before firing** (either hard-locks the console):
- **(4) Window boundary.** `[S+0x80]` is a live return address consumed on the natural unwind. The
  plan's save window text ("`[S+0x30 .. S+0x80]`") and its count ("10 qwords") disagree by one. The
  GPU-DMA plant MUST NOT write at/above `[S+0x80]` (DMA-buf off `0x3538`), and the save/restore MUST
  cover exactly the plant's write footprint. See §4.
- **(3) Lock/IF window.** The body **and** the restore loop **and** the resume all execute while the
  thread spin-lock is held and IF=0. Any fault / any gadget that touches a lock, `sti/cli`, or
  unmapped kernel memory = instant hard-lock (CPU wedged holding a spinlock). The plan does not call
  this out. See §3.

---

## Claim 1 — Frame layout — PASS

Disassembly of the resume block and the call that creates `[S]`:

```
mi_switch (0x80e32a30) prologue:
  0x80e32a30  push rbp
  0x80e32a34  push r15 ; push r14 ; push r12 ; push rbx      ; saves {rbp,r15,r14,r12,rbx} (NO r13)
  ...  no `sub rsp` for locals before the switch call ...
  0x80e32b1f  call 0xffffffff808c1db0                        ; cpu_switch; pushes retaddr 0x80e32b24 = [S]
resume (cpu_switch ret lands here):
  0x80e32b24  mov rdi, gs:[0x18]                             ; pc_deadthread
  0x80e32b2d  test rdi,rdi ; 0x80e32b30 je 0x80e32b4a
  0x80e32b4a  pop rbx    ; [S+0x08]
  0x80e32b4b  pop r12    ; [S+0x10]
  0x80e32b4d  pop r14    ; [S+0x18]
  0x80e32b4f  pop r15    ; [S+0x20]
  0x80e32b51  pop rbp    ; [S+0x28]
  0x80e32b52  ret        ; [S+0x30]  ← the single control cell
```

- `call cpu_switch` at `0x80e32b1f` is 5 bytes ⇒ next = `0x80e32b24` = `[S]`. **Confirmed.**
- The resume pops `{rbx,r12,r14,r15,rbp}` in exactly the reverse of mi_switch's prologue pushes, with
  no intervening locals, so `[S+8..0x28]` are precisely mi_switch's 5 saved callee-saved and `[S+0x30]`
  is mi_switch's return-to-caller. **The kernel's own b4a sequence defines the frame — ground truth.**
- Harness cross-check (`finding-lean-fire.md` fire_cap62): gate reads `sVal=[0x34b8]`, asserts
  `sVal−0x80e32b24==slide`; reads `sqVal=[0x34e8]` (=`[S+0x30]`), asserts `sqVal−0x80e472c7==slide`;
  reads `[S+8]=0x34c0`, `[S+0x18]=0x34d0`, `[S+0x20]=0x34d8(=td=r15)`, `[S+0x28]=0x34e0`. These map
  1:1 to the disasm (`r15` is mi_switch's `mov r15,gs:[0]` @`0x80e32a3b` = curthread, hence the
  harness label "TD"). **Independent confirmation.**

**Verified value of `[S+0x30]` (the control cell):** it is the return after `sleepq_catch_signals`'
`call sleepq_wait_block_thread_switch`:
```
sleepq_catch_signals 0x80e47180: 0x80e472c2  call 0xffffffff80e46fd0   ; ret = 0x80e472c7
sleepq_wait_block_thread_switch 0x80e46fd0: 0x80e4705c  jmp 0xffffffff80e32a30   ; TAIL-JMP to mi_switch
```
So mi_switch is **tail-called**, and `[S+0x30] = 0x80e472c7` — exactly the harness' `sqVal` constant.
The plan's chain ("`0x80e46fd0 → 0x80e32a30`") is a `jmp`, not a `call`; the resume reasoning is
unaffected but the arrow should read *tail-jmp*.

**Doc correction (not a defect):** "saved RA at page-offset `0x34b8`" mixes two frames. `0x34b8` is the
offset of `[S]` inside the multi-page **DMA/P mapping**; the true **kstack-page** offset of `S` is
`0x4b8` (harness: `S_kern=(rbp&~0xfff)|0x4b8`). Plan line 47 ("lives in that single page") is therefore
loose — `0x34b8` cannot be a single-page offset. Restate as "DMA-buf off `0x34b8` = kstack page-off
`0x4b8`".

---

## Claim 2 — register/gs/td/critnest state after `jmp 0x80e32b24` — PASS

**The 5 callee-saved are fully reloaded.** When we `jmp 0x80e32b24` with `RSP=S+8`, the b4a sequence
pops `rbx/r12/r14/r15/rbp` from the pristine `[S+8..0x28]` (the pivot only touches `[S+0x30..]`, see §4),
so **any clobber the body did to those 5 is cured.** Confirmed: those cells are mi_switch's saved regs
and we never write them.

**The one real hole — r13 — verified harmless.** mi_switch does NOT save/restore `r13` (prologue has
no `push r13`). On a *natural* wake `r13` is restored by `cpu_switch` (`0x808c1db8 push r13`), which our
`jmp 0x80e32b24` **bypasses**, and b4a does **not** reload r13. So after the jmp, `r13` = whatever the
body/pivot left. I traced whether the resume path reads it:

```
[S+0x30]=0x80e472c7 : jmp 0xffffffff80e473bd
0x80e473bd  mov eax, r12d        ; ONLY callee-saved read-before-reload = r12
0x80e473c0  add rsp, 0x18
0x80e473c4  pop rbx ; pop r12 ; pop r13 ; pop r14 ; pop r15 ; pop rbp   ; r13 reloaded here from the
0x80e473ce  ret                  ;   PRISTINE sleepq_catch_signals frame, BEFORE any use
```
`r13` is popped from `sleepq_catch_signals`' own stack slot (outside `[S..S+0x80]`, untouched by the
plant) before it is ever read ⇒ **incoming r13 is don't-care. No bug.** Same for r14/r15/rbx/rbp at
`0x80e473c4`.

**The single live-read callee-saved is `r12`** (`mov eax,r12d` @`0x80e473bd`, the select return value).
It is delivered correctly: `r12` at `sleepq_catch_signals`' call site `0x80e472c2` → unchanged through
`sleepq_wait_block_thread_switch` (no r12 write) → mi_switch entry → pushed to `[S+0x10]` → b4a pops it
back. We never touch `[S+0x10]`, so `r12`/eax is the correct value. **PASS.**

**gs base / td / critnest:** untouched — we `jmp` into the live kernel thread context (not re-enter
`cpu_switch`), the body is pure memory-write ROP, and `gs`/`td`(`gs:[0]`)/`td_critnest` are MSR/per-CPU
state the chain never modifies. `mov rdi,gs:[0x18]` @`0x80e32b24` only needs a valid kernel `gs`, which
holds. **PASS.**

**CAVEAT (runtime, low-probability) — the `pc_deadthread` branch.** `0x80e32b24` branches on
`gs:[0x18]`:
```
0x80e32b30 je 0x80e32b4a        ; deadthread==0 → the good path (ret [S+0x30])
else: 0x80e32b32 xor eax,eax ; mov gs:[0x18],rax ; pop rbx..rbp ; 0x80e32b45 jmp 0xffffffff80dbbb40
```
`0x80dbbb40` is a thread reaper (`lock sub [rax+0x334],1` then list surgery), and that path **does not
consume `[S+0x30]`** — it never reaches our pivot. If `pc_deadthread` on the wake CPU is non-zero at the
victim's wake, the *fire does not fire* (control goes to the reaper with our planted pivot sitting at
`[S+0x30]`, `rsp=S+0x30`) → unpredictable. Probability is low (`pc_deadthread` is transient and
self-clearing at `0x80e32b34`), but it is a real non-determinism the plan never states. *Mitigation:*
the GPU-DMA self-check can read `gs`-less state poorly, so prefer draining/settling (no thread exits in
the last ~15 ms before wake — the plan already keeps workers parked, which helps) and treat a missed
beacon as a retry, never assume the body ran.

---

## Claim 3 — locks / IF / selfd-UAF cure — PASS, under a hard constraint

**td_lock is held at `0x80e32b24` and released on the replayed path.** The thread spin-lock is released
up in `sleepq_wait_thread_resume_status`:
```
0x80e47148 mov rax, gs:[0]
0x80e47151 mov rdi, [rax]        ; curthread (td)
0x80e4715a add rdi, 0x18         ; &td_lock mtx  (td+0x18)
0x80e4715e call 0xffffffff806d03f0 ; mtx/spin unlock (checks recursion [rdi-0xc], releases, mov [rdi],4)
0x80e4716c pop rbx ; pop r14 ; pop rbp ; 0x80e47170 ret
```
Because the epilogue **replays the identical instruction stream from `0x80e32b24` onward with a
byte-identical frame**, the unlock at `0x80e4715e` runs exactly as on a natural wake. The plan's claim
("td_lock held ⇒ no park-forever; `spin_unlock_fast_path(td+0x18)`") is **confirmed** (lock mtx at
`td+0x18`, released via `0x806d03f0`).

**selfd/seltd cleanup genuinely runs ⇒ UAF cured, not moved.** The natural return climbs
`sleepq_catch_signals → sleepq_wait_thread_resume_status → _sleep → seltdwait → kern_select`, and
`kern_select` (`0x806f6580`) runs its teardown on normal return:
```
0x806f6810 / 0x806f68cc / 0x806f69a4  call 0xffffffff80e46cc0   ; seltdclear/selfd release ×3 (read/write/except sets)
0x806f681e / ...                      call 0xffffffff80460eb0
0x806f6885 / ...                      call 0xffffffff80460c20
```
The current (buggy) resume jumps to `0x80e4710c` with a hard-coded `rsp≈S+0x88` and stale regs, so the
subsequent `pop rbx;pop r14;pop rbp;ret` @`0x80e4716c` pop from the wrong slots ⇒ corrupted return and
the dangling selfd records are never properly unlinked (the observed delayed hard-lock). Replaying from
`0x80e32b24` with a correct frame reaches the three `0x80e46cc0` cleanups with correct `rsp`/regs ⇒ the
selfd records are unlinked. **Cured.** (The independent GPU-double-owner "WakeReclaimHazard" — keep the
hijacked worker alive, do not `munmap`/`close` P — is correctly identified by the plan and is
orthogonal to the frame.)

**HARD CONSTRAINT the plan under-states.** The body fires at `ret [S+0x30]` **while the thread spin-lock
is still held and IF=0** (the lock is not released until `0x80e4715e`, far up the replay). Therefore the
**entire** sequence — body RMW, the 10-triple restore loop, and the resume pivot — executes in a
spinlock-held, interrupts-disabled critical section on that core. Consequences that MUST be honored:
- No gadget may fault (touch unmapped/XOM kernel memory) → a fault here wedges the CPU holding a
  spinlock with IF=0 = hard-lock, no clean recovery.
- No gadget may take/drop any lock, `sti/cli`, or alter `td_critnest`/`md_spinlock_count`/IF — else the
  later `0x806d03f0` unlock + `spinlock_exit` leaves IF/critnest unbalanced (either IF stays off into
  userland, or an early `sti` re-enables interrupts under a spinlock → double fault / reentrancy).
- The body must use only direct memory writes (the plan's "ucred RMW + one pktinfo write" via planted
  gadgets qualifies — **no** `copyin/copyout`, `malloc(M_WAITOK)`, or any sleeping call).
Keep the chain minimal. This is correct-but-fragile; put it in the plan as a firing invariant.

---

## Claim 4 — save/restore feasibility + gadgets — PASS on gadgets, **FAIL on the window boundary**

**Resume/restore gadgets all present and undrifted (14.22):**
```
0x804993ba  pop rcx ; ret                      (GPC)
0x80498da9  pop rax ; ret                       (G_POPRAX)
0x8058ea87  mov qword [rax+0x60], rcx ; ret     (GST — clean 2-insn store; +0x60 is why rax=S+off-0x60)
0x8049974a  pop rsp ; ret                       (clean resume pivot: cell=S, ret pops pristine [S]=0x80e32b24)
0x8047af6b  pop rsp ; pop r13 ; pop r14 ; pop r15 ; pop rbp ; ret   (existing entry pivot)
```
`mov [rax],rcx;ret` does NOT exist (count 0), so the `+0x60` form at `0x8058ea87` is the right choice.
10 restore triples (≈50 cells) + body (~16 cells) + pivots fit easily in the `C=S−0x400` scratch
(0x400 = 128 qwords). Pre-fire SAVE is a GPU-DMA read — trivial, the gate already reads the frame.
**Feasible. PASS.**

**FAIL — the save/restore window is off by one; `[S+0x80]` is load-bearing.** I traced `rsp` across the
full replay:
```
ret @0x80e32b52  consumes [S+0x30]   → rsp=S+0x38
jmp 0x80e473bd ; add rsp,0x18        → rsp=S+0x50
pop rbx[S+0x50] r12[S+0x58] r13[S+0x60] r14[S+0x68] r15[S+0x70] rbp[S+0x78]  → rsp=S+0x80
ret @0x80e473ce  consumes [S+0x80]   ← RETURN ADDRESS into sleepq_wait_thread_resume_status (0x80e4710c+slide)
```
So `[S+0x80]` is **consumed as a return address** on the natural unwind. The plan says SAVE
"`[S+0x30 .. S+0x80]`" but also "**10 qwords**" — those disagree: 10 qwords is `[S+0x30..S+0x78]`
(exclusive of `0x80`), which **omits the live return at `[S+0x80]`**. The values in `[S+0x50..0x78]` are
don't-care (they feed `rbx/r12/r13/r14/r15/rbp` that are either overwritten or unused upstream — only
`rsp` advancement matters, which is value-independent), but **`[S+0x80]` must be pristine or the
`0x80e473ce ret` returns to garbage → hard-lock.**

Fix — pick ONE, and state it as a firing invariant:
- **Preferred:** bound the GPU-DMA plant's write footprint to exactly `[S+0x30..S+0x78]` (DMA-buf off
  `0x34e8..0x3530`, 10 qwords) and **never** write at/above `[S+0x80]` (DMA-buf off `0x3538`). Then
  `[S+0x80]` stays the pristine `0x80e4710c+slide` and the 10-qword save/restore is exactly right.
  (The minimal plant only needs `[S+0x30]`=entry-pivot and `[S+0x38]`=`C`, so this is easy — just do
  not use a rounded/padded DMA block that spills to `0x3538`.)
- **Or:** extend SAVE/RESTORE to **11 qwords** `[S+0x30..S+0x80]` inclusive and make "10 qwords" read
  "11". Either is safe; the current wording is not.

Everything at/above `[S+0x80]` (`[S+0x88..0xA0]` = `sleepq_wait_thread_resume_status`' own frame) is far
from `C=S−0x400` and from any sane plant footprint, so no higher cell is at risk **provided** the plant
honors the bound above.

---

## Residual checklist for the implementer
1. Clamp the GPU-DMA WriteA/plant block so its highest written qword is `[S+0x78]` (off `0x3530`); assert
   it in the harness before firing. (§4)
2. Keep body+restore+resume branch-free, fault-free, lock/`sti`-free (spinlock held, IF=0). (§3)
3. Resume with `pop rsp(=S); ret` (`0x8049974a`) — `[S]` is never overwritten, so `ret` pops the
   pristine `0x80e32b24`. Do NOT reuse `0x8047af6b` for resume (its trailing `pop r13..rbp` would walk
   `rsp` off `S`). (§4)
4. Accept the `pc_deadthread` non-determinism as a possible *miss* (not a lock): detect via absent
   beacon and retry; never assume the body ran. (§2)
5. Fix doc: `[S+0x30]` reached via **tail-jmp** from `0x80e46fd0`; `0x34b8` = DMA-buf off (kstack
   page-off `0x4b8`); the b1f call target is `cpu_switch 0x808c1db0`. (§1)

Net: the stable-epilogue *design* is sound and strictly better than the current `0x80e4710c` resume —
register state, lock release, and selfd cleanup all check out at the instruction level. Ship it only
after the `[S+0x80]` window fix (§4) and with the spinlock/IF invariant (§3) enforced; both are
hard-lock-class if ignored.
