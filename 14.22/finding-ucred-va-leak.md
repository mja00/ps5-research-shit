# Leaking our WebKit ucred kernel VA to userland (F12 + F7)

2026-12-06. Authorized Sony HackerOne audit. Static only (IDA, DB `14.22/kernel.elf.i64`, instance
`38621e4b8822`). 14.22 RVAs transfer to 14.00 (shift≈0, [[kernel-1400-rva-near-zero-shift]]; **CORRECTION
2026-12-11: unproven, see `finding-15-bt-knlist-uaf.md` PIVOT note**). No console,
no code changes. Resolves the open "how do we get `UCRED_VA` into userland" gap left by
[[finding-f12-ucred-bridge]].

## The gap (restated precisely)
We can leak `so` (our PF_ROUTE socket's kernel VA) via F12, and `our_ucred_VA = *(so+0x318)` (so_cred).
The F7 fire gives one CFI-valid `target(kl_lockarg)` with `kl_lockarg=rdi` → a fully attacker-controlled
userland buffer (SMAP off). The only proven read-to-userland gadget is `0x806377a0` (slot `0x804699e0`):

    rcx = *(rdi+0x18);  rax = *(rdi);  rcx = *(rcx+0x88);  *(rax+0x10) = rcx
    i.e.  *( A[0] + 0x10 ) = *( A[0x18] + 0x88 )          (A = kl_lockarg buffer)

To deliver `*(so+0x318)` this gadget needs `A[0x18] = so+0x290` (since `0x290+0x88 = 0x318`). `so` is only
known at runtime, and the arm buffer A is **static** for the duration of a ROP run, and the ROP engine
cannot do pointer arithmetic / memory-transplant between syscalls. That is the entire difficulty.

---

## Approach 1 — a CFI gadget with an inner read offset of 0x318: DOES NOT EXIST (thorough scan)

Scanned **all 2251** `void(void*)` CFI slots `[0x80468c10 … 0x8046d260]` (each resolved from its 5-byte
`jmp rel32` stub; validated against legit lock slot `0x80469310 → 0x8051c970`). For every slot's real
function I disassembled up to 48 instructions with a **register-provenance tracker** that follows values
derived from `rdi` through one, two and three indirections (`BUF → L1 *(rdi+a) → L2 *(*(rdi+a)+b) → …`),
recording every memory-read's `(provenance, displacement)` and every store's dest/source provenance.
(Self-validated: it reproduces `0x806377a0` exactly as `WRITE *(L1@0 +0x10) = *(*(rdi+0x18)+0x88)`.)

Result:
- **Reads at displacement 0x318: 0 occurrences** across all 2251 slots (any indirection level).
- **Double-indirect (`*(*(rdi+a)+b)`) inner offsets that DO occur:** `0x0`(×40), `0x18`(×14), `0x10`(×5),
  `0x2b8`(×5), `0x800`(×5), `0x70`(×2), and singletons `0x88` (the known gadget), `0x20, 0x48, 0x68, 0xb0,
  0x120, 0x150, 0x3b8`. None is `0x318`.

So there is **no single CFI-valid gadget** that computes `*(*(rdi+p)+0x318)`. Approach 1 is dead — this
confirms and strengthens the prior heuristic scan (now exhaustive, with multi-level indirection tracking).

## Approach 2 — an arithmetic gadget to compute `so+0x290` at runtime: EXISTS (subtract gadget)

No `lea`/`add` gadget adds `+0x290/+0x318/+0x88` to an `L1` (`*(rdi+k)`) value in a single clean path.
**But** the write-what-where gadget already catalogued in [[finding7-gate2-cfi-triage]] is a *subtract*:

Slot **`0x8046c870`** → **`0x80d076d0`** (disasm verified, unique slot):

    rbx = P  = *(rdi+0x140)        ; controlled dest pointer
    rax = V2 = *(rdi+0x130)        ; controlled qword
    r14 = *(rdi+0x118)             ; precond: *(rdi+0x118)+0x50 must be readable
    *(P+0x48)  = dword *(rdi+0x48)
    *(P+0x130) = V2
    rcx = *(P+0x128) ; rcx -= V2 ; *(P+0x50) = rcx     ;  *(P+0x50) = *(P+0x128) − V2
    if (*(u16*)rdi == 9) memcpy(...)  ; avoid by *(u16*)rdi != 9

Set `P` so `P+0x128` holds the leaked `so`, and `V2 = -0x290` (`0xfffffffffffffd70`). Then
`*(P+0x50) = so − (−0x290) = so + 0x290` written to a userland slot. This enables a **one-run, two-fire**
chain (below). Preconditions are only readable/writable userland slots (trivial, SMAP off) and `so` placed
at `P+0x128`; the adjacent write to `P+0x130` does not clobber `so` at `P+0x128`.

## Approach 3 — td_ucred / curthread already in the F12 leak window: NEGATIVE (confirmed + extended)

The over-read is `rt_msg2` (`0x80d09dd0`) reading back its pushed callee-saved registers, which hold
`route_output`'s (`0x80d0a0b0`) rbx/r12/r13/r14/r15 across the **second** `rt_msg2` call (`0x80d0ad61`).
Disassembly of `route_output`:
- The **only** two `td_ucred` loads are `0x80d0ab58 mov rdi,[rax+0x140]` and `0x80d0ac0f mov r8,[rax+0x140]`
  — both into **caller-clobbered** registers (rdi, r8). `td_ucred` is **never** parked in a callee-saved
  register, so it cannot reach rt_msg2's pushed-register window. **td_ucred is NOT leaked** (confirms
  [[finding-f12-ucred-bridge]]).
- `curthread` is loaded once (`0x80d0a1d8 mov rax, gs:0`) into rax; at the 2nd rt_msg2 call the callee-saved
  set is `rbx=rax(@ad32)`, `r12=*(rbp-0x1F0)`, `r13=*(rbp-0x1F8)`, `r14=rax(@ad16)` (=`so`, so `r13==r14`),
  `r15=&qword_83B5C310` (fixed route-table data addr). **curthread is NOT among them** either.

So the leaked window `[author+0x00 .. +0x100]` holds: canary (`+0x80`), reply-buf DMAP VA (`+0x88`),
alloc size (`+0x90`), and **`so` (socket\*) at `+0x98`==`+0xa0`** — and no cred/thread pointer. No direct
ucred-VA (or curthread-VA) disclosure from F12 alone.

---

## RECOMMENDED SOLUTION (Approach 4) — two runs, EXISTING gadget only, no arithmetic

The premise that the F12 leak and the F7 fire must share one ROP run is **unnecessary**. `so` is the kernel
VA of **our own PF_ROUTE socket**; as long as we keep that fd open, `struct socket` is not freed, so `so`
is a **per-boot constant** — exactly like `UCRED_VA` itself. Therefore:

- **Run 1 — F12 only (already console-proven).** Create the PF_ROUTE socket (keep the fd open),
  `RTM_GET` + `recvfrom`; the reply buffer holds `so` at `author+0x98`. Userland reads `so` as a number.
  Compute the constant `ARM18 = so + 0x290`.
- **Run 2 — F7 reclaim + single fire of the EXISTING gadget `0x806377a0`.** Because `so` is now a known
  constant, the static arm buffer can carry `so+0x290` directly. Forge the reclaimed knlist so
  `kl_lock (O+0x38) = slot 0x804699e0`, `kl_lockarg (O+0x58) = &A`, with userland buffer A:
      A[0x00] = udst − 0x10        ; udst = a userland qword slot whose VA we know
      A[0x18] = so + 0x290         ; constant, known from run 1
  Fire `kevent(EV_ADD)` → `kl_lock(A)` runs `0x806377a0`:
      rcx = *(A+0x18) = so+0x290
      rcx = *(so+0x290 + 0x88) = *(so+0x318) = so_cred = OUR UCRED VA
      rax = *(A+0x00) = udst−0x10 ;  *(udst) = rcx
  Read `udst` in userland → **`UCRED_VA`**.

No new gadget, no arithmetic gadget, no buffer-overlap trickery. The only added assumption is that the
PF_ROUTE fd stays open between the two runs (trivial for a WebKit driver making successive ROP runs from
the same process). This is the robust path.

## ONE-RUN ALTERNATIVE (if a single run is mandated) — two-fire subtract→deref, same kl_lockarg

`kl_lock (O+0x38)` and `kl_unlock (O+0x40)` are independently forgeable and both fire with the **same**
`kl_lockarg = O+0x58 = A` (per [[finding-f12-ucred-bridge]] / [[finding7-primitive-analysis]] §3: EV_ADD
fires `kl_lock`, EV_DELETE/teardown fires `kl_unlock`). Order within one run: F12 recvfrom (so→reply) →
EV_ADD → EV_DELETE.

- **Fire 1 (EV_ADD, `kl_lock = slot 0x8046c870 → 0x80d076d0`, subtract):** arrange the F12 reply and A so
  that `P = *(A+0x140)` points where `P+0x128 = ` the reply slot holding `so`; set `*(A+0x130) = −0x290`,
  `*(u16*)A ≠ 9`, `*(A+0x118)` = any readable userland ptr. Result: `*(P+0x50) = so + 0x290` at a userland
  slot `Q`.
- **Fire 2 (EV_DELETE, `kl_unlock = slot 0x804699e0 → 0x806377a0`, deref):** place A so that `A+0x18`
  overlaps `Q` (both are userland, VAs chosen, SMAP off) and `A[0] = udst−0x10`. Then
  `rcx=*(A+0x18)=so+0x290; rcx=*(so+0x318)=ucred; *(udst)=ucred`.

This works in one run but is **fragile**: it needs precise relative placement of the reply buffer, A, Q,
and P (all driven off `P+0x128==reply-so-slot` and `A+0x18==Q`), and satisfies several readable/writable
preconditions of `0x80d076d0`. Prefer the two-run path unless a single run is strictly required.

---

## Net / recipe summary
- **Approach 1 (one clean gadget, inner 0x318): DEAD** — 0/2251 CFI slots read offset 0x318.
- **Approach 3 (direct td_ucred/curthread leak): DEAD** — only `so`/reply-buf/size in the window.
- **Best: TWO RUNS, gadget `0x806377a0` (slot `0x804699e0`) only.** Run 1 leaks `so` (per-boot const);
  run 2 arms `A[0x18]=so+0x290`, `A[0]=udst−0x10`, fires once → `*(udst)=*(so+0x318)=UCRED_VA`. Keep the
  PF_ROUTE fd open across runs.
- **One-run fallback:** subtract gadget `0x80d076d0` (slot `0x8046c870`) fire-1 computes `so+0x290`→userland,
  then `0x806377a0` fire-2 derefs — fragile, needs buffer overlap and shared `kl_lockarg`.
- Addresses (14.22, map to 14.00 at shift≈0): deref gadget `0x806377a0` / slot `0x804699e0`; subtract gadget
  `0x80d076d0` / slot `0x8046c870`; `so_cred @ so+0x318`; gadget inner offset `0x88`; CFI class
  `[0x80468c10 … 0x8046d260]`. Independent of any cap-62 write (this is the leak that precedes it).

Cross-refs: [[finding-f12-ucred-bridge]], [[finding7-gate2-cfi-triage]], [[finding7-primitive-analysis]],
[[kernel-1400-rva-near-zero-shift]], [[finding7-status]].
