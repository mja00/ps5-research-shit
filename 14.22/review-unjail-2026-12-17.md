# RED-TEAM REVIEW — Deliverable 3 (durable R/W via un-jail), ucred recipe, gadget drift

Reviewer scope: `finding-reliable-jailbreak-plan.md` §"Durable R/W", `zzb-ucred-recipe.md`.
Every load-bearing claim re-derived at the instruction level from `14.22/kernel.elf`
(unslid base `0xffffffff80210000`; LOAD1 `.text` `0x80210000`, LOAD2 ro `0x80ef0000`,
LOAD3 rw/bss `0x81c95000`). Running = unslid + slide `0xB62C8F0`. Static only; nothing fired.

---

## VERDICT SUMMARY

| # | Claim | Verdict |
|---|---|---|
| 1 | Un-jail (`cr_prison=&prison0`) lifts the sandbox syscall filter and opens the pktopts path | **FAIL (mis-attributed)** — the socket/network gate is **cap/attr-based, not prison-based** |
| 1b | The pktopts path is *blocked today* and needs the recipe to reach it | **FAIL/UNVERIFIED** — IPv6 `socket`+`setsockopt(PKTINFO)` are reachable from the sandbox cred already; no priv/prison gate on that path |
| 2a | `ucred = *(td+0x140) == *(proc+0x40)`; `td_proc=td+0x08` | **PASS** (multi-witness) |
| 2b | `cr_uid=+0x04`, `cr_ruid=+0x08`, `cr_prison=+0x30`, cap-62=`+0x60` bit62, authid=`+0x58`, caps1=`+0x68` | **PASS** |
| 2c | recipe authid value `0x4800000000000010` | **FAIL** — fails the authid **class-range** gate; must be `0x480100000000002c` |
| 2d | recipe `caps[1]=0xFFFFFFFFFFFFFFFF` is safe/needed | **FAIL (risk)** — sets the exact cap bit the socket-deny predicate ANDs; can *newly deny* network ops |
| 3a | `inpcb+0x120=outputopts`, `pktopts+0x10=ip6po_pktinfo`, 20-byte R/W, landmines | **PASS** (instruction-verified) |
| 3b | Harness blocker = "`poc_main` cannot `native_syscall`" | **FAIL (inverted)** — harness says `native_syscall` **works in `poc_main`**, not in `poc_run` |
| 4a | `.text` gadgets (pivot/body/epilogue) static+slide | **PASS** — decode as claimed; empirically validated by the cap-62 fire |
| 4b | Data addresses (`prison0`, `kstack_cache_head`, sysent) static+slide on 14.00 | **UNVERIFIED** — delta-0-derivable but not leak-confirmed; team already hit a 14.22-vs-14.00 `.rodata` mismatch |
| 4c | Stable epilogue (`jmp 0x80e32b24`) resumes cleanly | **PASS structurally, but r13 unaddressed** → **hard-lock risk** |

---

## 1. UN-JAIL EFFICACY — the critical question — **FAIL (mis-attributed)**

**The plan asserts** (Deliverable 3): *"With `cred+0x30==&prison0` … the system-authid + full caps
lift the sandbox syscall filter. Now that `AF_INET6`+`setsockopt` are reachable (un-jailed)…"*

**What actually gates `socket(AF_INET6,…)`.** `kern_socket` @`0x80738910`, for every non-`AF_LOCAL`
domain, calls the cred predicate and returns `EPROTONOSUPPORT (0x4e)` on a nonzero result:

```
80738972  cmp   $0x1, %r14d           ; domain == AF_LOCAL ? skip
80738976  je    80738999
80738978  mov   0x140(%rbx), %rdi      ; rdi = td->td_ucred   (td+0x140)
8073897f  call  0x80e63080            ; -> (predicate(ucred)==1)
80738986  mov   $0x4e, %eax           ; EPROTONOSUPPORT
8073898d  jne   80738aad              ; deny
```

`0x80e63080` just wraps the **real gate `0x80811c30`**:

```
80811c30  testb $0x20, 0x6f(%rdi)     ; ucred+0x6f bit5  (a bit inside sceCaps[1] @+0x68..+0x6f)
80811c38  je    .allow                ; bit clear  -> ALLOW
80811c3a  testb $0x80, 0x82(%rdi)     ; ucred+0x82 bit7  (a bit inside sceAttr @+0x80..+0x83)
80811c41  mov   $1, %eax
80811c46  jne   .deny                 ; both set -> DENY (ret 1)
.allow:   xor %eax,%eax ; ret
```

**Deny iff `(ucred+0x6f & 0x20) && (ucred+0x82 & 0x80)`.** This is a **capability/attribute pair**, not
`cr_prison` (`+0x30`). The family (callers of `0x80811c30`: `0x805d42ff/0x805d48d3/0x80911dfd/
0x80c130a8/0x80ddd14c` + the socket wrapper) has three siblings keyed on the same two bytes:

| predicate | deny iff |
|---|---|
| `0x80811c30` | `(+0x6f & 0x20)` && `(+0x82 & 0x80)` |
| `0x80811c50` | `(+0x6f & 0x40)` && `(+0x82 & 0x80)` |
| `0x80811c70` | `(+0x6f & 0x20)` && `(+0x82 & 0x40)` |
| `0x80811c90` | `(+0x6f & 0x40)` && `(+0x82 & 0x40)` |

**Consequences:**
- **`cr_prison=&prison0` does NOTHING to this gate.** Un-jail is **not** the enabler. (`prison_priv_check`
  @`0x80e16820` *does* key on `+0x30==&prison0`, but that only governs `priv_check`-gated operations;
  the PKTINFO path takes **no** `priv_check` — see §3.)
- **The pktopts path is already reachable** from the sandbox cred: `ip6_setpktopt`'s PKTINFO handler
  `0x80841c98` (optname `0x2e` and `0x13`, both via jump-table `0x8195b608`) has **no `priv_check` and
  no prison read** anywhere on it. The prior `finding6-rthdr-reach-C1.md` reached the same conclusion for
  the whole non-privileged IPv6-option surface (only HOPOPTS/DSTOPTS are `priv_check_cred(,0x1f9)`-gated).
  The harness itself has been issuing `setsockopt(IPV6_RTHDR)` ROP (`poc/archive/dce_f7stage12.js`) and
  defines `socket=0x61/setsockopt=0x69/getsockopt=0x76/AF_INET6=28` — i.e. these syscalls are in active
  use, not blocked.

**So the durable-R/W plan does not depend on un-jail at all, and the stated causal chain is wrong.**
This is *good* for feasibility (the path is easier than claimed) but the plan must not treat un-jail as a
prerequisite, and must not assume the recipe is what "opens" the path.

**The genuine fix if a network-sandbox lift is ever actually needed:** clear the **attr** gate bits, which
dominate all four predicates regardless of caps:

```
ucred+0x82 &= ~0xC0        ; clears bit0x80 and bit0x40 -> every predicate returns ALLOW
```

(Note `0x82` is byte-2 of the `+0x80` "sceAttr" qword — i.e. attr bits **22/23**. The recipe's
`ucred+0x80 |= (1<<24)|(1<<25)` writes bits **24/25** = byte `+0x83`, which these gates never read.)

---

## 2. UCRED OFFSETS — mostly **PASS**, two recipe defects

All offsets confirmed against `kernel.elf`:

- **`td_ucred = td+0x140`** — triple witness: `kern_socket` (`mov 0x140(rbx)`), `sys_getuid`
  @`0x804b0cb0` (`mov 0x140(rdi),rax`), `sys_geteuid` @`0x804b0cd0`. Also corroborated by
  `finding-cap62-body-validate.md §1b`. **PASS.**
- **`p_ucred = proc+0x40`** — `sys_setuid` @`0x804b12d7`: `mov %r15, 0x40(%rbx)` with `rbx=*(td+8)` and
  `r15`=freshly-`crget`'d cred (= `proc_set_cred`). **PASS.**
- **`td_proc = td+0x08`** — `sys_setuid` @`0x804b1151` (`mov 0x8(rdi),rbx`). **PASS.**
- **`cr_uid=+0x04`** (`sys_geteuid`: `mov 0x4(ucred),eax`), **`cr_ruid=+0x08`** (`sys_getuid`:
  `mov 0x8(ucred),eax`). **PASS.** (`cr_svuid=+0x0c` not written by the recipe — harmless for this goal.)
- **`cr_prison=+0x30`** — `prison_priv_check` @`0x80e16824`: `mov 0x30(rdi),rcx`; compared to
  `lea #0xffffffff82e36fe0` = **prison0**, and if equal returns 0 (grant). **PASS.**
- **cap-62 = `ucred+0x60` bit 62** — gate `0x80811680`: `mov 0x60(rdi),rax; shr 0x3e; and 1`. **PASS**
  (the plan's "`+0x60` incl bit 62" is correct; a *second* cap word `+0x68` bit57 is a separate gate at
  `0x80811e40`).
- **authid = `ucred+0x58`** — five checkers read `[ucred+0x58]` (`0x80811820/40/60`, `0x80811710`,
  `0x80811e10`). **PASS.**

### 2c. Recipe authid `0x4800000000000010` — **FAIL**
`finding-cap62-body-validate.md §2` already proved (and the live `dce_cap62.js` already uses) the
**correct** value `0x480100000000002c`. The plan/`zzb-ucred-recipe.md` specify `0x4800000000000010`,
which **fails** the authid **class-range** gate `0x808116e0`
(`((0xb7ff000000000000 + ([0x58]&0xff0f000000000000)) >> 0x31) == 0`): `0x4800…0010` ⇒ `>>49 = 0x7FFF`
(FAIL); `0x480100000000002c` ⇒ `0` (PASS), and it also passes the gc entry gate `0x80811e10`.
**Implementing the plan verbatim regresses the authid to a value prior validation explicitly rejected.**
Fix: recipe `ucred+0x58 = 0x480100000000002c`.

### 2d. Recipe `caps[1]=0xFFFFFFFFFFFFFFFF` — **FAIL (regression risk)**
`+0x68=0xFFFFFFFFFFFFFFFF` sets `ucred+0x6f` to `0xFF`, i.e. it **sets bit `0x20`** — the exact first
AND-term of the socket-deny predicate (§1). The four network predicates deny iff `cap_bit && attr_bit`.
If the sandbox cred is currently *allowed* because its **cap** bits are clear while its **attr** bits are
set (`+0x82 & 0xC0 != 0`), then blanket `caps[1]=0xFF..FF` flips `cap_bit` to 1 and **newly DENIES**
`socket`/network ops — breaking the very pktopts drive and any WebProcess networking the exploit uses.
`finding-cap62-body-validate.md §2` recommends the **minimal** `OR 1<<62 → *(ucred+0x60)` precisely to
*preserve* existing cap bits. Fix: do **not** blanket-set caps; if a cap outside bit 62 is truly needed,
set only that bit. If a network lift is wanted, clear `ucred+0x82 & 0xC0` (§1) rather than set caps.

---

## 3. PKTOPTS R/W — **PASS** (reachable); harness claim inverted

### 3a. Offsets & mechanism — **PASS** (instruction-verified)
`ip6_pcbopt` (set path, around `0x80841150`, `r13=inpcb`):
```
80841161  cmpq $0x0, 0x120(%r13)       ; inp->in6p_outputopts == NULL?
80841184  mov  %r12, 0x120(%r13)       ; inp->in6p_outputopts = new pktopts   -> inpcb+0x120 = outputopts  ✓
808411b1  mov  0x120(%r13), %rcx       ; rcx = pktopts, passed to ip6_setpktopt
```
`ip6_setpktopt` PKTINFO handler `0x80841c98`:
```
80841c98  cmp  $0x14, %edx             ; len must be 20 (= struct in6_pktinfo)      ✓
80841ca6  mov  0x10(%rcx), %rdi        ; rdi = pktopts->ip6po_pktinfo   -> pktopts+0x10 = ip6po_pktinfo  ✓
80841d07  cmpb $0xff, (%rsi)           ; user byte0 == 0xFF -> EINVAL (0x16)         ✓ (plan landmine)
80841caf..cca                          ; existing-set + all-zero-new -> clear/free   ✓ (plan "all-zero frees" landmine)
```
`socket+0x18=inpcb` (so_pcb) is standard FreeBSD and consistent with the above. **All plan offsets and
landmines confirmed.** The read side is the mirror (`getsockopt`→`ip6_ctloutput` GET `0x80840130`→
`ip6_getpktopt` copyout 20B through `ip6po_pktinfo`); it is the canonical PS5 kR/W and is not independently
re-disassembled here, but the pointer it follows (`pktopts+0x10`) is proven above.

### 3b. Harness blocker — **FAIL (the plan inverts it)**
The plan: *"the remaining obstacle is purely harness-side (§6: `poc_main` cannot issue `native_syscall`)."*
The harness says the **opposite**. `native/boot.js` (≈L455): *"Post-exploit payload hook. Runs from the
same clean context the capture passes used … **so `native_syscall` works here (it does not inside
`poc_run`**, which is re-entrant with the pivot pass)."* `poc_main` is exactly the context where
`native_syscall` is available (`native_context` is live). The static `poc_run` ROP batch is the one that
cannot do imperative/branching syscalls. So the userland pktopts drive (`socket`/`setsockopt`/`getsockopt`
from JS) belongs in `poc_main`, where it is supported. **The claimed blocker is either stale or a
different, unstated runtime failure (the `poc_step`/branching-stabilization work) — pin it down; do not
cite it as a kernel-path limitation.**

### 3c. Hidden dependency the plan under-states
The one-shot "`master->ip6po_pktinfo = &slave->ip6po_pktinfo`" write needs the **runtime kernel addresses**
of master's `pktopts+0x10` and slave's `pktopts+0x10`. A **static** `poc_run` batch has no runtime
branching; it can only chain *dependent* load/store gadgets (the `fd→file→socket→inpcb+0x120→pktopts`
walk) — the plan lists the walk but provides **no gadget chain** for it, and the arsenal's kernel gadget
set has no demonstrated arbitrary `mov [reg],reg`-with-computed-address store beyond `GST (mov
[rax+0x60],rcx)`. GPU-DMA only reaches the reclaimed pool-0 frame, not arbitrary inpcb/pktopts.
**Simpler, lower-risk alternative:** since `socket`/`setsockopt` already work from `poc_main` (§3b),
create master+slave and their initial PKTINFO from JS, then set the self-reference with the **one** kernel
write the one-shot can do if (and only if) the two kaddrs are leaked first — i.e. **establish any kR/W
read first, use it to resolve the two pktopts kaddrs, then do the single self-ref write.** This also gives
the leak needed in §4b. The plan's ordering (un-jail → pktopts) should be reversed (kR/W → leak → pktopts
self-ref → optional un-jail).

---

## 4. GADGET / ADDRESS DRIFT (DB 14.22 → console 14.00)

### 4a. `.text` gadgets — **PASS** (decoded + empirically validated)
Every body/epilogue gadget decodes exactly as claimed in `kernel.elf`, and all were part of the body that
**already fired cap-62 on the 14.00 console** → empirically delta-0:

| gadget | VA | bytes/semantics — confirmed |
|---|---|---|
| cpu_switch resume | `0x80e32b24` | `mov gs:0x18,rdi; test; je 0x80e32b4a` … `pop rbx/r12/r14/r15/rbp; ret` ✓ |
| mi_switch pop/retn | `0x80e32b4a–52` | `pop rbx; pop r12; pop r14; pop r15; pop rbp; ret` ✓ |
| GST | `0x8058ea87` | `mov [rax+0x60],rcx; ret` ✓ |
| G_POPRAX | `0x80498da9` | `pop rax; ret` ✓ |
| G_LEARAX | `0x80459440` | `lea rax,[rsp+8]; ret` ✓ |
| G_PIVOT | `0x804586c9` | `lea rsp,[rsi+0x30]; ret` ✓ |
| G_RESUME | `0x80a86882` | `mov rsp,rbp; pop rbp; ret` ✓ |

Minor: the plan's epilogue names a `GPC(pop rcx)` kernel gadget "already in the arsenal"; the harness has
**no** bare `pop rcx; ret` — it synthesizes rcx via `G_POPRAX` + `G_RAXRCX (0x81ef4d7d push rax;pop rcx)`.
Harmless (synthesizable), but the plan's gadget inventory is inaccurate; confirm the actual restore-loop
gadgets exist before fire. (`G_RAXRCX` is in LOAD-RW-mapped `.text` at `0x81ef4d7d` — verify it is X.)

### 4b. **Data/rodata addresses — UNVERIFIED (must leak-verify)**
The team has *already been bitten*: `dce_cap62.js` notes the old `SLEEP_WMESG = 0x814cebe3` was *"a 14.22
`.rodata` VA (wrong for 14.00)"* and was replaced with a `.text` byte. So 14.22≠14.00 beyond `.text`.
The plan's load-bearing **data** addresses are all from the 14.22 DB:
`prison0 0x82e36fe0`, `kstack_cache_head 0x837C9DC8` / mtx `0x837C9DC0` / live-cnt `0x837C9DD0` /
watermark `0x81D11D40`, `kstack_pages 0x81D13F98`, sysent `0x810aa950`, nosys slots.
Good news: each is **RIP-relative-referenced by a (pinned) `.text` instruction**, so it is *delta-0-
derivable* and therefore *probably* correct —
`prison0` ← `lea` @`0x80e16828`; `kstack_cache_head/mtx/pages` ← `vm_thread_new` @`0x80743484/91/a3`.
But "probably" is a **hard-lock bet**, especially for **`prison0`**: if its 14.00 address differs,
`cr_prison = wrong_kptr` and the next kernel path that derefs `cr_prison` (sockets, VFS, every
`prison_check`) faults → **panic/hard-lock**, not a silent no-op. **Before any `cr_prison` write, read the
`lea` displacement at `0x80e16828` through the live kR/W (or read `proc0`/an unjailed cred's `cr_prison`)
and confirm `prison0_runtime`.** Same discipline for `kstack_cache_head` (Deliverable-1 self-check reads
the wrong qword if drifted → mis-judged drain → fire into bad state).

### 4c. Epilogue resume — **structurally PASS, but r13 is a hard-lock gap**
Re-entering at `0x80e32b24` with `RSP=S+8` is byte-faithful to the natural `cpu_switch` ret: the mov/test/je
preamble runs, the five pops consume the preserved `[S+8..S+0x28]`, and `ret` consumes the restored
`[S+0x30]` → natural `sleepq` unwind. The `gs:0x18` pc_deadthread double-check is idempotent on a quiet
core (both the je-path `ret` and the deadthread-path `jmp 0x80dbbb40` converge on `[S+0x30]`). **PASS** for
stack/RSP.

**BUT register `r13` is never restored by the epilogue.** `finding-cap62-body-validate.md §1c` proves
`kern_select/seltdwait` @`0x8094c500` sets `r13 = curthread` and **uses it post-sleep**
(`[r13+0x08]`,`[r13+0xec]` @`0x8094c6ae/bb`); `cpu_switch` saves it to the kstack at **`[S+0x60]`**. In the
natural resume `cpu_switch` reloads `r13=curthread`; the plan's `jmp 0x80e32b24` epilogue does **not**, and
no frame between `sched_mi_switch_accounting` (which pops only rbx/r12/r14/r15/rbp — **not** r13) and the
`kern_select` post-sleep use reloads r13 before that use. **Therefore the ROP body MUST leave `r13 ==
curthread (TD)` at resume, or the resume dereferences a corrupt thread pointer → hard-lock.** The plan's
epilogue section does not state or guarantee this. **Fix:** either (i) prove the final body never writes
r13 (the restore pops cover the other five, so r13 is the *only* unguarded callee-saved reg), or (ii) add
an explicit `pop r13`/`mov r13,[S+0x60]` restore from the preserved `[S+0x60]` (already captured by the
"save/restore `[S+0x30..S+0x80]`" step — `0x60` is inside that window) just before the `jmp 0x80e32b24`.

---

## CONCRETE FIX LIST (apply before implementing)

1. **Drop un-jail from the load-bearing one-shot.** `cr_prison=&prison0` does not enable pktopts (§1) and
   adds a `prison0` data-drift hard-lock risk (§4b). If un-jail is wanted for the broader jailbreak, do it
   *after* durable kR/W is up and *after* leak-verifying `prison0` via the `0x80e16828` `lea`.
2. **Recipe authid → `0x480100000000002c`** (not `0x4800000000000010`): the plan value fails the class gate
   `0x808116e0` (§2c).
3. **Do not blanket-set caps.** Keep the minimal `OR 1<<62 → ucred+0x60`; blanket `caps[1]=0xFF..FF` sets
   `ucred+0x6f` bit `0x20` and can newly deny network ops (§2d). If a network lift is genuinely required,
   `ucred+0x82 &= ~0xC0` (§1), which is prison-independent and cap-independent.
4. **Guarantee `r13=TD` at resume** (§4c) — add the explicit `r13` restore from `[S+0x60]`, or prove the
   body never touches r13.
5. **Reverse the ordering** (§3c): kR/W-read → resolve master/slave `pktopts+0x10` kaddrs → single
   self-ref write → (optional) leak-verified un-jail. Drive `socket/setsockopt/getsockopt` from `poc_main`
   (where `native_syscall` works), not `poc_run`.
6. **Leak-verify these data addresses before fire** (`.text`-derivable but not console-confirmed):
   `prison0 0x82e36fe0` (critical), `kstack_cache_head 0x837C9DC8`, watermark `0x81D11D40`, sysent base.
7. **Correct the plan's harness note** (§3b): `native_syscall` works in `poc_main`, not `poc_run`.

## WHAT IS SOLID
- All ucred field offsets (`td+0x140`, `proc+0x40`, `cr_uid/ruid`, `cr_prison+0x30`, cap-62 `+0x60`,
  authid `+0x58`), pktopts offsets (`inpcb+0x120`, `pktopts+0x10`), the 20-byte R/W, and the landmines.
- All `.text` gadgets decode as claimed and are empirically delta-0 (cap-62 already fired with them).
- The stable-epilogue stack/RSP geometry is byte-faithful to the natural `cpu_switch` resume.

The plan's **mechanics** are largely correct; its **causal story (un-jail enables R/W)**, its **authid and
caps values**, its **harness attribution**, and its **silent assumptions (data-address delta-0, r13
preservation)** are the parts that will either waste effort or hard-lock the console if shipped as written.
