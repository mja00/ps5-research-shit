# Address verification — corrected epilogue + body + pktopts (14.22)

Reviewer: **AddrVerify** (read-only). Target: `14.22/kernel.elf`, unslid base `0xffffffff80210000`,
LOAD1 `.text` `0xffffffff80210000..0x80ef0000` (file-off = VA − `0xffffffff80200000`, uniform across
LOADs — confirmed from program headers). Running slide this boot: `0xB62C8F0`. Every decode below is
`capstone`-disassembled straight from the ELF (`14.22/tools/kdis.py`). All low-32 forms in the plan are
the low half of `0xffffffff………` KVAs.

Spec under verification: `finding-jailbreak-plan-CORRECTED.md` (§2 epilogue, §3 body, §4 pktopts),
cross-checked against `review-epilogue-2026-12-17.md` and `finding-cap62-body-validate.md`.

---

## VERDICT — **GO** (all 20 addresses confirmed; corrected body/epilogue deref ZERO static kernel-data address)

- **Every CODE address decodes exactly as the spec claims** (20/20, see table). No mis-decode, no
  off-by-N, no wrong instruction.
- **The corrected body references NO raw static kernel DATA address.** `prison0` (`0x82e36fe0`, which
  I confirmed lands in the **RW data** LOAD, hence `.data`-drift-prone) is DROPPED; `grep` over the live
  `dce_cap62.js` finds no `0x82e36fe0`/`prison0` deref — only comments. The *only* absolute values the
  chain plants are `.text` code + slide, or **leaked runtime KVAs** (frame `S`, `TD`, `inpcb`, `pktopts`).
- **Drift model:** project premise is `.text` delta-0 (14.22 ≡ 14.00 at these offsets); no 14.00 dump
  exists to re-prove it, but the **cap-62 fire already executed the resume frame + all four gadgets and
  set cap-62**, so those are *empirically* delta-0, not merely assumed. `.rodata`/`.data` is NOT assumed
  delta-0 — and the corrected body touches none of it.
- GO is conditional on three firing invariants, all already in the design: (A) the **frame-signature
  slide assert** (harness already reads `[S]` and asserts `[S]−0x80e32b24==slide`); (B) the **`[S+0x80]`
  save-window fix** (save 11 qwords `[S+0x30..S+0x80]` inclusive, or clamp the plant below `[S+0x80]`);
  (C) body+restore+resume fault/lock/`sti`-free under IF=0.

---

## Go / No-go table

Legend — **Δ0?**: `EMPIRICAL` = executed by the successful cap-62 fire (hardest evidence); `PREMISE` =
`.text`+slide, delta-0 by project premise; `LEAK` = not static, resolved from a runtime leak (no drift
possible); **Verify-before-fire?**: what the harness must confirm for *this* cell before planting.

### (1) Epilogue / resume CODE

| addr (+slide) | role | decode confirmed | Δ0? | verify-before-fire? |
|---|---|---|---|---|
| `0x80e32b24` | `[S]` resume; `mov rdi,gs:[0x18]; test; je 0x80e32b4a; pop rbx/r12/r14/r15/rbp; ret` — the natural mi_switch wake | ✔ exact | EMPIRICAL (fire reads `[S]`) | **YES** — slide anchor: assert `[S](off 0x34b8) − 0x80e32b24 == slide`. Doubles as victim-landed proof. |
| `0x80e472c7` | `[S+0x30]` control cell target; `jmp 0x80e473bd` (sleepq_catch_signals epilogue) | ✔ exact | EMPIRICAL (fire asserts `[S+0x30]`) | **YES** — assert `[S+0x30](off 0x34e8) − 0x80e472c7 == slide`. |
| `0x80e4710c` | `[S+0x80]` live RA, consumed by `ret @0x80e473ce`; `mov ebx,eax; …` (sleepq_wait_thread_resume_status body) | ✔ exact | EMPIRICAL / self-restoring | **YES (save, don't trust)** — SAVE the live `[S+0x80]`(off 0x3538) and restore it; optionally assert `== 0x80e4710c+slide` as a high-cell slide cross-check. |
| `0x80e473bd` | reached by `0x80e472c7` jmp; `mov eax,r12d; add rsp,0x18; pop rbx/r12/**r13**/r14/r15/rbp; ret` — reloads r13 from `[S+0x60]` | ✔ exact | PREMISE (.text, kernel-driven) | no — not planted; kernel jumps here itself. |
| `0x80e473ce` | the `ret` that consumes `[S+0x80]` | ✔ exact | PREMISE (.text, kernel-driven) | no — not planted. |

### (1b) Restore / resume gadgets

| addr (+slide) | role | decode confirmed | Δ0? | verify-before-fire? |
|---|---|---|---|---|
| `0x804993ba` | `pop rcx ; ret` (GPC) | ✔ exact | EMPIRICAL (cap-62 fire used it) | no (covered by slide anchor) |
| `0x80498da9` | `pop rax ; ret` (G_POPRAX) | ✔ exact | EMPIRICAL | no |
| `0x8058ea87` | `mov [rax+0x60], rcx ; ret` (GST — clean 2-insn store; `+0x60` ⇒ aim `rax=target−0x60`) | ✔ exact | EMPIRICAL | no |
| `0x8049974a` | `pop rsp ; ret` (resume pivot; `[S]` pristine ⇒ `ret` pops `0x80e32b24`) | ✔ exact | EMPIRICAL | no. **Use this, not** `0x80a86882` (`mov rsp,rbp;pop rbp;ret`, the old `G_RESUME`) per review §4 pt3. |

### (2) Body gates — predicates our WRITES must satisfy (kernel reads them; we never jump to them)

| addr (+slide) | role | decode confirmed | Δ0? | verify-before-fire? |
|---|---|---|---|---|
| `0x80811680` | cap-62 master gate: `mov rax,[rdi+0x60]; shr rax,0x3e; and eax,1` ⇒ reads **ucred+0x60 bit62** | ✔ exact | PREMISE (.text) | no — body only sets the field; gate not planted. |
| `0x808116e0` | authid **class-range** gate: `rax=[rdi+0x58]&0xff0f…; rcx=0xb7ff…+rax; (rcx>>0x31)==0` | ✔ exact | PREMISE (.text) | no — verified arithmetically: **`0x480100000000002c` PASS**, `0x4800000000000010` **FAIL** (→`0x7FFF`). |
| `0x80811e10` | gc entry authid gate: accepts `{0x4800000000000009, 0x480100000000002c}` on **ucred+0x58** | ✔ exact | PREMISE (.text) | no — chain authid `0x480100000000002c` matches arm 2. |
| `0x80811c30` | socket-deny predicate: `test byte[rdi+0x6f],0x20; je allow; test byte[rdi+0x82],0x80; setne` ⇒ deny iff **(ucred+0x6f&0x20) && (ucred+0x82&0x80)** | ✔ exact | PREMISE (.text) | no — reached via `0x80e63080` (`call 0x80811c30`, confirmed). Corrected body sets ONLY ucred+0x60 bit62, so `+0x6f&0x20` stays unset ⇒ predicate short-circuits allow. |

**Body struct offsets (not addresses; verified by instruction witness):** `td_ucred = *(td+0x140)`
(=`*(proc+0x40)`), `cr_uid=+0x04`, `authid=+0x58`, `cap[0]=+0x60`, deny bytes `+0x6f`/`+0x82`.
`TD` source slot: `[S+0x60]` (saved-r13) **and** `[S+0x20]` (r15) both = curthread — a free cross-check.

### (3) pktopts CODE (driven by native `setsockopt` syscall; NOT ROP-planted — kernel executes these)

| addr (+slide) | role | decode confirmed | Δ0? | verify-before-fire? |
|---|---|---|---|---|
| `0x80841184` | `mov [r13+0x120], r12` ⇒ **inpcb+0x120 = outputopts** (r13=inpcb, r12=pktopts) | ✔ exact | PREMISE (.text) | no — reached by syscall, not planted. |
| `0x80841c98` | PKTINFO handler head: `cmp edx,0x14` (len=20); `cmp edi,0x2e` (optname IPV6_PKTINFO) — **no priv/prison check** | ✔ exact | PREMISE (.text) | no |
| `0x80841ca6` | `mov rdi,[rcx+0x10]` ⇒ **pktopts+0x10 = ip6po_pktinfo**; byte0=0xFF→EINVAL, all-zero→free | ✔ exact | PREMISE (.text) | no |

**pktopts runtime KVAs:** `inpcb` and `pktopts` addresses are **LEAKED** by the one-shot kR/W (Δ0?=LEAK),
never static. `inpcb+0x120` / `pktopts+0x10` are struct offsets (verified above). No static data address.

### (4) DATA addresses — audit result

| addr | role | status |
|---|---|---|
| `0x82e36fe0` (`prison0`) | un-jail `cr_prison=&prison0` write | **ABSENT** — in **RW `.data`** (drift-prone); **DROPPED** by corrected body (§3). `grep` confirms no live deref. **GO (not referenced).** |
| — | any other raw kernel data VA | **NONE** — corrected body/epilogue plant only `.text`+slide or leaked KVAs. |

---

## Drift-risk rationale (why GO is safe)

1. **No static data deref survives.** The one data-address the old body used (`prison0`) is gone with
   un-jail. `sysent`/`kstack_cache_head`-class data addresses are not in the corrected body/epilogue at
   all. So the `.rodata`/`.data` 14.22→14.00 drift risk (residual-risk §5.1) is **eliminated by
   construction**, not merely mitigated.
2. **CODE addresses carry a live self-check.** Every resume constant is validated at fire time by the
   frame-signature read: `[S]−0x80e32b24==slide` and `[S+0x30]−0x80e472c7==slide` jointly prove (a) the
   slide, (b) that these two `.text` constants are correct for the running kernel, and (c) that the
   victim kstack actually landed — in two GPU-DMA reads already present in the gate. The four gadgets and
   the four body-gate predicates share the same slide; a passing frame-signature assert transitively
   validates them (all are `.text`+same slide, and the gadgets were already executed by the cap-62 fire).
3. **`[S+0x80]` is restored from the live frame**, so even in the (excluded) event the static
   `0x80e4710c` were wrong, the SAVE/RESTORE replays the kernel's own pristine value. The static constant
   is only a clamp/sanity reference.
4. **Correction B (explicit `r13=TD`) is redundant-but-harmless.** `[S+0x60]` is inside the 11-qword
   save/restore window and already holds curthread; the natural epilogue `pop r13 @0x80e473c7` reloads
   r13 from it *before any use* (confirmed: `0x80e473bd mov eax,r12d; add rsp,0x18; pop …,r13,…`). So r13
   is correct with or without the extra gadget. If EpilogueBodyImpl keeps the explicit restore, it needs
   a `pop r13;ret` (or `mov r13,…`)-class gadget — **not in my assigned 4**; flag to EpilogueBodyImpl to
   confirm that gadget decodes before relying on it. (The redundant path can be omitted safely.)

---

## Minimal pre-fire leak-verification checklist (self-healing; no fire-and-hope)

Do these GPU-DMA reads on the victim frame **before planting** the pivot; abort/retry on any mismatch.

1. **Slide + resume RA + victim-landed (one read):** read `[S]` (DMA-buf off `0x34b8`, kstack page-off
   `0x4b8`); assert `[S] − 0x80e32b24 == slide`. Mismatch ⇒ wrong kstack reclaimed ⇒ **do not plant**.
2. **Control cell pristine:** read `[S+0x30]` (off `0x34e8`); assert `− 0x80e472c7 == slide`.
3. **TD cross-check (two independent slots):** read `[S+0x20]` (off `0x34d8`, r15) and `[S+0x60]`
   (off `0x34f8`, saved r13); assert **equal** and both a canonical kernel VA (`>= 0xffffffff80000000`).
   This is the `TD` the body walks (`*(S+0x60)`) and the `r13` the resume reloads — one check covers both.
4. **Save window (Correction A):** SAVE 11 qwords `[S+0x30..S+0x80]` inclusive (off `0x34e8..0x3538`).
   Read `[S+0x80]` (off `0x3538`) and assert `== 0x80e4710c + slide` (high-cell slide cross-check).
   Clamp the plant so its highest written qword is `[S+0x78]` (off `0x3530`); **never** write `[S+0x80]`.
5. **No static data deref in shipped body:** confirm `dce_cap62.js` body has no `0x82e36fe0`/`prison0`
   write and no other `0x8[0-9a-f]{7}` **data** constant planted (only `.text` consts via `v+SLIDE` and
   leaked KVAs). (Already true in the live file; re-grep after EpilogueBodyImpl's edit.)
6. **pktopts (poc_main, after the one-shot):** LEAK the socket's `inpcb` KVA and a `pktopts` KVA via the
   one-shot kR/W **before** the self-ref `master->ip6po_pktinfo=&slave_pktopts` write. Never use a static
   address for either. Send `setsockopt(IPV6, optname 0x2e, len 20)` — matches the `0x80841c98` gate.
7. **Fire ONCE** per objective; on absent beacon treat as a *miss* (possible `pc_deadthread` branch at
   `gs:[0x18]` — review §2 caveat), re-verify (1)-(4), never loop reload+fire.

---

## Caveats / open items (not blockers)

- **Δ0 is a premise for all PREMISE-tagged `.text` cells** (no 14.00 dump; CLAUDE.md: none will exist).
  The frame-signature assert (checklist 1-2) is the operational proof that the premise holds for *this*
  boot at the load-bearing constants; EMPIRICAL cells are already proven by the prior cap-62 fire.
- **Explicit `r13=TD` gadget** (Correction B) is outside my 4-gadget scope — EpilogueBodyImpl owns
  gadget selection; note it is redundant given `[S+0x60]` pristine restore.
- Mapping `low32 → 0xffffffff………` assumed throughout (standard for this kernel map); confirmed
  consistent with the harness, which plants these as `const … = 0xffffffff………n`.

**Next step (decisive):** run checklist items 1-4 as the fire gate; a clean pass is the single green
light. No further static work is needed on these addresses.
