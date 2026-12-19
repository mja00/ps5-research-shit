# Finding 7 — Gate 2b: KASLR-only escalation assessment (can F7 escalate with no controlled-content VA?)

2026-12-03 · Authorized Sony HackerOne audit, static read-only. capstone 5.0.7 / pyelftools directly
against `14.22/kernel.elf` (primary), cross-checked `13.60/kernel.elf`. Unslid link base
`0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. No Ghidra. Scripts in `/tmp/pa_check/`
(`cfi_triage.py`, `ww_value.py`, `free_wrappers.py`, `dis.py`). Builds on
`finding7-gate2-cfi-triage.md`, `finding7-primitive-analysis.md`, `finding6-beta-commarea-writability.md`,
and the Finding 12 section of `kernel-audit-findings.md` + `poc/payload.f12.js`.

---

## VERDICT — STOPS-SHORT

**F7 cannot be shown to reach privesc / arbitrary-RW / a leak-bootstrap with KASLR-only (no
controlled-content kernel VA).** What KASLR-only *does* unlock, beyond gate-2, is one genuinely strong but
**semantically-gated** primitive:

- **Repeatable write of a fixed constant (menu incl. `0`/zeroing, `1`, `2`, `0x2d`, `0xdead`, and specific
  single-bit set/clear) to an attacker-chosen kernel address**, cleanest via slot `0x8046cea0 → 0x80e23a90`
  (`mov dword [rdi+0x18], 0; ret`) with `kl_lockarg = target−0x18`. Because we know every static global's VA
  (`VA = unslid + F12 slide`), the destination is free. This is NOT a controlled-*value* write: the value is
  from a fixed menu, so it cannot synthesize a chosen 64-bit pointer.

That primitive escalates to privesc **only if** a specific static global exists whose
constant-overwrite/zeroing/bit-flip either (a) disables a security check consumed elsewhere, or (b) is a
refcount of a globally-referenced object (zero it → release → global-object UAF). **This pass did not
identify such a global together with its consuming code, so — per the "do not claim a global-corruption
escalates without showing the code that consumes it" rule — the escalation is NOT established.** It is a
targeted follow-on hunt, not a proven chain.

Three things are affirmatively **dead** for KASLR-only, each with proof below:

1. **Q1 — F12 gives no controlled-content VA.** Firm **NO** (see §1). We are KASLR-only.
2. **Q2 free-primitive — DEAD.** The clean arbitrary-free wrappers free `kl_lockarg` as a *scalar*; to
   escalate we must name a real heap object, which KASLR-only cannot (no controlled-heap-VA leak), and
   `free(&static_global)` mis-walks the UMA slab bookkeeping → panic, not controlled UAF (§2a + §2c).
3. **Q3 — leak-bootstrap DEAD.** No gadget can deposit a kernel pointer into a userland-readable location:
   kernel VAs we can name (static globals) are not userland-readable, and the one userland-readable aperture
   (F6 comm area, user VA `0xc80004000`) has an **unknown kernel/DMAP VA**, so no gadget can be aimed at it
   (§3).

Net: F7's severity under KASLR-only is **"repeatable arbitrary-address constant/zero/bit write + arbitrary
scalar-free"**, i.e. trivially a reliable **kernel DoS**, and a *plausible* privesc pending identification of
one escalating global or refcount. Clean arbitrary-RW remains gated on exactly what gate-2 said: one
**controlled-content kernel VA**, which neither F12 nor the comm area supplies. All concrete slot / target /
global addresses here are **14.22-specific and relocate on 14.00** (console); only the structural facts carry.

---

## 1. Q1 — F12 leak audit: does RTM_GET yield a controlled-content VA? NO.

`poc/payload.f12.js` (RTM_GET stack over-read, SA-26:05) beacons exactly four pointer classes, decoded from
`rtsock_msg_buffer`'s frame (`author = rbp-0xb0`):

| beacon | source | VA class | attacker controls the *content* at that VA? |
|---|---|---|---|
| `KBASE` (`r15` @ author+0xa8) | `&__stack_chk_guard`, unslid `0x83b5c310` | **text/rodata** (fixed global) | no — it only yields the **slide**. Already "known". |
| `RETADDR` (@ author+0xb8) | saved return into `route_output` | **text** (return address) | no — code. |
| `CANARY` (@ author+0x80, dup @ +0x20) | `__stack_chk_guard` **value** | not an address (a 64-bit secret) | n/a |
| `KPTR` (`0xffffff80..`–`0xffffffff..` in the stack window) | whatever pointers `route_output`/netisr left on the kernel stack | **uncontrolled** stack/heap/DMAP pointers to kernel objects | **no** |

The decisive column is the last. Every leaked value is either kernel **text** (return addresses, the guard
global → KASLR slide), the **canary secret**, or **uncontrolled** heap/DMAP pointers that happen to be live
on `route_output`'s stack frame. The attacker chose none of those objects and controls the bytes at none of
them. In particular a leaked `0xffffff80a5…` DMAP pointer names a kernel direct-map address of *some
route/netisr object*, not of a buffer whose contents the attacker set.

**Firm answer: NO controlled-content VA.** F12 is a KASLR + canary + uncontrolled-pointer oracle. We proceed
as KASLR-only. (This matches `finding7-gate2-cfi-triage.md` §4: "F12 supplies only *text* KASLR".)

Corollary that also kills a tempting shortcut: even if a later gadget deposited a kernel pointer we *could*
read back, it would be an *uncontrolled-object* pointer (e.g. `curthread`), which still does not satisfy the
24 write-what-where gadgets — those need `kl_lockarg` to point at a buffer whose **bytes** the attacker set
(they load `P = *(rdi+0x140)` and `V = *(rdi+0x130)` from it). A bare object address is not that.

---

## 2. Q2 — KASLR-only escalation hunt

Inputs carried from gate-2: one (or two, across EV_ADD + EV_DELETE) CFI-legal `target(kl_lockarg)` calls, `target`
∈ the 2251 `void(void*)` slots in `[0x80468c10..0x8046d260]`, `kl_lockarg` fully controlled; plus the
interior `free(O+0x30)`. Reproduced the full classification (`cfi_triage.py` → 72 `WRITE_ARG`, 23 `RMW_ARG`,
7 `RMW_ARG,WRITE_ARG`, 14 `TAILFREE`, 11 `CALL_FREE`, 2 `CALL_FREE,TAILFREE`; 24 fully-controlled
write-what-where via `ww_value.py`). The 24 write-what-where gadgets are **excluded** here — they require
`kl_lockarg`→controlled content (gate-2's open gate), which we do not have. That leaves the free wrappers and
the ~95 constant/zeroing/field/bit gadgets, whose *destination* alone is controlled.

### 2a. Arbitrary free of a scalar — DEAD for KASLR-only

The two clean `free(kl_lockarg)` wrappers (verified full body):

```
; slot 0x8046bc28 -> 0x80ad1220
80ad1220  push rbp; mov rbp,rsp
80ad1224  lea  rsi,[rip+0x1cb81a5]      ; type tag; RDI UNTOUCHED
80ad122b  pop  rbp
80ad122c  jmp  0x80e34e80               ; free(rdi = kl_lockarg)
; slot 0x8046b880 -> 0x80a407f0  (identical shape: lea rsi,[rip+0x1d40d75]; free(rdi))
```

These free the **scalar** `kl_lockarg`, so to get a UAF we must set `kl_lockarg = <VA of a real heap
object>`. KASLR-only cannot name one: F12 leaks only *uncontrolled* heap pointers (§1), and there is no
controlled-heap-VA oracle. Freeing a leaked uncontrolled object corrupts an object we neither chose nor can
reclaim deterministically — not an escalation we can drive.

The only addresses KASLR-only *can* name are **static globals**, and `free(&static_global)` is unsafe, not a
controlled UAF — proven in §2c.

### 2b. Constant / zeroing / bit-flip write to a chosen address — the real KASLR-only primitive

Among the 95 non-WW write/RMW gadgets, the ones that write a **fixed value with no controlled-content
precondition** turn `kl_lockarg` into a pure write destination. Cleanest (verified it returns without
touching `rdi` again):

```
; slot 0x8046cea0 -> 0x80e23a90   *** cleanest: write-0 then ret ***
80e23a90  push rbp; mov rbp,rsp
80e23a94  cmp byte [rip+0x2de59a5], 0   ; gate = global byte 0x83c09440 (boot-init flag)
80e23a9b  je  0x80e23aa6                 ; if flag==0 -> skip write, clean no-op
80e23a9d  mov dword [rdi+0x18], 0        ; *** zero dword at kl_lockarg+0x18 ***
80e23aa4  pop rbp; ret
```

Set `kl_lockarg = target−0x18` → **zero any chosen 32-bit dword**, then clean return. The only caveat is the
gate byte at `0x83c09440` must be nonzero at runtime (it is a once-set init flag; if zero the gadget is a
*safe no-op*, not a crash). Repeatable by re-running the race. Other usable members (value fixed,
destination = `kl_lockarg+K`):

```
slot 0x8046c0d0 -> 0x80bde860   mov dword [rdi], 0x2d            (then logs; write commits first)
slot 0x8046af30 -> 0x80ce89a0   mov qword [rdi+0x20], 0xdead     (then derefs rdi+0x40/0x28 -> fault risk)
slot 0x80469e00 -> 0x806b2f90   mov dword [rdi+0x118], 2         (derefs *rdi first -> needs readable rdi)
slot 0x80469e10 -> 0x806b3170   mov dword [rdi+0x118], 0         (derefs *rdi first)
slot 0x8046b800 -> 0x80a26d00   and byte [rdi+0x1794], 0xfb      (clear bit2 at chosen addr; RMW)
slot 0x8046a098 -> 0x806f3c80   and byte [rdi+0x68], 0xfe        (clear bit0; RMW)
slot 0x80469f18 -> 0x806b5a90   or  byte [rdi+0x330], 2          (set bit1; RMW)
slot 0x80469f20 -> 0x806b5aa0   and byte [rdi+0x330], 0xfd       (clear bit1; RMW)
slot 0x8046c500 -> 0x80c95a10   or  byte [rdi+0x128], 8          (set bit3; RMW)
```

So KASLR-only yields: **zero an arbitrary dword (clean/repeatable), and — with slightly higher fault risk —
write small constants or set/clear specific bits at an arbitrary address.** This is strictly more than
gate-2 granted, because the *destination* is a known static-global VA and needs no content leak.

### 2c. Does any single such write escalate? Not provably (adversarial).

Walking the task's hunt list against what this primitive can actually do:

- **`free(&static_global)` → global UAF?** No. `free` (`0x80e34e80`) immediately does
  `call 0x80aee3b0` (VA→vm_page), `and r14, ~0x3fff` (slab-page base), another `0x80aee3b0`, `0x80db3770`,
  then `mov rdi,[rax+8]` (zone ptr) and `test byte [rdi+0x4a],0x20`. A static `.data`/`.bss` page is backed
  by a vm_page but is **not** a UMA slab, so `[rax+8]` is NULL/garbage → either the benign NULL path or a
  wild deref → **panic**, not a controlled free. Verified in the `free` prologue. DEAD.

- **Zero/flip a security-gating global → bypass a check?** This is the only live avenue, and it is exactly
  where rigor forbids a claim. I can produce the write (§2b) to any named global, but I did **not** locate a
  global whose zeroing/bit-flip is read by a privilege/sandbox/MAC decision *and* exhibit that consumer's
  code. Without symbols this is a dedicated hunt. Stated honestly: **unproven.**

- **Zero a global refcount → global-object UAF?** Same status: the write exists; a specific
  global-referenced object whose refcount lives at a static VA and whose next release frees it (then
  reclaimable in a sandbox-reachable zone) was **not** identified + shown. Unproven.

- **Overwrite a `sysent` entry?** `sysent` is static data at a known VA (KASLR). But `sy_call` is an 8-byte
  function pointer dispatched via a CFI-checked indirect `call`; the constant menu (`0`, `0xdead`, …)
  contains no valid CFI slot, so a syscall through a corrupted entry fails the forward-edge check and
  **panics**. Zeroing `sy_narg`/flags only perturbs argument copy, not privilege. So sysent corruption is
  **DoS only**, not privesc, given CFI on dispatch.

- **Bootstrap WW from constant-writes (assemble a fake `rdi` struct in BSS)?** No. The write-what-where
  gadget needs an arbitrary 64-bit `P` (victim addr) and `V` (value) laid out in the buffer; the constant
  menu cannot synthesize an arbitrary qword, so we cannot build the struct. DEAD.

- **`knlist_mtx_lock`-style curthread write** (slot `0x80469310 → 0x8051c970`): it is
  `add rdi,0x18; jmp 0x806cf8d0` i.e. `mtx_lock(arg+0x18)` → the real lock does `cmpxchg [arg+0x18],
  curthread` only if unowned, and on contention recurses into `_mtx_lock_sleep`. It writes **curthread** (an
  uncontrolled kernel pointer) to `*(arg+0x18)` when that word is 0. Even if aimed at a zeroed global, it
  writes a value we did not choose and cannot read back (§3) — inferior to §2b and not an escalation.

**Conclusion for Q2:** KASLR-only hands a repeatable arbitrary-address constant/zero/bit write (and a
useless scalar-free). No *proven* escalation; the gap is one named static global (security flag or object
refcount) with its consumer shown. Do not score this as arbitrary-RW or privesc.

---

## 3. Q3 — Bootstrap a leak (write a kernel pointer into a userland-readable location)? DEAD.

To unlock the 24 write-what-where gadgets we would need to leak a **controlled-content kernel VA**. Can the
controlled calls / interior free write a kernel pointer somewhere userland can read it back?

- **Into a static global** (the only kernel VAs we can name): some gadgets store a register-held kernel
  pointer to `[rdi+K]` (e.g. `mov [rdi+0xa0], rax`), and the mtx_lock gadget stores `curthread`. But a
  static global is **not userland-readable**, and no permitted `getsockopt`/`sysctl` copies out an
  *attacker-chosen* global address. So the deposited pointer cannot be retrieved.

- **Into the F6 comm area** (user VA `0xc80004000`, proven **user-READABLE** in
  `finding6-beta-commarea-writability.md` §1): a kernel gadget must address it by its **kernel** VA — the
  DMAP alias `DMAP(phys(0xc80004000))`, computed per-boot at `0x80e1c2b5` and **never leaked** (F12 yields no
  such pointer; §1). With the comm area's kernel VA unknown, `kl_lockarg` cannot point at it, so no gadget
  can write there. (This is the same "comm-area DMAP VA was never leakable" wall noted in the task.)

- **Into a kernel buffer copied out by a syscall** (socket option buffer, pipe buffer, etc.): these are heap
  objects at unknown VAs under KASLR-only. Can't name them.

Even granting a successful deposit, the value a gadget can write is either a **fixed constant** (not a leak)
or an **uncontrolled** kernel pointer like `curthread` — which, per §1 corollary, is not controlled-content
and does not satisfy the WW gadgets anyway.

**Conclusion for Q3:** no leak-bootstrap. The circular dependency is intact — breaking into arbitrary-RW
needs a controlled-content VA, and nothing KASLR-only can write one into a place we can read.

---

## 4. 13.60 ↔ 14.22 stability & 14.00 (console) caveats

- **Structure-stable (per gate-2 §5):** the `ror rax,3; cmp …,0x8ca` range-check jump-table scheme, the
  5-byte-`jmp`+`int3` stub format, the presence of free-wrappers / constant-write / zeroing / bit-flip
  members in the `void(void*)` class, `free`'s slab-walk behaviour, and the knlist/object layout all hold on
  13.60 and will hold on 14.00. So the *qualitative* conclusions here (no controlled-content VA from F12;
  free-of-scalar and leak-bootstrap dead; constant-write-to-global the only new lever) are firmware-stable.
- **Address-unstable:** every concrete slot (`0x8046cea0`, `0x8046bc28`, `0x8046b880`, …), every target RVA
  (`0x80e23a90`, `0x80ad1220`, …), the gate byte `0x83c09440`, and every static-global VA are **14.22
  link-base values**. 14.22's `void(void*)` class has 14 more members than 13.60's (2250 vs 2236), so a slot
  offset maps to a *different* function across firmwares. On the **14.00 console** (no 14.00 kernel image on
  disk) the whole table, all targets, and all globals relocate by the 14.00 link layout + KASLR slide; they
  must be re-derived against a 14.00 kernel. F12's KASLR slide is console-validated, but it only tells you
  *where* 14.00 globals/slots are once you know their 14.00 RVAs — which this workspace cannot provide.

---

## 5. What would move the needle (follow-ons, in priority order)

1. **Hunt one escalating static global for the §2b write** (the single thing between STOPS-SHORT and YES):
   a boolean/flag global read in a privilege/sandbox/MAC decision where `0`/`1`/`2`/bit-flip bypasses it, or
   a global-object refcount at a static VA whose zeroing yields a reclaimable UAF. Must be shown *with its
   consuming code*. Needs 14.00 RVAs to weaponize on-console.
2. **Any controlled-content kernel-VA leak** (not F12): would immediately promote F7 to the gate-2
   CONTROLLED-WRITE → arbitrary-RW chain. Candidates: a heap-pointer-of-a-controlled-object oracle, or
   establishing the comm area's DMAP VA.
3. **Settle comm-area kernel VA** (Probe A/B in `finding6-beta-commarea-writability.md` are about
   *writability*; the missing piece for F7-Q3 is its *kernel VA*, which is a different unknown).

## Appendix — reproduction

- Full gadget classification: `python3 -I /tmp/pa_check/cfi_triage.py 14.22/kernel.elf`
- `free` slab-walk prologue, clean zero-gadget, curthread gadget:
  `python3 -I /tmp/pa_check/dis.py 14.22/kernel.elf 0xffffffff80e34e80:0xffffffff80e34ee0 0xffffffff80e23a90:0xffffffff80e23aa8 0xffffffff8051c970:0xffffffff8051c9a0`
- F12 leak classes: `galberik-userland/document/en/ps5/src/poc/payload.f12.js` (beacons KPTR/RETADDR/CANARY/KBASE).
