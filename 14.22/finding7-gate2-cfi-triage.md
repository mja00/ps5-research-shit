# Finding 7 — Gate 2: CFI target triage (impact go/no-go)

2026-12-03 · Authorized Sony HackerOne audit, static read-only. capstone 5.0.7 / pyelftools directly
against `14.22/kernel.elf` (primary), cross-checked `13.60/kernel.elf`. Unslid link base
`0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. No Ghidra; nothing edited outside this file.
Scripts in `/tmp/pa_check/` (`cfi_triage.py`, `unlink_hunt.py`, `ww_value.py`, `free_wrappers.py`,
`cfi_sites.py`).

---

## Lead

- **Table format:** `0x8046d260` is **not a pointer table** — it is the END (high bound) of a **Clang
  `cfi-icall` jump table**. The check `lea rax,[base]; sub rax,target; ror rax,3; cmp rax,0x8ca; ja fail`
  is a range+alignment test: a target `T` is valid iff `(0x8046d260 − T)` is an **8-byte multiple** and
  `(0x8046d260 − T)/8 ∈ [0,0x8ca]`. So the valid `void(void*)` targets are exactly the **2251 8-byte slots
  in `[0x80468c10 … 0x8046d260]`**. Each slot is `jmp rel32` (5 bytes) + `int3`×3 padding, tail-jumping to
  the real function. Validated: `knlist_init_mtx` (`0x8051c9d0`) stores the *legit* dce `kl_lock`/`kl_unlock`
  as slot pointers `0x80469310`/`0x80469318` (→ real `knlist_mtx_lock` `0x8051c970`), and the legit
  `kl_lockarg` is `&mtx 0x82432830` — both exactly as predicted.
- **Useful escalation targets found:** out of 2251 resolved slots — **≥3 arbitrary-FREE wrappers**
  (`free(arg)`, arg = the controlled value itself), **24 fully-controlled write-what-where gadgets**
  (address AND stored value both sourced from controlled memory), plus ~95 constant/zeroing/field writes
  and refcount-RMW through the controlled arg.
- **Strongest substantiated primitive:** **CONTROLLED-WRITE (write-what-where of a fully controlled qword
  to a fully controlled address)** via slot `0x8046c870` → `0x80d076d0`; and independently a robust
  **FREE-PRIMITIVE** (`free(any pointer)`) via slot `0x8046bc28` → `0x80ad1220`. Both are *single*
  CFI-valid calls. **Conversion to arbitrary kernel R/W is reachable from the write-what-where, but gated
  on one kernel data/heap address** (so `kl_lockarg` can point at controlled memory, or the free/write
  target is a real object). F12 supplies only *text* KASLR; this gate needs a *data-pointer* leak or the
  **known kernel VA of the F6-β CPU-writable comm area**. If that comm-area VA is known, the write gadget
  gives immediate controlled kernel write → arbitrary R/W. **Verdict: IMPACT CLEARED conditionally
  (CONTROLLED-WRITE), hinging on a single data-VA leak.**

---

## 1. Table format, resolution, validation

Call site (`kqueue_register` `0x8051ac90`, re-`EV_ADD` of stale knote):
```
8051b31f  mov r15,[r13+0x10]      ; r15 = kn->kn_knlist = freed O+0x30 (reclaimed)
8051b328  mov rbx,[r15+8]         ; rbx = kl_lock      = *(O+0x38)  [CONTROLLED]
8051b32c  lea rax,[rip-0xae0d3]   ; rax = 0x8046d260   (jump-table HIGH bound)
8051b333  sub rax,rbx             ; rax = base - target
8051b336  ror rax,3
8051b33a  cmp rax,0x8ca           ; (base-target) must be 8*k, k<=2250
8051b340  ja  0x8051b5d0          ; CFI FAIL -> panic 0x80658740 (vpanic;ud2)
8051b346  mov rdi,[r15+0x28]      ; rdi = kl_lockarg   = *(O+0x58)  [CONTROLLED]
8051b34a  call rbx                ; *** target(arg): CFI-valid void(void*), controlled arg ***
```
`ror rax,3` + `cmp ≤0x8ca` forces: low 3 bits of `(base−T)` = 0 (else rotated into the high bits → huge →
`ja`), and `(base−T)>>3 ≤ 0x8ca`. Hence `T ∈ {0x8046d260 − 8k : k=0..2250}` = **`0x80468c10..0x8046d260`**.

Each slot disassembles as a tail-jump, e.g.:
```
80468c10  jmp 0x802104b0      (k=2250, low end)
...
8046d260  jmp 0x80ee59d0      (k=0,    high end = base)
80469310  jmp 0x8051c970      (= knlist_mtx_lock; the legit dce kl_lock slot)
```
All 2251 slots resolve (unique real targets, min `0x802104b0`, max `0x80ee59d0`). The stored pointer the
kernel CFI-checks is always the **slot address**, not the real function — confirmed against the legit
`knlist_init_mtx` stores. So a forged `kl_lock`/`kl_unlock`/`kl_lockarg`-call target must be one of these
2251 slot addresses or the console panics instantly at `0x80658740`.

The same CFI idiom guards `kl_unlock` (`[O+0x40]`) and the interior path in `knlist_remove`
(`0x8051c84c`/`0x8051c860`, same `cmp …,0x8ca`).

---

## 2. Escalation targets (with instruction-level proof)

The attacker controls, per trigger, one `target(arg)` where `target` ∈ the 2251 slots and
`arg = kl_lockarg` is a fully controlled 64-bit value. `arg` may be a scalar (for the FREE primitive) or a
pointer into attacker-controlled memory (reclaim chunk / comm area) for the deref-based gadgets.

### 2a. ARBITRARY-FREE — `free(arg)` wrappers (STRONGEST single-call, no indirection needed)

Slot **`0x8046bc28`** → **`0x80ad1220`** (verified, full body):
```
80ad1220  push rbp; mov rbp,rsp
80ad1224  lea  rsi,[rip+0x1cb81a5]   ; rsi = malloc-type tag (constant); RDI UNTOUCHED
80ad122b  pop  rbp
80ad122c  jmp  0xffffffff80e34e80    ; free(rdi=arg, type)   -- unconditional tailcall
```
`rdi` is never written, so this is `void f(void*p){ free(p, M_xxx); }`. Setting `kl_lock`=slot `0x8046bc28`
and `kl_lockarg`=`P` yields **`free(P)` for an attacker-chosen `P`**. `free` `0x80e34e80` derives the zone
from the slab page (`and r14,~0x3fff` → slab header), *ignoring* the type tag, so `P` can be any live
kernel heap pointer → controlled double-free / free-of-live-object.

Twin slot **`0x8046b880`** → **`0x80a407f0`**: identical shape (`lea rsi,[rip+0x1d40d75]; jmp 0x80e34e80`).
A third direct `free` wrapper exists (`free_wrappers.py`: `0x80e34e80` is the tailcall target of 3
rdi-preserving wrappers). More reach `free` indirectly through a second CFI stub (`0x80469488`, ×8).

### 2b. CONTROLLED WRITE-WHAT-WHERE — `0x80d076d0` (STRONGEST overall primitive)

Slot **`0x8046c870`** → **`0x80d076d0`** (verified, writes are unconditional):
```
80d076db  mov r14,[rdi+0x118]       ; A = controlled ptr (aux)
80d076e2  mov rbx,[rdi+0x140]       ; rbx = P = controlled DEST pointer
80d076e9  mov eax,[rdi+0x48]        ; V1 = controlled dword
80d076ef  mov r12,[r14+0x50]        ; DEREF A+0x50  (only precondition: A must be readable)
80d076f3  mov [rbx+0x48], eax       ; *** WRITE controlled dword V1 -> P+0x48 ***
80d076f6  mov rax,[rdi+0x130]       ; V2 = controlled qword
80d076fd  mov [rbx+0x130], rax      ; *** WRITE controlled qword V2 -> P+0x130 ***
80d07704  mov rcx,[rbx+0x128]       ; read P+0x128 (P+0x128 must be readable)
80d0770b  sub rcx,rax
80d0770e  mov [rbx+0x50], rcx       ; write (P+0x128 - V2) -> P+0x50
80d07712  cmp word [rdi],9 ; jne …  ; optional memcpy, not required
```
Both the destination `P = *(rdi+0x140)` and the value `V2 = *(rdi+0x130)` are read from the buffer `rdi`
points at. Since `rdi = kl_lockarg` can point at the attacker-controlled reclaim chunk / comm area, this
is a **genuine write-what-where: controlled qword `V2` to `P+0x130`** (plus controlled dword to `P+0x48`).
Preconditions are only two *readable*-pointer requirements (`*(rdi+0x118)+0x50` and `P+0x128`), both
trivially satisfied when `rdi` points at controlled memory and `P` is a real object being corrupted.
This bootstraps arbitrary kernel R/W (overwrite a pointer/length field in a known object, or self-forge).

`ww_value.py` found **24** such addr-and-value-both-controlled stores. Other clean ones:
`0x80d07570` (twin of above); the double-linked-list inserts at `0x806543b0`/`0x80653da0`
(`mov [r12],rcx; mov [rcx+8],r12; mov [rax],r12` — classic LIST_INSERT write-both-ends, but each runs
internal `call`s first, higher fault risk); `0x80637780`/`0x80637790` (`mov [rax+0x10],rcx`, addr `=rdi`).

### 2c. Fixed-value / field writes & RMW through the controlled arg (targeted corruption)

72 `WRITE_ARG` + 30 `RMW_ARG` slots write a *constant* or do a read-modify-write at `[rdi+K]` (i.e. at a
controlled address, fixed value). Representative:
- `0x8046af30`→`0x80ce89a0`: `mov qword [rdi+0x20], 0xdead` — write `0xdead` to `*(arg)+0x20`.
- `0x8046c0d0`→`0x80bde860`: `mov dword [rdi], 0x2d` — write `0x2d` to `*(arg)`.
- `0x8046c500`→`0x80c95a10`: `or byte [rdi+0x128], 8` — set a flag bit at a controlled address.
- `0x8046cea0`→`0x80e23a90`: `mov dword [rdi+0x18], 0` — zero a controlled dword (e.g. clobber a refcount
  or state field to force a later free / bypass a check).
These are weaker (value not chosen) but give surgical "set bit / zero field / write magic" at any address
and are useful stepping stones (e.g. zero a refcount at a known object → provoke its free).

### 2d. mtx_lock-style (write curthread) — present but weak
The legit `knlist_mtx_lock` `0x8051c970` (reachable as slot `0x80469310`) `lock cmpxchg [rdi],curthread`
writes the current-thread pointer to `*arg` **only if `*arg==0`** (MTX_UNOWNED). That is a constrained
"write curthread to a zeroed controlled location" — inferior to 2a/2b, noted for completeness.

---

## 3. Interior `free(O+0x30)` as a second-order primitive

In `knlist_remove` `0x8051c7b0` (reached via `EV_DELETE` / knote teardown), gated on the controlled
autodestroy flag `*(O+0x60)!=0` and empty SLIST `*(O+0x30)==0`:
```
8051c85c  mov rdi,[r14+0x28]       ; kl_lockarg  -> second controlled-arg kl_unlock() call (CFI-checked)
8051c860  call r15                 ; kl_unlock(arg)   [second controlled target+arg this path]
8051c88a  mov qword [r14], 0
8051c891  call 0xffffffff80e34e80  ; free(r14 = O+0x30)
```
`r14 = kn->kn_knlist = O+0x30` is an **interior** pointer (0x30 into the 0x98 softc). `free` computes the
slab from `O+0x30 & ~0x3fff` (the containing 0x4000 slab page) and the item index from the offset within
the slab — `O+0x30` is not the item base, so the allocator frees a **mis-indexed / wrong item** in the
256-zone slab: controlled heap corruption / a free of a *different* live 256-zone object sharing O's slab.
Combined with 2a this is a redundant free vector; its real value is that the **same path also hands a
second controlled CFI call** (`kl_unlock(arg)` at `0x8051c860`) — so across `EV_ADD` + `EV_DELETE` the
attacker gets *two distinct* controlled `target(arg)` calls (e.g. a write gadget then a free), not one.

---

## 4. Combined end-to-end assessment

Inputs: {one controlled CFI-valid `target(arg)` per `EV_ADD`; a second per `EV_DELETE`; a controlled
interior free} + {text KASLR (F12); CPU-writable comm area; arbitrary userland data; full control of
`kl_lock`/`kl_unlock`/`kl_lockarg`}.

**Strongest chain I can substantiate:**
1. Reclaim the freed 0x98 softc (Gate 1, proven) with forged `O+0x38 = slot 0x8046c870`
   (`→0x80d076d0`), and `O+0x58 = kl_lockarg =` kernel VA of a controlled buffer laid out so
   `buf+0x140 = P` (victim address), `buf+0x130 = V` (value), `buf+0x118 =` any readable address.
2. Trigger `kevent(EV_ADD)` → `kl_lock(kl_lockarg)` → `0x80d076d0` runs → **`*(P+0x130) = V`**, a controlled
   qword write to a controlled address. Repeatable → full controlled kernel write.
3. Point the write at a pointer/length field of a known kernel object (e.g. a socket/pipe/knote buffer) to
   construct a stable arbitrary-read-and-write pair → **arbitrary kernel R/W**.

Alternatively (no write gadget): forge `O+0x38 = slot 0x8046bc28` (`→0x80ad1220`), `kl_lockarg = P` →
`free(P)` → controlled double-free → overlap a controlled 256-zone spray on a victim object → R/W.

**Where it stops short (honest):** every one of these needs **one kernel data address**:
- the write gadget needs `kl_lockarg` to be the *VA* of controlled memory (comm area or the reclaim chunk);
- the free / write target `P` must be a real kernel object address.
F12 provides **text** KASLR only; nothing here leaks a **heap/data** pointer. The decisive dependency is
the **kernel VA of the F6-β CPU-writable comm area** (asserted writable, VA not established in these
notes). If that VA is known/fixed, step 1–2 execute with no further leak and the primitive is
**CONTROLLED-WRITE today** → arbitrary R/W. If no data VA is available at all, F7 stalls at
"controlled CFI-call with a controlled *scalar* arg" (useful only via 2c fixed-value writes to addresses
we can name, i.e. static kernel data at `base+slide`, since we do have text KASLR). **This is the one
remaining gate for F7 impact; it is a leak gate, not a CFI gate — the CFI table does contain the gadgets.**

---

## 5. 13.60 ↔ 14.22 stability & console (14.00) caveats

- **Scheme: identical.** 13.60 uses the same `ror rax,3; cmp` range-check jump table; its `void(void*)`
  class base = **`0x804752d0`**, count **`0x8bc`=2236** (sites: 534 in 13.60 vs 536 in 14.22). Same
  jmp-stub (5B `jmp`+int3) format. `free_wrappers.py` finds the identical **160 rdi-preserving wrappers**
  in both, and 13.60's real `free` = `0x80e18df0` has the same 3 direct wrappers. So the existence of
  arbitrary-FREE and write-what-where members is **structure-stable**.
- **Membership/indices are NOT identical.** 14.22's class has **14 more** members than 13.60's
  (2250 vs 2236), so a given slot offset maps to a *different* function across firmwares. Concretely: the
  slot/stub addresses in §2 (`0x8046bc28`, `0x8046c870`, …) and the target RVAs (`0x80ad1220`,
  `0x80d076d0`, …) are **14.22-specific**. They will relocate on 14.00.
- **Console is 14.00; no 14.00 kernel image exists here.** On-console the whole table and all targets
  shift by the (unknown-here) 14.00 link layout + KASLR slide. What transfers without a 14.00 image:
  the range-check scheme, the jmp-stub format, the CFI-class membership facts (free-wrappers +
  write-what-where gadgets exist in the `void(void*)` class), and the object/knlist layout. What must be
  **re-derived on a 14.00 kernel**: the exact `0x8ca`-equivalent count, the class base, and the specific
  slot/target addresses for the chosen gadgets. Until a 14.00 image is available, treat every concrete
  address in §1–2 as a 14.22 proof-of-existence, not a console offset.

---

## Appendix — reproduction

- Resolve table + classify: `python3 -I /tmp/pa_check/cfi_triage.py 14.22/kernel.elf`
- Write-what-where (addr & value controlled): `python3 -I /tmp/pa_check/ww_value.py 14.22/kernel.elf`
- Store-through-controlled-ptr survey: `python3 -I /tmp/pa_check/unlink_hunt.py 14.22/kernel.elf`
- Free wrappers (both FW): `python3 -I /tmp/pa_check/free_wrappers.py <elf> <classbase> <count>`
- CFI class census (both FW): `python3 -I /tmp/pa_check/cfi_sites.py <elf>`
