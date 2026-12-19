# Finding 6 — `dce_alloc_eop` pool + create-error re-walk: instruction-level characterization and double-free steering

2026-12-02 · Static RE only, read-only (Sony HackerOne). Addresses are **unslid link addresses**
(base `0xffffffff80210000`). Confirmed with capstone 5.0.7 against `14.22/kernel.elf` and
`13.60/kernel.elf` only (no 14.00 image exists). Ghidra project NOT opened. Short `0x80…` form =
`0xffffffff80…`.

---

## CONCLUSION (first)

1. **The pool is a 32-slot global bitmap allocator, error `0xc` on exhaustion.** `dce_alloc_eop`
   (`0x80a74680` / 13.60 `0x80a74820`) is a thin wrapper that (a) calls a one-time init helper
   `0x80e1c170` (failure → `ud2` **panic**, not an error return), then (b) tail-jumps to the real
   allocator `0x80e1c300` (13.60 `0x80e00590`). That allocator linearly scans a **32-byte in-use
   array** at `ctx+0x98+0x14 … +0x33` (slot indices `0..0x1f`) for the first free byte. **Slot cap
   = 32, hard-coded as 32 unrolled byte compares** (13.60 identical, same unrolled form). If all 32
   are in use it logs twice and returns **`0xc` (ENOMEM/12)** — the same `0xc` is returned for
   `size > 0x200` or a not-ready ctx. The arena is 32 × `0x200` = `0x4000` (16 KiB); each slot is a
   512-byte region. **Exhaustion is GLOBAL, not per-process:** the pool is anchored at
   `ctx = [softc+0x18]` on the single device softc (same softc that owns the global EOP list head
   `softc+0x68` and the one global mutex). Any process sharing `/dev/dce` draws from the same 32 slots.

2. **The create-error re-walk frees the creator's *own* entry normally; (b)/(c) require a concurrent
   destroy of the *same id*.** After `dce_alloc_eop` returns nonzero (`0x808a102b` test fails) the
   creator re-locks (`0x808a1036`) and walks `softc+0x68` looking for its just-published entry
   `r15`. Normally `r15` is still linked (it was pushed to head under the lock before the alloc), so
   the walk matches it and the cleanup frees `r15`'s sub-object (`free 0x18` at `0x808a127a`) and
   `r15` itself (`free 0x840` at `0x808a1295`) — benign self-cleanup. **(b) NULL-deref panic** and
   **(c) double-free** occur only if a concurrent `destroy(same id)` unlinked `r15` from the list
   during the window:
   - **(b)** exact fault at `0x808a1053` (13.60 `0x808a4b63`): `mov rax,[rax+0x838]` with `rax == 0`.
     The walk terminates **only** on `[rax+0x838]==r15`; if `r15` is no longer in the list it reaches
     the tail (`next==0`), loops back to `0x808a1050` with `rcx=0`, and dereferences `[0+0x838]`
     → read fault at linear address `0x838` → panic.
   - **(c)** double-free requires a **third `dce` create** to have re-`malloc(0x840)`'d the freed
     chunk *at the same address `r15`* **and relinked it into the list via `+0x838`** before the
     stalled creator re-locks. Only a dce create relinks through `+0x838`; a generic 4096-bucket
     reclaim does NOT, and would yield (b) instead. The re-walk then matches that live chunk
     (head case `0x808a1042→0x808a1249`, mid-list `0x808a105a→unlink 0x808a105f/0x808a1066`) and
     frees it at `0x808a127a`/`0x808a1295` — freeing a still-referenced object.

3. **Steering recipe (conclusion):** pre-create **32 live EOPs on 32 distinct ids** (e.g. `0x10..0x2f`)
   to fill all 32 slots → the pool sits exactly at cap. Then race, on one *other* id `X` (e.g. `0x30`),
   a `create(X)` against a `destroy(X)` plus a pool of spare `create(X)` reuse threads. The stalled
   `create(X)` publishes `E_X`, its `dce_alloc_eop` fails deterministically (pool full), and in the
   window `unlock(0x808a1008) → relock(0x808a1036)` — widened by the two console logs the exhaustion
   path emits — a `destroy(X)` frees `E_X` and a spare `create(X)` re-grabs that exact `0x840` chunk
   and relinks it. Bias toward (c): many `malloc(0x840)` dce-create threads so the LIFO freelist hands
   the just-freed `E_X` straight back and it is relinked before the re-walk; keep the list non-empty so
   a walk-off-the-end (→ (b)) is unlikely. The double-free leaves the **`0x840` "4096"-bucket chunk**
   (reclaim via `setsockopt` IPv6 sticky options → forge `(ptr,len)`) **and the `0x18` "32"-bucket
   sub-object** reclaimable while still referenced.

4. **Firmware stability:** pool cap (32), error code (`0xc`), slot stride (`0x200`), arena size
   (`0x4000`), the re-walk, the NULL-deref, and both free sites are **byte-identical 13.60 ↔ 14.22**
   (same opcodes, same field offsets, same source line numbers). Only call targets and rip-relative
   displacements differ (link layout). High confidence identical on 14.00; no 14.00 image to prove it.

---

## 1. `dce_alloc_eop` and the slot pool

### 1.1 Wrapper `0x80a74680` (13.60 `0x80a74820`) — byte-identical structure
```
push rbp/… ; mov r15,rsi(&entry+0x18) ; mov rsi,[rdi+0x10] ; mov r12,rdi(ctx) ; mov rbx,rcx(size)
mov r14,rdx(&entry+0x20) ; add r12,0x98 ; mov rdi,r12 ; call 0x80e1c170   ; one-time init helper
test eax,eax ; jne 0x80a746c7                                            ; nonzero → PANIC block
; success: rdi=ctx+0x98 ; rsi=&entry+0x18 ; rdx=&entry+0x20 ; rcx=size ; jmp 0x80e1c300
```
The `jne` target `0x80a746c7` logs (`0x80d2c550`) and ends in **`ud2` (`0x80a74737`)** — so a failure of
the init helper is a hard panic, never an error return. The only error *return* path is the tail
`0x80e1c300`.

Call site in the create handler (`0x808a1022`): `mov rdi,[r14+0x18]` with `r14 = softc`, i.e.
`ctx = [softc+0x18]`. **This is the global-pool anchor** (same global softc as list head `softc+0x68`).

### 1.2 Allocator tail `0x80e1c300` (13.60 `0x80e00590`)
Args: `rdi = ctx+0x98`, `rsi = &entry+0x18`, `rdx = &entry+0x20`, `rcx = size (0x170)`.
```
cmp rcx, 0x200 ; ja  error(0x80e1c562)      ; size must be <= 0x200  (0x170 ok)
cmp byte [rdi+0x12], 1 ; jne error          ; ctx "ready" flag must be 1
cmp byte [rdi+0x14], 0 ; je  use-slot0      ; slot 0 free?  (special-cased: cmp 0)
; slots 1..0x1f, each:
cmp byte [rdi+0x15+k], 1 ; mov r12d, 1+k ; jne use-slot(1+k)   ; byte != 1 → free → use it
… up to byte [rdi+0x33] (slot 0x1f) …
; fall-through = all 32 busy:
mov rax, gs:[0] ; mov rax,[rax+8] ; … r8d=0x2be(line 702) ; r9d=[proc+0xbc] ; call 0x80d2c550  (log)
… second log call 0x80d2c550 …
mov eax, 0xc ; jmp epilogue                 ; RETURN 0xc  (= ENOMEM 12)
```
The in-use array is **32 bytes at `ctx+0x98+0x14`** (= `ctx+0xac`), one byte per slot, index `0..0x1f`.
Byte `== 1` means busy; `!= 1` (i.e. 0) means free. The cap of 32 is the literal number of unrolled
compares; both kernels end the scan at `+0x33` (slot `0x1f`) and fall through to the `0xc` return.

Success tail (`0x80e1c5b1` / 13.60 `0x80e00847`):
```
mov rbx,[rdi]        ; arena DMAP base  = [ctx+0x98+0]
mov r13d, slot ; mov esi,0x200 ; shl r13d,9 ; add rbx,r13   ; DMAP = base + slot*0x200
add r13,[rdi+8]      ; GPU VA = [ctx+0x98+8] + slot*0x200
mov rdi,rbx ; call 0x80460c20                               ; bzero the 512-byte slot
mov [r15], r13       ; *(&entry+0x18) = GPU VA
mov [rax(&entry+0x20)], rbx   ; *(&entry+0x20) = DMAP ptr
xor eax,eax          ; return 0
mov byte [r14+r12+0x14], 1    ; MARK slot busy: ctx+0x98+0x14+slot = 1
```
So the tail is a **fast bitmap allocator over a pre-reserved 16 KiB arena** — it does NOT sleep and
does NOT call a page allocator. (Correction to the earlier race-dynamics note: the sleepable /
page-faultable work is not here.)

### 1.3 Free inner `0x80e1c600` (what `dce_free_eop 0x80a74740` tail-jumps to)
Scans the same 32-slot arena, matches by GPU VA (`rsi`), clears the busy byte:
```
cmp rdx,0x200;ja err ; cmp byte[rdi+0x12],1;jne err
lea rax,[rdi+0x14]; xor ecx,ecx
loop: cmp byte[rax],1;jne next ; rdx=[rdi+8]+rcx ; cmp rsi,rdx;jne next ; mov byte[rax],0;ret 0
next: inc rax; add rcx,0x200; cmp rcx,0x4000; je not-found ; loop
```
Confirms: stride `0x200`, bound `0x4000` (= 32 slots), **destroy of a slot-holding EOP frees a slot**
(`mov byte[rax],0`).

### 1.4 One-time init helper `0x80e1c170` (the real sleep / fault site)
```
cmp byte [rdi+0x12], 0 ; jne fast-return(0x80e1c2d4)   ; ready flag already set → skip
… memset 0x38 … reads [r14+0x200] … movabs r15,0xc80004000 (fixed app comm area) …
call 0x80991330 (copyin 4 bytes from 0xc80004000)      ; PAGE-FAULTABLE / can sleep
test eax,eax ; jne log(line 0x29a) → (wrapper then ud2) ; failure = PANIC
… gvmsw open path (0x80bfaea0) …
```
The **ready flag is `ctx+0x98+0x12`** and is checked `==1` by the allocator/free. Because `ctx` is
**global**, this slow first-create path runs **once globally** (until ctx teardown), not once per
`open`. (Correction: a "fresh open per create" does NOT re-trigger the slow path if ctx persists.)

### 1.5 Per-process vs global — resolved: GLOBAL
`ctx = [softc+0x18]`; the 32-slot bitmap lives at `ctx+0xac`. `softc` is the single `/dev/dce` device
softc (it also holds the global EOP list head `softc+0x68` and is guarded by the single global mutex
`0xffffffff83b44428` / 13.60 `0xffffffff83b13698`). Every open/process shares it. **32 live EOPs
total across the whole system**, regardless of process or id. Note the two independent limits:
- the EOP **list** (`softc+0x68`) keyed by ioctl id — 48 possible ids (`0x10..0x3f`), dup-checked, no count cap;
- the **slot pool** — hard cap 32.
Every successful create consumes one list entry **and** one slot, so the **33rd simultaneously-live
create fails in `dce_alloc_eop` with `0xc`** regardless of id choice.

---

## 2. Create-error re-walk (`0x808a1033 …`, 13.60 `0x808a4b43 …`)

```
0x808a102b test eax,eax ; je 0x808a11a2            ; success → copyout
0x808a1033 mov r12d, eax                           ; save error (0xc)
0x808a1036 call 0x808a13b0                         ; spin_lock (13.60 0x808a4ec0)
0x808a103b mov rax,[r14+0x68]                       ; rax = list head
0x808a103f cmp rax, r15 ; je 0x808a1249             ; head == our entry → head unlink
0x808a1050 mov rcx, rax                             ; (walk) rcx = predecessor
0x808a1053 mov rax,[rax+0x838]                       ; rax = rax->next   <<< (b) NULL-DEREF if rax==0
0x808a105a cmp rax, r15 ; jne 0x808a1050             ; keep walking until node whose addr==r15
0x808a105f mov rax,[rax+0x838]                       ; (match) rax = r15->next
0x808a1066 mov [rcx+0x838], rax                      ; pred->next = r15->next  (UNLINK)
0x808a106d jmp 0x808a1254                            ; → cleanup/free
```
Cleanup/free (`0x808a1249 …`, 13.60 `0x808a4d59 …`):
```
0x808a1249 mov rax,[rax+0x838] ; 0x808a1250 mov [r14+0x68],rax   ; head-case unlink
0x808a1254 call 0x808a13d0                                       ; spin_unlock
0x808a1259 mov rdi,[r15+0x830]                                   ; sub-object ptr
0x808a127a call 0x80e1c6f0   ; free(sub-obj, size 0x18, type 0x13, line 0xcd)   <<< FREE #1
0x808a1284 mov rdi,r15 ; edx=0x840
0x808a1295 call 0x80e1c6f0   ; free(entry,   size 0x840, type 0x13, line 0xce)  <<< FREE #2
0x808a129a mov eax,r12d      ; return saved 0xc
```
**Note:** the create-error cleanup does **not** call `dce_free_eop` (the entry never obtained a GPU
VA, since alloc failed) — unlike the destroy path, which does. So the create-error double-free touches
only the `0x18` sub-object and the `0x840` entry; neither frees a slot.

### Exact (b) condition
`dce_alloc_eop` returned `0xc` **and** a concurrent `destroy(same id)` already unlinked (and freed)
`r15` **and** nothing relinked a node at address `r15`. The walk cannot find `r15`, runs to the tail,
and faults at `0x808a1053` reading `[0+0x838]`.

### Exact (c) condition
`dce_alloc_eop` returned `0xc` **and** destroy(same id) freed `r15` **and** a **third dce create**
`malloc(0x840)`'d the identical freed address and **relinked it via `+0x838`** into `softc+0x68`
before the stalled creator re-locks at `0x808a1036`. The re-walk then matches that live node (as head
or mid-list) and frees its sub-object + the node → double-free / UAF of a referenced object. The match
is strictly by node address reachable through the list's `+0x838` chain, which is why only a dce
create (not an arbitrary 4096-bucket reclaim) produces (c); an arbitrary reclaim produces (b).

---

## 3. Steering recipe (weaponization — later; destructive)

**Sit the pool at cap (deterministic alloc failure).**
Pre-create 32 live EOPs on 32 distinct ids `0x10..0x2f` (`F = id<<8`), each `create` returning 0 and
consuming one slot. Pool now 32/32. Verify with a 33rd throwaway `create(0x3f)`: it must return `0xc`
(and self-clean). Keep the 32 holders alive. (Because the pool is global, this also exhausts it for
every other `/dev/dce` opener — fine for a single-process PoC.)

**Race layout on a separate target id `X` (e.g. `0x30`), all threads on one shared fd:**
- **T_stall:** loop `create(X)`. With the pool full, each `create(X)` publishes `E_X` then fails in
  `dce_alloc_eop` → error re-walk. This is the thread that will do the erroneous free.
- **T_destroy:** loop `destroy(X)`. When it runs in T_stall's window it unlinks+frees `E_X`.
- **T_reuse (several threads):** loop `create(X)` as fast as possible so a `malloc(0x840)` immediately
  re-grabs the just-freed `E_X` chunk and relinks it (LIFO freelist favours immediate reuse).

**Timing / ordering.** The exploitable window is `spin_unlock 0x808a1008 → spin_lock 0x808a1036`
inside T_stall. It is widened by the **two console-log calls** the exhaustion path makes before
returning `0xc` (serial/console latency), which is the one place the error path lends the attacker
time. Within that window the required order is: T_destroy frees `E_X` **then** a T_reuse create
`malloc`s+relinks the same address — **before** T_stall relocks.

**Bias toward (c), away from (b).**
- Many T_reuse threads hammering `malloc(0x840)` → the freed `E_X` is re-handed and relinked quickly;
  a walk-off-the-end (panic) happens only if the chunk is NOT relinked in time.
- Keep create/destroy on **one id X** so the dup-check serialises cleanly and destroy reliably frees
  the creator's own `E_X`.
- Keep the list non-empty (the 32 pre-created holders already guarantee a non-empty list), so even a
  late/other walk terminates on a real node rather than NULL.
- To make the reused object genuinely **live** (true double-free rather than a cascade of error-path
  frees), give T_reuse a real slot to land in: run a `destroy` against one of the 32 pre-created
  *holder* ids to free a slot (`dce_free_eop` clears a busy byte at `0x80e1c600`) just before the
  reuse create, so that reuse create *succeeds* (returns 0, slot marked, `E_X'` live and linked) and
  is then freed from under itself by T_stall.
- CPU pinning raises overlap but is **not required** and is EPERM-gated from the sandbox
  (`cpuset_setaffinity` → `pin=-1`, per the on-console v2 run); a sustained T_destroy/T_reuse load
  already produced ~7–9/10 ioctl-level interleaving.

**What the double-free leaves reclaimable (free sites `0x808a127a`, `0x808a1295`):**
- the **`0x840` entry → malloc "4096" bucket** (`free` type `0x13`): reclaim with
  `setsockopt(IPV6_RTHDR / IPV6_2292PKTOPTIONS)` sticky-option buffers, forge a `(ptr,len)` and read
  back via `getsockopt(IPV6_PKTOPTIONS)` → arbitrary kernel read (the F6 bootstrap);
- the **`0x18` sub-object → malloc "32" bucket** (also freed first, at `0x808a127a`): a second,
  smaller reclaimable chunk; of secondary interest.

---

## 4. Firmware stability (13.60 ↔ 14.22) and on-console to-confirm

**Byte-identical (verified instruction-by-instruction):**
- Pool allocator: 32 unrolled slot compares at `+0x14..+0x33`; special-cased slot 0; stride `0x200`;
  arena bound `0x4000`; exhaustion/size/not-ready all return **`0xc`**; **identical source line numbers**
  (`0x2be`=702 exhaustion, `0x2ac`=684 size/ready, `0x2c3` in free, `0x29a` in init) — same build/source.
- Wrapper shape (init-helper-then-tail, `ud2` on init failure).
- Error re-walk: identical bytes, `mov rax,[rax+0x838]` NULL-deref, head/mid unlink, `+0x838` links.
- Free sites: `free(0x18 sub, line 0xcd)` then `free(0x840 entry, line 0xce)`, type `0x13` — identical.

| item | 14.22 | 13.60 |
|---|---|---|
| `dce_alloc_eop` wrapper | `0x80a74680` | `0x80a74820` |
| init helper (copyin/gvmsw open; panic on fail) | `0x80e1c170` | `0x80e00400` |
| allocator tail (32-slot bitmap; returns `0xc`) | `0x80e1c300` | `0x80e00590` |
| free inner (clears slot) | `0x80e1c600` | — (via `dce_free_eop 0x80a748e0`) |
| exhaustion → `mov eax/ebx,0xc` | `0x80e1c5a7` | `0x80e0083d` |
| re-walk NULL-deref | `0x808a1053` | `0x808a4b63` |
| head-case unlink | `0x808a1249` | `0x808a4d59` |
| spin_unlock before frees | `0x808a1254` | `0x808a4d64` |
| free sub-obj (0x18) | `0x808a127a` | `0x808a4d8a` |
| free entry (0x840) | `0x808a1295` | `0x808a4da5` |
| free wrapper | `0x80e1c6f0` | `0x80e00980` |

Divergences are only call targets and rip-relative displacements — expected from link layout; no
behavioral difference. ⇒ high confidence identical on 14.00 (no image to prove).

**Must be confirmed on-console (cannot be settled statically):**
- The pool is **global/32**: fill 32 slots and observe the 33rd `create` (any id) return the alloc
  error (on-console v2 showed the dce error return is **`-1`/EPERM** at the ioctl boundary, not raw
  `0xc` — confirm what userland sees when `dce_alloc_eop` returns `0xc` vs the not-found path).
- That `cpuset`/`rtprio` pinning is unnecessary (already indicated: `cpuset_setaffinity` EPERM, yet
  overlap achievable).
- The winnable wall-clock width of `unlock(0x808a1008)→relock(0x808a1036)` on retail SMP, and that
  the double console-log on exhaustion widens it as predicted.
- That a T_reuse `malloc(0x840)` dce-create reliably re-grabs the freed `E_X` address and relinks it
  before T_stall relocks (the (c) vs (b) hinge) — and whether forcing a holder `destroy` to free a
  slot for T_reuse is needed to keep the reused object live.
- Full `open("/dev/dce")` (not just `stat`) from the WebKit sandbox; the id-gate really restricting to
  `0x10..0x3f`.
