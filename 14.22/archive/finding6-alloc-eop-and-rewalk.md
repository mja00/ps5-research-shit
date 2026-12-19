# Finding 6 weaponization — `dce_alloc_eop` pool + create error re-walk, instruction-level

2026-12-02 · Static RE only, read-only. Unslid link addresses (base `0xffffffff80210000`).
Confirmed with capstone 5.0.7 against `14.22/kernel.elf` and `13.60/kernel.elf` by ELF program-header
mapping. Ghidra project NOT opened. Firmware-stable facts only (13.60 ⇄ 14.22; no 14.00 text exists).

## CONCLUSION (first)

1. **Pool cap is exactly 32, and it is structural, not a tunable.** The EOP backing region is a single
   `0x4000`-byte buffer carved into **32 slots of `0x200` bytes** (`32 * 0x200 = 0x4000`). The real
   allocator `0x80e1c300` (14.22) / `0x80e00590` (13.60) is a **fully-unrolled 32-way scan** of a 32-byte
   occupancy array at `ctx+0x98+0x14 .. +0x33` (one byte/slot, `1`=used). No free slot ⇒ it logs twice and
   returns **`eax = 0xc` (ENOMEM/12)**. `0xc` is also returned for `size > 0x200` and for an uninitialised
   pool. The task's "32-slot pool, error ~0xc" is **exactly confirmed, byte-identical in both kernels.**
2. **Exhaustion is PER-OPEN-FD, not per-process and not global.** The softc is per-open `devfs` cdevpriv
   (dispatcher fetches it via `devfs_get_cdevpriv`, `0x806a4c60`). The pool lives at `ctx+0x98` where
   `ctx = *(softc+0x18)`, and the backing bases are filled by a copyin of the *calling* process's app-comm
   GPU VA `0xc80004000`. So each `open("/dev/dce")` gets its own 32-slot pool; two fds in one process =
   two independent pools. **All exhaustion + race traffic for one creator must go through one fd.**
3. **The NULL-deref (b) is a walk-off-the-end of the per-fd list**; the double-free (c) requires a
   `malloc(0x840)` dce *create* (not a plain spray) to reclaim the freed entry at its **exact** address and
   relink it into the list before the stalled creator re-acquires the lock. Both require a `0xc` alloc
   failure first (pool full). Free sites and the match condition are byte-identical in both kernels.
4. **Window-widening lever for the error path:** on a *full* pool the failing `dce_alloc_eop` is otherwise
   fast, but it makes **two kernel log/printf calls** (`0x80d2c550` / 13.60 `0x80d144d0`) on every failure,
   between the creator's publish+unlock and its error re-walk. Those serialize on the console and are the
   natural stall that opens the interleave window (also very noisy in dmesg).

---

## Address map (this analysis; extends the race-dynamics doc)

| item | 14.22 | 13.60 |
|---|---|---|
| create/destroy/query handler | `0x808a0ee0` | `0x808a49f0` |
| d_ioctl dispatcher (gets cdevpriv) | `0x808a1cf0` | — |
| `devfs_get_cdevpriv` | `0x806a4c60` | (same role) |
| `dce_alloc_eop` (wrapper) | `0x80a74680` | `0x80a74820` |
| alloc init helper (1st-create/open) | `0x80e1c170` | `0x80e00400` |
| **real slot allocator (cap+error here)** | `0x80e1c300` | `0x80e00590` |
| `dce_free_eop` (wrapper) | `0x80a74740` | `0x80a748e0` |
| real slot free | `0x80e1c600` | (same shape) |
| malloc wrapper | `0x80e1c6e0` | `0x80e00970` |
| free wrapper | `0x80e1c6f0` | `0x80e00980` |
| bzero | `0x80460c20` | `0x80468ff0` |
| kernel log/printf | `0x80d2c550` | `0x80d144d0` |

---

## 1. `dce_alloc_eop` — the pool, the cap, the error code, the scope

`dce_alloc_eop(0x80a74680)` is a thin wrapper. Args from the create handler
(`0x808a1015..0x808a1026`): `rdi = ctx = *(softc+0x18)`, `rsi = entry+0x18` (OUT GPU VA),
`rdx = entry+0x20` (OUT DMAP), `rcx = 0x170` (size). It computes `r12 = ctx+0x98` (the pool), calls the
init helper, and **tail-jumps** to the real allocator:

```
80a7469b add r12, 0x98              ; r12 = pool = ctx+0x98
80a746a5 call 0x80e1c170            ; first-create-per-open init; NONZERO => ud2 panic (not an error ret)
80a746ac jne 0x80a746c7             ; -> panic block
80a746c2 jmp  0x80e1c300            ; tail call: the real slot allocator  (rcx=0x170 still the size)
```

Note the init-helper failure path is a hard **panic (ud2 at `0x80a74737`)**, so the only error *return*
from `dce_alloc_eop` is whatever `0x80e1c300` returns.

### Real allocator `0x80e1c300` (14.22) — decoded

```
80e1c30e cmp rcx, 0x200 ; ja  0x80e1c562   ; size > 0x200  -> error
80e1c31b cmp byte[rdi+0x12],1 ; jne 0x562   ; pool not initialised -> error
80e1c325 cmp byte[rdi+0x14],0 ; je  0x5ae   ; slot 0 free (==0)      -> alloc with index 0
80e1c336 cmp byte[rdi+0x15],1 ; (r12d=1) jne 0x5b1  ; slot 1 free (!=1) -> alloc index 1
  ... fully unrolled, slot index 2..31 at [rdi+0x16] .. [rdi+0x33], index in r12d ...
80e1c516 cmp byte[rdi+0x33],1 ; (r12d=0x1f) jne 0x5b1 ; slot 31
80e1c526 ... (all 32 used) -> log(line 0x2be) + log -> mov eax,0xc -> return   ; POOL FULL
80e1c562 ... (size/init error) -> log(line 0x2ac) + log -> mov eax,0xc -> return
; ---- found path (0x5b1): index in r12d ----
80e1c5b1 mov rbx,[rdi]              ; pool+0x00 = DMAP base
80e1c5bf shl r13d,9 ; add rbx,r13   ; rbx = DMAPbase + index*0x200
80e1c5c6 add r13,[rdi+8]            ; r13  = GPUVAbase(pool+0x08) + index*0x200
80e1c5cd call bzero(rbx, 0x200)
80e1c5d6 mov [r15], r13             ; *(entry+0x18) = GPU VA  of this slot
80e1c5d9 mov [rax], rbx             ; *(entry+0x20) = DMAP ptr of this slot
80e1c5de mov byte[r14+r12+0x14], 1  ; mark slot used
80e1c5dc xor eax,eax                ; return 0
```

**Cap = 32, exactly, and structural.** The init helper `0x80e1c170` sets `pool+0x00`=DMAP base,
`pool+0x08`=GPU VA base (`0xc80004000`), `word[pool+0x10]=0x4000` (region length), `byte[pool+0x12]=1`
(initialised). `0x4000 / 0x200 = 32`. The free path `0x80e1c600` confirms it: it loops `rcx = 0 → 0x4000`
step `0x200` (32 iterations), matching the slot by GPU VA and clearing its occupancy byte — so a
**destroy returns the slot to the pool** (this is why keeping live-count < 32 keeps alloc succeeding).

**Error code on exhaustion = `0xc` (ENOMEM), returned in `eax`.** Reached only after all 32 occupancy
bytes read `1`. Same value for `size>0x200` and uninitialised pool.

**Scope = per-open fd.** Dispatcher `0x808a1cf0` calls `devfs_get_cdevpriv` (`0x806a4c60`: curthread →
`[td+0x2b8]` → `[+0x38]` → `[+8]`) and passes that softc as `rdi` to the handler. The pool is
`*(softc+0x18)+0x98`, and the init helper fills its bases from a **copyin of the calling process's**
`0xc80004000`. Therefore the 32-slot pool is bound to the individual open (cdevpriv), not shared globally.
*(Residual: the open/`devfs_set_cdevpriv` handler was not disassembled; whether `*(softc+0x18)` could alias
a per-process rather than strictly per-fd object is the one thing to confirm on-console — open two fds in
one process and check whether 32 creates on fd#1 make the 33rd create on fd#2 fail.)*

### 13.60 identity
`0x80e00590` is the same function: unrolled 32-way scan `[rdi+0x14]..[rdi+0x33]`, same `0x200` size gate,
same `byte[rdi+0x12]==1` init gate, exhaustion at the same relative point returning **`0xc`** (`mov ebx,0xc`
@ `0x80e0083d`), identical **log line numbers `0x2ac`/`0x2be`**, same found-path (`shl 9`, two bases,
bzero `0x200`, mark `[base+index+0x14]=1`). Only register allocation (`r15d` vs `r12d` for the index) and
rip-relative/call displacements differ.

---

## 2. Create error re-walk — exact (b) and (c) conditions

Error path entry (14.22 `0x808a1033` / 13.60 `0x808a4b43`), `r14=softc`, `r15=our entry E`, list head `[r14+0x68]`:

```
1033/4b43 mov r12d, eax             ; save error (0xc)
1036/4b46 call spin_lock
103b/4b4b mov rax,[r14+0x68]        ; rax = head
103f/4b4f cmp rax, r15 ; je 1249/4d59   ; HEAD == E -> (c) head-case free
1050/4b60 mov rcx, rax              ; prev = cur         <-- loop top
1053/4b63 mov rax,[rax+0x838]       ; cur = cur->next    <<< NULL-DEREF (b) when rax==0
105a/4b6a cmp rax, r15 ; jne 1050/4b60   ; keep walking until cur == E
105f/4b6f mov rax,[r15+0x838] ; mov [rcx+0x838],rax  ; mid-list unlink of E
106d/4b7d jmp 1254/4d64            ; -> free path
```

**(b) NULL-deref — exact condition.** The loop terminates *only* when it finds a node whose `->next == E`.
If `E` is absent from the list (a concurrent destroy already unlinked+freed it) and no chunk sits at
`E`'s address, the walk runs to the tail; `[tail+0x838] == 0` sets `rax=0`; `cmp 0,r15` ≠ ⇒ `jne` loops to
`0x1050`, then **`0x1053 / 0x4b63: mov rax,[0+0x838]`** reads VA `0x838` ⇒ page fault ⇒ **panic**. (An
*empty* list at re-walk — `head==0` — hits the same deref immediately, since `0x103f` won't match `r15`.)
`0x808a1053` (14.22) / `0x808a4b63` (13.60), `mov rax,[rax+0x838]` with `rax=NULL`, is the panic site.

**(c) double-free — exact condition.** A node must be present in the list at `E`'s *exact* address (the
match is pointer equality `cmp rax, r15`, `r15 = &E` unchanged). That node C is a **fresh `malloc(0x840)`
from a concurrent dce *create*** that got `E`'s chunk back and relinked it. Two match sites:
- head-case `0x808a1249 / 0x808a4d59`: `[r14+0x68] = [r15+0x838]` (unlink head C), then free path.
- mid-list `0x808a105f / 0x808a4b6f`: `rax=[r15+0x838]; [rcx+0x838]=rax` (splice C out), then free path.

Free path (create error cleanup), 14.22 / 13.60:
```
1254/4d64 call spin_unlock
1259/4d69 mov rdi,[r15+0x830]      ; C's 0x18 sub-object
127a/4d8a call free(0x18)          ; free wrapper 0x80e1c6f0 / 0x80e00980   (line tag 0xcd)
127f/4d8f mov edx,0x840 ; rdi=r15
1295/4d9f call free(0x840)         ; frees C's 0x840 entry                   (line tag 0xce)
129a/4da9 mov eax, r12d            ; return the saved 0xc
```

So the create error path frees **only the entry (0x840) and its sub-obj (0x18)** — it does **NOT** call
`dce_free_eop` (no slot was allocated — alloc failed) and does **NOT** run knote-cleanup. It frees C, an
object a *different* create thread R considers live (R's `create` returned, R holds id R′). Result:
`addr_E` is now on the 4096 freelist while still referenced ⇒ the double-free / dangling primitive.
(For comparison, the **destroy** free path `0x808a12eb` does the full teardown: `dce_free_eop`
`0x808a1300` (frees the pool slot) → free sub `0x808a1326` (tag 0x3e) → free entry `0x808a1341` (tag 0x3f)
→ knote-cleanup `0x808a134f`.)

---

## 3. Steering recipe (conclusion-first)

Everything on **one** `open("/dev/dce", O_RDWR)` fd (pool is per-fd). IDs are 6-bit with gate
`test F,0x3000` ⇒ usable **id ∈ [0x10,0x3f]** (48 ids), but only **32 can be live at once** (pool cap).

**A. Sit the pool at its cap (make the next create's alloc fail deterministically).**
Pre-create **32 live EOPs** that you never destroy, using 32 distinct ids from `0x10..0x2f`. Each
successful `create` consumes one of the 32 slots; after the 32nd, every further `create` of a *new* id
returns `0xc` from `dce_alloc_eop`. Reserve ids `0x30..0x3f` for the race (target T and reuse R), kept
*out* of the filler set so their creates are the ones that fail into the error re-walk.

**B. Run the race on the spare ids (same fd), all creates now fail alloc → re-walk.**
- Creator thread(s) T: tight `create(id∈0x30..0x3f)`. Each publishes E to the head under the lock,
  unlocks, then fast-fails alloc (`0xc`) and enters the re-walk.
- Destroyer thread(s): tight `destroy(same ids)`. Finds a published E, unlinks+frees it under the lock;
  `free(entry)` pushes `addr_E` onto the 4096 LIFO freelist.
- The *reuse* create is simply another creator thread cycling a **different** spare id: its
  `malloc(0x840)` (done *before* it takes the lock, at `0x808a0f55`) pops `addr_E` (LIFO) and relinks a
  live chunk C at `addr_E` as the new head.

**C. The ordering that yields (c):** `T.publish(E@addr_E)` → `T.unlock` → `destroy.unlink+free(addr_E)` →
`R.malloc()=addr_E` + `R.publish(C@addr_E as head)` → `T` re-acquires the re-walk lock → head `== addr_E`
(`== r15`) ⇒ head-case free of C. The LIFO freelist is the key: the create that relinks must be the very
next `malloc(0x840)` after the destroy's `free` so it lands at exactly `addr_E`.

**D. Bias toward (c), away from (b):**
- **Keep the list densely relinked at the head.** (b) is a walk that reaches `NULL->next`; (c) is a match.
  Run **more creator threads than destroyer threads** so a just-freed `addr_E` is re-malloc'd+relinked at
  the head before any stalled creator's re-walk reaches the tail — then the re-walk matches at the
  head-case (`0x1249/0x4d59`), never touching the tail.
- **Exploit the failing-alloc log stall as the window.** On a full pool, `dce_alloc_eop` calls the kernel
  logger **twice per failure** (`0x80d2c550` / `0x80d144d0`, format strings at lines `0x2be`+trailer).
  This is the natural stall between `T`'s publish/unlock and its re-walk — it is where the destroy+reuse
  must interleave. No fresh-open trick here (a fresh open = a fresh empty pool), so widen via this log
  stall and light memory pressure rather than the first-create copyout path.
- **Pin creators and destroyers to different CPUs** if `cpuset`/`rtprio_thread` is reachable (console note:
  `cpuset_setaffinity` was EPERM from the sandbox on 14.00 — unneeded for ioctl-level overlap, but it
  would sharpen the sub-ioctl window). The single global dce spin mutex (`0x808a13b0/13d0`) only serializes
  the brief list ops; the publish→re-walk span is otherwise concurrent.

**E. What the double-free leaves reclaimable.** `addr_E` is a **0x840 chunk → general "4096" malloc
bucket**, freed while creator R still treats it as its live EOP. Reclaim with a `setsockopt` IPv6
sticky-option buffer (`IPV6_RTHDR` / `IPV6_2292PKTOPTIONS` → 4096 bucket), forge a `(ptr,len)` at the
fields R/`getsockopt(IPV6_PKTOPTIONS)` read back ⇒ `copyout` kernel read. Secondary: the `0x18` sub-object
→ "32" bucket (freed at `0x808a127a/0x4d8a`), a smaller reclaim target. Note (c) frees **no pool slot**, so
the 32 fillers keep the pool full throughout — the error path stays armed.

---

## 4. Firmware stability (13.60 ⇄ 14.22) and on-console to-confirm

**Byte-identical in structure (verified instruction-by-instruction):**
- Pool cap **32**, region `0x4000`, slot `0x200`, occupancy array `ctx+0x98+0x14..+0x33`, init gate
  `byte[+0x12]==1`, bases `+0x00`/`+0x08`, `word[+0x10]=0x4000` — same in `0x80e1c300`/`0x80e1c170` and
  `0x80e00590`/`0x80e00400`.
- Exhaustion/size/init error ⇒ **`0xc`**, same log **line numbers `0x2ac`/`0x2be`**.
- Slot-free loop (32 × `0x200`, match GPU VA, clear byte) identical.
- Re-walk: head-case + loop + `mov rax,[rax+0x838]` NULL-deref + mid-list unlink identical
  (`0x808a1033`/`0x1053`/`0x105f` ↔ `0x808a4b43`/`0x4b63`/`0x4b6f`).
- Create-error free sites identical (`0x808a127a`/`0x1295` ↔ `0x808a4d8a`/`0x4d9f`, line tags `0xcd`/`0xce`);
  destroy free sites identical (`0x808a1300`/`0x1326`/`0x1341`, tags `0x3e`/`0x3f`).
- `dce_alloc_eop` wrapper shape (add `0x98`, init call, panic-on-nonzero, tail-jmp to allocator) identical.

**Divergences:** only call targets and rip-relative displacements (different link layout) and the index
register (`r12d` 14.22 vs `r15d` 13.60). No behavioral divergence ⇒ high confidence 14.00 is the same,
but there is **no 14.00 image** to prove it.

**Must be confirmed on-console (cannot settle statically):**
- Pool scope: open two fds in one process; 32 non-destroyed creates on fd#1, then a create on fd#2 —
  does fd#2 still succeed? (Expected yes: per-fd pool.) And confirm the 33rd create on a full fd returns
  the `0xc`/`-1` the sandbox surfaces (prior console runs showed dce returning `-1/EPERM` for busy/not-found,
  so the pool-full errno as seen from userland may likewise be remapped — classify by *failure*, not exact code).
- That the failing-alloc double-`printf` stall actually widens the window enough to interleave
  destroy+reuse on retail SMP (and tolerate the dmesg spam), and that a creator-heavy thread mix keeps the
  head relinked so re-walks hit the head-case rather than panicking at `NULL->next`.
- That `malloc(0x840)` reuse reliably returns the exact freed `addr_E` (LIFO) under live contention, i.e.
  that no other 4096-bucket consumer steals it between the destroy's free and the reuse create's malloc.
- 14.00 RVAs for all of the above, by self-dump once the read primitive exists (console is 14.00; the two
  static images are 13.60 and 14.22 only).
