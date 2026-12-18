# The DELAYED hard-lock after a forged select()-resume — the dangling resource

**Authorized Sony HackerOne kernel audit. PS5 14.00, static RE on `14.22/kernel.elf`
(base `0xffffffff80210000`, `.text [0x80210000,0x80ef0000)`; running = static + SLIDE). No console
touched by this agent. This finding ranks the three §8 hypotheses, names the exact dangling
resource, and gives the concrete probe change.**

Probe analyzed (read-only): `galberik-userland/document/en/ps5/src/poc/dce_cap62.js`.

---

## Verdict

**EXPLOIT BUG = H3 / WakeReclaimHazard (ranked #1, high confidence by elimination + positive proof).**
The delayed hard-lock is **not** a resume-integrity defect and **not** a `thr_exit` storm. It is the
**stale userland GPU PTE for `P` that still maps physical page `X` after `X` became a live, *wired*
kernel kstack page** — a dangling reference the probe deliberately never tears down
(`dce_cap62.js:292`). The resume itself is byte-identical to a genuine `select()` wake; the console
dies later, when the kernel/gfx layer reconciles that double-mapping of `X`.

- **H3 ResumeReclaimHazard (double-owned kstack page): #1 — the only dangling resource that survives
  the cleanest resume.**
- **H1 ResumeIntegrity (skipped selfd/sleepq cleanup): REFUTED for the test that crashed** — proven
  below from the epilogue disassembly. Can only resurface for an *in-kernel re-park* body that never
  reaches `kern_select`'s `done:`; the current REJOINEX/MINBODY bodies do reach it.
- **H2 thr_exit storm / wake-all race: REFUTED as the trigger** — the probe already re-parks the 127
  others (no exit), and our GPU-write touches no sleepq/selinfo metadata.

---

## 1. The decisive datapoint: REJOINEX is the cleanest possible resume and *still* hard-locks

`REJOINEX=true` (`dce_cap62.js:41`) is the bare survival test: **ABSOLUTE re-park, NO ucred write.**
Its ROP body (`dce_cap62.js:450-457`) only restores `[S+0x30]=0x80e472c7` and pivots `rsp=S+0x30`,
then rets into the thread's **own natural unwind**. It performs **no elevation, no securityFlags
write**, and its entry (`G_POPRSP`/`C_MAGIC` at `[S+0x30]/[S+0x38]`, `dce_cap62.js:443-446`) leaves
`[S+0x40..0x58]` **pristine**. It therefore isolates "forged wake + nothing else." It crashed.

### 1.1 The natural epilogue restores every callee-saved register from the PRISTINE slots and discards the locals

`sleepq_catch_signals` @`0x80e47180` prologue:

```
0x80e47180 push rbp              ; [S+0x78]
0x80e47184 push r15              ; [S+0x70]
0x80e47186 push r14              ; [S+0x68]
0x80e47188 push r13              ; [S+0x60]
0x80e4718a push r12              ; [S+0x58]
0x80e4718c push rbx              ; [S+0x50]
0x80e4718d sub  rsp, 0x18        ; locals [S+0x38],[S+0x40],[S+0x48]
```

Its epilogue (`0x80e472c7: jmp 0x80e473bd`):

```
0x80e473bd mov  eax, r12d
0x80e473c0 add  rsp, 0x18        ; <-- DISCARDS [S+0x38],[S+0x40],[S+0x48] (never loaded into a reg)
0x80e473c4 pop  rbx              ; <-[S+0x50]  PRISTINE
0x80e473c5 pop  r12              ; <-[S+0x58]  PRISTINE
0x80e473c7 pop  r13              ; <-[S+0x60]  PRISTINE (= TD)
0x80e473c9 pop  r14              ; <-[S+0x68]  PRISTINE
0x80e473cb pop  r15              ; <-[S+0x70]  PRISTINE
0x80e473cd pop  rbp              ; <-[S+0x78]  PRISTINE
0x80e473ce ret                  ; <-[S+0x80] = 0x80e4710c (_sleep/seltdwait teardown)
```

**Consequence:** the garbage REJOINEX leaves in `[S+0x38]=C` is popped by `add rsp,0x18` and
**thrown away** — it never enters a register, so the "garbage-in-the-frame" variant of H1 is dead.
Every callee-saved register (including `r13=TD`, which `kern_select` dereferences at `0x8094c6ae
mov rax,[r13+0x08]`) is restored from the **pristine** save slots `[S+0x50..0x78]`. The resume is
bit-for-bit a real wake.

### 1.2 The forged path runs the full kernel teardown AND the full select cleanup

`[S+0x80]=0x80e4710c` is inside `seltdwait` @`0x80e47100` (right after `call sleepq_catch_signals`):

```
0x80e47100 push rbp / push r14 / push rbx
0x80e47107 call 0x80e47180          ; sleepq_catch_signals (the sleep)
0x80e4710c mov  ebx, eax            ; <-- RESUME lands here; td_flags fixup follows
...        clear td+0xe4 bits 0x08/0x80; read pending sigs td+0x250
0x80e4715e call 0x806d03f0          ; thread_unlock(td): rdi = *(gs:0)+0x18  -> releases td_lock, restores IF
0x80e47170 ret                      ; <-[S+0xa0] = 0x8094c6a2 (kern_select, post-sleep)
```

Then `kern_select` @`0x8094c500` resumes at `0x8094c6a2` and runs its real `done:` path **with
`rbp` intact** (restored above):

```
0x8094c6a2 mov [rbp-0x2c],eax        ; save select error
0x8094c6a5 call 0x80d2f990           ; pending-signal recheck
0x8094c6d2 test r14d,r14d            ; r14 = sellock recursion depth
0x8094c6d7 loop: call 0x806cf8d0     ; release the global select lock 0x83778910 r14 times
0x8094c722 call r12 (=[r15+0x20])    ; per-ABI select teardown / fd-set copyout
0x8094c738 call 0x8076ada0           ; free M_SELECT staging
0x8094c74e ret                       ; -> sys_select -> userland
```

So the forged resume **performs** the thread-lock release (`0x80e4715e`), the IF/critnest balance
(the `_sleep` teardown), the sellock unwind (`0x8094c6d2`), and the per-ABI select teardown
(`0x8094c722`) — then returns to userland, exactly like a genuine wake. **Nothing in the select /
sleepq / selinfo teardown is skipped on this path.**

### 1.3 The woken selfd is unlinked by the *waker*, not by the sleeper

The wake writes 1 byte → `pipeselwakeup` → `selwakeup` → `doselwakeup` [FreeBSD-standard; the PS5
select core at `selscan 0x80e46a70` / `seltdwait 0x80e47100` matches the FreeBSD `sys_generic.c`
shape]. `doselwakeup` walks the pipe selinfo's `si_tdlist`, and **for each entry removes it from
`si_tdlist`, sets `sf_si = NULL`, then wakes that thread.** So the hijacked thread's `selfd` is
already unlinked from the pipe selinfo *before* it runs a single ROP instruction. Our GPU-write
only modifies the saved **switch frame** on the kstack (`[S+0x30..0x80]`); it never touches
`td_slpq`, the sleepqueue hash, `si_tdlist`, or any `selfd` (all in UMA / the `td` struct). There is
therefore **no dangling selinfo pointer and no corrupted sleepq entry** attributable to the hijack.

> **H1 result:** the "forged resume skips `select()`/sleepq/selinfo cleanup" theory is falsified for
> the body that crashed. The cleanest resume runs every cleanup and still locks, so the fault is not
> in resume integrity. (H1 *would* reappear only for a body that re-enters `_sleep` **in kernel**
> without ever returning through `kern_select` `done:` — that would strand the thread's `st_selq`
> selfds. No current mode does this; do not introduce one.)

---

## 2. H2 (thr_exit storm / wake-all race): already neutralized, not the trigger

The probe's FIRE/TERMTEST park makes the 127 non-hijacked threads **re-park via
`select(0,NULL,NULL,NULL,NULL)` (block forever), NOT `thr_exit`** (`dce_cap62.js:351-367`,
explicitly "the others RE-PARK ... instead of thr_exit"). So:

- There is **no `thr_exit` storm**, hence no 127-wide kstack-dispose / all-core TLB-shootdown
  rendezvous (the mechanism the probe author feared at `dce_cap62.js:352-355`).
- Waking **all 128** vs one only means `doselwakeup` walks a 128-entry `si_tdlist` and 128 threads
  re-park — legal `select()` behavior. It transiently contends the recursive global select lock
  `0x83778910` (acquired in `kern_select` via `0x806cfe70`, released via `0x806cf8d0`), but that is a
  bounded mutex round, not a lock-up. None of those 128 structures is corrupted by our GPU-write
  (§1.3).

So H2 is **refuted as the cause**: the storm was removed and the console still hard-locks (REJOINEX).
Waking only the hijacked thread (see §4, Fix B) is a *collateral-reduction* hardening, not the fix.

---

## 3. H3 (ranked #1): the exact dangling resource — a stale GPU PTE on a wired kstack page

By elimination (§1, §2), the only abnormal, un-cleaned-up resource that a successful fire leaves
behind is the **double-mapping of the reclaimed physical page `X`**. This is positively proven, not
inferred:

### 3.1 The kstack is exactly the GPU frame, grabbed into the *kstack* object

`vm_thread_new` @`0x80743450`: `kstack_pages == 1` (`dword 0x81d13f98`), so the whole kstack is **one
16 KB physical page**, pulled by a **direct `vm_page_grab(obj, i, 0x220)`** loop into the kstack vm
object (`finding-floodwrite-primitive.md:80-93`). The GPU-R/W primitive reading and writing that
frame through `P` proves `P`'s stale GPU PTE and the kstack KVA map the **same physical page `X`**.

### 3.2 The reclaim is a COW break that moves `P`'s wire off `X` and frees `X` to pool-0

`finding-gpuw-taint-mechanism.md:98-102`: adding a CPU write to the USER_WIRED, GPU-mapped,
NEEDS_COPY entry runs `vm_map_copy_entry_clone` @`0x80915650`:

```
allocate new object B; copy O -> B;
vm_page_unwire(X)      ; X loses its ONLY wire
vm_page_wire(Bpage)    ; P's entry now backed by B's page (wired)
```

`X`'s wire drops → `ftruncate(0)` frees `X` → pool-0 → `vm_thread_new` reclaims it as the kstack.
**The GPU PTE was not touched by that mprotect, so it still points at the now-freed-and-reclaimed
`X` (stale).** `LATEGPUW` (`dce_cap62.js:105-106,407`) then flips GPU_W via `gbase_gvmsw_set_attr`
(attr-only, no re-wire) → the stale PTE becomes **writable** onto the live kstack.

**Net ownership after the fire:**

| mapping | points at | owner / wire |
|---|---|---|
| kstack KVA (kernel) | `X` | kstack vm object, **wired** (kstack wire) |
| `P` CPU entry (userland) | **B's page** (COW copy) | `P`'s object B, mlock-wired |
| `P` **GPU PTE** (userland, stale) | **`X`** | **nobody — raw dangling phys ref** |

A `vm_page` can belong to only one object; `X` is in the **kstack** object. `P`'s GPU PTE is a raw
physical pointer at `X` that no refcount tracks. **That stale GPU PTE → `X` is the dangling
resource.**

### 3.3 Why the lock is *delayed*, and why loop-firing is worse

Nothing frees `X` while the hijacked thread re-parks on it, so the fire "succeeds" and the WebProcess
beacons. The dangling GPU PTE → `X` bites **later**, when the kernel/gfx layer reconciles the
mapping:

- **Most likely sink:** `vm_page_free_toq` @`0x80db3860` **panics on a wired page** ("freeing wired
  page %p", `finding-gpuw-taint-mechanism.md:89`). `X` is now wired (kstack). Any teardown path that
  reaches `X` through the stale `P` mapping and tries to free/validate it hits this panic → instant
  hard-lock, seconds after the fire.
- **Trigger timing (statically unresolved — the one open variable):** either (a) **WebProcess
  teardown** tears `P`'s stale GPU mapping (`munmap`/exit → `vm_map_unwire_range` @`0x804d13d0` →
  `gbase_gvmsw_unmap` @`0x80c00ec0`), or (b) a **periodic gfx VM validation / GC** walks `P`'s GPU
  page tables and finds `X` owned by the kstack object (mismatch). Both route through the same stale
  PTE → `X`.
- **Loop-firing compounds it** (`§8`: "loop-firing makes it worse"): every fire manufactures another
  double-owned wired page, so repeated fires stack multiple latent wired-page faults.
- The "zeroed `[S..S+0x28]`, ~40 ucred ptrs elsewhere" clue is consistent (the re-parked thread's
  new `select(0,NULL)` frame is shallower, leaving the old deep-frame offsets stale) and does not
  contradict H3; it is not strong enough to pin the trigger timing by itself.

---

## 4. Concrete fix — remove the dangling GPU PTE deterministically, in the controlled post-fire window

The resume is already clean (§1); the only thing to fix is the dangling GPU PTE → `X`. Ranked:

### Fix A (primary, highest value): `munmap(P)` (+ `VICTIM2`) AFTER the fire settles

Add, in `poc_run2` **after** the pipe-wake + GPU-settle dwell (after the fire's last ioctl/beacon),
a userland `munmap(P, SZ)` (and `munmap(VICTIM2, SZ)` when `DUALMAP`). This routes
`vm_map_delete` → `vm_map_unwire_range` @`0x804d13d0` → `gbase_gvmsw_unmap` @`0x80c00ec0`
(`gbase_unmap_2_vm_checked`: **clears the GPU PTEs + `gbase_invalidate_tlb_internal`**), tearing the
stale PTE → `X` and flushing the GPU TLB, in the probe's quiescent window.

**Why this does NOT free the live kstack (proven, not hoped):** after the COW break (§3.2) `P`'s CPU
entry is backed by object **B**, not `X`. `vm_map_unwire_range` unwires **B's** page, never `X`. And
`gbase_gvmsw_unmap` frees **only GPU page-table pages to the PTB pool, never a data page to vm_phys**
(`finding-gpudma-hv-reach-VERDICT.md:38`, `finding-gpu-stale-pte.md:87`). So `X` keeps its single
(kstack) wire and stays alive; only the dangling raw PTE is removed → `X` is single-owned again.

**Caveat / why `dce_cap62.js:292` says "don't munmap P":** that rule is for **during** the primitive
(tearing the PTE would lose the GPU-write capability). **Post-fire that capability is spent**, so the
teardown is exactly the cleanup wanted. This inverts a standing rule, so **test on a disposable boot
first**; if `X` were somehow still `P`-wired the unwire would try to free a wired page and panic at
`0x80db3860` — the §3.2 disassembly says it is not, but confirm empirically.

### Fix B (secondary hardening): wake only the hijacked thread, not all 128

Park the 127 non-hijacked threads on a **separate** pipe (or do not record them on the fire pipe),
and write only the fire pipe. This shrinks the `doselwakeup` walk and the 128 simultaneous re-parks.
It does **not** address the `X` double-mapping (so it will not fix REJOINEX alone), but it removes
collateral and the transient 128-way `0x83778910` sellock contention. Lower priority than Fix A.

### Fix C (belt-and-suspenders): dispose the hijacked thread to a single owner

The global cap-62 / root / securityFlags writes in the ROOT body survive the thread's death, so after
the body, let **only the hijacked thread** reach `thr_exit`. `vm_thread_dispose` returns `X` to the
kstack cache; because `X` is wired it is not double-freed, and combined with Fix A (`munmap(P)` first
clears the stale PTE) `X` ends with exactly one owner and one free. Only adopt this with Fix A — on
its own it leaves the stale PTE aliasing whatever reclaims `X` next (a worse, non-deterministic
corruption).

**Do: Fix A, standalone, first.** It is the minimal change that removes the named dangling resource.

---

## Caveats

- **Slide:** every address above is static (`running = static + SLIDE`). Re-leak the per-boot slide
  before any fire (`slide = S − 0x80e32b24`, cross-checked by the context recipe).
- **The one static gap:** whether the delayed fault is raised by WebProcess-exit gfx unmap vs a
  periodic gfx VM validation of `P`'s page tables is not resolvable from `kernel.elf` alone. Fix A
  removes the stale PTE and therefore covers **both** triggers, so the fix does not depend on
  resolving which fires.
- **`doselwakeup` unlink-before-wake** (§1.3) is cited as FreeBSD-standard (the PS5 `selscan`/
  `seltdwait` match the FreeBSD `sys_generic.c` skeleton); the H3 conclusion does not depend on it —
  it only reinforces the H1 refutation.

## Next step (single most decisive)

On a **disposable boot**, enable Fix A alone: after the fire's final ioctl/settle in `poc_run2`,
`munmap(P, SZ)` (+`VICTIM2`), keep `REJOINEX=true` (no elevation), fire **once**, and watch for
survival past the usual few-second lock window.
- **Survives ⇒ H3 confirmed and fixed**; re-enable the cap-62/root/SF body on top of Fix A.
- **Still locks ⇒** the trigger is purely kstack-side (`X` reused under the stale PTE); add Fix C
  (dispose only the hijacked thread) on top of Fix A. Capture the panic string via the serial/again
  GPU-read of `X` to confirm the `0x80db3860` "freeing wired page" sink.
