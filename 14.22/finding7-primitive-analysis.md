# Finding 7 — dce-event knote-attach vs /dev/dce last-close: adversarial re-verify + primitive characterization

2026-12-03 · Authorized Sony HackerOne audit, static read-only. Verified with capstone 5.x / pyelftools
directly against `14.22/kernel.elf` (primary) and `13.60/kernel.elf` (cross-check). Unslid link base
`0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. No Ghidra, no code edited outside this file.

---

## Verdicts (lead)

**(a) Race: REAL.** The pid lookup on the attach path (`0x808a1400`) returns a **raw** pointer to the
0x98-byte dce softc O after dropping its lock, with **no refcount bump and no skip of refcnt==0**. The
last-close dtor (`0x808a1ec0`) drops the object's knotes *before* it re-takes the global lock to unlink
and `free(O, 0x98)`. Nothing — not the global spin mutex `0x83b44428`, not the refcnt, not Giant —
covers the interval between "lookup returns O" and "knlist_add writes into O". Both sub-windows
(re-attach of a to-be-freed object, and write-into-freed-O) are open.

**(b) Reclaim: PLAUSIBLE, not proven — this is the go/no-go, and it is strictly *more favorable* than
F6, not less.** O is a plain `malloc(0x98, type 0x82434c60)` → the **shared 256-byte kmem zone** (not a
dedicated UMA zone). Reclaiming it needs a 129–256 B controlled-content allocation in that same shared
zone. The ABI fact that made F6 work (ioctl `M_IOCTLOPS` copyin picks its backing zone by *size*, not by
malloc type) applies here with a far larger candidate population (129–256 B ioctl args are ubiquitous vs
F6's scarce 2047–4094 B objects). What is **not** yet proven — same unknown class that killed F6 — is a
*specific* sandbox-reachable allocation that keeps forged content resident across the triggering
`kevent()`. F7 does not obviously die on reachability the way F6 did, but it is not cleared either.

**(c) Strongest substantiated primitive:** a **CFI-constrained indirect call `target(arg)`** where both
the called pointer (O+0x38 = `kl_lock`) and its sole argument (O+0x58 = `kl_lockarg`) are
attacker-controlled, restricted to the ~2250-entry `void(void*)` forward-edge CFI class; **plus** an
attacker-triggerable **interior `free(O+0x30)`** gated by the attacker-controlled autodestroy flag at
O+0x60 (a second-order UAF). A clean arbitrary-write/exec escalation is **not** demonstrated here and
would require enumerating the 2250-target CFI table for a gadget that dereferences its controlled arg.

13.60 ↔ 14.22: **structurally identical** (twin addresses below). The layout facts (knlist at O+0x30,
0x98 size, 256-zone, CFI class 0x8ca) are firmware-stable and do not depend on 14.00 text RVAs.

---

## 1. The race is real (adversarial trace)

### Attach — `0x80e76370` (dce-event `f_attach`, filter EVFILT -13)
```
80e7637a  mov    r15, gs:[0]                ; curthread
80e76383  mov    rax, [r15 + 8]             ; td->td_proc
80e7638a  movsxd rbx, dword [rax + 0xbc]    ; p_pid  (rbx = target pid)
80e76391  or     word [rdi + 0x3a], 0x20    ; kn->kn_status |= …
80e76396  mov    [rdi + 0x70], rbx          ; kn+0x70 = pid (stored, later IGNORED by detach)
80e7639e  call   0x80e76530                 ; capability/precondition check -> al
80e763a5  je     …error (EINVAL)
80e763a7  mov    edi, ebx
80e763a9  call   0x808a1400                 ; lookup O by pid  -> rax = RAW O (or 0)
80e763ae  test   rax, rax ; je …EINVAL
80e763b7  add    rax, 0x30                  ; &O->knlist  (O+0x30)
80e763bb  mov    rsi, r14                   ; kn
80e763be  xor    edx, edx                   ; locked = 0
80e763c0  mov    rdi, rax
80e763c3  call   0x8051c6d0                 ; knlist_add(&O->knlist, kn, 0)
```
No reference is taken, the dce busy flag / `0x83b44408` mutex are never touched, and the knote is linked
to `O+0x30` with `locked=0`.

### Lookup — `0x808a1400` (the crux: raw pointer, lock dropped before return)
```
808a140a  lea    rdi, [rip+0x32a3017]       ; &mtx 0xffffffff83b44428  (global dce spin mutex)
808a1419  call   0x806d0060                 ; LOCK acquire
808a141e  mov    rax, [rip+0x32a3063]       ; head = *0xffffffff83b44488  (global dce softc list)
808a1425  test   rax,rax ; je …miss
808a1430  cmp    dword [rax + 0x80], r14d   ; O->pid == target?   <-- ONLY test; refcnt NEVER checked
808a1437  je     found
808a1439  mov    rax, [rax + 0x70]          ; O = O->next (link at O+0x70)
808a143d  test   rax,rax ; jne loop
808a1444  mov    rbx, rax                   ; found: rbx = O  (RAW)
808a1447  lea    rdi, [rip+0x32a2fda]       ; &mtx 0x83b44428
808a1454  call   0x806d03f0                 ; LOCK release  <-- BEFORE returning
808a1459  mov    rax, rbx                   ; return RAW O
```
Adversarial confirmation: the lock protects only the list *walk*. It is released at `0x808a1454`, and
the raw pointer is returned at `0x808a1459`. There is **no refcount increment** and **no `refcnt==0`
skip** — a softc whose refcnt has already hit 0 (dtor in flight) is still returned as long as it is still
linked. `0x806d0060/0x806d03f0` are the standard lock acquire/release (they read `gs:[0]`, check
`td+0x114`, LOR-track); the acquired lock is `0x83b44428`.

### Dtor — `0x808a1ec0` (cdevpriv destructor), exact ordering
```
808a1eda  call 0x806d0060                   ; acquire 0x83b44428
…          (witness/relock loop on a debug flag)
808a1f39  call 0x806d03f0                   ; release 0x83b44428   <-- dropped here
808a1f3e  dec  dword [rbx + 0x28]           ; O->refcnt--   (OUTSIDE the lock)
808a1f41  jne  …return                      ; refcnt != 0 -> keep object
            ; refcnt == 0 path:
808a1f4d  lea  rdi, [rbx + 0x68]
808a1f51  call 0x808a0c00                   ; tear down per-open EOP list (head O+0x68)   [Finding 6 object]
808a1f56  mov  rdi, [rbx + 0x18] ; call 0x80a74a80 ; mov [rbx+0x18],0
808a1f69  mov  rdi, [rbx + 8]               ; O->proc  (raw, unheld)
808a1f6d  call 0x80e755c0                   ; *** DROP this proc's EVFILT -13 knotes ***
808a1f7f  call 0x806cf8d0                   ; (wakeup/condvar)
808a1f91  call 0x806d0060                   ; *** RE-acquire 0x83b44428 ***  (not held across the drop)
808a1f96  mov  rax, [rip+0x32a24eb]         ; head = *0x83b44488
808a1fa0… (walk O->next at +0x70, splice O out of the global list)
808a1fde  call 0x806d03f0                   ; release
808a1ff0  call 0x806cfe70
808a1ffc  mov  edx, 0x98
808a2001  mov  rdi, rbx                      ; O
808a2004  mov  ecx, 0x22 ; mov r8d,0x15d
808a200f  call 0x80e1c6f0                    ; free(O, type 0x82434c60, size 0x98)
```
`0x80e755c0` → `0x8051d120(proc, -13, pid, 0)` walks the proc's kqueues once and detaches matching
knotes. It **never** calls `knlist_clear`/`knlist_destroy` on `O+0x30`, so that knlist's function
pointers and lockarg remain live in O right up to the `free`.

### The missing synchronization / why no lock closes it
The global mutex `0x83b44428` is the *only* lock in play, and it is held in three **disjoint** critical
sections (lookup-walk; dtor prologue; dtor unlink), never *across* either of:

- **Window (a) — re-attach of a doomed object.** Dtor has already run `0x80e755c0` (knotes dropped,
  refcnt already 0) but has not yet reached the unlink at `0x808a1f91`; O is still on the list. Thread
  T2's attach walks the list (gets the lock briefly), finds O by pid, drops the lock, and
  `knlist_add`s a fresh knote into `O+0x30`. The dtor then frees O with that knote linked → live knote,
  `kn_knlist` → freed O+0x30.
- **Window (b) — write into freed O.** Lookup returns O (still linked), releases the lock; before
  `knlist_add` executes, the dtor (needing only the lock, which is now free) completes unlink+`free(O)`.
  `knlist_add` then writes the SLIST linkage (`[kn+8]=*O30; *O30=kn; [kn+0x10]=O+0x30`) into freed
  memory.

Neither the spin mutex, Giant, nor the refcnt is a barrier: attach takes no reference, and the lookup's
`cmp [rax+0x80],pid` gate ignores refcnt entirely. The race is **real**.

---

## 2. Object zone + knlist layout

### Allocation (open path `0x808a1a40`)
```
808a1b03  mov  edi, 0x98
808a1af5  lea  rsi, [rip+0x1b93164]   ; type 0xffffffff82434c60
808a1b19  call 0x80e1c6e0             ; malloc(0x98, 0x82434c60, …)
808a1b2d  mov  esi, 0x98 ; call 0x80460c20   ; zero O[0..0x98]
```
0x98 = 152 B. `malloc(size, type, flags)` routes to the **shared general-purpose kmem zones** by size;
the type `0x82434c60` is only a stats tag (confirmed: the dtor frees via the sized
`free(ptr, type, 0x98, …)` variant `0x80e1c6f0 → 0x80e34e80`, the generic allocator, **not** a
`uma_zfree` of a dedicated zone). 152 B rounds up to the **256-byte** kmem bucket (buckets …128, 256,
512…; 129–256 B all land in 256). O is therefore **not** zone-isolated — it shares its zone with every
other 129–256 B `malloc`.

### `struct knlist` at O+0x30 (pinned from `knlist_init_mtx` `0x8051c9d0`)
```
8051c9f0  mov [rdi+0x28], rax   ; kl_lockarg   (rsi, or default &mtx 0x830a9238 if NULL)
8051c9f4  mov [rdi+8],    rdx   ; kl_lock           = knlist_mtx_lock
8051c9f8  mov [rdi+0x10], rcx   ; kl_unlock         = knlist_mtx_unlock
8051ca0a  mov [rdi+0x18], rdx   ; kl_assert_locked  = knlist_mtx_assert_locked
8051ca0e  mov [rdi+0x20], rcx   ; kl_assert_unlocked= knlist_mtx_assert_unlocked
8051ca12  mov dword [rdi+0x30], 0 ; kl_autodestroy flag
8051ca19  mov qword [rdi], 0      ; SLIST_HEAD kl_list
```
Field offsets, **relative to O** (knlist base = O+0x30):

| field | knlist off | abs off in O |
|---|---|---|
| `kl_list` (SLIST head) | +0x00 | **O+0x30** |
| `kl_lock` | +0x08 | **O+0x38** |
| `kl_unlock` | +0x10 | **O+0x40** |
| `kl_assert_locked` | +0x18 | O+0x48 |
| `kl_assert_unlocked` | +0x20 | O+0x50 |
| `kl_lockarg` | +0x28 | **O+0x58** |
| `kl_autodestroy` (dword) | +0x30 | **O+0x60** |

Legit init is reached via `0x80e755a0 → knlist_init_mtx(&O->knlist, mtx=0x82432830)`, so a real,
live O normally holds `kl_lock/kl_unlock = knlist_mtx_lock/unlock` and `kl_lockarg = &mtx 0x82432830`.
(Remaining O fields, consistent with Finding 6: proc at O+8, per-open ctx at O+0x18, refcnt at O+0x28,
list-next at O+0x70, pid at O+0x80, EOP list head at O+0x68.)

---

## 3. Reclaim feasibility — the go/no-go vs Finding 6

**The requirement.** After winning the race we hold a dangling `kn->kn_knlist` (= freed O+0x30). To use
it we must refill the freed 256-zone chunk so that **O+0x38 (kl_lock)**, **O+0x40 (kl_unlock)** and
**O+0x58 (kl_lockarg)** are attacker-chosen, and keep that content resident across the *next*
`kqueue_register` (a separate, attacker-timed `kevent` syscall).

**Why 256-zone reclaim is reachable in principle.** `sys_ioctl` does
`malloc(IOCPARM_LEN, M_IOCTLOPS, M_WAITOK)` + `copyin(user_arg)` **before** `fo_ioctl`, and
`free(..., M_IOCTLOPS)` **after** it (proven firmware-stable in `finding6-persist-E2.md`:
malloc/copyin pre-handler, free at `0x806f612a` post-handler). Because the backing zone is chosen by
**size**, an IOC_IN ioctl with `IOCPARM_LEN ∈ [129,256]` deposits fully attacker-controlled bytes into
the **same 256 kmem zone** as O. O is `M_ZERO` on alloc but reclaim content is whatever the attacker
copies in — no leading kernel header is imposed by the ioctl path.

**Why this is *better* than F6, not worse.** F6 needed the scarce 4096 zone and a *persistent* 0x840-ish
holder; every candidate 4096 holder was either unreachable from WebKit or dead (sce_zlib etc.), and that
wall killed it. The 256 zone is the single most heavily-trafficked kmem bucket, and 129–256 B IOC_IN
ioctl args are abundant across sandbox-reachable devices — the candidate population is enormous.
Additionally, F7 does not require an *indefinitely* persistent holder: the attacker controls when the
triggering `kevent` runs, so the forged chunk only has to survive from the spray until the `kl_lock`
load inside that one syscall.

**Two resident-across-trigger strategies.**
1. *Blocking-holder spray (preferred).* N concurrent IOC_IN ioctls (129–256 B) whose handlers sleep;
   each parks a forged 256-zone buffer. Fire `kevent(EV_ADD)` on the stale knote from another thread
   while they are blocked. This is F6's "candidate 1" mechanism transplanted to the 256 zone.
2. *Transient high-rate spray.* Since the attacker picks the `kevent` moment, interleaving a burst of
   transient 256-zone copyins with the triggering syscall can land the chunk; less reliable (frees race
   the use) but needs no blocking handler.

**The unproven hinge (honest go/no-go).** I have **not** enumerated a *specific* WebKit-sandbox-reachable
blocking IOC_IN ioctl with a 129–256 B header-free arg. That is the same *class* of question that
defeated F6 — but in a strictly more favorable zone. Verdict: **reclaim is plausible and not walled the
way F6 was; it is not yet confirmed.** This is the first thing to settle before investing further.

Other controlled-content 256-zone allocators to check alongside ioctl copyin: `copyinuio`/`M_IOV`
(iovec arrays, sized by iovcnt), socket-option copyins (`sosetopt`/`M_TEMP`, transient), and any
device-write path that mallocs+copyins 129–256 B — all route by size to the same bucket.

---

## 4. Primitive characterization

### Use-site — `kqueue_register` `0x8051ac90`, re-`EV_ADD` of the stale knote
`r13 = kn`. On the re-registration path:
```
8051b31f  mov  r15, [r13 + 0x10]        ; r15 = kn->kn_knlist  == freed O+0x30  (attacker-reclaimed)
8051b323  test r15,r15 ; je  (skip if NULL)
8051b328  mov  rbx, [r15 + 8]           ; rbx = kl_lock        == *(O+0x38)   [CONTROLLED]
8051b32c  lea  rax, [rip - 0xae0d3]     ; CFI table base 0xffffffff8046d260
8051b333  sub  rax, rbx
8051b336  ror  rax, 3
8051b33a  cmp  rax, 0x8ca               ; 2250 void(void*) targets
8051b340  ja   0x8051b5d0               ; CFI FAIL -> 0x80658740 (panic, see §5)
8051b346  mov  rdi, [r15 + 0x28]        ; rdi = kl_lockarg     == *(O+0x58)   [CONTROLLED]
8051b34a  call rbx                      ; *** kl_lock(kl_lockarg) ***  controlled target + controlled arg
```
The symmetric `kl_unlock` (`[r15+0x10]` = O+0x40) is invoked through the same CFI-guarded idiom on the
unlock legs of the knlist dance (same `cmp …,0x8ca` class; e.g. the `knlist_remove` twin at
`0x8051c84c/0x8051c860`).

### Interior free (second-order UAF) — `knlist_remove` `0x8051c7b0`
```
8051c82a  cmp  dword [r14 + 0x30], 0    ; kl_autodestroy  == *(O+0x60)   [CONTROLLED]
8051c82f  je   …skip
8051c831  cmp  qword [r14], 0           ; SLIST empty?    == *(O+0x30)   [CONTROLLED]
…          kl_unlock via CFI …
8051c88a  mov  qword [r14], 0
8051c891  call 0x80e34e80              ; free(O+0x30)  <-- interior free of attacker-chosen pointer region
```
Setting the reclaimed O+0x60 (autodestroy) and emptying the SLIST head (O+0x30) makes the kernel
`free` an attacker-influenced interior pointer — a controllable second free.

### What the attacker gets
- **`void (*)(void *)` call, target ∈ 2250-entry CFI class, with a fully controlled argument.** Not
  arbitrary PC: the target must be a valid entry of the forward-edge `void(void*)` table based at
  `0x8046d260`. CFI makes this a *gadget-selection* problem, not free control-flow.
- **A controlled-argument interior `free()`** (second-order UAF), gated by the controlled autodestroy
  flag.

### Strongest realistic escalation (substantiated vs. speculative)
*Substantiated:* (i) the controlled-target/controlled-arg indirect call within the CFI class, and
(ii) the interior free. With a controlled `rdi` pointing at attacker-owned memory (the writable comm
area / arbitrary userland data established in the F6 β work), the natural next step is a CFI-valid
`void(void*)` target that treats its argument as a struct and performs a useful write / refcount-dec /
free through it (e.g. a lock-destroy, a `*_free(obj)` wrapper, or a release routine that decrements a
counter at `arg+K`). *Not substantiated here:* I have **not** identified a specific table entry that
yields a clean arbitrary write or PC control — that requires dumping and triaging all 2250 targets at
`0x8046d260` and is the main follow-on if reclaim (§3) checks out. **Do not claim arbitrary R/W or exec
from this analysis alone.** The honest primitive is: *controlled CFI-bounded call + controlled interior
free on a 256-zone UAF.*

---

## 5. Console hazards / what must be confirmed on 14.00

- **CFI failure = panic (fatal).** `0x80658740` ends in `call 0x80ec8050` (panic/vpanic) immediately
  followed by `ud2` (`0x806587c1`). There is an early-return path gated by two `0x80d2f990` probes and a
  one-shot `lock cmpxchg [rip+0x30e2c2a]`, i.e. a KASSERT-style "report once then maybe continue"
  shim, but the default taken path backtraces (`0x80a01050`) and panics. **Any `kl_lock`/`kl_unlock`
  pointer outside the 2250-entry table hard-panics the console.** The forged O+0x38/+0x40 must point
  *inside* the CFI table or the run dies instantly.
- **Do not reopen `/dev/dce` before firing the trigger.** Detach `0x80e76450` re-looks-up O **by the
  current pid** (it ignores the pid it stored at kn+0x70). If a *new* O′ exists for the pid, detach runs
  `knlist_remove(O′+0x30, kn)`; the SLIST walk (`0x8051c7b0`) then dereferences a NULL/mismatched list
  and panics. The PoC must keep /dev/dce closed for that pid between the race and the trigger.
- **Must be confirmed on the 14.00 console (no 14.00 kernel image exists here):**
  1. the race is winnable in practice (window width of the dtor's drop→unlink gap);
  2. a 129–256 B controlled-content 256-zone allocation reachable from the WebKit sandbox lands on the
     freed chunk and stays resident across the triggering `kevent` (§3 — the go/no-go);
  3. the behavior/availability of a chosen CFI-valid `void(void*)` target (§4) with a controlled arg.
  Prefer structure-stable conclusions: the layout/zone/CFI-class facts above hold on 14.00 without
  text RVAs; only the three dynamic facts truly need the console.

---

## 13.60 ↔ 14.22 stability

Structurally identical. 13.60 twins: attach `0x80e58f70` stores pid at `kn+0x70` (`0x80e58f96`), looks up
O (`0x808a4f10`), and `knlist_add`s to `O+0x30` (`0x80e58fc8 mov rax,[r14+0x30]` → `0x80523fc0`); the dce
softc family lives at `0x808a59d0`/`0x808a4f10`. Same 0x98 size, same O+0x30 knlist, same `malloc`/`free`
shared-zone routing, same `knlist_init_mtx`/`knlist_remove` CFI idiom and `0x8ca` target count. The bug
is original Sony code present since at least 13.60, not a recent regression.
