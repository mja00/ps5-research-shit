# Reliable GPU-DMA → kstack-RA-hijack → kernel-ROP jailbreak — end-to-end plan with addresses

Authorized Sony HackerOne PS5 14.00 kernel audit. Static RE on `14.22/kernel.elf`
(unslid base `0xffffffff80210000`, `.text` delta 0 vs 14.00). All kernel VAs are UNSLID; add the
per-boot KASLR slide (F12 PF_ROUTE leak, `slide = S − 0xffffffff80e32b24`). DB:
`kernel_named_next_work.i64` (IDA, read-only this session). Every function below was decompiled or
raw-disassembled from that DB; addresses verified against the live sysent/thunk bytes.

The existing primitive (`galberik-userland/.../dce_cap62.js`) already set cap-62 once but is
reclaim-racy and hard-locks post-fire. This document fixes all three failure modes.

---

## DELIVERABLE 1 — DETERMINISTIC RECLAIM (our parked kstack == the exact freed pool-0 frame)

### 1.1 The kstack allocator — pinned facts (instruction evidence)

`vm_thread_new` **0xffffffff80743450** (allocates a thread's kernel stack):

```c
v2 = pages (clamped <=32); if (pages < 2) v2 = kstack_pages;   // kstack_pages = dword_81D13F98
if ( v2 == dword_FFFFFFFF81D13F98 ) {                          // DEFAULT page count → check cache FIRST
    mtx_lock(&kstack_cache_mtx);                               // qword_FFFFFFFF837C9DC0
    v4 = kstack_cache_head;                                    // qword_FFFFFFFF837C9DC8  (LIFO head)
    if ( kstack_cache_head != 0 ) {                            // ← CACHE HIT: no vm_page_grab at all
        kstack_cache_head = *(v4 + 8);                         // pop:  head = node->next (node+8)
        mtx_unlock(...);
        td->kstack_obj  = *v4;   // td+1128
        td->kstack_addr = v4;    // td+1136
        td->kstack_pages= kstack_pages; // td+1144
        return 1;                                              // ← our freed frame NEVER touched
    }
    mtx_unlock(...);
}
// FRESH path (cache empty OR non-default page count):
v7 = vm_object_alloc_type(0, v2, dom, 2);                      // kstack backing OBJT_DEFAULT
v8 = vm_alloc_page_aligned_zero((v2<<14) + 0x4000);            // KVA via kernel vmem + 1 guard page
...
for (pindex=0; pindex<v2; pindex++)
    v24[pindex] = vm_page_grab(v7, pindex, 0x220);             // ← pool-0 PHYSICAL grab, per page
```

Constants READ from the ELF (`read_bytes`):
- **`kstack_pages = dword_FFFFFFFF81D13F98 = 1`** → each default kstack is **exactly ONE 16 KB page**
  (`v2<<14`, PS5 page = 0x4000). One `vm_page_grab(obj,0,0x220)` ⇒ one pool-0 frame per kstack.
  This is what makes the whole scheme tractable: reclaim ONE freed frame = own the WHOLE parked kstack
  (saved RA at page-offset 0x34b8 lives in that single page).
- **`kstack_cache_head = qword_FFFFFFFF837C9DC8`** (LIFO list head; node `next` at `kva+8`, `obj` at `*kva`).
- **`kstack_cache_mtx = qword_FFFFFFFF837C9DC0`**.
- **cache watermark `dword_FFFFFFFF81D11D40 = 0x80 = 128`**; live-kstack counter `dword_FFFFFFFF837C9DD0`.

`vm_thread_kstack_cache_free` **0xffffffff80743650** (thread exit → return kstack):
```c
if ( pages != kstack_pages || dword_FFFFFFFF837C9DD0 > 128 )   // over watermark → really free
    return vm_thread_kstack_dispose(obj, kva, pages);          // 0x807436e0: vm_page_unwire + free → pool-0
*v4 = obj;  mtx_lock(cache_mtx);
*(v4+8) = kstack_cache_head; kstack_cache_head = v4;  mtx_unlock(cache_mtx);  // LIFO push
```

### 1.2 The physical allocator — NO per-CPU page magazine (unlike UMA)

`vm_page_grab` 0x80db7990 → `vm_page_alloc_container_pindex` 0x80db4a40. The real pop is the
**reservation / vm_phys partition queue**, taken under the GLOBAL free-queue mutex
`qword_FFFFFFFF83FC1718` (free side) / partition lock. There is **no per-CPU `pgcache` zone** on this
path (callees: `vm_page_queue_pop_partition_obj_remove` 0x8075ec70, `vm_page_alloc_vpar_scan`
0x80db5180, `vm_phys_reserv_alloc_contig_page` 0x8075df80 — none is `uma_zalloc`). Consequence:
**page allocation is serialized and order-deterministic**, NOT a randomized per-CPU lottery. This is
the decisive difference from the dce-softc UMA-magazine wall (`finding-uma-randomized-reclaim.md`):
*the kstack/pool-0 lane is not magazined.* The CPU a thread runs on does not change which frame it gets.

Free side: `vm_page_free_toq` 0x80db3860 → `vm_reserv_page_free_check` 0x8075e640 (if the frame belongs
to a reservation, its popmap slot is returned to that reservation — the usual case for shm/anon pages),
else `pmap_page_link_into_bucket` 0x8081dc90 (vm_phys buddy, `TAILQ_INSERT_TAIL`, buddy-coalesce for
order<=9 only when the buddy is also free). Re-alloc from a partially-populated reservation is a
deterministic low-index bit-scan (`vm_reserv_partpopq_remove_page`).

### 1.3 What the current `ftrunc0 + thr_new` spray is MISSING

The decompile answers the three posed hypotheses:

1. **MISSING — pre-drain `kstack_cache` (dominant).** `vm_thread_new` checks `kstack_cache_head`
   **before** any `vm_page_grab`. With watermark 128, up to 128 exited threads' kstacks sit on that
   LIFO. Every victim `thr_new` that finds a non-empty cache pops a *cached* kstack and **never calls
   `vm_page_grab`** → our freed frame is never a candidate. The spray's success today is only on the
   fraction of runs where the cache happened to be empty when the victim allocated. **Fix: force the
   cache empty just before the victim allocs.**
2. **NOT the issue — same-CPU synchronous reclaim.** There is no per-CPU page magazine, so same-CPU is
   not required for correctness; it only reduces the temporal race window. (Still pin — see recipe.)
3. **Partially relevant — LIFO-head timing.** Free→alloc returns the same frame only if no other
   allocation lands in the gap. Because the pool is serialized under one mutex, a *tight* free→grab with
   the cache pre-emptied makes our frame the one the very next grab returns.

### 1.4 Deterministic-reclaim recipe (static ROP, P≈1)

All steps are syscalls issuable from the single `poc_run` ROP batch:

1. **Pin** the whole run to one quiet core: `cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID, -1, mask=1<<core)`.
   (Core choice only trims the race window; correctness no longer depends on it.)
2. **Over-drain the kstack_cache.** Spawn **≥160 `thr_new` worker threads that immediately BLOCK in
   `select()` and STAY ALIVE** (do not let them exit). Each takes one entry off `kstack_cache_head`;
   once >128 live parked workers exist, the cache is provably empty AND cannot refill (parked threads
   never push back). Over-spawn (160) absorbs any background thread exits during the drain. These are
   also the pool the victim comes from — keep the last-spawned as the hijack target.
   - *Verification lever:* `kstack_cache_head (qword_837C9DC8) == 0` and
     `dword_837C9DD0 (live count)` jumped by the number of workers = cache drained. (Both are readable
     with the GPU-DMA kernel read for a self-check before firing.)
3. **Arm the stale GPU PTE deterministically** (`finding-gpu-stale-pte.md §2`): mmap victim page P
   (GPU_R, USER_WIRED via `mlock`), then `ftruncate(shm,0)` frees P's frame **F** back to pool-0 while
   leaving P's GPU PTE pointing at F. (`mlock` works in the WebProcess — measured `mlock()==0`.)
4. **Immediately** (next ROP cell, no gap) `thr_new` **ONE** victim worker that blocks in `select()`:
   cache is empty ⇒ FRESH path ⇒ `vm_page_grab(obj,0,0x220)` pops the just-freed pool-0 frame = **F**.
   Serialized pool + empty cache + zero-gap free→grab ⇒ P(victim kstack == F) ≈ 1.
5. `nanosleep ~15 ms` so the victim is fully blocked in `select()` (its cpu_switch frame is stable on F)
   before any DMA write (prevents the known `RECLAIMED_NONPTR`/`DMA_WRITE_MISS` on a mid-entry thread).
6. GPU-DMA read F (confirm the saved-RA signature `S` at page-offset 0x34b8 == `0xffffffff80e32b24+slide`),
   then flip P's GPU PTE R→W (`gbase_gvmsw_set_attr`) and plant the ROP (§2).

**Net:** the missing ingredient was step 2 (empty the LIFO cache so the victim is forced onto the
`vm_page_grab` fresh path). With it, the reservation/vm_phys pop under the global mutex makes the frame
identity deterministic — no magazine lottery, no CPU dependence.

---

## DELIVERABLE 2 — POST-FIRE SURVIVAL (stable kernel-ROP epilogue)

### 2.1 Why the current resume hard-locks (instruction evidence)

A `select()`-parked thread blocks here (frame grows DOWN; `S` = cpu_switch saved-RA slot):

```
kern_select 0x806f6580 → seltdwait → _sleep → sleepq path
  sleepq_wait_thread_resume_status 0x80e47100
    0x80e47107  call sleepq_catch_signals          ; return addr pushed = 0x80e4710c
    sleepq_catch_signals → sleepq_wait_block_thread_switch 0x80e46fd0
      → sched_mi_switch_accounting 0x80e32a30
        0x80e32b1f  call thread_switch_to_next     ; return addr pushed = 0x80e32b24  ← [S]
          thread_switch_to_next → cpu_switch  [BLOCKS; pcb_rsp → &S]
```

On a NORMAL wake `cpu_switch` restores regs from the pcb and `ret`s → pops **[S]=0x80e32b24**, RSP→S+8,
and continues:

```
0xffffffff80e32b24  mov rdi, gs:18h            ; pc_deadthread
0xffffffff80e32b2d  test rdi,rdi ; jz 0x80e32b4a
0xffffffff80e32b4a  pop rbx        ; [S+0x08]
0xffffffff80e32b4b  pop r12        ; [S+0x10]
0xffffffff80e32b4d  pop r14        ; [S+0x18]
0xffffffff80e32b4f  pop r15        ; [S+0x20]
0xffffffff80e32b51  pop rbp        ; [S+0x28]
0xffffffff80e32b52  retn           ; [S+0x30]  → back into the sleepq chain
```

So the **frame layout from S is fixed**:
`[S]=0x80e32b24`, `[S+8]=rbx`, `[S+0x10]=r12`, `[S+0x18]=r14`, `[S+0x20]=r15`, `[S+0x28]=rbp`,
**`[S+0x30]`=the natural return into the sleepq chain** (this is the real control-flow hijack cell —
the `retn` at 0x80e32b52 consumes it).

The current exploit plants its pivot chain across `[S+0x30..S+0x80]` and ends with a forced
`G_RESUME` that jumps straight to **`0x80e4710c`** with RSP≈S+0x88. But 0x80e4710c is the return site
*inside* `sleepq_wait_thread_resume_status`, a frame TWO levels above `[S]`. Jumping there directly:
- **SKIPS `sched_mi_switch_accounting`'s tail** (the `gs:18h` pc_deadthread reap +
  `proc_thread_list_insert` at 0x80e32b24–0x80e32b45) — a dead thread is never reaped.
- **SKIPS `sleepq_wait_block_thread_switch`** entirely.
- **SKIPS the `call sleepq_catch_signals`** — `0x80e4710c` begins with `mov ebx,eax`, reading a STALE
  `eax` as the "signal" result, and the thread is resumed without its sleep/AST bookkeeping run.
- **Hard-codes a frame offset** (`S+0x80` → resume) that must coincidentally equal the natural
  `sleepq_wait_thread_resume_status` frame base. It is right ~2/3 of runs and drifts (the 1/3 panic) when
  `sleepq_catch_signals`'s path would have shifted the stack.

This matches the observed signature: thread resumes, WebProcess keeps beaconing, but the kernel
hard-locks seconds later (a skipped-cleanup dangling-state UAF, not an immediate fault), and the frame
`[S..S+0x28]` reads back zeroed (the thread exited and its 1-page kstack was reclaimed).

### 2.2 The stable epilogue — restore + resume at the TRUE saved RA (no offset guessing)

Because the only control cell actually needed is **`[S+0x30]`**, and the whole frame above it is
natural, the robust epilogue replays the real wake path byte-for-byte:

1. **Before firing**, GPU-DMA READ and SAVE the original `[S+0x30 .. S+0x80]` (the 10 qwords the pivot
   chain overwrites). `[S+0x08..S+0x28]` are left untouched by the pivot, so they keep the original
   `rbx/r12/r14/r15/rbp` and need no restore.
2. **Hijack** only `[S+0x30]` = pivot (as today), chain/body live in scratch `C = S−0x400`
   (disjoint from `[S+8..]`).
3. **Body**: cap-62/ucred RMW (§ below) + durable-R/W install (Deliverable 3).
4. **Epilogue (the fix):** with gadget writes, **restore `[S+0x30 .. S+0x80]` to the captured
   originals**, then **set `RSP = S+8` and `jmp 0xffffffff80e32b24 + slide`.**

Now the woken thread re-enters the exact instruction cpu_switch's `ret` would have reached, with a
byte-identical frame. It runs the FULL natural teardown with nothing skipped:
`sched_mi_switch_accounting` tail (deadthread reap) → `0x80e32b52 retn [S+0x30]` →
`sleepq_wait_block_thread_switch` → `sleepq_catch_signals` → `sleepq_wait_thread_resume_status`
(`spin_unlock_fast_path(td+0x18)` releases td_lock) → `_sleep` teardown → `seltdwait` →
`kern_select` **`selfd`/`seltd` cleanup** (the dangling selfd records that caused the delayed lock are
properly unlinked) → copyout → return to userland. The thread then runs its post-select userland code
(e.g. `thr_exit`) normally.

**Minimal stable-epilogue gadgets (append to the body, all already in the arsenal):**
- restore loop: for each of the 10 clobbered qwords, `GPC(pop rcx)` = captured_orig; `G_POPRAX(pop rax)` = (S+off−0x60); `GST (mov [rax+0x60],rcx)` ⇒ `*(S+off)=orig`. (10 triples.)
- resume: load `rsp = S+8` (via the existing stack-pivot gadget using the known S), then `jmp 0x80e32b24+slide` — reached by placing `0xffffffff80e32b24+slide` as the final return cell and doing one `ret` with RSP=S+8 already set (i.e. the last restored cell IS `[S]`=0x80e32b24+slide and we point RSP at S).

This removes BOTH current bugs (skipped frames + hard-coded offset). It is strictly a restore-and-resume;
no "park forever" (would deadlock with td_lock held) and no raw `thread_exit`/`kthread_exit` call
(wrong lock context). Address summary: resume target **0xffffffff80e32b24**; frame cells
`[S+0x08..S+0x30]` as enumerated; `kern_select` **0x806f6580**, `thread_exit` **0x80dbc010** (NOT used).

**Residual hazard to also neutralize (independent of the frame):** after the hijacked thread exits, its
1-page kstack frame F is cached/disposed while P's GPU PTE still maps F. Keep the hijacked worker from
exiting during the session (its userland loops/parks instead of `thr_exit`), and do **not** `munmap`/
`close` P within the session — a later `vm_map_delete`/`gbase_gvmsw_unmap` over P would operate on F's
current owner. (This is the "WakeReclaimHazard"; the clean resume removes the sleepq-dangling path, this
removes the GPU-double-owner path.)

---

## DELIVERABLE 3 — ONE-SHOT → DURABLE kernel R/W

### 3.1 The sysent-gadget route is CFI/XOM-blocked (falsified — state in report)

Native sysent at **`0xffffffff810aa950`**, stride **0x30**, `sy_narg`@+0, `sy_call`@+8, handlers behind
8-byte `jmp rel32` thunks. Confirmed **nosys slots** (thunk `0xffffffff8046daf0 = j_nosys`, narg 0):
`sysent[574]@0x810b14f0`, `[575]@0x810b1520`, `[576]@0x810b1550`, `[580]@0x810b1610`. sysent is in
writable `.data` (same region as `securityFlags 0x81c94064`, already proven kernel-writable), so the
*entry* can be rewritten.

But the route fails for a RAW copyin/copyout gadget:
- **Kernel CFI.** Every indirect call in this build is guarded (`__ROR8__(target−slot)>N → cfi_check_fail_report`, seen in `sched_mi_switch_accounting`, `sleepq_wait_block_thread_switch`, etc.). The syscall dispatch's `call sy_call` admits only a CFI-type-valid `sy_call_t` target — a mid-function copyin/copyout gadget is rejected.
- **XOM .text.** The `0x8046xxxx` jmp-thunks and all `.text` are in the HV-protected `kernel_ro`
  (`finding-gpudma-hv-reach-VERDICT.md`): unwritable by the kernel pmap AND unreachable by GPU-DMA, so
  the thunk's `rel32` cannot be re-aimed either.

So a nosys slot can only be re-pointed at an EXISTING CFI-valid same-type handler. None provides an
arbitrary WRITE (mdbg sc601 cmd 0x18 and `get_authinfo` sc587 are cap-62 READ oracles only). **The
sysent patch does not yield durable write — do not pursue it.**

### 3.2 Durable R/W that works: elevate → unlock userland-driven R/W (CFI-free, harness-free)

The one-shot body already performs the ucred RMW (`ucred = *(td+0x140)`). Apply the FULL
`zzb-ucred-recipe.md` set, which both roots AND **un-jails**:

```
proc = *(td+0x08);  ucred = *(proc+0x40)            (== *(td+0x140))
ucred+0x04 = 0                 cr_uid   = root
ucred+0x08 = 0                 cr_ruid  = root
ucred+0x30 = &prison0          (0xffffffff82e36fe0 + slide)   ← ESCAPE JAIL  (offset +0x30)
ucred+0x58 = 0x4800000000000010  sceAuthId = system
ucred+0x60 = 0xFFFFFFFFFFFFFFFF  sceCaps[0] (incl bit 62)
ucred+0x68 = 0xFFFFFFFFFFFFFFFF  sceCaps[1]
ucred+0x80 |= (1<<24)|(1<<25)    sceAttr
```

Un-jailing is the durable-R/W enabler. With `cred+0x30 == &prison0`, `prison_priv_check` 0x80e16820
stops denying priv 361, and the system-authid + full caps lift the sandbox syscall filter. Two durable,
reusable kernel-R/W primitives then open with NO further kernel code-exec and NO CFI surface:

**(a) IPv6 `pktopts` master/slave R/W (fully mapped — session §7).** Now that `AF_INET6`+`setsockopt`
are reachable (un-jailed), set up the self-reference with ONE kernel write in the same one-shot body,
then drive R/W purely from userland get/setsockopt:
- Walk: `td+0x08`=proc; `proc+0x48`=p_fd; `p_fd+0x00`=fdt; `fdt+0x08+0x30*fd`=file; `file+0x00`=socket;
  `socket+0x18`=inpcb; `inpcb+0x120`=`in6p_outputopts (ip6_pktopts, malloc 0xD0)`;
  `pktopts+0x10`=`ip6po_pktinfo`.
- One-shot write: `master->ip6po_pktinfo = &slave->ip6po_pktinfo`.
- Reusable from userland: `setsockopt(master, IPPROTO_IPV6=41, IPV6_PKTINFO=46, &kaddr, 20)` aims;
  `get/setsockopt(slave, 41, 46, buf, 20)` = read20/write20(kaddr). (Landmines: all-zero 20B frees the
  aimed kaddr — never; byte0 0xFF ⇒ EINVAL; read byte0 0xFE/0xFF zeroes out[2:4]. Defeat by aiming
  `kaddr−N` and window-shifting.) This is the primitive to port the full jailbreak patch-set.

**(b) Deterministic re-armable GPU-DMA R/W.** Un-jailing also makes the DETERMINISTIC USER_WIRED
stale-PTE path (`finding-gpu-stale-pte.md §2`, the `mprotect→vm_fault_copy_entry` upgrade) freely
re-armable — `mlock`/priv-361 no longer gated — giving pool-0 kernel R/W on demand without re-racing
a kstack.

Either (a) or (b) is a durable kernel R/W; (a) is the lower-risk, CFI-free, syscall-driven choice and
needs only the single `ip6po_pktinfo` self-reference write inside the one-shot. The remaining obstacle
is purely harness-side (§6: `poc_main` cannot issue `native_syscall`), i.e. the Plan-B boot-loop R/W
pass — a JS-harness task, not a kernel one.

---

## END-TO-END RELIABLE JAILBREAK (one static `poc_run` ROP batch)

1. `cpuset` pin to a quiet core.
2. Spawn ≥160 `select()`-parked workers → **drain `kstack_cache_head (0x837C9DC8)` to 0** (Deliverable 1).
3. `mmap`+`mlock` P (GPU_R); `ftruncate(shm,0)` → frame **F** to pool-0, GPU PTE stale.
4. Zero-gap `thr_new` ONE victim `select()` worker → fresh path `vm_page_grab` pops **F** (P≈1).
5. `nanosleep 15 ms`; GPU-DMA READ F — confirm `[S]=0x80e32b24+slide`; SAVE `[S+0x30..S+0x80]`.
6. Flip P's GPU PTE R→W; GPU-DMA plant: pivot at `[S+0x30]`, body in `C=S−0x400`.
7. Body: full ucred recipe (root + **un-jail** `ucred+0x30=&prison0` + caps) + one `master->ip6po_pktinfo`
   self-reference write.
8. **Stable epilogue** (Deliverable 2): restore `[S+0x30..S+0x80]` = saved originals; `RSP=S+8`;
   `jmp 0x80e32b24+slide` → full natural `select()` teardown, no dangling state, no hard-lock.
9. Wake (1 byte to the pipe). Durable R/W is live via `get/setsockopt(IPV6_PKTINFO)` from userland.

### Key addresses (unslid; +slide at runtime)
| item | addr |
|---|---|
| `vm_thread_new` | 0xffffffff80743450 |
| kstack_cache head / mtx / watermark / live-cnt | 0x837C9DC8 / 0x837C9DC0 / 0x81D11D40(=128) / 0x837C9DD0 |
| `kstack_pages` | 0x81D13F98 (=1) |
| `vm_page_grab` / `vm_page_alloc_container_pindex` | 0x80db7990 / 0x80db4a40 |
| free-queue mutex / `vm_page_free_toq` | 0x83FC1718 / 0x80db3860 |
| cpu_switch resume (saved `[S]`) | **0xffffffff80e32b24** |
| mi_switch pop/retn block | 0x80e32b4a … 0x80e32b52 |
| current (buggy) forced-resume target | 0x80e4710c (inside sleepq_wait_thread_resume_status 0x80e47100) |
| `kern_select` / `thread_exit` | 0x806f6580 / 0x80dbc010 |
| native sysent base / nosys thunk | 0xffffffff810aa950 / 0x8046daf0 |
| nosys slots | sysent[574]=0x810b14f0, [575]=0x810b1520, [576]=0x810b1550, [580]=0x810b1610 |
| prison0 | 0xffffffff82e36fe0 |
| ucred = *(td+0x140); p_ucred = proc+0x40; unjail = ucred+0x30=&prison0 | — |
| pktopts walk: inpcb+0x120=outputopts; pktopts+0x10=ip6po_pktinfo | — |
