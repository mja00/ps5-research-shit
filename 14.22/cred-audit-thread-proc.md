# Cred UAF/double-free audit — thread/proc/fork/exec cluster (14.22)

Scope: crfree callers that manage `td_ucred`/`p_ucred` across thread create, cred COW-sync,
fork, exec, and reap. Hunt target: a reachable path that crfree's a cred while
`td_ucred`/`p_ucred`/owner still points at it (double-free / borrowed-free / refcount
underflow / race).

Conventions resolved from decompiles:
- `apic_release_resource_refcount(c)` = **crfree(c)** (0xffffffff804b15c0), `cr_ref` @ +0.
- `crhold(c)` = atomic `cr_ref += 1`, returns c. `proc_refcount_acquire`/`resource_release_limit_object` = lim_hold / lim_free (rlimit, not cred).
- struct offsets: `thread.td_proc` @ +8, `td_ucred` @ **+320 (0x140)**, `td_limit` @ +328, `td_cowgen` @ +1048. `proc.p_ucred` @ **+64 (0x40)**, `p_limit` @ +96, `p_mtx` @ +328, `p_cowgen` @ +524.
- `proc_set_cred(p,c)` (0x804b15a0) = `oldret=p->p_ucred; p->p_ucred=c; if(c) p_cowgen++;` — **does NOT free the old cred** (verified body). This is the fact that defuses the exec/reap "swap then free" idiom.
- `cr_set_loginclass(p,c)` (0x804b35e0) despite its name = plain `p->p_ucred = c;` (used by fork to install the child cred).

Core invariant that holds throughout this cluster: **`td_ucred` is a per-thread, thread-private
owned reference (always exactly one hold); `p_ucred` is swapped only under `p_mtx` or freed once
at reap. Each thread's `td_ucred` is crfree'd exactly once, on exactly one of three disjoint
teardown paths (thr_new-fail / zombie-reaper / last-thread-inline).** No path in this cluster
frees a cred that a live owner still points at.

---

## Per-function verdicts

### thread_sync_cred_from_proc 0xffffffff80dbbf50 — SAFE
`thread_cow_update(td=a1)` on the curthread. Callers: **trap (0x805f7080), subr_trap_return_to_user
(0x806f3290)** → AST / return-to-user cowgen check. Highly reachable.
Logic (under `p_mtx` = proc+328):
```
v4=p->p_ucred;
if(td->td_ucred != v4){ v3=td->td_ucred; td->td_ucred=crhold(v4); }   // hold NEW
... limit ...
unlock; if(v3) crfree(v3);                                            // free OLD td_ucred
```
Pairing: the read-and-hold of `p_ucred` is **inside `p_mtx`**, so it is atomic w.r.t. any
`p_mtx`-protected `p_ucred` swap (setuid, exec install). The free targets `v3` = the thread's
**own prior cached cred**, never `p_ucred`. `td_ucred` is thread-private, so freeing it outside the
lock races nothing. Balanced in both branches (==: no hold/no free; !=: +1 new / -1 old). The
task's "unbalanced path" and "cred-sync races proc cred change" concerns are both negated: no path
holds-without-free or free-without-hold, and the only unlocked write is to the thread-private
`td_ucred`. **No bug.**

### cr_set_ucred_ref 0xffffffff804b3810 — SAFE (exec thread-side COW)
Same shape as above, called once on exec success (5420). `td_ucred_new = crhold(p->p_ucred)` under
`p_mtx`; frees old `td_ucred`. Balanced, thread-private. **No bug.**

### thread_cred_release 0xffffffff80dbbc80 — SAFE
`thread_cow_cleanup(td)`: `if(td_ucred) crfree; if(td_limit) lim_free;` (does not null). Sole caller:
**thr_create_from_user_ctx (0x80640db0)** = `thr_new` syscall, **error path only**. In context:
new thread `v16` gets `td_ucred = crhold(curthread->td_ucred)` via
`thread_copy_cred_and_rlimit_from_thread`; if the init callback `a3(v16)` fails,
`thread_cred_release(v16)` drops that single hold, then `thread_free_resources(v16)` frees the
struct (`thread_free_resources` verified to NOT touch +320/+328). The new thread was never linked
to the proc (`thread_ctx_attach_to_proc` runs only on success), so `td_ucred` is not aliased and
is freed exactly once. No double-free, no UAF, no race (v16 not yet published; curthread's
`td_ucred` is stable). **No bug.** Reachable from an unprivileged game via `thr_new`, but balanced.

### thread_list_drain_and_free 0xffffffff80dbbbc0 — SAFE (zombie reaper)
Drains the global zombie-thread list (`qword_FFFFFFFF82E32160`) under
`spin_lock(0x83FC30B8)`: detaches the whole list (head←0) while holding the lock, releases, then
per node `if(td_ucred) crfree; if(td_limit) lim_free; thread_free_resources`. Callers:
thread_alloc_checked, thread_alloc_wrapper_try, thread_cleanup_release_resources. Each zombie is
processed once (list detached atomically; concurrent zombies land on a fresh list). Only threads
placed on the zombie list by the normal thread-exit path reach here, and thread-exit leaves
`td_ucred` for the reaper (does not free it). One crfree per thread. **No bug.**

### thread_cleanup_release_resources 0xffffffff80dbc480 — SAFE (last-thread inline cleanup)
Sole caller: **proc_reap_remove_from_lists**. `v1=*(proc+16)` = the dying proc's remaining thread;
frees `v1[40]`=td_ucred, `v1[41]`=td_limit inline, then calls the zombie reaper. The last thread is
NOT on the global zombie list (it is the inline-reaped context), so the reaper does not touch it →
its `td_ucred` is freed exactly once here. Disjoint from the reaper set. **No bug.**
(Decisive: `thread_free_resources` does not free the cred, so inline-cleanup + reaper never both
free the same `td_ucred`.)

### proc_reap_remove_from_lists 0xffffffff80e14a90 — SAFE
Proc reap (wait4/exit). Cred sequence:
```
uidinfo_proccnt_reserve(p->p_ucred->cr_ruidinfo, -1, ...);  // read thru p_ucred while valid
crfree(p->p_ucred);                                          // drop proc's single ref
proc_set_cred(p, 0);                                         // p_ucred = NULL (no free inside)
thread_cleanup_release_resources(p);                         // last thread td_ucred
```
`proc_set_cred` verified to only store (no free) → the manual `crfree` + `proc_set_cred(NULL)` is a
single balanced release of the proc's own reference, then null. The proc is fully dead (all threads
exited, their `td_ucred` already freed), so nothing else references `p_ucred`. Order is correct
(uidinfo read before free). **No bug.**

### proc_fork_create_child 0xffffffff80edeb10 — SAFE
Child proc `v16` from the proc zone (`umem_magazine_cache_alloc_slow`, qword_...9E50). Child cred is
installed at LABEL_56: `v32=crhold(parent_thread->td_ucred); cr_set_loginclass(v16,v32)` i.e.
`child->p_ucred = crhold(parent td_ucred)`. The only crfree (LABEL_62):
```
crfree(v16[8]); v16[8]=0;   // free child p_ucred, null it
```
is the fork **error path** (uidinfo_proccnt_reserve fail → errno 35; and the pre-install
thread-alloc-fail path). It drops the child's single owned hold and nulls it; the child is then
returned to the proc zone. The child proc is unpublished (never linked on failure), so its
`p_ucred` is not aliased → freed once. Note the pre-LABEL_56 `thread_alloc` failure also jumps to
LABEL_62 where `v16[8]` is the reaped-proc residue (NULL after a prior reap's `proc_set_cred(NULL)`)
→ at worst `crfree(NULL)` NULL-deref **DoS**, gated behind thread-allocation failure
(memory-pressure), not a UAF/controlled-content primitive. **No usable bug.**

### kern_execve_image_activate 0xffffffff808ef1c0 — SAFE (classic exec double-free is defended)
The most-scrutinized target. New cred `imgp->newcred` (`v297+184`) is built early via
`cr_groups_duplicate_new(v286)` (crcopy of old) and edited for setuid/setgid. Old cred
`v286 = *(proc+64)` is read once at entry (4727) and **doubles as the "did we install?" flag**.

Install (5386-5388, post activation-loop, runs whenever newcred!=0):
```
proc_set_cred(v298, v225/*imgp->newcred*/);   // store new into p_ucred (no hold, ownership xfer)
crfree(v286);                                  // drop proc's OLD ref
v286 = 0;                                      // <-- flag: new cred consumed
```
cr_set_ucred_ref(v295) at 5420 then syncs the exec'ing thread's `td_ucred` to the new `p_ucred`.

Every `imgp->newcred` free is either on the pre-install interpreter-loop iteration teardown or
guarded by the flag:
- 5636 `crfree(v146=imgp->newcred); imgp->newcred=0;` — interpreter (`#!`) re-activation teardown,
  reached via `goto LABEL_69` (re-enters the activation loop); runs **before** install, frees that
  iteration's throwaway newcred and nulls it. Success path jumps `goto LABEL_182` (5594), skipping
  this block.
- 5822-5824 `v155=imgp->newcred; if(v155 && v286!=0) crfree(v155);` — final error cleanup
  (LABEL_199). **Guarded by `v286!=0`**: after a successful install `v286==0`, so the installed
  (now proc-owned) cred is NOT freed → **no double-free of the live `p_ucred`**. A post-install late
  error (e.g. rtld finalize fail) also reaches here with v286==0 → cred kept (matches FreeBSD
  point-of-no-return semantics).
- 5844 `crfree(v312)` — `v312` is initialized to 0 and never reassigned in this build → dead.

So the install transfers the single newcred reference to `p_ucred` and the cleanup's `v286` guard
guarantees the newcred is freed on exactly the error paths where it was NOT installed. The old cred
is freed exactly once at install. No "free new AND old", no free-of-installed-cred. **No bug.**

---

## Summary

No cred use-after-free, double-free, refcount underflow, or borrowed-pointer free was found in the
thread/proc/fork/exec cred-lifecycle cluster. Every reachable path (thr_new, AST cow-update,
fork, exec, reap) preserves the standard FreeBSD COW discipline, which the Sony refactor keeps
intact:

- `td_ucred` = thread-private single-hold, freed once on one of three disjoint teardown paths;
  COW-sync holds the new cred under `p_mtx` and frees only its own old cached cred.
- `p_ucred` swapped only under `p_mtx`; `proc_set_cred` never frees; the exec `v286` install-flag
  (`v155!=0 && v286!=0`) is the decisive guard that prevents freeing the newly-installed cred, and
  the old cred is freed exactly once at the install site with `v286=0` disarming the cleanup.

The only defect-shaped observation is a `crfree(NULL)` DoS in the fork error path gated behind
thread-allocation failure — not a controlled-content UAF, and memory-pressure gated.

Verdicts: thread_sync_cred_from_proc SAFE · cr_set_ucred_ref SAFE · thread_cred_release SAFE ·
thread_list_drain_and_free SAFE · thread_cleanup_release_resources SAFE · proc_reap_remove_from_lists
SAFE · proc_fork_create_child SAFE (benign NULL-deref DoS only) · kern_execve_image_activate SAFE.

This matches and extends the 2026-12-06 static pass (which found only over-holds): no race, no
error/early-return underflow, and no exec/fork double-free exists on these paths. The cred UAF, if
one exists, is not in the thread/proc/fork/exec core — look to the Sony-custom socket/P2P/syncache
cred paths (where S1 already proved a UAF) rather than this cluster.
