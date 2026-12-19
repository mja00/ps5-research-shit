# Cred UAF audit — aio cluster (14.22)

**Bottom line: NO reachable cred double-free / underflow / borrowed-free in the POSIX-aio
cluster. The aio request cred is a single owned reference, freed exactly once, under a
continuous mutex hold, state-gated, and back-stopped by compiled-in TAILQ bad-link panics.
The assigned "cancel + completion race" is either deferred or panics — never a silent
second `crfree`.** The third assigned crfree caller (`aio_obj_cancel_split_entries`) is not
POSIX aio at all — it is the SCE GPU-debug-context (dbggc) object teardown, GATED behind
GPU-debug authority.

---

## Cred primitives (verified by disasm, not just DB names)

- `crhold` = `0xffffffff804b3300`; `crfree` = `0xffffffff804b15c0` (DB mislabels crfree
  `apic_release_resource_refcount`).
- POSIX-aio job (kaiocb) cred field = **job+0x50 (80)**. Source = **proc->p_ucred = proc+0x140 (320)**.
  - submit `crhold` @ `0x80da842c`: `rdi=[proc+0x140]; call 0x804b3300` → stored at job+0x50.
  - submit error `crfree` @ `0x80da8525`.
  - teardown `crfree` @ `0x80daa3f3`: `crfree(job+0x50)` (`a1[10]`).
- aioinfo = proc->p_aioinfo = **proc+0x390 (912)**; aioinfo mutex = **aioinfo+0x18 (24)**.
  Lists: done=aioinfo+0x50(80, via job+0x10/+0x18); allist=aioinfo+0x48(72, via job+0x20/+0x28);
  jobqueue/syncqueue = aioinfo+0x78(120, job+0x10/+0x18, mutually exclusive with done).

---

## Per-function verdicts

### 1. `aiomtx_request_submit_setup` 0xffffffff80da7f60 — the crhold site — **SAFE**
Allocates a kaiocb from uma zone `qword_83F91408`, fetches the fd, then at the registration
point: `job+0x50 = crhold(proc->p_ucred)` (job takes its own +1 ref), registers the run
callback (`aio_job_submit_locked(job, j_aio_job_run_fileops)` or the driver's `physio` setup),
and **only on success publishes** the job onto allist + (jobqueue|syncqueue) under
`mtx(aioinfo+0x18)`.
- **Error path** (`v63 = driver_setup(...) != 0`, LABEL_52): `crfree(job+0x50)` → fdesc_release →
  `uma_free(job)`. The job was **never published to any list** at this point, so no other
  reference exists. crfree exactly balances the just-issued crhold; the proc's own p_ucred
  reference is untouched. No UAF, no underflow. **Balanced, pre-publish → SAFE.**

### 2. `aio_job_unlink_plist_allist_lioj` 0xffffffff80daa1f0 — the sole post-publish free — **SAFE**
This is `aio_free_entry`: with aioinfo mutex held by the caller, it removes the job from plist
(job+0x10/+0x18) and allist (job+0x20/+0x28) — each with `TAILQ elm != next->prev` panics —
decrements the lioj refcount (frees lioj if last), **drops** the aioinfo mutex, then
`fdesc_release(job[11])`, **`crfree(job+0x50)`** (`0x80daa3f3`), `uma_free(job)`, and re-locks.
- The cred field is not NULLed before the free, but the **whole job object is uma-freed**, so a
  second `crfree` of the same cred requires the *job* to pass through this routine twice.
- Every caller (below) holds the aioinfo mutex **continuously** from "take job off a list" to
  this unlink, so two threads can't both be inside unlink for the same job. A second unlink of
  an already-unlinked job trips the compiled-in **bad-link panic** (its plist/allist neighbors no
  longer point at it). → double-free is **non-silent (panic), not an exploitable UAF**.
- **3 callers, all lock-continuous, all operate on a job just removed from a list under the same
  hold:**
  - `aio_return`/reap (entry **0x80da8f70**, call@`0x80da903d`): `mtx_lock(aioinfo+0x18)`, scan the
    **done** list (aioinfo+0x50) for `job+0x68 == uap->aiocbp`, free the match, unlock. Only
    completed (done-list) jobs are reapable.
  - `sys_aio_waitcomplete` (entry **0x80da98d0**, call@`0x80da9aed`): lock, sleep until a done job
    appears at aioinfo+0x50, unlink it, unlock.
  - proc-exit drain / `aio_proc_detach_and_release_queues` (entry **0x80da9f20**, call@`0x80da9fd0`):
    lock; drain pending via `aio_job_plist_remove`; sleep for in-flight==0; then
    `while((j=*(aioinfo+0x50))) unlink_lioj(j);`; clean lioj list; free aioinfo. **Runs once per
    process at exit (single-threaded) under the mutex.**

### 3. `aio_obj_cancel_split_entries` 0xffffffff805bd3c0 — **NOT POSIX aio → GATED**
Despite the "aio" name this is the **SCE GPU-debug-context (dbggc) object** teardown:
callees `dce_md_wrap_object_release`, `free_large_block` (DCE zones `81CF5F40/5DF0/5ED0/…`),
strings `aior_cancel_entry` / `aioobj_free_req` / `free_queue_entry`. Its crfree @ `0x805bd7a1`
drops a cred held at a queue-entry sub-object **+0x10** (`crfree(*(v49+0x10))`), then frees the
container.
- Caller chain: ops-table pointer `off 0x81cde678` → thunk `0x80478800` → dbggc teardown
  `0x805a3110`, which runs under the **global sx lock `qword_837C9E80`** at process death. One
  pass per process; each entry's cred is crfree'd once and its container immediately freed. No
  concurrent second free from this path.
- Reachable only by a process that **created a GPU-debug context (debug authority)**. A WebKit /
  game sandbox cannot. **GATED (GPU-debug privilege).**
- Sibling crfree sites in the same DCE "aio-object / queue-entry" family exist at `0x805b8c69`
  and `0x805bb4df` (same `crfree([x+0x10])` shape; paired `crhold` @ `0x805bb2c9`). These are the
  DCE/GNM flip-queue surface, **out of this (POSIX-aio) assignment** — flagged for the DCE owner
  as a possibly game-reachable cred-bearing object worth its own double-free/race audit.

---

## crhold/crfree pairing summary (POSIX aio)

| event | site | op | cred |
|---|---|---|---|
| submit success | `0x80da842c` | `crhold(proc->p_ucred)` → job+0x50 | job takes +1 owned ref |
| submit error   | `0x80da8525` | `crfree(job+0x50)` + uma_free (pre-publish) | drops the +1, balanced |
| teardown (reap/wait/drain) | `0x80daa3f3` | `crfree(job+0x50)` + uma_free | drops the +1, once per job |

Exactly one owned ref per job; exactly one post-publish drop. No orphaned extra hold, no extra
free, no borrowed pointer. (Over-hold would merely leak; none found here either.)

---

## The assigned race: cancel + completion (why it is not a double-free)

`aio_job_plist_remove` 0xffffffff80da9550 = `aio_cancel_job`:
```
if ((job+0x30 & 0x22)==0) {        // 0x20=DONE, 0x02=CANCELLING  — gate under aioinfo mutex
   job+0x30 |= 0x06;               // CANCELLING(0x02) | CANCEL-IN-PROGRESS(0x04)
   cb = job+0x1c0;                 // per-request cancel callback
   if (cb) {
     mtx_unlock(aioinfo+0x18);     // *** lock dropped ***
     cb(job);                      // runs UNLOCKED — marks the request cancelled, does NOT free
     mtx_lock(aioinfo+0x18);       // re-acquire
     job+0x30 &= ~0x04;
     if (job+0x30 & 0x20)          // DONE set meanwhile -> move job plist->done
        <TAILQ-checked unlink from plist; aiomtx_list_insert_request_tail>
   }
}
```
Key facts that kill the race as a cred double-free:
1. **`aio_job_plist_remove` never `crfree`s and never `uma_free`s the job.** The cred free is
   always deferred to `aio_job_unlink_plist_allist_lioj` (reap).
2. The `(flags & 0x22)==0` gate (set/checked under the mutex) makes a **second cancel a no-op**;
   a cancelling job carries 0x06 throughout the window.
3. During the lock-drop window the job is on the **jobqueue/syncqueue**, *not* on the **done**
   list, so `aio_return`/`waitcomplete` (which only scan aioinfo+0x50 = done) **cannot find or
   free it** — the raw `a3` job pointer that plist_remove dereferences after re-lock is still
   valid.
4. If the worker's completion wins the lock during the window and moves the job plist→done,
   then plist_remove's re-lock sees DONE(0x20) and re-walks job+0x10/+0x18; those now point into
   the done list, so the **`elm != next->prev` panic fires** (`"Bad link in \"plist\"…"`). That is
   a controlled panic (DoS), **not a silent second crfree**. If instead the worker honors the
   0x04 "cancel-in-progress" bit and defers the move, plist_remove performs it exactly once.

Two racing paths named: **`aio_job_plist_remove` (cancel, cred field = job+0x50, job list-entry
job+0x10/+0x18) vs. the worker completion / `aio_return` reap (same list-entry).** The
unsynchronized interval is the cancel-callback lock-drop — but the *cred* is never freed in that
interval, and list re-entry is guarded by the TAILQ invariants. **Verdict: SAFE (worst case a
bad-link panic; no exploitable cred UAF).**

---

## Reachability note

Every aio entry point begins with
`gbase_ioctl_dispatch_request_from_dev(td, 683)` → `gbase_ioctl_dispatch_request(td->td_proc->p_ucred, 683)`
→ `prison_sysctl_allowed_syscall_check(cred, 683)`, a jail/capability allow-check for op 683. So
POSIX-aio is **capability/jail-gated**; whether a WebKit/game sandbox cred passes op 683 is a
runtime question (not statically decidable from the image). Moot here — there is no bug to reach.

---

## Verdicts

| function | VA | role | verdict |
|---|---|---|---|
| `aiomtx_request_submit_setup` | 0x80da7f60 | crhold + balanced error crfree (pre-publish) | **SAFE** |
| `aio_job_unlink_plist_allist_lioj` | 0x80daa1f0 | sole post-publish crfree+free, lock-continuous, TAILQ-panic-backed | **SAFE** |
| `aio_job_plist_remove` (cancel) | 0x80da9550 | state-gated; never frees cred (defers to reap) | **SAFE** |
| reap/`aio_return` / `waitcomplete` / proc-drain | 0x80da8f70 / 0x80da98d0 / 0x80da9f20 | free only done-list jobs under continuous mutex | **SAFE** |
| `aio_obj_cancel_split_entries` | 0x805bd3c0 | NOT POSIX aio — SCE GPU-debug (dbggc) object teardown, global-sx-lock, 1×/proc | **GATED** (GPU-debug authority) |
| DCE "aio-object" sibling crfree sites | 0x805b8c69, 0x805bb4df (crhold 0x805bb2c9) | DCE/GNM flip-queue cred — out of POSIX-aio scope | **UNRESOLVED (referred to DCE owner)** |

No BUG trigger in the assigned aio cred cluster.
