# Cred UAF/double-free audit — fd/file/kqueue/umtx-shm cluster (14.22)

Scope: crfree callers `kqueue_drain 0x8051d9a0`, `fdesc_release_last_ref 0x80939110`,
`filedesc_unlink_fdfile_entry 0x80939710`, `filedesc_close_all_fdfiles 0x80939840`,
`fsetown 0x809399e0`, `umtx_shm_reg_cleanup_list 0x80588540`; crhold pairs
`fsetown`, `falloc_noinstall 0x8093a5e0`, `fdesc_alloc_file_budget 0x8093a930`.

Name facts (verified in knw_names.txt):
- `apic_release_resource_refcount` = **crfree** = `0xffffffff804b15c0` (DB mislabel). Every
  `apic_release_resource_refcount(X)` below is `crfree(X)`.
- `crhold` = `0xffffffff804b3300`.
- `free_large_block(x, &0x82445B60)` = `free(x, M_sigio)` (sigio zone, 0x28/40B).
- `filedesc_unlink_fdfile_entry` is **funsetown**; `filedesc_close_all_fdfiles` is **funsetownlst**;
  shared SIGIO lock mtx = `0x83BC1E70`.

## VERDICT TABLE
| crfree site | cred freed | owner ref | paired hold | verdict |
|---|---|---|---|---|
| fsetown 0x809399e0 | sigio->sio_ucred (+24) | the sigio (private +1) | crhold(td_ucred) in-fn | **SAFE** (balanced per-sigio; double-register race = wrong primitive) |
| funsetown 0x80939710 | sigio->sio_ucred (+24) | *sigiop | crhold in fsetown | **SAFE** (idempotent per location under SIGIO_LOCK) |
| funsetownlst 0x80939840 | sigio->sio_ucred (+24) | proc/pgrp sigiolst | crhold in fsetown | **SAFE** (single-free per sigio; SIGIO_LOCK-serialized vs funsetown) |
| kqueue_drain 0x8051d9a0 | kq->kq_cred (+240) | kqueue struct | crhold(td_ucred) @ kqueue(2) | **SAFE** (KQ_CLOSING flag + kq_refcnt + fp f_count) |
| fdrop 0x80939110 | fp->f_cred (+16) | struct file | crhold in falloc (below) | **SAFE in-cluster** (f_count==0 panic-guard; needs separate f_count underflow) |
| umtx_shm_reg_cleanup_list 0x80588540 | ushm_reg->ushm_cred (+64) | the reg | crhold @ reg create | **SAFE** (steal-under-lock drain + sentinel-gated single enqueue) |

**No BUG for the cred double-free / refcount-underflow goal in this cluster.**

---

## 1. SIGIO cluster — fsetown / funsetown / funsetownlst  (PRIME TARGET)

`struct sigio` (M_sigio, 0x28): +0 sio_u(proc/pgrp), +8 sle_next, +16 sio_myref,
**+24 sio_ucred**, +32 sio_pgid. Each sigio owns ONE private `crhold(curthread->td_ucred)`,
taken in `fsetown` before any lock, released exactly once when that sigio is freed.

**fsetown (0x809399e0)** matches stock FreeBSD `fsetown` exactly:
- malloc sigio; `sio_ucred = crhold(td_ucred)`; `sio_myref = sigiop`.
- `sx_slock(proctree)`; pfind/pgfind + session/jail check (`v12+... == curcred->cr_prison`).
- `funsetown(sigiop)` removes+frees the OLD owner (and its cred) under SIGIO_LOCK.
- insert new sigio into proc->p_sigiolst (+864) / pgrp->pg_sigiolst (+32) under proc/pgrp mtx;
  pid>0 path also re-checks P_WEXIT (`*(proc+177)&0x20`) and bails to fail if exiting.
- `SIGIO_LOCK; *sigiop = sigio; SIGIO_UNLOCK` (LABEL_11).
- fail path (LABEL_14): `crfree(sio_ucred); free(sigio)` — reached only when the sigio was
  NEVER inserted/published (pfind fail=ESRCH, jail mismatch=EPERM, P_WEXIT=ESRCH). Free-once. Balanced.

**funsetown = filedesc_unlink_fdfile_entry (0x80939710):** `SIGIO_LOCK; v2=*sigiop;
if(!v2){unlock;return;} *sigiop=0; *sio_myref=0;` unlink from proc/pgrp list (under proc/pgrp
mtx held inside SIGIO_LOCK); `SIGIO_UNLOCK; crfree(v2->sio_ucred); free(v2)`. Idempotent per
location: once `*sigiop` is NULLed under SIGIO_LOCK, a racing funsetown sees NULL and no-ops.

**funsetownlst = filedesc_close_all_fdfiles (0x80939840):** walks proc->p_sigiolst (or pgrp
list); per node under SIGIO_LOCK: `*sio_myref=0`, unlink, `SIGIO_UNLOCK; crfree(sio_ucred);
free; SIGIO_LOCK; reload head`. Single crfree per sigio.

### Double-free analysis for the CRED refcount
Both free paths NULL the shared location (`*sigiop` / `*sio_myref`) and unlink under the SAME
SIGIO_LOCK before releasing it to crfree/free. Ownership of a given sigio therefore falls to
exactly one path:
- funsetown grabs SIGIO_LOCK first → NULLs `*sigiop`, unlinks from the proclist → a later
  funsetownlst reloads the head and no longer sees it.
- funsetownlst grabs SIGIO_LOCK first → NULLs `*sio_myref (==*sigiop)`, unlinks → a later
  funsetown sees `*sigiop==NULL` and no-ops.

**Double F_SETOWN race (upstream r367588 shape — already catalogued, id e430789bc447bb3e):**
two threads fsetown the same fp. Because `funsetown` happens, then the new sigio is inserted
into the proclist (publish A), then `*sigiop` is set (publish B), the window between the dropped
SIGIO_LOCK (after funsetown) and the re-grab (publish B) lets both insert, leaving one **orphaned
record** on the proclist. Consequence: when the orphan is later funsetownlst'd it does
`*sio_myref = 0` — a NULL write into `fp->f_sigio` (or a reused fp slot). Each sigio still owns a
private cred freed exactly once. **No cred refcount underflow.** Primitive = controlled NULL
write, not a cred UAF — matching the prior "only clears pointers" assessment; this cred-focused
re-analysis confirms it is the wrong primitive for cap-62.

**Close vs F_SETOWN race:** F_SETOWN holds an fp reference (fget) across fsetown, so close's
funsetown cannot run on the same live fp concurrently; and even if both reach funsetown(sigiop),
SIGIO_LOCK gives single-free. **No double crfree.**

Verdict: **SAFE** for cred-UAF (real r367588 bug present but yields NULL-write only).

## 2. kqueue_drain (0x8051d9a0) = kqueue close/drain
Re-entrancy guarded: entry locks kq_lock (+24), checks `KQ_CLOSING` bit `*(kq+176)&0x10` →
returns if set; else sets it and `++kq_refcnt(+32)`, waits while refcnt>=2. Teardown:
`funsetown(&kq->kq_sigio @ +160)` [standard sigio, §1], then `crfree(kq->kq_cred @ +240)` once,
`free(kq)`. kq_cred is a private `crhold(td_ucred)` taken at kqueue(2) creation; freed once.
Double-drain blocked by KQ_CLOSING + kq_refcnt, and by the fp f_count (one last close).
Verdict: **SAFE**.

## 3. fdrop = fdesc_release_last_ref (0x80939110)
Entry: `if (fp->f_count(+40) != 0) panic("fdrop: count %d")`. Then CFI-checked `fo_close`,
`crfree(fp->f_cred @ +16)`, free fp (M_filedesc 0x8278EFF0), release budget.
**Pairing:** `falloc_noinstall 0x8093a5e0` and `fdesc_alloc_file_budget 0x8093a930` both init
`fp->f_count=1` (`*(fp+40)=1`) and `fp->f_cred = crhold(td_ucred)` (`*(fp+16)`). The aio caller
and ordinary close use `atomic_fetchadd(f_count,-1)==1` → call fdrop, so only the 1→0 transition
frees. Double crfree(f_cred) would require a double-fdrop, i.e. an **f_count refcount underflow** —
not evidenced in any body here; the panic-guard turns a genuine double-fdrop into a panic, not a
silent double-crfree. Verdict: **SAFE within this cluster.** (A file f_count underflow elsewhere —
dup/close/SCM_RIGHTS path — would convert to a cred double-free via this crfree; flag for the
fd-refcount auditor, out of this cluster's evidence.)

## 4. umtx_shm_reg_cleanup_list (0x80588540) = deferred-free taskqueue drain
Steals the entire global deferred list (head `0x81CDDC30`, tail `0x81CDDC38`) under umtx-shm lock
`0x836A0CB8`, NULLs the head, unlocks, then per reg: dec uidinfo umtxcnt, **crfree(reg->ushm_cred
@ +64 = v7[8])**, `shm_range_lock_release(v7[9])`, `uma_zfree(ushm_reg_zone 0x836DCCD0, reg)`.
Steal+NULL under lock ⇒ a concurrent drainer gets an empty list ⇒ **single drain**.

**Enqueue gating (both producers):**
- `umtx_shm_unlink_reg 0x80586900` (callers thr_exit 0x806412c0, proc_exit 0x80e13100): early
  returns if `reg_key a1[189] == -1`; removes reg from the per-object hash chain under chain lock
  `(obj+hash+64)`, sets `reg_key = -1` (dead sentinel), then enqueues to the object free list.
- `umtx_shm_unlink_mapping 0x80589890` (caller `umtx_op_dispatch_table_lookup` = the
  **sandbox-reachable** `__umtx_op(UMTX_OP_SHM)` dispatcher): matches `reg->key v21[3] == userkey`,
  chain-removes, sets `v21[3] = -1`, enqueues.

Both set the dead sentinel under the chain lock before enqueue, so a second unlink finds
`key == -1` (no chain match / early return) → **single enqueue → single crfree**. Verdict: **SAFE**.

---

## Reachability (all reachable from an unprivileged game/WebKit sandbox)
- `fcntl(F_SETOWN)` / `ioctl(FIOSETOWN)` on socket/pipe/kqueue → fsetown.
- `close`/`dup2`/exit → fdrop + funsetown/funsetownlst.
- `kqueue()` + `close` → kqueue_drain.
- `__umtx_op(UMTX_OP_SHM, UMTX_SHM_DESTROY)` → umtx_shm_unlink_mapping → cleanup_list.
Reachability is not the limiter; every path is cred-balanced.

## Bottom line
Zero cred double-free / refcount-underflow in the fd/file/kqueue/umtx-shm cluster. The only real
defect (SIGIO double-register, r367588) is already known and gives a NULL-pointer write, not a
controllable cred reclaim. The sole theoretical cred-DF lever here is a **struct file f_count
underflow** feeding fdrop's `crfree(f_cred)` — not evidenced in these bodies; recommend it as the
next target for whoever audits dup/close/SCM_RIGHTS fd refcounting.
