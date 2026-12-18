# fd-audit: fget / ref-acquire family (f_count hold/drop contract)

Scope: every lookup primitive that returns or consumes a held `struct file`
(f_count @ fp+0x28, f_cred @ fp+0x10). Hunt = a path that returns a usable fp
**without** taking the +1 (caller later fdrops → underflow), or that
double-drops while a reference survives.

Verdict: **SAFE across the entire cluster.** No unheld-fp return, no missing
hold, no double-drop. All functions share one canonical lockless acquire loop;
every error exit either never took the ref or drops exactly the ref it took;
every success either hands out the held fp, hands out a freshly-ref'd vnode and
drops the file, or consumes the +1 by installing fp into an fd slot.

## The canonical acquire loop (fp = fd-table slot)
```
read c = f_count(fp+40); if c==0 -> file dying, reload slot, retry
CAS f_count c -> c+1                     // the +1 hold
reload slot; if slot != fp -> drop(-1)+fdrop-if-last, retry   // revalidate
if f_ops == badfileops(0x82445EE8) -> drop(-1)+fdrop-if-last, return EBADF
<rights/type check> fail -> drop(-1)+fdrop-if-last, return err
success -> *out = fp (ref held)  |  or consume/convert ref
```
The revalidation drop is correct: it releases the ref it *just* took, then
retries; it never drops a ref it didn't take.

## Per-function verdict

| VA | name | kind | hold-on-success invariant | verdict |
|----|------|------|---------------------------|---------|
| 0x8093bd70 | fd_table_lookup_ref_entry | core, returns held fp | `*a3=fp` with +1; all 4 early returns (null tbl / fd OOB / null slot / retry-exhaust) took no ref; badfileops + rights-fail drop the ref | SAFE |
| 0x8093a130 | fdesc_fget_wrapper | thin: `lookup_ref_entry(...,a4=0)` | a4=0 => rights check bypassed, success path only | SAFE |
| 0x8093bed0 | fd_table_get_file_shared | thin: a4=1 | delegates | SAFE |
| 0x8093bef0 | fd_table_get_file_exclusive | thin: a4=2 | delegates | SAFE |
| 0x8093bea0 | fd_table_get_file_with_errno | thin: a4=0 + sets `*a4=1015` | delegates; errno store is non-ref | SAFE |
| 0x80939230 | fdesc_lookup_acquire_ref | core, returns held fp | `*a4=fp` with +1; revalidate-mismatch and dying-file paths drop/skip correctly | SAFE |
| 0x8093bf10 | fd_table_get_file_object | fd->vnode | takes file +1, `vnode_ref_acquire(fp+24)`, then **drops file ref**; returns vnode held | SAFE |
| 0x8093c130 | fd_table_get_file_handle | fd->vnode (rights 0x40000) | same convert-and-drop: vnode ref held, file ref dropped | SAFE |
| 0x8093c050 | fd_table_get_file_info | lock-held fd->vnode+meta | reads fp with **NO file ref** (caller holds fd-table lock), `vnode_ref_acquire` the vnode, copies fde rights/flags; never touches f_count | SAFE (see note) |
| 0x8093a140 | fdesc_fget_checked_file | fpathconf-style query | take +1, read f_type/flags into `td+1032` (returns 200112/512/_PC values), drop ref on every exit; fp never handed out | SAFE |
| 0x8093c2d0 | fd_table_dup_entry_lookup | fcntl(F_SETFD/F_SETFL)-style | take +1, dispatch fo op, drop ref on every exit (success/badfileops/type!=1); fp never handed out | SAFE |
| 0x80939eb0 | fdesc_get_file_object_lookup | fstat-by-fd | take +1, CFI-checked `fo_stat`(fp_ops+48)->120B buf, drop ref, then copyout; fp never handed out | SAFE |
| 0x8093ca00 | proc_table_lookup_and_ref | cross-proc dup (fdescctl) | take file +1 under src sx-lock, fdalloc in my table: **success installs fp into new slot (consumes the +1, no drop); fail drops the +1** | SAFE |
| 0x8093ae00 | filedesc_ref_acquire | filedesc (not file) | `+52`-refcnt++ of process fd table in fork; not a `struct file` | N/A |

## proc_table_lookup_and_ref — the only two-object path, verified in asm
Two independent refcounts: source filedesc `fdp+0x38` (held at entry via
`_InterlockedAdd(fdp+56,1)`, released by `proc_ref_release` on every exit) and
the file `fp+0x28`.

- `_InterlockedAdd(fp+40,1)` takes the file +1 while holding the src fd-table
  sx-lock (so no lockless revalidate needed — the slot can't free under us).
- `fdalloc` (0x809392e0) then runs under my table's sx-xlock.
- **fdalloc fail** (`eax!=0`): `0x8093cb59 lock xadd dword [r15+0x28], -1` then
  `cmp eax,1 / call 0x80939110 (fdrop)` — exactly one decrement of the same file
  r15 we incremented; snapshot cleaned, fdp released. No leak, no double.
- **fdalloc success** (`jz 0x8093cc09`): `mov [rax + fd*48 + 8], r15` installs fp
  into `fde_file` with **no xadd on f_count** — the earlier +1 becomes the new
  fd's reference. Rights/flags moved from the snapshot (`v44`) then bzero'd;
  fdp released. Correct hand-off.

r15 == fp throughout; the decrement and the install target the same object.
Hex-Rays and raw asm agree.

## Reachability
Return-held-fp cores feed kqueue (kqueue_knote_attach_filter / filter_ioctl /
fd_knote_lookup), aio (aio_queue_process_request / lookup_entry /
aiomtx_request_submit_setup), ioctl (kern_ioctl), sysctl, ksem, vfs
read/write/ioctl, mmap-of-fd (vm_map_entry_mmap_lookup_and_clone), select,
fsync, futimes, copy_file_range — all unprivileged-reachable. But every caller
receives a properly held fp and the shared loop guarantees the hold, so none of
these yields an underflow.

`proc_table_lookup_and_ref` and `fd_table_dup_entry_lookup` sit under
`kern_fdescctl_dispatch` (j_* thunks) and both gate on
`gbase_ioctl_dispatch_request_from_dev(a1,683)` (a priv/cap check) before any
ref work — GATED at entry, and ref-correct regardless.

## Note (out of f_count mandate — flagged, not a bug here)
`fd_table_get_file_info` (0x8093c050) reads the fp and dereferences its vnode
with **no f_count ref**, trusting an external fd-table lock, and bounds with
`fd <= fdt[+0x28-dword]` (a `<=`, where the other primitives use `<` vs
`*fdt_array`). Its sole caller is `smi_cl45_transfer` (0x808013c0). If that
caller ever invokes it without the fd-table lock held, the lockless fp read
could race a concurrent close/free (read-of-freed + vnode ref on freed memory).
This is a lock-discipline / OOB-read concern, **not** an f_count underflow, and
depends entirely on the one caller's locking — outside this cluster's mandate.
No decrement path exists here, so it cannot drive the cred-slot reclaim we want.

## Bottom line
The fget/ref-acquire family is a clean, uniform implementation of FreeBSD's
`fget_unlocked` discipline. The known slip points for this class — a lookup that
forgets the hold, or an error path that drops a ref it never took — are **absent**.
No BUG. The f_count underflow lead is not in this cluster; pursue it in the
drop/close callers (double-fdrop races, SCM_RIGHTS/unp_gc, dup2-vs-close) rather
than the acquirers.
