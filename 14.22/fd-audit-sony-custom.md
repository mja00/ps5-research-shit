# 14.22 fd audit — SONY-CUSTOM fd machinery cluster

Scope: Sony-added fd duplication/cloning/release + WebKit-reachable shm_open.
Target bug class: f_count underflow / double-fdrop / install-without-hold → indirect cred/file UAF.
Key offsets confirmed: **f_count @ fp+0x28 (40)**, **f_type @ fp+0x20 (32)**, f_ops @ fp+0x08, f_data/vnode @ fp+0x18 (24), cap/rights array ptr @ fde+0x20 (32). fd table (p_fd) reached as `*(*(td+8)+72)`; 48-byte fdescent entries, file ptr at entry+8, nfiles/lastfile at p_fd+40, freefile at p_fd+44, bitmap at p_fd+32, sx lock at p_fd+64.

Result: **NO BUG. Entire cluster is refcount-balanced.** One benign divergence from stock noted (clone uses raw `fhold`, teardown uses `closef`) — does not affect f_count accounting.

---

## Reference-accounting ground truth (verified bodies, not DB names)

- **`fdesc_alloc_slot_install` 0x8093a6e0** (the real `finstall`): after `fdalloc` succeeds it does `_InterlockedAdd(fp+40, +1)` then writes `slot[fd].file = fp`. So **install takes one fhold**. Therefore after `fdesc_falloc_install_file`, `f_count = 2` (1 from `falloc_noinstall`, +1 from install): one for the slot, one returned to the caller.
- **`falloc_noinstall` 0x8093a5e0** → fp with f_count = 1 (standard).
- **`fdesc_falloc_install_file` 0x8093a500 / `_ex` 0x8093a850**: on install-FAIL does one `fetchadd(fp+40,-1)==1→fdrop` (frees the single ref). On success, if caller passed a result ptr it RETURNS the held ref (f_count stays 2); if not, it drops the returned ref itself. Balanced.
- **`closef` 0x8093b670**: does POSIX-lock/fsync cleanup (only when `f_type==1` vnode + td!=0) then **exactly one** `fetchadd(fp+40,-1)==1→fdrop`. One f_count drop.
- **`fdesc_release_last_ref` 0x80939110** (fdrop): entry guard `if (*(fp+40)!=0) panic`; does fo_close + `crfree(f_cred@fp+0x10)` + free. Only the drop-site's `old==1` path reaches it.

---

## Per-function verdict

### `kern_fdescctl_dispatch` 0x80937b80 — SAFE
Inlined `kern_fcntl` (reached via `j_vfs_fdesc_ioctl_dispatch` → fdescfs/`fcntl`/`ioctl`). Cases 0/10/19/20 route to `kern_dup`; all other cases (1-16) are the hand-inlined **`fget_unlocked`**: CAS `+1` on `f_count@40`, re-read the slot, if the slot pointer changed drop (`fetchadd(-1)==1→fdrop`) and retry, else operate (fo_ioctl/fo_fcntl via CFI-checked `*(f_ops+24)`) and finally drop exactly once. Traced every branch of the complex case 4 (two fo_ioctl calls + restore-on-error) and case 11-16 (vnode offset/lock, fdesc_lookup_acquire_ref second-handle): **each case = one hold, one drop on every path (success, early-return, error, CFI-fail)**. No double-drop, no missing hold.

### `fdesc_alloc_slot_install` 0x8093a6e0 — SAFE (and the lynchpin that makes falloc callers correct)
Install = fhold + slot write under `sx_xlock(p_fd+8)`. Confirms every falloc user's "2 refs after install" invariant.

### `mp4t_fdl_release_slot` 0x8093b870 — SAFE (Sony `fdclose`, race-safe)
Universal fd-slot teardown; callers = kern_socket, sys_socketex, kern_accept4, sys_accept4, **sys_socketpair**, **m_dispose_extcontrolm (SCM_RIGHTS disposal)**, kern_pipe, sce_web_core_shm_open, physhm_open, sys_sem_open, proc_fork_create_child.
Body: `sx_xlock(p_fd+64)`; **`if (slot[fd].file != fp) { unlock; return; }`** — the FreeBSD race guard. Only if the slot STILL points at fp does it clear the slot, free the cap array, fix the bitmap/freefile/lastfile, unlock, then `fetchadd(fp+40,-1)==1→fdrop`. A racing `close(fd)`/`dup2` that already cleared/replaced the slot makes this a no-op → **no double-drop**. This closes the one obvious attack (falloc-error path racing a concurrent close on the just-installed fd): the caller's own `fetchadd` handles the surviving ref, release_slot bails.

### `sce_web_core_shm_open_handler` 0x80a1ce60 — SAFE (WebKit-reachable)
Reached via `j_sceWebCore_shm_open_handler` (sandbox-reachable shm_open; enforces `/SceWebCore/` name prefix for the web jail). Flow: `fdesc_falloc_install_file(&fp,&fd,0x100000)` (f_count=2). SHM_ANON (`path==(char*)1`) and named paths both converge: success → `finit(fp,...)` + one `fetchadd(fp+40,-1)` (drop the returned ref, slot keeps 1, fd returned in `td+129*8`); **every** error path (bad mode, copyinstr fail, jail-prefix violation, EEXIST/ENOENT, bad access bits) → `mp4t_fdl_release_slot(fp,fd)` (removes slot ref) + `fetchadd(fp+40,-1)==1→fdrop` (removes returned ref) ⇒ exactly 2 drops for 2 refs on every error. The shm backing object (`shm_dict_insert`, `_InterlockedAdd(shm+16,1)`) is a separate refcount, independent of the file. No install-without-hold, no double-drop.

### `dmem_fdl_clone_proc_entries` 0x8093ae50 — SAFE (clone takes +1 per copied entry)
Callers: `filedesc_replace_fdtable_shared`, `proc_fork_create` (fork/exec COW of p_fd).
`filedesc_copy_table(src,1)` first allocates an **empty** filedesc sized to src — it copies **no file entries** and holds only the cwd/root/jdir **vnode** refs (`vnode_ref_acquire` ×3), not files. The clone loop then, for each src fd whose file is DMEM-flagged (`*(*(file+8)+120) & 1`), copies the 48-byte fde into the new table, deep-copies the cap array via malloc+bcopy, and does **one** `_InterlockedAdd(file+40, +1)` (fhold) + sets the dest bitmap bit. Non-DMEM files are not placed in the cloned table (so nothing to drop for them later). **One hold per cloned entry.**

### `filedesc_copy_table` 0x8093ab60 — SAFE
`fdcopy`-equivalent: allocate filedesc, init locks/bitmap, grow to source size (arg `a2`), `vnode_ref_acquire` the 3 directory vnodes. Holds no file refs. The `a2` arg is "grow-to-size", not "copy-entries".

### `mp4t_fdl_dump_process_info` 0x8093b000 — SAFE
Callers: `filedesc_replace_fdtable_shared`, `proc_exit`, `proc_fork_create_child`. Two refcounted objects: p_fd (refcount @ p_fd+52) and an owner/sync-coordination ctx at proc+80 (state@+0, waiters@+4, "fdlhold" sleep). Per-file sync loop: `fhold(+1)` → unlock → `vfs_fsync_dispatch` → relock → `fetchadd(-1)==1→fdrop` — the hold spans the unlock window, balanced. Table-refcount teardown: `fetchadd(p_fd+52,-1)==1` → clear 3 vnodes (`vnode_put_lock_shared`) → `mp4t_fdl_free_table(td, p_fd, mode=1)`. Owner-ctx state machine serializes concurrent dumps via the `*(v8)==1` "in progress" flag + sleep.

### `mp4t_fdl_free_table` 0x8093b390 — SAFE (one drop per entry)
Iterates all fds (0..lastfile, 48-byte stride). Per present file: free cap array, bzero fde, then **mode `a3!=0` → `closef(file)`** else **`fetchadd(file+40,-1)==1→fdrop`** — **exactly one f_count drop per entry**, matching the one fhold the clone took. Then frees the fd-array/bitmap backing and, if `p_fd+56 < 2` or its refcount hits 0, frees the filedesc via the uma bucket. Balanced.

### `mp4t_fdl_release_handles` 0x8093b340 / `mp4t_fdl_set_owner_ctx` 0x8093b320 — SAFE
exec-only (`kern_execve_image_activate`). release_handles drops the 3 dir vnodes then `mp4t_fdl_free_table(mode=0)` (fdrop path). set_owner_ctx = `mp4t_fdl_dump_process_info` then `proc->p_fd(+72) = new`. No file-ref manipulation of their own.

### `mp4t_fdl_cleanup_entries` 0x8093b500 — SAFE
exec-only. Loops fds **0/1/2** only; for each that is a vnode (`f_type==1`) with vnode flag `*(f_data+457)&1`: under `sx_xlock(p_fd+64)` does `knote_fdclose`, frees cap array, bzero + **clears slot** (`slot=0`), fixes bitmap/freefile/lastfile, unlock, then one `closef(file)`. Slot cleared before closef, so closef only drops the ref — correct fdclose, no double-drop.

---

## Clone↔teardown balance (the core question)

| Site | Hold | Drop |
|---|---|---|
| falloc + install | `falloc_noinstall`(=1) + `alloc_slot_install`(+1) ⇒ 2 | caller: finit→1 drop (success) OR release_slot+fdrop→2 drops (error) |
| DMEM fd COW | `dmem_fdl_clone_proc_entries`: +1 per copied entry | `mp4t_fdl_free_table`: −1 per entry (closef mode1 / fdrop mode0) |
| exec std-fd close | — | `mp4t_fdl_cleanup_entries`: 1 closef per closed fd0/1/2 |

Every hold has exactly one matching drop; every drop site either guards on slot==fp (release_slot) or runs under the p_fd sx-lock with the slot already private (free_table/cleanup). No path drops without a prior matching hold; no path drops twice while a reference survives.

## Benign divergence (not a bug, logged for completeness)
The DMEM clone takes a **raw `fhold`** (`_InterlockedAdd(+1)`), but teardown via `mp4t_fdl_dump_process_info`→`mp4t_fdl_free_table(mode=1)` releases with **`closef`**, which performs fo advisory-lock / fsync cleanup as if the ref were a descriptor "open". f_count accounting is still exactly +1/−1 (closef drops one). The only effect is closef may run POSIX-lock cleanup on a file the cloned table holds by raw ref; this is idempotent lock bookkeeping, **not** an f_count UAF. No exploitable primitive.

## Reachability summary
- `fcntl`/`ioctl` on fdescfs → kern_fdescctl_dispatch (SAFE).
- `socket`/`socketpair`/`accept(4)`/`pipe`/`shm_open`/`sem_open`/`mmap`/SCM_RIGHTS disposal → falloc_install + release_slot (SAFE, race-guarded fdclose).
- WebKit sandbox `shm_open("/SceWebCore/…")` → sce_web_core_shm_open_handler (SAFE).
- `fork`/`execve`/`exit` → dmem_fdl_clone + mp4t_fdl_dump/free/cleanup (SAFE, balanced COW).

**Cluster verdict: SAFE. No reachable f_count underflow, double-fdrop, or install-without-hold in the Sony-custom fd machinery.**
