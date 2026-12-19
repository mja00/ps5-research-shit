# fd-audit: syscall wrappers that fdrop (error-path double-drop / drop-after-install)

Agent: FdSyscallDrops. Scope: fd-CREATING / fget-and-drop syscall wrappers from fdrop's
caller set, hunting a `struct file` f_count underflow / double-fdrop / drop-after-install
that frees a file (and `crfree(f_cred)`) while a reference survives.

Kernel: `14.22/kernel.elf`.
f_count @ fp+0x28 (40); drop = `atomic_fetchadd(f_count,-1); if(old==1) fdrop(fp)`
(`fdesc_release_last_ref` 0x80939110).

## LINCHPIN (verified first — every socket/pipe verdict depends on it)

`fdesc_falloc_install_file[_ex]` (0x8093a500 / 0x8093a850) =
  `falloc_noinstall` (f_count=1)  →  `fdesc_alloc_slot_install` (0x8093a6e0).
`fdesc_alloc_slot_install` body:
```
_InterlockedAdd((signed __int32*)(a2 + 40), 1u);   // fhold -> f_count = 2
*(_QWORD*)(fdt + 48*fd + 8) = a2;                   // install fp into slot
```
So an installed socket/pipe file has **f_count = 2: one ref for the fd-table slot,
one "returned" ref handed back in *fpp.** This is FreeBSD `_finstall` exactly. The
syscall's post-install drop releases the *returned* ref (2→1); the fd keeps its ref.

`mp4t_fdl_release_slot` (0x8093b870) = Sony's **fdclose**. Verified body:
locks fd table, `if (fdt[fd].fp != a2) { unlock; return; }` (slot-match guard — **no-op
if the slot was replaced/closed**), else clears slot + bitmap, unlock, then
`fetchadd(a2+40,-1); if(old==1) fdrop(a2)`. It drops the slot's ref exactly once and
only when the slot still points at the passed fp → an fd-replace race cannot double-drop.

These two facts make the whole cluster's "falloc→install→error-undo" accounting safe.

---

## Per-syscall verdict

### kern_socket 0x80738910 — **SAFE**
`fdesc_falloc_install_file_ex(&fp,&fd)` → f_count=2.
- gc_cred_port_attach fail: `mp4t_fdl_release_slot(fp,fd)` (2→1, removes fd) → falls into
  the common `fetchadd(fp+40,-1)` (1→0, free). 2 drops / 2 refs. ✓
- success: finit + common drop of returned ref (2→1), fd keeps ref. ✓

### sys_socketex 0x80738b00 — **SAFE**
Same shape. Both error paths — gc_cred fail **and** copyinstr fail (after finit) — take the
`release_slot` branch then the common drop (`LABEL_16`). File is finit'd on the copyinstr
path, so release_slot's fdrop runs soo_close; still exactly 2 drops. ✓

### kern_accept4 0x80739890 — **SAFE**
`fdesc_falloc_install_file_ex(&v77,&v74)` → accepted socket fp f_count=2.
- every error path: `mp4t_fdl_release_slot(v77,v74)` (LABEL_37, 2→1) then LABEL_42
  `fetchadd(v77+40,-1)` (1→0, free). The `so_proto_detach` error after finit also funnels
  through LABEL_37→LABEL_42 = 2 drops. ✓
- success: `*a6 = v77; v77 = 0;` **transfers** the returned ref to the caller, then
  LABEL_46 drops only the listening-socket fget (v67). ✓ v77 zeroed ⇒ LABEL_42 skipped.

### sys_accept4_copyio 0x8073a070 — **SAFE**
Receives the accepted fp via `&v29` (the extra returned ref). copyout name/addr; then
**unconditionally** `fetchadd(v29+40,-1); fdrop` = release of that single returned ref.
On copyout failure it additionally `mp4t_fdl_release_slot(v29,td_retval_fd)` first
(removes the installed fd, 2→1), then the common drop (1→0, free). ✓ No path drops twice
on the same ref.

### sys_socket_fd_lookup_accept 0x807397c0 — **SAFE** (misnamed: this is `listen()`)
`vfs_vnode_lookup_by_dev_handle(&fp)` (fget, +1) → `so_proto_dispatch_slot72` (so_listen) →
single `fetchadd(fp+40,-1); fdrop`. One fget, one drop, no install. ✓

### sys_socketpair_create_fds 0x8073a6e0 — **SAFE**
Two sockets (gc_cred ×2), two `fdesc_falloc_install_file_ex` (fp1=v51, fp2=v50; each
f_count=2).
- falloc2 fail (LABEL_7): release_slot(fp1)+drop(fp1) frees fp1 (not yet finit'd → no socket
  close); LABEL_10 soclose(sock2), LABEL_12 soclose(sock1). Each socket closed once. ✓
- so_proto connect fail (LABEL_17): release_slot(fp2)+drop(fp2) → fall to LABEL_7 →
  release_slot(fp1)+drop(fp1) → sockets soclose'd once each. fps not finit'd → fdrop
  doesn't close sockets. ✓
- success: finit both, drop both returned refs (2→1 each), copyout the two fds. copyout
  fail → `kern_close(fd1); kern_close(fd2)` (closes the installed fds, drops their refs).
  The copyout-fail window where fds are briefly user-visible is the known-benign FreeBSD
  socketpair behavior, not an f_count underflow. ✓

### kern_pipe 0x80a122c0 — **SAFE**
Alloc rpipe/wpipe pair; `fdesc_falloc_install_file(&fp1,&fd1)` (f_count=2), finit(fp1,rpipe),
`fdesc_falloc_install_file(&fp2,&fd2)` (f_count=2).
- falloc1 fail: no file → teardown both pipe objects. ✓
- falloc2 fail: `release_slot(fp1,fd1)` (2→1) + `fetchadd(fp1+40,-1)` (1→0, free rpipe) +
  `pipe_lk_close_teardown(wpipe)` (wpipe never got a file). ✓
- success: finit(fp2,wpipe), drop fp2 returned ref (2→1), store fd2, drop fp1 returned ref
  (2→1). Both fds keep their refs. ✓

### kern_sendfile 0x80a41e70 — **SAFE**
`vfs_vnode_lookup_by_dev_handle(&v179)` fget's the **source** file (+1). **Exactly one**
fdrop instruction in the entire 968-line body (line 945): `if (v22!=0){fetchadd(v179+40,-1);
if==1 fdrop(v179);}`, guard v22 set to f_data whenever the fget succeeded. One fget, one
guarded drop, no install. Socket fp is owned by the caller (sys_sendfile). Structurally
cannot double-drop. ✓

### kern_connectat 0x8073a2e0 — **SAFE** (name fine; the nearby `finit` belonged to
kern_file_open_noinstall in the shared dump, not to this function)
`vfs_vnode_lookup_by_dev_handle(&v35)` fget's the socket (+1) → connect logic → single
LABEL_38 `fetchadd(v15+40,-1); fdrop`. One fget, one drop, no new fd. ✓

### kqueue_knote_attach_filter 0x8051ac90 — **SAFE** (classic knote double-fdrop checked)
`fdesc_fget_wrapper(&v82)` fget's the **target** file (+1) per EV loop iteration.
- EXISTING knote found (modify/EV_DELETE): the fresh fget v82 is dropped once at LABEL_55
  (`if(v82!=0)`); the existing knote keeps its own kn_fp. Two distinct refs, two distinct
  drops. ✓
- NEW knote (LABEL_63): `kn->kn_fp (v77+96) = v82; v82 = 0;` **transfers** the ref and
  zeroes the source so LABEL_55 is skipped. Then exactly one of:
  - bg_return_slot fail: explicit `fetchadd(kn_fp+40,-1)` + `kn_fp=0`. ✓
  - filt_attach fail: `knote_detach_and_free(v77)` drops kn_fp once. ✓
  - success: ref lives in kn_fp; dropped later at knote teardown. ✓
- every intermediate error (table_grow fail L132, flux-wait L46) does `fetchadd(v82+40,-1)`
  **then `v82=0`** before looping/continuing → LABEL_55 never re-drops. ✓
No path drops the same ref twice; the fget↔kn_fp transfer always zeroes the stale pointer.

### knote_detach_and_free 0x8051cd20 — **SAFE**
kn_fp drop is guarded by the fd-filter flag and self-zeroing:
`if (**(a1+104)!=0){ fetchadd(*(a1+96)+40,-1); if==1 fdrop(kn_fp); *(a1+96)=0; }`.
Drops kn_fp at most once; zeroing kn_fp makes a second detach a no-op (double-detach safe).
Non-fd filters (timer/signal/user) hold no kn_fp. ✓

### kqueue_fd_knote_lookup_and_call 0x8051d370 — **SAFE**
`fdesc_fget_wrapper(&v23)` fget's the **kqueue** fd (+1) → DTYPE_KQUEUE check →
`kqueue_knote_attach_filter` → single `fetchadd(v23+40,-1); fdrop`. One fget, one drop; the
target-file ref is handled (transferred) inside attach_filter. ✓

### kern_file_open_noinstall 0x80591e70 — **SAFE + GATED (not sandbox-reachable)**
`falloc_noinstall` (f_count=1, no fd). Error → single drop (1→0, free). Success → post-open
fo_ioctl; on its failure single drop; else returns fp with its one ref to the caller.
No install, no double-drop. **Callers are all privileged in-kernel openers** (pfsctl_ioctl,
fttrm_*, pfs_*, apr_*, bfs_license_*, dfu_*, ipmimgr) — none in the unprivileged syscall
set, so unreachable from the game/WebKit sandbox.

---

## Verdict for the cluster: NO BUG

Every fd-creating wrapper here preserves the two FreeBSD invariants intact after Sony's
refactor:
1. **Install takes its own ref** (`fdesc_alloc_slot_install` fhold → f_count=2), so the
   post-install "returned ref" drop never underflows the fd's ref.
2. **A transferred ref always zeroes its source pointer** (accept `v77=0`; knote
   `v82=0`/`kn_fp=0`) so the fallthrough/teardown drop is skipped — no same-ref double-drop.
3. **Error undo uses the slot-matched `mp4t_fdl_release_slot` (fdclose)**, which no-ops if
   the fd slot no longer points at the fp → even an fd-replace race degrades to a leak, not
   a double-free.

No reachable path in {kern_socket, sys_socketex, kern_accept4, sys_accept4_copyio,
sys_socket_fd_lookup_accept, sys_socketpair_create_fds, kern_pipe, kern_sendfile,
kern_connectat, kqueue_knote_attach_filter, knote_detach_and_free,
kqueue_fd_knote_lookup_and_call, kern_file_open_noinstall} drops f_count without a matching
hold, drops it twice while a reference survives, or installs an fd without taking the ref.
The f_count underflow lever is NOT present in this cluster.
