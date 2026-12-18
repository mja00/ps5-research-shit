# fd-audit: SCM_RIGHTS fd passing + unp garbage collector (14.22)

Agent: ScmRightsUnpGc. Date: 2026-12-12. Scope: the `struct file` f_count (fp+0x28) lifecycle for
SCM_RIGHTS over AF_UNIX: internalize (sendmsg), externalize (recvmsg), dispose (flush/close/error),
unp_gc (cycle collector), plus kern_recvit's `m_dispose_extcontrolm`.

**Bottom line: SAFE. No f_count imbalance. Every fhold has exactly one matching drop on every path,
including partial-failure unwinds, GC-vs-recv/close races and teardown. Sony's code is FreeBSD 11
`uipc_usrreq.c` with three later upstream fixes backported (internalize error unwind, MSG_PEEK
SCM_RIGHTS suppression, `m_dispose_extcontrolm` in kern_recvit). Two leak-only paths exist (as in
upstream). Each leaked ref also leaks a 48-byte `filedescent`. Wrapping the unchecked 32-bit f_count
would take at least 192 GiB of kernel heap, so it cannot be done.**

All VAs are full 64-bit, 14.22. Names were recovered here. Many DB names in this region are WRONG (see
the "DB name" column). The unp functions in 0x80b9b410–0x80b9c1c0 and 0x80b9c320–0x80b9c9a0 were not
defined as functions in the IDA DB. I created them in the scratch copy `/tmp/knw_x.i64` only; the
named DB was not modified.

## How the map was recovered (repeatable)
- String `"local"` xref → `localdomain` @ `0xffffffff8279bb80`: family=1, name="local",
  dom_init=stub `0x80472d10`, dom_externalize=stub `0x804734d8`, dom_dispose=stub `0x8046bf98`,
  dom_protosw=`0x8279be80`..`0x8279bfa0` (3 × 0x60: STREAM / DGRAM / SEQPACKET).
- Each stub is a single `jmp` (rizin `pd 1`). The protosw's `pr_usrreqs` tables are at
  `0x8279bbf0` (stream), `0x8279bcc8` (dgram) and `0x8279bda0` (seqpacket). Index 13 is pru_send,
  index 20 is pru_soreceive and index 7 is pru_detach, following the FreeBSD 11/12 `pr_usrreqs` order.
- `unp_init` has `TIMEOUT_TASK_INIT(..., stub 0x80474508)` (→ unp_gc) and
  `TASK_INIT(..., stub 0x80474510)` (→ unp_process_defers).

## Function map

| Role | VA | DB name (wrong unless equal) | Notes |
|---|---|---|---|
| unp_init | 0xffffffff80b9b410 | (no func) | zone "unpcb", gc/defer tasks, unp_link_rwlock / unp_list_lock / unp_defer |
| **unp_externalize** (dom_externalize) | 0xffffffff80b9b570 | (no func) | inlines unp_externalize_fp |
| **unp_dispose** (dom_dispose, takes socket) | 0xffffffff80b9b8d0 | (no func) | sets UNPGC_IGNORE_RIGHTS, then inlined unp_scan(sb_mb, unp_freerights) |
| unp_zone_change | 0xffffffff80b9b9e0 | (no func) | |
| **unp_gc** | 0xffffffff80b9ba00 | (no func) | inlines unp_gc_process + unp_scan + unp_accessable |
| unp_process_defers | 0xffffffff80b9c070 | (no func) | closef per deferred fp |
| unp_accessable (out-of-line copy) | 0xffffffff80b9c144 | (no func) | |
| **unp_freerights** (+ inlined unp_discard / unp_externalize_fp) | 0xffffffff80b9c1c0 | usb_xfer_batch_complete_or_requeue | |
| uipc_ctloutput | 0xffffffff80b9c320 | (no func) | |
| uipc_abort/accept/attach/bind/connect/connect2 | 0x80b9c520/c600/c6b0/c870/c890/c8f0 | (no func) | attach: `uma_zalloc(unp_zone, M_NOWAIT|M_ZERO)` (flags 257) |
| **uipc_detach** | 0xffffffff80b9cc40 | unp_link_unlink_checked | drops unp_refs (dgram senders, so_error=ECONNRESET), enqueues gc if unp_rights≠0 |
| **uipc_send** (+ inlined **unp_internalize**, unp_internalize_fp, release-path unp_dispose_mbuf) | 0xffffffff80b9d2c0 | unp_connect_path_locked | |
| uipc_close | 0xffffffff80b9e270 | unp_disconnect_all | disconnects own unp_conn only |
| unp_disconnect | 0xffffffff80b9e7b0 | unp_reflink_remove | |
| unp_connect | 0xffffffff80b9e8f0 | unp_connect_request_path | |
| unp_addsockcred | 0xffffffff80b9ef30 | unp_addsockcred | |
| **sorflush** | 0xffffffff80713f80 | drm_device_reinit_state | copy-and-clear so_rcv, then dom_dispose(&aso) |
| **sofree** | 0xffffffff80710d90 | so_unlink_from_listen_queue_and_free | dom_dispose(so) → pru_detach → sbdestroy(snd,rcv) |
| soreceive_generic | 0xffffffff80712580 | vfs_lookup_dir_slowpath | |
| soreceive_dgram | 0xffffffff80713860 | vfs_lookup_dir_fastpath | |
| **kern_recvit** | 0xffffffff8073b230 | sys_copyout_ioctl_result_buf | |
| m_dispose_extcontrolm | 0xffffffff8073b660 | m_dispose_extcontrolm | |
| fdclose (checks fde_file==fp) | mp4t_fdl_release_slot | mp4t_fdl_release_slot | |
| _finstall (no fhold; moves caps) | 0xffffffff8093aad0 | fdesc_slot_fill_entry | |
| fdallocn (unwinds partial) | 0xffffffff8093a3b0 | fdt_bitmap_clear_run | |
| closef (one fdrop) | 0xffffffff8093b670 | closef | |
| _fdrop (last ref) | fdesc_release_last_ref | fdesc_release_last_ref | |
| filecaps_copy / filecaps_free | fdesc_copy_state_snapshot / fdesc_wrapper_lock_and_dispatch | | |
| sbcreatecontrol (always MT_CONTROL=14, ≤0x7F0 payload) | 0xffffffff80b30550 | sbcreatecontrol | |
| sbappendaddr_nospacecheck_locked | 0xffffffff80b2fed0 → 0x80b2fce0 | sockbuf_append_addr_chain_wrap | fails only if sa_len>0xE0 or M_NOWAIT mbuf alloc fails |
| sbappendcontrol_locked (void, always consumes) | 0xffffffff80b2ff60 | sockbuf_splice_mbuf_list | |

Globals: unp_link_rwlock `0x83DE4A40`, unp_rights `0x83DE4A48`, unp_defers_count `0x83DE4A4C`,
unp_zone `0x83DE4A50`, unp_dhead/shead/sphead `0x83DE4A58/60/68`, unp_defers `0x83DE4A70`,
unp_gc_task (timeout) `0x83DE4A78`, unp_defer_task `0x83DE4AE8`, unp_list_lock `0x83DE4B20`,
unp_defers_lock `0x83DE4B40`, unp_taskcount/unreachable/marked/recycled `0x83DE4B48/4C/50/54`,
ACCEPT_LOCK `0x837B0B18`.

Layouts: unpcb: +0/+8 unp_link, +16 unp_socket, +24 unp_file, +48 unp_conn, +56 unp_refs, +80 unp_addr,
+106 unp_gcflag (1 REF, 2 DEAD, 4 SCANNED, 8 IGNORE_RIGHTS), +200 unp_refcount, +204 unp_msgcount,
+232 unp_mtx. socket: +24 so_pcb, +40 so_proto, +72 so_comp, +88 so_list, +136 so_rcv (sb_mb at
so+288), +240 rcv sockbuf mtx, +464 so_snd. In-kernel SCM_RIGHTS cmsg: level 0xFFFF, type 1, data = array
of `filedescent*` (8 B each). Each filedescent is 48 B (fde_file at +0, caps at +8) in one
`malloc(48*n, M_FILECAPS)` block. "fptounp" predicate: `f_type ∈ {2,15,18}` (bitmask 0x48004) &&
f_data && so_proto->pr_domain == &localdomain.

## Decisive atomics (raw asm)

| Site | VA | Insn | Meaning |
|---|---|---|---|
| internalize fhold (per passed fd) | 0x80b9d4b0 | `lock add dword [r14+28h], 1` | +1, **unchecked** (no overflow test) |
| unp_gc collect fhold (dhead/shead/sphead) | 0x80b9bf12 / 0x80b9bf62 / 0x80b9bfb2 | `lock add dword [rcx+28h], 1` | +1 |
| unp_gc final fdrop | 0x80b9c021 | `lock xadd [rdi+28h], eax` (eax=-1) | -1, _fdrop on 1→0 |
| closef (freerights / defers) | 0x8093b82a | `lock xadd [r14+28h], ecx` | -1 |
| m_dispose_extcontrolm fdrop of its fget | 0x8073b7b1 | `lock xadd [rax+28h], ecx` | -1 |

## Per-stage verdicts and hold/drop accounting

### 1. Internalize (sendmsg control on AF_UNIX) — SAFE
Location: inside uipc_send `0x80b9d2c0`. Reached by `sendmsg(unix_sock, {cmsg SOL_SOCKET/SCM_RIGHTS})`.
- Walks the user cmsgs. Checks: m_len≥12, level==0xFFFF, 16≤cmsg_len≤clen. For SCM_RIGHTS, Sony adds
  a `cmsg_len % 4 == 0` check (stricter than upstream).
- Validation pass under `FILEDESC_SLOCK` (`sx_slock(fdp+0x40)`): each fd must satisfy 0≤fd≤fd_lastfile,
  have fde_file≠NULL and `f_ops->fo_flags & DFLAG_PASSABLE`. If not → EBADF/EOPNOTSUPP. **No ref has
  been taken yet**, so the error goto drops nothing.
- `sbcreatecontrol(8*n)`: NULL (n>254 → payload >0x7F0) → E2BIG, still before any hold.
- Install pass: still under the **same** SLOCK, so the fd table cannot change (close needs XLOCK).
  For each fd: fdep[i]=&fdev[i], fde_file=fd_ofiles[fd].fde_file, filecaps_copy. Then under
  UNP_LINK_WLOCK: if fptounp: unp_file=fp, msgcount++; **fhold (`lock add +1`)**; unp_rights++.
  Exactly 1 hold per fd slot.
- **Partial-failure unwind** (LABEL_78, e.g. a later cmsg is invalid or its sbcreatecontrol fails):
  for every already-built mbuf in the new chain whose cmsg is SCM_RIGHTS, it calls
  `unp_freerights(fdep, (cmsg_len-16)>>3)`, then m_freem(orig) and m_freem(new chain). Every held ref is
  dropped exactly once. A failing cmsg's mbuf is never linked (`*controlp` stays NULL) and holds nothing.
  This is the upstream "dispose rights on internalize error" fix (FreeBSD 11.0 lacked it).
- Release path after the send attempt: `if (control && error) unp_dispose_mbuf(control)` (inlined
  unp_scan+freerights over every packet/mbuf), then m_freem. Covered errors: EISCONN 56, ENOTCONN 57,
  EPIPE 32, connect() errors, DGRAM `sbappendaddr_locked` full → ENOBUFS 55. All are disposed exactly
  once. On successful append, control=NULL and the refs now belong to the receiver's sockbuf.
- Accounting: hold count = Σ n_i. Drops on failure = the same set via freerights → closef (or deferred
  closef). No path drops without a hold. No path drops twice: the mbufs are freed right after dispose
  and are never re-scanned.

### 2. Externalize (recvmsg) — SAFE
`unp_externalize 0x80b9b570`, called from soreceive_generic/soreceive_dgram after the control mbuf
has been **dequeued from so_rcv** (under the SOCKBUF lock, and soreceive_generic holds sblock). From
then on no other party (sorflush / dispose / GC scan) can see that mbuf. Single owner.
- Called once per control mbuf (`cm->m_next = NULL` first). Always m_freem's the input mbuf.
- `controlp==NULL` (receiver didn't ask) or an earlier error → `unp_freerights` (drop each, once).
- sbcreatecontrol NULL → E2BIG + freerights. `fdallocn` failure → EMSGSIZE + freerights +
  m_freem(new). fdallocn (`0x8093a3b0`) releases its partial allocations itself.
- Success, under FILEDESC_XLOCK: for each i, `_finstall` (`0x8093aad0`) stores fp into the new fd slot
  **without fhold** (asm: plain `mov [rdx+rax+8], rsi`), so the in-flight ref moves into the fd table.
  Then under UNP_LINK_WLOCK: msgcount--, unp_rights--. Then `free(fdep[0])` frees the filedescent
  block. The mbuf only held pointers and is freed without dispose.
- Accounting: each in-flight ref is either transferred (1→fd slot) or dropped (closef), never both.
- Side note (not security): the cloexec bit is computed as `bextr(flags,18,1)` (0/1), but `_finstall`
  tests bit 20 (`shr ecx,14h; and cl,1`). So **MSG_CMSG_CLOEXEC never sets UF_EXCLOSE**. This is a
  functional bug only.

### 3. Dispose — SAFE (one upstream leak-only window, below)
Callers of dom_dispose:
- **sorflush** `0x80713f80` (shutdown(SHUT_RD), unp_gc): socantrcvmore, `sblock(SBL_WAIT|SBL_NOINTR)`,
  then under the SOCKBUF lock it copies 0xB0 bytes of so_rcv (from +288) into a stack `aso` and **bzeroes
  the original**. Then `dom_dispose(&aso)` (aso.so_pcb = so->so_pcb) and sbrelease(&aso). The disposed
  mbufs are unreachable from the socket before they are disposed, so a later sofree sees an empty
  buffer. No double dispose.
- **sofree** `0x80710d90`: runs only with so_count==0, SS_NOFDREF set and no SQ_COMP. Order:
  dom_dispose(so) **in place**, then pru_detach, then sbdestroy(snd,rcv). sbdestroy only m_freem's (no
  second dispose). Single dispose.
- unp_dispose `0x80b9b8d0`: sets `unp_gcflag |= IGNORE_RIGHTS` **under unp_list_lock** first, then
  walks so_rcv (m_nextpkt × m_next) and calls `unp_freerights` on every MT_CONTROL SCM_RIGHTS cmsg.
- unp_freerights `0x80b9c1c0`: per element: filecaps_free; under LINK_WLOCK msgcount-- (if a unix
  socket) and unp_rights--. Then a unix socket → malloc(M_WAITOK) defer entry + enqueue
  unp_process_defers (`0x80b9c070`, one closef per entry). Otherwise closef(fp) directly (one
  `lock xadd -1`). Finally `free(fdep[0])`.
- **kern_recvit `0x8073b230` / m_dispose_extcontrolm `0x8073b660`**: walks only mbufs of type 15
  (MT_EXTCONTROL). For each SCM_RIGHTS fd it does `fget` (+1), `fdclose` (mp4t_fdl_release_slot:
  re-checks `fde_file == fp` under XLOCK, then drops the table ref) and an explicit `fdrop` (-1 of the
  fget). Net effect: closes the receiver's own fd, balanced. A racing dup2/close into that fd number
  either fails the fget or closes the user's own new file with correct accounting. **Also: Sony's
  unp_externalize never `m_chtype(MT_EXTCONTROL)`** (sbcreatecontrol always produces type 14, and no
  type-15 store exists in the function). For AF_UNIX rights this dispose is therefore dead code. On
  MSG_CTRUNC or a copyout failure the received fds stay installed in the receiver's table (a user-visible
  fd leak, refs owned by the table). Balanced.

### 4. unp_gc — SAFE
`0xffffffff80b9ba00`. Scheduled from uipc_detach whenever unp_rights≠0, so it is user-triggerable by
closing any unix socket while rights are in flight. It is the FreeBSD 11 mark-sweep:
- Holds unp_list_lock for the whole mark phase. Clears gcflags except IGNORE_RIGHTS. Repeats passes
  until no new marks (`unp_marked`). For each unpcb not yet SCANNED:
  `!REF && unp_file && msgcount≠0 && f_count==msgcount` → DEAD (unreachable++). Otherwise it scans its
  own so_rcv (skipped if IGNORE_RIGHTS, under that socket's SOCKBUF lock) and every so_comp child's
  so_rcv (under ACCEPT_LOCK, skipped per-child if IGNORE_RIGHTS). Every referenced unix socket gets
  `REF`, DEAD cleared and marked++. Then it sets SCANNED. The mark phase **only reads** fdep→fp→so→unp
  and writes gcflag. No refcount ops.
- Collect: `malloc(8*unreachable, M_WAITOK)`. Then under UNP_LINK_RLOCK + LIST_LOCK, for each DEAD
  unp with `msgcount≠0 && unp_file && f_count==msgcount`: store fp, **fhold**. The DEAD count cannot
  grow after the mark phase: only the GC sets DEAD, and new unpcbs are M_ZERO. So total ≤ allocation.
- Then sorflush(fp->f_data) for each (copy-and-clear + dispose, see 3), then **fdrop** each. Net 0 on
  the collected fps. The only real drops are the in-flight refs stored in the flushed buffers, each
  removed from its sockbuf before its single dispose.
- Race analysis:
  - **GC vs recvmsg**: soreceive dequeues the control mbuf before externalize, so a mid-externalize
    message is invisible to the scan. The socket it carries can then be judged DEAD and sorflushed
    (data loss in that socket). Refcounts stay balanced: GC holds/drops its own ref, and externalize
    transfers the in-flight ref exactly once. LINK_RLOCK serialises the GC's
    `f_count==msgcount → fhold` against externalize_fp / discard's msgcount changes, so the GC never
    fholds a file at f_count 0.
  - **GC scan vs sofree's unlocked dispose**: dispose first sets IGNORE_RIGHTS under unp_list_lock,
    which the GC holds for the entire mark phase. Either the GC sees the flag and skips, or dispose waits
    until the scan is done. so_comp children are unlinked under ACCEPT_LOCK before their sofree-dispose.
  - **GC vs shutdown(SHUT_RD)**: sorflush copy-clears under the sockbuf lock. IGNORE_RIGHTS stays
    sticky afterwards, so later rights in that buffer are never scanned. This only causes false
    "DEAD" verdicts on their targets → sorflush of those sockets (data loss), still balanced.
  - Self-cycle (S's own fd in-flight in S): GC fhold(2) → sorflush(S) → freerights(S) defers closef →
    GC fdrop(1) → deferred closef(0) → soclose. This is the intended cycle-break and is balanced.
  - The GC's deref of a stale `unp_file` is avoided: msgcount==0 is tested before `f_count` is read in
    both phases.

### 5. MSG_PEEK — SAFE
soreceive_generic's MSG_PEEK branch skips copying a control mbuf whose first cmsg is (0xFFFF, 1). So
internalized `filedescent*` kernel pointers are not copied to userland (upstream info-leak fix,
backported).

## Leak-only paths (no UAF; f_count wrap is impossible)
fhold is an unchecked `lock add +1` (FreeBSD 11, no `refcount_acquire_checked`). A deterministic ref
leak would therefore be a potential 2^32 wrap → UAF. Both leaks found are upstream behaviour, and both
are memory-bounded:
1. **SEQPACKET append failure**: `sbappendaddr_nospacecheck_locked` returns 0 only if sa_len>0xE0
   (impossible: from=sun_noname) or an M_NOWAIT mbuf allocation fails. uipc_send then leaves error=0,
   so the release path skips dispose and m_freem's the control. Both refs and filedescents leak. This is
   not attacker-reliable.
2. **sofree dispose→detach window** (dgram): uipc_close only disconnects R's own unp_conn. Senders
   connected to R (via socketpair(DGRAM) or connect(path)) stay in R's unp_refs until uipc_detach. A
   `send()` with rights that appends to R's so_rcv after sofree's unlocked unp_dispose has read the tail,
   but before pru_detach takes LINK_WLOCK, is freed by sbdestroy without dispose. The refs leak and the
   filedescent block leaks. An append that dispose *does* see is dropped once, and sbdestroy never
   disposes again, so this race cannot double-drop.

Why neither path reaches a wrap: every leaked ref also permanently leaks its 48-byte `filedescent`
(the M_FILECAPS block is freed only by externalize/freerights). Wrapping f_count needs ≥2^32 × 48 B ≈
192 GiB of kernel heap against 16 GB on the console. In-flight (non-leaked) refs are bounded the same
way, and also by sockbuf limits. **Not a viable f_count overflow.**

## Reachability
- Every stage is reached with unprivileged syscalls from a game process:
  - internalize: `socketpair(AF_UNIX, SOCK_STREAM|SOCK_DGRAM|SOCK_SEQPACKET)` + `sendmsg` with SCM_RIGHTS.
  - externalize: `recvmsg`.
  - dispose: `shutdown(SHUT_RD)` → sorflush, `close()` → sofree, or a failed send.
  - GC: `close()` of any unix socket while unp_rights≠0.
- WebKit sandbox: whether `socket/socketpair(PF_LOCAL)` is permitted there was **not checked** (no
  sandbox gate was observed in the paths audited, but syscall-level filtering was out of scope).

## Verdict summary

| Stage | Verdict |
|---|---|
| Internalize (incl. partial-failure unwind, send-error dispose) | SAFE |
| Externalize (incl. fdallocn/sbcreatecontrol failure, controlp==NULL) | SAFE |
| Dispose (sorflush copy-clear, sofree single dispose, freerights/defers, m_dispose_extcontrolm) | SAFE (dead-code note for EXTCONTROL) |
| unp_gc (mark, collect, flush, release; races vs recv/close/shutdown) | SAFE |
| f_count overflow via SCM leaks | NOT VIABLE (≥192 GiB filedescent leak needed) |

This closes the SCM_RIGHTS/unp_gc gap left by the core/fget/sony/syscall fd audits. The `struct file`
f_count hunt finds no refcount bug on 14.22 across all five audited surfaces.
