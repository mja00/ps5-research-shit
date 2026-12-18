# fd `struct file` f_count refcount re-audit (named DB) — 2026-12-12

Authorized Sony HackerOne audit. Hunt: an f_count underflow / double-drop / missing-hold that makes
`fdrop` free a still-referenced file → `crfree(f_cred)` on a LIVE cred → 512-bucket reclaim → cap-62
(the indirect cred-DF lead from the cred re-audit). Named DB, 4-agent swarm, per-worker scratch.

## Confirmed layout / invariants
- `fdrop` = `fdesc_release_last_ref` `0x80939110`; **f_count @ fp+0x28**, **f_cred @ fp+0x10**.
  Entry panics if `f_count != 0`.
- Drop = `atomic_fetchadd(f_count,-1); if (old==1) fdrop`. Only 1→0 frees.
- `fdesc_alloc_slot_install` `0x8093a6e0` does `+1` on install, so `fdesc_falloc_install_file[_ex]`
  returns **f_count=2** (slot ref + returned ref) — the FreeBSD `_finstall` invariant.
- `mp4t_fdl_release_slot` `0x8093b870` = Sony's **fdclose**: drops the slot ref **only if the slot
  still points at the passed fp** (slot-match guard) → an fd-replace race degrades to a *leak*, never a
  double-free.

## Result: NO f_count underflow on the audited surface. All 4 clusters SAFE/GATED.

| Cluster | Verdict | Decisive fact | Report |
|---|---|---|---|
| core dup/close/install (kern_dup, kern_close, closef, fdrop, fdalloc, install, finit, fdcloseexec) | SAFE | raw-asm-verified: births at f_count=1, one `add +1` per install, one `xadd -1` per drop; test-and-clear-slot under FILEDESC xlock **before** the post-unlock `closef` → dup2-over-open, dup2(fd,fd), concurrent dup2→same target, close-vs-use, exec-close vs close all drop each occupant once | `fd-audit-core-dupclose.md` |
| fget / ref-acquire family (13 fns) | SAFE | one canonical lockless acquire (guard f_count≠0, CAS +1, revalidate-vs-slot, drop-on-fail); hold-on-success invariant holds everywhere; the one two-object path installs its +1 into the new slot and drops once on fail | `fd-audit-fget-family.md` |
| Sony-custom (fdescctl, dmem_fdl_clone, mp4t_fdl_*, sce_web_core_shm_open) | SAFE | clone copies only DMEM-flagged fds with one fhold each, matched by one closef per entry; fdclose slot-match guard; WebKit-reachable shm_open balances 2 refs on every path | `fd-audit-sony-custom.md` |
| fd-creating syscall wrappers (socket/socketpair/accept4/pipe/sendfile/connectat/kqueue) | SAFE | install→error-undo family balanced by the f_count=2 invariant + fdclose guard; kqueue transfers the fget'd ref into kn_fp with source zeroed, detach drops once (self-zeroing) | `fd-audit-syscall-drops.md` |

## SCM_RIGHTS fd-passing + unp_gc — SAFE (`fd-audit-scm-rights.md`)
5th cluster, dedicated opus-5-5 audit. The whole lifecycle was unnamed in the DB; the agent located
and traced it: internalize inlined in `uipc_send` `0x80b9d2c0` (one `lock add [fp+0x28],1` per fd at
`0x80b9d4b0`, all-or-nothing under the fd-table lock), externalize `unp_externalize` `0x80b9b570`
(ref moves into the new fd slot XOR `closef`, never both), dispose `unp_dispose` `0x80b9b8d0` /
`unp_freerights` `0x80b9c1c0` (via `sorflush` `0x80713f80` copy-then-clear, `sofree` `0x80710d90`),
and GC `unp_gc` `0x80b9ba00` (self-balanced ref under link lock; races only lose data, never double-
drop or free-in-use). **No f_count imbalance.** The two ref-leaks found match upstream FreeBSD and are
unusable here: each leaked ref also permanently leaks a 48-byte alloc, so wrapping f_count needs
~192 GiB of kernel heap. Minor non-security bugs noted: Sony's externalize never tags control mbufs
with the type `m_dispose_extcontrolm` expects (so received fds leak open on failed copyout), and
`MSG_CMSG_CLOEXEC` is silently ignored (bit-18-set vs bit-20-tested mismatch).

## Surface closed
All FIVE fd-refcount surfaces — core dup/close, fget family, Sony-custom clones, fd-creating syscall
wrappers, and SCM_RIGHTS/unp_gc — are refcount-balanced on 14.22. **The indirect cred-DF via an
f_count underflow is dead on the reachable surface.** Sony's refactor preserved every hold/transfer/
drop invariant (notably f_count=2 on install + the `fdclose` slot-match guard).

Tooling: `tools/ida_decomp.py`, `knw_names.txt`, `fd_core_decomp.c`.
