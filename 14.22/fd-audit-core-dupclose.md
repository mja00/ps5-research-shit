# FD core dup/close/install refcount audit — PS5 14.22 kernel

Cluster: the core `struct file` refcount machinery. Goal: find a path that drops
`f_count` without a matching hold, drops it twice, or installs an fd without the
hold — so `fdrop` fires while a live reference survives (indirect cred UAF).

## Verified layout / primitives
- `struct file`: `f_cred @ +0x10 (16)`, `f_ops @ +0x08`, `f_type @ +0x20 (16-bit)`,
  **`f_count @ +0x28 (40)`** (32-bit). Confirmed: `falloc_noinstall` sets
  `*(u32*)(fp+0x28)=1` and `*(u64*)(fp+0x10)=crhold(td_ucred)` at birth.
- `struct fdtable` (proc+8 → +0x48 → fdtable): `fd_files @ +0x00`, `fd_nfiles @ +0x28`,
  `fd_map @ +0x20`, **FILEDESC sx lock @ fdtable+0x40**. Each fd slot is 0x30 bytes
  (`48*fd`); slot layout: `fp @ +0x08`, `fde flags @ +0x30` (bit0 = UF_EXCLOSE).
- `fdrop` = `fdesc_release_last_ref` `0x80939110`. Guard: `if (*(u32*)(fp+0x28)!=0) panic("fdrop: count %d")`,
  then CFI-checked `fo_close`, `crfree(f_cred)` (`apic_release_resource_refcount(*(fp+0x10))`),
  frees fp back to the file zone. **The guard only catches `count!=0` at the final drop;
  an underflow that reaches 0 while refs survive passes it.** So the win is a missing
  hold / double drop, not a count-mismatch.

### Atomic ops confirmed in raw asm (sign-checked, not trusting Hex-Rays)
| site | VA | instruction | meaning |
|---|---|---|---|
| closef drop | 0x8093b82a | `lock xadd [r14+0x28], ecx` (ecx=-1) | fetchadd(f_count,-1) |
| slot_install hold | 0x8093a786 | `lock add [rdx+0x28], 1` (rdx=fp) | fhold(+1) |
| install_file fail-drop | 0x8093a55d | `lock xadd [r15+0x28], ecx` → call fdrop | fetchadd(-1) |
| install_file a2==NULL drop | 0x8093a589 | `lock xadd [r15+0x28], eax` → call fdrop | fetchadd(-1) |
| install_file_ex | 0x8093a8b3 / 0x8093a8e0 | two `lock xadd [r12+0x28]` → fdrop | symmetric |
| fdalloc | — | no f_count/fdrop ops at all | pure slot allocator |

The two `xadd -1` sites in `*install_file*` are **mutually exclusive** (fail path vs
success-with-a2==NULL); exactly one runs per call.

---

## Per-function verdict

### fdalloc `0x809392e0` — **SAFE**
Pure fd-slot allocator (finds lowest free bit ≥ minfd, grows table, sets bitmap).
Touches no `f_count`, calls no `fdrop`. Always invoked under FILEDESC xlock by its
callers (`kern_dup`, `fdesc_alloc_slot_install`). The grow (`filedesc_grow_table`)
runs under the same held lock — no lock-drop window.

### falloc_noinstall `0x8093a5e0` — **SAFE**
Births a file at `f_count=1`, `f_cred=crhold(td_ucred)`. Caller owns this single
"noinstall" ref. On maxfiles pressure returns ENFILE (23) with nothing allocated.
No drop path. Balanced.

### fdesc_alloc_slot_install `0x8093a6e0` — **SAFE**
Under FILEDESC xlock: `fdalloc` → if success, `lock add [fp+0x28],1` (table takes a
ref) then writes `fp` into `fd_files[fd]+8` and the fde flags. On `fdalloc` failure:
no ref taken, no slot written. So: install-success = exactly +1 (table ref);
install-failure = ±0. Correct.

### fdesc_falloc_install_file `0x8093a500` / `_ex 0x8093a850` — **SAFE**
Accounting across the whole falloc:
```
falloc_noinstall           → f_count = 1          (caller's noinstall ref)
slot_install (success)     → f_count = 2          (+1 table ref)
  if (install FAILED)      → xadd-1;fdrop-if-1    → drops noinstall ref (2→... no: table ref never taken, 1→0, freed)
  else if (a2 != NULL)     → *a2 = fp             → keep noinstall ref (f_count stays 2: table+caller)
  else (a2 == NULL)        → xadd-1;fdrop-if-1    → drop noinstall ref (2→1, table holds)
```
Three outcomes, each balanced: fail = clean single free of the just-born file (no
surviving ref, table slot never populated); success+return-fp = 2 refs, caller must
closef later; success+no-return = 1 ref held by table. The fail-path `fdrop` only
fires because `old==1` (table ref was never taken), so it cannot free a
table-referenced file. `_ex` is structurally identical (two mutually-exclusive
`xadd -1 → fdrop` sites, hold inside `slot_install`). No double, no missing hold.

### finit `0x8093bd50` — **SAFE**
Pure field initializer (`f_data`, `f_type`, `f_flag`, `f_ops`). No refcount. Caller
(`falloc`+type setup) already owns the ref it initializes.

### closef `0x8093b670` — **SAFE**
`lock xadd [fp+0x28],-1; if (old==1) fdrop(fp)`. Single, correct 1→0 drop. The
leading block (when `a2!=0 && f_type==1`, i.e. DTYPE_VNODE with a td) only walks the
process's advisory-lock / lockf list issuing `VOP_ADVLOCKPURGE`-style fsync hooks and
touches lockf refcounts (`*(i+4)`), **never `f_count`**. The file ref drop is the one
final `xadd`. Balanced.

### fdesc_dispatch_with_refcount `0x80939650` — **SAFE** (the actual close-the-slot worker)
Called by `kern_dup` (dup2-over) and `kern_close` with `(fdtable, fd, old_fp, td)`
**already holding FILEDESC xlock and with the slot already cleared/overwritten**:
```
knote_fdclose(td, fd);            // drop kqueue references to this fd
if (old_fp->f_type == 7) BUG();   // CFI/defensive: type-7 must not reach here
sx_xunlock(fdtable+0x40);
closef(old_fp, td);               // the ONE drop of the evicted file
```
Because the slot was zeroed/overwritten **under the lock before** this runs, `old_fp`
is unreachable from the table once unlocked; no other thread can find it to drop it
again. The `fd_holdcnt` dance (`fdtable+112/116`) is a barrier for pending fd-table
operations, unrelated to `f_count`. Exactly one drop per evicted file.

### kern_close `0x80939c70` — **SAFE**
Under FILEDESC xlock: capture `old_fp = fd_files[fd]+8` (EBADF if 0), **zero the slot
(`*slot=0`) and clear the bitmap bit under the lock**, update `fd_lastfile`, then
`fdesc_dispatch_with_refcount(...)` → unlock → `closef(old_fp)` once. The
test-and-clear-slot and the fp capture are atomic under the lock, so a concurrent
`close`/`dup2`/`fdcloseexec` on the same fd sees slot==0 and returns EBADF — it cannot
re-drop `old_fp`. Classic FreeBSD close pattern, race-free. Single drop.

### kern_dup `0x80937890` (dup / F_DUPFD / F_DUP2FD / dup2) — **SAFE**
All work under one continuous `sx_xlock(fdtable+0x40)` (taken at the limit-check
branch, released by `dispatch_with_refcount` or `LABEL_33`). Accounting:
- **dup2(fd,fd) no-op** (`a2==2 && new==old`, source slot occupied): sets UF_EXCLOSE
  bit if requested, returns `new`, **no refcount change**. Matches FreeBSD; if source
  closed it returns EBADF first. Safe.
- **plain dup / F_DUPFD**: `fdalloc` a fresh slot (never equal to an occupied source),
  `lock add [source_fp+0x28],1` (fhold source), copy source fde into the new slot.
  New slot's prior occupant `v43==0` → no `closef`. Net: source +1, new table entry
  owns it. Balanced.
- **F_DUP2FD / dup2 over an open target**: capture `old_target_fp = slot[new]+8`
  (`v43`), `lock add [source_fp+0x28],1` (fhold **source**, verified: index from
  `a4`=old/source before the `48*new` recompute), overwrite slot[new] with the source
  fde, then `if (v43) dispatch_with_refcount(...,v43,...)` → `closef(old_target_fp)`
  once. Net: source +1 (now in target slot), old target −1. Every fp that ever
  occupies the slot is `closef`'d exactly once when evicted. Balanced.

Race analysis: the read-old / fhold-source / overwrite-slot triple is atomic under the
xlock; the `closef(old)` happens after unlock but on an already-evicted (table-
unreachable) fp. Two concurrent `dup2`→same target serialize on the xlock and each
drops only the occupant it evicts. No double-drop, no drop-without-hold. `fdalloc`
runs under the same held lock (no window).

### fdcloseexec `0x8093ba10` — **SAFE**
Runs in `execve` image activation, which has already `single_thread`-suspended every
other thread of the process → no concurrent fd op. Even so: per close-on-exec fd it
takes the xlock, **zeros the slot + clears the bitmap under the lock**, `knote_fdclose`,
unlocks, `closef(fp)` once, then re-reads `fd_lastfile` and continues. One drop per
fd. A file that a later normal `close` would also target is already slot==0 → that
`close` returns EBADF. No double-close. (The `f_type==7 → BUG()` is the same defensive
CFI trap as dispatch, not a refcount path.)

---

## Reachability
`dup`/`dup2`/`fcntl(F_DUPFD/F_DUP2FD)`, `close`, `open`/`socket`/`pipe`/`kqueue`/
`shm_open` (all go through `falloc`→`install`) are fully reachable from an unprivileged
game/WebKit process. `fdcloseexec` is reachable via `execve` but single-threaded. So if
a bug existed here it would be trivially reachable — but there is none.

## VERDICT: SAFE (whole cluster)
Every `f_count` transition in the core dup/close/install machinery is balanced and the
test-and-clear-slot is serialized against the matching drop by the FILEDESC sx xlock:

- **Births** (`falloc_noinstall`) start at 1; **installs** (`slot_install`) add exactly
  +1 for the table ref; **drops** (`closef`, the two `install_file*` error/no-return
  paths, `dispatch_with_refcount`) each do exactly one `xadd -1 → fdrop-if-old==1`.
- No path drops without a matching hold; no path drops twice; no install omits the hold.
- Every evicted fp is `closef`'d exactly once because the slot is zeroed/overwritten
  **under the lock** before the (post-unlock) drop, making the fp table-unreachable —
  closing the FreeBSD `dup2`-race / `close`-vs-use / double-fdrop windows this class is
  known for.

The 14.22 refactor preserved the FreeBSD invariants here. No BUG in this cluster — the
`f_count` underflow lead must live outside the core (fget/hold-return paths,
SCM_RIGHTS/`unp_gc`, kevent/aio ref retention, or a Sony-custom `fdescctl`/`fdl_*`
handler), which the sibling agents own.
