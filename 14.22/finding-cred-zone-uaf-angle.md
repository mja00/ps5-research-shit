# Out-of-the-box angle: ucred is a content-controllable malloc object → a cred UAF is a direct cap-62 win

> **UPDATE 2026-12-12 (named-DB re-audit):** the refcount hunt below was re-run across all 45 crfree
> callers on the NAMED IDA DB with a 4-agent swarm (full lock/race + reachability analysis). Result
> unchanged: NO reachable cred double-free/underflow/borrowed-free. See `finding-cred-reaudit-named-db.md`.
> The one viable route left is INDIRECT: an fd `struct file` f_count underflow → fdrop's `crfree(f_cred)`.
> Next hunt = fd-refcount surface (dup/close/SCM_RIGHTS), not the cred object itself.

2026-12-06. Authorized Sony HackerOne audit. Static (14.22 IDA DB). Re-examining the CLOSED findings
for ways around the single wall every chain hits: *controlled-content reclaim in a cap-62-flipping
spot*. New structural observation the exhaustive 2026-12-05 hunt did **not** record.

## The observation (verified in IDA)

The whole project treats **cap-62** (`cred+0x60` bit 62) only as a *write target* — something a corrupted
knlist/gadget must eventually write to. It never looked at the **cred object itself** as a reclaim target.

But `ucred` is **not** a dedicated UMA zone. It is a plain `malloc`:
- `sys_setuid` (`0x804b1140`): `v4 = malloc(360, &M_cred[0x81cd3d50], WAITOK)`; `*(u32*)v4 = 1` (cr_ref).
- malloc type `0x81cd3d50` → short name string `"cred"` (`0x815c4ce3`). Size **360 → the 512 kmem bucket**
  (kmemzones entry for 257..512).
- `crfree` = `sub_804b15c0`: `if (atomic_fetchadd(&cr_ref, -1) == 1) { … free(cr, M_cred) }`. `cr_ref` @ off 0.
- cap gate `sub_80811680(cred) = *(cred+0x60) & 0x4000000000000000`. authid @ `+0x58`.

**512 kmem bucket is content-controllable from the sandbox** — the exact zone we already fill:
`setsockopt(IPV6_RTHDR, buf, 472)` (N=29 segments → 472 B → 512 bucket; non-priv, persistent, verbatim
content at offset ≥8), or mdbg cmd 0xA kernel malloc (game proc), or any 257..512 B ioctl copyin (transient).
bt's softc (`malloc(416,M_bt)`) is also 512-bucket — same neighbourhood.

## Why this sidesteps EVERY documented wall

A **use-after-free / double-free of a still-referenced `ucred`** that we reclaim with an RTHDR body gives us,
directly:
- `cred+0x60 = 0x4000000000000000` (cap-62 set) — **the master gate, flipped by data, not by a gadget.**
- No knlist fire, so **no CFI target needed** ([[ps5-kernel-has-clang-cfi]]).
- No `kl_lock`/write-what-where gadget, so **no 14.00 .text RVA needed** ([[kernel-1400-rva-near-zero-shift]]
  becomes irrelevant).
- No cross-cache: the free and the RTHDR reclaim are **in the same 512 malloc bucket** — the exact in-zone
  reclaim that is console-proven alive for the 256 bucket (F7 RTHDR, [[finding7-status]]) and only needs a
  bucket re-point, not a page-to-VM migration (the wall that killed S1, [[finding-s1-cap62-attack]]).
- The freed object is live-referenced by `proc->p_ucred`, so after reclaim the kernel *keeps using our bytes
  as the process cred* — every later `sub_80811680` check reads our forged cap word. Self-verifying via
  `get_authinfo(sc587)` (`buf[1] = cred+0x60 & 0x7000…`), the existing cap-62 oracle.

This is the cleanest possible primitive IF a reachable cred-refcount bug exists. It converts the problem from
"win a gadget fire" to "find one unbalanced crhold/crfree".

## The hunt (this is the open work — not yet found, surface mapped)

`crfree` (`0x804b15c0`) has **63 callers**; `crcopy` (`0x804b1370`) has 9 (the set*id family). cr_ref is a
32-bit atomic at cred off 0 → an **underflow (one extra crfree, or a crfree without the paired crhold on an
error path)** frees a cred still pointed to by a live proc/thread/socket = the UAF we want. Sandbox/game-
reachable callers worth auditing first (ranked):

1. **P2P/syncache TCP cred paths** — `msg_totaltcpoverudpp2p… 0x809c7250`, `syncache_add 0x8054a720`,
   `syncache_expand 0x80549540`. This is the exact Sony-custom code where **S1** already proved a
   `tcp_inpcb` UAF; the listener cred is crhold/crfree'd around the syncache entry. A cred refcount slip here
   is both plausible (Sony-added code) and reachable unprivileged (S1 entry: `socket(AF_INET,10)` + SYN-inject).
2. **aio** — `sys_aio_multi_delete 0x805b8680`, `aior_cancel_entry 0x805bd3c0`, `setup_rwreqs 0x805bae41`.
   aio's double-free was patched ([[relapse-aio-rw-plan]]) but the *cred* refcount on the request object is a
   different field — recheck whether a cancel/delete race drops the request cred twice.
3. **kqueue** — `sys_kqueueex 0x8051b8a0` (Sony-extended kqueue; holds a cred).
4. Lower: `sys_ktrace 0x807f0d80`, mqueue/ushm (`0x80588540`), netcred (`0x80e297e0`).

Method for each: decompile, pair every `crhold`(atomic inc of `cred+0`)/stash with its `crfree`; flag any
path (especially error/race/early-return) that frees without a matching hold, or holds a borrowed pointer and
frees it. crhold is an inline `lock xadd [cred],1` — grep callers by the atomic on a cred-typed pointer.

## Status
- Structure **verified** (malloc size+type, bucket, crfree semantics, cap offset) — 2026-12-06.
- The refcount-bug hunt across the 63 callers is **open**. If any sandbox/game-reachable caller underflows
  cr_ref, the chain is: trigger premature cred free → spray RTHDR(472) with `+0x60=1<<62` → `get_authinfo`
  confirms cap-62 → sc573 arbitrary R/W ([[finding-s1-cap62-attack]] step 5). No gadget, no RVA, no CFI.

Addresses (14.22): crfree `0x804b15c0`, crcopy `0x804b1370`, M_cred `0x81cd3d50`, cap gate `0x80811680`,
cred: `+0x00` cr_ref, `+0x58` authid, `+0x60` caps. Structurally stable 13.60↔14.22 (verify crfree RVA).

Cross-refs: [[sysctl-leak-hunt-cap62-walled]] (cap-62 master gate), [[finding-s1-cap62-attack]] (cap-62 →
R/W tail + RTHDR 472→512 carrier already written), [[finding-15-bt-knlist-uaf]] (512-bucket neighbour),
[[weird-debug-syscall-hunt]] (surface the hunt declared exhausted — this is the gap it missed).

## Cred-refcount caller audit (2026-12-06)

Audited the sandbox/game-reachable priority `crfree` callers for an unbalanced crhold/crfree (underflow,
double-crfree, or borrowed-pointer free). `crfree` regenerated: **74 xref sites** (incl. tail-merged lock
primitives that share `crfree`'s epilogue — not real callers). Verified helpers:
- `sub_804B3300` = **crhold** (`_InterlockedAdd(cred,1); return cred`).
- `sub_804B1320` = **crget** (`malloc(360,M_cred); cr_ref=1`) — fresh alloc, never a borrow.
- `sub_80E62F50` = cap-gate reader wrapper over `sub_80811680` (read-only).

### Verdict table

| Caller (ea) | Cred touched | Balanced? | Unpriv-reachable? |
|---|---|---|---|
| P2P `msg_totaltcpoverudpp2p…` 0x809C7250 | `crhold(obj+64)` → read cap gate → `crfree`, no exit between | **BALANCED** | reachable but read-only |
| `syncache_add` 0x8054A720 | `crhold(inp_cred, *a5+792)` → stored into new sc `[+0x88]` OR `crfree` on dup-SYN/error | **BALANCED** (benign over-hold *leak* only) | yes (AF_INET type10 + SYN) |
| `syncache_expand` 0x80549540 | `crfree(sc[+0x88])` once per entry teardown, every reject/success path | **BALANCED** | yes |
| `sys_aio_multi_delete` 0x805B8680 | `crfree(qent[+24]→holder[+16])`, then NULLs `+16` and `qent+24` | **BALANCED** (double-free guarded by NULLing) | yes (aio submit/delete) |
| `aior_cancel_entry` 0x805BD3C0 | `crfree(holder[+16])` once when req entry-refcount `obj+0x10`==1 | **BALANCED** | yes |
| `setup_rwreqs` 0x805BAE41 | `crhold(td_ucred)` into `holder[+16]`; `crfree` once on submit-error teardown | **BALANCED** | yes |
| `sys_kqueueex` 0x8051B8A0 | `crhold(td_ucred)` into `kq[+240]`; `crfree` on copyinstr error, else owned by kq | **BALANCED** | yes |
| `sys_ktrace` 0x807F0D80 | clears `proc+840` trace-cred via `crfree` | balanced lifecycle | **NO — `priv_check` gated at entry** |
| ushm `0x80588540` | deferred shm-dtor: `crfree(reg[+64])` once per delinked-list object | **BALANCED** | partial (posix_shm) |
| netcred `0x80E297E0` | `crget`(fresh) per export entry → `crfree` once on export removal | **BALANCED** | **NO — nmount/vfs_export priv-gated** |

### The one asymmetry (wrong direction)

`syncache_add` over-holds on the zone-exhaustion fallback: when the sc zone is empty it uses a stack buffer
`v100` for a transient syncookie-only entry. On that `v33 == v100` branch the entry is never inserted and its
cred field (`v100+0x88 = v87`, already crhold'd) is **never crfree'd** → a refcount **leak** (one extra hold).
A leak keeps the cred alive forever; it can never make `cr_ref` underflow. Not weaponizable for the UAF we
want (we need a premature free, not a never-free).

### Conclusion

**No usable cred UAF.** Every unprivileged-reachable `crfree` caller in the priority set pairs each acquire
with exactly one release on all control-flow paths (error/timeout/duplicate-SYN/race included). aio — the one
with a historically-patched double-free — defends the *cred* refcount specifically by NULLing `holder+0x16`
before freeing the holder, so even a holder double-free cannot re-`crfree`. The Sony-custom syncache/P2P code,
which was the strongest a-priori lead (same area as S1), is a clean FreeBSD sc_cred lifecycle.

**This angle is CHECKED / NEGATIVE** for the sandbox+game-reachable caller set. The remaining ~50 `crfree`
sites are set*id/execve COW installs (balanced by construction, explicitly out of scope), proc fork/exit/jail
teardown (not an attacker-timed free), or tail-merged lock primitives. Recommend marking the cred-refcount-UAF
angle closed unless a later leak primitive lets us win a non-cred race that lands on the 512 bucket anyway.

## 512-bucket free-primitive hunt (2026-12-06)

Follow-on to the cred-refcount audit above: the cred object has no internal free bug, so hunt **any other
512-kmem-bucket object** (`malloc(sz)` with sz in 257..512) with a free bug — double-free, free-while-
referenced, dangling-after-free — reachable unprivileged. The winning shape is a **double-free**: free X,
groom a live `ucred` (via `setuid`/fork COW install → `malloc(360,M_cred)`) into X's freed slot, second free
then frees the ucred-aliased slot while `proc->p_ucred` still points at it, reclaim via RTHDR(472) with
`+0x60=1<<62`. That needs NO knlist fire, NO CFI gadget, NO 14.00 RVA — exactly the relaxed requirement.

### Method
Core `malloc(size,type,flags)` = `0x80E34BD0` (size→bucket via `byte[0x8400B460+size]`, kmemzones at
`0x82E3C390`; auto-named `msg_malloc_m_waitok`; addresses in-DB need the `0xffffffff` high half). Enumerated
all **2411 call sites** and extracted the constant first-arg; **97 sites** resolve to a literal 257..512 size.
Filtered to per-open / per-request / per-object allocations an unprivileged game or WebKit process can create
and destroy on demand, then audited each object's free lifecycle. Variable-size allocs (rthdr body, aio
arrays) examined separately. `free` wrapper = `0x80E34E80` (3573 sites); grouped frees by malloc-type to spot
any 512-type freed from multiple reachable callers.

### Reachable 512-bucket objects examined

| Object (size, type) | Allocator | Free lifecycle | Reachable unpriv? | Free-bug verdict |
|---|---|---|---|---|
| **bt softc** (416, M_bt `0x82783200`) | bt open `0x80A5FC70` (per-open cdevpriv) | **single** free in cdevpriv dtor `0x80A60580`, under bt-list lock `0x83CC2768`, after unlinking from global list; d_close `0x80A5FD50` = `return 0` (frees nothing); d_ioctl `0x80A5FF50` frees nothing | yes (game opens /dev/bt) | **NO double-free; dangle still fire-gated** — see detail below |
| **kqueue struct** (296, M_KQUEUE `0x81CD94B0`) | `sys_kqueue 0x8051B610` / `sys_kqueueex 0x8051B8A0` (per-fd) | error-path free before fd install (kqueueex cred-copyinstr fail) XOR last-close free (`kqueue_close`); mutually exclusive, single-owner | yes | **BALANCED** (standard FreeBSD single-owner; M_KQUEUE's other free sites are different sub-objects/knote lists, not the 296 struct) |
| **itimers container** (288, M_KTIMER `0x81D12160`) | `sys_ktimer_create 0x808C9A30` into `proc+952` | per-**process singleton** (racing creator frees its spare; real one freed only in `process_dtor 0x80744A30` at proc exit) — not attacker-destroyable on demand; individual timers are a **dedicated UMA zone** (`uma_zalloc 0x83B558F8`), out of scope | yes | **Not a free-on-demand target** (singleton + out-of-scope zone) |
| **cloudsd priv** (296, type `0x82435B00`) | `cloudsd_open 0x808ACCE0` | per-open cdevpriv (dtor `0x8046ADC0`); `cloudsd_close` frees nothing | **NO** — open gated to the **shell_core process** (`sub_80475510(ucred)` + "not shell_core process" bail) | out of scope (priv-gated) |
| **aio request arrays** (40·n / 88·n, M_aio `0x81CBDC80` etc.) | `setup_rwreqs 0x805BAE41`, `aio_multi_delete/cancel` | arrays CAN land in 257..512 for attacker-chosen request counts (88·n: n=3→264…n=5→440; 40·n: n=7→280…) | yes | **CLOSED** — Sony aio double-free patched on 14.x with no sibling variant (sibling audit 2026-12-05, see [[relapse-aio-rw-plan]]); cred refcount on the holder also defended by NULLing (audit above) |
| **ip6 pktopts copies** (8·nseg+8, M_IP6OPT `0x8242DB90`) | ip6 copypktopts `0x80841680` / setpktopt | rthdr/hbh/dest copies up to 512; freed on replace/clear | yes (AF_INET6 setsockopt) | **BALANCED** — all pktopts mutation serialized under INP write lock (FreeBSD-standard); no concurrent-setsockopt double-free |
| PFS metadata (328, various `pfs_*`) | ~40 `pfs_*` sites | transient per-I/O buffers freed in the same call; not persistently referenced by an attacker-held handle | partial (file I/O on mounted pfs) | **transient** — no free-on-demand dangling reference |
| routing/storage singletons (416 rib head, 480 g6info, storage softcs) | rib/az/m2storage/nvme/a53io | per-fib / per-device singletons or not sandbox-reachable | mostly NO | not free-on-demand |

Lower-priority syscall-reachable 512 allocs noted but not deep-audited (transient or cap-gated): `sys_get_paging_stats_of_all_objects` 296 (copyout-then-free transient), `mdbg_pevt_MTX` 496 (mdbg event buffer — mdbg world, cmd-8 bit-0x100 bypass; worth a later look but not a clean per-object create/destroy handle).

### bt softc free under the relaxed (no-fire) requirement — RE-EXAMINED, still walled

Task point 3 asked whether bt's **softc free itself** (independent of the knote fire) is re-weaponizable now
that we only need a reclaimable free-while-referenced 512 slot, not a CFI-valid knlist fire. Answer: **no.**
- **No double-free.** The 416 softc has exactly **one** free site — the cdevpriv dtor `0x80A60580`. d_close
  is a no-op, d_ioctl never frees it, and the dtor runs exactly once (devfs `destroy_cdevpriv` calls it once
  under the cdevpriv mutex). The open error path `0x80A5FC70` frees the softc only *before* fd install
  (mutually exclusive with the dtor). bt sub-objects (softc+0x180/+0x188 list, also M_bt, via dtor and
  `sub_80A608C0`) are each unlinked under the bt-list lock `0x83CC2768` before free — single-owner too.
- **No fire-free use of the dangling slot.** After the dtor frees S, the only surviving references are (a) a
  knote `kn_hook=S` and (b) the global bt list. The dtor unlinks S from the global list **under the list
  lock** before freeing, so no lock-free reader hits freed S. Every actual *use* of a dangling S routes
  through the knlist (`knlist_remove`/`knlist_lock` → `kl_lock(kl_lockarg)`), which **requires a CFI-valid
  function pointer** — the exact 14.00-gadget wall from [[finding-15-bt-knlist-uaf]]. There is **no code path
  where the kernel reads the reclaimed 416 slot as a `ucred`**, so the cred-alias trick (which needs only a
  double-free to flip ownership onto a cred, or a data-only deref) has nothing to attach to. The relaxed
  requirement does not rescue bt: it removes the need for the fire, but bt offers no second free and no
  fire-free deref of the dangling slot.

### Conclusion — NO usable 512-bucket free primitive found

Across the full reachable 257..512 malloc surface, every per-open/per-request/per-object allocation an
unprivileged process can create and destroy pairs each free with single ownership (error-vs-install paths
mutually exclusive; list objects unlinked under lock before free). The historically free-bug-prone object
(aio request arrays, which *can* be 512-bucket) is patched/closed. bt — the one confirmed 512-bucket UAF — is
**still single-free + fire-gated** even under the relaxed no-fire requirement: no double-free exists, and the
dangling softc can only be *used* through the knlist CFI path.

**Net:** the 512-bucket-free → cred-alias angle is **NEGATIVE** for the currently-known surface, matching the
independent walls in [[finding-s1-cap62-attack]] (cross-cache page-to-VM) and [[finding-15-bt-knlist-uaf]]
(fd-keyed dangle + CFI fire). A usable cred alias still needs a **NEW** bug: a genuine double-free of a
257..512 malloc object, an OOB write into the 512 bucket, or a non-fd-keyed dangling free. Best remaining
leads to probe next if revisited: `mdbg_pevt_MTX` (496, game-reachable via the cmd-8 bypass — free lifecycle
not yet mapped) and a structural double-free sweep over the 97 constant-512 sites' error paths.

## mdbg_pevt_MTX (496) free-lifecycle trace (2026-12-06)

Traced the one object the prior two 512-bucket sweeps left untouched. **Verdict: NO double-free, NO usable
UAF. Not a free-on-demand target.** It is a per-process singleton freed exactly once, at process exit, with
NULL-before-free under lock — the same dead category as the itimers container.

### Object identity (confirmed)
- **Allocator** `0xffffffff80ec8600` (IDA auto-names it `mdbg_pevt_MTX` after the mtx name string). Does
  `v5 = malloc(0x1F0 /*496*/, &mdbgctx_type 0x82E44A20, WAITOK=0x102)`. Type short-name = `"mdbgctx"`
  (`0x81565889`). **496 → 512 kmem bucket confirmed** (kmemzones boundary entry `0x1fe`=510 at
  `0x82E3C390`; next-smaller boundary `0xfe`=254, so 257..510 ⇒ the 512 bucket). This is the mDBG per-process
  "debug event provider" context ("mdbg_pevt" / "mDBG Debug event").
- **Stored at `proc+1384` (0x568)**, a per-process singleton. Init sets an internal mutex at `+40`, two list
  heads (`+64`/`+208`), and callback pointers `j_mdbg_proc_debug_pause`(+320) / `sub_804745A0`(+296).
- Allocation is **lazy, double-checked-locking**: lock `proc+328`, read `*(proc+1384)`, unlock; if 0, malloc,
  init, re-lock, store into `proc+1384`, unlock.

### Who allocates (reachable unprivileged)
`sys_mdbg_service` (`0x80ECDBF0`) ensure-exists calls in cmds **1, 8, 0xB, 0x23** (and others), plus
`sub_80ED10B0`. **cmd 8 self-sets `td+0x528 |= 0x100`** (the bypass bit) and allocates — allocation needs no
cap-62. So a game process can force the pevt into existence. (cmd 0xA's debug-read is cap-gated at
`sub_80811680(td_ucred)` separately — irrelevant to the free question since no command frees the pevt.)

### Who frees — the decisive fact
**Exactly ONE free site for the 496 singleton**, in `0xffffffff80ed0a60` (auto-named
`msg_mdbg_warning_invalid_event_count`). This function is **registered as the kernel `process_exit`
EVENTHANDLER** — `mdbg_current_incident` (`0x80ed0690`) installs it with the literals `"process_exit"` /
`"procexit_handler"`. Its teardown sequence:
1. lock `proc+328`; `v12 = *(proc+1384)`; **`*(proc+1384) = 0` (NULL-before-free)**; unlock.
2. drain the two knote/event lists (`v12+272`, `v12+304`), fire the notify.
3. iterate all threads (`proc+16` list): for each with bit `0x400` set, `free(td+1400)`/`free(td+1408)` and
   NULL them (the per-thread debug-register buffers — see below).
4. free every container sub-object (`v12+192`, `+88`, `+240`, `+392`, `+400`), each NULLed; free event
   entries (type `0x82E44A90`); `mtx_destroy(v12+40)`.
5. `free(v12, mdbgctx)` — the 496 container, last.

**No mdbg command frees the singleton.** Every command only *reads* `*(proc+1384)` (always under the
`proc+328` mutex) and uses it; on NULL it re-allocates or returns `ESRCH`(3) (cmd 9, line 574/621).

### The other mdbgctx-typed frees are NOT this object
All `free(...,&0x82E44A20)` sites inside `sys_mdbg_service` free freshly-malloc'd **local or thread-local**
buffers on error/readback paths, not the singleton:
- cmd 1 line 357: frees the loser of a race to install the 216-byte sub-object at `pevt+240` (checks
  `*(pevt+240)==0` under lock, frees its own temp if it lost) — leak-free, not a double-free. 216 → **256**
  bucket anyway.
- cmd 0x11/0x1E (`0x80ECD0F0`, `0x80ec8490`): alloc 1152/64/1024-byte debug-register buffers into
  `td+1400`(v175)/`td+1408`(v176), guarded by bit `0x400`. cmd 0x12 frees them and NULLs both, clearing bit
  `0x400` under `proc+328` first; the exit handler frees them under the same bit+lock gate. Mutually
  serialized → no double-free. Sizes 1152/1024/64 are **not** the 512 bucket, and these are per-thread, not
  the pevt.
- cmd 0x23 line 1592: frees `v292`, a transient copyinstr'd event-name buffer, on the reject path (NULL
  guard); owned by the event entry otherwise.

### Verdict detail
- **Double-free: NO.** Single free site. The lazy-alloc DCL race can only *leak* (two concurrent allocs → the
  second's store overwrites `proc+1384`, the first 496 object is orphaned, never freed) — the wrong direction,
  exactly like the `syncache_add` over-hold in the cred audit above.
- **UAF / dangling-after-free: NO.** Free is NULL-before-free under `proc+328`; reads are under the same
  mutex, so a post-free command sees NULL and re-allocs/errors. A theoretical use-after-unlock race exists
  (e.g. cmd 8 reads `v107=*(proc+1384)` under `+328`, unlocks at line 511, then locks `v107+40` at line 512),
  but the only racing freer is the `process_exit` handler, which fires **only when this proc is exiting**
  (`exit1`/`thread_single` is already reaping the other threads), and the proc's own `p_ucred` is being
  destroyed in the same teardown. There is no live process left to reclaim a forged cred into, no later
  cap-62 check to satisfy. Not weaponizable.
- **Free-on-demand: NONE.** An unprivileged process cannot free the pevt while keeping its proc alive — the
  only free is its own `process_exit`. Same dead category as the itimers singleton.

### Conclusion
`mdbg_pevt_MTX` (496 → 512 bucket) is **NOT** a usable double-free/UAF and offers **no cred-alias path**.
Allocated lazily (cmd 8 et al., game-reachable via the `td+0x528|=0x100` bypass), freed exactly once at
`process_exit` with NULL-before-free under lock, all sub-objects NULLed. This closes the last untraced
512-bucket object from the hunt above. The 512-bucket-free → cred-alias angle remains **NEGATIVE** across the
full known surface; a usable cred alias still needs a genuinely new 257..512 double-free, 512-bucket OOB
write, or non-fd-keyed dangling free.
