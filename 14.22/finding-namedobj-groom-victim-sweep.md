# namedobj (557/558) groom: victim sweep of malloc-32/64 (14.22 static, 2026-12-11)

Question: does ZigZagBoi1 POC 11 (namedobj heap-spray) unlock any bug we missed?
Answer: no exploitable victim found. One missing upstream fix found (fsetown double registration, r367588), but its trigger is weak.

## Zone facts (verified)
- `malloc` (`0x80e34bd0`) picks the zone by size alone: `kmemsize[size]` → `kmemzones` (`0x82e3c390`, 48-byte entries). The malloc type does not matter.
- Usable sizes per class are 2 bytes short: entry `kz_size` = 0xe, 0x1e, 0x3e, ... So sizes 15..30 → **malloc-32** and 31..62 → **malloc-64**.
- **CORRECTION to POC 11:** the namedobj object (0x18) is in malloc-32, but the name buffer (`malloc(0x20)`) is in **malloc-64**, not 32. These are two different zones.
- namedobj uses flags `0x8002`. Flag 0x8000 selects the `"N(D5)"` zone at entry+0x28 when `sub_8081FC70(10)` is true. In the 13.60 live capture (kmemzones at `0xffffffffa0feb8d0`) every +0x28 slot is NULL, so on retail D5 is off and namedobj shares the normal zones. That 14.00 behaves the same is [INFERENCE].
- `create` also goes through `id_alloc_slot` (`0x805a24d0`), which can malloc a 0x20 per-slot lock object (malloc-64) when the id table grows.

## Sweep
I took all 261 constant-size malloc sites in 15..62 from the decomp corpus and cut them to the 130 in sandbox-plausible malloc types. Three scouts read every one. Results:
- No sandbox-reachable UAF, double free, or stale-pointer holder in multicast/source filters, moptions, ip6 pktopts, lockf, ksem, osem, evf, shm dict, dynlib nodes, jitshm, apr, mdbg events, bnet epollinfo, fifo, idtable, or knlist_alloc. `knlist_alloc` is used only for `p_klist`.
- `knlist_destroy` callers (the F15 class): the containers are softcs, sockets, vnodes, pipes and fpdfs nodes. All are in their own zones or in 256+ zones. None is in malloc-32/64.
- Dead or unreachable code defects, noted only: `geom_crypt_create_provider_node` `0x80a3ec20` frees a linked node when an M_NOWAIT alloc fails; `rbtree_insert_node_by_key` `0x80b110b0` has no callers; `vm_direct_memory_map_mmhub` `0x804dc2a0` frees `a1+48` without clearing it on 3 error paths, and its callers are VCN/codec paths, so reachability is unknown.

## F-SIGIO: fsetown double registration (missing FreeBSD r367588 / D27157, Nov 2020)
- `fsetown` `0x809399e0` holds only `sx_slock(proctree)`. It calls `funsetown` (`0x80939710`) and then inserts the new sigio onto `p+864` (p_sigiolst) or `pg+32`. It publishes `*sigiop` under SIGIO_LOCK `0x83bc1e70` without re-checking. This is the same shape as upstream before the fix.
- Two threads doing F_SETOWN/FIOSETOWN on the same fd both see NULL and both insert. The first sigio (malloc-64, 0x28) is left orphaned on the list, with `sio_myref` pointing at `&so->so_sigio` (socket+0x78, caller `0x805fca60`) or `pipe+216` (caller `0x80a11610`).
- After the fd is closed, `funsetownlst` `0x80939840` (proc exit, or pgrp free via `0x807459d0`) does `*(sio_myref) = 0`. That is an **8-byte zero write into the freed socket or pipe slot**. Both are type-stable zones.
- `funsetownlst` also has race 1 of r367588: it reads the first sigio's `+0` (proc/pgrp) and `+32` (pgid) before taking SIGIO_LOCK, then uses those pointers to lock and unlink. A namedobj name buffer is the right size to reclaim that freed sigio, and bytes 0..7 control the proc/pgrp pointer. The window is a few instructions, so I rate it unwinnable.
- **Trigger limit (static, before the console run):** `setpgid` (82) is `nosys` (`0x8076b0a0`, SIGSYS + 78). `setsid` (147, `0x804b0dc0`) is gated by `priv_check(680)`. So the sandbox cannot empty a pgrp on demand. The write fires only when the owning process exits, and pgid>0 has to be in the same session. **Rated low.** Worth revisiting only if a same-session sibling process can be made to exit on demand.

### Console result (14.00 WebKit, 2026-12-11, `galberik-userland/.../poc/sigio_session.js`)
- WebProcess: pid 232, ppid 55, sid 55, not a session leader. Pid 55 is our parent and leads the session.
- `getsid` scan of 1..320: 78 pids visible, **24 in our session** (55-57, 59, 61, 64-68, 70-78, 222-224, 228, 229). Pid 1 has sid 1, many kernel procs sid 0, plus sids 52 and 63.
- **Pipe `FIOSETOWN` works**: set(self)=0, FIOGETOWN reads back 232, set(pid 1)=-1 (other session, the negative control behaves as expected). That reaches `fsetown` through `0x80a11610`.
- Socket `FIOSETOWN`, and even FIOSETOWN 0 to clear the owner, return -1. `fcntl` F_SETOWN/F_GETOWN return -1 on both fds, so fcntl(92) appears filtered. No errno was captured.
- So the race is reachable on the pipe path, with sibling owners available (see the next section for the final verdict). The payoff is still only `*(pipe+216) = 0` into a freed pipe slot when the owning sibling exits. The pipe zone is type-stable, so the write only lands in a different object if the slab page is re-used across caches. **Still low.** Before racing, name the siblings and check whether any of them exits on demand (does it go away when we back out of the Guide?).

### Sibling naming (2026-12-11, `poc/sigio_siblings.js`)
- `kern.proc.pid` (sysctl 0xca, mib 1.14.1.pid) only answers for our own pid: 156 pids queried, 1 filled. Sony filters it to the caller.
- Our own record confirms the stock FreeBSD 11 kinfo_proc layout (size 0x448; pid +0x48, ppid +0x4c, pgid +0x50, sid +0x58, comm +0x1bf): `SceNKWebProcess`, pid 233, ppid 55, **pgid 55**, sid 55. We sit in our parent's pgrp.
- Pids across Guide reloads (getpid in the PIVOT_POST beacons) go up by 1–3 per run, …0xdb, 0xdc, 0xe7, 0xe8, 0xe9. So a reload creates only our WebProcess, and no same-session sibling dies or respawns with it. The 222–229 block appeared in the single 0xdc→0xe7 gap and has stayed since.
- **Verdict: F-SIGIO is dead in practice.** The only process in our session we can make exit on demand is ourselves. Every other owner is a long-lived shell/system process, and the zero-write lands in the type-stable pipe zone anyway.

## Spray comparison
- namedobj gives ≤31 user bytes with no NULs (copyinstr) in malloc-64, plus 8 controlled bytes at +8 of a 0x18 object in malloc-32. Count is unlimited.
- IPV6_PKTINFO (`ip6_setpktopt` `0x808419e0`) gives a 0x14-byte malloc-32 object with NUL-capable content (byte0 ≠ 0xFF; ifindex bytes 16-19 must be 0 or a valid index). One per socket, M_NOWAIT. For malloc-32 this is better content control than namedobj.
- sigio (0x28, malloc-64) works as a benign plug object: one per fd with an owner set.
