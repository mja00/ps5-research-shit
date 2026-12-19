# FINDING: Best alternative to socket-buffer stuffing for VM_ALLOC_SYSTEM container-0 drain (imo_grow realloc#2 trigger)

Target `14.22/kernel.elf`, unslid base `0xffffffff80210000`, FreeBSD 11.0-based. All addrs UNSLID.
Agent: ConsumerOpus, 2026-12-17. PAGE_SIZE = 0x4000 (16 KiB).

## Question
Socket-buffer stuffing (the prior recommended SYSTEM consumer) is dead in the WebKit sandbox:
RLIMIT_SBSIZE clamps sb <1 MB, non-block is not honored (SOCK_NONBLOCK/FIONBIO/fcntl all fail),
and a blocking write >~64 KiB HANGS. Find the best sandbox-reachable syscall that wires
**VM_ALLOC_SYSTEM, default-container-0, persistent** pages WITHOUT the RLIMIT_SBSIZE clamp,
ranked by pages/syscall.

## The class test (what "SYSTEM container-0 wired" means here)
A consumer qualifies iff its kernel allocation funnels through the DEFAULT container allocf:
`… -> kmem_malloc_arena_back (0x8070ce20) with arena ptr = *[0x81d291f8]
     -> vm_page_alloc(default container-0, VM_ALLOC_SYSTEM, 0x80db4a40)`,
with M_USE_RESERVE(0x200) CLEAR, and the pages WIRED (kmem never pages them out) and HELD.
This is the SAME path grow#32's 2048-slab fetch uses, so draining it below the SYSTEM reserve
(`free <= v_interrupt_free_min = 2`) is what fails realloc#2. Anything that faults NORMAL-class
pages (floor at `v_free_reserved`) cannot cross the band and is useless (= mlock/GPU/shm class).

`malloc(size)` (0x80e34bd0) split @ `qword_82E3C8F0 = 0x10000`:
- size <= 0x10000  -> UMA malloc zone keg, default allocf `pmap_alloc_range_free_wrapper`
  (0x80646f60) -> 0x8070ce20 -> SYSTEM. (8 items share one 16 KiB slab -> 0.125 pg/item.)
- size >  0x10000  -> `uma_large_malloc` (0x80646ED0), rounds size up to 0x4000, ONE caller
  (malloc). Verified: 0x80646f12 `call 0x8070ce20` with `rdi=*[0x81d291f8]` -> SAME SYSTEM
  default container, WIRED, no random per-CPU cache. **Every large kmem object in the kernel
  comes through `malloc(size>0x10000)`.**

====================================================================================
## RANKED ENUMERATION (sandbox-reachable SYSTEM/container-0/persistent, not RLIMIT_SBSIZE-gated)
====================================================================================

| rank | mechanism | alloc site | class/container | max bytes/syscall | pages/syscall | persistence | gate |
|---|---|---|---|---|---|---|---|
| **#1** | **blockpool_new (syscall 653)** | `malloc(0x410B0, M_WAITOK\|M_ZERO)` @`0x80bb75ed` -> large kmem 0x80646ED0 | **SYSTEM / cont-0 / WIRED** | 266416 -> **0x44000** | **17** | held in `bp_list` until fd close & all mmap refs = 0 | per-group COUNT cap -> EMFILE(24); arg must be readable int, `(*arg & 0xFFAFFFFF)==0`. **No RLIMIT_SBSIZE. No priv.** |
| **#2** | **IPv6 2048-opt hold-spray (setsockopt IPV6_RTHDR, 2040 B)** | `malloc(~2040, M_IP6OPT, M_NOWAIT)` -> 2048 UMA zone -> default allocf | SYSTEM / cont-0 / WIRED | 2048 | **0.125** (8 held = 1 fresh page) | held in inp `ip6_pktopts` until socket close/opt replace | ~1 ungated slot/fd (RTHDR). HOPOPTS/DSTOPTS priv-gated. No RLIMIT_SBSIZE. **NOWAIT => fails (ENOBUFS) at floor, never sleeps** |
| #3 | kqueue knlist grow (kevent EVFILT_READ/WRITE on ident=fd) | `malloc(8*roundup(ident+1,256), M_kqueue)` 0x8051FDF0 -> default allocf | SYSTEM / cont-0 / WIRED | 8*roundup(ident+1,256) | ident-scaled: **0.125 at fd<=100**, 6+ only at ident>=8192 | held in `kq+184` until kq close/regrow | needs HIGH fds (RLIMIT_NOFILE) to be dense; at fd<=100 it is a 2048-zone drainer/groom, not a page sink |
| X | pipe()+write (BIG_PIPE) | `pipespace` 0x80a127f0 -> `vm_map_find(pipe_map, obj=NULL, prot=3, cow=0)` 0x804d3570 | **NORMAL / pageable** (NOT wired) | 64 KiB | — | — | **RULED OUT**: faults NORMAL, floors at v_free_reserved. (Prior doc's "pipe=SYSTEM 4pg" was WRONG.) |
| X | SysV shm (shmget+shmat) / POSIX shm / anon mmap+fault | swap-backed OBJT_SWAP, faulted via vm_fault_hold | **NORMAL / pageable** | — | — | — | RULED OUT (floors at v_free_reserved; prior P1 ruling) |
| X | SysV msg (msgsnd) | boot-preallocated `msgpool`; **no `sys_msgsnd` symbol present** | n/a | n/a | n/a | n/a | not on-demand (copies into boot pool) + no symbols + sandbox-blocked. OUT |
| X | POSIX mq (mq_open/mq_send) | — | — | — | — | — | no `mqueue` symbols present; absent/blocked. OUT |
| X | extattr / ACL | `vfs_getextattr_stub_zero` (0x805377d0) | stubbed | — | — | — | extattr get STUBBED to zero on PS5 FS. OUT |
| X | aio (aio_read/write) | user buffers used in place; AIOCB = 560 B small zone | — | — | — | — | no persistent kernel copy; small. OUT |
| X | sysctl write / generic setsockopt optlen | transient `sooptcopyin`/malloc, freed after processing | — | — | — | TRANSIENT | not held. OUT |
| X | lvd `malloc(6352*v16)` (<=52 MB), ipmimgr(622) <=1 MB, audit_text, blockpool_ctl mgr | large kmem but… | SYSTEM | large | large | — | lvd/ipmimgr cred/auth-gated (ENOSYS) + privileged device; audit disabled. UNREACHABLE. OUT |

### Why #1 crushes clamped sockets
- **17 wired SYSTEM pages in ONE syscall, no write, no clamp, no blocking.** A socket buffer needs
  the blocked write path to fill; blockpool wires its 260 KiB synchronously at create.
- Reachable + ungated by privilege: on-console `653 blockpool_new(BAD) => ret=8` (real fd).
- The object owns no sub-buffer (bitmaps inline); exactly 17 pages, deterministic.
- Persistence proven (finding-blockpool-fd-lifetime.md): B freed ONLY at refcount 0 (fo_close
  `0x80BBC320` -> dtor `0x80BB7480` -> free `0x80E34E80`). Held for the whole fire window.

### The two blockpool caveats (must honor)
1. **Per-group count cap.** `blockpool_new` @`0x80bb7680`: if `*(proc+0x5d0) >= 0`, it checks
   `cnt[idx] (0x83DE5E90) < lim[idx] (0x83DE5EC0)` else returns EMFILE(24) and frees B. Both
   arrays are .bss (boot-set) -> cap value UNKNOWN statically, but > 0 (live fd observed). If
   `*(proc+0x5d0) < 0` the check is SKIPPED (unlimited). **ACTION: on-console, loop
   `syscall(653,&zero)` and count successes before EMFILE -> that is K_max.**
2. **M_WAITOK sleeps at the floor.** A blockpool whose 17-page alloc cannot complete (free would
   drop <=2) SLEEPS inside vm_page_alloc. Single-threaded ROP => a stall (permanent if the
   pagedaemon is starved). **=> use blockpool for the BULK only; stop >=1 step above the floor;
   do the final 1-page landing with the NOWAIT #2 spray.**

====================================================================================
## RECOMMENDED STARVE (replaces socket stuffing entirely; fd<=100, <=256 syscalls)
====================================================================================

Anchor fact: mlock (NORMAL, ungated, proven) drains `free` DOWN TO exactly `v_free_reserved`
(= page_count/768 + 26) and ENOMEMs there — a KNOWN anchor. blockpool then crosses the sub-floor
band `v_free_reserved -> ~8`, and the NOWAIT 2048-spray does the last few pages AND self-signals
the fire condition.

Let `R = v_free_reserved` (compute from domain-0 page_count = RAM_dom0/16384; ~447 for a 5.3 GB
domain, far less if dom0 is sub-RAM). Gap to cross below the NORMAL floor = `R - 2` pages.

**Step 0 (strip the pagedaemon):** `mlock()` a large region / loop mlock to ENOMEM. Wires all
easily-pageable memory and parks `free` at `R` (NORMAL floor). ~2-8 syscalls.

**Step 1 (drain the 2048 zone's free items):** spray held IPV6_RTHDR (2040 B) across a pool of
AF_INET6 UDP sockets so the next `malloc(1512)` needs a FRESH slab. (Also primes Step 3.)

**Step 2 (bulk cross, #1 blockpool):** `K = floor((R - 8) / 17)` times:
```
cfg = 0;                                    // int, readable, bits (*cfg & 0xFFAFFFFF)==0
fd[i] = syscall(653 /*blockpool_new*/, &cfg);   // wires 17 SYSTEM cont-0 pages, held
```
Lands `free ~= R - 17*K  in [8,24]`. K ~= 26 for R~447 (26 fds, 26 syscalls). **Never let a
blockpool cross the floor** (that is why K uses `R-8`, and why K<=K_max from the cap probe).
If K_max < floor((R-8)/17): cross as far as blockpool allows, then widen Step 3's socket pool.

**Step 3 (fine landing + trigger-arm, #2 NOWAIT 2048-spray):** keep issuing held 2048-zone
NOWAIT allocs (setsockopt(IPV6_RTHDR,2040) on fresh/extra inet6 sockets; 1 held obj/fd, 8 held =
1 fresh SYSTEM page) until one returns **ENOBUFS**. With the daemon starved (Step 0) `free` is
monotone, so ENOBUFS == `free` hit 2 == the 2048 zone is empty AND the next SYSTEM page alloc
fails. Band here is only `(free_after_step2 - 2) <= ~22 pages = <=176 held objs`; land Step 2 to
leave `free<=10` so the band is `<=8 pg = <=64 objs <=64 fds` (comfortable in the ~74 spare fds).

**Step 4 (fire, same batch, no yield):** immediately `setsockopt(IP_ADD_MEMBERSHIP)` the 32nd
group -> `imo_grow` -> realloc#2 `malloc(1512,M_NOWAIT)` -> 2048 zone empty -> fresh-slab
`vm_page_alloc(default cont-0, SYSTEM)` sees `free<=2` -> returns 0 -> realloc NULL -> partial-
realloc DOUBLE-FREE of the OLD 248 B membership array (256-zone, M_IPMOPTS). HAVE.

Budget check (worst case R~447): mlock ~6 + RTHDR pre-drain ~16 + blockpool 26 + socket()/opt
fine ~64 + grow setup ~6  ~= 120 syscalls, ~55 fds. Well inside 256 / 100.

## Fallback socket shape (only if K_max is tiny AND #2 density is insufficient)
If blockpool is capped to a handful AND the fine band cannot be covered: use socket buffers in
the ONLY shape that fits the clamp without hanging — **many small writes that never exceed the
per-sb clamp**: per socket, `setsockopt(SO_SNDBUF/ SO_RCVBUF, clamp)`, then write in <=64 KiB
chunks (each fits -> returns, no block) up to just under the clamp; use `socketpair(AF_UNIX,
SOCK_STREAM)` or UDP self-send into SO_RCVBUF so no reader drains. Per socket ~= clamp bytes of
wired jumbo16 (SYSTEM). For gap G pages use `k = ceil(G*16384 / clamp)` sockets (measure clamp
on-console; ~256 KiB => 16 pg/sock => k~=G/16). Keep writes <= clamp to avoid the hang. This is
strictly worse than blockpool (needs the blocking write path) and is the last resort.

## Caveats / open items
- blockpool per-group cap value is .bss/boot-set — MUST probe K_max on-console (loop 653 to EMFILE).
- `v_free_reserved` depends on domain-0 page_count (boot) — read/compute on-console to set K.
- #2 ungated slot count/fd (RTHDR=1; HOPOPTS/DSTOPTS priv-gated) — confirm on-console if the fine
  band needs >1 slot/fd.
- Keep Steps 2->4 contiguous; Step 0 neutralizes the pagedaemon refill race.
