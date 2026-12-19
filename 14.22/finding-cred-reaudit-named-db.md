# Cred-UAF re-audit on the NAMED IDA DB — 2026-12-12

Authorized Sony HackerOne audit. Re-run of the cred double-free / refcount-underflow hunt (the
direct cap-62 primitive) against `kernel_named_next_work.i64` (~25k named functions), replacing the
2026-12-06 pass that ran on unnamed decomp. 4-agent swarm, one subsystem cluster each, each with a
private idalib scratch copy. Deeper than the prior pass: full lock/race analysis + named reachability.

## Target recap
`ucred` = `malloc(360, M_cred)` → 512 kmem bucket (RTHDR(472)-reclaimable from sandbox). A free of a
still-referenced cred → reclaim with `+0x60=1<<62` → cap-62, **no gadget/CFI/RVA**. crfree =
`0x804b15c0` (DB mislabels `apic_release_resource_refcount`), crhold = `0x804b3300`, crget `0x804b1320`.

## Result: NO reachable cred double-free / underflow / borrowed-free. All 45 crfree callers SAFE/GATED.

| Cluster | Verdict | Decisive fact | Report |
|---|---|---|---|
| TCP / P2P / syncache / pcb (Sony-custom, S1 turf) | SAFE | listener `so_cred` pinned by listen socket; every transient holder (`sc_cred`+0x88, child `so_cred`+0x318, `tw_cred`+0x20, `inp_cred`+0x60) does its own crhold, dropped once; syncache unlinks under bucket lock before the sleeping `sonewconn`. S1 is a page-level reclaim, **not** a cred slip. | `cred-audit-tcp-p2p.md` |
| aio (double-free pedigree) | SAFE / GATED | kaiocb cred: 1 owned `crhold(p_ucred)`@job+0x50, dropped once; all teardown holds aioinfo mtx continuously remove→crfree→uma_free; double-unlink trips TAILQ panic (DoS). aio syscalls jail/cap-gated (683). `aio_obj_cancel_split_entries` is actually SCE GPU-debug (dbggc), GPU-debug-authority GATED. | `cred-audit-aio.md` |
| thread / proc / fork / exec | SAFE | COW discipline intact; td_ucred single-hold freed on one of 3 disjoint paths; `thread_sync_cred_from_proc` holds new p_ucred under p_mtx, frees only its own old cached cred; exec double-free explicitly defended via install-flag `v286`. Only defect = `crfree(NULL)` DoS on fork alloc-fail path. | `cred-audit-thread-proc.md` |
| fd / file / kqueue / umtx-shm | SAFE | sigio: private `crhold(td_ucred)` freed once, both paths NULL+unlink under SIGIO_LOCK; the real double-F_SETOWN race only orphans a record → NULL write (**confirms prior "clears pointers"**, wrong primitive). fdrop `crfree(f_cred)` guarded by `f_count!=0` panic; kqueue/umtx-shm single-drain. | `cred-audit-fd-file-umtx.md` |

## New leads surfaced (ranked)
1. **fd `struct file` f_count underflow → fdrop's `crfree(f_cred)`.** The fd/file cluster is cred-clean
   *given correct f_count*. An f_count underflow (dup/close/SCM_RIGHTS fd-refcount race) would make
   fdrop fire crfree on a still-referenced file's cred = indirect cred-DF. **The fd-refcount surface is
   now the highest-value target** — it converts any fd-refcount bug into the cap-62 primitive.
2. **DCE/GNM "aio-object" crfree sites** `0x805b8c69`, `0x805bb4df` (outside POSIX-aio) — unaudited;
   DCE is partially sandbox-reachable. Check their object lifecycle.
3. `crfree(NULL)` fork DoS — not a primitive, but confirms Sony didn't harden every error path.

## Bottom line
The cred object itself has no internal free bug on the entire reachable surface — confirmed twice now,
the second time with named reachability + race/lock analysis. cap-62 via a *direct* cred free is dead.
The remaining viable route to a cred free is **indirect**: underflow the refcount of an object that
*owns* a cred (a struct file, via f_count), so its normal teardown frees the still-referenced cred.
That is a different hunt (fd-refcount), and it is the recommended next swarm.

Tooling: `tools/ida_decomp.py` (named-DB Hex-Rays, per-worker `IDA_SCRATCH`), `knw_names.txt`.
