# Kernel audits (PS5 14.00 / 14.22)

This document consolidates the static and on-console kernel audit work for PS5 firmware 14.00 and 14.22. It covers the numbered findings in the master summary (12, 14, 6, 7, 1, 2, 8, 13a, 13b, 10, 3, 4, 9, 5), the function-class audits (credentials, file descriptors, dmem/GPU memory, copyin and out-of-bounds writes, TOCTOU, uninitialised reads), and the reaudits that closed or downgraded several leads. The only finding confirmed on the console from a WebKit sandbox is finding 12 (routing socket RTM_GET over-read). Finding 14 is gated: its type-3 unlock was falsified on console. Finding 6 is a confirmed reachable use-after-free that is not weaponisable from the WebKit sandbox. Finding 7's race is real and its reclaim was accepted on a 14.00 console. Most other items are static-only, dead, or superseded. Addresses are 14.22 unless marked 13.60 or 14.00.

## Status

| Finding / approach | Status | Reason |
|---|---|---|
| 12. Routing socket RTM_GET over-read (kernel stack leak) | confirmed on console | Disassembly plus on-console PoC, 2026-12-02, from WebKit sandbox. Only on-console reachability confirmation in the master. |
| 14. /dev/hid ioctl 0xc0484851 sub-op 2 unchecked index (aimable OOB r/w) | gated | Type-3 unlock falsified on console 2026-12-05 (`0x803b0002`). Stands as gated on a live type-0 class (`0x83e30978`). Full call trace done. |
| 14a. Type-3 HID ioctl surface | dead | 26 handlers swept, all bounded (2026-12-05). |
| 6. /dev/dce user-EOP create/destroy race (UAF write) | confirmed on console (race); not weaponisable from WebKit | Single-free fast path confirmed on console. Exhaustion routes closed. Confirmed reachable UAF, not weaponisable from the WebKit sandbox. |
| 7. dce-event knote attach races /dev/dce last close | confirmed on console (race and reclaim); exploit open | Race real. Reclaim via `setsockopt(41, 51 IPV6_RTHDR, buf, 152)` accepted on 14.00 console. Earlier EPERM verdict (`dce_f7probe2.js`) retracted (errno collapse). 2026-12-05 fire attempt got 0 reclaim hits. |
| 1. Blockpool entry split desyncs slot index (stale PTE) | static only (partly on console) | `blockpool_open(0)` returns handle 8 on console. Map, split and unmap mechanics pending on console. |
| 2. Socket partner pointer `so+0x448` without lock (UAF race) | static only | Race real. Exploitability beyond DoS unproven. Earlier NOFREE type-stable inference superseded by zone flags 0x420 (NOFREE clear). |
| 8. regmgr_call bin/str length uncapped | static only, downgraded to low | 13.60 live table maximum declared size is 2000 bytes, below the 2048-byte buffer. |
| 13a. tcp_pulloutofband in-place edit | static only | High confidence that the fix is missing. Not exploited. |
| 13b. thr_kill2 ignores p_cansignal | static only | Cross-process signal bypass, high confidence from disassembly. |
| 10. ipmimgr_call cmd 299 under-count | static only | Heap overflow, high confidence, low value. |
| 3. vm_map_delete end-straddle | static only | Over-unmap, high confidence, low impact. |
| 4. IPV6_2292DSTOPTS cmsg leak | static only | Memory leak (DoS), high confidence. |
| 9. apr_submit unchecked type | static only | DoS, high confidence. |
| 5. virtual_query_by_pid foreign map read | static only | Privileged UAF race, low confidence. Agent-only analysis. |
| Credentials: aio cluster | static only, SAFE/GATED | No reachable double-free. Third caller `aio_obj_cancel_split_entries` GATED behind GPU-debug authority. Worst case is a bad-link panic. |
| Credentials: thread/proc | static only, SAFE | Teardown balanced. Fork-path crfree(NULL) DoS is memory-pressure gated. |
| Credentials: fd/file/umtx | static only, SAFE | Zero cred double-free. SIGIO double-register gives NULL write only. |
| Credentials: TCP/P2P/syncache | static only, SAFE | No cred UAF. Caveat: indirect and vtable calls unresolved by decompiler. |
| Credentials: DCE aio-object | static only, SAFE | crfree sites are SceIdTable objects, not kaiocb. |
| Credentials: named DB reaudit (2026-12-05) | static only, SAFE/GATED | Free paths SAFE/GATED. |
| dmem / GPU VM map | static only, SAFE/GATED | One unresolved narrow residual (stale PDE ordering vs page free). |
| dmem ownership gap | static only, SAFE | Confined to carve-out and owned pages. |
| dmem handle | static only, SAFE/GATED | Privileged configure path only. |
| dmem mapbounds | static only, SAFE/GATED | CPU map path SAFE; residual deferred to alloc side. |
| fd refcount family (fget, SCM_RIGHTS/unp GC, Sony-custom, syscall wrappers) | static only, no underflow found | Underflow lead, if real, lies outside these. |
| SCM_RIGHTS f_count overflow | dead | Needs at least 192 GiB filedescent leak against 16 GB console. |
| imo_grow double-free | VALIDATED REAL + UNPATCHED in 14.22 (instruction-level, static); reachability confirmed on 14.00 console | grow#32=0x3b is necessary but not sufficient. Feasibility wall on console (2026-12-17): partition_free must be below about 1.07 GB. Weaponisation: GPU-DMA reclaim plan vs pure-UMA type confusion (2026-12-17 swarm); both unresolved. |
| imo_grow SYSTEM-reserve starvation | static only, unresolved | mlock starvation does not fail realloc#2 (SYSTEM vs NORMAL reserve). Socket stuffing conflict open (see Open questions). |
| AJM fragment-queue overflow | dead | Closed as not an overflow: `v43[0x120]` is a 64-capped allocator page count. |
| OOB copyin sweep (109 records, 101 unique functions) | static only, no BUG | 73 reviewed: 65 SAFE, 2 GATED, 6 UNRESOLVED generic helpers. Caller `0xffffffff8051c1c0` closed. |
| OOB insert memmoves | static only, SAFE | Creator rejects names over 255. Trailer memmove bounded. Seven functions SAFE. |
| OOB string zero | static only | No OOB zero/copy primitive (helpers bzero `0x80460C20`, memcpy `0x80460CE0`). Residual, unresolved-low: FS zero-fill `0x8068da50` / `0x80e804c0`. |
| TOCTOU audit | static only, SAFE | No double-fetch bug. All 14 handlers SAFE. Length re-sampling after check does not occur. |
| Uninitialised read: dev | static only, no reachable read | 36 non-M_ZERO sites reviewed. Cap-62 creators GATED. |
| Uninitialised read: net | static only, no reachable read | 1-byte hop-limit uninit read is timer-only, SAFE. One OOB candidate handed off. |
| Blockpool fd object (653, 2026-12-10) | static only, no lifetime bug | Residual is a refcount leak in the type-11 pager path, not a UAF. |
| FSEL / SELRECORD callers | static only, clean | `selrecord` `0x806f8120`; sites `vn_pollrecord` `0x807556e0` (seldrain `0x806f7f40` before free) and sockbuf poll helper `0x80b31750`. |
| FTIMER / EVFILT_TIMER | static only, clean | No magazine-free UAF; `filt_timerdetach` `0x8051f490` drains via `0x80dc6330`. |
| Frameshift class | static only | No pin-and-advance primitive in the sandbox-reachable surface; AJM lead closed as not an overflow. See Dead ends. |
| Three-class reaudit | static only | Consolidated into the family verdicts above. |

## Confirmed facts

### Firmware and base addresses

| Item | Value | Firmware / source statement |
|---|---|---|
| Unslid kernel base | `0xffffffff80210000` | 14.22 |
| F12 slide formula | `slide = leaked_r15 - 0xffffffff83b5c310` | 14.00 console |
| F12 measured slide | `0x409F0000` (2026-12-02); `0x435b0000` (2026-12-05, boot-specific) | 14.00 console |
| F12 text base | `0xffffffffc0c00000` | 14.22 |
| 14.00 `.text` vs 14.22 | matches only in the low entry region | Static comparison |

### Finding 12 and 14

| Item | Address / value | Notes |
|---|---|---|
| F14 forwarder | `0x80c7bb80` | 14.22 |
| F14 validator | `0x806688a0` | 14.22 |
| F14 leaf | `0x80cf0f30` | 14.22 |
| F14 leaf (13.60) | `0x80cd91c0` | 13.60 |
| F14 ioctl register / unregister | `0x80084805` / `0x80084806` | 14.22 |
| F14 dispatcher | `0x808a5080` | 14.22 |
| F14 cap-62 gate | `0x80811cb0` (on-console) / `0x80811680` (inferred) | Conflict, see Open questions |
| F14 type-3 class value (falsified path) | `0x803b0002` | Console 2026-12-05 |
| F14 live type-0 class | `0x83e30978` | Gate that remains |

### Finding 6, 7, 1, 2, 8, 13, 10, 3, 4, 9, 5

| Finding | Item | Address / value |
|---|---|---|
| 6 | EOP create `0x80a74680` writes `+0x18` (GPU VA), `+0x20` (DMAP), `+0x28 = 0x170` | 14.22 |
| 6 | EOP destroy | `0x80a74740` |
| 6 | EOP lock | `0x83b44428` |
| 6 | dce-event table | `0xffffffff840312d0` (166 entries, stride 0x20; 5 records per EOP, scans bounded by `cmp …,0xa6`) |
| 6 | live-EOP ceiling | 166/5 = 33 system-wide; 17 live fit only because 16 pre-exist (static arithmetic, medium confidence). Exhaustion return `0xc` at `0x80e757fd`, fatal `ud2` at `0x808a1247` (13.60 `0x808a4d57`). On console: 17 live OK, 18 panics. |
| 6 | sole reset reference | `0x80e75960` (unit-wide record clear), one tail `jmp` at `0x808a0caf` in `destroy-all 0x808a0c00`, reached only when `dec dword [softc+0x28]` hits 0 (`0x808a1f3e`) |
| 6 | panic string `dce-usereop[215]` | `0x808a1247` |
| 6 | 4096-zone allocator `malloc 0x80e34bd0`, size in [0x801,0x1000] | 14.22 (V2: ~2384 malloc callers census, 39–45 fixed in-zone sites, all non-sandbox) |
| 6 | gc pre-dispatch context-acquire `0x809301c0` (mode 3), top handler `0x809300a0`, dispatcher `0x80926970`, authid gate `0x80811e10` | 14.22 (gc copyin buffer held across it; sleep gated by `[ctx+0x5c0]==1`, only set by gc `d_open` `0x8092eab0`, cleared on exit `0x8092eb69`; not sandbox-armable) |
| 6 | gc 13.60 equivalent `0x809322c0` | 13.60 (instruction-identical structure) |
| 6 | comm slot (app comm area) | `0xc80004000`; `WPROBE VERDICT CPU-WRITABLE` on console 2026-12-03 (`poc/dce_wprobe.js`, `comm_ret=0`) |
| 6 | CFI idiom | `lea table; sub tgt; ror tgt,3; cmp count; ja bail`; ~6461 sites in 14.22, ~6436 in 13.60 |
| 6 | unguarded direct `call [reg+0x20]` | `0x806a776f`, `0x80dc5808` (static) |
| 7 | knlist (in O) | `O+0x30`; `knlist_add` `0x8051c6d0` sets `kn->kn_knlist = &O->knlist` |
| 7 | `dce_drop_knotes` | `0x80e755c0` → `0x8051d120(proc, -13, pid)` |
| 7 | global list lock / unlink | `0x83b44408` (mutex), `0x83b44428` (spin), list `0x83b44488` |
| 7 | detach (do not reopen /dev/dce to trigger) | `0x80e76450`; new object makes `knlist_remove` NULL-deref (panic, static) |
| 7 | 0x98-byte object malloc type | `0x82434c60` |
| 7 | CFI valid void(void*) targets | ~2,250 (static) |
| 7 | knote attach | `0xffffffff80e76370` |
| 7 | lookup | `0x808a1400` |
| 7 | destructor | `0x808a1ec0` |
| 7 | `free(O, 0x98)` | `0x808a200f` |
| 7 | `kqueue_register` | `0x8051ac90` |
| 7 | CFI table | `0x8046d260` |
| 7 | CFI-miss panic | `0x80658740` |
| 7 | reclaim call | `setsockopt(41, 51 IPV6_RTHDR, buf, 152)` |
| 1 | `sys_blockpool_unmap` | `0x80bb9680` |
| 1 | `sys_blockpool_map` | `0x80bb8de0` |
| 1 | ABI | 653 narg=1, 654 narg=5, 655 narg=3 |
| 1 | sysent table | `0xffffffff810aa950`, stride 0x30 |
| 8 | `sys_regmgr_call` | `0xffffffff80d181d0` |
| 8 | regmgr table | `0x83f382b0` |
| 4 | `ip6_setpktopt` | `0xffffffff808419e0` |
| 4 | `ip6_clearpktopts` | `0xffffffff808413f0` |
| 9 | `sys_apr_submit` | `0x8084d4d0` |
| 9 | assert | `0x80ec8050` |
| 10 | `ipmimgr_call` cmd 299 | `0xffffffff80e2ee70` |
| 3 | `vm_map_delete` | `0xffffffff804d13d0` |
| 5 | `virtual_query_by_pid` | `0xffffffff80ce3140` |
| 13a | `tcp_pulloutofband` | `0xffffffff809ecc10` |
| 13b | `sys_thr_kill2` | `0xffffffff80641570` |

**Finding 7 gate status (medium confidence).** The race is real. The lookup `0x808a1400` drops its lock before returning, so the destructor windows (`0x808a1f39`, `0x808a1f91`, free at `0x808a200f`) are open. The object is a 256-bucket `malloc(0x98)` with type `0x82434c60`, not a 4096-byte zone.
- Gate 1 (reclaim): `setsockopt(41, 51, buf, 152)` (IPV6_RTHDR) persistently holds a `M_IP6OPT` chunk at `ip6_pktopts+0x70` in the 256 bucket (malloc `0x80841c40`, handler `0x80841bc2`; `segleft == ip6r_len/2` required). Accepted on the 14.00 console (`poc/dce_f7probe3.js`, `rthdr152=0`). The earlier `dce_f7probe2.js` EPERM verdict is retracted (errno collapse and a `segleft` bug).
- Gate 2 (CFI): slot table `[0x80468c10..0x8046d260]`, 2251 slots, 24 write-what-where gadgets (strongest `0x8046c870`→`0x80d076d0`), at least three arbitrary-free wrappers. Impact cleared, but needs one kernel data VA leak. Addresses are 14.22-specific and must be re-derived for 14.00.
- Gate 2b (KASLR-only): constant-write slot `0x8046cea0`→`0x80e23a90`. No escalating global found; `0x82b0dcb0` only grants PRIV_VM_MLOCK/MUNLOCK; MAC is stripped; W^X is hypervisor-backed. Current severity: DoS only.
- Linchpin: Findings 6 and 7 both need one kernel VA of controlled-content memory. The comm-area DMAP VA is computed per boot (`0x80e1c2b5`) and never leaked.
- Open: the AF_INET6 + setsockopt sandbox permission on console (probe `setsockopt(s, 41, 51, buf, 136)` recommended).

**Finding 1 (blockpool split desync, static).** Splitting a blockpool entry with minherit (`0x804d69f0`) or madvise (`0x804d6590`) clips with no `obj+0x9d == 0xb` guard, which vm_map_protect, vm_map_delete and the mname helper do have. `sys_blockpool_unmap` (`0x80bb9680`), `sys_blockpool_map` (`0x80bb8de0`), batch and move compute the slot from `entry->start` alone, ignoring `entry->offset` (+0x58). `mtypeprotect` (`0x804d56c0`) does it correctly. Effect: map at S, split at M, `blockpool_unmap(M, 64K)` frees slot 0's block but removes PTEs at M, leaving S writable onto a freed block (aliasing). Identical in 13.60 (`0x804de330`, `0x804e1e50`).
- ABI (sysent `0x810aa950`, stride 0x30): blockpool_open 653 narg1 (flags; bits 20/22 valid; no capability check); blockpool_map 654 narg5 (addr, len, prot, flags, block_index); blockpool_unmap 655 narg3 (addr, len, flags==0).
- Caveat: a block is 64 KiB of DMEM, not kernel heap. Freed blocks go to the blockpool free list (`0x80aff320`) and are dual-mapped into gvmsw. This is a DMEM/GPU aliasing primitive; it is a kernel read only if a freed DMEM page can be recycled into kernel-owned memory (unproven, console-testable).
- Open on console: entry initial offset == 0; DMEM→kernel page recycling; gvmsw staleness. `blockpool_open(0)` reachability is confirmed (handle 8).
- Static fd lifetime (`finding-blockpool-fd-lifetime.md`, static only, no symbols): the 260 KiB object (266416 bytes, `malloc` 0x410B0 via `sub_80646ED0`) has one alloc site and one free site, reached at refcount 0. It has no separately allocated sub-buffers and no realloc. Refcount `+88` is bumped by create (=1) and once per mapping in `pgo_alloc` 0x80BB6E30, and dropped by `fo_close` 0x80BBC320, the create error path, and `blockpool_rele` 0x80BB7460 (only from `vm_object_terminate`). Fileops `off_FFFFFFFF827A0638`: ioctl 0x80BBBFB0 (0x40104402 query, 0xC0184441 block-allocate; no free), kqfilter and poll return EOPNOTSUPP, `fo_mmap` 0x80BBC360. Verdict: no UAF or double-free. `blockpool_ctl` 657 (`sub_80BB97B0`) works on the per-process manager and frees nothing on the fd object. Residual: a type flip 11→5 in `sub_80BB7120` (pagerops[3]) before `vm_object_terminate` would skip `blockpool_rele` and leak `+88`. That is a pin, not a reclaim target. Static only.

**Finding 2 (socket partner pointer, static).** netcontrol (99) cmd `0x20000024` sets `so+0x448` via `0x80738ef0` under `partner_mtx` (`0x837c8128`) without taking a reference; sofree (`0x80710d90`) clears it under the same mutex. 36 readers in 24 functions (for example `0x80b2ee90`, `0x80716110`, `0x80710770`, `0x809e9b40`, `0x80c5f8f0`, `0x80b9d2c0`) read it without that mutex. Race real; exploitability beyond DoS unproven.
- Socket zone: `uma_zcreate("socket", 0x568, ..., 0x420)`. 0x420 = MTXCLASS | MAXBUCKET; NOFREE is not set. A won race reclaims another `struct socket` (contents not attacker-controlled): fixed 2-byte write (`so_error=0xa5` at +0x76) or a destroyed-mutex panic. No controllable read-back. `struct socket` shrank 0x588→0x568 from 13.60 to 14.22; re-confirm `so+0x448` on 14.00.

**Finding 8 (regmgr_call length, static).** `sys_regmgr_call` (`0x80d181d0`) copies 0x818 bytes into `rbp-0x850`, then uses the 64-bit length at `[rbp-0x840]` unclamped for a copy into the 0x800-byte buffer at `rbp-0x838`. `get-bin` (`0x80d0f9b0`) bounds only by the entry size at table `0x83f382b0` (ushort at +6, stride 0x14), rejecting `size <= len-1` with `0x800d0208`. Cmds 0x18 to 0x1e, 0x20 and 0x2f stay allowed without the privilege check `0x80d079b0(td, 0x2aa)`, subject to per-key check `0x80d19540`. Overflow needs registry entries above 0x800 bytes, which the static image cannot show. 13.60 live dump (table `0xffffffff83f07e50`, 1,008 non-empty entries) has a maximum declared size of 2000 bytes (eight keys), below the 0x800-byte buffer, so downgraded to low. Set paths `0x80d0f7a0` and `0x80d0f1e0` expose an info leak via get-bin/get-str readback (static). Unresolved: whether any 14.22 key is declared above 0x800 bytes.

**Finding 13 (static).** 13a: `tcp_pulloutofband` (`0xffffffff809ecc10`) edits in place with no `M_WRITABLE` check (`+0xfd`); upstream SA-26:93.tcp; fix missing, not exploited. 13b: `sys_thr_kill2` (`0xffffffff80641570`) ignores the `p_cansignal` (`0x804b2a70`) result and calls `tdksignal` (`0x8076a240`), a cross-process signal bypass. Unfixed but gated: EN-24:03.kqueue `filt_sigdetach` (`0x807652b0`). Fixed: SA-26:29, EN-19:05.kqueue, SA-17:09.shm.

**Lower-severity (static unless noted).**
- 3: `vm_map_delete` (`0xffffffff804d13d0`; 13.60 `0x804d9370`) over-unmap. Validated, DoS, same in 13.60.
- 4: `IPV6_2292DSTOPTS` cmsg leak via `ip6_setpktopt` (`0xffffffff808419e0`) and `ip6_clearpktopts` (`0xffffffff808413f0`), optname 0x17, leak up to 0x800 bytes per call. Validated, DoS.
- 5: `virtual_query_by_pid` (`0xffffffff80ce3140`) and `get_map_statistics` (`0xffffffff80ce55b0`) foreign map read, gated by `0x80811680` and `0x80d2f990`. Privileged UAF race, low confidence, agent-only. NOT REACHABLE on console.
- 9: `sys_apr_submit` (`0x8084d4d0`), `_apr_submit_with_completion` (`0x8084d5d0`), assert `0x80ec8050`, unchecked type. Validated DoS panic, same in 13.60.
- 10: `ipmimgr_call` (`0xffffffff80e2ee70`) cmd 299, 0x40-byte records checked against 0x30+0x10. Validated heap overflow, authids `0x4800000000000006`/`0x4800000000000007`, same in 13.60 (`0x80e12e10`). BLOCKED on console (reachability sweep).
- 11: `dl_get_metadata` (`0x807002a0`) and `apr_wait` (`0x8084ece0`); no verdict recorded in source.

### Credentials

| Item | Value |
|---|---|
| `crhold` | `0xffffffff804b3300` |
| `crfree` | `0xffffffff804b15c0` (DB alias `apic_release_resource_refcount`) |
| `proc_set_cred` | `0x804b15a0` (does not free the old cred) |
| `cr_set_loginclass` | `0x804b35e0` |
| aio job cred | kaiocb cred at job+0x50 |
| aio: submit crhold | `0x80da842c` |
| aio: error crfree | `0x80da8525` |
| aio: teardown crfree | `0x80daa3f3` |
| aio: proc cred offset | proc+0x140 (aio source) and proc+0x40 (thread/proc source). Not reconciled. |
| aioinfo | proc+0x390; aioinfo mutex at aioinfo+0x18 |
| `aiomtx_request_submit_setup` `0xffffffff80da7f60` | crhold + balanced error crfree (pre-publish). SAFE (static) |
| `aio_job_unlink_plist_allist_lioj` `0xffffffff80daa1f0` | sole post-publish crfree+uma_free; lock-continuous; TAILQ bad-link panic on double unlink (non-silent). SAFE (static) |
| `aio_job_plist_remove` (cancel) `0xffffffff80da9550` | gated on job+0x30 & 0x22; never frees cred or job; cancel callback runs with aioinfo mutex dropped. SAFE (static) |
| aio reap / `sys_aio_waitcomplete` / proc drain | `0xffffffff80da8f70` / `0xffffffff80da98d0` / `0xffffffff80da9f20`. Free only done-list jobs under continuous mutex. SAFE (static) |
| aio ops gate | every aio entry: `gbase_ioctl_dispatch_request(..., 683)` → `prison_sysctl_allowed_syscall_check`. Reachability from a sandbox is runtime-only |
| thread cred | `td_ucred` at thread+320 (0x140) |
| proc cred | `p_ucred` at proc+64 (0x40) |
| thread sync | `thread_sync_cred_from_proc` `0xffffffff80dbbf50` |
| `cr_set_ucred_ref` | `0xffffffff804b3810` |
| `thread_cred_release` | `0xffffffff80dbbc80` |
| `thread_list_drain_and_free` | `0xffffffff80dbbbc0` |
| `thread_cleanup_release_resources` | `0xffffffff80dbc480` |
| `proc_reap_remove_from_lists` | `0xffffffff80e14a90` |
| `proc_fork_create_child` | `0xffffffff80edeb10` |
| `kern_execve_image_activate` | `0xffffffff808ef1c0` |
| dbggc object teardown (the third aio caller) | `aio_obj_cancel_split_entries` `0xffffffff805bd3c0`: SCE GPU-debug-context teardown, not POSIX aio. Crfree at `0x805bd7a1`; runs under global sx lock `qword_837C9E80` once per process. GATED (GPU-debug authority) |
| `dce aio-object` crfree sites | `0x805b8c69`, `0x805bb4df` (paired crhold `0x805bb2c9`); queue-entry +0x10 cred; DCE/GNM flip-queue surface, out of POSIX-aio scope. UNRESOLVED, referred to DCE owner |
| TCP `tcp_tw_2msl_remove` | `0xffffffff80931560` |
| TCP `netsock_create_connection_info` | `0xffffffff809c7250` |
| TCP `syncache_add` | `0xffffffff8054a720` |
| TCP `syncache_expand` | `0xffffffff80549540` |
| TCP `syncache_bucket_remove` | `0xffffffff805491d0` |
| TCP `sonewconn` | `0xffffffff80710770` |
| TCP `so_release_sockbuf_resources` | `0xffffffff807105f0` |
| TCP `in_pcbfree` | `0xffffffff80584e50` |
| TCP listener `so_cred` | offset 0x318 |
| TCP `inp_cred` | a1+96 |

**On-console cred and device checks (2026-12-02, WebKit sandbox).**
- `get_proc_type_info(612)`: `ret=0 value=0x2 cap_flags=0x60`. Decoded: bit 0 = `ucred+0x68` bit 62; bits 2/3 = privileged authids at `ucred+0x58`; bit 5 = app authid set; bit 6 = `ucred+0x83` high bit. WebKit is proc type 2 (app) with no system capability.
- The privileged path `0x80811680` tests `ucred+0x60` bit 62 (inferred, not read). The on-console gate is `0x80811cb0`; the `0x80811680` mapping is inferred. Unresolved conflict with the 13.60 live class listing (see Open questions).
- `stat("/dev/dce")` (syscall 188): `ret=0 → PRESENT`, recorded on console. **Conflict:** the reachability text elsewhere says `/dev/dce` reachability rests on static analysis, and that Finding 12 is the only on-console reachability. Both claims are in the source; unresolved. Static analysis: dce `open` has no authid/capability gate.

**WebKit reachability sweep (2026-12-02).** Verdicts per finding:
- 12: REACHABLE, confirmed on console.
- 4: REACHABLE. 3: REACHABLE. 13b: REACHABLE.
- 13a: entry reachable; primitive unconfirmed.
- 6: REACHABLE, confirmed on console. 7: REACHABLE, confirmed on console.
- 1: REACHABLE, confirmed on console (DMEM, not heap).
- 2: LIKELY REACHABLE.
- 8: REACHABLE but INERT.
- 10: BLOCKED, confirmed.
- 9: PENDING.
- 5: NOT REACHABLE, confirmed on console.

### Fd and file

| Item | Value |
|---|---|
| `struct file` `f_count` | +0x28 |
| `struct file` `f_cred` | +0x10 |
| `struct file` `f_type` | +0x20 |
| fdtable `fd_files` | +0x00 |
| fdtable `fd_nfiles` | +0x28 |
| fdtable `fd_map` | +0x20 |
| FILEDESC sx lock | fdtable+0x40 |
| fd slot size | 0x30 bytes |
| `fdrop` panic string | "fdrop: count %d" |
| `fdalloc` | `0x809392e0` |
| `falloc_noinstall` | `0x8093a5e0` |
| `fdesc_alloc_slot_install` | `0x8093a6e0` (`_InterlockedAdd(fp+40, +1)` then slot write) |
| `fdesc_falloc_install_file` / `_ex` | `0x8093a500` / `0x8093a850` |
| `finit` | `0x8093bd50` |
| `closef` | `0x8093b670` |
| `fdesc_dispatch_with_refcount` | `0x80939650` |
| `kern_close` | `0x80939c70` |
| `kern_dup` | `0x80937890` |
| `fdcloseexec` | `0x8093ba10` |
| `_finstall` | `0x8093aad0` |
| `fdallocn` | `0x8093a3b0` |
| LINCHPIN | falloc install takes fhold, so `f_count = 2` after install |
| `fd_table_lookup_ref_entry` | `0x8093bd70` |
| `fdesc_lookup_acquire_ref` | `0x80939230` |
| `fd_table_get_file_object` | `0x8093bf10` |
| `fd_table_get_file_handle` | `0x8093c130` |
| `fd_table_get_file_info` | `0x8093c050` (no f_count ref; relies on caller lock; sole caller `smi_cl45_transfer` `0x808013c0`) |
| `fdesc_fget_checked_file` | `0x8093a140` |
| `fd_table_dup_entry_lookup` | `0x8093c2d0` |
| `fdesc_get_file_object_lookup` | `0x80939eb0` |
| `proc_table_lookup_and_ref` | `0x8093ca00` |
| `kern_fdescctl_dispatch` | `0x80937b80` |
| `mp4t_fdl_release_slot` | `0x8093b870` |
| `sce_web_core_shm_open_handler` | `0x80a1ce60` |
| `dmem_fdl_clone_proc_entries` | `0x8093ae50` (raw fhold on clone vs closef teardown; benign) |
| `mp4t_fdl_free_table` | `0x8093b390` |
| `mp4t_fdl_cleanup_entries` | `0x8093b500` |
| `kern_socket` | `0x80738910` |
| `sys_socketex` | `0x80738b00` |
| `kern_accept4` | `0x80739890` |
| `sys_accept4_copyio` | `0x8073a070` |
| `sys_socketpair_create_fds` | `0x8073a6e0` |
| `kern_pipe` | `0x80a122c0` |
| `kern_sendfile` | `0x80a41e70` |
| `kern_connectat` | `0x8073a2e0` |
| `kqueue_knote_attach_filter` | `0x8051ac90` |
| `knote_detach_and_free` | `0x8051cd20` (self-zeroing kn_fp) |
| `kqueue_fd_knote_lookup_and_call` | `0x8051d370` |
| `kern_file_open_noinstall` | `0x80591e70` (privileged callers only) |
| `kqueue_drain` | `0x8051d9a0` |
| `fdesc_release_last_ref` | `0x80939110` |
| `umtx_shm_reg_cleanup_list` | `0x80588540` |
| sigio struct | M_sigio, 0x28; `sio_ucred` at +24 |
| `fsetown` | `0x809399e0` |
| `funsetown` | `0x80939710` |
| `funsetownlst` | `0x80939840` |
| SIGIO lock | `0x83BC1E70` |

### SCM_RIGHTS and unix domain sockets

| Item | Value |
|---|---|
| `uipc_send` | `0x80b9d2c0` (fhold at `0x80b9d4b0`) |
| `unp_externalize` | `0x80b9b570` |
| `sorflush` | `0x80713f80` |
| `sofree` | `0x80710d90` |
| `unp_dispose` | `0x80b9b8d0` |
| `unp_freerights` | `0x80b9c1c0` |
| `kern_recvit` | `0x8073b230` |
| `m_dispose_extcontrolm` | `0x8073b660` |
| `unp_gc` | `0xffffffff80b9ba00` |
| `unp_process_defers` | `0x80b9c070` |
| `localdomain` | `0xffffffff8279bb80` |
| globals | unp_link_rwlock `0x83DE4A40`; unp_rights `0x83DE4A48`; unp_gc_task `0x83DE4A78` |
| unpcb fields | `unp_gcflag` at +106; `unp_refcount` at +200 |
| filedescent | 48 bytes (fde_file +0, caps +8) |
| fptounp predicate | `f_type` in {2, 15, 18} |

SCM_RIGHTS verdict (static): SAFE, no f_count imbalance. Internalize `fhold` at `0x80b9d4b0` is unchecked, but the gc and closef paths balance it. Two leak-only paths exist: SEQPACKET append failure, and the sofree dispose→detach window. Each leaked ref also leaks one 48-byte filedescent. Wrap needs at least 192 GiB, so NOT VIABLE.

### Core fd dup/close/install refcount (static)

Verdict: SAFE for the whole cluster. Fully read from `fd-audit-core-dupclose.md`.
- `struct file`: `f_count` +0x28, `f_cred` +0x10, `f_type` +0x20. `fdrop` = `0x80939110` (panics on count!=0 at the final drop only).
- Hold/drop sites: `slot_install` hold `0x8093a786`; `closef` drop `0x8093b82a`; `install_file` fail/a2==NULL drops `0x8093a55d` / `0x8093a589` (mutually exclusive); `install_file_ex` drops `0x8093a8b3` / `0x8093a8e0`.
- `fdalloc` 0x809392e0 touches no f_count. `falloc_noinstall` 0x8093a5e0 births at count 1. `fdesc_alloc_slot_install` 0x8093a6e0 takes +1 only on success.
- Every evicted fp is closef'd once because the slot is zeroed under the FILEDESC xlock (fdtable+0x40) before the drop: `kern_close` 0x80939c70, `kern_dup` 0x80937890, `fdesc_dispatch_with_refcount` 0x80939650, `fdcloseexec` 0x8093ba10.
- Reachability: dup/dup2/fcntl/close/open/socket/pipe/kqueue reach it unprivileged. No bug here. Any f_count underflow lead must live outside this core (fget/hold-return paths, SCM_RIGHTS/unp_gc, kevent/aio retention, or Sony `fdescctl`/`fdl_*`).

Side notes (functional, not security): MSG_CMSG_CLOEXEC never sets UF_EXCLOSE (`bextr(flags,18,1)` vs `_finstall` tests bit 20). Sony's `unp_externalize` never sets MT_EXTCONTROL, so `m_dispose_extcontrolm` is dead for AF_UNIX rights.

### Sony-custom fd cluster (static)

Verdict: SAFE. Fully read from `fd-audit-sony-custom.md`. No reachable f_count underflow, double-fdrop, or install-without-hold.
- `struct file` offsets: f_count +0x28, f_type +0x20, f_ops +0x08, f_data/vnode +0x18, f_cred +0x10. Fd table reached as `*(*(td+8)+72)`; fdescent entries are 48 bytes, file pointer at entry+8.
- `kern_fdescctl_dispatch` 0x80937b80: cases 0/10/19/20 route to `kern_dup`; cases 1-16 hand-inline `fget_unlocked` (CAS +1, re-read slot, drop and retry if changed). Each path holds once and drops once, including the CFI-fail path.
- `dmem_fdl_clone_proc_entries` 0x8093ae50: one `_InterlockedAdd(file+40,+1)` per copied DMEM-flagged entry (`*(*(file+8)+120)&1`). `filedesc_copy_table` 0x8093ab60 takes only the cwd/root/jdir vnode refs, no file refs.
- `mp4t_fdl_free_table` 0x8093b390: one drop per entry (mode!=0 → `closef`, else `fetchadd`→`fdrop`). Matches the clone's single hold.
- `mp4t_fdl_release_slot` 0x8093b870: under `sx_xlock(p_fd+64)`, if `slot[fd].file != fp` it returns with no drop. A racing close or dup2 therefore cannot double-drop.
- `sce_web_core_shm_open_handler` 0x80a1ce60 (WebKit-reachable, enforces `/SceWebCore/` prefix): install gives f_count 2. Success → `finit` plus one drop. Every error → `release_slot` plus one `fdrop`, so two drops for two refs. The shm backing object has its own refcount (`shm+16`).
- `mp4t_fdl_cleanup_entries` 0x8093b500 (exec-only, fds 0/1/2): slot is cleared before `closef`.
- Benign divergence: the clone uses raw `fhold`, teardown uses `closef` (POSIX-lock/fsync cleanup). f_count accounting is still +1/−1. Not exploitable.
- Reachability: fcntl/ioctl on fdescfs; socket, socketpair, accept, pipe, shm_open, sem_open, SCM_RIGHTS disposal (all via install + `release_slot`); fork/execve/exit (clone and teardown).

### dmem and GPU memory
### dmem and GPU memory

| Item | Value |
|---|---|
| carve-out config | `qword_FFFFFFFF83DEE010` |
| arena floor | `qword_FFFFFFFF83DEE008` |
| `app_dmem_configure_region` | `0x80c13b00` (privileged, one-shot, max 18 regions) |
| `dmem_reserve_system_direct_memory` | `0x80c08090` |
| `dmem_bitmap_set_range` | `0x805cd100` |
| `dmem_bitmap_count_set_range` | `0x805cd020` |
| `dmem_allocate_direct_memory_range` | `0x805d1cf0` |
| `dmem_validate_range_and_alloc` | `0x805cdb20` |
| `dmem_alloc_pages_locked` | `0x805cdd10` |
| offset+size bound | `0x5000000000` in `dmem_map_range_set_pid_and_prot` (`0x805ce7e0`) |
| `vm_map_entry_prot_for_thread` | `0x805d41d0` |
| `vm_dmem_map_segment_locked` | `0x805d4340` |
| `vm_dmem_segment_offset_to_addr` | `0x805cc490` |
| `pmap_enter_mapping` | `0x80afd880` (trusts caller) |
| `dmem_get_mem_type_index` | `0x805d52e0` (index < 0x15) |
| `sys_dmem_map_check_range_and_dispatch` | `0x80bb9ad0` (memtypes 0, 3, 10 gated by proc flag `+580 & 2`) |
| `dmem_pmap_enter` | `0x805d5380` (panics outside cursor `[v13[9], v13[10])`) |
| `gbase_gvmsw_open` | `0x80bfaea0` |
| `vm_map_gvmsw_map_range` | `0x804d1d20` |
| `gpuvm_recreate_mapping` | `0x804d3e90` |
| `vm_map_insert_entry_locked` | `0x804cf9c0` |
| `vm_map_pmap_remove_range_entries` | `0x804dd190` |
| `gbase_gvmsw_map` | `0x80c00cc0` |
| `dmem_add_segment` | `0x805d1010` |
| `pmap_get_region_base` | `0x80c1b400` |
| `agc_memory_type_to_prot` | `0x804dda30` |
| `vm_direct_memory_map_mmhub` | `0x804dc2a0` |
| `a53mm_privilege_get_region_extent` | `0x80831890` |
| `dmem_vm_object_populate_range` | `0x805d90b0` |
| `gpu_vm_unmap_range_check_links` | `0x805d71b0` |

Dmem CPU-side map path verdicts (static, `dmem-audit-mapbounds.md`; no BUG):
- Offset+size: accept iff `(a3>>36)<5`, `a4` 16 KB-aligned, `0x5000000000 - a3 > a4` (unsigned). `a3 + a4 < 0x5000000000`, no wrap. SAFE.
- Offset to phys: `phys = seg_phys + (off - seg_base)`, with `off` below `2^39`. Segment table at `+0x98/+0xa0/+0xa8` is kernel-populated at dmem init and not writable from the map path. SAFE on this path; reduces to alloc-side honesty of the table.
- Prot: `(~vm_map_entry_prot_for_thread(proc, cursor) & requested) != 0` gives EACCES. `pmap_enter_mapping` folds prot bits verbatim and does no clamp. SAFE.
- Cross-process: per-pid ACL via `prot_for_thread`. Non-owner with no ACL gets prot 0. A grant needs the object holder's `set_pid_and_prot` call. GATED by capability.
- Memtype: index < 0x15, type fixed at alloc from cursor byte `+105`. Syscall gates types 0, 3, 10 behind `+580 & 2`. GATED on the map path; a wrong memtype needs the alloc path.
- `dmem_pmap_enter` panics on any offset outside cursor `[+72,+80)` and clamps each mapping to the cursor tail. Hard net.
- Residual (handed to alloc side, `DmemHandleAlloc`): if `dmem_bitmap_find_or_alloc_chunk` / `dmem_bitmap_set_range` can mint a cursor or segment whose phys overlaps a ucred page or the direct map, the map path becomes arbitrary phys-map. Unresolved here. The handle-attr route is closed: no userland syscall sets a dmem cursor start/end/size or a handle physical base (see the mis-named functions above).

Handle/pool/bitmap audit (static, `dmem-audit-handle.md`; SAFE/GATED, no BUG):
- Carve-out model: `dmem_reserve_system_direct_memory` 0x80c08090 computes the physical base from the arena cursor (`qword_FFFFFFFF83DEE010+128` minus 2MB-aligned size) and panics below the arena floor `qword_FFFFFFFF83DEE008`. Userland never supplies a base. Offset→phys is linear per instance: `phys = region_base + offset`.
- `app_dmem_configure_region` 0x80c13b00 is one-shot (cfg+336 bit 0x40 → panic), max 18 regions, and refuses re-configuration of an allocated region. Callers are privileged launch paths only. Region size equals the reserved physical size, so valid offsets equal the carve-out.
- Runtime descriptor (39 qwords / 312 B per instance, `qword_FFFFFFFF83710E60[39*N]`): offset-region array at +152 (32 B stride: base offset, size, bitmap ptr), count at +140/+142, directmap VA +104, splay tree +72, free-chunk count +128.
- Bitmap: `dmem_bitmap_set_range` 0x805cd100 finds the region by `a2 ∈ [base, base+size)` and indexes words `(a2-base)>>20`, bits `(a2-base)>>14`. It does not clamp `a3` to the region end. Not reachable: every caller derives `[a2,a3)` from a splay segment already inside its region. An offset outside all regions gives a NULL deref, which is a DoS panic, not a steerable write. The bitmap tracks occupancy only and never supplies a physical base.
- Privileged-only alloc entries: `dmem_allocate_direct_memory_range` 0x805d1cf0 (appmgr/APR) and `dmem_validate_range_and_alloc` 0x805cdb20. The 2MB size-align add in the reserve could wrap only on a privileged size, and the floor panic catches the result.

Mis-named functions: `sys_dmem_open_handle_ioctl` (`0x805afd20`), `sys_dmem_set_handle_attr` (`0x805b0110`), `sys_dmem_query_handle_attr` (`0x805b0240`), `sys_dmem_ioctl_copyin_int_and_dispatch` (`0x80c76fa0`) are HID/HMD device operations, not dmem syscalls.

### Copyin, copyout and helpers

| Item | Address |
|---|---|
| copyin | `0x80460eb0` |
| copyout | `0x80460e00` |
| casueword32 | `0x80460f90` |
| bcopy | `0x80460ce0` |
| bzero | `0x80460c20` |
| OOB insert wrapper | `0xffffffff80b30910` |
| OOB insert implementation | `0xffffffff80461810` |
| directory-entry creator | `0xffffffff80b92660` |

Cleared shapes (no heap OOB write confirmed): `0xffffffff80e264d0` (ring allocator takes dwords: `4*a2` dwords = `16*a2` bytes, equal to the copyin length; `a2 <= 0xfff`); `0xffffffff80eae850` (max 0x400, caller rejects `r12 >= 0x401`); `0xffffffff80a40f80` and `0xffffffff80d3e5a0` (0xa000 buffers, copy caps `a3 <= 0xa000` and `a2 <= 0xa000`); `0xffffffff809408a0` (admits only 1..0x17804, matching the allocation); `0xffffffff80da90e0` (16-entry cap on a 0x80 zone object). Closed: `0xffffffff8051c1c0`, called via CFI stub `0xffffffff80473110` from the sole real caller `0xffffffff8051bf22`. That caller reads total count from `[rbx+0x20]`, caps it to the 32-byte-record limit, and copies `min(remaining, 8)` records per round into a 256-byte stack chunk at `rbp-0x130`. 27 pure thunks excluded.

GATED (cap-62 credential check `sub_FFFFFFFF80811680` at entry, then an exact-size copy): `0xffffffff808ca980` (count 1..512, copy `16*count` into an 8192-byte global array) and `0xffffffff80b6fb90` (heap `malloc(min(v19,0x4000))` with same-length copyin).

Unresolved generic helpers (per-callsite destination sizes unchecked; no intrinsic clamp in the helper): `0xffffffff805500e0` (36 callers, sign-extended length); `0xffffffff8066ed80` (17 callers, copyin only when `a4 != 0`, else a string copy); `0xffffffff80ba0660` (18 callers, full 64-bit length); `0xffffffff80ba0d40` (18 callers, sign-extended length); `0xffffffff80e1b1f0` (`pslinkSys_copyin`, 12 callers; checks only positive length). Each needs its callers' destination capacity to close.

Seven SAFE insert-memmove functions: `0xffffffff8068af10`, `0xffffffff80e7d600`, `0xffffffff8087dd50`, `0xffffffff80dd6210`, `0xffffffff80e8cf80`, `0xffffffff80eac560`, `0xffffffff80b93140`.

### TOCTOU named functions (all SAFE)

| Function | Address |
|---|---|
| `sys_dynlib_get_proc_param` | `0xffffffff805558e0` (same-address near-miss with cached length) |
| `sys_copyin_iov_ioctl_args` | `0xffffffff8073ab60` |
| `sys_aio_suspend` | `0xffffffff80da90e0` |
| `sys_select_copyin_timeout` | `0xffffffff806f63f0` |
| `sys_poll_copyin_args` | `0xffffffff806f7e50` |
| `sys_sigtimedwait_copyin_request` | `0xffffffff80767550` |
| `gc_ioctl_dispatch_copyin_out` | `0xffffffff806842e0` |
| `apr_ctrl_ioctl_dispatch` | `0xffffffff8084efd0` |
| `ipmi_ioctl_copyin_request` | `0xffffffff807611f0` |
| `sce_deci_ioctl_dispatch` | `0xffffffff8096bab0` |
| `dcefsme_copyin_update_params` | `0xffffffff80a7a280` |
| `copyin_fpd_flip_buffer` | `0xffffffff80b6fb90` (clamped 0x4000) |
| `sce_deci_fpd_flip_copyin_update_signal` | `0xffffffff80ec9e70` |
| `sce_kernel_clock_set_time_ioctl_copyin` | `0xffffffff808c8d90` |

### imo_grow (IPv4/IPv6 multicast options)

| Item | Value |
|---|---|
| `imo_grow` | `0xffffffff80b1fb30` (IPv4) |
| `im6o_grow` | `0xffffffff80b10f80` |
| realloc | `0xffffffff80e34ff0` (free at `0x80e350b8`; failure path `0x80e350c2`) |
| caller | `inp_join_group` `0x80b1e3c9` (no rollback; error exit `0x80b1e62c`) |
| GC | `inp_gcmoptions` ~`0x80b1f6c0`; loop `0x80b1f7e0` |
| `inm_merge` | `0x80b1cc20` |
| `in_delmulti` | `0x80b715c0` |
| `inm_release` | `0x80b1c550` |
| `inp_findmoptions` | `0x80b1eaa0` |
| `M_IPMOPTS` type | `0xffffffff82790400` |
| zones | imo 64 B; membership 256 B (31 ptrs = 248 B); mfilters 1024 B (31x24 = 744 B); grown to 512 and 2048 |
| reallocs | M_NOWAIT at `0x80b1fb81` / `0x80b1fb9a` |
| `vm_dom[]` | `0xffffffff83775ea0`, stride 136 |
| `v_free_reserved` | +116 |
| `v_free_count` | +128 |
| `v_cache_count` | +148 |
| `v_interrupt_free_min` | +156 (value 2) |
| `vm_page_alloc` | `0xffffffff80db4a40` |
| `vm_fault_hold` | `0x80912ff0` |
| page reserve classes | 0 NORMAL, 1 INTERRUPT, 2 SYSTEM |
| `v_free_reserved` formula | `page_count/768 + 26` |
| `prison0` | `0x82e36fe0` |
| `sb_max` | 6291456 |
| per-UID sbsize clamp | `0x806ab850` |
| rlimit hook | `0x806ab330` |

Double-free mechanics (source `finding-imo_grow-double-free.md`, 14.22 unslid base `0xffffffff80210000`):
- Bug: realloc#1 (membership ptr array, 8*newmax) succeeds and frees the old 256 B block; realloc#2 (mfilters, 24*newmax) then fails with M_NOWAIT. `imo_membership` is committed only on full success, so it still points at the freed block. Cleanup frees the new block and returns ETOOMANYREFS `0x3b`. `inp_join_group` has no rollback.
- Double-freed object: the old 248 B membership array, 256-zone, type `M_IPMOPTS`.
- Deterministic M_NOWAIT differential (all three needed): (1) pre-seed the 512-zone so `malloc(504)` hits cache; (2) drain 2048-zone free items (rthdr `IPV6_RTHDR` / `M_IP6OPT` spray) so `malloc(1512)` needs a fresh slab; (3) starve pool-0 pages so `keg_fetch_slab` returns NULL. Returning `0x3b` is necessary but not sufficient.
- Sink: `inp_gcmoptions` loop `0x80b1f7e0` reads `imo_membership[idx]`, calls `inm_merge`, `in_delmulti`, `inm_release`, then `free(imo_membership)` = second free. `inm_release` gives a 32-bit decrement and a zero-write at `*(inm+0x20)+0x30`.
- struct in_multi offsets: +0x08/+0x10 filter-tree roots; +0x20 `inm_ifp`; +0x24/+0x25 mode; +0x38 u32 refcount; +0x50 filter head; +0x58 source count (cmp 0x200); +0x60..+0x70 source list heads.
- Recorded plan (source, 2026-12-17 section): GPU-DMA sets `imo_num_memberships` (`imo+0x1a`) to 0 so GC skips the loop, then reclaim the 256 chunk, close the socket (second free), dup-alloc a 256-zone object for type confusion, patch ucred. This conflicts with the `2026-12-17 swarm` pivot to pure-UMA above; both recorded, unresolved in the source.
- Fallback without GPU num fix: fake in_multi table, +0x20 = leaked ifnet, zero +0x08/+0x10/+0x50/+0x58, +0x38 = 1. Source calls it fragile.
- Milestone before building the chain: (a) 32nd `setsockopt` returns `0x3b`; (b) GPU-DMA read shows the 256 chunk on the UMA freelist.
- Build challenge (open): 32 `setsockopt` calls need the same fd, but the ROP forward reaches only one dependent. Options: store the fd in an early pass and hardcode it, or extend the ROP to read a stored fd.
- Feasibility wall (on-console floor test, 2026-12-17): mlock 512 MB and 1 GB succeed. A single 2 GB mmap fails and a second 1 GB region fails. The WebProcess vmspace caps own mappings near 1 GB, so the partition floor above 1 GB is unmeasurable. Firable only if partition_free is below about 1.07 GB. Last-hope shot: mlock 1 GB + blockpool K + rthdr spray + 32 joins; the source notes it may not reach the floor. Console rest-mode wake: UDP WAKEUP to `192.168.48.93:9302`, then `ps5nav goto home`.

#### imo_grow SYSTEM-reserve starve (static, unrun)

- Free-page floors (`vm_dom[]` at `0xffffffff83775ea0`, stride 136; classes 0 NORMAL, 1 INTERRUPT, 2 SYSTEM): `v_free_reserved` (+116) = `page_count/768 + 26` for NORMAL. `v_interrupt_free_min` (+156) = 2 for SYSTEM, a constant. Gap to cross from NORMAL to SYSTEM floor is about RAM_domain/768 bytes (about 7 MiB on a ~5.3 GB domain, not measured on console).
- Ruled out: mlock and shm or GPU wiring. These fault in with `vm_fault_hold @0x80912ff0`, class NORMAL (td flag bit 14 is clear for sandbox threads). They floor at `v_free_reserved` and cannot fail realloc#2. The gbase GPU path takes PT pages from the PTB carve-out (`gpu_vm_map_range_alloc_pt @0x80bf7420`), not container 0.
- Candidate SYSTEM consumer: queued socket-buffer mbuf clusters. Zone keg allocf is the default `0x80473878` (jmp `0x80646f60`, `pmap_alloc_range_free_wrapper`, then `kmem_malloc_arena_back 0x8070ce20`, then `vm_page_alloc` class SYSTEM, pages wired). jumbo16 is one page each. `sb_max` (sysctl oid `0x82792890`, data `0x827927e8`) = 6 MiB, so up to 384 wired SYSTEM pages per socket buffer. Static only. This conflicts with the DEAD verdict in the double-free file (see Open questions).
- Static recipe, unrun: (1) mlock pageable memory to pin it; (2) drain 2048-zone free items as above; (3) for k = ceil(gap/384) sockets, socketpair, SO_SNDBUF 6 MiB, nonblocking send until EWOULDBLOCK; (4) issue grow#32 in the same batch. Step 3 is the only SYSTEM consumer found reachable from the sandbox. Needs a runtime read of `v_page_count` to size k.

### Other audit functions

| Area | Function | Address / note |
|---|---|---|
| AJM | dispatcher | `sub_808b00b0` |
| AJM | batch start | `0x809006f0` |
| AJM | fragment function | `0x80901a00` |
| AJM | global fragment table | `byte_FFFFFFFF83CD3BB0` (256 slots x 344 B) |
| Uninit dev | cap-62 creators | `0x80b1ee00`, `0x807afd20`, `0x80b6fb90` (GATED) |
| Uninit dev | stale tail | `usb_fifo_sym_entry_insert` `0x80ed3040` (bytes 82-87 left uninitialised; behind USB attach, not a syscall) |
| Uninit net | `tcp_build_ip6_hdr_ext_plus_tcp_hdr_aaa` | `0xffffffff80cebca0` (1-byte uninit hop-limit at byte 7; timer-only; SAFE) |
| Uninit net | IPv6 pktopts | `ip6_pktopts_setup` `0xffffffff80841030`; `ip6_pktopts_init_and_set` `0xffffffff80841110`; `ipv6_pktopts_parse_hbh_ext` `0xffffffff808418c0`; `ipv6_pktopts_setsockopt_dispatch` `0xffffffff808419e0` |
| Uninit net | sockname | `sa6_pcb_getsockname_scoped` `0xffffffff80d0e690` (SAFE, raw-asm verified: `*(sa+8)=*(inpcb+0xc8)`); `unp_getsockname_path` `0xffffffff80b9d0b0`; `unp_get_sockname_path` `0xffffffff80b9e1f0`; `unp_bind_sockaddr_path` `0xffffffff80b9e310` |
| Uninit net | multicast | `ip6_mcast_filter_alloc_sgmlist` `0xffffffff80b0e770`; `in6_mcast_group_join_source` `0xffffffff80b0e9a0` (GATED); `ifgroup_attach_ifnet` `0xffffffff806c44b0` (GATED) |
| Uninit net | `pru_attach_socket_ioctl_dispatch` | `0xffffffff80ca6ac0` (no uninit leak: copyout uses exact data lengths; OOB: fixed buffers `malloc(0x80)` and `malloc(0x200)`, memcpy length `*(v32+56)` not bounded in setter; UNRESOLVED, handed to OOB owner) |
| NOT network | `sock_sendmsg_chunk_*` (`0x805eeec0`, `0x805ef3f0`, `0x805ef570`, `0x805ef780`) | GEOM bio, mislabelled |
| NOT network | `sock_addr_tuple_encode` `0x8063ce80`; `ipfw_ioctl_build_*` (`0x8063d780`..`0x8063dbc0`) | devfs, mislabelled |

### Blockpool fd object (653)

| Item | Value |
|---|---|
| fileops | `off_FFFFFFFF827A0638` |
| create | `sub_FFFFFFFF80BB7590` (`malloc(0x410B0)`) |
| refcount | +88 |
| close | `sub_FFFFFFFF80BBC320` |
| destructor | `sub_FFFFFFFF80BB7480` |
| mmap | `sub_80BBC360` |
| pager alloc | `sub_80BB6E30` |
| type-11 pager flip | `sub_80BB7120` (obj+157 11 to 5) |

### HANDOFF.md context (grep only)

HANDOFF.md at the repo root was only grep-searched for kernel terms. Lines 6-9: no 14.00 kernel dumps exist; static reverse engineering uses `14.22/kernel.elf` as a proxy; 14.00 `.text` matches 14.22 only in the low entry region. Line 14: WebKit to kernel read/write via GPU-DMA, then root, then Debug Settings. Line 28: latest build is `elfldr-bootstrap/kstuff_1400_combo3.elf`. Lines 46-51: r0gdb/KELF notes; post-exec hard hang with SELF header word. Line 118: `kernel_14.00.bin` is a 50 MB live `.data` dump; `.text` is execute-only.

## Checked and looks safe

Reviewed by the audits; no memory-safety bug found. No security patches found between 13.60 and 14.22 in any finished area. Static only.

| Area | What was checked | Notes |
| --- | --- | --- |
| VM | mprotect, munmap, batch_map mprotect op | addr+len carry checks, page rounding |
| VM | jitshm_create / jitshm_alias / jitshm mmap | alias prot must be subset; write stripped when exec set |
| VM | virtual_query, query_memory_protection, get_paging_stats_* | buffers zeroed, copyout clamped |
| Net | netcontrol buffer, socket event slots, cmd 0x20000012 | len <= 0xa0, refs held under lock, index bounded |
| Net | getsock, socketex | DTYPE mask excludes jitshm; no fd type confusion |
| Net | ip6_ctloutput, ip6_pcbopts, sticky options | old in6p_outputopts UAF fixed: replace under INP wlock |
| Net | UNIX sockets: internalize, externalize, unp_gc | matches FreeBSD 11, cmsg_len and DFLAG_PASSABLE checked |
| IPC | evf/osem create/open/close/wait/cancel, process dtor | per-entry sx, refcounts under gnt rwlock |
| IPC | namedobj_create/delete | type forced to have bit 0x1000; cannot reach evf/sem |
| IPC | _umtx_op | SHM op (26) returns ENOSYS; umtx shm double free (SA-24:14) unreachable |
| IPC | thr_get_name, thr_*_ucontext | bounded copies, re-lookup by pid after sleep |
| IPC | other Sony kevent filters | attach to static, never-freed knlists |
| Drivers | ajm 0xc028890c/0d, dce flip/attr getters, hid (sampled), zlib, sdma | indices bounded in callee, sizes fixed or clamped |
| Drivers | devstat and gc mmap handlers | PROT_READ only / offset < 0x4000 |

**Device open gating (reachability).** Open to any process: dce, gc, hid, ajm/ajmi, zlib. System capability (cred+0x60 bit 62) required: av_control, gbase, mp1base, idata. Specific authid required: sshot (0x480000000000000f), cloudsd2 (0x4800000000000010, shell_core). Privileged-only (cap bit 62): process_terminate, suspend/resume_process, mdbg_call, virtual_query_by_pid.

**Frameshift-class hunt (static, 2026-12-06, `14.22/kernel.elf`).** Goal: a pin-and-advance kernel write primitive. Verdict: none found in the sandbox-reachable surface. `vm_fault_quick_hold_pages` `0xffffffff80915430` returns -1 when the page count exceeds `max_count` and requires the range to lie inside the map's min/max offsets, so it cannot over-pin. dce flip control (`ioctl_flip_control_raw` `0x80a75e60`): subcommands 3/6/8/9/10/11 are gated by `sub_80811680` (cap-62); the ungated 1/5/7 are an 8-byte copyout or argument checks. `dce_finfo_ioctl_set_flip_event_broadcast` `0x809ab5e0` only sets `byte_83C111F0`. Per-call-site results are in Dead ends.

**Sony service syscalls (looks safe):** aio family including the Lapse-class aio_multi_delete path (per-id sx locks, generation counter re-validation, delete refuses while waiters are linked); aio debug info 726/727; apr_stat / apr_resolve / apr_ctrl bounds; acinfo / fgcinfo; dynlib get_info2 / get_info_ex / get_obj_member; cffmgr_call; mdbg_service cases read. workspace_ctrl and fsc2h_ctrl are gated off on retail.

**2026-12-05 console session (14.00):**
- NI1 and P2P-S1 confirmed on console; see `attack-surface.md` and `findings-7-f12-s1.md`.
- Per-CPU UMA magazine table `0x81d01f50` (cap, watermark): size ≤0x80 → (15, 11); ≤0x800 → (8, 6); ≤0x2000 → (4, 3). A single free leaves the count under the watermark, so the slot is never served.
- P2P-S1 same-address reclaim: 7 fillers gave `recv2=26` (`net_s1_mag.js`); the control without fillers gave `recv2=-1` (`net_s1_uaf.js`).
- F7: about 25 primed fires, 0 reclaim hits. The 256 zone is too contended for the watermark trick.
- V1 (static): `/dev/dmem` ioctls `0x80108002` / `0x80108015` take an unbounded container index; panic.

**Minor items not elevated to findings:** evf/osem delete re-lookup does not recheck the not-opened flag (3-bit generation, DoS at most); mdbg_call type confusion reads past a 0x18-byte namedobj but needs privilege; dce event table exhaustion triggers a deliberate panic.

## Dead ends

- **Finding 14 type-3 unlock**: the type-3 class value `0x803b0002` was tried on console 2026-12-05 and does not unlock the gate. The type-3 HID surface (26 handlers) is bounded. Do not retry type-3; the route needs a live type-0 class (`0x83e30978`).
- **Finding 7 EPERM verdict**: the `dce_f7probe2.js` EPERM result was an errno collapse and is retracted. The RTHDR reclaim is accepted on 14.00 console. The 2026-12-05 fire attempt got 0 reclaim hits.
- **Finding 2 NOFREE inference**: the type-stable reasoning was superseded by zone flags 0x420 (NOFREE clear). Do not rely on it.
- **Finding 6 exhaustion routes**: closed. Reset route is unreachable: closing the fd never drives the device open-refcount to 0 because another holder exists (16 pre-existing EOPs). Slot-leak route is closed: the create's post-unlock window contains no sleepable call (`poc/dce_leak.js` gave `leaked_slots=0`, `gone=4` of 6 rounds, all in normal-teardown window, not the early leak window). Only the single-free fast path (a) is reachable (destroy frees the 0x840 chunk, creator writes `+0x18`/`+0x20`/`+0x28` into it). Not weaponisable from the WebKit sandbox without a persistent 4096-zone reclaim.
- **Finding 6 persistent getter**: (A) blocking-ioctl getter closed (largest sandbox `IOC_OUT` command is 132 B, 256 zone, about 16x below the 4096-zone floor; ELF-verified). (B) dce op-2 reader is fine, but its holder is dead: the assumed `sce_zlib` blocking holder only blocks while the newbus suspend flag `obj+0xa8` is 1, which only suspend sets (`0x80a99ac7`), not ioctl-reachable. Open: find another sandbox-reachable 4096-zone holder.
- **Finding 6 sandbox device sweep** (on-console `poc/devsweep.js`, no panic): 13 of 34 candidate devices opened. The zlib node is `/dev/sce_zlib`; `/dev/zlib` returns -1. The 9 new candidates for a getter are gc, camera, hmd_cmd, hmd_3da, hmd_snsr, hmd_dist, hmd2_cmd, notification0, hid.
- **Finding 6 holder sweep (I1/I2, sce_zlib H2)**: closed. The sce_zlib holder is dead (see Finding 6 correction). gc's pre-dispatch sleep is gated by a state word only gc's own `d_open` sets and clears, so no sandbox ioctl can pin it. The six other sandbox-open devices (camera, hid, hmd_cmd, hmd_snsr, hmd_3da, hmd2_cmd) dispatch on the full command, never call the 4096-zone `malloc`, and bail rather than block.
- **Finding 6 victim hunt (β, V1/V2)**: closed as PC control. No sandbox-reachable 4096-zone victim exists: every in-zone malloc site is non-sandbox, and the only attacker-content buffers (ioctl `M_IOCTLOPS`, setsockopt `M_TEMP`, readv/writev `M_IOV`) read the planted DMAP `+0x20` as a userspace address (EFAULT). Independently, the Clang forward-edge CFI blocks a `+0x20` ops pointer from reaching PC through any guarded indirect call; the two unguarded calls reach only a data pointer (NX fault).
- **Credentials**: no reachable double-free in the aio cluster, thread/proc, fd/file/umtx, TCP/P2P or DCE aio-object paths. `proc_set_cred` does not free the old cred, so do not treat it as a free site.
- **SCM_RIGHTS f_count overflow**: not viable. Needs at least 192 GiB of filedescent leak against the 16 GB console.
- **Fd refcount underflow**: none found in fget family, SCM_RIGHTS/unp GC, Sony-custom fd machinery or syscall wrappers.
- **AJM fragment-queue overflow**: not an overflow (`v43[0x120]` is a 64-capped allocator page count).
- **imo_grow GPU-DMA reclaim**: superseded by pure-UMA type confusion (2026-12-17 swarm). The GPU-DMA plan is dead.
- **imo_grow mlock starvation**: does not fail realloc#2 because SYSTEM and NORMAL reserves differ.
- **OOB copyin sweep**: no heap OOB write (73 reviewed: 65 SAFE, 2 GATED, 6 UNRESOLVED, 27 thunks excluded). The `0xffffffff8051c1c0` caller-side closure is closed.
- **OOB insert memmoves**: no bug. The creator rejects names over 255 and the `0x10001` clamp bounds the record.
- **TOCTOU double-fetch**: none. Length re-sampling after check does not occur in any of the 14 handlers.
- **Uninitialised reads (dev and net)**: no reachable uninit read. The net 1-byte hop-limit read is timer-only.
- **Blockpool fd UAF**: none. The residual is a refcount leak in the type-11 pager path.
- **dmem and GPU**: confined to carve-out and owned pages. `dmem_map_range_set_pid_and_prot` bound (`0x5000000000`) holds on the CPU map path.
- **Cred TCP indirect calls**: vtable and indirect calls are unresolved by the decompiler. The SAFE verdict is not proven for those paths.

- Frameshift class (pin-and-advance), all cleared: `vm_fault_wire` / `vm_map_wire` / vslock: all user-VA callers. `pmap_qenter` `0x80aeed00`: only the map step inside bounded vmapbuf helpers. `sf_buf` / `sendfile` `0x80a41e70`: per-page map, copyout to socket. gc submit / `wait_update_label` `0x80928f70`: writes only GPU-ring-context fields; submit forces the VMID (`& 0xdfbffffc | vmid<<23`), so GPU writes stay in the process's GPU VM. hid / camera / hmd / notification / sce_zlib: deferred to `finding-sweep-devices.md`.
- AJM fragment-queue global copy (`0x80901a00`, memcpy at `0x80901b53`): NOT an overflow. The count `v43[0x120]` is the allocator page-count, capped at 64 by `0x806347d0`, so the copy is at most 128 bytes against 208 bytes of slot headroom. The slot id comes from a kernel free list partitioned into GAME 0-207 and SYSTEM 208-255 over the 256 x 344-byte table. The post-copy `0xC800` compare only prints. `/dev/ajm` and `/dev/ajmi` are EPERM in the WebKit sandbox (on-console devsweep 2026-12-02), so this is game-process-only regardless. Closed.
- trace_ctrl sc 734: thunk `0x8046e890` targets `0x8030edd0`, inside the `0x80210090-0x80450d7b` region that is all int3 both on disk and in the 13.60 live capture. Disabled on retail.
- Not covered: `callout_reset` and `taskqueue_enqueue` are not symbolized in this DB, so the callout handlers were not enumerated. The sandbox-drivable timers (`EVFILT_TIMER`, `setitimer`) only mark a knote or raise a signal, so they were deprioritised.

## Open questions

- **F14 cap-62 gate address**: `0x80811cb0` is on-console; `0x80811680` is inferred. Unresolved which applies to the current build.
- **F14 master verdict vs 13.60 live class listing**: unresolved.
- **imo_grow socket stuffing**: the starve file (2026-12-17) proposes SO_SNDBUF jumbo16 stuffing as the SYSTEM-reserve consumer. The double-free file records that route as DEAD: the per-UID sbsize clamp (`0x806ab850`) applies, with the rlimit neutralised by hook `0x806ab330`. Both recorded; unresolved.
- **imo_grow partition floor**: the starve file's 2026-12-17 console test says the bug is firable only if partition_free is below about 1.07 GB. Unresolved.
- **Cred aio proc cred offset**: proc+0x140 (aio source) vs proc+0x40 (thread/proc source). Both recorded; unresolved.
- **dmem GPU stale PDE ordering**: non-dmem gvmsw stale-PDE ordering vs page free (`dmem_vm_object_populate_range` `0x805d90b0`); COW and split paths not exhaustively proven. Narrow, unresolved.
- **dmem mapbounds residual**: kernel-populated segment table and bitmap honesty deferred to the alloc side; not resolved here.
- **OOB `pru_attach_socket_ioctl_dispatch`**: `*(v32+56)` bound unresolved; handed to the OOB owner.
- **OOB generic copyin helpers**: the five helpers listed above have per-callsite destination sizes unchecked.
- **Cred TCP**: indirect and vtable calls unresolved by the decompiler.
- **F2 exploitability beyond DoS**: unproven.
- **F1 map, split and unmap on console**: pending.
- **F5 and F13a/13b and the other static-only findings**: not validated on console.

- **Quiet-band (2048/4096) UAF trifecta sweep** (2026-12-04, static, `14.22/kernel.elf`): verdict NO trifecta; quiet-band knlist-fire R/W avenue CLOSED. Band boundaries from kmemzones `0xffffffff82e3c390`: 2048 band = malloc 1023..2046; 4096 band = 2047..4094.
  - 2048 carrier LIVE: `ip6_setpktopt` `0xffffffff808419e0` case 0x33 IPV6_RTHDR, no `0x1f9` gate, stored at `ip6_pktopts+0x70`, max 2040 bytes. No knlist/ops heap victim.
  - 4096 carrier DEAD: every ext-header option over 2046 bytes is `0x1f9`-gated. Only transient M_IOCTLOPS copyin.
  - Fire: knlist_init `0xffffffff8051d120`, knlist_init_mtx `0xffffffff80e755a0`. Two references only: dce open path `0xffffffff808a1bfb` (256 band, F7) and boot-global knlist `0xffffffff80e7629b`. No heap instance in any quiet band.
  - Victim: 1517 malloc-immediate sites, 127 in 2048 band, 31 in 4096 band. None is a sandbox on-demand object embedding a knlist.
  - Net: relocating F7 to a quieter zone is closed. Best paths: bank F7 at 256-zone probabilistic reclaim, or pursue Finding 14.
- **Open items carried from the findings source** (offline unless noted):
  - Finding 1: blockpool reservation offset 0. Offline: read the blockpool mmap, decommit and close paths.
  - Finding 7: CFI check failure in kqueue_register `0x80658740`. Offline: read the handler.
  - Finding 2: "socket" zone NOFREE resolved: 0x420 = MTXCLASS | MAXBUCKET, NOFREE clear. Zone is dedicated, so F2 has no controllable reclaim.
  - Findings 6, 7: allocator behind `0x80e1c6f0` and reclaimability of the 0x840 / 0x98 objects. A winning reclaim needs a console.
  - Finding 13: sendfile (393) and loopback share page-backed mbufs end to end. Placing the urgent pointer inside sendfile data needs a console test.
  - Findings 1, 6, 7: WebKit can open /dev/dce and create a blockpool reservation. Static verdict: dce gate open, blockpool_open has no cap check. Empirical confirmation pending: `poc/reach_probe.js` (not run).
  - Finding 12: WebKit PF_ROUTE RTM_GET confirmed on console 2026-12-02.
  - Races (Findings 2, 6, 7): console only.
  - Not yet covered statically: mmap_dmem, mmap2, physhm internals, reserve_2mb_page, set_vm_container, dmem_container; kqueue socket filters, Sony socket level 0xfffe options, imo/im6o, socketclose tail; 60 of 61 ipmimgr_call handlers; trace_ctrl, dynlib_get_lid_mid_info, app_save/app_restore; upstream SA-26:13 exec, SA-26:92 O_CREAT|O_DIRECTORY and core-dump advisories.
  - Audited clean: SA-26:85 EVFILT_TIMER (drain-before-free intact; `finding-ftimer-evfilt-timer.md`); selrecord callers `vn_pollrecord` `0x807556e0` and sopoll helper `0x80b31750` (selinfo drained before free; `finding-fsel-selrecord-callers.md`).

## Sources

Every file below is in git history at `git show d2b502e:<original path>`. Each original path is `14.22/<name>`.

- `audit-wave-2026-12-05.md`: wave audit of 2026-12-05; consolidated verdicts for the day's reaudits.
- `cred-audit-aio.md`: POSIX-aio cred audit, fully read. No reachable cred double-free/underflow (static). Dbggc third caller GATED; DCE aio-object sites UNRESOLVED.
- `cred-audit-dce-aio-object.md`: DCE aio-object cred audit; crfree sites are SceIdTable objects.
- `cred-audit-fd-file-umtx.md`: fd, file and umtx cred audit; SIGIO and kqueue drain verdicts.
- `cred-audit-tcp-p2p.md`: TCP, P2P and syncache cred audit; indirect calls unresolved.
- `cred-audit-thread-proc.md`: thread and proc cred audit; fork and execve verdicts.
- `dmem-audit-gpuvm.md`: dmem GPU VM audit; SAFE, one narrow residual; trigger-path tail note.
- `dmem-audit-handle.md`: dmem handle audit; privileged configure path; mis-named handle ioctls.
- `dmem-audit-mapbounds.md`: dmem map bounds audit; CPU map path SAFE; residual deferred.
- `fd-audit-core-dupclose.md`: core fd dup and close audit; falloc fhold linchpin.
- `fd-audit-fget-family.md`: fget family audit; no f_count underflow.
- `fd-audit-scm-rights.md`: SCM_RIGHTS audit; overflow not viable; unp GC addresses.
- `fd-audit-core-dupclose.md`: core fd dup/close/install refcount audit, fully read. SAFE (static); no f_count imbalance.
- `fd-audit-sony-custom.md`: Sony-custom fd machinery audit; mp4t and dmem fdl paths benign.
- `fd-audit-syscall-drops.md`: syscall wrapper fd drop audit; all SAFE.
- `finding-14-type3-unlock.md`: F14 type-3 unlock route; falsified on console 2026-12-05.
- `finding-blockpool-fd-lifetime.md`: blockpool fd 653 lifetime; no UAF; type-11 refcount leak.
- `finding-copyin-stackoverflow-sweep.md`: copyin stack overflow sweep; closed on IDA Hex-Rays.
- `finding-cred-reaudit-named-db.md`: named-DB cred reaudit (2026-12-05); free paths SAFE/GATED.
- `finding-dmem-gpu-map-reaudit.md`: dmem GPU map reaudit; SAFE/GATED with one residual.
- `finding-dmem-ownership-gap.md`: dmem ownership gap; confined to carve-out and owned pages.
- `finding-fd-refcount-reaudit.md`: fd refcount reaudit; no underflow found.
- `finding-frameshift-class.md`: frameshift class audit; per-call-site detail.
- `finding-fsel-selrecord-callers.md`: selrecord caller audit; clean, with a 13.60 cross-check.
- `finding-ftimer-evfilt-timer.md`: EVFILT_TIMER lifetime audit; clean.
- `finding-imo_grow-double-free.md`: imo_grow double-free mechanics; reachability on 14.00 console; pure-UMA type confusion plan; per-UID sbsize clamp.
- `finding-imo_grow-starve-SYSTEM-reserve.md`: imo_grow SYSTEM-reserve starvation; SO_SNDBUF stuffing proposal; 1.07 GB floor.
- `finding-oob-write-sweep.md`: OOB write sweep; no BUG promoted.
- `finding-three-class-reaudit.md`: three-class reaudit (2026-12-05); consolidated family verdicts.
- `kernel-audit-findings.md`: master summary; numbering, status table, finding IDs and confidence labels.
- `oob-copyin-lengths.md`: copyin length sweep; closed caller `0x8051c1c0`; unresolved generic helpers.
- `oob-insert-memmoves.md`: insert memmove audit; no BUG; seven SAFE functions.
- `oob-string-zero.md`: bzero/memcpy helper caller sweep.
- `session-2026-12-05-summary.md`: session summary of 2026-12-05; on-console F14 and F7 results.
- `toctou-audit.md`: TOCTOU audit; no double-fetch; 14 handlers SAFE.
- `uninit-audit-dev.md`: uninit dev audit; cap-62 creators GATED; no syscall-reachable uninitialised read.
- `uninit-audit-net.md`: uninit net audit; timer-only uninit read; OOB candidate handed off.
