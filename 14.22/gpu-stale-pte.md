# GPU stale PTE and the GPU-DMA write path (PS5 14.00 / 14.22)

This document consolidates the GPU stale-PTE research: a GPU page-table entry that outlives the CPU mapping that created it, and the way that entry is used as a GPU-DMA write into freed kernel pages. It covers the mechanism (static, from the 14.22 kernel), the console-validated pieces (GPU command submission on the 14.00 loader lane, the container-0 WebProcess lane, and the temporal GPU_W escape), the reclaim wall that currently blocks the buddy-return route, and the downstream primitives (FloodWrite, FloodRead, pipe arb, ROOT via ucred). The current verdict: the stale-PTE mechanism is real and reaches container-0 pages, but the write-into-kernel-object chain is not yet demonstrated end to end on console. Most kernel-side facts are static-only and are labelled as such. Where sources disagree, both values are recorded and marked unresolved.

## Status

| Finding / approach | Status | One-line reason |
|---|---|---|
| GPU PTE stays alive while the page is wired; free does not check GPU maps | static only | Decompile of 14.22 kernel; `vm_page_free_toq` does not check GPU mappings. |
| Write-upgrade of a GPU-mapped NEEDS_COPY entry unwires the old pages | static only | `vm_map_copy_entry_clone` path; GPU mirror refresh gated on `(old^new)&0x30`. |
| munmap of a GPU-prot entry tears the gvmsw PTE regardless of wire state | static only | Gate `entry+100 & 0x30` / `entry+320 & 0x10` in `vm_map_delete`; no `wired_count` test. |
| Proposed 1-page anchor / COW / ftruncate / kmem spray recipe | open | Conditional on three unverified console checks (see Open questions). |
| Munmap vs concurrent shm truncate race | static only | Object lock not held between unwire and `gbase_gvmsw_unmap`. |
| R4: freed shm pages reach container-0 buddy lists | superseded in part | Buddy-direct claim wrong; reservation wall blocks it (on-console matrix). |
| Reservation wall (freed sub-2 MB pages stay in live reservation) | confirmed on console (14.00, 2026-12-13 matrix) | Userland anon reclaims 100%; 6 kmem/UMA kernel objects reclaim 0%. Static mechanism agrees. |
| GPU prot on a page wires it; writable non-NEEDS_COPY never unwires (GPU_W from start) | confirmed on console (reclaim-conflict validation) | 0/4 reclaim for GPU_W-from-start. |
| Temporal GPU_W escape (GPU_R first, free, reclaim, later GPU_W mprotect) | confirmed on console | Validated config reclaims about 2 to 3 of 5 runs; write 5/5. |
| GPU command submit via `0xc0108102` | confirmed on console (14.00 loader lane) | `finding-gpu-exec-CONFIRMED.md`. |
| `0xc020810c` alt submit (gen <= 1) | static only | Gate from 14.22 decompile; not console-tested in this set. |
| Container-0 WebProcess lane: GPU exec and stale-PTE UAF | confirmed on console (container 0) | `GPU_EXEC_CONFIRMED_CONTAINER0`, `STALE_PTE_UAF_CONFIRMED_CONTAINER0`, `dst=0x4242424242424242`. |
| Phase 3 kernel read (kstack reclaim via GPU DMA) | confirmed on console (2026-12-13) | Userland QAT/socket/file/setuid/RTHDR sprays read PAT/ZERO only. `thr_new` kstack spray (64x) reclaimed a freed page: `GKPTR_VERDICT KSTACK_RECLAIM_OK`, saved kernel return addresses read. The `open()`/`struct file` route is still unrun (`dce_cap62.js`). |
| GPU-DMA write to the UAF page (`DMA_WRITE_LANDED`) | confirmed on console (2026-12-13) | Wrote `0xcafebabedeadbeef` at P+0x3418 and read it back. Needs separate PM4 buffers for write and read. Write lands on a still-freed page. |
| Phase 4 cap-62 via kstack return address (RIP control) | design only | Overwrite the saved RA on the `mi_switch` frame (leak offset ~0x4b8, value `0x8c45f414`) with a stack pivot, wake via timed `select`, then `ucred+0x60 |= 1<<62`. Untested; gadgets need 14.00 verification. |
| Phase 4 cap-62 via file slab and `ip6_pktopts` R/W | design only (alternative) | Chain: reclaim with `struct file`, GPU-DMA-write fake socket/inpcb/pktopts, `IPV6_PKTINFO` R/W, write `1<<62`. Untested. Conflicts with `reclaim-objects.md` rejecting `struct file` (see conflict e). |
| `ctx+0x36c` GPU-generation "submitting mode" wall | superseded | Misdiagnosis; replaced by `finding-gpu-exec-CONFIRMED.md`. |
| DMA-to-HV (hypervisor region reach) | dead (static) | Reach limited to kernel `.data` and container-0 pool-0 DRAM. |
| Reserve-forge via `vm_dom[]` counters | dead (static) | Counters are boot-resident `.bss`, unreachable by the primitive. |
| SYSTEM container-0 drain via socket buffers | dead (static) | RLIMIT_SBSIZE clamps; non-block not honoured; blocking write > 64 KiB hangs. |
| SYSTEM drain via `blockpool_new` (syscall 653) | static only; `653 -> ret=8` observed on console | Ranked #1; cap value unknown statically. |
| SYSTEM drain via IPv6 RTHDR spray / kqueue knlist | static only | Ranked #2 / #3. |
| FloodWrite (saved rbx of parked pipe thread) | static only (mechanics HIGH, cache coherence MEDIUM); WRITE-LANDING confirmed on console | 2026-12-14: `DMA_WRITE_LANDED` at `off=0x34b8`; `KSTACK_RECLAIM_OK data(ucred)=29`. Full chain not confirmed. |
| rbx-chain controlling cell (`_sleep` saved-rbx) | static only (verdict VERY HIGH) | `finding-rbxchain-exact.md` corrects target offset to `0x36a8`. |
| FloodRead milestone (arbitrary kernel read) | static only | Not applied or verified on console. |
| Pipe arb primitive (fake `struct pipe`) | static only (primitive/survival very high; mutex plant high) | No RIP control; no ROP. |
| POSTUNLOCK hijack pivot | static only; FATAL bug in Part 3 | Pivot clobbers `[S+0xa8]` (live `kern_select` ops pointer). Not applied. |
| ROOT via `ucred` (cap-62 bit at `ucred+0x60`) | static only (route B HIGH); peer reports 14.00 ucred patch claim | Mechanism not yet confirmed on console. |
| Dangling-resource hypothesis H3 (stale PTE to wired kstack page) | static only | Fix A (`munmap` after fire) untested; no on-console timing confirmation. |
| H1 (crashing REJOINEX body) | dead | Refuted in `finding-dangling-resource.md`. |
| H2 (cause of crash) | dead | Refuted as cause. |
| KASLR slide via lookup / anchors | confirmed on 14.00 console (anchors); slide value conflicts | See conflict (a). |
| Kernel-object reclaim: `struct socket` / kstack (static claims) | open / unresolved | Conflicts with on-console matrix (kmem 0/6). |
| Write-park `_sleep` `wpipe` cell rule (`R0 - 0x30`) | static only | Self-validating rule; not verified on console. |
| `writeregress` DMA_WRITE_MISS (harness bug) | fixed in analysis; fix not applied | `iocw` runs on literal fd 0 in `dce_cap62.js`. |
| Unbounded `write64` via `stage_view` DataView (Route B) | static / design; decisive test not run | Route C (dedicated view repoint) deferred. |
| Peer 14.00 notes: aio / sysctl kwrite | dead (corrected 2026-12-11) | No working 14.00 Relapse R/W reproducible on bench. |

## Confirmed facts

Firmware labels follow the source. "14.22 static" means decompile of `14.22/kernel.elf` (`KIMUNAKI_PS5_kernel_1422.elf`) as proxy. Per `HANDOFF.md`: `.text` matches 14.00; `.data` and some offsets differ (38/78 core offsets changed). Do not assume 14.22 offsets are valid on 14.00 without a check.

### Kernel and address constants (14.22 static unless noted)

| Name | Value | Source / note |
|---|---|---|
| Kernel base (14.22 static) | 0xffffffff80210000 | `finding-floodwrite-primitive.md`; .text delta vs 14.00 = 0. |
| `vm_page_free_toq` | 0x80db3860 | Branch A reservation-bound; branch B `pmap_page_link_into_bucket` = `vm_phys_free` 0x8081dc90. |
| `vm_map_copy_entry_clone` | 0x80915650 | Clears `+96 &= 0xF3`; unwires old pages. |
| `vm_map_insert_entry_locked` | 0x804cf9c0 | Sets `entry+320 |= 0x20` for GPU-wired entries. |
| `vm_map_gvmsw_map_range` | 0x804d1d20 | GPU map range. |
| `vm_map_delete` (DB name `vm_map_unwire_range` is wrong) | 0x804d13d0 | Gate `entry+100 & 0x30` and `entry+320 & 0x10`. |
| `vm_map_delete` | 0x804d13d0 | Order: unwire, `pmap_remove_page_range_locked` (0x804d190f), `gbase_gvmsw_unmap` (0x804d1966). |
| `gbase_gvmsw_unmap` | 0x80c00ec0 | |
| `gbase_vm_set_attr_range` | 0x80bf8810 | GPU-prot upgrade makes pages writable in place. |
| `gbase_gvmsw_set_attr` | (not given in sources) | Receives GPU_W mprotect routing. |
| `gbase_gvmsw_map` | 0x80c00cc0 | `finding-gpudma-hv-reach-VERDICT.md`. |
| `gbase_gvmsw_open` | (not given) | App-category gate. |
| `shm_mmap` | 0x80a1bf80 | |
| `shm_truncate_object_pages` | 0x80a1c540 | |
| `shm_dotruncate` | (not given) | Concurrent with munmap race. |
| `vm_object_page_remove` | 0x8066c250 | Skips wired pages. |
| `pmap_protect` | 0x80af1860 | |
| `sys_mlock` | 0x80ce0f30 | Calls `priv_check_cred(cred, 361)` at 0x80d07800. |
| `unprivileged_mlock` | `dword_FFFFFFFF82B0DCB0` = 1 | |
| `vm_thread_new` | 0x80743450 | `kstack_pages = 1`; kstack `vm_page_grab(obj, i, 0x220)`. |
| `proc_ctor` | 0x80744934 | `proc+0x5C0` = 0. |
| `d_open` | 0x8092eab0 | Sets `ctx+0x36c` from global `dword_83BC1CAC`. |
| `gbase_mode_switch` | 0x8092cc60 | Only writer of the generation global; gated by cap-62. |
| `cpu_switch` save path | 0x80459d60 | `td_pcb = td+0x3F8`; rbx at +0x30, rip slot at +0x38. |
| `pipe_write` | 0x80a10760 | copyin at 0x80a10b31. |
| `pipe_read` | 0x80a10250 | copyout at 0x80a10413; `cnt` gate at 0x80a103cc before `uiomove` 0x809916b0. Prologue read by FloodRead. Non-landed sleepers see `cnt=0` plus PIPE_EOF and return 0 with no copyout (static). |
| `pipeclose` | 0x80a11ef0 | Sets PIPE_EOF (0x80) on peer, then `wakeup(rpipe)`; wakes every `pipe_read` sleeper (static, `finding-pipe-wake-isolation.md`). |
| `wakeup` | 0x80e329b0 | |
| `_sleep` | 0x80e322f0 | `pop rbx` at 0x80e3265f. |
| `thread_unlock` | 0x80e4715e | Part 1/2 unwind CONFIRMED (static). |
| `spinlock_exit` | 0x80c1cf80 | Unwind target. |
| Unwind return | 0x8094c6a2 | |
| `kern_select` | ops table 0x827a8b30 | Live ops-vector pointer at `[rbp-0x50]`. |
| `vm_reserv_page_free_check` | 0x8075e640 | Reservation wall. |
| `vm_reserv_partpopq_remove_page` | 0x8075e6a0 | `reserv[56]` decrement; only `1 -> 0` links to bucket 7. |
| `vm_reserv_partpopq_drain` | 0x8075e260 | |
| `blockpool_new` | malloc(0x410B0) at 0x80bb75ed | Syscall 653. cap arrays `cnt[idx]` 0x83DE5E90, `lim[idx]` 0x83DE5EC0. |
| `soalloc` | 0xffffffff80710480 | `struct socket` zone item 0x568; zcreate 0x80716780. |
| `malloc` | 0xffffffff80e34bd0 | |
| `ip6_ctloutput` | 0xffffffff80840130 | |
| `ip6_pktopts_init_and_set` | 0xffffffff80841110 | |
| setsockopt dispatch | 0xffffffff808419e0 | |
| `filedesc_grow_table` | 0x8093acc0 | `KMEM_ZMAX` 0x10000. |
| gc submit (ring) | 0xffffffff80928c80 | `gc_submit_ring_work_count`. |
| gc submit (cmd buffer) | 0xffffffff80928d80 | `gc_submit_cmd_buffer`. |
| gc `d_mmap` | 0xffffffff80930150 | |
| `gc_insert_indirect_buffer` | 0x80e264d0 | |
| `gc_ring_commit_wptr` | 0x805b2f50 | Writes doorbell (`ring+0xc0 == 0`). |
| `gc_init_queue_context` | 0x80929260 | |
| `gc_query_queue_slot` | 0x809296d0 | |
| `gc_enter_exit_driver` | (not given) | Entry gate G0. |
| `gfx_own_ring` | (not given) | Gate G5; may sleep about 10 s. |
| `nvme_queue_hw_configure` | 0x807f77f0 | Possible HQD takeover; `[needs live check]`. |
| `priv_check_cred` | 0x80d07800 | |
| `vm_dom` counters | `v_free_count` 0x83775F20; `v_cache_count` 0x83775F34; `v_free_reserved` 0x83775F14; `v_interrupt_free_min` 0x83775F3C | Boot-resident `.bss`. |
| `dword_81D01A58` | 1500 | kstack threads per proc gate. |
| `qword_837C9DC8` | (global LIFO kstack cache head) | Must be drained. |
| `off_81D11D30` | cache cap (value unknown) | On-console unknown. |
| HV region | `qword_57180 + [0x200000, 0x3600000]` (about 52 MB) | Source `J:/src/svm/iommu.cpp` as cited. |

KASLR anchors (14.00 console, `finding-kaslr-slide.md`): `0xffffffff8c4739fc`, `0xffffffff8c473bb7`, `0xffffffff8c45f414`. Slide S = `0xB62C8F0` (see conflict (a)). Whole-.text byte match max 5/16 (14.00 vs 14.22 drift). Lookup table: `14.22/knw_names.txt` (not in this document set). Slide formula used in `finding-dangling-resource.md`: `slide = S - 0x80e32b24`. Re-leak the slide per boot before any fire.

### Struct layouts

**`struct pipe`** (`finding-pipe-arb-primitive.md`, `sizeof = 0x108`):

| Offset | Field |
|---|---|
| +0x00 | cnt (u32) |
| +0x04 | in |
| +0x08 | out |
| +0x0c | size |
| +0x10 | buffer |
| +0x18 | object |
| +0x58 | pipe_sel |
| +0x68 | si_note |
| +0xa8 | wait |
| +0xd8 | sigio |
| +0xe0 | peer |
| +0xe8 | pipe_pair (`rp` / real rpipe pointer in fake struct) |
| +0xf0 | state: 0x100 LOCKFL, 0x200 LWANT, 0x400 DIRECTW |
| +0xf4 | busy |

pp_mtx at pair+0x210; mtx at pair+0x228. Arb read needs `size = 0x4000`.

**`ip6_pktopts` and related** (`RELIABILITY-nonracy-kernel-rw.md`): `inpcb+0x120` = `in6p_outputopts`; `inp+0x180` = lock; `ip6_pktopts` = 0xD0 bytes (256-byte malloc zone); `ip6po_pktinfo +0x10`; `ip6po_rthdr +0x18`. setsockopt IPV6_2292PKTINFO (19) writes 20 bytes; getsockopt IPV6_PKTINFO (46) reads 20 bytes. Constants: IPPROTO_IPV6 = 41, IPV6_2292PKTINFO = 19, IPV6_PKTINFO = 46, IPV6_RTHDR = 51.

**`struct socket`** (`reclaim-objects.md`, static): zone item 0x568; `so_pcb +0x18`; `so_proto +0x28`; `so_cred +0x318`.
- RELIABILITY appendix (`RELIABILITY-nonracy-kernel-rw.md`, static): `so_type +0x04`; `filedesc` `fd_files +0x00`, `fd_map +0x20`, `fd_nfiles +0x28`; `file` `f_ops +0x08`, `f_cred +0x10`, `f_type +0x20` (u16), `f_count +0x28` (u32); `malloc` 0x80e34bd0, `free` 0x80e34e80, `fdrop` 0x80939110, `uma_zalloc` 0x806446e0, `kmem_malloc` 0x80646ed0; `KMEM_ZMAX` at 0x82e3c8f0 = 0x10000; `kmemzones` 0x82e3c390; `kmemsize` 0x8400b460; `"filedesc"` tag 0x82446030.

**`ucred`** (`finding-read-unlock-path.md`, `finding-floodwrite-implplan.md`, `collab-notes-14.00.md`):

| Offset | Field | Gate / value |
|---|---|---|
| +0x04 | cr_uid | 0 for root |
| +0x08 | cr_ruid | 0 for root |
| +0x58 | cr_authid | `0x480100000000002c` (gate value) |
| +0x60 | cap-62 word | `read64 \| (1<<62)`; bit 62 = `0x4000000000000000` |

Keystone chain: `ucred = read64(so_kva + 0x318)`, `so_kva` = leaked `author+0x98` (F12 leak of a PF_ROUTE socket). Peer's 13.60 gate `0x80818f90` identical in value (`collab-notes-14.00.md`). Authid functions: `FUN_0x80811680`, `FUN_0x808116e0`, `FUN_0x80811e10`. Caveat: TD+0x140 and TD+0x8 need one-shot on-console confirm.

**`pipe_buffer` / struct for ObjWrite**: `pipe_buffer.buffer` at +0x10 gives arbitrary R and W (`finding-objwrite-pipe-reclaim.md`, static).

**GC submit descriptors** (`gc-exec-ioctl-map.md`, `gc-exec-queue-init.md`):
- `0xc0108102` submit: `{u32 0, u32 count, u64 ib_desc_ptr}`. Gate gen <= 3.
- `0xc020810c` submit: gate gen <= 1; needs `softc+0x41130 <= 15` pending fences; arg: +4 count, +8 desc ptr, +16 u64 tag, +24 u32. Emits EOP, WAIT_REG_MEM, EOP.
- IB descriptor dw0: `0xC0023F00` or `0xC0023300`. Kernel forces VMID.
- `0x4004813e` returns EPERM live, implying game ctx gen 0/1 on that lane.
- `gc_open` panics `"GC too may softc"` at the 7th pid (static).

### Console-validated values

- Submit: `ioctl(/dev/gc, 0xc0108102, ...)` on 14.00 loader lane (`finding-gpu-exec-CONFIRMED.md`, 2026-12-12/13).
- Container-0 lane (WebProcess): `GPU_EXEC_CONFIRMED_CONTAINER0`, `STALE_PTE_UAF_CONFIRMED_CONTAINER0`, `dst=0x4242424242424242`.
- Validated GPU_W temporal config: `WRITEPATH=true VGPUW=false DUALMAP=false LATEGPUW=true RECLAIM=128`. Reclaim and write coincide about 50% of runs; write 5/5, reclaim about 2 to 3 of 5.
- `WOFF = 0x4b8` (cpu_switch saved RIP; value `0x8c45f414`). `0x418` and `0x4b8` each remove exactly their slot from the pointer map.
- FloodWrite write-landing (2026-12-14, select-park config `PCBLAND=false TERMTEST=false PIPEPARK=false WRITEPATH=true`): `GKPTR_WRITE off=0x34b8 val=cafebabedeadbeef DMA_WRITE_LANDED`; `GKPTR_VERDICT KSTACK_RECLAIM_OK data(ucred)=29`.
- Reservation matrix (2026-12-13): userland anon reclaim 100%; 6 kmem/UMA kernel objects 0%; `MAP_SHARED` 100%.

### Mechanism (static)

1. A GPU PTE stays valid while the page is wired. `vm_page_free_toq` does not check GPU mappings.
2. A write-upgrade (mprotect) on a USER_WIRED, GPU-mapped NEEDS_COPY entry calls `vm_map_copy_entry_clone`, which unwires the old pages. The GPU mirror refreshes only when `(old ^ new) & 0x30 != 0` (test at 0x804d5036).
3. Freeing the old shm object leaves GPU PTEs pointing at freed physical pages. A later GPU-prot upgrade makes those pages writable in place via `gbase_vm_set_attr_range`.
4. Wiring nuance: munmap of a GPU-prot entry tears the gvmsw PTE regardless of wire state. COW does unwire the original page.
5. Trigger recipe (static, from `finding-gpu-stale-pte.md`): `shm_open(SHM_ANON, O_RDWR)`; `ftruncate(N*16K)`; `mmap(PROT_READ|PROT_GPU_READ = 0x11, MAP_PRIVATE)`; `mlock`; `mprotect(0x13)`; `ftruncate(0)` or close; `mprotect(0x33)`; then reclaim and write `ucred+0x60 |= 1<<62`.
6. Entry flags: `entry+320 |= 0x20` for GPU-wired; `0x10` = GPU map not established. GPU prot is stripped only when container `active_id == 10` (`+332`).
7. Reachability gates: R1 mlock privilege (361; WebProcess measured `mlock()=0` on 14.00 per external note; whether the game credential is jailed is unknown). R2 gvmsw session (`map+580 & 1`; `gbase_gvmsw_open` app-category gate; unknown for WebProcess). R3 GPU prot kept on shm object with container != 10. R4 reclaim into kernel data.
8. R4 resolution (static): non-bigapp process has `proc+1472 = 0` (kernel container 0). A physical page's container is fixed in its `m[107]` byte and `vm_page_free_toq` links it only into that container's lists; buddy merges stop at a container mismatch. A freed shm page first returns to its 2 MB reservation while the object lives, then to the same container's lists when the reservation drains or the object terminates. Kernel allocations draw from container 0 (`kernel_object`, `kmem_object`, NOOBJ UMA, the 512-bucket ucred zone; kstacks use 10 only if container 10 is active). Bigapp/game processes use containers 1 to 3, whose vm_page arrays are separate (`vm_phys_ext_domain_init`), so they reach only same-app memory. Containers: 0 system/kernel; 1 to 3 bigapp game; 4, 8, 9 fs-cache; 5 to 7 text; 10 kernel ext memory. Corroboration (14.00, on console): container-0 pageout (`vm_lowmem` → `uma_reclaim_all_zones`) fired on 1.15 GB WebProcess mlock, so WebProcess anonymous pages are container 0 (`finding-webkit-memceiling-reopens-s1.md`). Open: R2 for the WebProcess; a bigapp exit returns its FMEM to dmem for reuse (not traced).
9. Reservation wall (static, `finding-swap-to-buddy-flush.md` section 8, confirmed on console as a matrix): freed sub-2 MB pages stay as free bits inside a live 2 MB reservation while the wired victim page P is populated. Buddy return needs `popcnt -> 0` or object death, both blocked while P is mapped. Sites: `vm_page_free_toq` branches A/B, `vm_reserv_page_free_check`, `vm_reserv_partpopq_remove_page`, `vm_reserv_partpopq_drain`. Verdict: NO for the current probe. Correction (static, `finding-swap-to-buddy-flush.md`): the R4 buddy-direct claim is wrong. `vm_page_free_toq` 0x80db3860 branch A keeps the page reservation-bound when `vm_reserv_page_free_check` 0x8075e640 returns 1; buddy insert (`pmap_page_link_into_bucket`, `vm_phys_free` 0x8081dc90) runs only on branch B. Buddy return happens only at reservation popcnt 1→0 (`vm_reserv_partpopq_remove_page` 0x8075e6a0), object-death drain (`vm_reserv_partpopq_drain` 0x8075e260; callers `vm_object_terminate` 0x8066b6c0, `vm_object_shadow_list_collapse` 0x8066b010), or `vm_page_reclaim_run` 0x80db63e0. No sandbox-reachable syscall (ftruncate, madvise, msync, mincore, mlock/munlock, pagedaemon) migrates freed pages to buddy while wired P stays mapped. Alloc asymmetry: `vm_page_alloc_container_pindex` 0x80db4a40 is reservation-first only when the `obj+216` radix lookup hits; kmem (`kmem_malloc_arena_back`) falls through to buddy. This matches on-console 100% userland anon reclaim and 0% kmem. WebCore shm object: `shm_range_lock_alloc` 0x80a1c9f0 (caller `sce_web_core_shm_open_handler` 0x80a1ce60), container `proc+1472` = 0 for the container-0 lane, flags `0x21010`. Conditional follow-up (static only, on-console checks (a)–(c) not run): `munmap` of a GPU-prot entry tears the gvmsw PTE regardless of wiring (`vm_map_unwire_range` 0x804d13d0); COW `vm_map_copy_entry_clone` 0x80915650 unwires the original page while gvmsw stays on the original paddr. The ftruncate recipe is conditional on whether gvmsw follows the COW copy (`vm_map_protect_range_4d4170` 0x804d4170).
    Follow-up verdict (static, `finding-swap-to-buddy-flush.md`): CONDITIONALLY POSSIBLE. Wiring is beatable: the gvmsw PTE is established at mmap-insert or mprotect, both of which wire the entry first (`vm_map_insert_entry_locked` 0x804cf9c0, `vm_map_protect_range_4d4170` 0x804d4170). A write-triggered COW (`vm_map_copy_entry_clone` 0x80915650) unwires the original page while the gvmsw PTE keeps targeting its raw paddr. Sizing the shm object to exactly one 2 MB reservation (512 pages) and truncating to 0 would then reach the `popcnt -> 0` drain and return the frame to container-0 buddy. Three on-console checks are required and static RE cannot settle them: (a) after the write-COW, the gvmsw PTE still targets `P_orig`'s original frame, not the copy, and no later fault or `gpuvm_recreate_mapping` re-points it (decisive; if it follows the copy, the recipe fails); (b) `ftruncate(0)` frees `P_orig` without the `"vm_page_free: freeing wired page"` panic; (c) `ftruncate(0)` takes the reservation through `popcnt -> 0` and the kmem reclaim of the `P_orig` frame succeeds.
10. GPU_W taint (static; on-console validated for the temporal route): any GPU prot bit (`prot & 0x3F0`) wires the page at insert. The page returns to the free list only after wire drops. Writable non-NEEDS_COPY mapping never drops wire, so GPU_W from the start gives 0/4 reclaim. Dual-map escape fails. Temporal escape: keep the victim GPU_R-only, free and reclaim, then add GPU_W with a later separate mprotect (routes to `gbase_gvmsw_set_attr`, attr-only, phys not re-resolved). The CPU-write add must already be present before that call; if a COW clone fires in the same mprotect as GPU_W, the full remap (`gbase_gvmsw_unmap` + `vm_map_gvmsw_map_range`) re-resolves phys and destroys the stale PTE (static, `vm_map_protect_range` 0x804d4170).
    Console matrix (dce_cap62, RECLAIM=128, 4 freed pages):

    | victim GPU prot | write path | reclaim (kptrs) | write |
    |---|---|---|---|
    | GPU_R only | off | 4/5, kptrs=24 | n/a |
    | GPU_R or GPU_W | off | 0/4 | n/a |
    | GPU_R only | on (DMA_DATA dst=P) | 0/4 | MISS, crashes WebProcess/GPU |
    | GPU_R or GPU_W | on | 0/4 (freed, not reclaimed) | landed on own freed page only |

    Reading: GPU-DMA writes enforce GPU_W on the destination at GPU-MMU level, so a GPU_R-only page cannot take the write, while GPU_W on the victim blocks kstack reclaim. Every `DMA_WRITE_LANDED` before the temporal route hit a freed-but-not-reclaimed page, not a live kstack. Do not chase a PM4 packet-level bypass (WRITE_DATA/COPY_DATA); the GPU MMU enforces W in the page table.
    Counting rule: a `WRITE_OK` with kptrs=0 is a write to a freed non-kstack page, not a kernel write. Count only runs with kptrs>0 and WRITE_OK.
    Stable floor for the Phase-3 kernel-read config: WRITEPATH=false, VGPUW=false, RECLAIM=128, giving 4/5 reclaim with kptrs=24.
    PM4 rule (from the write-landing runs): write and read must use separate command buffers (CMDW for the write, CMD for the read). Reusing one buffer clobbers the write (DMA_WRITE_MISS).
11. Secondary race: munmap (`vm_map_delete`) vs concurrent `shm_dotruncate` (`shm_truncate_object_pages`). Object lock is not held between unwire and `gbase_gvmsw_unmap`. Static only.

### Downstream primitives (static unless noted)

- **Pipe-wake isolation** (`finding-pipe-wake-isolation.md`, static, verdict CONFIRMED, confidence HIGH): only the landed reader copies out. Size the user read buffer to `cnt` (0x40) so the landed thread exits on the `resid==0` branch and never re-enters the sleep path. Hard gate: the fake's `+0xe8` must hold the real `pipe_pair` (`[P+0xe8]`, leaked by recon). An on-frame or zeroed mtx leaves P's mtx held and hits the not-owned unlock slow path (hang or panic). Exit-tail `selwakeup`, `pgsigio` and `KNOTE` read fake fields, so plant `selinfo`, `sigio` and `knlist` at zero and clear PIPE_SEL and PIPE_ASYNC. `pipe_busy` on P leaks +1 (non-fatal).
- **FloodWrite target**: saved rbx of a thread parked in `pipe_write`/`pipe_read` on a 16 KB kstack page (`kstack_pages = 1`). `cpu_switch` save path: `td_pcb = td+0x3F8`; rbx at +0x30; rip slot at +0x38. Confidence HIGH on mechanics, MEDIUM on cache coherence.
- **rbx-chain controlling cell** (`finding-rbxchain-exact.md`, VERDICT VERY HIGH): `_sleep` saved-rbx slot. Exact target frame offset **0x36a8** (`_sleep` pushed caller-rbx = rpipe). `_sleep` entry rsp R0 = 0x36d8; pushed rbx = R0 - 0x30 = 0x36a8. Parked `pipe_read` 0x80a10250, `msleep(rpipe, PIPE_MTX, 0x104c, "piperd", 0)`, return 0x80a102df. Live slide in that dump K = 0x1e20c8f0. Exact +0x110 holds only for a plain sleepq_wait chain (catch=0, timo=0). Return-address anchor - 0x30 is variant-proof. Locators: A = sleepq-return slot (observed 0x3648) + 0x60; B = flags cell `0x0000104c_00000000` (observed 0x3688) + 0x20. Both give 0x36a8.
- **rbx-chain mechanics** (`finding-rbxchain.md`, static, HIGH): `pcb+0x30` is NOT the target. `sched_switch` sets `rbx = curthread` (`mov rbx,rdi` at `0x808c1dd0`), so pcb+0x30 holds `td`, which is what appeared as the "0xffff93f6… heap ptr". `cpu_switch` restores it (`mov rbx,[r8+0x30]` at `0x80459f40`), then `pop rbx` in `sched_switch` (`0x808c220a`), `mi_switch` (`0x80e32b3d`), `sleepq_wait` (`0x80e46fb9`) and `_sleep` (`0x80e3265f`) overwrite it. The last pop, in `_sleep`, is the value the copy sink uses. Pipe functions never reload `rbx` after `_sleep` (`pipe_read` `[rbx+0xf4]` at `0x80a102e6`; `pipe_write` `[rbx+0xf0]` at `0x80a107c0`). Frame arithmetic: `R = RSP_SLEEP + 0x140`, `_sleep` saved-rbx = `R - 0x30 = RSP_SLEEP + 0x110`. Source's observed `RSP_SLEEP = 0x3558` gives `0x3668` and anchor `0x3698`. Superseded by `finding-rbxchain-exact.md` (`R0 = 0x36d8`, target `0x36a8`). UNRESOLVED: the two give different R (`0x3698` vs `0x36d8`, a 0x40 gap). The exact file's locators A and B are the later on-dump evidence and are used above.
- **Write-park rule** (`finding-read-unlock-path.md` section 2.1, static): `pipe_write` parks at a different `_sleep` call site with `sub rsp,0x38`; the `wpipe` cell is not at 0x36a8. Rule: `write_cell = R0 - 0x30`, self-validated by `[write_cell+0xe8] == [write_cell] - 0x108`. Not verified on console.
- **FloodRead milestone** (`finding-floodread-milestone.md`, VERDICT HIGH, static design, not applied): minimal proof is arbitrary kernel READ with three GPU-DMA writes plus one `close()`. Reads `pipe_read` prologue at `0xffffffff80a10250 + SLIDE` into fixed `RDBUF = 0x600c00000n`. Expected first qword `0x56415741e5894855` (bytes `55 48 89 e5 41 57 41 56`), slide-invariant because it is code, so no leaked pointer is needed. WBUF plant: cnt = 0x40, size = `0x4000 << 32`, buffer = CHOSEN_VA, +0xe8 = rp (hard gate: wrong value gives a post-wake mtx_unlock panic), +0xf0 = `0x0000000100000000n`. Write B sets the parked rbx cell `frame[Foff+0x20]` to fakeKVA; the return address at +0x28 is untouched. CMDW packet header `0x8c00c000c0055002n`. Wake: `close(PIPEFD+1)` (EOF makes the 127 non-landed readers return 0 without copyout; a `write` would race them into RDBUF). Settle 100 ms before the wake, dwell 300 ms after. `locate_pipe_frame` FLAGS `0x0000104c00000000n`. Abort if SLIDE == 0. Split across three passes to keep per-pass JS small: BATCH1 `poc_run` = park+spray+GPU-read (already proven); BATCH2 `poc_run2` = locate+2 writes+close; pass 3 = readback in `poc_main`. Proof on console: `RDBUF[0] == 0x56415741e5894855` (not run on console).
- **Pipe arb primitive** (`finding-pipe-arb-primitive.md`): fake `struct pipe` at `fakeKVA` gives arb read (pipe_read copyout, `size = 0x4000`, copy length `min(size-out, cnt, uio_resid)`) and arb write (pipe_write copyin). rbx is data-only; `ret` uses uncorrupted `0x36d8` (`= 0x80a102df`). Only `0x36a8` (`_sleep` saved rbx) is corrupted. No RIP control, no ROP, no IF=0 window. Read plant: `fake+0xe8 = [0x36a8]` (real rpipe KVA); alternative `fake+0xe8 = [0x3678] − 0x210` if only `0x3678` is readable (`[0x3678] = [0x36a8] + 0x210`). Hazard A (mutex mismatch) is the only crash risk; plant the real pair (`finding-pipe-wake-isolation.md`). Write plant: `fake+0xe8 = [write_cell] − 0x108` (real pipepair base). Write-park frame offset is NOT pinned: `pipe_write` parks at a different `_sleep` call-site (`sub rsp,0x38` vs `0x28`); pin it when wiring WRITEPATH. GPU-DMA non-coherence: write the fake from a cold/early spray wave; read `0x36a8` before overwrite.
- **FloodWrite implementation plan** (`finding-floodwrite-implplan.md`, static design, not applied or verified on console): `struct pipe` offsets +0x00 cnt, +0x04 in, +0x08 out, +0x0c size, +0x10 buffer, +0xe8 pipe_mtxp, +0xf0 flags. `pipe_read` copyout at `0x80a10413`; `pipe_write` copyin at `0x80a10b24`. Write A plants the fake pipe at kstack offset `0x1000` (len `0xf0`). Write B sets frame `[0x36a8]` to fakeKVA (len 8). FLAGS cell `0x0000104c00000000n`. Settles: 100 ms before the write, 50 ms after. EOF wake via `close(wfd)`. Readback check `0x56415741e5894855`. Known bug: the `PCBWRITE` branch of `poc_run2` (lines 604-618) uses fd 0. Root path (static): ucred `+0x04` uid, `+0x08` ruid, `+0x58` cr_authid `0x480100000000002c`, `+0x60` cap-62 bit RMW. Recommended single next step: apply the fd fix and run the PCBWRITE sentinel once, expecting `0xcafebabedeadbeef`. The `td` recovery at `TD+0x140` (Step 4.1) needs a one-shot on-console confirm.
- **FloodWrite primitive** (`finding-floodwrite-primitive.md`, static verdict plus on-hardware write-landing): `pipe_write` copyin at `0x80a10b24` and `pipe_read` copyout at `0x80a10413` both write through `pcb_rbx = pcb+0x30`. `kstack_pages = 1`; pages come from a direct `vm_page_grab`. The on-hardware write-landing (select-park config) is in the status rows above; the date is 2026-12-14 here and 2026-12-13 in `finding-gpu-exec-CONFIRMED.md` (unresolved). The pipe-park variant is blocked: PCBLAND pipe-park perturbs the reclaim/GPU state. KASLR slide is per-boot: this source's `0xB61C8F0` is for its own boot, `0xB62C8F0` for the `finding-kaslr-slide.md` boot (unresolved for a single boot; re-leak per boot).
- **POSTUNLOCK hijack** (`finding-postunlock-validate.md`): Parts 1 and 2 CONFIRMED (static natural unwind via `thread_unlock` -> `spinlock_exit` -> ret 0x8094c6a2). Part 3 FATAL: the pivot writes `[S+0xa8]`, which is `kern_select` `[rbp-0x50]` (live selops pointer; `[S+0xb8]` = `rbp-0x40`). The body never restores it. Predicted crash on cleanup: `0x8094c703` (`mov rax,[rbp-0x50]`; `mov r12,[rax+0x20]`), CFI sink `0x80658740` (`jnbe 0x8094c767`), indirect `call r12` at `0x8094c71f`; selops table `0x827a8b30`, sentinel `0x837788f8`. Fix spec: restore `[S+0xa8]` to pristine selops (page offset 0x3560) via `SPA8_MAGIC`/`SPA8M1_MAGIC` GST cells; pre-fire beacon must read a kernel .data pointer. Fallback: sentinel in `[S+0xb8]` (page offset 0x3570) so `0x8094c703` is skipped. Recipe: TERMTEST, FORCELEAK true; MINPOST true first, then POSTUNLOCK. Not applied; untested.
- **Read route selection** (`finding-read-unlock-path.md`, HIGH): take Route B (FloodWrite full R/W). Route A dominated (needs unlanded F7 dce 256-zone RTHDR reclaim, contention wall, WebProcess OOM blocker). Route A detail (static): gadget `0x806377a0` (`*(*(arm)+0x10) = *(*(arm+0x18)+0x88)`, fired via `kqueue_register` modify `0x8051b32c`) writes `ucred+0x60` once; `sc573` (mdbg) then gives arbitrary kernel R/W, one fire total. Route B: one `ucred` copyin via `pipe_write` (N=0x64 over `ucred+0x04..+0x68`: cr_uid, cr_ruid, cr_prison=`0x82e36fe0+SLIDE`, authid kept, cap-62 bit set, cap[1]=all-ones), then `setuid(0)`.
- **Unbounded write64** (`investigate-unbounded-write-2026-12-17.md`, static, medium confidence): destination is controlled by the `stage_view` DataView cached `m_vector`/`m_length`, outside the arena. The cache-vs-deref behaviour is `[INFERENCE]` until the read test runs. Route B ships for fire; Route C (dedicated view repoint, about 6 ROP words) deferred. Layout guess (`m_vector` at +0x10, `m_length` at +0x18) unconfirmed. Verdict: feasible, needs a one-time ROP bootstrap.
- **RELIABILITY (nonracy)** (`RELIABILITY-nonracy-kernel-rw.md`, static): spend the racy GPU-DMA write once to install a master/slave `ip6_pktopts` pair (`rwpair`), then use pure syscalls. Single committing write: `GPUwrite(P_M + 0x10, P_S + 0x10)`. Socket zone item 0x568; fd-table grow `filedesc_grow_table` 0x8093acc0. Jump over `KMEM_ZMAX` at nfiles >= 1408 is inferred, not verified.
- **DMA-to-HV reach** (`finding-gpudma-hv-reach-VERDICT.md`): reach is limited to kernel `.data` and container-0 pool-0 DRAM. Kernel `.text`, NPT, PTB carve-out, HV region, and TMRs are not on the free list. IOMMU is a second backstop; 14.22 kernel_ro treatment in the IOMMU HPT is inferred; the verdict does not depend on it.

### Kstack and SYSTEM drain (static)

- Fresh kstack (`vm_thread_new` 0x80743450, `vm_page_grab(obj, i, 0x220)`) is container 0, pool 0.
- Park A: 2-gadget ret-loop with `thr_param` rtp = 0. Gate: `dword_81D01A58 = 1500` threads per proc. Global LIFO kstack cache `qword_837C9DC8` must be drained first.
- Static recipe (`finding-swap-pool-kernel-objects.md` §4-5, static-only, `[confirm on-console]`): `thr_new` (syscall 0x1c7) → `thread_alloc_wrapper_try(0)` → `vm_thread_new` 0x80743450 → `vm_page_grab(kstack_obj, i, 0x220)`, pool 0, container 0, same scan as `MAP_SHARED|MAP_ANON`. `thr_param` size 0x68 (static, from `finding-gpu-exec-CONFIRMED.md`): off0 start_func = `t.ret`, off0x8 arg = 0, off0x10 stack_base = park, off0x18 stack_size = 0x80, off0x20 tls_base = park, off0x28 tls_size = 0x400, off0x48 rtp = 0; park is a ret-sled plus select ROP chain (a bare spin park faults WebProcess). Pool discriminator: working `MAP_SHARED|MAP_ANON` reclaim and kstack go through pool 0 (`vm_thread_new` 0x80743450); failing kmem objects go through pool 2 (`kmem_malloc_arena_back`). Kstack cache drain: `qword_837C9DC8` / `vm_thread_kstack_cache_free` 0x80743650. rtp = 0 skips the scheme and privilege checks in `thr_create_from_user_ctx` 0x80640db0. Park A: `start_func = G_ret`, child stack holds `[G_poprsp][B+0x3FF0]`, a 2-instruction loop that cannot fault or exit. Threads must stay alive until the GPU read; exiting threads re-cache or free the kstack.
- Cache gate: global LIFO `qword_837C9DC8`, not per-CPU. The first K spawns (K = cache occupancy, cap at `off_81D11D30` unknown) pop cached kstacks; later spawns import fresh pages. A batch of N = 128-384 live threads covers the freed victim window.
- Scan of each reclaimed 0x4000 page: `.text` qwords in `0xFFFFFFFF80200000 ≤ w < 0xFFFFFFFF81F00000` (saved return addresses, slide = w − unslid VA, top bound unconfirmed; 14.00 kernel `.text` extends to about 0x8f running-slid, not 0x81f00000); heap qwords `≥ 0xFFFFFFFF82000000` (possible `td_ucred`); pcb self-pointers into the same page.
- Open on-console items: stable Park-A `.text` offset, cache cap K, Park B nanosleep number (only if Park A fails).
- Other pools (static): PV-chunk pages (`pmap_pc_list_alloc_page` 0x80af3620) are pool 0 NOOBJ, ranked below kstacks; NOOBJ scan reclaim unproven, gives `pc_pmap` heap pointer. UMA/kmem objects come from `kmem_malloc_arena_back` 0x8070ce20 (pool 2, or pool 1 with flag 0x400); on console they failed (0/6). Ruled out as reclaimers: SysV/POSIX shm, tmpfs, mqueue (user data only), gc/gbase blockpool (dmem-backed), aio queue (pool 1/2, dmem).
- SYSTEM drain ranking (`finding-SYSTEM-consumer-ranking.md`, 2026-12-17):
  - #1 `blockpool_new` (syscall 653): `malloc(0x410B0)` at 0x80bb75ed; 17 pages per syscall; cap via `cnt[idx]` / `lim[idx]`; cap value unknown statically; on console `653 -> ret=8` observed.
  - #2 IPv6 `IPV6_RTHDR` hold-spray: `malloc(~2040, M_IP6OPT, M_NOWAIT)`, 0.125 pages per item; NOWAIT fails at floor.
  - #3 kqueue knlist grow: 0.125 pages at fd <= 100.
  - Ruled out: pipe BIG_PIPE (NORMAL/pageable; prior "pipe = SYSTEM 4 pages" wrong); SysV/POSIX shm; anon mmap; SysV msg; POSIX mq; extattr (stubbed to zero).
  - Recommended starve: mlock to `v_free_reserved`, blockpool bulk, then NOWAIT spray. 2048-zone fire trigger: `setsockopt(IP_ADD_MEMBERSHIP)` -> `imo_grow` realloc #2 double-free. Static plan; K_max and reserve values are on-console checks.

### gc submit and queue (static, with noted console parts)

- Submit path: `0xc0108102` -> `gc_submit_ring_work_count` (gate gen <= 3) -> `gc_insert_indirect_buffer` -> `gc_ring_commit_wptr` (doorbell). Console-confirmed on 14.00 loader lane.
- Do not send `0xc0048125` or `0xc0108139`: suspend and staged-mode commands that can hang the console. `0xc0048125` is a blocking wait.
- Mode: `gc_open` Game branch sets ring+0xc0 = 0 (direct mode). Only `gc_ring_bind_buffer` (0x805b32e0) sets staged mode. `0x80888123` is init/debug info copy (`gc_set_ddid_enable` 0x809285a0), not a submit.
- Alt submit `0xc020810c` (`gc_submit_cmd_buffer` 0x80928d80) gate M<=1 (static). Live game-ctx result 0x4004813e EPERM, consistent with M in {2,3}. WebProcess M is set by `dword_83BC1CAC` at open time (static `[INFERENCE]`).
- Recipe B (user compute HQD): `0xc0408121` -> `gc_init_queue_context` (gen >= 4 or sys-authid -> EPERM; 64-byte arg; VQID -> CP_HQD_VMID; unprivileged queue since PQ_CONTROL priv bits set only when VMID == 0), then `0xc010811c` -> `gc_query_queue_slot` (doorbell write), then `0xc00c810e` release. Possible HQD takeover via `nvme_queue_hw_configure` is `[needs live check]`.
- Gate G5 (`gfx_own_ring`) may sleep about 10 s; its effect on WebProcess when the game owns gfx is an open question (see Open questions).

### writeregress (harness bug)

- `DMA_WRITE_MISS` root cause: `iocw` runs on literal fd 0 in `galberik-userland/document/en/ps5/src/poc/dce_cap62.js`. The `fwd` ternary (lines 414 to 417) swallows the WRITEPATH forward. Proposed fix: check WRITEPATH first. Not applied or verified.
- FloodWrite PCBWRITE branch literal fd 0: lines 612 to 617 (`finding-floodwrite-implplan.md` step 1). Not applied.

## Dead ends

- **`ctx+0x36c` "GPU submitting mode" wall** (`finding-gpu-uaf-r2-gpu-submit.md`): misdiagnosis. `ctx+0x36c` is the GPU generation, set once in `d_open` from `dword_83BC1CAC`. Only `gbase_mode_switch` writes the global, gated by cap-62; an unprivileged process cannot change it. Real submit is `0xc0108102`. `0x80888123` is debug/CWSR setup.
  - Gen values (static, `gc-exec-queue-init.md`): 0/1 = PS4-compat, 2 = PS5 native, 3 = native on SoC 5082/5084. The Lua loader runs in PS4 title CUSA27389 and reuses that game's ctx, so it is gen 0/1. A WebProcess opening `/dev/gc` with no PS4 title foreground gets gen 2 `[INFERENCE: not observed live]`. Gen-0/1 gate `0xc020810c` is satisfiable only from the loader.
  - Alternative user compute-HQD route (static, unverified): `0xc0408121` (`gc_init_queue_context`, gate gen < 4 and not sys-authid), then ring PM4 in own ring, then doorbell via `0xc010811c` (not sys-authid; slot must exist in ctx). One-process HQD takeover possible: `nvme_queue_hw_configure` reprograms an active HQD `[needs live check]`.
- **Buddy-direct reclaim of freed sub-2 MB shm pages** (`finding-gpu-uaf-r4-reclaim.md`): missed `vm_reserv_page_free_check`. On console, kmem/UMA objects reclaim 0 of 6. Superseded.
- **Socket-buffer stuffing** (`finding-SYSTEM-consumer-ranking.md`): RLIMIT_SBSIZE clamps sb below 1 MB, non-block not honoured, blocking write > 64 KiB hangs. Supersedes the earlier socket-stuffing recommendation.
- **Pipe as SYSTEM 4-page drain**: pipe BIG_PIPE is NORMAL/pageable. Wrong.
- **Reserve-forge via `vm_dom[]` counters** (`finding-reserveforge-GPU-write-verdict.md`): counters are boot-resident `.bss`, unreachable by the stale-PTE primitive.
- **DMA-to-HV** (`finding-gpudma-hv-reach-VERDICT.md`): revival needs a gvmsw bug accepting attacker SPA, a raw-phys GPU map op (none exists), or an IOMMU bug.
- **Dual-map GPU_W escape** (`finding-gpuw-taint-mechanism.md`): fails. Temporal escape works instead.
- **H1 dangling hypothesis for crashing REJOINEX body** (`finding-dangling-resource.md`): refuted. **H2** refuted as cause. Static resume path: `sleepq_catch_signals` 0x80e47180 epilogue (`0x80e473bd`) restores callee-saved regs from pristine `[S+0x50..0x78]` and discards locals `[S+0x38..0x48]`; `seltdwait` 0x80e47100 resumes at 0x80e4710c, `thread_unlock` 0x806d03f0, ret to `kern_select` `done:` 0x8094c6a2 (static, no console test of the path).
- **Route A for read** (`finding-read-unlock-path.md`): dominated (needs unlanded F7 RTHDR reclaim, contention wall, WebProcess OOM).
- **Peer 14.00 aio / sysctl kwrite** (`collab-notes-14.00.md`): corrected 2026-12-11. No working 14.00 Relapse R/W reproducible on bench. `aio_multi_wait(663)` needs count == 1 on 14.00.
- **kstack / file / kqueue as kernel-object targets** (`reclaim-objects.md` rejects `struct file` and `kqueue`); socket claim is static only.
- **`0xc0048125` / `0xc0108139`** as probes: may hang console.
- **`mlock` from WebProcess on 14.00**: `mlock() = 0` measured (external note), so R1 is closed for that path unless privileges differ on the game lane.

## Open questions

1. Is the GPU PTE still targeting the original frame after COW? (Decisive. Static recipe depends on it. On-console test not run.)
2. Does `wire_count` reach 0 without a wired-free panic in the recipe? (Not run.)
3. Is the object exactly one 2 MB reservation, and does popcnt drain to 0? (Not run.)
4. Trigger timing for stale-PTE H3 and Fix A (`munmap(P)` after fire): untested.
5. Exact `_sleep` frame arithmetic for the write-park variant (`sub rsp,0x38` vs 0x28): unpinned.
6. Kstack Park A qword offset, `.text` top bound, cache cap at `off_81D11D30`, Park B nanosleep number: on-console unknowns.
7. Cap value and reserve values for `blockpool_new`, K_max for SYSTEM drain: on-console checks.
8. Kernel-object reclaim: static socket/kstack claims vs on-console matrix (kmem 0/6). Unresolved.
9. `TD+0x140` and `TD+0x8` for FloodWrite ucred path: one-shot on-console confirm.
10. Route C read test (`stage_view` repoint, `m_vector` / `m_length` layout): not run.
11. HQD takeover via `nvme_queue_hw_configure`: `[needs live check]`.
12. G5 (`gfx_own_ring` sleep) risk for WebProcess when game owns gfx: unknown.
13. `gbase_gvmsw_open` app-category gate and R2 session for WebProcess: unknown.
14. Whether game credential is jailed for mlock (R1): unknown.

### Unresolved conflicts

- **(b) Pipe-zone entries per slab**: about 25 (`finding-objwrite-pipe-reclaim.md`) vs about 28 at struct size 0x238 (`finding-floodwrite-primitive.md`). Unresolved.
- **(c) Static 14.22 primary mechanism vs on-console 14.00 container-0 results**: both recorded; not reconciled.
- **(d) Write-park `_sleep` frame offset**: `sub rsp,0x38` vs 0x28. Unresolved; the 0x36a8 read-park value is separate and not in dispute.
- **(e) Kernel-object reclaim**: static kstack and socket claims (`reclaim-objects.md`, `finding-swap-pool-kernel-objects.md`) vs on-console matrix (kmem 0/6, `MAP_SHARED` 100%). Unresolved.
- **(m) Swap-to-buddy bridge** (`finding-swap-to-buddy-flush.md`, follow-up): conditional recipe vs item 9 "NO for the current probe". Not on console; decisive check is (a) gvmsw re-point after COW. Unresolved.
- **(f) R4 buddy-direct claim** (`finding-gpu-uaf-r4-reclaim.md`) vs on-console matrix. Unresolved; both recorded.
- **(h) POSTUNLOCK `[S+0xa8]` clobber** (static) vs the probe spec. Part 3 FATAL; never observed on console.
- **(i) Dangling-resource H3**: static only; Fix A untested.
- **(j) Peer collab-notes ucred patch on 14.00 console** vs `finding-read-unlock-path.md` route B: values agree; mechanism not confirmed on console.
- **(k) RELIABILITY `.text` framing** vs HANDOFF `.data`/offset drift: unresolved; offsets differ; recorded as-is.
- **(l) `investigate-unbounded-write` cache-vs-deref question**: unresolved; Route C gated on an on-console read test not yet run.

### Critical notes

- Secret/credential/PII: no values from sources copied into this document. Any such material met while reading was not recorded here; per instruction, no scan was run.
- No console or network access was used. No repo files other than this output were written.

## Sources

All sources are in git history at `d2b502e`. Original path form: `git show d2b502e:<path>`. Paths below are the original tree paths.

- `HANDOFF.md` (repo root): current status 2026-12-20; firstDup 14 vs 17 facts; `.text`/`.data` drift note. Original: `git show d2b502e:HANDOFF.md`.
- `14.22/finding-gpu-stale-pte.md`: primary stale-PTE mechanism, trigger recipe, entry flags, R1 to R3 gates.
- `git show d2b502e:14.22/finding-gpu-exec-CONFIRMED.md`: on-console GPU submit `0xc0108102`; container-0 lane confirmations.
- `git show d2b502e:14.22/finding-gpu-uaf-r2-gpu-submit.md`: superseded `ctx+0x36c` submitting-mode wall; generation facts.
- `git show d2b502e:14.22/finding-gpu-uaf-r4-reclaim.md`: container roles; `proc+0x5C0`; superseded buddy-direct claim.
- `git show d2b502e:14.22/finding-gpudma-hv-reach-VERDICT.md`: DMA-to-HV dead angle; HV region; `gbase_gvmsw_map`.
- `git show d2b502e:14.22/finding-kaslr-slide.md`: KASLR anchors and slide S on 14.00; byte-match drift.
- `14.22/finding-floodwrite-primitive.md`: FloodWrite target, kstack, cpu_switch layout, write-landing on console.
- `14.22/finding-floodwrite-implplan.md`: FloodWrite implementation steps; ROOT via ucred; literal fd 0 fix.
- `14.22/finding-floodread-milestone.md`: FloodRead minimal read proof; buffer constants.
- `14.22/finding-objwrite-pipe-reclaim.md`: ObjWrite via pipe buffer; pipe-zone slab count (conflict b).
- `14.22/finding-pipe-arb-primitive.md`: `struct pipe` layout; arb read/write.
- `14.22/finding-pipe-wake-isolation.md`: pipeclose, wakeup, mutex mismatch hazard.
- `14.22/finding-postunlock-validate.md`: POSTUNLOCK hijack; Part 3 fatal `[S+0xa8]` clobber.
- `14.22/finding-rbxchain.md`: rbx chain controlling cell (superseded offset values).
- `14.22/finding-rbxchain-exact.md`: exact target frame offset 0x36a8; locators A and B.
- `14.22/finding-read-unlock-path.md`: Route B verdict; ucred keystone; write-park rule.
- `14.22/finding-swap-pool-kernel-objects.md`: kstack reclaim, Park A/B, gates, cache.
- `14.22/finding-swap-to-buddy-flush.md`: munmap wiring nuance; reservation wall; proposed recipe conditions.
- `14.22/finding-SYSTEM-consumer-ranking.md`: container-0 drain ranking; blockpool_new; socket stuffing dead.
- `14.22/finding-reserveforge-GPU-write-verdict.md`: reserve-forge infeasible (vm_dom counters).
- `14.22/finding-gpuw-reclaim-conflict.md`: GPU_W reclaim matrix; temporal escape validated config.
- `14.22/finding-gpuw-taint-mechanism.md`: GPU prot wiring taint; WOFF 0x4b8; KASLR slide value (conflict a).
- `14.22/finding-writeregress.md`: DMA_WRITE_MISS harness bug in `dce_cap62.js`.
- `14.22/finding-dangling-resource.md`: dangling-resource H1/H2/H3; Fix A/B/C; kill sink.
- `14.22/reclaim-objects.md`: socket via soalloc; rejects file and kqueue (static).
- `14.22/gc-exec-ioctl-map.md`: gc ioctl map and submit gates; dangerous commands.
- `14.22/gc-exec-queue-init.md`: gc queue init (recipe B); HQD and VMID facts.
- `14.22/investigate-unbounded-write-2026-12-17.md`: stage_view write64 feasibility; Route B/C.
- `14.22/RELIABILITY-nonracy-kernel-rw.md`: non-racy kernel R/W via ip6_pktopts pair; offsets; address appendix.
- `14.22/collab-notes-14.00.md`: peer 14.00 notes; ucred gate values; corrected aio/sysctl claim.
