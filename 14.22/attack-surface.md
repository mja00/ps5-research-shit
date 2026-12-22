# PS5 14.22 attack surface: consolidated findings

This document merges 23 research notes on the PS5 14.22 kernel and userland attack surface: syscalls, devices, network stack, IPC, WebKit-reachable paths, and the webview container. Most findings are static analysis against the 14.22 kernel image. The on-console evidence is from 14.00 (2026-12-04 and 2026-12-05). The 13.60 material is a cross-check and proxy only. No finding yet gives kernel read/write from the sandbox. The current verdict is that the reachable surface has several denial-of-service bugs and two real lead chains (P2P syncache UAF and the N1 LLE leak), but the bridge from the swap pool to kernel memory is still missing. Container 0 is not the blocker; the webview lives in container 0, and the kernel-reach premise holds.

## Status

| Finding or approach | Status | Reason |
|---|---|---|
| NI1 `frag6_input` read-before-pullup | confirmed on console (14.00), DoS only | Panicked the kernel in three configs at `L1=40`. The double free is windowless (both frees in one synchronous netisr pass), so no R/W from the sandbox. |
| P2P-S1 syncache listener inpcb UAF | confirmed on console (14.00), kernel R/W open | On-console `recv2=26` after listener free. Reflection confirmed; no R/W yet. |
| N3 `PRIV_NETINET_RAW` granted to un-jailed creds | confirmed on console (14.00) | Raw sockets open from the sandbox. |
| N1 `inm_merge` rollback from uninitialised `r12` | static only | Deterministic #GP at ENOSPC, DoS. Trigger `inm_nsrc == 512`. |
| N2 `imo_grow` / `im6o_grow` dangling | static only, latent, low | Partial-realloc dangling pointer. |
| N4 raw-Ethernet type 9 send, no `m_len >= 14` check | static only | Code-only. |
| N5 Sony socket-option allowlist bypass (bit `0x00800000`) | static only | Code-only. |
| N6 `netcontrol` unprivileged overwrite | static only | Code path, not run. |
| N7 minor leaks | static only, low | `inp_setmoptions` failed join leaks an `in_msource` (`0x80b1e4a8`); `TCP_FUNCTION_BLK` same-stack path leaks one refcount per call (`0x80aea8ed`). |
| P2P-S2 ABBA bucket mutex vs inp | static only | DoS, timing-dependent. |
| P2P-S3 association purge read-after-free | static only, practically benign | Should be `LIST_FOREACH_SAFE`. |
| P2P-S4 udp6 `sa_len` leak (2 bytes) | static only | Requires cap 62. |
| P2P-S5 per-process entry used after mutex drop | static only, low | Code-only. |
| NI2 ND6 RA/NA/NS latent | static only, latent | Reject `M_FRAGMENTED`. |
| NI3 `igmp_input` stale `ip` after second pullup | static only | Upstream bug, 4-byte read in `igmp_input_v3_query` (`0x80b706a0`). |
| NI4 `ni6_input` NodeInfo discloses local addresses | static only | Policy-level disclosure. |
| N1 LLE leak (`in6_llentry+0x38` overwrite) | static only, 13.60 cross-check | Network readback, KASLR leak via `.text` pointer at `+0x50`. |
| ND source-LL-address leak | dead | Mechanism refuted. |
| mdbg cmd 0x21 as kernel read | dead (corrected) | Resolves only user-address-space paths. |
| mdbg cmd 0xA `v313` overflow | dead (falsified) | Length capped at `0x10000`. |
| mdbg cmd 0xA cap-62 gate | bypassable, static | Cmd 8 sets `td+0x528 |= 0x100`. |
| mdbg S1 `notify_app_event` 714 | DoS only | Not the same as P2P S1. |
| mdbg write surface (syscall 601) | static only, closed | `proc+0x560`, cmd 0x07 safe, cmd 0x08 flag, cmd 0x09 DoS. |
| `/dev/gc` d_mmap ungated | static only, identity unresolved | 16 KiB window; decisive step is reading `*(gcdev+0x41148)` on console. |
| `/dev/dmem1` map-time bypass | confirmed on console | Physical R/W of GPU DMEM carve (<0x5000000000), not kernel RAM. |
| gc/dce comm-area DMAP alias ioctl `0xC008811B` | static only, latent | Blocked by D1 munmap panic. |
| D1 munmap comm area panic | static only, console-untested | DoS (`vm_map_delete` unwire timeout). |
| L2 HID raw reads ioctl `0x80204829` | static only | Ungated. Console check: `/dev/hid` ioctl `0xc0484851` sub-op 5, slots 0..15. |
| L3 hmd_dist `d_mmap` ignores offset/prot | static only | Mapping control. |
| L5 `luke_mmap` read-only camera mapping | static only | Read-only. |
| V1 `/dev/dmem` ReleaseDirectMemory index unbounded | static only | Deterministic panic, DoS. |
| L1 `/dev/dmem` `0x80188008` GPU PRT aperture reprogram | static only, gate unresolved | Gate `*(u64*)0x83dea670 == 1`; 13.60 value `0x20`. |
| Syscall corruption hunt | dead | No deterministic primitive; `inm_merge` DoS only. |
| `ip6_setpktopt` (`0x808419e0`) | static only, clean | No bug found. |
| aio (683) | dead, gated | Gated. |
| SCTP / IPsec / gif / PIM | dead | Not compiled or unreachable. |
| Large-kmem sub-64 KiB reclaim (dce-152) | dead | 0/68 landings, Secure UMA randomised. |
| Large-kmem >64 KiB kqueue knlist grow | static only, reclaim lever | No reachable UAF paired with it. |
| Blockpool 653/657 | dead | Monolithic, refcount-balanced. |
| Filecaps two-phase alias | static only, open | Free path unfinished. |
| `sc601 mdbg_service` buffers | gated | Not reachable. |
| bt knlist UAF (`/dev/bt`) | on console (14.00), dangle blocked | `knote_fdclose` detaches before dtor. Pivot to F7 in WebKit via dce. |
| Dev ioctl hunt (147 cdevsw) | static only | No new clean kernel-RAM ioctl bug. |
| Container 0 is per-WebProcess | dead | Container 0 is one of 11 boot-fixed partitions. |
| Container gap formula (`page_count/768 + 24`) | static only | Decided by GPU-DMA read of `v_free_reserved`. Unverified. |
| Webview container 0 | static DB plus 14.00 runtime | Premise holds. Blocker is the swap-pool to kernel bridge. |
| WebProcess 1.15 GB mlock fires `vm_lowmem_handler` | on console (14.00) | Container-0 pageout domain; caveat if User's Guide is the single foreground bigapp. |
| Socket weaponise (`so_pcb` overwrite) | static only, unverified | Needs GPU overwrite of socket+0x18. |
| IPC `ipmimgr_call` (622) cmd 0x201/0x202/0x400 | static only | Privileged 625/882/1139 gated. |
| IPC `SceShellCore` `0xd829f0` cases 0x4d/0x4e | static only, conflict | See Open questions. |
| Mistral `SceShellCoreUtil` sync dispatch `0x8e4810` | static only | Connect callback no auth check; top-target conflict. |
| Opus kernel data (14.00 dump) | static only | Relocation map, no `.text`. |
| 14.00 RVA by interpolation | dead | 60/64 gadgets relocated, not constant. |
| Mistral web surface new R/W primitive | dead | None found. |
| Forging `so_proto` / `pr_usrreqs` | dead | CFI-rejected. |
| `dest6_input`, `ip6_input`, HBH/jumbo, `route6_input`, `icmp6_error`, `ip_input`, `ip_dooptions` | cleared, static | No bug. |
| IPv4/IPv6 multicast join/leave, source filters | cleared, static | No bug. |
| `soclose`, `sofree`, `sys_netabort`, `sys_netgetsockinfo` | cleared, static | No bug. |
| UDP P2P header parse, decrypt/verify, AES-CBC | cleared, static | No bug. |
| Sony SOL_SOCKET options, IPv6 option getters, `ip6_setpktopts` cmsg | cleared, static | No bug. |
| udpp2p link UAF | dead | Lock-correct. |
| dce F7 per-PID singleton | dead in game process | Not reachable. |
| `mmap_dmem` (628) from WebProcess | dead | WebCore-denied. |
| `/dev/bt` knlist dangle | open | Blocked by `knote_fdclose`. |
| `sce_web_core_shm` range-lock race | open, lead only | Not tested. |
| `a53io` registration mode | open | Not decompiled. |
| Dynlib selector-8 OOB | dead | Falsified (sentinel `0x160`, module objects `0x1b8` bytes). |
| mbuf double-free duplicate check | open, unverified | `0x80644f20`, `0x80645cb0`. |
| `lo0` IPv6 enabled (`ND6_IFF_IFDISABLED`) | open | Unknown. |

## Confirmed facts

Firmware labels: **14.00 on-console** (runtime observed on a PS5), **14.22 static** (decompiled image, not run), **13.60 proxy** (cross-check only). Values are copied from the sources.

### Kernel layout

| Item | Value | Firmware |
|---|---|---|
| Text base | `0xffffffff80210000` | 14.22 static |
| Data base | `0xffffffff80ef0000` | 14.22 static |
| RW PT_LOAD VA | `0xffffffff81c95000` | 14.22 static |
| 14.00 unslid coverage | `0xffffffff80ef0000` to `0xffffffff840f0000` | 14.00 dump |
| 14.00 RW PT_LOAD memsz | `0x23dd040` | 14.00 dump |
| 14.00 KASLR slide | `0x5f5d0000` | 14.00 on-console |
| 13.60 KASLR slide | `0x1e1e0000` | 13.60 proxy |
| Offset translation (14.00 dump) | `off = 8 + (VA - 0xffffffff80ef0000)` | 14.00 dump |
| `.rela.dyn` entries | 70 052 RELATIVE | 14.00 dump |
| `sysent` | `0x810aa830` | 14.00 dump |

### Syscall table (14.22 static)

| Syscall | Number | Handler |
|---|---|---|
| `kqueue` | 362 | `0x1d2d0` |
| `kevent` | 363 | `0x1b4b0` |
| `sendfile` | 393 | `0x1da50` |
| `thr_new` | 455 | `0x1d470` |
| `mmap` | 477 | `0x1d450` |
| `_umtx_op` | 454 | `0x1b0a0`, `0x1d740` |

### Socket structures (14.22 static, `sock-layout.md`)

- Zone `"socket"`: size `0x568` (1384), flags `0x420`, align 7.
- Functions: `soalloc` `0xffffffff80710480`; `sofree` `0xffffffff807105f0`; `sonewconn` `0xffffffff80710770`; `soclose` `0xffffffff80711290`.

| Field | Offset |
|---|---|
| `so_count` | +0x00 |
| `so_type` | +0x04 |
| `so_options` | +0x08 |
| `so_osd` | +0x348 |
| `so_state` | +0x10 |
| `so_pcb` | +0x18 |
| `so_proto` | +0x28 |
| `so_head` | +0x30 |
| `so_comp` | +0x58 |
| knlist (rcv) | +0x98 |
| `so_rcv.sb_mtx` | +0xF0 |
| knlist (snd) | +0x1e0 |
| `so_snd.sb_mtx` | +0x238 |
| `so_cred` | +0x318 |
| `so_gencnt` | +0x330 |
| `so_label` | +0x340 |
| `sb_hiwat` rcv | +0x154 |
| `sb_hiwat` snd | +0x29c |

### Network sweep (14.22 static, `finding-sweep-net.md`)

| Item | Value |
|---|---|
| `inm_merge` | `0xffffffff80b1cc20` (trigger `inm_nsrc == 512`) |
| `in6m_merge` | `0xffffffff80b0ec10` |
| `imo_grow` / `im6o_grow` | `0xffffffff80b1fb30` / `0xffffffff80b10f80` |
| `priv_check_cred` | `0xffffffff80d07800` (PRIV_NETINET_RAW = 497) |
| `rip_attach` | `0x80653e60` |
| `rip6_attach` | `0x80d6ca70` |
| raw type 7 | `0x805f6de0` |
| raw type 9 | `0x80ee53c0` |
| raw type 12 | `0x8096b6a0` |
| `rip_ctloutput` | `0x80653950` (priv-gated) |
| Sony optname allowlist | `0x80e63790`, bypass bit `0x00800000` |

### Sony P2P net sweep (14.22 static, `finding-sweep-sony-net.md`)

| Item | Value |
|---|---|
| `syncache_add` | `0x8054a720` |
| `syncache_respond` | `0x8054b310` |
| `syncache_timer` | `0x8054b9a0` |
| Repeat-SYN trigger | `0x80c43e40` |
| Association purge | `0x80c42e40`, `0x80ced030` |
| `tcp_inpcb` zone | size `0x1d8`, flags 0 (no UMA_ZONE_NOFREE) |
| Listener inpcb in syncache | `sc+0x98` (no reference) |
| P2P port | `0x4A0E` (3658) |
| Reachability | `socket(AF_INET,10,0)`, `bind`/`listen` port 3658, SYN via UDP header `\xFF\x87` to `127.0.0.1:3658` |
| Per-process entry | 0x80 bytes (pid +0x10, UDP port +0x14 default `0x4a0e`, key +0x18, flag +0x28) |
| Association | 0x48 bytes |
| comid | 0x28 bytes |
| udpp2pcb | 32 bytes |
| inetsw type 6/0 | `udp_input` `0x80ca55f0` |
| inetsw type 9/0 | raw Ethernet netisr 14 |
| inetsw type 10/6 | `tcp_input` `0x809e7b10`, `tcp_usrreqs` `0x8278ddf0` |
| On-console evidence | 14.00, `recv2=26` after listener free |
| L1 ioctl `0x800264cf` | Retargets the P2P port. Static only. |
| L2 vport demux fallback | Key confusion between per-process entries. Static only, lead. |
| L3 `tcp_usr_bind` | Returns EINVAL on the checked path. Static only. |
| L4 crypto | AES-CBC IV reuse and 32-bit MAC on the P2P path. Static only. |
| Lead, S1 cross-cache | Feasibility of reclaiming the freed inpcb from the `tcp_inpcb` zone (cap 8, watermark 6). Not validated. |
| Lead, bnetether receive | Stack leak at `0x80ee56a0`. Static only. |
| Cleared (static) | Syncache SYN path, association purge sizes, and udp P2P header parse. No bug found beyond S2-S5. |

### Net input sweep (14.22 static, `finding-sweep-net-input.md`)

| Item | Value |
|---|---|
| `frag6_input` | `0xffffffff80659ef0` (reads `ip6` before `m_pullup`) |
| `ip6_input` | `0xffffffff80ad95a0` |
| `m_pullup` | `0xffffffff80c2bec0` |
| `nd6_ra_input` | `0x8059a9b0` |
| `nd6_na_input` | `0x80c97a10` |
| `nd6_ns_input` | `0x80c96730` |
| `igmp_input` | `0x80b70010` (second pullup at `len == 136`) |
| `ni6_input` | `0x80a62f60` |
| Redirect | `0x80a63710` (unreachable: needs non-local source) |
| RS stub | `0x8059a9a0` |

### N1 LLE leak (14.22 static, 13.60 cross-check, `finding-n1-lle-leak-RE.md`)

| Item | Value |
|---|---|
| Overwrite target | `in6_llentry+0x38` (`r_hdrlen`, normally 0x0e) |
| `ether_output` | `FUN_ffffffff806f8490` (`ro_lle` fast path copies `lle[0x38]` bytes from `lle+0x20`) |
| `memcpy` | `FUN_ffffffff80460ce0` |
| lltable alloc thunk | `FUN_ffffffff8090fbd0` |
| Leaked payload | `lle+0x20..0xe0` (192 bytes), `.text` pointer at `+0x50`. The `+0x40` lle_tbl heap pointer, `+0x58` la_hold, and `+0xb8` callout are reachable within the same read (static). |
| Caveat | Fast-path validity flags must stay intact (exploit side): `lle+0x70 & 8`, `lle+0x3e != 0`, `lle+0x3c & 1`. These sit within 0x04 of `+0x38`. |
| Slow path (`nd6_resolve` `FUN_ffffffff80b6acf0`, `nd6_output` `FUN_ffffffff80b6afa0`) | `bcopy(lle+0x20, stack_dst, lle[0x38])` into a 14-byte stack buffer, then a hardcoded `0xe` wire copy. `lle[0x38] > 14` overruns into the stack canary, so `__stack_chk_fail` (`FUN_ffffffff80909b60`) panics with no leak (static). The exploit must use the `ro_lle` fast path. |
| `la_hold` (`lle+0x58`) route | Infeasible with this primitive (static). Needs a valid kernel pointer at `+0x58` plus a fully formed fake mbuf, and the real held mbuf is in the mbuf zone, not the 512 zone. |
| ND SLLA option route | Dead (refuted, static). Source is `ifp+0x9d` / interface MAC. |
| Write fit | Fixed overflow bytes already give usable lengths: `0xc0` at `+0x38` leaks 192 bytes, `0x23` leaks 35 bytes (static). |
| `lla_rt_output` (14.22 `FUN_ffffffff80910690`) | Writes `lle+0x20` (memcpy), `lle+0x38` (len), `lle+0xa0`, and `lle+0x3c |= 1`. 13.60 `FUN_ffffffff809141f0` is identical (static cross-check). |

13.60 function VAs (static cross-check): `ether_output` `FUN_ffffffff806ff460`, `lla_rt_output` `FUN_ffffffff809141f0`. The fast path and the `0xe` slow path are line-for-line identical on both firmwares (static). The offsets are firmware-stable, but 14.00 function VAs must be re-derived on target. No 14.00 dump exists.

### Dev ioctl hunt (14.22 static, `finding-dev-ioctl-hunt-2026-12-17.md`)

- Static verdict: no new clean kernel-RAM corruption ioctl on the reachable surface. Every ungated, reachable copy path is length-bounded. gbase, scanin, idata, dce flip, sdma, sbl_srv and gvmlog are cap62-, sandbox- or debug-gated. Matches prior corpus.
- System authid test `proc_is_kind_… @0x80811e10` (`ucred+0x58 ∈ {0x4800000000000009, 0x480100000000002c}`). WebProcess is non-system. Final devfs visibility per node is profile-driven and needs an on-console `open()` probe.
- `/dev/gc` d_mmap `0xffffffff80930150` (not an ioctl; d_open ungated). Non-system only: if `offset <= 0x3FFF`, `paddr = *(*(softc+0xA8)+0x41148) + offset + 0x4000`, `memattr = 0` (uncached). `prot` is never read. Global window shared by all non-system processes. The `0x41148` displacement has one code site (this d_mmap read). Layout fits the GPU doorbell aperture (MMIO), not kernel RAM. Open: read `*(gcdev+0x41148)` on console to classify the range.
- `/dev/dmem1`: physical R/W in the DMEM carve, hard-bounded to `< 0x5000000000` with overflow-safe subtraction. Cannot address kernel RAM. GPU-memory pivot only.
- gc/dce comm-area DMAP alias (`0xC008811B`, dce pool `0x80e1c170`): stale alias with no wiring ref. Latent UAF only if pages are freed by a non-panicking path; `munmap` of the comm area panics first (D1). Hand-off item.
- Cleared: camera `luke` `0xC0468E02` (memcpy len guarded `< 0xF`); `/dev/s3da` `0x8018A601` (pipe `≤1`, len `≤0xA000`); `hmd_3da` `0x8010A03C` (bounded).
- Mistral device-string inventory (static, `dump-hunt-mistral-web-surface.md`): the device strings `/dev/icc_*`, `/dev/mp1`, `/dev/srtc`, `/dev/sbi`, `/dev/a53mm`, `/dev/dipsw`, `/dev/evlg0/1` are referenced from the Mistral library set (`libkernel_web`, `libkernel`, `libkernel_sys`). Per-library ownership of `/dev/icc_*` is not confirmed in this pass. Examples: `libkernel_sys` `/dev/srtc` functions at `0x293c0`..`0x29960`; `/dev/sbi` at `0x29e60` (`sceKernelGetCpuTemperature`), `0x29ec0`; `/dev/mp1` at `0x212b0` (`sceKernelGetCpuFrequency`), `0x218f0` (`sceKernelGetMemoryPstate`); `libSceVideoOut` `/dev/dipsw` at `0x1e540`, `0x1e620`, `0x1e700`; `libSceVideoOut` `/dev/dce` at `0x2cd0`; `libSceNet` `/dev/bpf0` at `0x8f20`; `libSceGnmDriver` `/dev/gc` at `0x4ee0`, `0x5750`, `0x5930`. Static only.
- Target cdevsw, 14.00 live (`dump-hunt-mistral-web-surface.md` section H; unslid values from `kernel_14.00.bin`): `srtc` cdevsw `0xffffffff81d0e080`, live ioctl `0xffffffff80473e38`; `sbi` cdevsw `0xffffffff82e42320`, live ioctl `0xffffffff80474248`; `icc_indicator` cdevsw `0xffffffff81d023d8`, live ioctl `0xffffffff80473de0`; `a53mm` cdevsw `0xffffffff82780ca0`, live ioctl `0xffffffff80474028`; `dipsw_dev` cdevsw `0xffffffff82b0c0d8`, live ioctl `0xffffffff804741a8`. Default generic open `0xffffffff80474e30` applies to `eventlog`, `notification` and `sbi` open. Default generic ioctl `0xffffffff80473f78` applies to `eventlog` and `notification` only; `sbi` has its own ioctl handler.

### Device and VM sweep (14.22 static, `finding-sweep-devices.md`, `finding-sweep-vm-dmem.md`)

| Item | Value |
|---|---|
| D1 munmap comm area | `0xc80000000..0xc80048000` (`vm_map_delete` panic, 5 x hz unwire timeout) |
| L2 HID raw read ioctl | `0x80204829` |
| L5 `luke_mmap` | `0x80cd9210` |
| V1 ReleaseDirectMemory | `0x80108002`, `0x80108015` (index 0..11 into 5-element array) |
| L1 PRT reprogram ioctl | `0x80188008`; base validated in `[0x1000000000, 0xFC00000000)`; idx < 3 |
| L1 gate | `*(u64*)0x83dea670 == 1` (13.60 value `0x20`; 14.22 runtime unknown) |
| V1 container select | `0x805db0c3` (13.60 `0x805e2213`) cmov derives container from address band `[0x2500000000, 0x2558000000]`, no bound to 4. `0x805cdd10` (13.60 `0x805d4e40`) indexes `containers[k]` (`0x83710e60`, 5 x 0x138 B) with no range check. `0x805cc520` locks `desc+0x18`. k=5 lock word `lo_witness` at `0x83711490` panics; k=8/11 hang; no k yields unowned value 4. Static. |
| V1 benign pre-check | `0x80108015` on `/dev/dmem0`, `addr=0x2500000000`. Avoid k=4 via dmem0. Trigger sketch (`addr=0x2528000000`, `len=0x4000`, `0x80108002`) is destructive; not run. |
| L1 detail | Ungated `0x805dba30` reaches `gbase_set_prt_aperture 0x80bf6490`, runs only when gate is 1. No cap or authid check. `gbase_unmap_one_2_2m64k 0x80c023e0`. GPU page-table UAF not found. Lead, not validated. |
| V2 physhm grow race | `0x80b2bbb0` drops object lock on `vm_page_alloc` failure. Lead. |
| V3 physhm truncate wrap | `0x80b2d514` wraps for lengths `[0x7FFFFFFFFFFFC001, 0x7FFFFFFFFFFFFFFF]`. Unreachable from WebKit. |
| V4 physhm named-open leak | `0x80b2be60` / `0x80b2c7c0`. Lead. |
| V5 DMEM quota starvation | dmem2 quota. Unvalidated lead. |
| V6 `batch_map` op 4 | `sys_batch_map 0x80ce3940` op 4 zone items. Lead. |
| V7 `/dev/dmem1` assert | `0x805db6e0` assert with `dword_0x83710e58 == -1`. Lead. |
| Cleared VM/DMEM | `mmap_dmem 0x80ce5020` (WebCore EPERM); `/dev/dmem_cnt` open `0x805d9eb0` (EPERM); `reserve_2mb_page 0x804db8f0` no-op on retail; `mincore 0x80ce09f0`; `mname 0x80ce40d0`; `mmap`/`mmap2` `0x80cdff60`/`0x80ce1a40`; physhm `0x80b2be60`, `0x80b2c900`, `0x80b2d6d0`, `0x80b2d650`, `0x80b2d5c0`; `mtypeprotect 0x80ce3860`; `batch_map` ops 0/1/3; DMEM release lifetime; `dmem_set_pid_and_prot`; `madvise`/`minherit`. |

### mdbg (`finding-mdbg-debug-rwmem.md`, `finding-mdbg-write-surface.md`, `finding-sweep-sony-syscalls.md`)

- Syscall 601 not sandbox-blocked on 14.00 (pid 81, on-console 2026-12-05); `sc601_cmd0_ret=0x0`. Cmd 0 copyout gave `*(proc+0x560)=0x100` (a flags field, not a pointer). Cmd 0x21 on-console: zero buffer → handler result 0; `{0xCD,0x41}` → -1/errno 35; unmapped → -1/errno 14.
- `proc+0x560` mdbg flags; `proc+0x36C` stop reason.
- Cmd 0x07 ring `0x809bfcc0` (safe). Cmd 0x08 sets `td+0x528 |= 0x100`. Cmd 0x09 DoS (self-livelock).
- Cmd 0x1C SIGSTOP read only.
- Ungated writes (cmd 1, 8, 9, 0xD, 0x10, 0x1D, 0x1E) set fixed fields in the proc's own debug/coredump context (e.g. `*(proc+0x560)|=0x10000000`, "coredump mode upgrade"). Cmds 1/8/9 allocate a debug session (`malloc(216)` → `*(dbgctx+240)`). No ungated command is a direct arbitrary kernel write (static).
- Cap-62 gated: cmd 0xA, cmd 0x18, syscall 573. No ungated `debug_rwmem` WRITE caller exists; cmd 0x21 is the only ungated caller and is read-only with a fixed uio (static).
- Cmd 0x21 (corrected): magic_ret = -1 / errno 35, bad_ret = -1 / errno 14. Resolver `0x80cdce90` (user-space if `uio_offset>>40 ∈ [8,14]`); otherwise `0x80c49fa0` with `vm_map_lookup`. Sub-handlers `sys_freebsd_sys_kern_o_18` `0xffffffff80ecb910`, `internal_workbench` `0xffffffff809b95d0` (fixed 8-byte transfers).
- Cmd 0xA: length capped at `0x10000` (`0x80ecfbab`, `ja → 63`). Cap-62 gate bypassable by cmd 8.
- Cmd 0x18 and syscall 573 `sys_internal_workbench`: cap-62 gated.
- `opmc_set_hw` 625 / `opmc_get_hw` 626: PMC MSRs `0xC0010230+2*i`, i ≤ 5.
- `set_chicken_switches` 643: sets `proc+0xA34 |= user`.
- `trace_ctrl` 734 (lead): sysent[734] jumps ungated to `0x8030edd0`, inside the int3 filler `0x80210090`-`0x80450d7b`. Either a panic from any process or an artefact of our ELF; not run.
- `notify_app_event` 714 (`app_post_suspend` `0x80c0d830`): DoS only.
- mdbg open (on-console): whether cmd 1 → cmd 0x21 resolves a kernel address; whether the `proc+0x560` bit `0x10000000` change reaches a check that ungates cmd 0xA/0x18 or a `debug_rwmem` write (readers of `proc+0x560` not traced); per-command effect of ungated 3, 4, 7, 0xB–0x27. Earlier "first kernel-memory primitive" wording is superseded: cmd 0x21 reads only the caller's own user address space.

### Container and webview (14.22 static, `finding-container-size-and-sockbuf-clamp.md`, `finding-webview-container.md`)

| Item | Value |
|---|---|
| `vm_dom[]` | `0xffffffff83775EA0`, stride 0x88 |
| `v_page_count` | `0xffffffff83775F10` |
| `v_free_reserved` | `0xffffffff83775F14` |
| `v_interrupt_free_min` | `0xffffffff83775F3C` (= 2) |
| `v_page_count` | runtime-only; static value `0xFFFFFFFF` (static) |
| Container index | backing VM object's domain byte at `obj+336` (static) |
| `sb_max` (14.22) | `0x555555` (5.33 MiB). Gate 1 in `soreserve` `0xffffffff80b2f140`: a request above it returns ENOBUFS (static) |
| `p_vm_container` | proc+0x5C0, set in `app_load_and_exec_validate_and_start` `0x80c124f0` (write `0x80c126d2`, value 1..3 only); also zeroed in `proc_ctor` `0x80744934`, inherited on fork `0x80edf270` (static) |
| WebProcess (`SceWebCore`) container | 0 (static: non-zero only for the single mounted bigapp, `gc_fgc_launch_bigapp` `0x80c0a5f0`, or priv-685 `set_vm_container`); on-console 14.00: ~1.15 GB WebProcess mlock fired `vm_lowmem` → `uma_reclaim_all_zones` → `keg_drain`, which runs only for the container-0 domain |
| `vm_lowmem_handler` | `0x8089faa0` (14.00 on-console) |

Gap table (static): 256 MB gives 0.70 MB; 1 GB gives 1.7 MB; 8 GB gives 11.0 MB. Formula (`vm_pageout_compute_thresholds` `0xffffffff8089ee10`): `v_free_reserved = page_count/768 + 26`, `v_interrupt_free_min = 2`, gap = `page_count/768 + 24` pages. Runtime cross-check: dword at `0xffffffff83775F14` (plus slide) is `v_free_reserved`. Sockets suffice only if partition 0 is at most about 512 MB. Default container 0 (`vm_dom[0]`) is one of 11 boot-fixed physical partitions, not a WebProcess sub-container (static).

- SO_SNDBUF/RCVBUF gate 2 is `chgsbsize` `0xffffffff806ab850`, a per-UID cumulative clamp on `ui_sbsize` (uidinfo+56) bounded by `lim_cur(RLIMIT_SBSIZE)`. Spreading across fds does not raise the total; the cap is about 1 MB total per UID (static plus on-console observation).
- `setrlimit(RLIMIT_SBSIZE)` is neutralised by the Sony budget-override hook in `lim_cur` `0xffffffff806ab330`: it rewrites the rlimit pair via proc+0xA08 `+144` on each call. Unprivileged `rlim_max` cannot be raised either (static).
- Only rlimit-free large wired-SYSTEM path found: TCP receive autotuning (`sbreserve` with cred=0, from `sub_FFFFFFFF809ec810`), capped at about 5 MiB per connection by `sb_max`, `sb_mbmax` (6 MiB), and `tcp_autorcvbuf_max`. Fragile, on-console test needed (static).
- Pipes: about 64 KiB per pipe, bounded by pipe KVA accounting, not RLIMIT_SBSIZE (static). Combined with sockets about 3–4 MB under the ~100-fd ceiling.
- gvmsw does not imply a bigapp container: `gbase_gvmsw_open` `0x80bfaea0` opens a session for a proc with no app struct and for app category 0 (static). `/SceWebCore/` shm prefix checked in `sce_web_core_shm_open_handler` `0x80a1ce60`; string "nonsecure WebCore process can't map DMEM" at `0x815add29` (static).

### Socket weaponise (14.22 static, unverified, `sock-weaponize.md`)

- Input: one reclaimed page whose kernel VA is known, GPU-readable and writable, and holding a live `struct socket` with our fd.
- Offsets (static): `so_pcb` +0x18, `so_proto` +0x28, `so_cred` +0x318 (= our `p_ucred`, `crhold` at socreate), `so_gencnt` +0x330.
- Keep the real inet6 protosw in `so_proto`. The `so_proto_ctloutput_dispatch` CFI check then resolves to the real `ip6_ctloutput`. Forging `so_proto` or any `pr_usrreqs` slot is rejected: every socket dispatch is CFI-checked.
- Fake inpcb in-page: `so_pcb` = page+0x400. `in6p_outputopts` (inpcb+0x120) = page+0x600. Zero inpcb+0x180 (rwlock). Fake pktopts is 0xD0 bytes; `ip6po_pktinfo` at +0x10 is the re-aim pointer.
- Read: `getsockopt(IPPROTO_IPV6, IPV6_PKTINFO)` copies 20 bytes from `*(pktopts+0x10)`.
- Write: `setsockopt(IPPROTO_IPV6, IPV6_2292PKTINFO, src20, 20)` writes 20 bytes to `*(pktopts+0x10)`. Constraints: `src[0] != 0xFF`; `src[16..20]` (ifindex) must be 0, so the last 4 bytes of the target are forced zero.
- Cap-62 recipe: GPU-read `so_cred` to get `U`; read `U+0x60..+0x74` through the read path; write `[caps|1<<62 || orig U+0x68 || 0]` to `U+0x60` through the write path. The forced-zero tail at `U+0x70` must already be zero, else shift the window. Static only.
- Rejected: `so_proto`/`pr_ctloutput` hijack (CFI-blocked). `so_cred` → fake god-ucred (helps socket ops only, not `p_ucred`). `recv()` with a fake mbuf (read-only fallback).

### IPC (static, `dump-hunt-ipc-surface.md`, `dump-hunt-mistral-ipc.md`)

| Item | Value |
|---|---|
| `ipmimgr_call` | syscall 622; cmd 0x201 receive, 0x202 send, 0x400 connect |
| Privileged calls | 625, 882, 1139; gated to authid `0x4800000000000007`, proc types `0x22/0x2e/0x101f`, or `0x4800000000000010` |
| Packet header | qword0 out-base offset; +0x0c MethodID; +0x10 numIn; +0x14 numOut |
| Framework caps | numIn/numOut ≤ 10 (fatal `0xa002031e`); arg size ≤ 0x10000 |
| `SceLibNpRifMgrIpc` ShellCore dispatch | `0xd829f0`; case 0x4d at `0xd82a2e` (stride 0x3c); case 0x4e at `0xd82aa5` (stride 0x74) |
| Wrappers | `0xd59e40`, `0xd5a690` |
| SysCore dispatch | `0xe160`; method IDs `0xaa110000..0xaa110024` |
| Mistral sync dispatch | `SceShellCoreUtil` `0x8e4810` (131 methods) |
| Mistral connect callback | `0x8e4850` (no auth check) |
| Mistral cap-62 predicate | `0x15bb680` (53 handlers); `0x15bd770` (14 handlers) |
| Mistral method `0x14` | Copies with `strlcpy` (not `memcpy`) bounded by stored string length, not output capacity; no cap-62 check (static, D for 14.00) |
| `libSceIpmi` high-bit types | `0x8041`/`0x8051` skip output buffer selection, remaining-size checks, and `bzero` for non-privileged clients (static, 14.00 RVA `0x2330`/`0x2b40`) |
| Mistral `strlen` on packet pointers | Methods `0x02`-`0x05`, `0x13`, `0x14` call `strlen` without NUL proof (static; DoS, info leak depends on handler) |
| SysCore ungated wrapper | `0xaa110004` at `0xaf30` (`appSetControllerFocusPermissionToSubProcess`); no memory-safety primitive found (static) |
| SysCore fixed-size out writes | `0xac90` writes 0x98, `0xb250` writes 0x400, `0xb1b0` writes 0x4810 bytes regardless of declared out size (IPC Candidate #2, static; weaker than #1) |
| SysCore `0xacd0` (case `-0x55eefffd`) | Copies fixed 0x400 from `inArg[1].ptr` into stack struct without checking declared in-arg size; OOB stack read if near 64 KB top (static, D) |
| ShellCore case `0x57` (`0xd810f0`) | Writes 0xa8 bytes to `outArg[0].ptr` unconditionally; reachability from NKWeb client table not checked (static) |
| Connect handlers (authz) | ShellCore `0xd83820` and SysCore `0xd5a0` allocate session from client config only; no pid/authid check visible in them (static; absence elsewhere in libSceIpmi/kernel connect path D) |
| ShellCore unaudited methods | `0x1d/0x1e/0x1f`, `0x24`, `0x53`, `0x58` not checked for client-controlled counts (static, open) |

Cases 0x4d/0x4e (IPC Candidate #1, static): wrapper `0xd59e40` (0x4d, stride 0x3c) and `0xd5a690` (0x4e, stride 0x74) run memset of `count` x stride into the out buffer with no check against declared out size or the 64 KB receive buffer (`0xd83400` frame `sub rsp,0x10008`, buf `rbp-0x10018`, size 0x10000). Record loop copies attacker bytes from `inArg[1] + i*0x30`. Overflow past the buffer top and return-address overwrite: D, not validated.
Static boundaries (`dump-hunt-mistral-ipc.md`): ordinary `libSceIpmi` output paths check remaining size and hard limits (`0x251b`, `0x2ce2`, `0x84000`/`0x10000`); AppMessaging copy `0x312a00` checks `< 0x2001` with no bug; `SceNetCtlIpcInt` (`0x655df0`) is not proven to host the client's `SceNetCtl`. `libSceNKWeb` NekoIPC decoder (`0x1d260`, `0x1d620`) continues after length errors, but `NKWebProcess.self` and the WebKit libraries have no `DT_NEEDED` on it, so it is outside the WebProcess closure.

### Opus kernel data (14.00 dump, `dump-hunt-opus-kernel-data.md`)

- `uma_zone_t` globals valid on 14.00.
- No 14.00 `.text` in the dump: thunk targets unknown.

### Large kmem (>64 KiB) allocations (14.22 static, `finding-kmem-large-alloc-forward.md`, `finding-large-kmem-exploit-hunt.md`)

- `malloc` = `sub_FFFFFFFF80E34BD0`. Size above 0x10000 goes to `uma_large_malloc` `sub_FFFFFFFF80646ED0` (vmem backing), not the randomized secure-UMA cache. Single caller is `malloc`.
- Static census: 1862 malloc xrefs; 1214 immediate-size (all fixed); 618 dynamic; 119 scaled. 23 retained large or dynamic allocations reachable from syscall handlers (BFS under-approximates ioctl reach; indirect fptr edges not followed).
- Best reclaim lever (static): kqueue `kqueue_expand` `sub_FFFFFFFF8051FDF0` (caller `kqueue_register` `sub_FFFFFFFF8051AC90`). Allocates `8*roundup(ident+1,256)`, which is above 0x10000 when ident is at least 8192. Only cap is `ident > 0x7FFFFFFF` (EBADF) and `maxfiles`. Static lifetime check finds the list head re-derived under KQ_LOCK: no UAF found. Usable as a deterministic groom or victim, not a confirmed bug.
- Other candidates, all unconfirmed: Capsicum `filecaps_copy` `sub_FFFFFFFF809395D0` (shallow `fc_ioctls` alias on unlocked path; alias path has no callers per later hunt, so refuted); `audit_text` `sub_FFFFFFFF8064DA60` (user-sized, gated); `iov` `sub_FFFFFFFF80991B50` (capped at 16 KiB); `sc701` `sub_8084D9E0`, `sc704` `sub_8084EFD0` (copyin plus dynamic malloc, no bug isolated); `sub_809B3860` (malloc up to about 4 GiB, reachability and lifetime not checked).
- Syscall and device reach (on-console 2026-12-10, ROP seq path): `blockpool_new` (653) returns a real fd and `blockpool_ctl` (657) returns 0 from WebProcess. Static lifetime shows no free-while-referenced window. Blockpool object is 260 KiB with vtable `off_827A0638`. `/dev/gc` is openable but allocates no on-demand heap. Syscalls 573 and 622 are auth-gated (ENOSYS). `lvd`, `ctrlp`, `pfsctldev`, `dmem`, `sdma` cannot be opened from the sandbox.
- Status: no fully proven large-object UAF or double-free. Reachability and deterministic reclaim are static leads only. Conflict: the hunt's "S1 pivot" (WebProcess 1.15 GB and ungated `mlock`) is from another on-console note, not re-verified here; left unresolved.

### bt knlist UAF (14.22 static; 14.00 reachability on-console 2026-12-04, `finding-15-bt-knlist-uaf.md`)

- Static (14.22): cdevsw `0xffffffff82783310`; d_open `0xffffffff80a5fc70` (gate `sub_808119C0(ucred)` must not be 1; the game passes it); softc = `malloc(416)` in the 512 zone; `knlist_init(softc+0x20)`; cdevpriv dtor `sub_80a60580`; d_kqfilter `0xffffffff80a60500` attaches the knote to `softc+0x20` with f_isfd=1; f_detach `sub_80a60f80`.
- Static (14.22): the dtor calls `sub_8051CAB0(softc+0x20)`, which zeroes the knlist fields but does not walk the SLIST. A knote still attached after the free would dangle as `kn_knlist → freed softc+0x20`.
- Target: `ucred+0x60 |= 1<<62` (cap-62 master gate, `sub_80811680`).
- On-console (14.00, game pid 114): `/dev/bt` opens (fd 92), `kqueue` ok, `EV_ADD(EVFILT_READ)` returns 0, `EV_DELETE` returns 0. The bug class is reachable from the game process. The `err=9` is stale errno; return values are authoritative.
- Fire (static): `knlist_remove` (`sub_8051c7b0`) calls `kl_lock` with no NULL check and is CFI-checked, so a CFI-valid 14.00 function pointer is required. The F7 write gadget `sub_806377a0` is not byte-present in 13.60 and is unverified on 14.00.
- Dangle blocker (static, unresolved): bt's only free is `close(bt_fd)`, and `knote_fdclose` detaches the knote before the dtor frees softc. Winning a free-without-detach or double-detach race would be needed. A double-detach fire path also runs the SLIST unlink and would panic after the write.
- 14.00 RVAs unresolved. The 2026-12-11 correction below supersedes the earlier "solved" claim.
- Correction (2026-12-11): the earlier near-zero-shift claim that solved 14.00 RVAs is wrong. Its anchor `0x80d08650` is a mid-prologue `lea`, not a return site, and the WebKit-lane anchor disagrees by `0x2a0000`. The "191 CD41 anchors AGREE" run is void (cmd 0x21 cannot read kernel VAs).

## Dead ends

- **mdbg cmd 0x21 as kernel read.** Corrected 2026-12-05: resolves only user-space paths. Earlier text claiming arbitrary kernel VA reads is wrong.
- **Kernel-range probing via mdbg.** Same root cause.
- **Cmd 0xA `v313` overflow.** Falsified: length capped at `0x10000`.
- **mdbg hardware breakpoints (cmds 0x0E, 0x0F, 0x24-0x26).** Gated on `return_zero_stub_first` `0x80d2f940` (console type 3 or 4); the image value is 1, so they return EPERM or 0 bytes. Static.
- **dce F7 per-PID singleton.** Dead in the game process.
- **mmap_dmem (628) from WebProcess.** WebCore-denied.
- **udpp2p link UAF.** Lock-correct. The cross-context output path copies the link into a stack snapshot under the table lock (static). Minor 8-byte over-read (copy 0x50 from a 0x48 object), internal only.
- **Syscall corruption hunt (2026-12-17).** Refcounts balanced; `inm_merge` DoS only (static). Also clean (static): `ip6_setpktopt` (`0x808419e0`, `M_NOWAIT` fail leaves NULL, no dangle), `umtx_pi_release`, `cpuset_rel` (`0x80a4b5c0`), POSIX/`sce_web_core` shm (two refs, two drops). SCTP not compiled (no inetsw entries).
- **Mistral web surface.** No new R/W primitive.
- **Forging `so_proto` / `pr_usrreqs`.** CFI-rejected.
- **14.00 RVA by interpolation.** 60 of 64 gadgets relocated; not a constant offset.
- **SCTP, IPsec, gif, PIM.** Not compiled or unreachable.
- **aio (683).** Gated.
- **NI1 windowless double free.** Not weaponisable from the sandbox.
- **HW-breakpoint lead.** Not present on this image.
- **Blockpool 653/657.** Monolithic, refcount-balanced.
- **`/dev/gc` on-demand heap.** Allocates none.
- **Capsicum `filecaps` alias double-free.** Alias path has zero callers; both real callers fresh-copy with single-owner free (static). Cross-process caller is priv-gated.
- **GNM debug `sub_80ECDBF0` (sc601).** Right shape (512 KiB copyin, escape to `[r15+0x58]`), but devkit-gated; unreachable on retail (static plus on-console reach).
- **Syscalls 573 and 622.** Auth-gated (`sub_80811680` / `sub_80811E10`, cred at `proc+320`); ENOSYS from WebProcess.
- **`lvd` `sub_804F4E00`.** Unbounded `malloc(6352*v16)` (up to about 52 MB), balanced teardown; privileged device, not WebProcess-reachable.
- **ND source-LL-address leak.** Mechanism refuted.
- **Large-kmem sub-64 KiB reclaim (dce-152).** 0 of 68 landings; Secure UMA randomised.
- **Redirect `0x80a63710`.** Needs a spoofed non-local source.
- **RS `0x8059a9a0`.** Stub.
- **PPPoE and `ether_input`.** Not loopable (AF_UNSPEC).
- **Container 0 as per-WebProcess.** One of 11 fixed partitions.
- **Dynlib selector-8 OOB.** Falsified (sentinel `0x160`; module objects `0x1b8` bytes).
- **Cleared static (no bug):** `ip6_input`, HBH/jumbo, `dest6_input`, `route6_input`, `icmp6_error`, `ip_input`, `ip_dooptions`, IPv4/IPv6 multicast join/leave and source filters, kqueue socket filters, `soclose`/`sofree`, `sys_netabort`, `sys_netgetsockinfo`, UDP P2P header parse, decrypt/verify, AES-CBC primitives, Sony SOL_SOCKET options, IPv6 option getters, `ip6_setpktopts` cmsg loop.
- **Cleared on device sweep:** physhm, mtypeprotect, jitshm.
- **Cleared on dev ioctl hunt:** camera `luke`, `/dev/s3da`, `hmd_3da`; gbase/scanin/idata cap-62 gated; sdma sandbox-gated; gvmlog gated.

## Open questions

- **IPC top target (conflict, unresolved).** `SceShellCore` `0xd829f0` cases 0x4d/0x4e (ipc-surface pass, static) versus ShellCoreUtil `0x14` (Mistral pass, static). Both static; not run.
- **L1 PRT gate value on 14.22.** `*(u64*)0x83dea670`: 13.60 value `0x20`; 14.22 runtime value unknown.
- **`*(gcdev+0x41148)` on `/dev/gc`.** Decisive console step to resolve the identity of the window.
- **`/dev/bt` knlist dangle.** Blocked by `knote_fdclose`; 14.00 RVAs unresolved.
- **`sce_web_core_shm` range-lock race.** Lead only. The shm object is 192 B in the 256 bucket (WebProcess-reachable, in-zone reclaimable). Range lock at obj+0xB0 not traced for a lifetime slip. Needs concurrent userland threads.
- **Async malloc-bucket free-while-referenced (static, open).** Target class: a 128/256/512-bucket `malloc` object freed by a kernel-async path while still referenced. Next candidates: P2P comid entries (`0x28`, 32 bucket) and udp6_p2p route-cache nodes. Needs a lifetime pass, not more refcount reading.
- **`a53io` registration mode.** Not decompiled.
- **Filecaps alias free path.** Unfinished.
- **Kqueue knlist growth past 64 KiB** under PS5 `maxfiles`: unconfirmed.
- **mbuf double-free duplicate check** (`0x80644f20`, `0x80645cb0`): unverified.
- **`lo0` IPv6 enabled** (`ND6_IFF_IFDISABLED`): unknown.
- **P2P-S1 to kernel R/W.** Reflection confirmed on console; the path to R/W is not.
- **Container gap on console.** Partition-0 size and `v_free_reserved` need a GPU-DMA read.
- **Webview caveat.** The 1.15 GB mlock result flips if the User's Guide UI process is the single foreground bigapp.
- **`im6o_grow` pktopts chain (static hypothesis, `dump-hunt-opus-kernel-data.md`).** A partial `im6o_grow` failure (`0x80b10f80`) leaves a dangling 256-zone chunk; reclaim it as a pktopts, free it again, then own it through RTHDR to set `ip6po_pktinfo`. Would replace the fd-table and GPU-PTE steps. Still needs the memory-starvation trigger; the landings are deduced, not tested.

## Sources

Originals are in git history: `git show d2b502e:<original path>`.

| Source file | Detail it holds |
|---|---|
| `dump-hunt-ipc-surface.md` | `ipmimgr_call` 622 cmds, packet header, framework caps, ShellCore cases 0x4d/0x4e (Candidate #1 stack path), SysCore fixed writes, connect-handler authz gap, 0x57, unaudited method list (all static) |
| `dump-hunt-mistral-ipc.md` | Mistral IPC pass, ShellCoreUtil dispatch 0x8e4810, connect callback, cap-62 predicate |
| `dump-hunt-mistral-web-surface.md` | Mistral WebKit-reachable surface; no new R/W primitive |
| `dump-hunt-opus-kernel-data.md` | 14.00 dump relocation map, sysent, uma_zone_t globals, offset formula |
| `dump-hunt-web-syscall-surface.md` | Web-reachable syscall surface; `libkernel_web` = 331 wrappers (subset of `libkernel`, 8 apr/iostore dropped); GPU shadow helpers `0x80bf*` latent (signed `cmp r14,0x20000`); `/dev/gc` 0xc104810f unimplemented on 14.22; `libSceNet` ioctl inventory with owner of `0x802450c9` unresolved; length conflict (672 vs 726) |
| `finding-15-bt-knlist-uaf.md` | `/dev/bt` knlist UAF on 14.00 console; knote_fdclose blocks dangle |
| `finding-container-size-and-sockbuf-clamp.md` | Container partitions, gap formula, vm_dom addresses, sb_max, sockbuf clamp, TCP autotuning path |
| `finding-dev-ioctl-hunt-2026-12-17.md` | 147 cdevsw entries, `/dev/gc` d_mmap, dmem1 map bypass, cleared devices |
| `finding-kmem-large-alloc-forward.md` | 1862 malloc xrefs, 23 reachable large allocations, filecaps alias |
| `finding-large-kmem-exploit-hunt.md` | Secure UMA, kqueue knlist grow, blockpool refutation, pivot to S1 |
| `finding-mdbg-debug-rwmem.md` | mdbg cmd 0x21 correction, resolver addresses, cmd 0xA cap |
| `finding-mdbg-write-surface.md` | syscall 601 write surface closed, proc and td flags |
| `finding-n1-lle-leak-RE.md` | LLE leak chain, `in6_llentry+0x38`, `ether_output` fast path |
| `finding-sweep-devices.md` | D1 munmap panic, L2 HID ioctl, L3 hmd_dist, L5 luke_mmap |
| `finding-sweep-net-input.md` | NI1 frag6 read-before-pullup (on console), NI2 to NI4 |
| `finding-sweep-net.md` | N1 to N7 net sweep, raw socket function addresses |
| `finding-sweep-sony-net.md` | P2P S1 syncache UAF (on console recv2=26), S2 to S5, structs, protosw |
| `finding-sweep-sony-syscalls.md` | mdbg and Sony syscall sweep, S1 to S5 on 14.00 |
| `finding-sweep-vm-dmem.md` | V1 ReleaseDirectMemory index, L1 PRT reprogram, cleared devices |
| `finding-syscall-corruption-hunt-2026-12-17.md` | No clean primitive; ip6_setpktopt clean; aio gated; range-lock lead |
| `finding-webview-container.md` | Webview in container 0: static `p_vm_container` writer scan, gvmsw, `/SceWebCore/` shm; on-console 14.00 `vm_lowmem` runtime; flips only if WebProcess is the mounted bigapp (fully read) |
| `sock-layout.md` | Socket zone size, flags, functions, field offsets |
| `sock-weaponize.md` | so_pcb overwrite chain, IPV6_PKTINFO read and write, ucred target |
