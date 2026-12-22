# Findings 7, F12 and S1: dce knote UAF, kernel-VA leak, syncache UAF

This document consolidates the notes on three PS5 14.00/14.22 kernel findings: Finding 7 (a use-after-free of a dce softc through a kqueue knote, giving a controlled write), F12 (an unprivileged route-socket over-read that leaks kernel VAs), and S1 (a syncache/udpp2p use-after-free aimed at the same cap-62 target). It also covers the shared UMA reclaim problem, the cred-zone angle, the native_call reopens, and the linchpin plan. Current verdict: the F12 leak is proven on the 14.00 console. Finding 7 fires and produces a clean EV_ADD/EV_DELETE path on console, but no controlled kernel write has been obtained (0 HITs). S1 reaches WebProcess-side memory pressure on console, but an exact-slot cross-cache landing has not been shown. Every absolute 14.22 and 13.60 address here is static, and the 14.00 mapping is unproven (see the correction below).

## Status

| Finding / approach | Status | Reason |
|---|---|---|
| F12 kernel-VA leak (unprivileged RTM_GET over-read) | confirmed on console (14.00) | Gives KASLR slide, canary, DMAP and KVA heap pointers. Per-boot values are not reusable across boots. |
| F12 leaks `so` (socket\*), not `td_ucred` | static only | Saved r13==r14 at `author+0x98/0xa0` is `struct socket *so`. The S1 shortcut `so2 = td_ucred-0x498` is void. |
| ucred recovery via `ucred = *(so+0x318)` | static only (2026-12-16 pass) | One deref, zero fires. Supersedes the older 2-fire bridge. |
| F7 dce knote UAF "structurally dead" (2026-12-09) | superseded | Overturned 2026-12-10: the real fire is a re-EV_ADD through the `kqueue_register` modify path. |
| F7 re-EV_ADD fire path | partly confirmed on console | The re-EV_ADD version panicked (`cfi_check_fail`) with a foreign-reclaimed O. This is a panic, not a controlled write. |
| F7 EV_ADD / EV_DELETE probe (game process, 2026-12-08) | confirmed on console (14.00) | EV_ADD_ok 24/24, EV_DELETE_ok 24/24, T+0x10=0. No controlled kernel write. |
| F7 write gadget `0x806377a0` | static only | Disassembly verified byte-exact against the 14.22 image. Not run on console. |
| F7 cap-62 arming by JS-side RMW | static only | The gadget has no OR. The arming plan is a design, not a run. |
| F7 controlled kernel write | open | 0 HITs in all console runs (ioctl burst, armed grooms, plant-race stages). |
| F7 dce softc reclaim by ioctl burst | dead on console for now | Runs 1-3 (2026-12-11) and two armed grooms (2026-12-12) gave 0 HITs and 3 kernel panics. |
| F7 reclaim vehicle RTHDR (`finding7-gate1-reclaim.md`) | open, conflicting | Earlier source says RTHDR gave real HITs. Later static correction says the `ip6_pktopts_init_and_set` 0xD0 malloc is a self-competitor. Unresolved (see Open questions). |
| UMA randomized reclaim | static only | Secure UMA is on. Random draw makes the 152 B reclaim a lottery. The source reports 0/68 landings. |
| Namedobj / malloc-32/64 victim sweep | dead | No exploitable victim. |
| F-SIGIO (fsetown double registration) | dead in practice | Console 14.00: no same-session sibling can be made to exit on demand. |
| Cred-zone UAF angle (crfree audit) | dead / negative (static) | All unprivileged-reachable `crfree` callers balanced. One indirect route remains, see Dead ends. |
| S1 cap-62 attack via `so2 = td_ucred-0x498` | dead | Void: the F12 leak yields `so`, not `td_ucred`. |
| S1 fake-object template (472 B udpp2p slot) | static only | Layout derived from source. Not a console result. |
| S1 WebProcess memceiling / keg_drain firing | confirmed on console (14.00) | keg_drain fires in the WebProcess: NP=0 recv2 FIRED 6/9, NP=9 recv2 FIRED 1/6. `mlock_ok=9/9`. |
| S1 exact-slot regrab (udpp2p) | open | recv2 silence proves the slab drained, not that udpp2p regrabbed its exact slot. udpp2p (472 B) reclaim does regrab a drained page, but 2048/512-zone reclaim never does (0 grabs, ~14 attempts). Static: no custom allocf for udpp2p, so cross-cache is architecturally possible (H1, not H2). Both zones use the shared F8 vmem arena. Per-CPU quantum cache / async pagedaemon drain is the unresolved block. |
| S1 cross-cache from the game sandbox "infeasible" (`finding-s1-cap62-attack.md`) | superseded | Replaced by the memceiling keg_drain result above. |
| S1 cross-cache landings in leak-only runs | dead on console (14.00) | 0 landings; drain 100%, grab 0. NPRIME=60/100 gave LEAK=0. |
| Linchpin: controlled reclaim of freed dce softc (256 zone) | blocked on console (14.00) | Stages 4..9: about 40 crash-free runs, about 7 plant-race + fire wins, 0 controlled writes. |
| Cap-62 oracles (F12 read, sc587 get_authinfo, cap-gated syscall) | static proposal | Not run as a combined test. |
| Native_call reopens (F7 timing, ObjWrite, cross-syscall TOCTOU, S1 trigger) | static proposal | Untested on console. Randomized draw entropy is unchanged. |
| F7 escalation to privesc | open / no proof | DoS plus fixed-value write only. No proven privilege escalation. |
| Pinning (WebProcess allowed set `0x00ea`) | confirmed on console | Cores 9, 11, 13 work. Cores 4 and 5 return -1 because they are outside the set. |
| Finding 14 (hid ioctl `0xc0484851`, sub-op 2, unchecked index) | static only | Static hit at 14.22 `0x80cf0f30` and 13.60 `0x80cd91c0`. Console reachability unproven. |

## Confirmed facts

### Correction on firmware mapping (applies to all absolute addresses below)

The "CORRECTION (2026-12-11)" in `finding-ucred-va-leak.md` and `finding-f12-ucred-bridge.md` says the near-zero 14.00 shift is unproven. One ambiguous anchor exists. The WebKit-lane anchor disagrees by `0x2a0000`. The "191 CD41 AGREE" run was `0/63`. Treat every absolute RVA and VA below as a 14.22 static value until a same-boot oracle or kernel read confirms it on 14.00.

### Console-proven on 14.00

| Item | Value | Source |
|---|---|---|
| F12 KASLR slide (per boot) | `0x4f960000` (one boot); `0x41410000` (game-probe boot) | `session-2026-12-10-summary.md`, `linchpin-reclaim-plan.md`, game-probe notes |
| DMAP base (per boot) | `0xffffd89d00000000` | `session-2026-12-10-summary.md` |
| Pinning | R to core 9, main to core 11, pool to core 13 | `session-2026-12-10-summary.md` (correction) |
| WebProcess allowed cpuset | mask `0x00ea` (cores 9, 11, 13, 14, 15) | same |
| WebProcess memory ceiling | about 1.15 GB (9 x 128 MB; chunk 9 ENOMEM) | `finding-webkit-memceiling-reopens-s1.md` |
| `mlock` | ungated (`mlock_ok=9/9`) | same |
| keg_drain in WebProcess, NP=0 | recv2 FIRED 6/9 (about 67%) | same |
| keg_drain in WebProcess, NP=9 | recv2 FIRED 1/6 (about 17%, about 83% silent) | same |
| S1 listener keg identity | udpp2p_inpcb, not tcp_inpcb | `socket(AF_INET, 10, 0)` is P2P, so the listener is in the `udpp2p_inpcb` keg (472 B, `in_pcbinfo_init 0x80583260`). The older finding's `tcp_inpcb` label is wrong; the size is right. Silent recv2 under NP=9 is read as keg_drain reached (decisive test in source). |
| keg_drain rates, session summary (2026-12-10) | conflict, unresolved | Summary reports keg_drain FIRING at NP=0 recv2 about 67% and NP=9 recv2 about 83%, `mlock_ok=9/9`. The NP=9 figure contradicts the 1/6 row above. Recorded both. |
| F7 probe EV_ADD / EV_DELETE | 24/24 ok each, T+0x10=0 | `finding-f7-knote-fire-dead.md`, `finding7-primitive-analysis.md` (game probe, close_at=2 and 5) |
| Post-draw `getsockopt(IPV6_RTHDR)` oracle | live=48/48, forged=48/48 (no proof a chunk occupies the freed O) | game probe notes |

### F7 write gadget and dispatch (14.22 static, byte-exact disassembly)

| Item | Value (14.22) | Notes |
|---|---|---|
| Write gadget | `0x806377a0` (RVA `0x4277a0`) | `rcx=*(rdi+0x18); rax=*(rdi); rcx=*(rcx+0x88); *(rax+0x10)=rcx` |
| DEST | `*(rdi) + 0x10` | |
| VALUE | `*(*(rdi+0x18) + 0x88)` | |
| Gadget reached only via | CFI-valid slot `0x804699e0` (RVA `0x2599e0`, `e9 bbdd1c00` jmp) | Planting the gadget address directly panics (CFI range check at `0x8051b340`). |
| Benign teardown slot | `0x80469320` (RVA `0x259320`) → `0x8051c9b0` | Used as `O+0x40` so teardown is a no-op. |
| Arming self-verify | Before `EV_ADD`, read `*(O+0x38)`; if it is not `WRITE_SLOT+SLIDE`, do not fire | static proposal (`finding-f7-firewrite.md` §6). Not run on console. |
| 14.00 RVA check | Before firing, F12-read the slot, gadget, and benign bytes and assert them against the 14.22 RVAs above | static proposal, 14.00 mapping unproven. Not run on console. |
| Subtract gadget | `0x80d076d0` via slot `0x8046c870` | |
| Fire site | `kqueue_register` `0x8051b34a`, `call rbx` (RVA `0x30b34a`) | `rdi = *(O+0x58)`. |
| CFI class | `[0x80468c10 … 0x8046d260]`, base `0x8046d260` (RVA `0x25d260`), check `cmp …, 0x8ca` (2250) | `finding-f7-firewrite.md` says 2250 members; the source also gives 2251 slots at stride 8. Both are stated in the source. |
| Panic path | `0x80658740` | |
| Re-EV_ADD modify path | `kqueue_register` `0x8051ac90`: `r15=[kn+0x10]`, `rbx=[r15+8]`, CFI range check, `rdi=[r15+0x28]`, `call rbx` | |
| Teardown | `knlist_remove` `0x8051c860` calls `kl_unlock` via `O+0x40` | |
| Attach | `knlist_add` `0x8051c6d0`, called from dce attach `0x80e76370` at `O+0x30` | |

### Knlist layout (O-relative, dce softc)

| Offset | Field |
|---|---|
| `+0x30` | `kl_list` |
| `+0x38` | `kl_lock` (must hold `0x804699e0 + SLIDE` when fire occurs) |
| `+0x40` | `kl_unlock` (benign slot `0x80469320 + SLIDE`) |
| `+0x48` | `kl_assert_locked` |
| `+0x50` | `kl_assert_unlocked` |
| `+0x58` | `kl_lockarg` (`&B` forged buffer) |
| `+0x60` | autodestroy dword (must be 0) |
| `+0x70` | next softc (global list) |
| `+0x80` | pid |

Global dce softc list head: `0xffffffff83b44488` (plus SLIDE, 14.22 static). Slide anchor `GUARD_UNSLID = 0xffffffff83b5c310`.

### Dce softc and allocation (14.22 static)

| Item | Value |
|---|---|
| Softc size / allocation | malloc 152 B, class 4, `kz_size 0xfe`, 256 bucket |
| Dce lookup | `0x808a1400` (returns raw softc O, no refcount bump) |
| Dce close | `0x808a1ec0`; free at `0x808a200f` |
| Dce attach / detach | `0x80e76370` / `0x80e76450` (detach re-looks-up O) |
| Dce dtor | `0x80e755c0` → `kqflxwt2` `0x8051d120` (drops all knotes for the pid) |
| Dce filterops | `0x82e406c0` |
| knlist at O+0x30 | kl_list `O+0x30`; kl_lock `O+0x38`; kl_unlock `O+0x40`; kl_assert_locked `O+0x48`; kl_assert_unlocked `O+0x50`; kl_lockarg `O+0x58`; kl_autodestroy `O+0x60`. Init via `knlist_init_mtx` `0x8051c9d0`. (static, primitive-analysis) |
| Interior free | `knlist_remove` `0x8051c7b0` frees `O+0x30` via `0x80e34e80` when `*(O+0x60)` is set and the SLIST at `O+0x30` is empty. Second-order UAF on the 256 zone. (static) |
| Race windows | (a) lookup `0x808a1400` returns raw O after releasing global mutex `0x83b44428`, no refcount bump, no refcnt==0 skip (static REAL). (b) dtor drops knotes via `0x8051d120` before re-taking the lock to unlink. |
| CFI-failure panic | bad target → `0x80658740` → `0x80ec8050` → `ud2` (static) |
| kqueue_register fire-path malloc | one, from the 512 zone (`0x101`/`0x102` B). Nothing at or below 256 B. |
| Reopen hazard | Do not reopen `/dev/dce` before the trigger. Detach `0x80e76450` re-looks-up O by current pid and can act on a foreign O. (static) |

### Cap-62 arming (14.22 static, `finding-f7-firewrite.md`)

| Item | Value |
|---|---|
| Arm rule | `new = old | 0x4000000000000000`; `old` read via F12 from `ucred+0x60` |
| Forged buffer `B` | `B[0x00] = ucred+0x50`; `B[0x18] = &B`; `B[0x88] = new` |
| `O+0x38` | `0x804699e0 + SLIDE` |
| `O+0x40` | `0x80469320 + SLIDE` (benign no-op teardown) |
| `O+0x58` | `&B` |
| Per fire | one qword write |
| Constraint | forged buffer must keep `*(O+0x60)=0` and `*(O+0x30)=0`. Otherwise a free of O occurs after kl_unlock. |
| Authid written | `0x480100000000002c` (`finding-f7-firewrite.md` §3c, citing `finding-cap62-body-validate.md`, not in this set). ZZB uses `0x4800000000000010`. Unresolved (see Open questions). Plain qword overwrite, not RMW: `DEST=ucred+0x58`, `B[0]=ucred+0x48`, `B[0x88]=0x480100000000002c`. One extra fire, only if an authid-gated op is needed. Static proposal. |
| Root write (optional) | qword `0 → ucred+0x04` (`cr_uid=cr_ruid=0`): `DEST=ucred+0x04`, `B[0]=ucred-0x0c`, `B[0x88]=0`. Static proposal, not run on console. |
| Passing gates | authid gate `0x80811e10`; range check `0x808116e0` |
| Do not write | `cr_prison` (`ucred+0x30`) as a scalar |

### ucred and socket recovery (14.22 static)

| Item | Value |
|---|---|
| Leaked object | `so` (socket\*) at `author+0x98` (frame `rbp-0xb0`) |
| Canary | at `author+0x80`; `author+0xa8` = `&__stack_chk_guard` |
| Saved rbx at `author+0x88` | DMAP reply buffer, freed before return |
| `td_ucred` | `td+0x140`. Loaded only into caller-clobbered rdi in `route_output` `0x80d0a0b0`. Not leaked. |
| ucred from socket | `ucred = *(so + 0x318)` (`so_cred`) |
| `sonewconn` | `0x80710770`, does `crhold(parent->so_cred)` |
| `socreate` | `so_cred = crhold(td->td_ucred)` |
| Routing | `rt_msg2` `0x80d09dd0`; `route_output` `0x80d0a0b0` |
| Cred offsets | `+0x00` cr_ref, `+0x58` authid, `+0x60` caps |
| F7 gadget as read-to-caller (2026-12-06, static) | `0x806377a0` reused as a read: fire 1 with `kl_lockarg A1`, `A1[0]=udst-0x10`, `A1[0x18]=(so+0x318)-0x88` gives `rcx=so_cred` and `*udst=ucred VA`. Read `udst` back in userland. Fire 2 with `A2[0]=ucred+0x50`, `A2[0x18]=&v-0x88`, `*v=0x4000000000000000` writes `ucred+0x60` (cap-62). Verify with `get_authinfo` sc587. Source status: "RESOLVED, no new gadget"; not console-tested. |
| Fire count tension | static only | Row 11 (2026-12-16) says zero fires; the 2026-12-06 source needs fire 1 (gadget deref) to reach ucred. Both kept; unresolved. Each EV_ADD and EV_DELETE fires `kl_lock`/`kl_unlock` with the same `kl_lockarg`, so each fire needs its own dangle+reclaim cycle, or `kl_unlock` is set to a CFI-valid `ret` slot. |
| Cred functions | `crfree` `0x804b15c0` (74 xref sites), `crhold` `0x804b3300`, `crget` `0x804b1320`, `crcopy` `0x804b1370`, `sys_setuid` `0x804b1140`, `M_cred` `0x81cd3d50` |
| `get_authinfo` | `0x806eaab0` (sc587, unprivileged) |
| Cap-62 oracle (b) | `buf[1] = *(ucred+0x60) & 0x7000000000000000` |
| Cap-62 test in netsock | `netsock_account_tx_bytes` `0x809c7c90`, gate `ctx_flag_test_bit62` `0x80811680` |

### Socket / pktopts / ioctl (14.22 static)

| Item | Value |
|---|---|
| `struct socket` | 0x568 bytes |
| `inpcb` | 0x1d8 (472) bytes |
| `ip6_pktopts_init_and_set` | `0x80841110`, unconditional `malloc(0xD0, ip6opt, M_WAITOK)` in the 256 zone before the controlled 152 B buffer |
| RTHDR setter | `0x808419e0`; `ip6_ctloutput` `0x80840130` |
| `sys_ioctl` | `0x806f5f70`; `copyinuio` iov check `0x806f4fe0`; `kern_ioctl` `0x806f6170` |
| Malloc / free / copyin | `malloc` `0x80e34bd0`, free `0x80e34e80`, `copyin` `0x80460eb0` |
| Burst command | `IOCTL_CMD=0x8098FFFF` (`_IOW(0xFF,0xFF,152)`), one 256-zone malloc plus verbatim copyin, no 0xD0 companion |

### UMA / kmem (14.22 static, `finding-uma-randomized-reclaim.md`)

| Item | Value |
|---|---|
| Secure UMA flag | `dword 0x81D01E10 == 1` (on globally) |
| Per-CPU cache | `zone + 0x180 (+384) + curcpu * 0x40` |
| R bucket | `+0x00` (cnt `+0x02`, floor `+0x04`, items `+0x10`); random draw |
| L bucket | `+0x08` (cnt `+0x10`, items `+0x18`); LIFO, popped first |
| Frees | land in R; overflow bleeds to L, then the shared depot (foreign-core panic risk) |
| Randomized objects | size <= 0x10000 |
| Above 0x10000 | kmem (`0x80646ED0`), deterministic |
| Split cutoff | `0x82e3c8f0` (0x10000) |
| `uma_zalloc_arg` / `uma_zfree_arg` | `0x806446e0` / `0x80644f20` |
| `kmemsize` / `kmemzones` | `0x8400b460` / `0x82e3c390` |
| 256 bucket | `0xffffffff82e3c390`, stride 0x30 (13.60 at `0x82e0b8d0`, byte-identical per source) |
| cache_alloc order (static) | (A) pop L first. (B) else draw R at `rng % cnt` (uniform random slot), only if `R.cnt >= R.floor`. (C) else discard L to depot, import a fresh full L, retry. R is never refilled from depot. |
| cache_free destination (static) | Always R. If R is full, random victims bleed R to L. If both are full, push L to depot `zone+0x60` and install fresh buckets. |
| Secure path gate (static) | `dword 0x81D01E10 \| (zone+0x200 & 0x10000)` is always nonzero. Taint bit `0x10000000`; shadow/key array at bucket+8; validation callback at `zone+144` discards a failed item. |
| Per-CPU RNG (static) | `qword 0x8373A950` (61 B per CPU, CSPRNG); refilled by `0x80E0FC00`. |
| Same-core reclaim conditions (static, `[INFERENCE]`) | (1) drain L empty; (2) keep `R.cnt >= R.floor` after close; (3) spray R allocs, P(hit per cycle) about `(R.cnt-floor)/R.cnt`; (4) never overflow R. Simple same-core spray misses because L is served first. |
| Runtime introspection (not run) | `read_memory` on core 9 at `zone+384+9*64` gives R.entries/R.cnt/R.floor and L.cnt. Works in poc_main; native_syscall chains throw NATIVE_RETURN_ADDRESS. |
| Page alloc / free | `pmap_alloc_range_free_wrapper` `0x80646f60`; `pmap_map_range_release` `0x8070d060`; `vmem_free_fast`; `kmem_malloc_arena_back` (F8 arena `0x83907180`) |
| keg_drain | `0x80eb0310` / `0x80643770` |
| UMA slab | 0x4000; udpp2p_inpcb 472 B = 34 objects per slab |
| `mdbg_pevt_MTX` | 496 B, 512 bucket, allocator `0xffffffff80ec8600`, singleton at `proc+1384` (0x568), free in `process_exit` handler `0xffffffff80ed0a60` |

### S1 fake-object template (14.22 static, `finding-s1-fake-template-verified.md`)

| Offset | Value |
|---|---|
| udpp2p slot | 472 B |
| `+0x58` | `&fake_so` |
| `+0x180` | 1 (unlocked rwlock; ==1 leaks curthread) |
| `fake_so+0x18` | inp2 |
| `inp2+0x58` | so2 |
| `inp2+0x30` | corrected from +0x48 |
| `so2+0x4FE` | `uh_dport`, aligned with `ucred+0x66` |
| Cap-62 write | `netsock_account_tx_bytes` `0x809c7c90` |
| Entry gate | `sc+0xA1` bit 4 |
| `sc+0x10` bit 0 | 0 (IPv4 branch) |
| `sc+0xA0` bits 13, 14 | 0 (enc/mac off) |
| `sc+0x98` | `&fake` (UAF value) |
| `sc+0xA8` | becomes a3, the 16-bit `uh_dport` write; on-console confirm a3 == `*(sc+0xA8)` == bound UDP port 0x4000 |
| `fake+0x58` | userland `fake_so` (0 = benign bail) |
| `fake+0x180` | must be exactly 1 (guard G1, hardest) |
| `fake_so+0x18` / `+0x498` | `&inp2` / 0 (comid, no match) |
| `inp2+0x58` / `+0x6C` | so2 / 0 |
| `v13s+0x18` | 0 (a4=0, so `so2+0x502` write skipped) |
| Write cluster, gated by `byte[so2+0x4F0] & 1` | `+0x4F8 |= 1<<crc32(a2)` if a2; `+0x4FE = a3` (16-bit) if a3; `+0x502 = a4` (16-bit) if a4; `+0x530 += a5` (64-bit); collateral `+0x510` (16-byte clock) and `+0x504++` |
| Cap-62 target | `so2 = td_ucred - 0x498`, so `+0x4FE` = `ucred+0x66`; a3 = 0x4000 sets byte `ucred+0x67` = 0x40 (bit 62 of `ucred+0x60`) |
| Cap-62 condition | `byte[so2+0x4F0]` = `ucred+0x58` (authid LSB); parity UNKNOWN, even = clean no-op |
| Self-test target | `so2 = W - 0x4FE` with W a userland qword; set `byte[W-0xE]` odd; pad W >= 0x40 both sides; no kernel write |
| Build order | (1) reclaim + fire + self-test; (2) leak td via `getsockopt(IPV6_RTHDR)` readback, `td_ucred = *(td+0x140)`; (3) Target A, verify with sc587 `buf[1]` |
| On-console confirms | a3 == `*(sc+0xA8)`; authid LSB parity; ucred collateral leaves sc573 working; ipfw_rtfree tail clean |

### Cred-zone surface (14.22 static, `finding-cred-zone-uaf-angle.md`)

| Object | Size / bucket | Verdict |
|---|---|---|
| ucred | 360 B, plain malloc, 512 bucket | Not a UMA zone. |
| itimers singleton | 288 B, `sys_ktimer_create` `0x808C9A30` | Not attacker-destroyable. |
| cloudsd priv | 296 B | Open gated to shell_core. |
| aio request arrays | n/a | Closed (Sony aio double-free patched; sibling audit 2026-12-05). |
| ip6 pktopts copies | n/a | Balanced under INP write lock. |
| bt softc | 416 B | One free site (cdevpriv dtor `0x80A60580`). No double free. |
| `mdbg_pevt_MTX` | 496 B | Single free in process_exit; NULL-before-free. Not free-on-demand. |

Only asymmetry: a `syncache_add` over-hold leak (never an underflow).

### Other static facts

| Item | Value | Source |
|---|---|---|
| Namedobj flag | `0x8002` | `finding-namedobj-groom-victim-sweep.md` |
| Namedobj malloc sizes | malloc-32 for 15..30 B; malloc-64 for 31..62 B. `malloc` picks the zone by size alone. Name buffer `malloc(0x20)` is malloc-64 (correction to POC 11). | same |
| IPV6_PKTINFO object | 0x14 (malloc-32) | same |
| F7 escalation example | slot `0x8046cea0` → `0x80e23a90` (`mov dword [rdi+0x18],0`, gated by byte `0x83c09440`) | `finding7-escalating-global.md`, `finding7-gate2b-escalation.md` |
| F7 KASLR-only write menu (static) | Constant/zero/bit writes at `kl_lockarg+K`: `0x8046c0d0`→`0x80bde860` (`mov dword [rdi],0x2d`), `0x8046af30`→`0x80ce89a0` (qword `0xdead`), `0x80469e00`→`0x806b2f90` and `0x80469e10`→`0x806b3170` (dword at `+0x118`, deref `*rdi` first), `0x8046b800`→`0x80a26d00` (`and byte [+0x1794],0xfb`), `0x8046a098`→`0x806f3c80`, `0x80469f18`/`0x80469f20`→`0x806b5a90`/`0x806b5aa0` (`+0x330` bit 1), `0x8046c500`→`0x80c95a10` (`or byte [+0x128],8`). Unproven for escalation. | `finding7-gate2b-escalation.md` §2b (static, 14.22 link-base) |
| F7 KASLR-only dead ends (static) | `free(&global)` (`0x80e34e80`) reaches a non-slab vm_page, so panic, not free; `sysent` `sy_call` overwrite = DoS only (CFI on dispatch); constant menu cannot synthesize a WW struct; `mtx_lock` gadget slot `0x80469310` → `0x8051c970` writes `curthread` only if `*arg==0` (uncontrolled); no leak bootstrap into static globals, F6 comm area (kernel VA unknown), or syscall-copied buffers. Escalation not established: needs a named security-gating global with shown consumer. | `finding7-gate2b-escalation.md` §2c, §3, §5 (static) |
| F7 KASLR-only verdict (static) | STOPS-SHORT. Q1: F12 gives no controlled-content VA (KASLR, canary, uncontrolled-pointer oracle). Q3: leak bootstrap dead. A gadget can deposit a kernel pointer only into an attacker-chosen global, which cannot be read back. The F6 comm area (user VA `0xc80004000`, user-readable) needs its DMAP alias `DMAP(phys(0xc80004000))`, computed per boot at `0x80e1c2b5` and never leaked, so `kl_lockarg` cannot target it. Only new lever: constant write to a global. All addresses are 14.22 link-base and relocate on 14.00. | `finding7-gate2b-escalation.md` §1, §3, verdict (static) |
| `priv_check_cred` override | `0x82b0dcb0` grants only PRIV_VM_MLOCK / PRIV_VM_MUNLOCK (`unprivileged_mlock`); benign, not privesc | `finding7-gate2b-escalation.md`, `finding7-escalating-global.md` (static, 14.22 link-base) |
| F7 global hunt verdict | NOT-FOUND: 9,267 RW-global gates, one writable gate reached (`0x82b0dcb0`, benign). Authid gates are per-cred (`ucred+0x58`, `+0x68`), no writable global. No TrustedBSD MAC policy list in image (no `security.mac`/`mac_policy` strings). `suser_enabled` `0x83f37bc0` DEAD (wrong direction, non-root cred). MAC hook ptrs `0x82b0dc38`/`0x82b0dc98` NULL, not CFI-writable. Static-only. | `finding7-escalating-global.md` |
| Finding 14 | hid ioctl `0xc0484851`, sub-op 2, unchecked user index; `0x80cf0f30` (14.22), `0x80cd91c0` (13.60) | `HANDOFF.md`-level note; static only |
| 13.60 CFI class | base `0x804752d0`, count `0x8bc` (2236); 14.22 count 2250; slot offsets do not map across firmwares; 14.22 addresses are link-base values that relocate on 14.00 | `finding7-gate2-cfi-triage.md` |
| 14.22 CFI-slot writes (static) | free-wrapper slot `0x8046bc28`→`0x80ad1220` (with `free` `0x80e34e80`); twin slot `0x8046b880`→`0x80a407f0`; `0x80d07570` twin; interior free via `knlist_remove` `0x8051c7b0` (`call r15` at `0x8051c860`, free at `0x8051c891`); 24 addr-and-value-controlled stores (`ww_value.py`). Verdict: IMPACT CLEARED conditionally on one data-VA leak (kernel VA of the F6-β CPU-writable comm area); a text-KASLR-only F12 read does not provide it. Proof-of-existence addresses, 14.22 link-base, not console offsets. | `finding7-gate2-cfi-triage.md` |
| Cap-62 oracle (a) | F12 read of `ucred+0x60 & 0x4000000000000000` | `finding-f7-firewrite.md` §5 |
| Cap-62 oracle (c) | cap-62-gated syscall flip EPERM→success (e.g. `mdbg_call` sc573, suspend/resume 561/562) | same |

## Dead ends

- **F7 "structurally dead" (2026-12-09)**: considered only EV_DELETE, a no-op for dce. Overturned: the real fire is re-EV_ADD through the modify path. Keep the overturn.
- **F7 single-deref kernel read**: the only single-deref kernel read is gadget `0x806377a0`, and it is fire-gated. `read_memory` / `read32` read WebProcess userland only. The premise "F12 reads kernel VAs" is not met (`finding-f7-groom-verify.md`). F12 is a fixed-window kernel-stack over-read with no addressable read today. Unresolved: `finding-f7-firewrite.md` §2 and §5a treat an F12 arbitrary kernel read as proven and used imperatively. The groom-verify reading is kept here until an on-console read settles it.
- **F7 gadget-address plant**: panics at the CFI range check `0x8051b340`. Plant the slot `0x804699e0` and let the gadget run through it.
- **F7 multi-O attach**: console 2026-12-06. Multi-O attach hits the same head O. The dtor `0x80e755c0` → `kqflxwt2` `0x8051d120` drops all -13 knotes for the pid. Every run gave `survivors=[0,0,...]`. `dce_cap62.js` reverted to `N_ITER=1`.
- **Post-free fire on a 256-zone O**: the kqueue_register fire path has only a 512-zone malloc, so the 256-zone O cannot be drawn mid-fire.
- **Ioctl burst close-dtor-buries-O**: static audit 2026-12-12 refuted. dce close `0x808a1ec0` does no 256-alloc after the free at `0x808a200f`.
- **Pre-allocating the RTHDR container**: tested and disproven (`finding7-gate1-reclaim.md` correction).
- **"knote is the competitor" (2026-12-11)**: corrected. `struct knote` has its own KNOTE zone (size 0x80, global `0x830A92D8`) and cannot share slabs with the general malloc zone.
- **RTHDR N_EXTRA sweep (console, 2026-12-11)**: N_EXTRA 40/80/120 all MISS; N_EXTRA=160 PANIC (foreign reclaim). No HIT at any depth. Threshold lies between 120 and 160. Baseline RTHDR lottery per O-reach: about 50/50 HIT vs panic, about 12 clean grooms per boot (source: `finding-f7-knote-fire-dead.md`). Conflicts with the "0 HITs" claim above; unresolved.
- **Raw allocbucket-depth test (H1)**: blocked by a WebProcess fd ceiling of about 550–600. N_EXTRA 800 and 1200 never emitted a groom beacon; max `extra=` was 400. Raw depth is not testable by adding sockets. Lead H2 (fd-reuse depot flush) was the next build; its result is not recorded in this source.
- **F7 ioctl burst (console)**: runs 1-3 on 2026-12-11 (run 1 NOSIGNAL, console up; run 2 console powered off by kernel panic at tsw=60 ms; run 3 at tsw=0.8 ms, N_EXTRA=600, NOSIGNAL, WebProcess crash). 2026-12-12 PRIME tsw=1.0 ms with N_FIRE=4 spaced 0.5 ms: 2 armed grooms, 2 kernel panics, 0 HITs. Reverted to N_FIRE=1 at tsw=1.0 ms. Hypothesis (not yet tested): the ~600-ioctl burst is about 1 ms warm-cache, so later fires land after O is freed and foreign-reused.
- **Cred cross-cache**: no free bug. `crfree` audit found every unprivileged-reachable caller balanced (74 xref sites).
- **Cred-zone surface singletons**: itimers, cloudsd priv, aio arrays, ip6 pktopts, PFS metadata, routing/storage singletons, bt softc, `mdbg_pevt_MTX`. All negative (see table above).
- **Remaining indirect cred route**: fd `struct file` f_count underflow leading to fdrop's `crfree(f_cred)`. Needs a new double free, a 512-bucket OOB write, or a non-fd-keyed dangling free. None found.
- **Namedobj victims (malloc-32/64)**: no exploitable victim (`finding-namedobj-groom-victim-sweep.md`).
- **F-SIGIO double registration**: console 14.00 (2026-12-11) WebProcess pid 232, sid 55, not a session leader; `getsid` scan found 24 of 78 visible pids in our session. Pipe `FIOSETOWN` works; socket `FIOSETOWN` and `fcntl` F_SETOWN/F_GETOWN return -1. No same-session sibling can be made to exit on demand. Static entry points: `fsetown` `0x809399e0`, `funsetownlst` `0x80939840`, `SIGIO_LOCK` `0x83bc1e70`. Upstream reference FreeBSD r367588 (double registration), rated low in the sweep. Rated dead in practice.
- **S1 cross-cache from the game sandbox "infeasible"**: superseded by memceiling keg_drain firing (2026-12-10). Still not an exact-slot regrab.
- **S1 leak-only cross-cache**: 0 landings (drain 100%, grab 0). NPRIME=60/100 gave LEAK=0. NG must be >34 to free a full udpp2p slab (an NG=24 run was broken; re-run at NG=40). 512 and 2048 size-class experiments both gave drainYES 100%, LEAK=0. UMA slabs are 16 KB (udpp2p 34 obj/slab, 512-zone 32, 2048-zone 8). NPRIME=60/100 with an expanded ROP region (0xf800; ROP_LIMIT 0x13c00) still gave LEAK=0, so exhaust depth is not the lever. The ROP budget capped NPRIME at about 16 to 20 before the expansion; ROP_TOO_LONG at NR6=24 + NPRIME=20 (36544 B) against about 31744 B cap.
- **S1 Sony page allocator**: shared (`pmap_alloc_range_free_wrapper` → `kmem_malloc_arena_back`, F8 arena; free via `vmem_free_fast`). Remaining obstacle: vmem per-CPU quantum cache and the async pagedaemon drain on another CPU. Reclaim-tuning levers tried (14.00 console): NPRIME and ROP region size (0x7c00 expanded to 0xf800 for NPRIME 60/100; LEAK=0 in both), size class 512 vs 2048 (LEAK=0), NG 24 (broken, reverted to 40). Remaining levers are untested: same-CPU synchronous drain, or a RE of `vmem_free_fast` / `kmem_malloc_arena_back` for a per-CPU bucket.
- **Large-kmem (>0x10000) hunt, exhausted (session 2026-12-10)**: kqueue knlist grow `kqueue_knote_table_grow` `0x8051FDF0`, filecaps, AIO, GNM-debug, blockpool fd lifetime, and gc all REFUTED. Reachability: blockpool(653) is an fd, blockpool_ctl(657) ok, `/dev/{dce,gc,hmd_cmd,notification0}` openable, sc573/622 auth-gated, lvd/ctrlp/pfsctldev/dmem unreachable. Premise: secure UMA is global (`dword_81D01E10=1`); objects over 0x10000 go to kmem `sub_80646ED0` with no random cache.
- **S1 shortcut `so2 = td_ucred-0x498`**: void.
- **S1 single CFI gadget with inner 0x318 read (Approach 1)**: 0/2251 slots read offset 0x318.
- **S1 Approach 3**: dead; `td_ucred` and `curthread` are not in the leak window.
- **S1 cap-62 gate arithmetic (old S1 plan)**: superseded by the two-run leak-then-write plan (`finding-ucred-va-leak.md`, Approach 4).
- **Fork / rfork**: `ctx_flag_test_bit62(td_ucred)` gate, EPERM (`finding-gpu-stale-pte.md:182`, not in this set).
- **Kstack ROP**: HV traps RIP hijack (`finding-floodwrite-primitive.md`, not in this set).
- **AIO 662/663/669**: lock-serialised (Class B).
- **IPMI**: authid `0x48…0006/0007` (`finding-swap-to-buddy-flush.md`, not in this set).
- **kstack-ROP** (static-only, `finding-nativecall-reopens.md`): dead; the HV traps the chain (`finding-hv-nptxo-no-cpl-check.md`).
- **S1 cap-62 (static-only, `finding-nativecall-reopens.md`)**: no root. The page-to-VM wall holds: anon mmap caps about 416 MB, and DMEM never decrements `v_free_count` (`finding-s1-cap62-attack.md`, DECIDING CHECK).
- **Pipe-struct flood density**: Class B (dead).
- **Pinning on cores 4/5**: outside the WebProcess allowed set `0x00ea`. Returned -1. Not a gate on cpuset_setaffinity.
- **No deterministic controlled-content reclaim (static, `linchpin-reclaim-plan.md`, 2026-12-04)**: the 256-zone softc (F7) and every magazined zone use the randomized per-CPU magazine (watermark 11 for 256, LIFO allocbucket cap 61). Magazine cap/watermark table `0x81d01f50`, RNG `0x8373a950`. F7 console runs stage4..9 (about 40 crash-free runs, about 7 plant-race+fire wins) gave 0 controlled writes. The fire always hit O's original `knlist_init` content.
- **No non-magazine victim among F1/F2/F6/F7**: only `malloc(size) > 0x10000` (`kmem_zmax` `0x82e3c8f0`) escapes UMA. F1 (physical/DMEM) is console-dead (expand returns ENOMEM).
- **No sandbox-reachable >64 KB controlled-content allocator (static, 2 agents)**: ioctl capped at 0x1fff, iov 0x4030, IPv6/IP ctloutput clamped to exactly 0xffff, TCP 0x2000, SysV shm/msg and POSIX mq `nosys`, extattr `nosys`. The uncapped `malloc(2*valsize)` at `0x805c1610` has no static refs, so it is unreachable.
- **Cross-cache needs reclaim, not free (static)**: a fully free slab returns to vm_phys only through `keg_drain` (`0x80643770`), reached only via `uma_reclaim`/vm_lowmem. No unprivileged per-zone trigger.
- **F6 4096-zone cross-cache: NO-GO (static, 2026-12-04)**: the trigger is unsteerable (vm_lowmem wakes the pagedaemon only from `vm_pageout_scan` `0x8089f878`; the WebProcess hits its own RLIMIT first; SceLocalPageworker reclaims container pages, not global kegs). Recapture is non-deterministic (`vm_page_free_toq_batch` `0x80e329b0` coalesces order-0 pages). Not a retread.
- **hmd device-page mmap (static, paired decomp)**: `hmd2_cmd` `0x808dcfb0` and `hmd_dist` `0x80c19760` ignore the user mmap offset and map a fixed device-buffer global. Bounded single-page map, not an arbitrary phys read.
- **ajm ioctl index reads**: ajm/ajmi is console EPERM-blocked. The static device-open table listing ajm as open is wrong. The `0xc028890c/0d` lead is dead for WebKit.
- **gc ioctl dispatch**: authid/cap-gated (`0x809301c0`).
- **Direct kernel call from ROP**: invalid. Native ROP runs at CPL3, so `build_call_chain` returns into libkernel userland VAs; a ret into a kernel VA page-faults. The only kernel-exec bridge is the F7 knote fire, gated by magazine reclaim.
- **sce_zlib and hmd command families (aimable-read sweep)**: clean (bound user pointers, scalarized or equality-matched words, fixed-source copyouts).

## Open questions

1. **Controlled F7 write**: can one fire produce a verified write on console? Blocked by the dce softc reclaim (0 HITs, 3 panics). Needs a reclaim with verified occupancy of O before the fire.
2. **Reclaim vehicle**: RTHDR (`finding7-gate1-reclaim.md`, earlier HITs claimed) versus the generic ioctl burst (`finding-f7-ioctl-reclaim-vehicle-design.md`, 0 HITs). The 0xD0 `ip6_pktopts_init_and_set` malloc is a self-competitor per the 2026-12-11 correction. Unresolved: record both. The two sources disagree on whether RTHDR produced real HITs. The ioctl burst's `sys_ioctl` malloc/copyin/free path and its 256-bucket zone identity are static-verified (2026-12-12). Console 2026-12-11: N_EXTRA 200→600 gave NOSIGNAL with the console up (run 1), a console power-off kernel panic (run 2), and NOSIGNAL with a WebProcess crash (run 3). Console 2026-12-12: 2 armed grooms with 4 fires spanning +1.0 to +2.5 ms both panicked. Both are unresolved.
3. **Fire timing**: the source's leading hypothesis (close-dtor 256-zone alloc burying O before ioctl #1) is refuted statically: the dce destructor `0x808a1ec0` makes no 256-zone alloc after freeing O at `0x808a200f`. The remaining hypothesis is that a ~1 ms warm-cache burst leaves later fires landing after O is freed and can be rewritten by a foreign core-9 alloc. Hypothesis only; the single-fire (tsw=1.0 ms, prime kept) outcome is not recorded in the source.
4. **Authid**: `0x480100000000002c` (`finding-f7-firewrite.md`) versus `0x4800000000000010` (ZZB, not in this set). Both recorded; unresolved which is correct for the cap-62 write.
5. **Cap-62 "sc636"**: not corroborated. It appears only as a source line reference (`finding-f7-firewrite.md` §5d). Do not use.
6. **Near-zero 14.00 shift**: unproven. All addresses are 14.22 static until a same-boot oracle confirms otherwise.
7. **S1 exact-slot regrab**: recv2 silence shows the slab drained, not that udpp2p regrabbed its exact slot. Needs a confirmed exact-slot oracle.
8. **S1 vmem / pagedaemon**: the vmem per-CPU quantum cache and async pagedaemon drain on another CPU remain the obstacle. Not measured.
9. **Native_call F7 timing reopen** (static-only verdict, 2026-12-16, `finding-nativecall-reopens.md`): RE-OPENS, top pick. Proposed loop: spray `(R.cnt−floor)` arms, F12-read `O_kva+0x38`, fire only if it equals `WRITE_STUB`, and re-leak the slide each iteration. The source's caveat: the randomized draw is fundamental (`P(hit O) ≈ (R.cnt−floor)/R.cnt`), so native_call gives many measured draws, not higher per-draw probability. Measure clean O-reaches per boot against the old ~0.5. Not tested.
10. **Cap-62 oracle choice**: oracles (a), (b), (c) are static proposals. No combined run.
11. **F7 escalation to privesc**: no proof. Fixed-value and zero writes to a static global are the only proven primitives. No MAC policy list in the image. Global hunt verdict NOT-FOUND (static); a dedicated bound/refcount sweep with a reachable consumer is the only thing that could overturn it.
12. **Finding 14 reachability** on console: unproven.
13. **Cred-zone fd f_count route**: needs an underflow primitive; none found.

## Sources

Every file below lives in git history at commit `d2b502e`, under `14.22/`. Read it with `git show d2b502e:14.22/<name>`.

- `finding-cred-zone-uaf-angle.md`: cred-zone (ucred plain malloc) audit of all reachable `crfree` callers, surface table, negative verdict; `syncache_add` over-hold leak.
- `finding-f12-ucred-bridge.md`: F12 `so` leak at `author+0x98`, `so_cred` one-deref recovery, CORRECTION on the near-zero shift.
- `finding-f7-firewrite.md`: F7 write gadget `0x806377a0`, slot `0x804699e0`, cap-62 RMW arming, authid, cap-62 oracles, EV_ADD fire notes.
- `finding-f7-groom-verify.md`: groom premise check; F12 is a fixed-window over-read; open-loop fallback; closed loop blocked.
- `finding-f7-implplan.md`: imperative plan (open, EV_ADD, F12 leak, close, cache-steered spray, verify, fire on match); build spec only, not landed. Verify gate (design only): read `O_kva+0x38` after spray and fire only if it equals `WRITE_STUB` (`0xffffffff804699e0 + SLIDE`), else return; per-load P(plant) ≈ `(R_cnt−floor)/R_cnt`. `O_kva` comes from the dce softc list head `*0xffffffff83b44488` (+SLIDE), walking `O+0x70` for `O+0x80==pid`. Fixed facts (static): `DCE_FILTER = 0xfff3` (EVFILT −13), dce filterops `0x82e406c0`, f_attach `0x80e76370`, f_detach `0x80e76450`, close dtor `0x808a1ec0` (free call `0x808a200f`, `M_dce`, 0x98 B), fire site `kqueue_register 0x8051ac90` deref at `0x8051b328/46/4a`, knlist `O+0x30`, `kl_lock O+0x38`, `kl_lockarg O+0x58`, slide anchor `GUARD_UNSLID = 0xffffffff83b5c310`, pin to core 9 (cpuset `{9,11,13,14,15}`). Execution model: five passes in three syscall batches (`poc_run`, `poc_run2`, `poc_run3`); `native_call` from `poc_main` is BROKEN (`dce_cap62.js:SYSTEST`). Risks: 5th `sizeAdjust` dispatch unproven ([INFERENCE]); knote hash residency after close is an empirical precondition; per-CPU cache offsets come from `finding-uma-randomized-reclaim.md`.
- `finding-f7-ioctl-reclaim-vehicle-design.md`: generic ioctl burst design (`_IOW(0xFF,0xFF,152)`, command `0x8098FFFF`); static `sys_ioctl` path (malloc `0x80e34bd0` for IOCPARM_LEN ≥ 0x81, copyin `0x80460eb0`, no bzero on IN-only, free `0x80e34e80`); zone identity with dce O (both 256 bucket); close-dtor refutation (static); kqueue_register fire path has one 512-zone malloc (static). Console 2026-12-11/12 runs as in Open question 2. The source's "IMPLEMENTED" heading is duplicated in the source file itself (a source artifact, not a doc claim).
- `finding-f7-knote-fire-dead.md`: "structurally dead" (2026-12-09) and its overturn (re-EV_ADD path); console re-EV_ADD panic; RTHDR HIT note.
- `finding-namedobj-groom-victim-sweep.md`: namedobj flag, malloc-32/64 victims, F-SIGIO dead, IPV6_PKTINFO object.
- `finding-nativecall-reopens.md`: native_call reopens ranked (F7 timing, ObjWrite, TOCTOU, S1 trigger) and still-dead list; proposed F7 sequence.
- `finding-s1-cap62-attack.md`: old S1 cap-62 attack, void `td_ucred-0x498` shortcut, superseded memceiling claim.
- `finding-s1-fake-template-verified.md`: 472 B udpp2p fake-object layout, `+0x180` rwlock, `so2+0x4FE`, entry gate `sc+0xA1` bit 4, write cluster offsets, guard list, cap-62 target and self-test, build order.
- `finding-ucred-va-leak.md`: F12 leak mechanics, CORRECTION (2026-12-11) on the shift, two-run leak-then-write plan (Approach 4), Approach 1 dead (0/2251 slots).
- `finding-uma-randomized-reclaim.md`: secure UMA per-CPU cache layout, R/L buckets, randomized draw, kmem split at 0x10000, 0/68 landings (static).
- `finding-webkit-memceiling-reopens-s1.md`: on-console 14.00 WebProcess ceiling ~1.15 GB, mlock ungated, keg_drain fired 6/9 and 1/6.
- `finding7-escalating-global.md`: F7 escalation to fixed-value global writes, example slot `0x8046cea0` → `0x80e23a90`.
- `finding7-gate1-reclaim.md`: static verdict that RTHDR (`setsockopt IPV6_RTHDR` on `AF_INET6`, store `0x80841bc2`, malloc `0x80841c40`, stored at `ip6_pktopts+0x70`) reclaims the 256-zone bucket for `L` 136..248 (bucket 254 serves 127..254). Static-only. Records the on-console 2026-12-06/08 pid-89 results: multi-O dead end, game-port SELFTEST negative (`EV_ADD`/`EV_DELETE` 24/24, `T+0x10=0`, no controlled write). Also pre-allocation disproof and KNOTE zone note.
- `finding7-gate2-cfi-triage.md`: CFI class bounds for 14.22 and 13.60, slot-offset non-mapping across firmwares.
- `finding7-gate2b-escalation.md`: F7 escalation verdict (DoS plus fixed write), `priv_check_cred` override `0x82b0dcb0`, byte gate `0x83c09440`.
- `finding7-primitive-analysis.md`: dce lookup without refcount bump, attach/detach, knlist_add at `O+0x30`, knlist layout, race confirmation (14.22 static).
- `linchpin-reclaim-plan.md`: linchpin blocker on 14.00 console (about 40 crash-free runs, 0 controlled writes), F12 leak notes.
- `session-2026-12-10-summary.md`: 14.00 console session facts: pinning, S1 keg_drain numbers, NPRIME/NG results, vmem/pagedaemon blocker, HDMI ground truth.

