# Networking sweep (14.22): multicast, socket kqueue filters, Sony socket options, netcontrol, cmsg, raw sockets

2026-12-05 · static only (14.22 `kernel.elf`, Hex-Rays corpus `/tmp/kdec` and IDA/capstone disassembly). Addresses are unslid. No console was touched.
Already reported, so out of scope here: F2 (so+0x448 partner), F4 (IPV6_2292DSTOPTS leak), F12 (RTM_GET), F13a (tcp_pulloutofband).

## Summary

| # | Finding | Class | Primitive | WebKit reach | Confidence | Jailbreak value |
|---|---|---|---|---|---|---|
| N1 | `inm_merge` rollback starts its walk from an **uninitialised pointer** (a callee-saved register), and the walk visits the wrong tree. On the IP_MSFILTER path that register holds `&__stack_chk_guard`. | Uninitialised pointer + type confusion | Deterministic kernel #GP panic. The walk is read-only; the only writes are u16 counter changes on real `ip_msource` nodes. | **Yes**: UDP socket, `IP_ADD_MEMBERSHIP` and `IP_MSFILTER`, no privilege needed | High (instruction-verified) | Low (DoS). No attacker-controlled pointer is written. |
| N2 | `imo_grow` / `im6o_grow` do two `realloc`s; if one fails, the array the other one moved is left dangling | Latent UAF / double free (upstream FreeBSD 11 code) | Dangling `imo_membership` (or `imo_mfilters`), then a double free on the next grow | Yes, but only when a `M_NOWAIT` allocation fails | High that the bug exists; low that it can be triggered | Would be strong (fake `in_multi`) if the allocation failure could be forced; not shown |
| N3 | `PRIV_NETINET_RAW` (497) is granted to every credential outside a jail | Policy / reachability | Raw IPv4, IPv6, ICMP, ICMPv6, IGMP, RSVP sockets plus Sony L2 socket types 7, 9 and 12 | Yes, statically (`cr_prison == prison0` assumed) | High (instruction-verified) | Indirect: opens the whole local IGMP/MLD/ND/IP input surface |
| N4 | Sony raw-Ethernet socket (AF_INET type 9) send path: no `m_len >= 14` check; the t7/t9/t12 send paths never free `control` | OOB/stale read + mbuf leak | Up to 13 stale mbuf bytes copied into the sent L2 header; unbounded leak of control mbufs/clusters; arbitrary L2 frame injection | Yes (needs N3) | High | None (DoS / LAN spoofing only) |
| N5 | Sony socket-option allowlist (`0x80e63790`) skips all checks when user sets bit `0x00800000` in `optname` | Policy bypass | Every IP/IPv6/TCP/UDP/SOL_SOCKET/0xfffe option is reachable; cap-62-only `SO 0x1304` (unclamped rcvbuf) becomes usable | Yes | High (instruction-verified) | Indirect (attack surface) |
| N6 | `netcontrol` 0x20000002 / 0x20000101: unprivileged overwrite of two global network-state blobs | Logic / integrity | Spoof system-wide network state read by other processes | Yes | High | None |
| N7 | Minor: a failed new-membership join does not purge its `imf` (in_msource leak); TCP_FUNCTION_BLK "same stack" path leaks one `tfb_refcnt` per call | Leaks | Memory / refcount | Yes | High | None |

**Top lead.** N1 is a new, deterministic, sandbox-reachable kernel crash. It is report-worthy as a DoS, but no write primitive comes from it. N3 together with N5 widens what WebKit can reach by a lot: raw ICMPv6/IGMP sockets plus multicast loopback make the receive-side control plane (IGMP, MLD, ND/RA, IPv6 extension headers) locally reachable. That surface was not audited here; see Leads.

---

## N1: `inm_merge` rollback walks from an uninitialised `nims` (deterministic panic)

**Where.** `inm_merge` is at `0xffffffff80b1cc20` (14.22). The IPv6 twin `in6m_merge` at `0xffffffff80b0ec10` has the same bug.

The upstream FreeBSD 11 shape is:
```c
RB_FOREACH(ims, ..., &imf->imf_sources) { ... error = inm_get_source(inm, haddr, 0, &nims); if (error) break; ims_merge(nims, lims, 0); }
if (error) { RB_FOREACH_REVERSE_FROM(ims, ip_msource_tree, nims) { lims = (struct in_msource *)ims; ... ims_merge(bims, lims, 1); } }
```
This has two problems:
1. `nims` is never set if the **first** source that changed fails (ENOSPC or ENOMEM). `inm_get_source` does not write `*pims` on error.
2. Even when `nims` is valid, it is an `ip_msource` in the **group** tree (`inm->inm_srcs`, M_IPMSOURCE, 48 bytes). The walk treats each node as a socket-layer `in_msource`.

**Instruction evidence (`inm_merge`).** `nims` lives in callee-saved `r12`. Inside the function, `r12` is written only after a successful merge:
```
80b1cc2a: push r12                         ; saved, never initialised
...
80b1cce0: cmp  qword [rdi+0x58], 0x200      ; inm->inm_nsrc == in_mcast_maxgrpsrc (512)
80b1cce8: je   0x80b1d06d                   ; -> ENOSPC
80b1ccff: call malloc(0x30, M_IPMSOURCE, M_NOWAIT|M_ZERO)
80b1cd07: je   0x80b1d074                   ; -> ENOMEM
...
80b1ce0b: mov  r12, r13                     ; nims = new/found inm source (only write before rollback)
...
80b1d06d: mov  eax, 0x1c                    ; ENOSPC
80b1d081: ...
80b1d090: test r12, r12                     ; RB_FOREACH_REVERSE_FROM(ims, .., nims)
80b1d099: mov  rdx, [r12]                   ; RB_LEFT(x)
80b1d0b0: mov  r12, rdx
80b1d0b3: mov  rdx, [rdx+8]                 ; walk to rightmost
80b1d0bc: movzx esi, byte [rcx+0x24]        ; "lims->imsl_st[0]"
80b1d0c0: cmp  sil, [rcx+0x25]              ; "lims->imsl_st[1]"
80b1d0ce: mov  r8d, [rcx+0x20]              ; haddr -> RB_FIND in inm->inm_srcs (r10)
80b1d143: inc  word [rdx+0x28] / 80b1d15f: dec word [rdx+0x28] ...   ; ims_merge(bims, lims, 1)
```

**What the caller leaves in r12.** `inp_set_source_filters` (`0xffffffff80b1ee00`, IP_MSFILTER) does this in its prologue:
```
80b1ee14: lea r12, [rip+0x303d4f5]          ; = 0xffffffff83b5c310 = __stack_chk_guard
80b1ee30: mov rcx, [r12]                    ; canary load
...                                         ; r12 is not written again (only push/pop)
80b1f053: call 0x80b1cc20                   ; inm_merge(inm, imf), r12 still = &__stack_chk_guard
```
So when ENOSPC happens on the first changed source, the rollback reads `rdx = [&__stack_chk_guard]` (the random canary, e.g. `0xc6688d51a1718900` on the F12-measured boot). It then executes `mov rdx, [canary+8]`. That address is non-canonical, so the CPU raises a #GP in kernel mode and the kernel panics.

The same register pattern holds at the other callers:
- `0x80b1d200`: `lea r12` of the canary, again.
- `in_joingroup_locked` (`0x80b1c9d0`): `r12 = ifp`. The walk starts at the `struct ifnet` and follows its list pointers. It can fault or loop forever while holding IN_MULTI_LOCK and the INP lock.
- `in6m_merge`: `nims` lives in `rbx` (`push rbx` at `0x80b0ec1c`; first write `0x80b0ed70`; ENOSPC at `0x80b0ed29` → `0x80b0f144` → `test rbx,rbx` at `0x80b0f157`). Its caller `in6p_set_source_filters` sets `mov rbx, rdi` (= `inp`) at `0x80b10b7e` and calls at `0x80b10dd0`. The outcome depends on the inpcb layout, so it is not deterministic.

**Primitive.**
- Read-only RB traversal from a pointer the caller chooses, which the attacker does not control.
- For each visited node whose bytes +0x24/+0x25 differ, the dword at +0x20 is looked up in the legitimate `inm_srcs` tree, and that real node's u16 counters at +0x28/+0x2a are incremented or decremented.
- Writes therefore never land at attacker or wild addresses. Corrupting the counters only makes `inm_reap` free sources early or late. No object keeps a pointer to an `ip_msource`, because socket filters look sources up by address, so this does not create a UAF.

**Verdict:** deterministic DoS, low jailbreak value. Problem 2 (wrong-tree rollback with a valid `nims`) gives only IGMP counter corruption.

**Reachability, with each gate:**
1. `socket(AF_INET, SOCK_DGRAM, 0)` passes the AF gate `0x80e63080` (networked process; same path F12 confirmed for PF_ROUTE).
2. `sys_setsockopt` (`0x8073bb50`) → `sosetopt` (`0x80714130`) first calls the Sony option policy `0x80e63790`. Level 0 names 12/13/70–74/80–85 are on its allowlist (`case 74: return 0`), and N5 bypasses the policy anyway. **Passes.**
3. `udp_ctloutput` (`0x80ca6ac0`; level ≠ UDP) → `ip_ctloutput` (`0x80bc5ac0`, `case 0x4A`) → `inp_setmoptions` (`0x80b1d840`). Its only gate is `so_type ∈ {DGRAM, RAW}` and protocol ≠ 258 (divert). No priv or cred check. **Passes.**
4. `inp_set_source_filters` (`0x80b1ee00`) requires `nsrcs <= 128`, `fmode ∈ {1,2}`, a multicast group, a valid ifindex, and an existing membership. **Attacker-satisfiable.**
5. `inm_merge`: ENOSPC when `inm_nsrc == 512`. This count is shared across all sockets that joined the same (group, ifp). **Attacker-satisfiable.**

**Trigger sketch (described only, not to be run casually: it panics the console).**
1. Open 5 UDP sockets. Have all 5 join group G (e.g. 239.1.1.1) on a multicast-capable ifp (lo0 or the LAN interface) with `IP_ADD_MEMBERSHIP`.
2. On sockets 1–4, issue `IP_MSFILTER` with 128 distinct sources each. That gives `inm_nsrc = 512`.
3. On socket 5, issue `IP_MSFILTER` with one source that is not among the 512. `inm_merge` gets ENOSPC on its first changed source, the rollback starts from `&__stack_chk_guard`, and the kernel takes a #GP.

**Non-destructive confirmation of the gates.** Repeat step 3, but make the lowest-address changed source one that is already in the group and a higher one new. The first iteration then sets `r12` to a valid `nims`. The second fails with ENOSPC, the rollback stays inside the group tree, and setsockopt returns `ENOSPC (28)` without crashing. This corrupts IGMP counters on the test group only.

**Upstream status.** This is the FreeBSD 11 `in_mcast.c` / `in6_mcast.c` code. I am not aware of an upstream fix; check current FreeBSD before filing it as Sony-only. It is unchanged in this 14.22 build.

## N2: `imo_grow` / `im6o_grow` partial-realloc failure leaves a dangling array

`imo_grow` is at `0xffffffff80b1fb30` and `im6o_grow` at `0xffffffff80b10f80`. Grow is called when `num == max` from the join path (`0x80b1e3c9`, IPv6 `0x80b10396`).
```
80b1fb86: call realloc(imo->imo_membership, 8*newmax, M_IPMOPTS, M_NOWAIT)   ; r14
80b1fba2: call realloc(imo->imo_mfilters, 24*newmax, M_INMFILTER, M_NOWAIT)  ; rax
80b1fbbb: cmp cl,1 / jne 80b1fc0d      ; only when BOTH succeed are imo fields updated (80b1fc01..09)
80b1fc19..39: free(nmships) / free(nmfilters) whichever is non-NULL; return ETOOMANYREFS
```
`realloc` (`0x80e34ff0`) moves the block on success and frees the old one, because growth always crosses the size bucket. If only one of the two calls succeeds, the error path frees the new block too, and the `imo` field still points to the old block that realloc already freed. Results:
- The next join calls `imo_grow` again (`num == max`), which reallocs the freed pointer: a double free.
- `IP_DROP_MEMBERSHIP` and `inp_gcmoptions` read `in_multi *` entries out of freed memory and pass them to `in_leavegroup` → `inm_release`.

If the freed chunk were reclaimed with controlled data, this would be a strong primitive (a fake `in_multi`). The trigger needs one of two `M_NOWAIT` allocations to fail. At the last grow these are a 32 KiB membership array and a 98 KiB filter array (the latter is a large-path allocation). No deterministic way to force that failure from the sandbox was found. Rated **Low / latent**. It is upstream FreeBSD code that the 2019 multicast list rework removed; Sony kept the array version.

## N3: raw sockets are granted to every un-jailed credential

In `priv_check_cred` (`0xffffffff80d07800`), the jump table at `0x81b14c08` (indexed by `priv-2`) sends **497 (PRIV_NETINET_RAW)** straight to the grant block `0x80d078f0` (`xor eax,eax`). Every neighbouring network privilege (496, 498–507) goes to `0x80d078d8`, which calls the cap-62 check `0x80811680`. The only earlier gate, `jail_check` (`0x80e16820`), returns 0 for `cr_prison == &prison0` (`0x82e36fe0`). For a jailed cred, 497 is allowed only with `pr_allow & 4`.

Every raw-type `pru_attach` checks exactly this privilege (`mov esi,0x1f1; call priv_check`):

| Socket | pru_attach | Constraint |
|---|---|---|
| `rip_attach` (AF_INET raw, ICMP, IGMP, RSVP, IPPROTO_RAW) | `0x80653e60` | proto ≤ 0xff |
| `rip6_attach` (AF_INET6 raw, ICMPv6) | `0x80d6ca70` | |
| Sony type 7 (ARP socket; `pru_control` → `arprequest`) | `0x805f6de0` | |
| Sony type 9 (raw Ethernet send, N4) | `0x80ee53c0` | |
| Sony type 12 (proto 0 or 241, netevent; send returns EOPNOTSUPP) | `0x8096b6a0` | |

`socreate` (`0x807100f0`) adds only `prison_check_af` (`0x80e163f0`) and, for AF_INET6 types 6/10 (P2P), a cred-flag check.

**Consequence.** WebKit can craft IPv4 packets with `IP_HDRINCL`, and IPv6/ICMPv6/IGMP packets. Sent to loopback, or to multicast with `IP[V6]_MULTICAST_LOOP` (default on), they reach `igmp_input`, `icmp6_input`→`mld_input`/`nd6_*_input`, `frag6`, and extension-header parsing on the console's own interfaces. Confirm on-console with one call: `socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)` returns an fd or EPERM.

The administrative raw-socket options stay gated: `rip_ctloutput` (`0x80653950`) calls `priv_check` before the IP_FW, DUMMYNET, MRT and RSVP branches.

## N4: Sony raw-Ethernet socket send (type 9), and control-mbuf leaks in t7/t9/t12 send

`pru_send` for type 9 is at `0xffffffff80ee5490`:
```
80ee54ba: mov rax,[inp+0x110]   ; inp_moptions -> imo_multicast_ifp (no if_ref), else first ifp with flags&0x1000019==0x1000001
80ee5557: mov r12,[rbx+0x10]    ; m->m_data            (no m_len / m_pkthdr.len check)
80ee556d: call bcopy(m_data, sa.sa_data, 14)
80ee5586: call bcopy(m_data+6, sa+0x12, 6)
80ee5593: call m_adj(m, 14)
80ee55c3: call ifp->if_output(ifp, m, &sa, NULL)   ; CFI-checked
80ee55ce: m_freem(rbx)                              ; control (r8) never touched
```
- A send of 0–13 bytes makes `m_uiotombuf` hand over an mbuf with `m_len < 14`. The 14-byte copy then reads stale bytes from the mbuf's internal buffer, still inside the mbuf allocation, into the Ethernet destination MAC and ethertype of the frame sent to the LAN. This leaks up to 13 bytes of stale kernel mbuf data, but onto the wire rather than back to the caller.
- `pru_send` owns `control`, but types 7 (`0x805f6f10`), 9 and 12 (`0x8096b800`) free only `m`. Every `sendmsg` with ancillary data leaks one control mbuf (a cluster for buffers over MLEN, up to MCLBYTES). This is an unbounded mbuf/cluster leak, i.e. a network-wide DoS from the sandbox.
- As a policy matter, the sandbox can inject arbitrary L2 frames (spoofed source MAC, ARP via type 7).

Rated Low as a kernel bug.

## N5: the Sony socket-option allowlist is bypassable with name bit 0x00800000

The policy function `0x80e63790` is called first by both `sosetopt` and `sogetopt` (`v6 != 0` → error):
```
80e637d6..800: level ∈ {0,6,17,41} (mask 0x20000020041) or 0xfffe/0xffff or 255
80e63802: test byte [sopt+0xa], 0x80     ; optname bit 23
80e63808: mov dword [rdx], 1             ; "internal" flag
80e6380e: and byte [sopt+0xa], 0x7f      ; strip it
80e6381a: cmp byte [proc+0xc81], 0       ; mode A (strict allowlist)
80e638ae: cmp dword [rdx], 0 / jne ret0  ; flag set -> return 0 (allowed), no logging
```
In mode A, options not on the list return ENOPROTOOPT (logged via `0x809c7c40`), and SOL_SOCKET 0x1304 requires cap 62. In mode B, everything is allowed but logged, except 0x1304/0x1305, which need cap 62 or authid `0x80811e60`. Setting `optname |= 0x800000` skips all of it for userland callers (`sopt_td != NULL`).

Effects:
- The cap-62-gated SOL_SOCKET 0x1304/0x1305 become usable. These are SO_RCVBUF/SO_SNDBUF without the 512 KiB clamp (`0x80714130` LABEL_65/LABEL_179 → `sbreserve`).
- Level 0xfffe flag bits (so+6) and options outside the allowlist (e.g. TCP_FUNCTION_BLK) become reachable.

This is not memory corruption, but it removes an attack-surface-reduction layer and should be counted in reachability verdicts.

## N6: netcontrol commands that write global state

`sys_netcontrol` → `0x80cf6780` has no privilege check on these commands:
- **cmd 0x20000002**: len ≥ 40, no ifp, `(buf[2] & 0xfffcffff) == 0`, bit 0x10000 clear. `80cf696f: lea rsi,[0x83f01870]` → `80cf6af0: mov rdi,rbx` → `80cf6dc4: call bcopy(buf, &g_83f01870, 0x28)`. Copyin only, no copyout.
- **cmd 0x20000101**: len ≥ 64, no ifp, `buf[8] == 0`. `80cf6ae4: lea rsi,[0x83f01898]` → `bcopy(buf, &g_83f01898, 0x40)`.

The getters (cmd 2 at `0x80cf6bd1`, cmd 0x101 at `0x80cf6db5`) and the internal reader `0x80cf6f00` derive a system "network state" (connected / addresses) from these blobs. Any sandboxed process can therefore spoof the network status other processes see. Integrity / DoS only.

Cmd 2 also inserts a 24-byte `M_NOWAIT` node per distinct pid into list `0x83f01868`; it is deduplicated per pid.

## N7: minor leaks

- **`inp_setmoptions` new-membership failure.** After `in_joingroup_locked` fails (`0x80b1e4a8` → `0x80b1e4c6..4de`), the code only clears `imo_membership[idx]` and decrements `num`. It never calls `imf_rollback`/`imf_purge`, so an `in_msource` grafted for MCAST_JOIN_SOURCE_GROUP leaks; upstream purges it. Deterministic with the N1 ENOSPC setup. Leak only, because the next join `bzero`s the slot at `0x80b1e425`.
- **`tcp_ctloutput` TCP_FUNCTION_BLK set** (`0x80aea8ed..905`): when `find_and_ref_tcp_functions` returns the current stack, it jumps to unlock and return 0 without `lock xadd [blk+0x70],-1`. Upstream releases the reference here. This is a 32-bit refcount leak on the static default stack, reachable via N5.

---

## Checked and looks safe (cleared)

| Area | Address | Notes |
|---|---|---|
| IPv4 join/leave (`inp_setmoptions` inlined `inp_join_group`/`inp_leave_group`) | `0x80b1d840` | INP wlock is held across `in_joingroup_locked` (no drop-and-retake, unlike FreeBSD 12's race). Leave shifts membership and filter arrays and `imf_init`s the vacated last slot (the upstream stale-root fix is present). |
| `inp_set_source_filters` / `in6p_set_source_filters` | `0x80b1ee00` / `0x80b10b60` | Sony moved the source-list `copyin` **before** taking the INP lock. Upstream 11 dropped the INP wlock around that copyin while holding `imf`/`inm`, a stale-pointer race; it is not present here. nsrcs ≤ 128; mode and family validated. |
| Multicast getters | `0x80b1d310` | IP_MSFILTER: nsrcs capped at 128; temp buffer allocated `M_NOWAIT\|M_ZERO`; copyout after unlock. IP_MULTICAST_IF: `ip_mreqn` is bzero'd as a whole (the decompiler typed the buffer as only 4 bytes). |
| `inp_findmoptions` / `in6p_findmoptions` | `0x80b1eaa0` / `0x80b10a00` | Allocate, then recheck under lock. |
| kqueue socket filters | attach `0x80715f00` | READ/WRITE only. |
| | detach `0x80716c30` / `0x80716df0` | `knlist_remove` under the sockbuf mutex; `SB_KNOTE` cleared when the list is empty. |
| | events `0x80716ca0` / `0x80716ce0` / `0x80716e60` | Read-only; Sony maps so_error 165–167 to EV_ERROR. Socket HHOOK_FILT_* hooks are empty. Knotes hold the file reference, so the socket cannot be freed while a knote is attached. |
| `soclose` / `sofree` | `0x80711290` | Upstream order: funsetown → disconnect → linger → pru_close → drain incomp/comp (pru_abort + sofree) → sorele. Sony's pre-close calls (`0x80557ce0`, `0x80557bd0`, `0x809c7030`) are statistics only. |
| `sys_socketclose` | `0x80939ea0` → `0x80939c70` | Equivalent to `kern_close` (bounded `fget_locked`, `fdfree`, `closefp`). |
| Level 0xfffe set/get | `0x80714130` / `0x807150d0` | Single-bit names toggle bits 0–7 of so+6 under the SOCK lock. Other names go to HHOOK_SOCKET_OPT, which **can never have hooks**: `khelp_register_helper` was removed (helper list `0x82e2eb40` is only read by `0x80d9c890`/`9b0`/`ca50`; the sole `hhook_add_hook` caller is `khelp_new_hhook_registered`), so they return ENOPROTOOPT. Same for unknown SOL_SOCKET names. |
| Sony SOL_SOCKET options (0x1105–0x1109, 0x1200–0x1203, 0x1300–0x1305, flag bits) | `0x80714130` | Bounded copies. 0x1202 name is ≤ 31 bytes with a NUL at +30. 0x8000000 needs `0x80e631d0`. |
| `sys_netabort` | `0x80738d20` | The kqueue branch (`0x8051c220`) uses kqueue acquire/release (refcount at +32, CLOSING check) and `0x8089cb80` aborts only the caller's own threads under PROC_LOCK. The socket branch (`0x8089c970`) sets so_error 167 under sockbuf locks. |
| `sys_netgetsockinfo` | `0x80aa65d0` / `0x80aa7000` | Records are filtered by owner pid unless the caller has the privileged flag (`0x80e62f80`); each 0xA0 record is bzero'd; output count capped at 3136. |
| netcontrol, other commands | | 0x20000003 / 0x20000007 (event slots), 0x20000010 (`0x80cf6000`), 0x20000012, 0x20000025, 0x10000002/12/25/26/28/31, 1, 2, 20, 41, 48, 257, 258: bounded buffers (≤ 0xA0, input zeroed `M_ZERO`), no pointer outputs. |
| IPv6 option getters (35, 42, 44, 46, 48–51, 61–63) | `0x80840130` | Copied into an `M_NOWAIT` temp under the INP rlock, then copied out. Length is `8*(len+1)` or `sa_len` of the stored, set-time-validated object. The SA-20:20 (IPV6_2292PKTOPTIONS UAF) fix is present. |
| `ip6_setpktopts` cmsg loop | `0x808418c0` | Requires `m_next == NULL` and `1 ≤ cmsg_len ≤ m_len`. Negative optlen is rejected by the exact-length checks in `ip6_setpktopt` (`0x808419e0`). HBH/DST/NEXTHOP gated by priv 505. RTHDR type-0 validated (`len even`, `segleft == len/2`). |
| `icmp6_notify_error` | inlined in `icmp6_input`, `0x80a62912`–`0x80a62c40` | **SA-20:31 fix present**: final destination copied to the stack (`0x80a62a3b..4c`), and `m_pullup` used instead of `IP6_EXTHDR_GET`. |
| UDP Sony option 0x80 | `0x80ca6ac0` | Copyin before the lock; sockaddr validated (AF_INET, len 16, not 0/127.0.0.1, port ≠ 0); data length 1–512; the getter copies exact stored lengths. |
| TCP_FUNCTION_BLK get | `0x80aea660` | Uses strncpy, which zero-pads (`0x80b93f60`): no stack leak. |
| Raw IP admin options | `0x80653950` | Priv-gated. |

## Leads (not verified)

1. **Local control-plane input via N3.** Raw ICMPv6 plus `IPV6_MULTICAST_LOOP` lets WebKit feed MLDv2 queries, NS/NA/RA/redirect and extension headers to its own interfaces. Specific things to check:
   - Whether the MLDv2 query source-count fix (SA-19:19) is in `mld_v2_input_query`.
   - RA processing (`nd6_ra_input`; `msg_ra_with_a_lower_curhoplimit…` is referenced from `icmp6_input` at `0x80a61df0`). A sandbox could inject prefixes, MTU or default routers into its own kernel.
   - IGMPv3 query parsing (`igmp_input` `0x80b70010`) and `frag6_input` (`0x80659ef0`). Not audited.
2. **Sony P2P stack.** `udpp2p`, `udp6p2p` and tcp-over-udpp2p (`0x80c41000`–`0x80c46000`; per-packet crypto and vport demux in `0x80c43860` and `0x80c43110`) are reachable via AF_INET `SOCK_DGRAM_P2P` (type 6) with no privilege. This is a large Sony-only packet parser and has not been audited.
3. **Semantics of the so+6 flag bits.** These are the level-0xfffe bits; mode A blocks them unless N5 is used. If any bit relaxes a check elsewhere, that is a policy bypass.
4. **Type 9 send uses `imo_multicast_ifp` without `if_ref`.** Racing interface departure would be a UAF, but this cannot be triggered from the sandbox.
5. **N2 trigger.** Whether WebKit can create enough memory pressure (e.g. unclamped rcvbufs via N5, or the N4 cluster leak) to make a large `M_NOWAIT` `realloc` fail on demand.
