# 14.22 Uninit/stale-pointer audit — network/socket/ip6/unp non-M_ZERO allocators

Scope: the 28 functions in `uninit_net.txt` that `malloc(...)` WITHOUT the `M_ZERO`
(0x100) flag. Hunt = a field read before it is assigned on some (usually error/partial)
path; especially pointers that get freed and lengths that drive a copy. Verified decisive
ops in the named decompile and, where Hex-Rays looked wrong, in raw asm.

malloc flags legend: arg3 bit `0x100`=M_ZERO. flags `1`(M_NOWAIT) / `2`(M_WAITOK) /
`0x101`/`0x102`(+M_ZERO) => zeroed by allocator. `kmem_bzero_small_buf(buf,len,...)` =
explicit bzero; `0x80460c20` = bzero.

## Headline
**No reachable uninit-read or stale-pointer-free BUG found in this set.** Every
reachable allocator either (a) `M_ZERO`s / `bzero`s the block before any field use, or
(b) fully copies/fills exactly the bytes it later reads or copies out. The ip6_pktopts
replace/clear lifecycle is clean (clear-then-reinstall, NULL-on-failure). Two non-bug
observations recorded: a 1-byte uninit IPv6 hop-limit in a kernel-timer TCP template
(not user-controllable, not a primitive), and a fixed-buffer-vs-kernel-length question in
an IPv6 getsockopt that is length-clamped on copyout (no uninit leak) but is an **OOB**
question for the OOB-sweep owner, not an uninit one.

---

## ip6 pktopts path (historically bug-prone) — ALL SAFE

### ip6_pktopts_setup 0xffffffff80841030 — SAFE
Reachable: `ip6_ctloutput` (IPV6_PKTOPTIONS set) — game/WebKit via setsockopt.
Fresh path `v4 = malloc(0xD0, 1u)` is NOT zeroed. BUT the very first thing its parser
`ipv6_pktopts_parse_hbh_ext(control, v4, ...)` does is
`kmem_bzero_small_buf(v4, 0xD0u, ...)` then set defaults (`+8=-1,+192=-1,+200=-1`). So no
field is read before init even on the earliest parse error. The error path
`ip6_clearpktopts(v4,-1); free_large_block(v4)` therefore walks a *zeroed* opt struct and
frees only NULL/valid sub-pointers — no garbage-pointer free. SAFE.

### ip6_pktopts_init_and_set 0xffffffff80841110 — SAFE
Reachable: `ip6_ctloutput`. `v9 = malloc(0xD0, 2u)` not zeroed, but on the install branch
it immediately `kmem_bzero_small_buf(v9,0xD0)` + `+8=-1,+192=-1,+200=-1`; on the
already-set branch it frees v9 unused. SAFE.

### ipv6_pktopts_parse_hbh_ext 0xffffffff808418c0 — SAFE (the initializer)
Confirms the above: `kmem_bzero_small_buf(a2,0xD0)` + defaults before the cmsg loop.

### ipv6_pktopts_setsockopt_dispatch 0xffffffff808419e0 — SAFE
Inner allocs are all fully filled or cleared-before-replace:
- nexthop (case 19/46): `v35 = malloc(0x14,1u); *(a4+16)=v35; copy 20 bytes` (LABEL_74/110
  copies exactly `v38=20` into the 0x14 block). Replace path frees old `*(a4+16)` then
  NULLs it (`*(v49+16)=0`) — clean.
- routing hdr (case 21/48): `ip6_clearpktopts(a4,48)` first, then
  `v35=malloc(*v47,1u); *(a4+24)=v35; if(!v35) return 55` — rthdr ptr NULLed on clear, set
  to the fresh buffer, buffer fully copied (`v38=*v47` bytes). No stale/uninit free.
All malloc-then-copy sites copy the full allocation length. SAFE.

---

## sockaddr allocators (getsockname/getpeername/scope) — ALL SAFE
Pattern: `malloc(0x1C/0x20, 2u)` (not M_ZERO) IMMEDIATELY followed by
`kmem_bzero_small_buf(buf, 0x1C/0x20)` then field fills. Fully defined; copyout honours
`sa_len` which equals bytes written.

- sockaddr_in6_ll_clone 0xffffffff80caba10 — bzero 0x1C then fill; frees old, swaps. SAFE.
- sa6_sockaddr_alloc_scoped 0xffffffff80d0e2d0 — bzero 0x1C then fill. SAFE.
- sa6_pcb_getsockaddr_scoped 0xffffffff80d0e4b0 — SAFE.
- sa6_pcb_getsockname_scoped 0xffffffff80d0e690 — SAFE. **Raw-asm verified**: the
  decompiler's `v18` (separate from `v17`) is a vararg-stack-slot artifact — both alias
  `[rbp-0x40]`. asm: `mov rax,[r12+0xc8]; mov [rbp-0x40],rax` ... after bzero
  `mov rax,[rbp-0x40]; mov [r14+0x08],rax`. i.e. `*(sa+8)=*(inpcb+0xc8)`, not garbage.
- sa6_pcb_getsockaddr/name are reachable via getsockname/getpeername — benign.
- sce_sbl_socket_get_peer_addr 0xffffffff80ae99c0 — sa6_alloc (bzero) then optional
  `malloc(0x20,2u); kmem_bzero_small_buf(0x20); memcpy sa_len bytes; +28=scope; +0=32`.
  Zeroed first. SAFE.
- sce_net_sock_addr_wrap_ipv4_addr 0xffffffff80aea570 — `malloc(0x20,2u)` + bzero 0x20 +
  memcpy sa_len + scope. SAFE.

## unp (unix-domain) path — SAFE
- unp_getsockname_path 0xffffffff80b9d0b0 / unp_get_sockname_path 0xffffffff80b9e1f0 —
  `*a2 = malloc(0x6A, 2u)` (106B, not zeroed), then `bcopy(src, *a2, (uint8)*src)` copies
  `sun_len` bytes (bind-time sun_len was validated `<=0x6A`). The uninit tail
  (106 - sun_len) exists but copyout honours `sa_len == sun_len == bytes written`, so the
  tail is never exposed and never overflowed. SAFE. (If the whole 0x6A were copied out this
  would be an info-leak; it is not.)
- unp_bind_sockaddr_path 0xffffffff80b9e310 — `malloc(sun_len-1, 2u)` then
  `bcopy(src+2, buf, sun_len-2); buf[sun_len-2]=0` — fully filled + NUL. Path string, not a
  struct copyout. sun_len validated `3..0x6A`. SAFE.

## copyin helpers — SAFE (no double-fetch, full fill)
- sys_copyin_bindat 0xffffffff80739710 — `len=*(int*)(a2+24)` read ONCE (kernel args),
  validated `2..0xFF`, `malloc(len,2u)`, `copyin(uptr,buf,len)` fills all, `*buf=len`.
  Single fetch; full fill. SAFE.
- sys_copyin_iov_ioctl_args 0xffffffff8073ab60 (sendmsg copyin) — `namelen=a3[2]`,
  `iovlen=a3[10]` read from the already-in-kernel msghdr copy (NOT re-fetched from user),
  each drives exactly one copyin that fills the whole malloc; `*buf=namelen` after. No
  double-fetch, no uninit. SAFE.

## TCP header template — observation, not a primitive
- tcp_build_ip6_hdr_ext_plus_tcp_hdr_aaa 0xffffffff80cebca0 — `malloc(0x3C,1u)` not zeroed.
  TCP bytes [40..59] fully set; IPv4 branch sets TTL at +8. **IPv6 branch never writes
  byte 7 (hop limit)** — that one byte is uninitialized heap. Caller is
  `tcp_timer_keepalive_handler` (kernel timer, no user-controlled sizing); the template's
  hlim is normally overwritten by ip6_output at send. Worst case = 1 stale heap byte in an
  on-wire IPv6 hop-limit. NOT user-controllable, NOT a kernel memory-safety primitive.
  SAFE for cap-62 purposes; logged for completeness.

## in6 multicast ifaddr-add — SAFE / GATED
- ip6_mcast_filter_alloc_sgmlist 0xffffffff80b0e770 — `v9=malloc(0x18,1u)` not zeroed,
  passed as the out-param to `in6_mcast_group_join_source`, which writes `*v9 = maddr`
  (block[0]). The SLIST chain (block+8) is written by the caller at list-insert; bytes
  [16..23] are pad never read. All *used* fields written before read. SAFE.
- in6_mcast_group_join_source 0xffffffff80b0e9a0 — group record `malloc(0xA0, 0x101u)` is
  M_ZERO; the 0x1C mship scratch is bzeroed. SAFE.
  Reachable only from `in6_ifaddr_add_addr_validate_and_link` (SIOCAIFADDR_IN6 / address
  assignment) — **GATED** (privileged, not sandbox-reachable).

## iface group — SAFE / GATED
- ifgroup_attach_ifnet 0xffffffff806c44b0 — group/member list nodes `malloc(0x18/0x18/0x40,
  1u)` filled (name ptr, refcount, links) before being linked; stack name via
  `rtc_strncpy_pad(v50,a2,16); v50[15]=0` (bounded). Internal list nodes, never copied to
  user. Callers `if_attach / ifnet_ioctl_dispatch(SIOCAIFGROUP) / if_clone_create|destroy`
  — **GATED** (privileged iface config). SAFE.

## Mislabeled / not-network (Hex-Rays MISLABEL per the brief) — SAFE, not reachable
- sock_sendmsg_chunk_flush_locked 0x805eeec0, sock_chunk_submit_async_read 0x805ef3f0,
  sock_sendmsg_chunk_complete_locked 0x805ef570, sock_chunk_queue_write_or_eagain
  0x805ef780 — these are **GEOM/buffer-IO** (`geom_bio_queue_remove`,
  `buf_io_dispatch_completion_or_strategy`, 0x10000=64K blocks, bio offsets +296/+304/+80/
  +104), NOT socket sendmsg. Not reachable via socket syscalls. (One 0x20 node in
  queue_write leaves +16/+24 unset when `v27==-1`, but it is a disk-bio node, not network.)
  NOT-REACHABLE.
- sock_addr_tuple_encode 0xffffffff8063ce80 — caller `devpfs_lookup_vnode` (devfs). Inner
  29-byte payload is `malloc(0x1D, 0x102u)` = M_ZERO; only the `{ptr,len}` 0x20 wrapper
  tail is uninit and it is a devfs-internal iovec, never copied to user. SAFE/NOT-NETWORK.
- ipfw_ioctl_build_sl_inbound/outbound/ifname/ifnet_arrival/ifaddr_change/tx_ack_msg
  0xffffffff8063d780..8063dbc0 — caller `devpfs_lookup_vnode`; these build **devfs symlink
  target strings** (`*payload=60 '<'`). Payload is `malloc(n, 0x102u)` = M_ZERO; only the
  small 0x20 `{ptr,len}` wrapper tail is uninit, never copied to user as a raw struct.
  SAFE/NOT-NETWORK.

---

## OOB cross-reference (NOT uninit — for the OOB-sweep owner)
- pru_attach_socket_ioctl_dispatch 0xffffffff80ca6ac0 (an IPv6 raw/SCE ctloutput getsockopt;
  reached with optlen==40, `sysctl_copyin_data(...,0x28)`): allocates two FIXED buffers
  `v24=malloc(0x80,2u)` and `v68=malloc(0x200,2u)`, then
  `memcpy(v24, *(v32+40), (uint8)*v34)` and `memcpy(v68, *(v32+48), *(uint*)(v32+56))`,
  where `v32 = *(inpcb+0x30)`. The length guards check only *user* buflen >= data len, not
  data len <= buffer size.
  - **No uninit leak**: copyout lengths are reassigned to the exact data lengths
    (`v73 = *v34`, `v75 = *(v32+56)`) — only the memcpy'd bytes are returned. SAFE for the
    uninit class.
  - **Potential bounded-OOB write** iff kernel `*(v32+56)` can exceed 0x200 (or
    `(uint8)*v34` exceed 0x80). `v34` is a len-prefixed sockaddr (<=~28B in practice, well
    under 128). `*(v32+56)` is a stored byte-length whose writer (the setsockopt that fills
    `inpcb+0x30` substruct: count@+32 / sockaddr@+40 / buf@+48 / len@+56) I did not trace.
    UNRESOLVED and OUT-OF-CLASS: hand to the OOB-sweep owner to confirm/deny whether the SET
    path bounds `*(v32+56) <= 0x200`. If it does not, this is a fixed-512 heap overflow in an
    IPv6 getsockopt. Stopped here because copyout clamping already rules out the uninit path.

## Verdict table
| func | VA | verdict |
|---|---|---|
| ip6_pktopts_setup | 80841030 | SAFE (parser bzeros block first) |
| ip6_pktopts_init_and_set | 80841110 | SAFE (bzero + defaults) |
| ipv6_pktopts_parse_hbh_ext | 808418c0 | SAFE (the initializer) |
| ipv6_pktopts_setsockopt_dispatch | 808419e0 | SAFE (clear-then-reinstall; full copies) |
| sockaddr_in6_ll_clone | 80caba10 | SAFE (bzero 0x1C) |
| sa6_sockaddr_alloc_scoped | 80d0e2d0 | SAFE (bzero 0x1C) |
| sa6_pcb_getsockaddr_scoped | 80d0e4b0 | SAFE (bzero; v18=v17 artifact) |
| sa6_pcb_getsockname_scoped | 80d0e690 | SAFE (raw-asm verified) |
| sce_sbl_socket_get_peer_addr | 80ae99c0 | SAFE (bzero) |
| sce_net_sock_addr_wrap_ipv4_addr | 80aea570 | SAFE (bzero) |
| unp_getsockname_path | 80b9d0b0 | SAFE (copyout honours sun_len) |
| unp_get_sockname_path | 80b9e1f0 | SAFE (copyout honours sun_len) |
| unp_bind_sockaddr_path | 80b9e310 | SAFE (full fill + NUL) |
| sys_copyin_bindat | 80739710 | SAFE (single fetch, full copyin) |
| sys_copyin_iov_ioctl_args | 8073ab60 | SAFE (no double-fetch, full copyin) |
| tcp_build_ip6_hdr_ext_plus_tcp_hdr_aaa | 80cebca0 | SAFE (1-byte uninit hlim; kernel timer, not a primitive) |
| ip6_mcast_filter_alloc_sgmlist | 80b0e770 | SAFE/GATED (used fields written; privileged) |
| in6_mcast_group_join_source | 80b0e9a0 | SAFE (M_ZERO group rec) |
| ifgroup_attach_ifnet | 806c44b0 | SAFE/GATED (privileged iface cfg) |
| pru_attach_socket_ioctl_dispatch | 80ca6ac0 | SAFE-uninit (copyout clamped); OOB UNRESOLVED -> OOB owner |
| sock_sendmsg_chunk_* | 805eeec0/ef3f0/ef570/ef780 | NOT-NETWORK (GEOM bio, mislabeled) |
| sock_addr_tuple_encode | 8063ce80 | NOT-NETWORK (devfs; inner M_ZERO) |
| ipfw_ioctl_build_* (6) | 8063d780..dbc0 | NOT-NETWORK (devfs symlink; inner M_ZERO) |
