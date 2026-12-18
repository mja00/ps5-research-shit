# Packet-input sweep (14.22): IPv6/IPv4 input parsers reachable from the sandbox via loopback and raw sockets

2026-12-05 · static only (14.22 `kernel.elf`, Hex-Rays corpus `/tmp/kdec`, IDA DB read-only, snippet decompiles of undefined functions under `/tmp/netin`). Addresses are unslid. No console was touched and no packets were sent.
Builds on `finding-sweep-net.md` (N1–N7). N3 (raw sockets for every un-jailed cred) is the enabler for everything here; it is not re-reported.

## Summary

| # | Finding | Class | Primitive | WebKit reach | Confidence | Jailbreak value |
|---|---|---|---|---|---|---|
| **NI1** | `frag6_input` reads `ip6` from the mbuf **before** its `m_pullup` and, for atomic fragments, returns **without updating `*mp`**. When `m_pullup` has to relocate the head mbuf (it frees the old head), `ip6_input` carries on with the freed mbuf. | Sony porting bug (not in any upstream FreeBSD) → UAF read, then **double free of an mbuf** | Stale `struct ip6_hdr *` into the freed head, then the freed head handed to the next protocol handler; with `nxt = 59` → `rip6_input` → `m_freem` frees it a second time. The reassembly-queue head mbuf (`X`) is leaked. | **Yes, statically**: raw IPv6 socket with protocol 0 (N3) to `::1`, two fragments, no sockopts | High that the code bug exists (instruction-verified). Medium for the exact trigger geometry (mbuf layout inferred from FreeBSD `sosend`/`m_uiotombuf`) | **High**: mbuf double free / UAF is a classic BSD kernel-R/W primitive, and a double free puts the same item twice in the free list, so it does not depend on winning a reclaim |
| NI2 | `nd6_ra_input`, `nd6_na_input` (and part of `nd6_ns_input`) keep using the pre-`m_pullup` data pointer | Same porting pattern as NI1 | UAF read of the ND body | Latent: no reachable path makes that `m_pullup` relocate (see below) | High (decompiler); reach argued | None as is. Fix together with NI1 |
| NI3 | `igmp_input` passes the pre-pullup `ip` to `igmp_input_v3_query` after a second `m_pullup` | Upstream FreeBSD bug (present in stable/11–13, fixed in `main`) | 4-byte UAF read of `ip_dst` from a freed mbuf | Yes in principle (raw IGMP + multicast loop, `nsrc = 26`) | Medium | Low (read-only, the content is still intact) |
| NI4 | RA from the console's own link-local address is accepted (no self-source check); `ni6_input` answers node-information queries without an `icmp6_nodeinfo` gate | Policy | Local default-router/prefix poisoning; local address disclosure | RA: only if `ACCEPT_RTADV` is set on the receiving interface | Medium | None |

**Top lead: NI1.** It is a new, Sony-only memory-corruption bug in the IPv6 input path. A sandboxed process can feed it locally with a raw IPv6 socket, and it ends in a double free of a `zone_mbuf` (or `zone_pack`) item. Nothing else in this sweep produces a write primitive.

## ⛓ On-console reachability CONFIRMED (14.00, 2026-12-05)

Two staged probes (`poc/net_reach.js`, `poc/net_reach2.js`) ran from the WebKit sandbox via the galberik chain (pid 201/202):
- **N3 raw sockets OPEN:** `socket(AF_INET6,SOCK_RAW,0)`→fd, `IPPROTO_ICMPV6`→fd, `socket(AF_INET,SOCK_RAW,{2,255})`→fd. WebKit is **not jailed**. (Raw `IPPROTO_FRAGMENT`=44 is refused `EPROTONOSUPPORT` — its inet6sw entry is `nousrreqs`; proto 0 is the carrier, per the construction below.)
- **IPv6 loopback input + frag6 reassembly OPEN:** a two-fragment ICMPv6 echo to `::1` sent through the proto-0 raw socket (HBH→fragment) **reassembled and replied** (`recv t129/id2222`). A sandbox raw socket feeds `frag6_input` over loopback — **NI1's entire entry path is confirmed on hardware.** Only the relocating nested-fragment trigger (destructive; heap double free) is unrun.
- **P2P sockets OPEN:** `socket(AF_INET,10,0)`→fd, `socket(AF_INET,6,0)`→fd (the P2P-S1 pcb-UAF entry); control `socket(AF_INET6,6,0)`→`EPROTOTYPE` as predicted.
- **N5 NOT demonstrable from WebKit:** `TCP_FUNCTION_BLK` and `SOL_SOCKET 0x1304` were accepted **without** the `0x800000` bit, i.e. this process is not in strict-allowlist mode; N5 downgraded to code-only.


## 🔥 NI1 TRIGGERED ON-CONSOLE — kernel panic (14.00, 2026-12-05)

`poc/net_ni1_trigger.js` (L1=40, 72× zone_mbuf spray of the `{3b,00,00,00}` atomic/nxt=59 pattern, one nested-fragment pair to `::1` via a proto-0 raw socket) **panicked the 14.00 kernel** from the WebKit sandbox. This is the first on-console confirmation that NI1 is a live, unprivileged, sandbox-reachable kernel memory corruption — **DoS proven on hardware**, firing at exactly the predicted non-`M_EXT` relocation layout (L1=40).

**Weaponization status (open).** The panic proves the corruption fires but not yet that it is *controllable*. The two frees (m_pullup head-free, then ip6_input/rip6_input `m_freem`) occur in one synchronous netisr pass with no attacker window between them, so the item is double-freed immediately. Whether that panic is (a) Sony-UMA double-free integrity detection → **DoS-only**, or (b) a downstream stale-`m_next`/missing-`M_PKTHDR` effect that can be engineered around → **controllable → R/W primitive**, is undecided; the sandbox cannot read the panic string (console reboots). Next phase: a discriminating variant that retargets the stale `nxt` to a non-freeing handler to see whether the UAF is survivable/observable vs a hard integrity panic.
---
## 🧱 NI1 weaponization — DoS-only from the sandbox (3 on-console configs panicked, 2026-12-05)

Tested at L1=40: (1) plain trigger, (2) close the carrier right after `sendto(F2)`, (3) spray via a throwaway socket then fire through a carrier `connect()`ed to `::2` so `rip6_input`'s faddr filter skips it. **All three panicked.** So the panic is intrinsic, not our carrier self-matching: the double-free is **windowless** — both frees run in one synchronous netisr pass inside `sendto(F2)` (direct dispatch), with no attacker-controlled instruction between them to reclaim the item — and/or Sony UMA detects the immediate double-free. No reclaim window ⇒ not weaponizable into R/W from WebKit. **NI1 stands as a confirmed, serious, unprivileged kernel DoS; the jailbreak effort pivots to the P2P-S1 syncache UAF** (`finding-sweep-sony-net.md`), an async UAF with a real reclaim window.

## NI1: `frag6_input` stale `ip6` and missing `*mp` update → mbuf UAF / double free

### What Sony changed

FreeBSD 11 `frag6_input` (stable/11 `frag6.c:233-287`) does:
```c
ip6 = mtod(m, struct ip6_hdr *);
IP6_EXTHDR_CHECK(m, offset, sizeof(struct ip6_frag), IPPROTO_DONE);   /* drops, never relocates */
...
if ((ip6f->ip6f_offlg & ~IP6F_RESERVED_MASK) == 0) {               /* atomic fragment */
        *offp = offset; m->m_flags |= M_FRAGMENTED; return (ip6f->ip6f_nxt);   /* m unchanged, so *mp is still right */
}
```
FreeBSD 12+ replaced the check with `m = m_pullup(...)`. It then re-derives `ip6 = mtod(m, …)` and, in the atomic path, stores `*mp = m` (stable/12 `frag6.c:393-400, 460`; main `:448-452, 508`).
Sony converted `IP6_EXTHDR_CHECK` into an `m_pullup` but kept **both** of the 11-era assumptions:
1. `ip6` (r14) is taken before the pullup.
2. The atomic path does not write `*mp`.

### Instruction evidence: `frag6_input` @ `0xffffffff80659ef0` (inet6sw proto 44 `pr_input`, via stub `j___mtx_unlock_flags_wffffffff80659ef0`)
```
80659f0b: mov  r15, rdi                    ; r15 = mp
80659f16: mov  [rbp-0xB0], rsi             ; offp
80659f1d: mov  rbx, [rdi]                  ; m = *mp
80659f20: movsxd r12, dword [rsi]          ; off
80659f23: mov  r14, [rbx+0x10]             ; ip6 = m->m_data      <-- taken BEFORE the pullup
80659f27: movsxd rax, dword [rbx+0x18]     ; m_len
80659f2b: lea  rcx, [r12+8]
80659f37: cmp  rcx, rax / jbe 80659f52
80659f41: call m_pullup (0x80c2bec0)       ; may return a NEW head and free the old one
80659f46: mov  rbx, rax                    ; m = new head. r14 is NOT reloaded
80659f52: lea  rdi, [r14+0x18]             ; in6ifa_ifwithaddr(&ip6->ip6_dst) from the stale pointer
80659f7c: movzx eax, word [r14+4]          ; ip6_plen (stale)
80659f89: test byte [r14+r12+3], 1         ; M bit (stale)
8065a016: movzx eax, word [r14+r12+2]      ; ip6f_offlg (stale)
8065a01c: test eax, 0F9FFh
8065a021: jz   8065a29e                    ; atomic fragment
  8065a2cb: mov  rax, [rbp-0xB0]
  8065a2d7: mov  [rax], ecx                ; *offp = off + 8
  8065a2d9: or   byte [rbx+0x1F], 0x10     ; M_FRAGMENTED set on the NEW head
  8065a2dd: movzx eax, byte [r14+r12]      ; return ip6f_nxt read via the stale pointer
  8065a2e2: jmp  8065a652                  ; epilogue: *mp is never written (only store to [r15] is 8065a646: mov qword [r15],0 on drop paths)
```
In the whole function r14 is written only at `0x80659f23` and later in the reassembly-completion block (`0x8065a6c6`, `0x8065a700`), which is never reached on the atomic path.

### `m_pullup` (`0xffffffff80c2bec0`) frees the old head when it relocates

This is the same code as upstream. The new-head branch is taken if the head is `M_EXT` (flag `0x100`), or `m_data + len >= m + MSIZE(256)`, or `m_next == NULL`. In that branch, `len <= MHLEN (136)` is required. The branch allocates an mbuf from `zone_mbuf` (`0x83735020`), moves the pkthdr (`qmemcpy(new+0x20, old+0x20, 0x58)`, clears `old+0x28` and `M_PKTHDR` 0x200), and copies `count = min(max(len, max_protohdr=60), space, n->m_len)`. When `n->m_len == count`, it frees `n` inline (`mb_free_ext` `0x80632e50` for `M_EXT`, else the `zone_mbuf` free via `0x80644f20`). For frag6, `n->m_len < off+8 = len ≤ 136 = space`, so the old head is always consumed **and freed**. Its header bytes keep their old values: `m_next` still points to the second mbuf, `m_data` is unchanged, `m_len` is 0, and `m_pkthdr.len` at +0x30 is still intact.

### The caller keeps using `*mp`

In `ip6_input` (`0xffffffff80ad95a0`, an undefined function; decompiled with a range snippet) the header loop is:
```
80ad9e87: mov  rcx, [rbp-0x48]        ; m (the local whose address was passed as mp)
80ad9e8b: mov  ecx, [rcx+0x30]        ; m->m_pkthdr.len   <- read from the freed mbuf
80ad9e8e: cmp  ecx, [rbp-0x54]        ; < off -> drop path m_freem(m)
...
80ad9ee1: lea  rdi, [rbp-0x48]        ; &m
80ad9ee5: mov  rsi, r12               ; &off
80ad9eea: call r13                    ; inet6sw[ip6_protox[nxt]].pr_input(&m, &off, nxt)
```
The loop runs up to 16 iterations (`r14d = 0x10`). After an atomic-path return, `[rbp-0x48]` still holds the freed head. If `nxt = 59` (`IPPROTO_NONE`), `ip6_protox[59]` is the raw entry, so `rip6_input` (`0x80d6b970`) is called. With no raw socket bound to 59 it ends in `if (proto == 59) m_freem(m)` (decompile line `rip6_input.c:240`). That frees the old head a **second** time, plus the second mbuf. That second mbuf is also the `m_next` of the leaked new head `X`, but `X` is never freed. If some raw IPv6 socket does match, `sbappendaddr_locked` (`0x80b2fbe0`) panics on the missing `M_PKTHDR` instead (DoS). Any other `nxt` sends the freed mbuf into that protocol's input routine.

### When does the pullup relocate? (reachability analysis)

- **Sony's `ip6_input` coalescing.** At entry, a chained packet with `m_pkthdr.len <= 2047` is copied into one fresh mbuf (`< 137` bytes) or one cluster (`m_get`/`m_getcl` via zone `0x83735020` or `0x83735010`, then `m_copydata`, `m_freem`). So a fresh packet `<= 2047` bytes is always contiguous and frag6 never pulls it up. A fresh packet `> 2047` bytes would need `off + 8 <= 136` with a short head mbuf; local senders do not produce that.
- **Reassembled packets are not re-coalesced.** `frag6_input`'s reassembly returns `*mp = head` (`*v86 = v3`) to the same `ip6_input` loop. The head is the offset-0 fragment's own mbuf: `ip6_deletefraghdr` (`0x8065aa10`) shifts the header by 8 in place, giving `m_data += 8, m_len -= 8`. Later fragments are `m_adj`'d and `m_cat`'d (`0x80c2bbf0`). `m_cat` only copies into the head when the head is writable and has trailing space `>= n->m_len`; otherwise it links. So the reassembled packet can have a head mbuf that ends exactly at the end of the first fragment's data.
- If the reassembled payload contains **a second fragment header** that starts exactly at the end of the head mbuf, the inner `frag6_input` needs `off+8 > m_len`. It relocates if the head is `M_EXT`, or if `m_data + off + 8 >= m + 256` with `off + 8 <= 136`. Then the stale-pointer path runs.

### Trigger construction (static reasoning only; **not run**: the atomic variant corrupts the heap)

The only gate is N3: `socket(AF_INET6, SOCK_RAW, 0)`. Protocol 0 resolves through `pffindtype` to the rip6 entry. `rip6_output` (`0x80d6c140`, line 201) stores `ip6_nxt = inp->inp_ip_p` (`+0x76`) = 0, so the payload begins with a hop-by-hop header and every following header is attacker-chosen. Protocols 43, 44 and 60 cannot be used directly, because `pffindproto` finds their inet6sw entries, which have `nousrreqs`. Destination is `::1`.

- **F1** (offset 0, M=1, id X): `[IPv6 nxt=0][HBH len0: nxt=44, PadN][FRAG nxt=60 off=0 M=1 id=X][DST2: nxt=44, L1 bytes]`.
- **F2** (offset L1/8, M=0, id X): `[IPv6 nxt=0][HBH nxt=44][FRAG nxt=60 off=L1/8 M=0 id=X][data…]`. Its data starts with the inner fragment header. Make F2 large (`> ~2 KB`) so that `m_cat` links it even if F1 sits in a cluster.
- After reassembly the head mbuf holds `[IPv6][HBH][DST2]`, so `m_len = 48 + L1`. `dest6_input` (`0x80c46d80`) needs no pullup and returns `nxt=44` with `off = 48 + L1`. The inner `frag6_input` then calls `m_pullup(56 + L1)`, which relocates in either of these cases:
  - F1 is a non-`M_EXT` pkthdr mbuf whose data sits after the `max_hdr` leading space. [INFERENCE] With FreeBSD `m_uiotombuf(…, align=max_hdr=16+60)` plus the 40-byte `M_PREPEND`, F1's data begins at `m+156`, so L1 = 40 gives `m+164+96 >= m+256`.
  - F1 is in a cluster (larger L1, up to 80).
  
  The attacker does not need the exact `max_hdr`: sweeping L1 over 8…80 covers every layout.
- The 8 bytes that the stale pointer reads as the inner fragment header lie **just past F1's original data**, inside the freed head buffer. For the non-`M_EXT` layout these are bytes 252–255 of the 256-byte mbuf item. That is leftover content from the item's previous use:
  - If they decode as non-atomic, `frag6_input` queues the new head with stale-but-intact src/dst and returns DONE. Nothing breaks, so the attempt can be repeated as often as needed.
  - Atomic needs `(offlg & 0xF9FF) == 0`. To get it, spray first: send many 100-byte raw IPv6 packets whose payload puts `3b 00 00 00` at mbuf bytes 252–255. They are processed and freed on the same CPU, which leaves the per-CPU `zone_mbuf` cache full of items carrying the pattern.
- **Result:** stale `nxt = 59`, then `rip6_input`, then `m_freem` of an already-freed mbuf. That is a **double free** into `zone_mbuf` (or into `zone_pack` for the cluster variant). Separately, the new head `X` leaks.

### Primitive and jailbreak value

A UMA double free puts the same item in the per-CPU bucket twice, so two later `m_get`/`m_getcl` calls return the **same** mbuf. That gives two live owners of one `struct mbuf`, and no reclaim lottery is involved even with Sony's randomised magazines: both copies are handed out eventually. Mbuf headers hold `m_data`, `m_len` and, for `M_EXT`, `m_ext.ext_buf` and `ext_free`/`ext_arg`. Making one owner a non-pkthdr small mbuf filled with sandbox data (data area `+0x20…`) and the other an `M_EXT` mbuf overlaps attacker bytes with `m_ext` fields. That is the usual route from an mbuf double free to arbitrary kernel read/write through socket-buffer reads and writes. `ext_free` calls are CFI-checked; `ext_buf`/`m_data` are not.
Open questions for the console:
- Whether Sony's UMA bucket path rejects duplicates. The free routine `0x80644f20` only checks a per-item trailing canary (`"bad canary (%s)"`) when that is enabled for the zone. I found no duplicate check, but I did not trace `0x80645cb0`.
- Whether IPv6 is enabled on `lo0`, i.e. that `ND6_IFF_IFDISABLED` (`ndi+0x14 & 8`) is clear.
- Whether pfil/ipfw hooks (`dword_83D86D14`) drop the traffic.

### Upstream status

Not an upstream bug. FreeBSD 11 never relocates here (`IP6_EXTHDR_CHECK`). FreeBSD 12+ re-derives `ip6` and sets `*mp = m`. Fix: move `ip6 = mtod(m, …)` after the pullup and write `*mp = m` on every return that hands the mbuf on (the atomic path).

---

## NI2: ND handlers with the same stale-pointer pattern (latent)

- `nd6_ra_input` (`0x8059a9b0`): `v4 = m->m_data` comes before `m_pullup(m, off+icmp6len)`. The options (`nd6_option_init(v4+off+16, …)`), the RA body and `ip6_src` are then read through `v4`. Upstream `nd6_rtr.c:209-213` re-derives it.
- `nd6_na_input` (`0x80c97a10`, `v6`) and the target-address read in `nd6_ns_input` (`0x80c96730`, `v6+off+8`) do the same. Note that `v19` *is* re-derived for the header checks.
- `icmp6_redirect_input` (`0x80a63710`) re-derives `_R13` and is fine.

**Why these are latent:**
- NS, NA and RA reject `M_FRAGMENTED` (byte `+0x1f & 0x10`), so reassembled packets are excluded.
- Fresh packets `<= 2047` bytes are coalesced, so they need no pullup.
- Packets `> 2047` bytes need `m_pullup(len > 136)`, and that fails (`len > MHLEN → bad`) without relocating.

No path both relocates and continues. Report only as hardening alongside NI1.

## NI3: IGMPv3 query uses the stale `ip` (upstream bug)

In `igmp_input` (`0x80b70010`), the second `m_pullup(iphlen + 12 + 4*nsrc)` result is reloaded only as the `igmp` pointer (`v21 + v11`). `igmp_input_v3_query` (`0x80b706a0`) still receives the old `_R14` and reads `ip->ip_dst` (the `in_allhosts` check). The relocating branch runs when `len == 136` (`nsrc = 26`, `iphlen = 20`) on a non-`M_EXT` head positioned at `m+120`, which `ip_mloopback`'s pullup produces. Impact: a 4-byte read of intact, freed data. Upstream stable/11–13 `igmp.c` has the same code; `main` re-derives `ip` (`igmp.c:1608`).

## NI4: policy notes

- `nd6_ra_input` accepts an RA whose source is the console's own link-local address, with hop limit 255 via `IPV6_UNICAST_HOPS`/`IPV6_HOPLIMIT` (the latter goes through the N5 bypass if needed). That lets the sandbox install default routers or prefixes on an interface that has `ND6_IFF_ACCEPT_RTADV`. The flag state is unknown for `lo0` and the LAN interface. Delivery is by multicast loop to `ff02::1`. Integrity/DoS only.
- `ni6_input` (`0x80a62f60`, type 139) is reachable from `::1` / link-local sources with no `icmp6_nodeinfo` check. It answers NOOP/SUPTYPES/FQDN (hostname of the matching prison)/NODEADDR. This discloses local addresses to the local sandbox only.

---

## Reachability matrix (what loopback actually delivers)

| Parser | Address | How WebKit feeds it | Gates |
|---|---|---|---|
| `ip6_input` + HBH (`0x80ad9ff0` / `0x80ada180`), `dest6_input`, `route6_input`, `frag6_input` | `0x80ad95a0`, `0x80c46d80`, `0x80ead910`, `0x80659ef0` | raw IPv6 proto 0 → `::1` (HBH first; arbitrary chain after) | N3 only. Sony drops non-local unicast (no forwarding); multicast is delivered without a membership check |
| `icmp6_input` | `0x80a61a30` | raw ICMPv6 (58), or the HBH chain with a self-computed checksum | none |
| MLD (`mld_input` `0x808b09f0`) | | HBH router-alert (value 0) + hop limit 1 + ICMPv6 130/131/143 | `hlim==1 && M_RTALERT_MLD` (`+0x1f & 8`), both satisfiable |
| NS/NA/RA | `0x80c96730` / `0x80c97a10` / `0x8059a9b0` | hop limit 255, link-local source; RA via multicast loop | RA needs `ACCEPT_RTADV` on rcvif; all reject `M_FRAGMENTED` |
| RS | `0x8059a9a0` | | stub: `m_freem` only |
| Redirect | `0x80a63710` | | needs source == current first-hop router for the destination (`0x809f8900` route check); the sandbox cannot spoof a non-local source, so **not reachable** |
| Node info | `0x80a62f60` | ICMPv6 139 from `::1` | none |
| `ip_input` / `ip_dooptions` / `ip_reass` | `0x80c58ce0` / `0x80a6c220` / `0x80eaf810` | raw IPv4 `IP_HDRINCL` → 127.0.0.1 | 127/8 only on the loopback ifp |
| `igmp_input` | `0x80b70010` | raw IGMP to 224.0.0.1, TTL 1, multicast loop | TTL 1 for non-DVMRP |
| `icmp_input` | `0x80ad3390` | raw ICMP | |
| TCP/UDP input + `tcp_dooptions` | `0x809e7b30` / `0x809ec600`, `0x80ca55f0`, `0x80649cb0` | normal sockets | |
| PPPoE (`0x80d99a40`), `ether_input` (`0x806f9560`) | | **Not loopable**: type-9 frames are sent with AF_UNSPEC, so `ether_output` does no `loop_copy` and `if_simloop` rejects AF_UNSPEC. LAN-side attacker only | |
| SCTP, IPsec, gif/encap, PIM | | No inetsw/inet6sw entries in 14.22 (protosw tables `0x82e378c0`, `0x827939c0` dumped) | not compiled in |

---

## Checked and looks safe (cleared)

| Area | Address | Notes |
|---|---|---|
| `ip6_input` header loop | `0x80ad95a0` | Rejects `pkthdr.len < off` each round; nesting limit 16; trims to `ip6_plen`; v4-mapped, loopback and multicast source checks |
| HBH / jumbo | `0x80ad9ff0`, `0x80ada180` | Pullup of `off+8*(len+1)` before parsing. PadN/unknown need hbhlen ≥ 2. Router alert ≥ 4 with olen==2. Jumbo ≥ 6, olen==4, rejected if `ip6_plen != 0`, duplicate, or ≤ 65535. Same as upstream |
| `ip6_unknown_opt` | `0x80ada3f0` | Reads `opt[0..1]` only |
| `dest6_input` | `0x80c46d80` | Upstream FreeBSD 13 shape (pullup of 2, then the full header; `dstoptlen < 2` / `olen+2 > remaining` → drop) |
| `route6_input` | `0x80ead910` | Only `segleft == 0` accepted; otherwise ICMP param prob. No RH0 processing |
| `frag6_input` (apart from NI1) | `0x80659ef0` | **SA-23:06 fix present**: `plen + offset` must be in `[48, 65583]` (`(x-65584) <= 0xFFFEFFFF` → drop). Per-fragment `unfrglen + off + len < 0x10000`. Overlaps drop the new fragment. Zero-length / non-multiple-of-8 rejected. Global and per-bucket limits. `ip6_deletefraghdr` copy clamped to the buffer |
| `icmp6_input` dispatch | `0x80a61a30` | Per-type minimum lengths (RA 16, NS/NA 24, redirect 40, NI 16/12). Echo reply rebuild bounded. Notify path (SA-20:31) already cleared in `finding-sweep-net.md` |
| `mld_input` v1/v2 | `0x808b09f0`, `0x808b20d0` | **SA-19:19 fix present**: sources read with `m_copydata` (`0x80c2b6e0`); `nsrc ≤ 256`; `icmp6len ≥ 28 + 16*nsrc`; v2 group query with sources and unspecified group dropped |
| `nd6_option_init` / `nd6_options` | `0x80b68c90` / `0x80b68cf0` | Zero length, `&len >= last` and overrun all wipe the array and return -1; at most 10 options; only types 1,2,4,5,14 and 3 (PI) recorded |
| RA prefix/MTU/lladdr | `0x8059a9b0` | PI needs `len==4`, `plen ≤ 128`, not multicast or link-local; MTU option `len==1`; lladdr length `(addrlen+9)&~7`. NS/NA/redirect use the same lladdr check |
| `ni6_input` helpers | `0x80a64170`, `0x80a64310`, `0x80a644f0` | `ni6_dnsmatch` bounds as upstream; `ni6_store_addrs` stops at `lenlim < 20`; reply ≤ MCLBYTES; FQDN subject `m_pulldown` guarded by an extra Sony "m_pulldown malfunction" panic check |
| `m_pulldown` | `0x804cc600` | **SA-19:22 fix present** (`n->m_next->m_len >= tlen` before the prepend-into-next shortcut) |
| `m_pullup`, `m_cat` | `0x80c2bec0`, `0x80c2bbf0` | Upstream semantics |
| `icmp6_error` | `0x80a61080` | Pullup of 40, multicast/unspecified checks, offset validated via `ip6_lasthdr` |
| `ip_input` | `0x80c58ce0` | hlen ≥ 20, `ip_len ≥ hlen`, trim; header re-read after every pullup |
| `ip_dooptions` | `0x80a6c220` | RR write `[off-1, off+3) ≤ optlen`. TS: `optlen ≥ 4`, `off ≥ 5`, TSANDADDR/PRESPEC `off+7 ≤ optlen`, overflow nibble. LSRR/SSRR refused (no `save_rte`) |
| `ip_reass` | `0x80eaf810` | Max 16 fragments per packet; length < `IP_MAXPACKET` checked; last-fragment `ipq_maxoff` consistency; front/back overlap trim with `m_adj`; zero-length fragments dropped |
| `icmp_input` | `0x80ad3390` | `icmplen ≥ 36`, `ihl ≥ 5`, `icmplen ≥ 4*ihl+16` before ctlinput; re-derives after `ip_stripoptions` + pullup; multicast inner destination ignored |
| `igmp_input` | `0x80b70010` | **SA-15:04 fix present** (`4*nsrc > 65523 - iphlen` → drop); checksum and TTL checks |
| `tcp_dooptions` | `0x809ec600` | `olen ≥ 2 && olen ≤ cnt`; exact lengths for MSS/WS/TS/SIG; SACK `(olen-2)%8==0`, not on SYN |
| `udp_input` / `udp6_input` | `0x80ca55f0` / `0x80649cb0` | Header pointer taken after the pullup |

## Leads (not verified)

1. **NI1 on a dev console.** Run the non-atomic variant first (spray bytes `00 01 00 00` so the stale header decodes as `off 0, M=1`). It is harmless and exercises the relocation; it is invisible from userland but can be checked with a kernel debugger or IPv6 statistics if available. Then run the atomic `nxt=59` variant and watch for a duplicate `zone_mbuf` item.
2. **Duplicate-free detection in Sony UMA:** trace `0x80645cb0` (the bucket push called from the free routine `0x80644f20`).
3. **`ACCEPT_RTADV` / `IFDISABLED` flags on `lo0` and the LAN interface:** read them from the 13.60 live RAM image (`ND_IFINFO` at `ifp+0x3b8 → +0x10`).
4. **ipfw/pfil:** `msg_ipfw_ouch…` shows ipfw is linked in; whether rules sit on `lo0`/IPv6 input is unknown.
