# Sony-only networking sweep (14.22): P2P UDP/TCP stack, Sony protosw entries, L2 socket types 7/9/12

2026-12-05 · static only (14.22 `kernel.elf`, Hex-Rays corpus `/tmp/kdec`, IDA DB at instruction level; functions that IDA has no `func_t` for were decompiled as address-range snippets). Addresses are unslid. No console, no network traffic.
Out of scope / already reported: F2 (so+0x448 partner), F4, F12, F13a, and wave-1 N1–N7 (`finding-sweep-net.md`). N3 (raw sockets + types 7/9/12 granted) and N4 (type-9 send) are prerequisites/background here and are not re-reported.

## Summary

| # | Finding | Class | Primitive | WebKit reach | Confidence | Jailbreak value |
|---|---|---|---|---|---|---|
| S1 | **P2P syncache keeps an unreferenced pointer to the listening inpcb** (`sc+0x98`); `syncache_respond` later write-locks it and follows `inp->inp_socket` after the listener was closed and freed | UAF (Sony-added field, no `in_pcbref`) | Lock/unlock + pointer chase on a freed 472-byte `tcp_inpcb` item. In-zone reuse: SYN-ACK built with another socket's identity (cross-process 4-byte comid-tag leak, foreign stats writes). Cross-cache reuse: attacker-controlled `so`/`inp` pointer chain that reaches 16-bit/64-bit stores at chosen addresses (`0x809c7c90`) | **Yes**: `socket(AF_INET, 10 /*SOCK_STREAM_P2P*/, 0)`, `listen`, one UDP datagram to `127.0.0.1:3658`, `close`, then a duplicate SYN or wait for the SYN-ACK retransmit timer | High (instruction-verified store, load and deref; no ref anywhere) | Medium if a cross-cache reclaim of a `tcp_inpcb` slab is achievable (zone created **without** `UMA_ZONE_NOFREE`); Low otherwise |
| S2 | Same path, valid listener: `syncache_timer` (holds the bucket mutex) write-locks the listen inp; `tcp_input` locks the listen inp first and then the bucket mutex | Lock-order reversal → ABBA deadlock | Softclock thread + netisr thread hang holding the bucket mutex and the listen inp; network stack and that softclock CPU's callouts stall | Yes (same setup; flood RSTs for the pending 4-tuples around the retransmit) | High that the reversal exists; winnability is timing | None (DoS) |
| S3 | P2P association delete walks the whole TCB list and `tcp_drop`s matching P2P connections, then reads `le_next` from an inpcb that `tcp_drop` may just have freed | Latent UAF read (list iteration after free) | 8-byte read of `inp_list.le_next` from a freed item; benign while UMA leaves freed items intact (tcbinfo WLOCK blocks same-zone reallocation) | Yes (type-10 connection in INP_SOCKREF state + ioctl `0x802464cc`) | High (instruction-verified) | None in practice |
| S4 | udp6 P2P receive path builds the source sockaddr with `sa_len = 32` but initialises only 30 bytes; 2 bytes of kernel stack go to the receiver's `recvfrom` address | Stack info leak | 2 bytes/packet of the input thread's stack | **No** (receiving needs an AF_INET6 P2P socket = cap 62); sender side reachable | High (instruction-verified) | None for WebKit |
| S5 | P2P input/send paths look up the per-process P2P entry under `0x83e2f260`, drop the mutex, and keep using the entry (pid at +0x10, key at +0x18, flag at +0x28) | UAF read race vs `bnet_process_exit` | Stale 16-byte key used for one HMAC/AES operation | Yes, but only against an exiting process | Medium (decompile) | None |

Logic issues (not memory-safety, listed for the report): L1 any process can retarget its P2P entry's UDP port (`ioctl 0x800264cf`, no validation) and thereby intercept `0xFF 0x8x`-prefixed UDP traffic to that port and send from that source port; L2 vport demux (`0x80c44b30`/`0x80c44bd0`) falls back to another pid's socket when the owner pid has none, so one process's per-proc P2P key can decrypt packets delivered to a different process's socket; L3 `tcp_usr_bind` on type 10 returns EINVAL for vport ≠ 3658 after the bind already succeeded and `tp+0x298` was written; L4 crypto: IV is one 32-bit random value replicated ×4, reused for every 1600-byte chunk, MAC is HMAC-SHA1 truncated to 32 bits.

**Top lead: S1.** It is the only new memory-safety bug in the Sony networking code that the sandbox can drive on demand, and it is Sony-only (upstream FreeBSD 11 syncache holds no listener pointer). The trigger is deterministic (duplicate SYN after re-listening on the port), needs no privilege and no remote peer. Its value hinges on reclaiming the freed `tcp_inpcb` slab page with controlled data; in-zone reuse alone gives only semantic confusion.

---

## 1. Protocol-switch inventory (14.22)

Domains present (scan of data for `struct domain`): `local` (AF 1), `route` (17), `internet` (2, `inetsw` 0x82e378c0..0x82e38160, 23×0x60), `internet6` (28, `inet6sw` 0x827939c0..0x82794140, 20×0x60). No Sony-specific domain. Spacer slots (proto 32767) have no static `pf_proto_register` caller.

Sony entries (pr_input / pr_ctloutput / pr_init / pr_usrreqs, CFI thunks resolved):

| Table | type/proto | pr_input | pr_ctloutput | pr_init | usrreqs | Notes |
|---|---|---|---|---|---|---|
| inetsw | 6 / 0 (`SOCK_DGRAM_P2P`) | `udp_input` 0x80ca55f0 | `ip_ctloutput` 0x80bc5ac0 | `udpp2p_inpcb` 0x80c45060 | 0x827a8c90 | own pcbinfo 0x83e2f270 ("udpp2p"), ppcb 32 B zone "udpp2pcb" |
| inetsw | 7 / 0 (ARP) | – | `ip_ctloutput` | 0x805f6b60 | 0x81cf9350 | pcbinfo 0x837339d0 |
| inetsw | 9 / 0 (raw Ethernet) | – (netisr 14 "bnetether" 0x80ee56a0) | `ip_ctloutput` | 0x80ee5350 | 0x82e4a0c0 | pcbinfo 0x84071f58 |
| inetsw | 12 / 0, 12 / 241 ("desc") | – | `ip_ctloutput` | 0x8096b5f0 | 0x824482c8 | pcbinfo 0x83bdd808 |
| inetsw | 10 / 6 (`SOCK_STREAM_P2P`) | `tcp_input` 0x809e7b10 | `tcp_ctloutput` | – | **tcp_usrreqs** 0x8278ddf0 | TCP with Sony hooks, inpcbs in `tcbinfo` |
| inet6sw | 6 / 0 | `udp6_input` 0x80649cb0 | `ip6_ctloutput` | – | 0x8242a450 | shares pcbinfo 0x83e2f270 (INP_IPV6) |
| inet6sw | 10 / 6 | `tcp6_input` | `tcp_ctloutput` | – | tcp6 0x8278dec8 | |

udpp2p usrreqs: attach 0x80c452a0, bind 0x80c45360 (→ 0x80c41d70), connect 0x80c45460 (→ 0x80c42280), control 0x80c45550, detach 0x80c45ab0, disconnect 0x80c45b30, peeraddr 0x80c45c10, send 0x80c45ca0, shutdown 0x80c46360, sockaddr 0x80c463a0, close 0x80c46430, abort 0x80c45210; sosend/soreceive generic. Types 7/9/12 attach with `in_pcballoc` into their own pcbinfo, so `ip_ctloutput` on them operates on a real inpcb (no type confusion).

**Creation gates** (`sys_socket` 0x80738910 → `socreate` 0x807100f0):
- `0x80e63080` AF gate denies only "no-network" creds (`cred+0x6f & 0x20` and `cred+0x82 < 0`); WebKit passes (wave 1).
- `socreate` 0x8071012a..0x8071014d: `call 0x80e62f80` (cap 62); `cmp r14d,1Ch` (AF_INET6); `cmp r13d,6` / `cmp r13d,0Ah` → EPROTOTYPE. **AF_INET types 6 and 10 have no gate**; AF_INET6 types 6/10 need cap 62 (WebKit fails).
- udpp2p `pru_attach` 0x80c452a0, `tcp_usr_attach` 0x80ae8460 (type 10 only sets `tp+0x3c |= 4`), `tcp_usr_listen` 0x80ae8c50: no priv/cap/authid check. The only P2P gate in TCP is `0x80c42f60` (comid registered **and** type 1 → errno 160), which never fires for type 10.
- Types 7/9/12: `priv_check(497)`, granted to every un-jailed cred (N3).

**Input reachability from the sandbox.** Every unicast UDP datagram goes through `udp_input` → `0x80c44300` (UDP P2P) and then `0x80c44ed0` (TCP-over-P2P) before the normal pcb lookup (`/udp_input` snippet lines ~300–315; broadcast/multicast only for dport 3658). WebKit reaches both with an ordinary `AF_INET SOCK_DGRAM` `sendto(127.0.0.1:3658, …)`; no raw socket is needed. IPv6 equivalent: `udp6_input` 0x8064a5a5 `cmp word [r13+2],4A0Eh` → `0x80807650`. Types 7/9/12 have no loopback-injectable input: t9 send picks the first ifp with `(flags & 0x1000019) == 0x1000001` (excludes lo0) and uses AF_UNSPEC (no simloop); t9 receive is netisr 14 (LAN frames); t7 receive is `0x805f6c10` from `arpintr`; t12 has no input (control returns EOPNOTSUPP, send drops).

## 2. P2P data structures (recovered)

- **Per-process entry** (0x80 B, `malloc(0x80, 0x82e3cb40, M_WAITOK|M_ZERO)` in `0x80c419a0`, created by `bnet_process_exec_end` 0x80651ef0, freed by `bnet_process_exit` 0x80651f60 → `0x80c41a80`), global list `0x83e2f240` / mutex `0x83e2f260`: +0x10 pid, +0x14 UDP port (default 0x4a0e = 3658), +0x18 key[16], +0x28 key-valid flag, +0x30 udp association list + mutex +0x50, +0x58 udp6 list + mutex +0x78.
- **Association** (0x48 B, M_PCB 0x81d0e650): +0x10 pid, +0x16 port, +0x18 IPv4 addr, +0x24 key[16], +0x34 local port, +0x38 refcount, +0x3c flag, +0x40 id. Added `0x80c42a90`, looked up `0x80c42c10` (returns a **copy** when a buffer is passed, else returns with the per-entry mutex held), removed `0x80c42e40`.
- **comid entry** (0x28 B): list `0x83e2f380` / mutex `0x83e2f378`, +0x10 pid, +0x14 HMAC-SHA1(user 16 B) digest. Readers copy 0x28 bytes under the mutex (`0x80c43040`, `0x80c45ca0`, `0x80c43e40`).
- **udpp2pcb** (32 B): +0 inp, +0x18 remote vport, +0x1a local vport, +0x1c pid.
- **Wire format**: `0xFF`, flags (bit7 required; bit6 = 1-byte vports; bit5 = 4-byte comid tag; low nibble 3 plain / 4 enc / 5 MAC / 6 enc+MAC for UDP, 7..10 the same for TCP-over-P2P), vports (UDP only), optional tag, then (IV 4 B ×4 replicated) (MAC 4 B) payload.

## S1. P2P syncache stores an unreferenced listener inpcb (UAF)

## ✅ S1 CONFIRMED EXPLOITABLE ON-CONSOLE + RECLAIM WALL CRACKED (14.00, 2026-12-05)

`poc/net_s1_mag.js` from the WebKit sandbox: `recv2=26` — a SYN-ACK is reflected to our UDP port **after the P2P listener is closed and freed**, i.e. `syncache_respond` dereferenced the stale `sc+0x98` and it pointed at a live reused `tcp_inpcb`. The SYN-injection trigger works first try (`recv1=26`, a real `ff87…6012` SYN|ACK). Only gate before the send is `inp_socket (inp+0x58) != 0` (`0x80c43e40`), so the oracle is clean: `recv2>0` ⇔ freed slot reused by a live pcb.

**The reclaim wall is broken.** Every prior reclaim attempt (F6/F7/NI1) failed because they freed **one** object: Sony's per-CPU UMA magazine only *serves* the magazine to allocs when its count ≥ **watermark**, and the 0x1d8 `tcp_inpcb` zone has **cap 8 / watermark 6** (table `0x81d01f50`). A single free (count 1 < 6) is never handed back regardless of spray. **Working recipe (deterministic same-address reclaim):** (1) drain the allocbucket (~14 kept-open allocs); (2) free the target **plus ~7 filler pcbs together** so the magazine hits 8 ≥ wm; (3) alloc ~20 → the magazine swaps into the allocbucket and is popped LIFO, returning the target's slot. `in_pcbfree` (`0x80584e50` → `0x804b15c0`) is an **immediate** same-CPU free (no epoch/SMR deferral), so step 3 lands on our CPU.

**Next → kernel R/W:** cross-cache the freed inpcb slot with attacker bytes (free its whole slab page, reclaim via a controllable same-page allocation) + the F12 KASLR/heap leak to forge a fake inpcb → the documented path `0x80c43e40 → 0x80c464c0 → 0x809c7c90` gives a `curthread` leak (CAS on the fake lock word) + a 16-bit write-what-where and 64-bit add → bootstrap arbitrary R/W → patch `ucred` → jailbreak.

**Where.** `syncache_add` 0x8054a720, `syncache_respond` 0x8054b310, `syncache_timer` 0x8054b9a0, `0x80c43e20` → `0x80c43e40`.

**Store, no reference.** `syncache_add` reads `tp->t_inpcb`, drops the listen inp lock (as upstream does), and later stores the raw pointer into the new entry:
```
8054a80e: mov  r8, [r12+30h]          ; r12 = listen tcpcb; tp->t_inpcb
8054a84c: mov  [rbp+var_148], r8
8054a813: add  r14, 180h               ; &inp->inp_lock
8054a859: call _rw_wunlock_cookie      ; INP_WUNLOCK(listen inp)
...
8054abd0: mov  [r14+98h], rsi          ; sc+0x98 = listen inp   (rsi = [rbp+var_148]); no refcount op anywhere
8054abbd: mov  [r14+0A0h], edi         ; sc+0xa0 = tp+0x21c flags (bit 0x1000 = P2P)
8054abd7: mov  [r14+0A4h], dx / 8054abc4: [r14+0A6h] = tp+0x298 ; P2P ports
```
`syncache_free` (0x805491d0) releases `sc_ipopts` (+0x58) and `crfree(sc+0x88)` only; nothing releases or clears +0x98. No function other than the standard ones (`tcp_sc_head`, `syncache_chkrst`, `_badack` 0x80549390, `_unreach` 0x80549450, `_expand`, `_add`) touches the syncache hash, so entries are never purged when a listener closes (same as upstream FreeBSD 11, where entries carry no listener pointer).

**Use.** `syncache_respond`, IPv4 P2P branch (IPv6 branch is identical at 0x8054b82a..0x8054b857 → 0x808071c0):
```
8054b65c: test byte ptr [r14+0A1h], 10h   ; sc+0xa0 & 0x1000 (P2P)
8054b664: jnz  8054b72c
8054b73b: xor  ecx, ecx                   ; ro = NULL
8054b76c: mov  r8, [r14+98h]              ; stale listener inp
8054b785: call 0x80c43e20                 ; push 0 (a8 = "lock not held") → 0x80c43e40
80c43e73: test r8, r8                     ; only check: inp != NULL
80c43e7c: cmp  [rbp+arg_8], 0 ; jnz
80c43e9a: lea  rdi, [r12+180h] ; call __rw_wlock_hard     ; INP_WLOCK(stale inp)
80c43ec5: mov  r12, [r12+58h]             ; so = inp->inp_socket
80c43eca: test r12, r12 ; jz bail
...      (comid lookup by [so+498h] pid, per-proc entry by pid, association copy, 0x80c43110 encrypt)
80c4425d: mov  rsi, [r12+18h]             ; so->so_pcb
80c44285: call 0x80c464c0                 ; build UDP/IP, stats on so, ip_output(m, 0, ro, 0, 0, so->so_pcb)
80c442a6: add  rdi, 180h ; call _rw_wunlock_cookie
```
Callers of `syncache_respond`: `syncache_add` 0x8054aac8 (duplicate SYN, bucket mutex held) and 0x8054aeb0 (new entry), and `syncache_timer` 0x8054bad7 (every SYN-ACK retransmit, bucket mutex held).

**Lifetime.** Closing the listener: `tcp_usr_close` → `tcp_close` (state LISTEN) → `sofree` → `tcp_usr_detach` 0x80ae8ad0 → `tcp_detach` 0x80aeb990: not TIMEWAIT and `t_state <= 1` → `tcp_discardcb`, `in_pcbdetach` (sets `inp_socket = NULL`), `in_pcbfree` 0x80584e50 → `uma_zfree(tcp_inpcb)`. The `tcp_inpcb` zone is created by `tcp_init` with `push 2; push 0; push 0; push j_tcpinp` → `in_pcbinfo_init(..., init=tcpinp, fini=NULL, flags=0, hashfields=2)` (0x80ceb782..0x80ceb789; `uma_zcreate("tcp_inpcb", 0x1d8, …, align 7, flags)` at 0x8058332a). Flags 0 means **no `UMA_ZONE_NOFREE`**, so slab pages can be returned to the VM.

**Reachability (WebKit), every gate:**
1. `socket(AF_INET, 10, 0)`: AF gate passes; socreate's cap-62 check is AF_INET6-only (above). `tcp_usr_attach` has no gate.
2. `bind(127.0.0.1:P)`, `listen()`: `tcp_usr_listen` 0x80ae8d8b `cmp word [r13+4],0Ah` → 0x80ae8da2 `mov word [r14+298h],4A0Eh` (if 0), 0x80ae8db5 `or eax,1000h` → listener is P2P. No privilege.
3. SYN injection with an ordinary UDP socket: `sendto(127.0.0.1:3658, "\xFF\x87" + 20-byte TCP SYN(dport=P, sport≠P))`.
   - `udp_input` → `0x80c44300`: mode `(0x87&0xF)-3 = 4 > 3` → returns false (unless a udpp2p socket on 3658 matches only the second, flag-16 loop; to avoid that, bind with `sin_zero = X` so that `tp+0x298 = X` (L3) and send to port X).
   - → `0x80c44ed0`: `byte0 == 0xFF`, `flags&0x80`, `(flags&0xF) ∈ 7..10` → `0x809e95c0` with no association (`a7 == 0` allowed for mode 7).
   - `0x809e95c0`: `0x80c43860` mode 7 = `m_dup` + `m_adj`; `m_pullup(20)`; `in_pcblookup(tcbinfo, WILDCARD|RLOCKPCB)` finds the listener; checks `[rbx+21Ch] & 0x1000` (0x809e97cd) and `[rbx+298h] == port` (0x809e97db; port normalised through `0x80c41cb0`); synthesises an IPv4 header; `tcp_input_internal(&m, 20, udp_sport)` (0x809e9983).
   - The TCP checksum is effectively not checked: loopback marks the UDP mbuf `CSUM_DATA_VALID|CSUM_PSEUDO_HDR`, and the pkthdr is copied into the inner mbuf by `m_dup_pkthdr`. WebKit can also compute it.
   - `tcp_input_internal` locks listeners with `INPLOOKUP_WLOCKPCB` (`v61 = v164 | 4`) → `syncache_add(..., a9 = udp_sport)`. The SYN-ACK is encapsulated back to `127.0.0.1:udp_sport`, which serves as a beacon.
4. `close(listener)` → inp freed.
5. Trigger the use, either way:
   - (a) wait for the retransmit (`syncache_timer`; backoff table 0x81cda430 = {1,1,2,2,4,…} × hz; rexmt limit runtime-set, default 3), or
   - (b) **on demand**: `listen()` a new socket L2 on port P and resend the same SYN 4-tuple. `syncache_add(L2)` finds the old entry (4-tuple compare at +0x14, 0x28 bytes) and calls `syncache_respond(sc)`, which uses `sc+0x98 = L1`. Repeatable for each duplicate SYN.

**Primitive.**
- *No reuse:* lock word in the freed item is still a valid unlocked rwlock and `inp_socket` is NULL, so 0x80c43eca bails. Silent.
- *In-zone reuse* (any new TCP socket, from any process, gets the item): the timer thread locks that live inp, takes its `so`, and:
  - looks up **that owner's** comid by `so+0x498`; if present, the first 4 bytes of the owner's comid HMAC digest are copied into the cleartext P2P header (`flags |= 0x20`; `0x80c43e40` → bcopy `&v61`, 4) and sent to the attacker's UDP port. This is a cross-process tag disclosure.
  - picks that owner's association key for `(sc faddr, fport)` when the stale listener requested enc/MAC (flags are copied from the attacker's L1).
  - runs Sony socket statistics on the victim socket (`0x809c7c90`).
  - `ip_output` with the victim inp.
  - No memory corruption.
- *Cross-cache reuse* (the page of the freed item reclaimed by attacker-controlled data):
  - `rw_wlock` on a fake lock word: if it is 1 (unlocked), the CAS stores `curthread` into attacker memory, a kernel thread-pointer leak.
  - `[fake+0x58]` = fake `so` → `[so+0x18]` = fake `inp2` → `0x80c464c0` reads `inp2+0x30/+0x58/+0x6c/+0x75/+0x100` and calls `0x809c7c90(so2 = [inp2+0x58], dst, uh_dport, [[inp2+0x30]+0x18], len)`, which, when `byte[so2+0x4f0] & 1`, performs:
    - `or [so2+0x4f8], 1<<h`
    - `mov word [so2+0x4fe], uh_dport` (attacker's UDP source port, 16-bit controlled)
    - `mov word [so2+0x502], vport` (controlled)
    - `add qword [so2+0x530], len`
    - an update of `[so2+0x510]`
    - `inc dword [so2+0x504]`

  That is a 16-bit write-what-where (condition: bit 0 of the byte 14 below the target is set) plus 64-bit add. It needs a kernel address for the fake objects (F12 leaks heap/stack pointers) and a reclaim of a `tcp_inpcb` slab page, which is non-deterministic.

**Upstream status.** Sony-only. FreeBSD 11's `struct syncache` has no listener pointer, and `syncache_respond` uses only `sc` fields.

**Fix.** Take `in_pcbref()` when storing `sc+0x98` and `in_pcbrele()` in `syncache_free` (and drop the entry if `INP_DROPPED`), or copy the needed listener data into the entry instead of keeping the pointer. Also call `0x80c43e40` without re-locking the inp under the bucket mutex (see S2).

## S2. Lock-order reversal: syncache bucket mutex → listen inp (deadlock)

- `syncache_init` (`tcp_sc_head` 0x80548cb0): `_callout_init_lock(bucket+0x30, bucket+0 /*sch_mtx*/, 0)`, so `syncache_timer` runs with the bucket mutex held. It then calls `syncache_respond` → `0x80c43e40` → `__rw_wlock_hard(inp+0x180)` (0x80c43e9a). This is order **bucket → inp**. The duplicate-SYN call at 0x8054aac8 is also made with the bucket mutex held (`_mtx_unlock_flags(v102)` comes after).
- `tcp_input_internal` looks up listeners with `INPLOOKUP_WLOCKPCB` and, with the inp still write-locked, calls:
  - `syncache_chkrst` (RST; locks the bucket at 0x80548f70+0x31)
  - `syncache_badack` 0x80549390 (SYN|ACK)
  - `syncache_expand` (ACK; bucket lock at 0x80549540 line 173)

  This is order **inp → bucket**.
- Interleaving: the softclock thread holds bucket B and is between respond calls; the netisr thread write-locks L for a RST/ACK whose 4-tuple hashes to B and blocks on B; the softclock thread then blocks on L. Both threads hang forever. The listen inp, bucket B, the loopback netisr and every callout on that softclock CPU stop.
- Driving it from WebKit: S1 steps 1–3 with many distinct SYN 4-tuples, then a sustained flood of RSTs carrying wrong sequence numbers (`syncache_chkrst` ignores those, so the entries persist) for the same 4-tuples, timed around the retransmit instants. The listener stays open; no UAF is needed.
- Verdict: real LOR; DoS only; winnability is timing-dependent (not measured).

## S3. Association purge walks the TCB list after `tcp_drop` may free the element

`0x80c42e40` (association free; reached from ioctls 0x802464cc/0x802464c8/0x200064c8 and from process exit) calls `0x80ced030(assoc+0x14)`:
```
80ced048: call __rw_wlock_hard (tcbinfo)
80ced060: lea r14,[r15+180h] ; call __rw_wlock_hard        ; INP_WLOCK(i)
80ced083: test byte [rdi+21Dh],10h                         ; P2P tcpcb
80ced090: mov eax,[rax+0D4h] ; cmp eax,[rbx+4]             ; faddr == assoc addr
80ced09b: movzx eax,word [rdi+29Ah] ; cmp ax,[rbx+2]       ; P2P peer port
80ced0ad: call 0x80cecd30 (tcp_drop, ECONNRESET)
80ced0b5: jz 80ced0cc                                       ; NULL → inp was freed and unlocked
80ced0cc: mov r15,[r15+20h]                                 ; i = i->inp_list.le_next  (read from freed inp)
```
`tcp_drop` returns NULL when `tcp_close` handled an `INP_SOCKREF` connection: `sofree` → `tcp_usr_detach` (which handles the owned tcbinfo lock) → `in_pcbfree`. The walker then dereferences the freed item. Because the walker holds the tcbinfo WLOCK, `tcp_usr_attach`/`in_pcballoc` cannot reallocate from the zone meanwhile, and UMA does not scribble freed items. Practically benign. It should be `LIST_FOREACH_SAFE`.

Reachable by WebKit: P2P TCP connection to 127.0.0.1 (S1 setup + type-10 connect), close the socket while the connection is still alive (INP_SOCKREF), then add/delete an association for 127.0.0.1:3658 via ioctls on a udpp2p socket.

## S4. udp6 P2P receive: 2 bytes of stack in the source address

`0x80807650` (udp6 P2P demux, called from `udp6_input` 0x8064a5ee with a 28-byte `sockaddr_in6` at `rbp-0x4c`):
```
80807698: movzx edx, byte ptr [r15]        ; sa_len (28)
8080769c: lea   rdi, [rbp+var_60]
808076a3: call  0x80460ce0                 ; bcopy 28 B → var_60..var_45
808076b8: mov   [rbp+var_60], 20h          ; sa_len := 32
80807b11: mov   [rbp+var_44], cx           ; vport at +28 (2 bytes)
          ; var_42..var_41 (+30,+31) never written in the function
80807ba9: lea   rcx, [rbp+var_60]          ; → 0x80807dd0 → sbappendaddr(..., asa=var_60, ...)
```
`sbappendaddr` (0x80b2ff00) copies `sa_len` = 32 bytes into the MT_SONAME mbuf, and `recvfrom` returns them, 2 of which are uninitialised. The IPv4 twin (`udp_input` `v133`) is `bzero`'d with `sa_len = 16`, so it is clean. Only processes with cap 62 can own the receiving AF_INET6 P2P socket, so WebKit cannot read it. Low.

## S5. Per-process entry used after the global mutex is dropped

`0x80c44300` (UDP P2P input), `0x80c44ed0` (TCP-over-P2P input), `0x80c45ca0` (send), `0x80c43e40` (TCP output), and the per-port helpers `0x80c41c50`/`0x80c41cb0`/`0x80c41d10` all follow the same pattern: find the entry under `0x83e2f260`, unlock, keep the pointer. Later uses:
- read pid (+0x10)
- the key at +0x18 becomes the AES/HMAC key in `0x80c44cc0` → `0x80c43860` / `0x809e95c0`
- port (+0x14) in `0x80c464c0`

`0x80c41a80` (process exit) unlinks under the same mutex and frees immediately. The input side runs in netisr context, so it can race the exit of the entry's owner. The effect is a 16-byte key read from freed memory, and possibly a lock taken on a freed mutex (`0x80c42c10` locks `entry+0x50`). For the curproc paths (ioctl, send) the race is closed by `thread_single(SINGLE_EXIT)`. Low.

---

## Leads (not verified)

1. **S1 cross-cache feasibility.** The value of S1 depends on reclaiming a `tcp_inpcb` page (8 items/4 KiB slab, zone flags 0). Things to check:
   - Whether Sony's UMA ever returns keg pages, and under what pressure. N5's unclamped rcvbuf and N4's control-mbuf leak are candidate pressure sources.
   - Which allocator WebKit can use to land controlled 4 KiB data on the freed page.
   - The 13.60 live RAM capture could show `tcp_inpcb` keg/slab state.
2. **bnetether receive** (0x80ee56a0) copies 46 bytes from `m_data - 14` into the per-socket source address with no `m_len` check. Frames with < 32 payload bytes would leak stale mbuf bytes to type-9 sockets (proto 0 = all ethertypes). LAN-originated only (no loopback path), and the netisr-14 dispatcher was not located.
3. **L2 key confusion.** With a spoofed source (raw IP_HDRINCL via N3), an association's per-process key may decrypt packets delivered to another pid's socket (`0x80c44cc0` with `a7 = owner entry`, pcb from the cross-pid fallback). In mode 4 (encrypt-only) this would be a decryption oracle for another process's P2P key. Needs a victim association; logic, not memory.

## Checked and looks safe (cleared)

| Area | Address | Notes |
|---|---|---|
| UDP P2P header parse | `0x80c44300` | `pkthdr.len-10 >= off` before the 2 header bytes; remaining length is `(u16)(len-off-10)` (truncation only shrinks); vport fields need `>=2`/`>=4`; tag needs `off+4 <= pkthdr.len`; every read is `m_copydata` within `pkthdr.len`. |
| Decrypt/verify | `0x80c43860` | IV/MAC reads are length-checked (unsigned); HMAC walk over the chain is bounded by remaining and `m_len`; output chunks ≤1600 B into pkthdr mbuf (cluster if ≥137, MHLEN=136) / mbuf (cluster if ≥225, MLEN=224) / 2 KiB cluster; MCLGET failure checked; `pkthdr.len` set to the total. |
| AES-CBC primitives | `0x80e1a100` (dec), `0x80803ce0` (enc) | Full blocks plus a residual XOR with E(last block) of exactly `len` bytes: no rounding past `m_len`. FPU save area 0x610 B on stack, bounded. |
| Encrypt/encap | `0x80c43110`, `0x80c45ca0`, `0x80c43e40`, `0x80c464c0` | Leading-space calc matches M_LEADINGSPACE (M_RDONLY/M_EXT refcnt/M_PKTHDR→m+0x78); headroom = max_linkhdr+28+{4,6}(+4) matches header writes at [28..34+4); `M_PREPEND` fallback; UDP length > 0xFFFF rejected; comid copy 0x28 B into a 0x28-B stack span. |
| TCP-over-P2P input | `0x809e95c0` (v4), `0x809e9190` (v6) | `m_pullup(20)`; IP/IPv6 header synthesised in checked leading space or `M_PREPEND`; `ip_len`/`ip6_plen` cannot exceed 16 bits for UDP-carried payloads; inp lock released before `tcp_input`. |
| Tag compare | `0x80c43040`, `0x808070f0` | 0x28-B copy under mutex, `memcmp` length 4. |
| Association/comid lists | `0x80c42a90`, `0x80c42c10`, `0x80c42d90`, `0x80c42e40`, `0x80c44900`, `0x80c425f0`, `0x80c46660` | Lookups copy (0x48/0x50 B) into adequately sized stack buffers under the list mutex; frees happen under the same mutex plus an `ipi_hash_lock` wlock/unlock barrier; refcount (+0x38) changes under the mutex. |
| udpp2p pcb lifetime | attach `0x80c452a0`, detach `0x80c45ab0`, close/abort/disconnect | ppcb freed under pcbinfo WLOCK; input walks and delivery (`0x80c44cc0` → `sbappendaddr`) run under pcbinfo RLOCK, so `so`/`inp`/ppcb are stable. |
| udpp2p ioctls (`pru_control`) | `0x80c45550` | All data sizes come from the ioctl encoding (2/16/36 B); every offset used is inside them; per-proc entry must exist (else ENOSPC); default → `in_control`. |
| bind/connect vport | `0x80c41d70`, `0x80c42280` | `sa_len == 16`, AF_INET, port ≠ 0, non-multicast; privileged vports (≥0x8000) need cap 62 or `so+0xb & 2`; conflicts checked under hash lock. |
| sockaddr/peeraddr | `0x80c463a0`, `0x80c45c10` | `malloc(16, M_SONAME, M_WAITOK\|M_ZERO)`. |
| Type 7 ARP socket | attach `0x805f6de0`, control `0x805f6ec0`, recv `0x805f6c10` | `arprequest(ifp, data+20, data+36, LLADDR)` with fixed-size ioctl data; receive is `m_copypacket` per socket under pcbinfo rlock. Spoofing only (N3/N4). |
| Type 12 desc socket | `0x8096b6a0`/`780`/`790`/`800` | Control EOPNOTSUPP, send drops; detach for proto 241 unregisters netcontrol slots (wave 1). |
| `ip_ctloutput` on Sony types | `0x80bc5ac0` | Sockets carry real inpcbs (`in_pcballoc` into their own pcbinfo, `inp_vflag` set); multicast options refuse non-DGRAM/RAW types. |

## Suggested console checks (non-destructive first)

1. `socket(AF_INET, 10, 0)` and `socket(AF_INET, 6, 0)` from the WebKit payload: expect fds. `socket(AF_INET6, 6, 0)` should give EPROTOTYPE (41).
2. S1 steps 1–3 only (listener stays open). A UDP `recvfrom` on the sender socket should return a 0xFF-prefixed SYN-ACK. This confirms the P2P syncache path is live.
3. S1 step 4+5b once (close, re-listen, duplicate SYN). Without reuse this should be silent; a returned SYN-ACK whose P2P header carries flag 0x20 and a 4-byte tag would show in-zone reuse by another process's socket.
