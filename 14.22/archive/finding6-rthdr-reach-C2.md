# Finding 6 reclaim: can a NON-priv IPv6 setsockopt land a 2047–4094-byte user-content malloc?

2026-12-02 · Static RE (Sony HackerOne, read-only, implement nothing). Addresses are **unslid link
addresses** (base `0xffffffff80210000`); short `0x808…` = `0xffffffff808…`. Verified with capstone
5.x directly against `14.22/kernel.elf` and `13.60/kernel.elf` (parsing PT_LOAD headers); no 14.00
text on disk. Every number below was read from the binaries in this session, not carried over.

---

## CONCLUSION (first)

**NO. The WebKit sandbox (app authid, no system capability) CANNOT produce a 2047–4094-byte,
user-content `malloc` through IPv6 socket options.** The freed 0x840 (2112-byte) EOP lives in the
**"4096" general-kmem zone** (kz_size 4094, serves requests 2047–4094); to reclaim it you need a
non-priv, user-content `malloc` in that range. The IPv6 option family cannot deliver one, on two
independent, firmware-stable grounds:

1. **The only non-priv ext-header option, `IPV6_RTHDR` / `IPV6_2292RTHDR`, is hard-capped at
   `malloc(2040)` by an EVEN-length + type-0 rule enforced AT STORE TIME** — one bucket short of the
   EOP. Its max lands in the **"2048" zone** (kz_size 2046), never aliasing the EOP.
2. **The IPv6 options that DO reach 2048 (`HOPOPTS`/`DSTOPTS`/`RTHDRDSTOPTS`), which would land in the
   "4096" zone, are all priv-gated behind `priv_check_cred(cred, 0x1f9 = PRIV_NETINET_SETHDROPTS)`** —
   and WebKit's cred (ordinary app authid, no system capability, console-confirmed) is expected to
   fail that check. So does `NEXTHOP` (also 0x1f9-gated; this corrects the prior report, which listed
   NEXTHOP as non-priv — see §2).

The decisive, newly-pinned fact answering the parent's exact question: RTHDR's type-0 **even-length**
constraint is the thing that kills it. Without that one check, `ip6r_len = 255` would give
`len = 256*8 = 2048 → "4096" zone` and alias the EOP. With it, max even `ip6r_len = 254 →
len = 2040 → "2048" zone`. The only achievable RTHDR length in the 2047–4094 window would be exactly
2048 (lengths must be multiples of 8), and 2048 requires the rejected odd `ip6r_len = 255`. **RTHDR
therefore can never reach the 4096 zone — not "misses by a hair," but structurally impossible.**

**Highest-value next step (deliverable 4 / §4):** the whole question flips on one on-console probe —
does `setsockopt(IPPROTO_IPV6, IPV6_HOPOPTS or IPV6_DSTOPTS, buf, 2048)` return `EPERM` from WebKit?
If it is denied (expected), IPv6 is a dead end and a reclaim object must come from elsewhere. If it
unexpectedly **succeeds**, you have a perfect 2048-byte, verbatim-user-content, "4096"-zone reclaim
buffer and the reclaim problem is solved outright.

---

## 1. RTHDR store path — full disassembly (deliverable 1)

`ip6_setpktopt` @ **0x808419e0** (14.22) / **0x808467f0** (13.60). Dispatch is two outlined jump
tables (decoded from the ELF this session):

- Table A @ `0xffffffff8195b6bc` (optnames 0x13–0x18, the `cmsg && sticky` path)
- Table B @ `0xffffffff8195b608` (optnames 0x13–0x3f, the `sticky || cmsg` path = setsockopt)

Both tables route **optname 0x18 (2292RTHDR)** and **0x33 (RTHDR)** to the same handler at
**0x80841bc2**. That handler, disassembled in full (14.22):

```asm
80841bc2: test edx,edx                 ; len == 0 ?
80841bc4: je   80841e0c                 ;  -> ip6_clearpktopts(opt,0x33), returns (clear slot)
80841bca: cmp  edx,4                    ; len < sizeof(ip6_rthdr)=4 ?
80841bcd: jb   80841f11                 ;  -> EINVAL (0x16)
80841bd3: movzx edi,byte [rsi+1]        ; edi = ip6r_len            (Hdr-Ext-Len byte, 0..255)
80841bd7: lea  eax,[rdi*8+8]            ; eax = (ip6r_len+1)*8      (REQUIRED total length)
80841bde: cmp  edx,eax                  ; len == (ip6r_len+1)*8 ?
80841be0: jne  80841f11                 ;  -> EINVAL
80841be6: test dil,1                    ; *** EVEN CHECK ***  ip6r_len & 1
80841bea: jne  80841f11                 ;  -> EINVAL  (odd ip6r_len rejected)
80841bf0: test dil,dil                  ; ip6r_len == 0 ?
80841bf3: je   80841f11                 ;  -> EINVAL
80841bf9: cmp  byte [rsi+2],0           ; *** TYPE-0 CHECK ***  ip6r_type == 0 ?
80841bfd: jne  80841f11                 ;  -> EINVAL  (only routing type 0 accepted)
80841c03: movzx r8d,byte [rsi+3]        ; r8 = ip6r_segleft
80841c08: shr  edi,1                    ; edi = ip6r_len/2
80841c0f: cmp  edi,r8d                  ; segleft == ip6r_len/2 ?
80841c12: jne  80841f16                 ;  -> EINVAL
80841c1b: mov  rdi,rcx
80841c1e: mov  esi,0x33
80841c29: call 80841 3f0 (clearpktopts) ; ip6_clearpktopts(opt, 0x33)  (free previous rthdr)
80841c3d: mov  rdi,r14  (= len)
80841c40: call 80e34bd0 (malloc)        ; malloc(len, M_IP6OPT, M_WAITOK=1)
80841c45: mov  [r15+0x70],rax           ; opt->ip6po_rthdr = p        (store slot +0x70)
80841c4c: jne  80841fdd                 ;  -> bcopy(buf, p, len)   (0x80461810, VERBATIM user bytes)
```

Answers to the four sub-questions:

- **priv_check?** **NONE.** The handler begins directly at the length test; there is no
  `priv_check_cred` on the RTHDR path (contrast HOPOPTS/DSTOPTS/NEXTHOP, §2). RTHDR is reachable by an
  unprivileged socket.
- **EVEN-length / type-0 constraint enforced AT STORE TIME?** **YES, both, in the setsockopt store
  path itself** (not deferred to send time): `test dil,1; jne EINVAL` (0x80841be6) forces `ip6r_len`
  even, and `cmp byte[rsi+2],0; jne EINVAL` (0x80841bf9) forces `ip6r_type == 0`. A `segleft ==
  ip6r_len/2` check follows. These are the stock FreeBSD `ip6_setpktopt` IPV6_RTHDR TYPE_0 validators,
  present and executed before the `malloc`.
- **Exact maximum `len` (= malloc size) for a non-priv caller:** `len = (ip6r_len + 1) * 8` with
  `ip6r_len` **even, non-zero, ≤ 255** ⇒ max even `ip6r_len = 254` ⇒ **max `len` = 2040 bytes**
  (`malloc(2040)`). Lengths are always multiples of 8; the only multiple-of-8 value inside 2047–4094
  reachable in one header is 2048, which needs `ip6r_len = 255` (odd) → rejected.
- **Does it reach 2047–4094 (EOP's 4096 zone) or cap at 2040 ("2048" zone)?** **Caps at 2040 → "2048"
  zone.** `malloc(2040)` → kz_size 2046 zone (see §3). It cannot reach the 4096 zone.

13.60 is **byte-identical** at 0x808469dd onward: same `movzx edi,[rsi+1]` / `lea eax,[rdi*8+8]` /
`cmp edx,eax;jne` / `test dil,1;jne` (even) / `test dil,dil;je` / `cmp byte[rsi+2],0;jne` (type-0) /
`shr edi,1;cmp edi,r8d;jne` / clearpktopts(0x33) / `malloc` / `mov [r15+0x70],rax`. Only the call
targets differ (clearpktopts `0x80846200`, malloc `0x80e18b50`) and a rodata lea displacement.

## 2. Per-option table: priv gate and max user-content malloc (deliverable 2)

Decoded from jump tables A/B and each handler's disassembly (14.22; 13.60 identical). "zone" is the
general-kmem bucket the max request lands in (§3). "priv 0x1f9" = `priv_check_cred(cred,0x1f9)` =
`PRIV_NETINET_SETHDROPTS`, taken `if (cred != NULL)`; for userland setsockopt and sendmsg-cmsg the
cred is always non-NULL (so_cred / td_ucred), so the gate always runs.

| optname(s) | name | handler | priv-gated? | max user malloc | zone | user content? |
|---|---|---|---|---|---|---|
| 0x18, 0x33 | 2292RTHDR / RTHDR | 0x80841bc2 | **NO** | **2040** (even/type-0 cap) | **2048** | yes, verbatim |
| 0x16, 0x31 | 2292HOPOPTS / HOPOPTS | 0x80841b4e→0x80841f1f | **YES (0x1f9)** | 2048 | **4096** | yes, verbatim |
| 0x17 | 2292DSTOPTS | 0x80841a78→0x80841e1e | **YES (0x1f9)** | 2048 | **4096** | yes, verbatim |
| 0x23 | RTHDRDSTOPTS | 0x80841a78→0x80841f95 | **YES (0x1f9)** | 2048 | **4096** | yes, verbatim |
| 0x32 | DSTOPTS | 0x80841a78→0x80841fb0 | **YES (0x1f9)** | 2048 | **4096** | yes, verbatim |
| 0x15, 0x30 | 2292NEXTHOP / NEXTHOP | 0x80841acd | **YES (0x1f9)** | sa_len ≤ 255 | ≤256 | priv-gated |
| 0x13, 0x2e | 2292PKTINFO / PKTINFO | 0x80841c98/..→0x80841d07 | NO | **20** (fixed 0x14) | 32 | yes, verbatim |
| 0x14, 0x2f | 2292HOPLIMIT / HOPLIMIT | 0x80841c57 | NO | 0 (inline int) | — | no |
| 0x3d/0x3e/0x3f | TCLASS/DONTFRAG/PREFER_TEMPADDR | 0x80841e81/eaa/ed3 | NO | 0 (inline int/flag) | — | no |
| 0x19, 0x1a–0x2d, 0x34–0x3c | (unused) | 0x80841f16 | — | ENOPROTOOPT (0x2a) | — | — |

Evidence for the gate on HOPOPTS (identical shape on DSTOPTS-family @0x80841a78 and NEXTHOP
@0x80841acd):

```asm
80841b4e: test r8,r8            ; cred != NULL ?
80841b51: je   80841b7c         ;  (skip only if cred==NULL — never for userland)
80841b59: mov  esi,0x1f9        ; PRIV_NETINET_SETHDROPTS
80841b66: call 80d07800         ; priv_check_cred(cred, 0x1f9, 0)   (-> 0x80e16820)
80841b74: test eax,eax
80841b76: jne  80841f16         ; denied -> return the priv error, no malloc
```

The HOPOPTS/DSTOPTS ext-header tail (e.g. 0x80841f1f, and the shared tail @0x80841fb0) computes
`L=(buf[1]+1)*8`, checks `len==L`, then `malloc(len)` + verbatim `bcopy` — **no even/type
constraint** (those are destination/hop-by-hop option headers, any multiple of 8), so their max is
`(255+1)*8 = 2048 → "4096" zone`. They are the only IPv6 members that reach the EOP's zone, and they
are exactly the ones behind the 0x1f9 gate.

**Any NON-priv option in 2047–4094?** **None.** The non-priv members are RTHDR (max 2040, "2048"
zone), PKTINFO (20, "32" zone), and the inline-int options (no malloc). Nothing non-priv lands in
2047–4094.

**Content indirection note (carried from the prior getter analysis, re-confirmed):** even the gated
2048-byte HOPOPTS/DSTOPTS buffers are copied back **verbatim** by the getter (IPV6_PKTOPTIONS
rebuilds length from each buffer's own `byte[+1]`, via `ip6_optlen` @0x80842090) — there is no
`(ptr,len)` field the get path dereferences inside a content buffer. So even if the priv gate were
passed, this family is a **controlled-content write-over** reclaim (fake the EOP's fields for dce to
consume), **not** a one-shot read getter. The only IPv6 object that dereferences stored pointers is
the `ip6_pktopts` **struct** itself (0xd0 bytes → "256" zone), which F6 never frees.

## 3. Malloc zone boundary — independently verified (both kernels)

Read the `kmemzones[]` descriptor table directly from each ELF (stride 0x30, kz_size at +0, name ptr
at +8). 14.22 @ `0xffffffff82e3c390`, 13.60 @ `0xffffffff82e0b8d0` — **byte-identical kz_size/name**:

```
[6] kz_size=1022  "1024"
[7] kz_size=2046  "2048"     <- serves requests  1023..2046
[8] kz_size=4094  "4096"     <- serves requests  2047..4094
[9] kz_size=8190  "8192"
```

A request of size S lands in the first zone with `kz_size >= S` (how `kmemsize[]` is built in
`mallocinit`; `malloc` @0x80e34bd0 indexes `kmemsize[size]` then `kmemzones[idx]`, stride 0x30,
`kmem_zmax = 0x10000`). Therefore:

| request | zone | note |
|---|---|---|
| RTHDR max `malloc(2040)` | **"2048"** (2046) | non-priv ceiling |
| `malloc(2046)` | "2048" | last size before the boundary |
| `malloc(2047)` | **"4096"** (4094) | first size in EOP's zone |
| `malloc(2048)` = HOPOPTS/DSTOPTS max | **"4096"** | priv-gated |
| **EOP `malloc(0x840=2112)`** | **"4096"** | the target chunk |

So the reclaim window is **2047–4094 bytes**, RTHDR tops out at 2040, and the boundary sits exactly
between them. (`kmemsize[]` itself is BSS / boot-initialized and not in the file; the mapping rule is
standard FreeBSD and the descriptor `kz_size` values above are the authoritative in-file data.)

## 4. If NO — other non-priv, sandbox-reachable 2047–4094 user-content allocations (deliverable 4)

No alternative is *statically provable* from the two ELFs to be a clean non-priv 2047–4094 user-content
general-kmem `malloc`. Ranked by promise:

1. **Probe the priv gate first — `setsockopt(IPV6_HOPOPTS|IPV6_DSTOPTS, …, 2048)` from WebKit.**
   This is not a new allocation, it is the resolution of the one uncertainty. Static analysis says
   WebKit's ordinary-app cred fails `priv_check_cred(0x1f9)`, consistent with the console-confirmed
   "no system capability." But `priv_check_cred`'s result is a runtime cred property I cannot fully
   evaluate offline. One `setsockopt` returning `EPERM` confirms the dead end; success hands you a
   perfect 2048-byte verbatim-content "4096"-zone reclaim buffer. **Do this before hunting elsewhere.**

2. **Non-IPv6 setsockopt / device-ioctl paths that `malloc` a user-sized buffer.** Nothing in the two
   kernels is confirmed. Negative results worth recording: IPv4 `IP_OPTIONS` (`ip_pcbopts`) caps at
   `MAX_IPOPTLEN = 40`; `SOL_SOCKET`/`TCP` options store small fixed or inline values; the sampled
   driver ioctls (gc/hid/ajm/zlib) were found by the main audit to use fixed or clamped sizes. A
   targeted re-audit of less-common socket levels and the not-yet-covered device ioctls (`mmap_dmem`,
   physhm, Sony socket level 0xfffe, multicast imo/im6o) is the place to look, but no candidate is
   identified yet.

3. **SysV / POSIX IPC — ruled out.** The main audit records SysV IPC and `kmq_*` (POSIX mqueue) as
   **nosys / missing** on PS5. Not available as a spray surface.

4. **`sendmsg` control data / `SCM_RIGHTS` (unp_internalize).** Control messages are copied into
   **mbufs** (dedicated mbuf/cluster zones), not general kmem — they cannot alias a general-kmem
   "4096" chunk. Same for large socket sends (mbuf clusters MCLBYTES/MJUM*). These are **cross-cache**
   candidates only (page-level reuse after zone drain), which the audit already flags as unproven and
   console-only.

5. **`extattr_set_fd/file/link` (371–373).** Would carry user content of controllable size, but the
   data path is `uio → VOP_SETEXTATTR` (not a held general-kmem `malloc`), and writable extattr
   targets from the WebKit sandbox on a largely read-only FS are doubtful. Low confidence; console
   question if 1–4 fail.

6. **Re-scope away from the 4096-zone read-getter.** F6 is a double-free; its *useful* primitive even
   without a getter is **controlled-content reclaim = fake-EOP write-over** (plant `+0x18` GPU VA /
   `+0x20` DMAP ptr / `+0x28` size for the dce free/alloc paths to consume). That still needs a
   "4096"-zone user-content object (so items 1–2 still apply). The **0x18 sub-object** F6 also frees
   lives in the **"32" zone**, which is trivially sprayable — `IPV6_PKTINFO`'s 20-byte verbatim
   buffer already lands there — so the sub-object pointer/contents are an easier, non-priv lever than
   the 0x840 chunk, at the cost of a smaller write surface. Worth evaluating as the primary F6 path if
   no 4096-zone object is found.

## 5. Firmware stability (13.60 vs 14.22) and what needs a console

**Byte-level firmware-stable (verified in both ELFs this session):**
- `ip6_setpktopt` RTHDR validator: even-check, type-0 check, `(ip6r_len+1)*8` length, segleft check,
  slot store `+0x70`, verbatim bcopy — identical instruction sequence (14.22 0x80841bc2 / 13.60
  0x808469dd; only call targets + one rodata disp differ).
- The 0x1f9 priv gate on HOPOPTS/DSTOPTS/RTHDRDSTOPTS/NEXTHOP and its absence on RTHDR/PKTINFO.
- `kmemzones[]`: kz_size `…1022/2046/4094/8190…` with names `1024/2048/4096/8192`, identical bytes in
  14.22 (@0x82e3c390) and 13.60 (@0x82e0b8d0). So the 2048/4096 boundary and the "RTHDR 2040 → 2048
  zone, EOP 2112 → 4096 zone" split hold on 14.00 to the same confidence as every other F6 fact.
- EOP size 0x840 = 2112 → "4096" zone (F6's create path uses the same M_WAITOK general `malloc`).

**Needs on-console confirmation (cannot be settled from the ELFs):**
1. **The priv result** — whether WebKit's cred passes `priv_check_cred(0x1f9)`. One `setsockopt`
   probe (§4 item 1). Expected EPERM; this is the single pivotal measurement.
2. If a non-IPv6 candidate (§4 items 2/5) is pursued, whether it is `nosys`-ed in the sandbox and
   whether its buffer actually lands in the "4096" general-kmem zone (vs a dedicated UMA zone or
   mbuf) — observe alias behavior on-console.
3. The cross-cache option (§4 item 4) is inherently a live, physical-reuse question.

**Bottom line:** IPv6 sticky/ancillary options are a confirmed dead end for the F6 4096-zone reclaim
from the WebKit sandbox. RTHDR is non-priv but structurally capped at 2040 by the type-0 even-length
rule (one bucket below the EOP); the only IPv6 options that reach 2048/"4096" are priv-gated behind
PRIV_NETINET_SETHDROPTS. Source the 2047–4094 user-content reclaim object elsewhere, and settle the
HOPOPTS/DSTOPTS priv gate on-console first — it is the one chance IPv6 has left, and it cleanly
decides the question.

### Appendix — addresses (14.22 / 13.60, unslid)
`ip6_setpktopt` 0x808419e0 / 0x808467f0 · RTHDR handler 0x80841bc2 / 0x808469dd · HOPOPTS gate
0x80841b4e · DSTOPTS-family gate 0x80841a78 · NEXTHOP gate 0x80841acd · ext-hdr tail 0x80841fb0 ·
`ip6_clearpktopts` 0x808413f0 / 0x80846200 · `ip6_optlen` 0x80842090 · `malloc` 0x80e34bd0 /
0x80e18b50 · `free` 0x80e34e80 · `bcopy` 0x80461810 · `priv_check_cred` 0x80d07800 (→0x80e16820) ·
jump tables A 0x8195b6bc / B 0x8195b608 · `kmemzones` 0x82e3c390 / 0x82e0b8d0 · `kmem_zmax` qword
@0x82e3c8f0 = 0x10000.
