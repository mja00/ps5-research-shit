# Finding 6 — RTHDR / IPv6-option reachability for the 0x840 EOP 4096-zone reclaim (report C1)

2026-12-02 · Static RE (Sony HackerOne, read-only; implement nothing). Addresses are **unslid link
addresses**, base `0xffffffff80210000`; short `0x808…` = `0xffffffff808…`. Verified with capstone
5.0.7 against `14.22/kernel.elf` and `13.60/kernel.elf` only (no 14.00 text on disk). Malloc zone
model per the task's correction (confirmed byte-identical `kmemzones[]`): `kz_size[] = …,1022, 2046,
4094, 8190,…` (each `2ⁿ−2`). A `malloc(N)` lands in the smallest `kz_size ≥ N`. So **N ≤ 2046 →
"2048" zone; N = 2047…4094 → "4096" zone.** The F6 EOP is `malloc(0x840=2112)` → **4096 zone**; to
reclaim it with user content we need a non-priv allocation of **2047–4094** bytes.

---

## CONCLUSION (first)

**No. A WebKit-sandbox caller (ordinary app authid, no system capability) CANNOT produce a 2047–4094-
byte user-content malloc through IPv6 socket options.** The only non-privileged IPv6 option that
mallocs a user-content buffer of appreciable size is **IPV6_RTHDR**, and its store path hard-caps the
allocation at **`len = 2040`** → **"2048" zone** — 7 bytes short of the 4096 zone. The IPv6 options
that *could* reach 2048 (→ 4096 zone) — HOPOPTS / DSTOPTS / RTHDRDSTOPTS — are all gated by
`priv_check_cred(cred, 0x1f9 = PRIV_NETINET_SETHDROPTS)`, which the WebKit cred fails. **Two
independent, firmware-stable gates, either fatal.**

**This REVISES the reasoning (not the verdict) of `finding6-ipv6-getter-analysis.md`.** That report
concluded "RTHDR → 2048 → *2048 bucket*, misses by one bucket," using the old (wrong) power-of-two-
plus-768/1536 bucket list in which a 2048 bucket held exactly 2048. Under the **corrected** `kz_size`
table, `malloc(2048)` would actually land in the **4096 zone** and alias the EOP. So the bucket
arithmetic no longer blocks it. The decisive barrier is instead the **even-length (type-0 routing
header) constraint enforced at RTHDR store time**, which caps non-priv RTHDR at `len=2040` (→ 2048
zone), combined with the **priv gate** on every option that can reach 2048. The outcome is the same
(IPv6 options are a dead end for the F6 reclaim), but for a sharper and more defensible reason.

**Alternative that DOES work (deliverable 4):** the generic **`ioctl(2)` copyin buffer**
(`sys_ioctl`) does `malloc(IOCPARM_LEN, M_IOCTLOPS, M_WAITOK)` + `copyin(user_arg)` for any `IOC_IN`
command with `0x81 ≤ IOCPARM_LEN ≤ 0x1fff`. Choosing `IOCPARM_LEN` in **2047–4094** yields a
**4096-zone, fully user-content** buffer on **any** open fd, from an unprivileged caller, firmware-
stable. It is **transient** (freed when the ioctl returns), so it is the right tool for a
*write-over-EOP / controlled-content reclaim during the F6 race window* — not for a persistent
read-back getter.

---

## 1. RTHDR setsockopt STORE path — disassembly (14.22 `ip6_setpktopt` @ 0x808419e0)

Dispatch: `ip6_setpktopt` validates `cmsg|sticky`, then indexes **jump table B** @ `0x8195b608`
(`lea r14,[rip+0x1119b9d]`) by `optname−0x13`. I decoded all 45 entries; both RTHDR optnames route to
the **same** handler with **no alternate path**:

- `IPV6_2292RTHDR` **0x18** (idx 5) → `0x80841bc2`
- `IPV6_RTHDR` **0x33** (idx 32) → `0x80841bc2`

RTHDR handler `0x80841bc2` (14.22), exact instructions:

```
80841bc2  test edx,edx              ; edx = len
80841bc4  je   80841e0c             ; len==0 -> ip6_clearpktopts(opt,0x33) (free slot +0x70), return
80841bca  cmp  edx,4
80841bcd  jb   80841f11             ; len<4 -> EINVAL          [NO priv_check anywhere on this path]
80841bd3  movzx edi,byte[rsi+1]     ; edi = ip6r_len (buf[1])
80841bd7  lea  eax,[rdi*8+8]        ; L = (buf[1]+1)*8
80841bde  cmp  edx,eax
80841be0  jne  80841f11             ; len != L -> EINVAL
80841be6  test dil,1
80841bea  jne  80841f11             ; *** ip6r_len ODD -> EINVAL  (EVEN-LENGTH CONSTRAINT @ STORE) ***
80841bf0  test dil,dil
80841bf3  je   80841f11             ; ip6r_len==0 -> EINVAL
80841bf9  cmp  byte[rsi+2],0
80841bfd  jne  80841f11             ; *** ip6r_type != 0 -> EINVAL  (TYPE-0 CONSTRAINT @ STORE) ***
80841c03  movzx r8d,byte[rsi+3]     ; ip6r_segleft
80841c08  shr  edi,1               ; ip6r_len/2
80841c0f  cmp  edi,r8d
80841c12  jne  80841f16             ; segleft != len/2 -> EINVAL
80841c1b  mov  rdi,rcx ; esi=0x33
80841c29  call 808413f0             ; ip6_clearpktopts(opt, 0x33) -> frees prior +0x70 buffer
80841c3d  mov  rdi,r14 (=len) ; edx=1 (M_WAITOK)
80841c40  call 80e34bd0             ; p = malloc(len, M_WAITOK)      size == len
80841c45  mov  [r15+0x70],rax       ; opt->ip6po_rthdr = p   (slot +0x70)
80841c4c  jne  80841fdd             ; -> bcopy(buf, p, len)  (80461810) : USER CONTENT verbatim
```

**Answers to deliverable 1:**
- **priv_check? NO.** The jump-table entry for 0x18/0x33 branches straight to `0x80841bc2`; there is
  no `priv_check_cred` on the RTHDR path (contrast HOPOPTS/DSTOPTS/NEXTHOP below).
- **Even-length / type-0 enforced AT STORE TIME? YES, both.** `test dil,1; jne EINVAL` rejects any odd
  `ip6r_len`; `cmp byte[rsi+2],0; jne EINVAL` rejects any non-zero `ip6r_type`; plus `segleft ==
  ip6r_len/2`. These are store-time (setsockopt) checks, not send-time.
- **Exact max `len` (= malloc size):** `len = (ip6r_len+1)*8` with `ip6r_len` a single byte forced
  **even** and non-zero. Max even byte = **254** → **`len = 255*8 = 2040`**. So the non-priv RTHDR
  buffer is **8…2040 in steps of 16** (even `ip6r_len` ⇒ `len` steps of 16).
- **Reach 2047–4094? NO — caps at 2040 → "2048" zone.** `malloc(2040) ≤ 2046` ⇒ 2048 zone. The 4096
  zone starts at a request of 2047; RTHDR cannot express it (next legal value above 2040 would need
  `ip6r_len=256`, impossible in one byte; `ip6r_len=255` is odd and rejected).

## 2. Per-option table (all setsockopt-reachable AF_INET6 sticky/ancillary options)

From the full jump-table decode + each handler's disassembly. "priv" = passes through
`priv_check_cred(cred, 0x1f9)` at the handler head (only when `cred != NULL`, which holds for
setsockopt).

| optname(s) | name | handler | priv? | malloc (size → zone) | user content? |
|---|---|---|---|---|---|
| 0x13 / 0x2e | (2292)PKTINFO | 0x80841c98 | no | `malloc(0x14=20)` → **32** | yes (in6_pktinfo) |
| 0x14 / 0x2f | (2292)HOPLIMIT | 0x80841c57 | no | none (int at opt+0x08) | n/a |
| 0x15 / 0x30 | (2292)NEXTHOP | 0x80841acd | **yes (0x1f9)** | sockaddr, sa_len==0x1c forced → ~28 → **32** | yes but tiny |
| 0x16 / 0x31 | (2292)HOPOPTS | 0x80841b4e→0x80841f1f | **yes (0x1f9)** | ext-hdr `(buf[1]+1)*8`, **max 2048** → **4096** | yes |
| 0x17 | 2292DSTOPTS | 0x80841a78→0x80841e1e→tail 0x80841fb0 | **yes (0x1f9)** | ext-hdr, **max 2048** → **4096** | yes |
| 0x18 / 0x33 | (2292)RTHDR | 0x80841bc2 | **no** | ext-hdr, even-len **max 2040** → **2048** | yes |
| 0x23 | RTHDRDSTOPTS | 0x80841a78→0x80841f95→tail | **yes (0x1f9)** | ext-hdr, **max 2048** → **4096** | yes |
| 0x32 | DSTOPTS | 0x80841a78→0x80841e5a→tail | **yes (0x1f9)** | ext-hdr, **max 2048** → **4096** | yes |
| 0x3d/0x3e/0x3f | TCLASS/DONTFRAG/PREFER_TEMPADDR | 0x80841e81/eaa/ed3 | no | none (int/flag inline) | n/a |
| 0x19…0x2d (rest) | 2292PKTOPTIONS etc. | 0x80841f16 | — | ENOPROTOOPT in this fn | — |
| *(container)* | `struct ip6_pktopts` | ip6_copypktopts 0x808415f0 | — | `malloc(0xd0=208)` → **256** | no (not per-byte) |

Notes:
- The generic ext-header **tail** (`0x80841f1f` for HBH slot +0x60; `0x80841fb0` for DEST slots
  +0x68/+0xb8) enforces **only** `len == (buf[1]+1)*8` — **no even/type check** — so HOPOPTS/DSTOPTS
  can use `ip6r_len`/`len`-byte = 255 → **`len = 2048`** → **4096 zone**. That is exactly the
  allocation we want, and exactly the one behind the `0x1f9` privilege gate.
- **Correction to prior analysis:** `finding6-ipv6-getter-analysis.md` listed NEXTHOP as *not*
  priv-gated. It **is** — handler `0x80841acd` calls `priv_check_cred(cred,0x1f9)` before the store
  (confirmed 14.22 `0x80841ad8` and 13.60 `0x808468e2`), and it then forces `sa_len==0x1c` so the
  buffer is ~28 bytes (32 zone) regardless. NEXTHOP is doubly useless here.
- `IPV6_PKTOPTIONS` as a whole-set operation (`ip6_pcbopts` 0x80841030) just loops cmsgs back through
  these same per-option handlers, so it inherits the identical priv checks and size caps — no bypass.

**No non-privileged option lands a user-content buffer in 2047–4094.** The non-priv set tops out at
RTHDR's 2040 (→ 2048 zone) and PKTINFO's 20 (→ 32 zone).

## 3. Conclusion on the IPv6 path

**NO** — restated with the exact blocking fact: the one non-priv large option (RTHDR, optname 0x18 or
0x33) is capped at `ip6r_len=254 → len=2040`, which `malloc` places in the **2048 zone**, never
aliasing the 4096-zone EOP; and every option that can reach `len=2048` (→ 4096 zone) — HOPOPTS 0x16/
0x31, DSTOPTS 0x17/0x32, RTHDRDSTOPTS 0x23 — first calls `priv_check_cred(cred, 0x1f9
PRIV_NETINET_SETHDROPTS)`, which an ordinary-app-authid WebKit cred cannot pass. There is no
non-priv IPv6-option allocation in 2047–4094 bytes. (As a separate matter already settled in
`finding6-ipv6-getter-analysis.md`: even if one existed, the ext-header buffers are copied back
**verbatim** with length re-derived from `byte[+1]`, i.e. no embedded `(ptr,len)` to forge — so the
IPv6 family is at best a *controlled-content write-over-EOP* reclaim, never a one-shot read getter.)

## 4. Non-privileged alternatives that DO reach 2047–4094 user-content bytes

### 4a. ioctl(2) copyin buffer — CONFIRMED, headline candidate
`sys_ioctl` (syscall 54) @ **0x806f5f70** (14.22) / **0x806fcf40** (13.60), resolved via sysent[54].
Size is taken from the command word: `bextr r12d, r14d, 0xd10` = `(com >> 16) & 0x1fff` =
**`IOCPARM_LEN`, max 0x1fff = 8191**. Then:
```
806f6012  cmp  r12d,0x81            ; SYS_IOCTL_SMALL_SIZE = 128
806f6019  jb   …                    ; <129 -> on-stack buffer
806f601b  mov  edi,r12d ; edx=2 (M_WAITOK)
806f602a  call 80e34bd0             ; data = malloc(IOCPARM_LEN, M_IOCTLOPS, M_WAITOK)
…         (IOC_IN, com sign bit) -> call 80460c20  copyin(user_arg, data, len)
```
So **`ioctl(fd, com, userbuf)`** with `com` carrying `IOC_IN` and `IOCPARM_LEN(com)` in **2047–4094**
performs `malloc(len)` in the **4096 zone** and `copyin`s `userbuf` into it — **fully user-controlled
content**, any open fd (the device's handler then returns ENOTTY/EINVAL for an unknown command, but
the malloc+copyin already happened). `M_IOCTLOPS` is only an accounting tag; the kmem **zone is chosen
by size alone**, so this buffer shares the 4096 zone with the EOP. Firmware-stable (identical
`bextr 0xd10` + `cmp 0x81` + malloc in both kernels).
- **Lifetime:** freed before `sys_ioctl` returns. It is therefore a **transient** occupant — ideal to
  reclaim the dup-alloc'd EOP *during* F6's create/destroy window and plant attacker bytes the slow
  creator / dce path then consumes (the "write-over-EOP" model the bootstrap doc now favors), but it
  cannot be read back at leisure.
- **Sandbox reachability:** `ioctl(2)` is a core syscall WebKit itself uses; near-certainly permitted.
  Formally a console check.

### 4b. Persistent-getter candidates (not confirmed here; need follow-up)
A *persistent* 4096-zone, user-content object with a read-back getter would be strictly better for the
read primitive. None is confirmed in this pass; the leads, in priority order, are:
- **IPv4/IPv6 multicast source filters** (`setsockopt(IP_MSFILTER)` / `MCAST_JOIN_SOURCE_GROUP` →
  `in[6]_mfilter`): unprivileged, persists in the inpcb, size scales with the user source count so it
  can be driven into the 4096 zone, and contents (source sockaddrs) are user-influenced. Needs
  disassembly of `ip6_setmoptions`/`inp_join_group` to confirm the exact malloc and whether a getter
  (`getsockopt(..._MSFILTER)`) copies a forgeable field. **Recommended next target.**
- SysV message queues (`msgsnd`) and POSIX mqueue: user-sized/user-content, but allocated from
  **dedicated pools**, not general kmem — will not alias the EOP; deprioritize.
- `sendmsg` ancillary/control and large datagram sends: **mbuf/cluster** zones, not kmem malloc — will
  not alias; deprioritize.
- `extattr_set_*`: user-sized malloc with user content, but requires writable-fs reach from the
  sandbox and the value-size cap is fs-dependent; uncertain reachability.

## 5. Firmware stability (13.60 vs 14.22) and what needs on-console confirmation

**Byte-identical across both kernels for everything load-bearing:**
- RTHDR handler: 14.22 `0x80841bc2` / 13.60 body at ~`0x808469ce`. Same `(buf[1]+1)*8` cap, same
  `test dil,1; jne` even check, same `cmp byte[rsi+2],0; jne` type-0 check, same `segleft==len/2`,
  same `mov [r15+0x70],rax` store, same `malloc(len,M_WAITOK)` + `bcopy`. Only call targets differ
  (`malloc` 0x80e34bd0 vs 0x80e18b50; `ip6_clearpktopts` 0x808413f0 vs 0x80846200; `priv_check_cred`
  0x80d07800 vs 0x80cef890) and rodata `lea` displacements.
- NEXTHOP `0x1f9` priv gate: present in both (14.22 `0x80841ad8`, 13.60 `0x808468e2`).
- `sys_ioctl` size/alloc: `bextr …,0xd10` + `cmp 0x81` + `malloc` identical in both
  (14.22 `0x806f5fe7/6012/602a`, 13.60 `0x806fcfb7/cfe2/cffa`).

Because the two on-disk kernels are identical here and the audit's interpolation holds, the **RTHDR
2040 cap, the priv gates, and the ioctl primitive are expected to hold on 14.00** to the same
confidence as every other F6 fact. No 14.00 text RVA is needed for the ioctl primitive (generic
syscall) or the RTHDR conclusion.

**On-console confirmations still required:**
1. **Zone-boundary premise.** The whole 2040-vs-2047 argument rests on the corrected `kz_size`
   boundaries (`2046 | 4094`, nothing between) holding on **14.00**, and on general `malloc` adding
   **no per-request header** before bucket selection. If 14.00's `malloc` added an 8–64-byte
   header/redzone, a user `malloc(2040)` could round up into the 4096 zone and *revive RTHDR*. Re-read
   the 14.00 keg sizing (or the 13.60 live dump, slide `0x1e1e0000`) or empirically alias a 2040-byte
   RTHDR buffer against a freed EOP. **This is the single measurement that could overturn the "No."**
2. **ioctl reclaim timing.** That an ioctl copyin buffer can be made live in the 4096 zone precisely
   during F6's create-unlock→post-write window, before the kernel-chosen writes land — and that the
   sandbox permits `ioctl(2)` and `setsockopt(IPPROTO_IPV6, IPV6_RTHDR)` at all (both near-certain).
3. **Multicast-filter lead (4b).** If a persistent read-back getter is wanted, disassemble/confirm the
   `IP_MSFILTER` malloc size and getter copyout before relying on it.

---

### Appendix — addresses used (14.22 / 13.60, unslid)
`ip6_setpktopt` 0x808419e0 / 0x808467f0 · RTHDR handler 0x80841bc2 / ~0x808469ce · ext-hdr tails
0x80841f1f (HBH) & 0x80841fb0 (DEST) · NEXTHOP handler 0x80841acd / 0x808468dd · priv_check_cred
0x80d07800 / 0x80cef890 (`esi=0x1f9`) · ip6_clearpktopts 0x808413f0 / 0x80846200 · bcopy 0x80461810 ·
malloc 0x80e34bd0 / 0x80e18b50 · jump table B 0x8195b608, table A 0x8195b6bc · sys_ioctl 0x806f5f70 /
0x806fcf40 (sysent[54], sysent base 0x810aa950 / 0x81086e50).
