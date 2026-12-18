# Finding 6 kernel-read: IPv6 sticky-option reclaim path — full characterization

2026-12-02 · Static RE (Sony HackerOne, read-only, implement nothing). Addresses are **unslid link
addresses** (base `0xffffffff80210000`); short `0x808...` = `0xffffffff808...`. Verified with
capstone 5.x against `14.22/kernel.elf` and `13.60/kernel.elf` only (no 14.00 text on disk; KASLR
base known on 14.00). kmem buckets (from 13.60 live dump, per prior findings):
`16/32/64/128/256/512/768/1024/1536/2048/4096/8192`.

---

## VERDICT (conclusion first)

**The IPv6 sticky/ancillary-options path CANNOT be the getter that turns Finding 6's 0x840 EOP
double-free into a kernel read. It fails on two independent, firmware-stable grounds, either of which
is fatal.** This contradicts the plan recorded in `kernel-audit-findings.md` §"Finding 6" and
`finding-6-vs-2-kernel-read-bootstrap.md` §2/§5, which assumed `setsockopt(IPV6_RTHDR/…)` lands a
user-content buffer in the "4096" bucket with a forgeable `(ptr,len)` readback. Neither half holds.

1. **BUCKET MISMATCH — every allocation in `ip6_setpktopt` is too small for the EOP's "4096"
   bucket.** The 0x840 (2112-byte) EOP is in the **4096** bucket (needs a reclaim malloc of
   **2049–4096**). The sizes `ip6_setpktopt` actually mallocs:
   | option(s) | kernel buffer | size | bucket |
   |---|---|---|---|
   | HBH / DEST1 / DEST2 / RTHDR (all ext-header opts) | user ext-header bytes | `(buf[1]+1)*8`, **max 2048** (1-byte ext-len field) | ≤ **2048** |
   | PKTINFO (0x2e / 0x13) | `struct in6_pktinfo` | **0x14 = 20** | **32** |
   | NEXTHOP (0x30 / 0x15) | `struct sockaddr` | `buf[0]` (sa_len), ≤255 | ≤ **256** |
   | *(container)* `ip6_pktopts` itself | the opt struct | **0xd0 = 208** | **256** |
   None lands in 2049–4096. The ext-header options top out at **exactly 2048** — one bucket below the
   EOP. Confirmed byte-identical 13.60/14.22.

2. **NO `(ptr,len)` INDIRECTION in the reclaimable object.** The only user-content-controlled thing
   `ip6_setpktopt` allocates is the ext-header **content buffer**, and the get side copies that buffer
   back **verbatim** (raw option bytes straight to userland), with the copyout length **recomputed
   from the buffer's own `byte[+1]` ext-len field** — there is no pointer field inside it that the get
   path dereferences. Overlaying it on the freed EOP therefore only echoes our own sprayed bytes; it
   can never read an attacker-chosen address. The one object in this family that *does* hold
   kernel pointers the get path follows is the `ip6_pktopts` **struct** (slots `+0x60/+0x68/+0x70/
   +0xb8`), but that struct is (a) not per-byte user-content-controlled and (b) in the **256** bucket,
   not 4096.

**Consequence for the deliverables:** the forged-`(ptr,len)` overlay (deliverable 2) and the concrete
read recipe (deliverable 3) **cannot be instantiated** through IPv6 sticky options. Below I give the
exact per-option sizes/layouts/get-path (deliverable 1), the forge that *would* work in principle and
why F6 can't feed it, the EOP late-write collision map, firmware stability (deliverable 4), and the
**single pivotal on-console measurement** that could overturn the mismatch.

---

## 1. Per-option characterization (`ip6_setpktopt` @ 0x808419e0, 14.22)

Signature (from register/stack use): `ip6_setpktopt(int optname/*edi*/, u_char *buf/*rsi*/,
int len/*edx*/, struct ip6_pktopts *opt/*rcx*/, struct ucred *cred/*r8*/, int sticky/*r9d*/,
int cmsg/*[rbp+0x10]*/, int uproto/*[rbp+0x18]*/)`. Two outlined jump tables dispatch on optname:
table A @ `0x8195b6bc` (cmsg&&sticky, optnames 19–24) and table B @ `0x8195b608`
(sticky||cmsg, optnames 19–63). Decoded mapping (table B, the setsockopt sticky path):

| optname | name | handler | effect |
|---|---|---|---|
| 0x13/0x2e | 2292PKTINFO / PKTINFO | 0x80841c98 | `malloc(0x14)` → `opt+0x10`, bcopy 20 user bytes |
| 0x14/0x2f | 2292HOPLIMIT / HOPLIMIT | 0x80841c57 | store int at `opt+0x08` (no malloc) |
| 0x15/0x30 | 2292NEXTHOP / NEXTHOP | 0x80841acd→0x8084200d | `malloc(buf[0])` → `opt+0x18`, bcopy sockaddr |
| 0x16/0x31 | 2292HOPOPTS / HOPOPTS | 0x80841b4e→0x80841f1f | **ext-hdr** → `opt+0x60` (priv-gated, see below) |
| 0x17 | 2292DSTOPTS | 0x80841a78→0x80841e1e | **ext-hdr** → `opt+0x68` (dest1) or `opt+0xb8` (dest2) |
| 0x18 | 2292RTHDR | 0x80841bc2 | **ext-hdr** → `opt+0x70` (rthdr) |
| 0x23 | RTHDRDSTOPTS | 0x80841a78→0x80841f95 | **ext-hdr** → `opt+0x68` (dest1) |
| 0x32 | DSTOPTS | 0x80841a78→0x80841e5a | **ext-hdr** → `opt+0xb8` (dest2) |
| 0x33 | RTHDR | 0x80841bc2 | **ext-hdr** → `opt+0x70` (rthdr) |
| 0x3d/0x3e/0x3f | TCLASS/DONTFRAG/PREFER_TEMPADDR | 0x80841e81/eaa/ed3 | store int/flag inline |
| 0x19…(rest) | 2292PKTOPTIONS etc. | 0x80841f16 | ENOPROTOOPT (0x2a) — not a sticky buffer |

`ip6_pktopts` slot map (from `ip6_clearpktopts` @ 0x808413f0 and `ip6_optlen` @ 0x80842090, both
confirmed): `+0x08` hlim, `+0x10` pktinfo, `+0x18` nexthop, `+0x60` hbh, `+0x68` dest1, `+0x70`
rthdr, `+0xb8` dest2; `+0x20`/`+0x78` route caches (mtx at `+0xc0`), `+0xc0/+0xc4/+0xc8/+0xcc`
int/flag opts. **`sizeof(ip6_pktopts) = 0xd0`** (malloc @ `ip6_copypktopts` 0x808415f0:
`edi=0xd0`; init @ `ip6_initpktopts` 0x808413b0: bzero 0xd0).

**The ext-header handler (the "getter" the plan wanted), generic tail @ 0x80841fb0:**
```
validate:  L = (buf[1] + 1) * 8          ; buf[1] = Hdr-Ext-Len byte (0..255) -> L in {8,16,...,2048}
           if (len != L) return EINVAL     ; (for RTHDR also: type==0, even len, segleft==len/2)
           ip6_clearpktopts(opt, optname)  ; frees any previous buffer in this slot
           p = malloc(len, M_WAITOK)        ; size == len == L, MAX 2048  -> "2048" bucket at most
           *(opt+slot) = p
           bcopy(buf, p, len)               ; USER CONTENT copied in verbatim (call 0x80461810)
```
Key quoted instructions (14.22): `movzx edi,[rsi+1]; lea eax,[rdi*8+8]; cmp edx,eax; jne EINVAL`
(RTHDR @ 0x80841bd3) and `mov [r15+0x70], rax` (store, 0x80841c45). **The size the user controls is
`len`, and it is hard-capped at 2048** because the ext-len is a single byte.

**Size control, restated for the stated goal:** the attacker controls the ext-header buffer size in
8-byte steps from 8 to **2048** inclusive. **The 2049–4096 range required to match the EOP's "4096"
bucket is unreachable.** `malloc(2048)` → "2048" bucket; `malloc(2049)` → "4096" bucket; EOP
`malloc(0x840=2112)` → "4096" bucket.

**Privilege note:** 2292HOPOPTS/HOPOPTS (0x16/0x31) and 2292DSTOPTS/RTHDRDSTOPTS/DSTOPTS path pass
through `priv_check_cred(cred, 0x1f9 = PRIV_NETINET_SETHDROPTS)` at 0x80841a7d/0x80841acd/0x80841b53
(only when `cred != NULL`). 2292RTHDR/RTHDR (0x18/0x33) and PKTINFO/NEXTHOP are **not** priv-gated.
So RTHDR is the only large-ish ext-header buffer reachable without SETHDROPTS. The WebKit cred is an
ordinary app authid; whether it holds PRIV_NETINET_SETHDROPTS is unknown, which is a second reason to
prefer RTHDR over HOPOPTS if this family were used at all.

**Get path.** getsockopt of the IPv6 int/bool options (RECV*, HOPLIMIT, TCLASS, …) is `ip6_ctloutput`
(~0x808406a0) → `sooptcopyout` (= `0x80715050`) of a **fixed 4-byte** value. The stored header
buffers are returned only through the **IPV6_(2292)PKTOPTIONS** collection (FreeBSD
`ip6_getpktoptions`), which rebuilds ancillary cmsgs from the stored slots. The per-buffer length it
emits is **recomputed from each stored buffer's own `byte[+1]` ext-len** — this is exactly the
`(byte[+1]+1)*8` formula that `ip6_optlen` @ 0x80842090 applies to `opt+0x60/+0x68/+0x70/+0xb8`
(verified in disassembly in both kernels). So the readback length is **derived from buffer contents,
not an independently stored length field.** (I confirmed the length formula via `ip6_optlen` and the
set-side validators; I did not fully disassemble the `ip6_getpktoptions` cmsg builder itself — its
address was not pinned — so treat the "collection returns the stored buffers" step as
FreeBSD-behaviour + consistent-formula evidence, not a byte-level proof.)

## 2. The forge that WOULD work — and why F6 cannot feed it

The length-from-buffer semantics above are genuinely exploitable **if** the object you reclaim is the
`ip6_pktopts` **struct** (not a content buffer): forge `opt+0x60 = target` (and `opt+0x68/0x70/0xb8 =
0`), then getsockopt(IPV6_PKTOPTIONS) computes `len = (target[1]+1)*8` and copies **`len` bytes from
`target`** to userland → arbitrary read of up to 2048 bytes at an attacker-chosen kernel address, with
KASLR base known. **That is the real latent primitive in this code.**

It does not apply to Finding 6 because:
- `ip6_pktopts` is **0xd0 → "256" bucket**. F6 frees a **0x840 → "4096"** chunk and a **0x18 → "32"**
  sub-object. No overlap, so the freed EOP can never be reused as a `pktopts`.
- The only 4096-bucket-adjacent object F6 could reclaim is a content buffer, which has **no pointer
  slot** — copyout is verbatim.

**EOP late-write collision map (requested).** Were a getter hypothetically to occupy the 0x840 chunk,
the dce creator's post-unlock writes land at:
`+0x18` GPU VA (8B), `+0x20` DMAP ptr (8B), `+0x28` = 0x170 (8B), `+0x830` sub-obj ptr (8B),
`+0x838` next (8B). A `pktopts`-style getter keeps its forged pointer at `+0x60` (and `+0x68/+0x70/
+0xb8`) — **all ≥ 0x30, so they do NOT collide** with the `+0x18/+0x20/+0x28` writes (good), and the
object is only 0xd0 bytes so `+0x830/+0x838` are off its end (irrelevant). A content-buffer overlay's
bytes `0x18–0x2f` **would** be clobbered by the three dce writes, but since content is echoed
verbatim with no indirection, clobbering is harmless, not useful. **Net: no collision helps, because
no in-family object is simultaneously (a) in the 4096 bucket and (b) pointer-dereferencing.**

## 3. Read recipe — NOT CONSTRUCTIBLE via this path

Deliverable 3 cannot be delivered with IPv6 sticky options. To be concrete about the blocker: step
"spray the 4096 bucket with a user-content getter" has no IPv6 member — `setsockopt(IPV6_RTHDR,…)`
with the largest legal buffer allocates **2048**, which goes to the **"2048"** bucket and never aliases
the freed 2112-byte EOP. For the audit to proceed, the reclaim object must be sought **outside**
`ip6_setpktopt`: any user-content-controlled `malloc` of **2049–4096 bytes** that has a readback
getter with a dereferenced pointer (or, failing that, any 4096-bucket object whose contents become a
later copyout `(ptr,len)`). The 0x18 sub-object (32 bucket) remains separately reclaimable — and
`IPV6_PKTINFO`'s 20-byte buffer *does* land in the "32" bucket — but again it is copied back verbatim,
so it yields only an echo, not a kernel read.

## 4. Firmware stability (13.60 vs 14.22)

**Byte-identical** across the two kernels for everything load-bearing here:
- `ip6_setpktopt`: 14.22 `0x808419e0` / 13.60 `0x808467f0` (prologue sig `448b5510 4489d0 4409c8`
  at +0xb in both). RTHDR handler disassembly matches instruction-for-instruction: same
  `(buf[1]+1)*8` cap, same type/even/segleft checks, same `mov [r15+0x70],rax` slot store, same
  `malloc(len, M_WAITOK=1)` then bcopy.
- `ip6_clearpktopts`: 14.22 `0x808413f0` / 13.60 `0x80846200`; same slot set `+0x10/+0x18/+0x20/
  +0x60/+0x68/+0x70/+0x78/+0xb8` and same optname-indexed free table.
- `sizeof(ip6_pktopts) = 0xd0` in both (`bfd0000000`/`bed0000000` at the three corresponding
  malloc/bzero sites); same `+0x08=-1`, `+0xc0=-1`, `+0xc8=-1` init.
- Only **call targets** differ (malloc trampoline 14.22 `0x80e34bd0` vs 13.60 `0x80e18b50`;
  clearpktopts target; bcopy) plus rodata lea displacements. Register allocation of the `×8+8` lea
  differs cosmetically (r8d/edi/eax) but the arithmetic is identical.

So the option struct layout, the per-option malloc sizes, and the copyout length formula are the same
on 14.00 to the same confidence as every other F6 fact. **The firmware-stable conclusion is that the
2048 cap and the 0xd0 struct size hold on 14.00 too — i.e., the bucket mismatch is firmware-stable,
not a 14.22 artifact.**

**The one thing that could overturn the mismatch — must be confirmed on-console (or re-read from the
13.60 live capture):** the *actual kmem bucket boundaries and per-chunk overhead* on 14.00. The
mismatch rests on (a) the bucket list `…/2048/4096/…` with nothing between, and (b) general `malloc`
adding **no** per-allocation header (stock FreeBSD-11 behaviour), so `malloc(2048)`→2048 and
`malloc(2112)`→4096. If Sony's `malloc` instead adds an 8–64-byte header/redzone to each request
*before* bucket selection, a user `malloc(2048)` could round into the 4096 bucket and alias the EOP —
which would revive this path for the RTHDR buffer specifically. This is directly checkable: on 14.00,
allocate a 2048-byte and a 2112-byte object via known syscalls and observe whether they can alias, or
re-derive the keg/bucket sizing from the 13.60 live dump (slid `0x1e1e0000`). **Until that is
measured, treat the IPv6 sticky-option reclaim as a dead end and source a true 2049–4096-byte
user-content getter elsewhere.**

---

### Appendix — addresses used (14.22 / 13.60, unslid)
`ip6_setpktopt` 0x808419e0 / 0x808467f0 · `ip6_clearpktopts` 0x808413f0 / 0x80846200 ·
`ip6_copypktopts` 0x808415f0 · `ip6_initpktopts` 0x808413b0 · `ip6_optlen` 0x80842090 / 0x80846f.. ·
`ip6_pcbopt`(set) 0x80841110 · `ip6_pcbopts`(full-set) 0x80841030 · `ip6_setpktopts`(cmsg loop)
0x80841680/0x808418c0 · `ip6_ctloutput` ~0x808406a0 · `sooptcopyin` 0x807140b0 · `sooptcopyout`
0x80715050 · `malloc` 0x80e34bd0 / 0x80e18b50 · `free` 0x80e34e80 · `bcopy` 0x80461810 ·
`priv_check_cred(…,0x1f9)` via 0x80d07800. Jump tables: A 0x8195b6bc, B 0x8195b608.
