# Finding 7 — Gate 1: can the sandbox place & hold a forged 129–256 B controlled-content chunk in the 256 kmem bucket, resident across one timed kevent?

2026-12-03 · Authorized Sony HackerOne audit, static read-only. capstone 5.x / pyelftools directly
against `14.22/kernel.elf` (primary), cross-checked `13.60/kernel.elf`. Unslid link base
`0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. No Ghidra; no code edited outside this file.

---

## VERDICT (lead)

**256-zone resident reclaim is ACHIEVABLE — with a clean, static-proven, non-privileged PERSISTENT
object: `setsockopt(IPPROTO_IPV6, IPV6_RTHDR, buf, L)` on an `AF_INET6` socket.**

- **Alloc site:** `ip6_setpktopt` RTHDR handler `0x80841bc2` → `malloc(L, M_IP6OPT, M_WAITOK)` at
  `0x80841c40` (`0x80e34bd0`), stored at `ip6_pktopts+0x70` (`0x80841c45 mov [r15+0x70],rax`),
  filled by a **verbatim `bcopy(user,buf,L)`** at `0x80461810`.
- **Syscall/size/content:** `L = (ip6r_len+1)*8` with `ip6r_len` **even, non-zero**. For
  `ip6r_len ∈ {16,18,20,22,24,26,28,30}` ⇒ `L ∈ {136,152,168,184,200,216,232,248}` — **every value
  in the 254 ("256") bucket** (the bucket that serves `malloc(0x98=152)`, i.e. the freed dce softc).
  Only bytes at offsets 0–3 (and the segleft byte 3) are constrained; **offsets 8…L−1 are arbitrary
  verbatim user bytes.** All F7-load-bearing fields — knlist at O+0x30, `kl_lock` O+0x38,
  `kl_unlock` O+0x40, `kl_lockarg` O+0x58, `kl_autodestroy` O+0x60 — fall at offsets ≥ 0x30, i.e.
  inside the arbitrary region, and carry no validation.
- **Residency:** the buffer is retained in the socket's `ip6_pktopts` **for the socket's whole
  lifetime** and is **never mutated** by the kernel after store (sticky option, never sent on this
  socket). It therefore sits in the freed 256-slot **indefinitely** — trivially resident across one
  attacker-timed `kevent`, and across any number of them.
- **Non-priv:** the RTHDR store path has **no `priv_check_cred`** (contrast HOPOPTS/DSTOPTS/NEXTHOP,
  all gated on `0x1f9 = PRIV_NETINET_SETHDROPTS`). Confirmed by disassembly below.

**This is strictly stronger than anything F6 had.** F6 died because no sandbox-reachable mechanism
could park a *verbatim, header-free* chunk of the right size; its best persistent candidate (RTHDR)
missed the 4096 zone by one bucket (capped at 2040), and `readv`/ioctl holders were either
header-clobbered or not durably armable. For F7 the target bucket is **256**, and RTHDR lands in it
natively and persistently. The reclaim gate that killed F6 **does not kill F7.**

**The one residual unknown is console-only and far weaker than F6's wall:** whether the WebKit
sandbox can create an `AF_INET6` socket and reach `setsockopt`. The RTHDR *content* path itself is
ungated; this is purely a sandbox-syscall-surface question (no 14.00 kernel here to confirm). If
`AF_INET6`+`setsockopt` is unavailable, fall back to the **transient ioctl-copyin spray**
(mechanism 3, fully reachable), which still lands controlled 256-bucket content but only transiently.

**13.60 ↔ 14.22:** structurally identical. RTHDR handler `0x808469dd` (13.60) is byte-identical
(same even/type-0/segleft validation, store slot `+0x70`), `kmemzones` byte-identical. The
layout/zone/non-priv facts hold on 14.00 without any text RVA.

---

## 1. The requirement (restated precisely)

After winning the F7 race we hold a dangling `kn->kn_knlist == freed O+0x30`. The triggering
`kqueue_register` (`0x8051ac90`) will, on the stale knote, do (per `finding7-primitive-analysis.md`
§4):

```
8051b31f  mov  r15,[r13+0x10]      ; r15 = kn->kn_knlist == freed O+0x30
8051b328  mov  rbx,[r15+8]         ; kl_lock  = *(O+0x38)     [must be CFI-valid]
8051b32c…40  CFI class check (base 0x8046d260, ror 3, cmp 0x8ca) -> panic on fail
8051b346  mov  rdi,[r15+0x28]      ; kl_lockarg = *(O+0x58)   [free argument]
8051b34a  call rbx                 ; kl_lock(kl_lockarg)
```

So the reclaim chunk must, **at the instant that `kevent` runs**, have:

| field | offset in O | required content |
|---|---|---|
| `kl_list` (SLIST head) | **O+0x30** | attacker-chosen (NULL to arm the interior-free leg, else don't-care) |
| `kl_lock` | **O+0x38** | a pointer **inside** the 2250-entry CFI table `0x8046d260` (high bit set) |
| `kl_unlock` | **O+0x40** | CFI-valid `void(void*)` pointer |
| `kl_lockarg` | **O+0x58** | arbitrary (the controlled call argument) |
| `kl_autodestroy` | **O+0x60** (dword) | arbitrary (gates the second-order free) |

Two hard constraints fall out: (i) the chunk must be in the **same bucket** as `malloc(0x98)`; (ii)
offsets 0x38 and 0x58 must be able to hold **arbitrary 8-byte values including kernel pointers**
(`kl_lock` has the high bit set) — which immediately disqualifies any holder that validates those
slots as lengths/counts.

### Bucket, pinned from the ELF

`kmemzones[]` @ `0xffffffff82e3c390` (stride 0x30, `kz_size` at +0), read this session:

```
kz_size[3]=0x7e (126) "128"      <- serves 63..126
kz_size[4]=0xfe (254) "256"      <- serves 127..254   *** dce softc + reclaim land here ***
kz_size[5]=0x1fe(510) "512"      <- serves 255..510
```

`malloc(N)` → first zone with `kz_size ≥ N`. The dce softc is `malloc(0x98 = 152)` →
**254/"256" bucket** (open path `0x808a1b03 mov edi,0x98 … 0x808a1b19 call 0x80e1c6e0`; type
`0x82434c60` is accounting only, zone is chosen by size — the F6-established ABI fact). A reclaim
request therefore must be in **[127, 254]** to share that bucket. (The task's "129–256" is the clean
pow-2 approximation; the actual in-file boundary is 127–254.)

---

## 2. Mechanism 1 — PERSISTENT RTHDR object (WINNER)

### 2.1 Store path disassembly (14.22 `ip6_setpktopt` RTHDR handler `0x80841bc2`)

```
80841bc2  test edx,edx ; je 80841e0c       ; len==0 -> clear slot, return
80841bca  cmp  edx,4   ; jb 80841f11       ; len<4 -> EINVAL      [NO priv_check anywhere above/here]
80841bd3  movzx edi,byte[rsi+1]            ; ip6r_len (offset 1)
80841bd7  lea  eax,[rdi*8+8]               ; L = (ip6r_len+1)*8
80841bde  cmp  edx,eax ; jne 80841f11      ; require len == L
80841be6  test dil,1   ; jne 80841f11      ; ip6r_len must be EVEN
80841bf0  test dil,dil ; je  80841f11      ; ip6r_len != 0
80841bf9  cmp  byte[rsi+2],0 ; jne 80841f11; ip6r_type (offset 2) must be 0
80841c03  movzx r8d,byte[rsi+3]            ; ip6r_segleft (offset 3)
80841c08  shr  edi,1
80841c0f  cmp  edi,r8d ; jne 80841f16      ; segleft == ip6r_len/2
80841c1e  mov  esi,0x33 ; call 0x808413f0  ; ip6_clearpktopts(opt,0x33)  (free prior rthdr)
80841c3d  mov  rdi,r14 (=L) ; call 0x80e34bd0 ; malloc(L, M_IP6OPT, WAITOK)
80841c45  mov  [r15+0x70],rax              ; opt->ip6po_rthdr = p   (persistent store slot)
80841c4c  jne  80841fdd                    ; -> bcopy(user,p,L) 0x80461810  (VERBATIM)
```

**No `priv_check_cred` on this path** (the `0x1f9` gate is only in the HOPOPTS `0x80841b4e` /
DSTOPTS-family `0x80841a78` / NEXTHOP `0x80841acd` handlers — see `finding6-rthdr-reach-C2.md` §2).
Only offsets 0 (nxt, free), 1 (len), 2 (type=0), 3 (segleft) are constrained. **Offsets 4…L−1 are
copied verbatim and never validated or mutated.**

### 2.2 The fit is exact

Chunk offset 0 = `ip6r_nxt`; the usable arbitrary payload begins at offset 8 (the Type-0 routing
header's in6_addr array, `ip6r_len/2` × 16 B — not parsed at store time, and we never send on the
socket so it is never parsed at all). Mapping F7's fields onto the chunk:

| F7 field | offset | in RTHDR buffer | controllable? |
|---|---|---|---|
| `kl_list`  O+0x30 | 0x30 | addr[2] bytes 0–7   | yes (arbitrary) |
| `kl_lock`  O+0x38 | 0x38 | addr[2] bytes 8–15  | **yes — holds CFI ptr `0xffffffff8046…`** |
| `kl_unlock` O+0x40| 0x40 | addr[3] bytes 0–7   | yes — CFI ptr |
| `kl_lockarg` O+0x58|0x58 | addr[4] bytes 8–15  | yes — arbitrary arg |
| `kl_autodestroy` O+0x60|0x60| addr[5] bytes 0–3| yes — arbitrary |

Smallest valid size `L=136` (`ip6r_len=16`, 8 addresses, payload to offset 0x87) already covers
through O+0x63. Best fidelity: pick `L=152` (`ip6r_len=18`) to match the softc's exact `malloc(152)`
size. Largest in-bucket: `L=248` (`ip6r_len=30`). **No SSIZE_MAX / length validation touches 0x38
or 0x58** — that validation is specific to `copyinuio` (§4), not to RTHDR.

### 2.3 Residency & grooming

`opt+0x70` holds the pointer for the socket's lifetime; the sticky RTHDR is only consumed when a
packet is *sent* through that pktopts, which the attacker never does — so the kernel performs **zero
writeback** into the buffer after the store `bcopy`. Consequence: this is a **fill-and-hold groom,
not a timing race** — spray many `AF_INET6` sockets each with an identical forged RTHDR; they all
stay resident simultaneously, one lands on the freed softc slot, and it remains forged across the
attacker's `kevent` (and indefinitely after). This is the decisive qualitative advantage over F6 and
over the transient mechanisms below.

### 2.4 The residual (console-only) unknown

Static analysis cannot see the sandbox syscall/AF filter. The RTHDR *content* path is ungated, so
the only question is whether the WebKit sandbox can `socket(AF_INET6, SOCK_DGRAM/RAW, …)` and call
`setsockopt`. This is a sandbox-profile fact, not a kernel-code fact (no 14.00 image here).
Resolution probe (one call): `setsockopt(s, IPPROTO_IPV6=41, IPV6_RTHDR=51, buf, 136)` — success
hands you the persistent holder outright; `EPERM`/`EAFNOSUPPORT` sends you to mechanism 3.

---

## 3. Mechanism 2 — gc pre-dispatch block as a brief hold (re-assessed, WEAK)

Re-assessing gc (`finding6-holder-I1.md`/`I2.md`) against F7's weaker requirement (hold only across
one *attacker-timed* `kevent`, not indefinitely, not across an uncertain op-2 read):

- The gc top handler `0x809300a0` does reach a pre-dispatch sleep (`0x809301c0` → `_sleep
  0x80e322f0`) **before** any cmd/cred check, and holds the live `M_IOCTLOPS` copyin buffer across
  it. An `IOC_IN` cmd with `IOCPARM_LEN ∈ [127,254]` reaches it with verbatim content (dispatch is
  post-sleep), so the *content and bucket are fine*.
- **But the sleep fires only while `proc+0x5c0 == 1`, a state set ONLY by gc's own `d_open` and
  cleared at the end of that same microsecond-scale body.** It is not attacker-pinnable (I1 §3/§4
  facts 1–4, firmware-stable): the hold is only as wide as a concurrent `d_open`'s body and
  auto-releases (timed `_sleep`, `sbt = tunable×1000`, plus the d_open-completion `wakeup`).

**Verdict for F7: a race-widener, not a clean park.** Because the attacker picks the `kevent`
moment, gc could *probabilistically* widen the transient window from "ENOTTY-return" (ns) to
"d_open body" (µs) — but it requires winning two nested races (the mode-3 ioctl sleeping inside a
concurrent d_open's body, AND the `kevent` landing during that sleep) and needs `/dev/gc` open from
the sandbox (console-only). It is **not** a resident-across-trigger hold in the sense mechanism 1
delivers, and offers little over mechanism 3's spray. Do not rely on it. (Secondary devices —
camera/hid/hmd_cmd/hmd_snsr/hmd_3da/hmd2_cmd — have **no** pre-dispatch block at all; I1/I2 §
secondary sweep, re-confirmed: all dispatch on the full cmd word within the first bytes.)

---

## 4. Mechanism 3 — transient M_IOCTLOPS copyin spray (reachable backup)

### 4.1 Mechanism (reused, re-verified `sys_ioctl` `0x806f5fd0`)

```
806f5fe7  bextr r12d,r14d,0xd10    ; IOCPARM_LEN = (cmd>>16)&0x1fff
806f6012  cmp  r12d,0x81 ; jb      ; LEN>=0x81(129) -> heap malloc; else on-stack
806f602a  call 0x80e34bd0          ; data = malloc(LEN, M_IOCTLOPS, WAITOK)   [bucket by size]
806f60d2  call 0x80460eb0          ; copyin(user,data,LEN)  (IOC_IN, sign bit) -> VERBATIM
806f60ea  call 0x806f6170          ; fo_ioctl(fp,cmd,data,td)   <-- handler runs
806f613f  call 0x80e34e80          ; free(data, M_IOCTLOPS)     <-- ONLY after handler returns
```

So an `IOC_IN` cmd with `IOCPARM_LEN ∈ [129,254]` on **any** open fd deposits fully attacker-content,
**header-free** bytes into the **254/"256" bucket** — offset 0 of `data` == O, so O+0x38/0x40/0x58
are raw controlled bytes with **no validation at all**. The buffer is **transient**: for an
unrecognized/inflated-LEN cmd the handler returns `ENOTTY` promptly and `data` is freed at once.

Note `IOCPARM_LEN` max is 254 here (not 256): `LEN=255` → 510 bucket, `LEN=256` → 510 bucket. Use
`LEN ∈ [129,254]` (e.g. 152) to hit the softc's bucket.

### 4.2 Spray-race viability & 256-bucket reuse order

The 256 bucket is a **UMA zone** (`kmemzones[4].kz_zone`), so frees go to the per-CPU bucket cache
and allocs pop **LIFO on the same CPU**. Favorable case: pin the racing threads to the CPU that runs
the dce last-close `free(O,0x98)` (`0x808a2001→0x80e1c6f0`); the very next same-CPU 256-alloc (the
ioctl copyin) pops O back. Adverse factors: cross-CPU bucket migration, zone-bucket refill/drain
boundaries, and interleaving allocations from unrelated kernel activity — all make a *transient*
spray probabilistic, and the free→copyin→use ordering must bracket the `kevent`'s `kl_lock` read.
Multi-thread spray (one thread hammering `ioctl(fd, IOW('?',cmd,152), buf)` in a tight loop per core
while another fires `kevent`) raises the odds but cannot guarantee residency the way mechanism 1's
persistent hold does. **Use mechanism 3 only if mechanism 1's `AF_INET6` surface is unavailable.**

(UMA LIFO/per-CPU caching is structure-general FreeBSD/Sony allocator behaviour, not a 14.00-specific
measurement; the exact per-CPU bucket sizes and drain cadence are console-tunable and would need
on-console characterization to quote a success probability.)

---

## 5. Why `readv`/`writev` (`copyinuio`) does NOT work for F7 (important negative)

The F6 "candidate 2" 256/4096 holder via `copyinuio` is **dead for F7**, for a reason distinct from
F6's. `copyinuio` `0x80991a30`:

```
80991a72  lea  rax,[r12+0x30]           ; size = iovcnt*16 + 0x30 (struct uio header)
80991a7a  call 0x80e34bd0               ; malloc(size, M_IOV)
80991a94  lea  r15,[rax+0x30]           ; iov array at alloc+0x30
80991aa6  call 0x80460eb0               ; copyin(user, iov, iovcnt*16) VERBATIM
80991ad5  mov  qword[r14+0x10],-1       ; uio_offset = -1  (alloc+0x10)
; VALIDATION LOOP (80991ae5..80991b11):
80991aec  r15 = alloc+0x38              ; &iov[0].iov_len
80991af0  r12 = [r15]                   ; iov_len
80991af3  call 0x806f4fe0              ; returns SSIZE_MAX limit
80991aff  cmp  r12,rax ; ja EINVAL      ; iov_len > (SSIZE_MAX - resid) -> reject, free, no block
```

For a 256-bucket size, `iovcnt ∈ {6..13}` (`iovcnt*16+0x30 ∈ [144,256]`), and `alloc+0x30 == O+0x30`
— so the knlist *would* overlay the verbatim iovec region perfectly. **But** `kl_lock` at O+0x38 ==
`alloc+0x38` == **`iov[0].iov_len`**, which the validation loop rejects whenever it exceeds
`SSIZE_MAX` (`0x7fff…`). A CFI table pointer `0xffffffff8046…` has the high bit set ⇒ `> SSIZE_MAX`
⇒ **EINVAL**, buffer freed, never blocks. `kl_lockarg` at O+0x58 is also an `iov_len` slot (same
problem, though its value is a free argument so could be kept small). The `iov_len` slots at
+0x38/+0x48/+0x58/… are exactly where F7 needs kernel pointers — fatal. `readv` is out. (This is why
RTHDR, whose arbitrary region has *no* per-field validation, is the right persistent vehicle.)

Other persistent 256-bucket stores swept and rejected as F7 holders: IPv4 `IP_OPTIONS`
(`ip_pcbopts`, cap `MAX_IPOPTLEN=40` → 64 bucket, and `ip_dooptions`-validated); `ip6_pktopts`
struct itself (0xd0=208 B, 256 bucket, but **not** per-byte user-content — kernel-written pointer
slots); `ip_msource` nodes (`malloc(0x30)` → 64 bucket, family-validated sockaddrs); `sendmsg`/
`SCM_RIGHTS` (mbuf zones, not general kmem); `poll`/`select` (per-element writeback clobbers an
8-aligned pointer slot). None provides a verbatim, unvalidated 129–254 B general-kmem store the way
RTHDR does.

---

## 6. 13.60 ↔ 14.22 stability & console caveats

- **RTHDR handler**: 13.60 `0x808469dd` is byte-identical — same `movzx [rsi+1]` / `lea [rdi*8+8]` /
  `len==L` / even / `!=0` / `type==0` / `segleft==len/2` / `clearpktopts(0x33)` / `malloc` /
  `mov [opt+0x70]`. Call targets differ (clearpktopts `0x80846200`, malloc `0x80e18b50`). No
  priv_check on either firmware.
- **kmemzones**: 13.60 `0x82e0b8d0`, byte-identical `kz_size`; 254/"256" bucket serves 127–254 on
  both. dce softc `malloc(0x98)` → same bucket on both.
- **sys_ioctl / copyinuio**: both firmware-stable (sys_ioctl malloc-before / free-after-handler and
  `cmp 0x81` threshold; copyinuio `+0x30` header and iov_len SSIZE_MAX loop) — see
  `finding6-persist-E2.md`/`-C1`.
- All load-bearing facts are **structure/zone/non-priv**, independent of 14.00 text RVAs. The single
  console-only item is the sandbox AF/syscall surface for mechanism 1 (`AF_INET6`+`setsockopt`
  reachable?); if yes, Gate 1 is cleanly passed; if no, fall back to mechanism 3's transient spray,
  whose reachability (`ioctl` on an already-open fd) is not in doubt.

---

## Conclusion

Gate 1 — the reachability wall that killed Finding 6 — does **not** kill Finding 7. There is a
clean, non-privileged, static-proven **persistent** 256-bucket holder (`setsockopt(IPV6_RTHDR)`,
`ip6r_len` even in 16–30, verbatim payload at offsets ≥8 overlaying the entire knlist, retained at
`ip6_pktopts+0x70` for the socket lifetime) that keeps all forged knlist fields resident
indefinitely — covering any attacker-timed `kevent` by construction, not by race. The reclaim
content control is total and unvalidated at the F7 offsets. The sole open question is console-only
and narrow: whether the sandbox can open an `AF_INET6` socket and call `setsockopt`. If it cannot,
the transient `M_IOCTLOPS` ioctl-copyin spray (mechanism 3, unquestionably reachable) still places
the same forged content in the bucket, at the cost of a probabilistic same-CPU UMA-LIFO race instead
of a durable hold. Either way, 256-zone controlled-content reclaim is reachable — a materially
better position than Finding 6 ever reached.

## Multi-O rework (2026-12-06) — why the single-O reclaim capped at 1 survivor, and the fix

On-console the single-O `dce_cap62.js` chain was correct and crash-free across 50+ runs but the 256-zone
reclaim landed 0/~25 survivor-runs, and `EV_DELETE_ok` never exceeded **1** regardless of PREBURST
timing. IDA (14.22) explains the hard cap — it is structural, not a counter bug:

- **Attach `sub_FFFFFFFF80E76370`** (filter -13 f_attach): target pid = `*(curproc+0xbc)` (OUR pid),
  taken from the running thread — NOT from the kevent ident. The ident's `key` does not select the O.
- **Lookup `sub_FFFFFFFF808A1400(pid)`**: walks the global softc list (`*0x83b44488`, link at O+0x70)
  and returns the **first** O with `O->pid == pid` (`cmp [rax+0x80],pid`; the only test). So every one
  of our N knotes attaches to the **same head O** for our pid.
- **Dtor `sub_FFFFFFFF808A1EC0`**: `0x80e755c0` drops **all** of the proc's -13 knotes, THEN unlinks +
  `free(O)`. Only a knote that attaches in the tiny post-drop / pre-unlink window dangles. One close =
  one window = ~1 dangling knote. More keys on one O do not add reclaim lotteries (all point at the
  same freed O) — if it is reclaimed with our content, all fire (idempotent); if not, none fire.

**Fix = true multi-O.** `/dev/dce` is per-open cdevpriv, so M opens create M distinct softcs (all our
pid, linked head-first). The child ROP now: pins core 5 → opens `N_ITER` dce fds → SETUP 48-sock RTHDR
pool → closes the fds **head-first** (last-opened = current head the attach resolves to), each trailed
by `nanosleep(ts_cycle)` → FILL(7) → DRAW(48). Main fires `N_ITER` attach-bursts (distinct idents per
cycle; same ident = update not add), one aligned to each close window via a matching per-cycle sleep,
then one fire-burst over all `N_ITER*N_KEYS` idents. This yields up to `N_ITER` independent dangling-
knote lotteries per run AND a deeper 256-freelist (N_ITER freed slots) for the DRAW to hit. `preburst`
pinned 160k (best prior single-O straddle band); the sweep now walks `CYCLE_SWEEP` (per-close cadence,
10k–400k ns), persisted in localStorage key `cap62_cyc`. `N_ITER=4`, SELFTEST (MARKER) for first
validation: a single MARKER landing proves multi-O beats the WebKit 256-zone contention wall. Probe:
`src/poc/dce_cap62.js` (staged to `payload.js`).

### RESULT (2026-12-06): multi-O is structurally defeated — DEAD END, reverted to N_ITER=1

On-console, every multi-O run gave `survivors=[0,0,...]` (all `EV_DELETE` → ENOENT) across the full
`cycle` sweep and both opens-in-child and opens-in-main variants, while the single-O reliably produced
1 survivor. Decompiling the dtor's knote-drop settles it:

```
dtor 0x808a1ec0 -> 0x80e755c0 -> kqflxwt2(proc, -13, *(proc+0xbc)=pid, 0)   (0x8051d120)
```

`kqflxwt2` walks the **entire proc kqueue hash** and detaches every knote matching `kn_filter==-13`
**and** `kn_pid==pid`, with `a4==0` so **no ident/O filter** — it is O-INDEPENDENT. Therefore any close
after the first sweeps *all* of the proc's -13 dangling knotes, including ones left dangling by earlier
closes, **before** the FILL/DRAW reclaim and **before** our batched `EV_DELETE`. In a "close-all →
reclaim → delete" shape every dangle from close *i* is consumed by close *i+1*'s drop → 0 survivors at
delete time. The single-O worked only because nothing closed after it.

**Conclusion.** The dce F7 UAF yields exactly **one** usable dangling knote per race; multiple closes
cannibalize each other. A correct multi-O would require fully sequential per-O `close → reclaim → fire`
before the next close — i.e. N independent single-O attempts = N× *trials*, NOT better per-trial reclaim
odds. Re-running the page already supplies those trials. **Multi-O does not raise the reclaim probability,
which is the real 0/~25 blocker.** Reverted `dce_cap62.js` to `N_ITER=1` (collapses cleanly to the proven
single-O straddle; loop machinery retained for a possible future per-O sequential rework). Next lever
must attack the single-O 256-zone reclaim itself (alternative spray / UMA mechanics), or bank the chain.

## Game-process port (2026-12-08, pid 89, 14.00) — SELFTEST NEGATIVE

`lua-probes/archive/f7_fire.lua` is now syntax-clean and uses the proven core-5 sequence: 48 sticky
RTHDR holders → close `/dev/dce` → clear 7 → redraw 48 forged holders → `EV_DELETE`. The write target is
only a userland marker. Fixes required before a valid run: resolve `open`, synchronize the closing child,
perform setup/fill/draw on the freeing CPU, and use `EV_DELETE` rather than the no-op `EV_ENABLE`.

Live results with F12 slide `0x41410000`: valid runs at `close_at=2` and `close_at=5` both had
`EV_ADD_ok=24/24`, `EV_DELETE_ok=24/24`, and `T+0x10=0`. Earlier delayed variants stopped at 2–6 registrations and also produced no marker. Thus the
game port has **not demonstrated a controlled kernel write**; neither a surviving dangling knote nor a
successful forged reclaim is established by these return counts. Do not claim kernel R/W from this probe.

Follow-up reclaim trials kept the exact core-5 setup/fill/draw sequence but stopped registrations at the
first close indication (`close_at=4` after close; `close_at=6` with the indication moved before `close`).
Both still returned `T+0x10=0`. Preventing post-close registrations alone therefore did not land the forged
reclaim. `luac5.1 -p` passes after these edits.

A post-draw `getsockopt(IPV6_RTHDR)` readback oracle then reported `live=48/48 forged=48/48`: every holder
contains the exact `kl_lock` thunk and `kl_lockarg` user pointer. The same run stopped at `close_at=1`, had
`EV_DELETE_ok=1/24`, and still returned `T+0x10=0`. The ROP draw is therefore executing correctly; the open
failure is specifically that none of those forged chunks is proven to occupy the freed dce softc (or that no
usable dangling knote reaches it), not malformed spray content or a skipped draw.

Operational: never use `fd_cleanup.lua`'s blind close as routine hygiene—it killed pid 80 on 2026-12-08.
The F7 probe now closes its own captured socket fds, dce fd, and kqueue on normal completion. `luac5.1 -p`
passes after the final edit.
