# Finding 6 — a PERSISTENT, non-priv, user-content 4096-zone holder for the forged EOP+SUB (report E2)

2026-12-02 · Static RE only, read-only, authorized Sony HackerOne audit. Addresses are **unslid link
addresses** (base `0xffffffff80210000`); short `0x80…` = `0xffffffff80…`. Verified with capstone 5.0.7
directly against `14.22/kernel.elf` and `13.60/kernel.elf` (parsing PT_LOAD headers); no 14.00 text on
disk. Ghidra NOT opened (parallel agent holds the lock). Zone model (kz_size `…2046 | 4094…`, request
2047–4094 → "4096" zone) is taken from `finding6-rthdr-reach-C2.md §3` (read from `kmemzones[]` in both
ELFs this day) and is the premise throughout.

---

## CONCLUSION (first)

The op-2 read needs the freed 0x840 EOP reclaimed by a chunk that (a) lands in the general-kmem **4096
zone** (request 2047–4094), (b) lets us set **`[EOP+0x10]=id`** (the dce list-match key) **and
`[EOP+0x830]=SUB`** (the sub-object pointer), and (c) **stays allocated** while we issue `ioctl(op2)`.

**There is NO generic, always-present syscall that yields such a holder, because every generic
blocking/stored kmem buffer writes kernel bytes at a load-bearing offset.** The fully-verbatim holder
the EOP needs can only come from a **device-specific blocking path**, which must be enumerated
on-console. Concretely:

1. **BEST design — a blocking, non-privileged, `IOC_IN` ioctl with `IOCPARM_LEN` in 2047–4094.** This
   is the *only* mechanism that gives a 100%-verbatim, contiguous, persistent 4096-zone chunk (so it can
   carry both `+0x10` and `+0x830`, with SUB self-contained inside the EOP body). The mechanism is
   **proven firmware-stable**: `sys_ioctl` does `malloc(IOCPARM_LEN, M_IOCTLOPS, WAITOK)` + `copyin`
   **before** any handler cred check, and frees the buffer **only after** `fo_ioctl` returns (14.22 free
   at `0x806f612a`, after the `fo_ioctl` call `0x806f60ea`→`0x806f6170`). So **if the handler sleeps,
   the verbatim 4096-zone copyin buffer is held for the whole sleep.** Content control is total;
   non-priv is structural (malloc+copyin precede the handler). **The one unknown is which sandbox-open
   device recognizes a `≥0x81`, `IOC_IN`, 2047–4094 command and blocks on it.** dce's own blocking
   event-wait sibling (`cmd 0xc0188213 → 0x80a777c0`) is **NOT usable**: it is cred-gated
   (`0x80811680`, system-capability/cap-bit-62, which WebKit fails — confirmed by the master sweep) and
   its `IOCPARM_LEN` is only `0x18`. Static per-device enumeration of gc/ajm/hid/zlib is obstructed here
   because Sony registers device handlers through a **jmp-thunk dispatch table**, not plain-pointer
   `cdevsw` (see §4), so the concrete command is a **console-enumeration item**, not a static one.

2. **RUNNER-UP — a blocking `readv`/`writev` (fully static-proven, generic, non-priv).** `copyinuio`
   makes **one** `malloc(iovcnt*16 + 0x30, M_IOV, WAITOK)`; with **`iovcnt = 129` the size is exactly
   `0x840`** → 4096 zone, the same bucket as the EOP. The iovec payload at **`alloc+0x30`** is
   **verbatim user content** (`copyin` of the whole iovec array, no validation while it blocks), and the
   buffer is **held for the entire blocking read/write** on an empty pipe/socket (freed only after the
   I/O returns). It is generic (no device needed) and non-priv. **BUT it cannot be the EOP holder**: the
   kernel writes a `struct uio` header into `alloc[0x00..0x2f]`, forcing **`[EOP+0x10] = uio_offset =
   0xffffffffffffffff`**, which fails the dce match `cmp dword[EOP+0x10], id` (`0x808a0fe0`, id∈[0x10,
   0x3f]). It **is an ideal persistent holder for the 0x18 SUB** (and for anything `[EOP+0x830]` points
   at): the SUB's `cap`/`head`/`tail(=idx)` all live in the verbatim iovec region, fully controllable,
   and the gadget's 4-byte writeback to `[SUB+8]` lands harmlessly in a parked iovec.

3. **Recommended construction:** solve the SUB half with a **blocking `readv` (proven today)** and the
   EOP half with a **blocking device ioctl (command TBD on-console)** — or, if no blocking ioctl is
   found, a device *write/ioctl that `malloc`s + `copyin`s + stashes/sleeps with no leading header*
   (same console hunt). This cleanly separates the one remaining console unknown (a header-free blocking
   4096 reclaim for the EOP body) from everything now static-proven.

**Candidate 2 (IP_MSFILTER / MCAST source filters) is REJECTED** (§3): the persistent store is
**per-source `malloc(0x30)` `ip_msource` RB-tree nodes → "64" zone**, plus a fixed-size `in_mfilter`
head — fragmented small nodes, never a contiguous 2047–4094 chunk, and the content is
family-validated sockaddrs, not arbitrary bytes. `poll`/`select` are also rejected (§3): both write
the result field back into every element (`revents` / output fd_sets), clobbering any 8-byte pointer at
an 8-aligned offset (fatal for `+0x830`). IPv6 options were already a confirmed dead end
(C1/C2; `HOPOPTS/DSTOPTS` priv gate EPERM-confirmed on-console, RTHDR capped at 2040).

---

## 1. The holder requirement, pinned to the actual gadget (14.22 `0x808a0ee0`)

Create/lookup path, disassembled this session:
```
808a0eee  mov ecx,[rsi+4]              ; F = arg[+4]
808a0ef6  test ecx,0x3000 ; je EINVAL  ; require bit12|bit13  -> id>=0x10
808a0f0a  bextr ebx,ecx,0x608          ; id = (F>>8)&0x3f   (ebx)
808a0f0f  mov ecx,[rsi]  ; cmp 2 -> op2 ; cmp 1 -> op1 ; 0 -> create
; --- create: ---
808a0f3c  mov edi,0x840 ; call 0x80e1c6e0 (sce_malloc,type 0x13,line 0xa6) ; EOP = malloc(0x840)
808a0f71  mov edi,0x18  ; call 0x80e1c6e0                                   ; SUB = malloc(0x18)
808a0f97  mov [r15+0x830],rax          ; EOP->sub = SUB
808a0fc7  mov dword[SUB],0x40          ; cap=0x40 ; head/tail/… zeroed
808a0fe0  cmp dword[rax+0x10],ebx      ; *** LIST MATCH: dword[EOP+0x10] == id ***
808a0fe9  mov rax,[rax+0x838]          ; next = EOP->next
808a0ff5  mov [r15+0x10],ebx           ; new EOP->id = id  (at +0x10)
808a1004  mov [r14+0x68],r15           ; publish at softc+0x68
```
So the holder bytes that matter are exactly **`dword[EOP+0x10] = id`** and **`qword[EOP+0x830] = SUB
ptr`**, and the SUB needs `[+0]=cap≠0`, `[+4]=head`, `[+8]=tail=idx` with `head≠tail` (per D1). The EOP
is a `malloc(0x840)` = 2112 → 4096 zone; a reclaim must be the same size-selected general-kmem zone.

## 2. Mechanism proof — `sys_ioctl` holds the copyin buffer across a blocking handler

`sys_ioctl` @ `0x806f5f70` (14.22), the load-bearing instructions (this session):
```
806f5fe7  bextr r12d,r14d,0xd10        ; IOCPARM_LEN = (com>>16)&0x1fff  (max 0x1fff)
806f6012  cmp r12d,0x81                 ; >=0x81 -> heap path
806f602a  call 0x80e34bd0               ; data = malloc(IOCPARM_LEN, M_IOCTLOPS, WAITOK)   [4096 zone if 2047..4094]
806f608b  call 0x80460c20               ; copyin(user_arg, data, len)   (IOC_IN branch, com bit31)  -> VERBATIM
806f60ea  call 0x806f6170               ; fo_ioctl(fp, com, data, …)    <-- HANDLER RUNS HERE (may sleep)
806f612a  cmp r12d,0x81 ; jb ; call 0x80e34e80   ; free(data, M_IOCTLOPS)   <-- ONLY after fo_ioctl returns
```
The malloc + copyin happen **before** `fo_ioctl` and the free happens **after** it. Therefore the
verbatim 4096-zone `M_IOCTLOPS` buffer is alive for the **entire duration** the device/socket handler is
executing — including any `tsleep`/`cv_wait`/`sbwait` it does. The cred check that blocks the dce
siblings lives *inside* the handler (dispatcher `0x808a1e23/e4b/e75` → `0x80811680`), i.e. after the
copyin — so the malloc+copyin itself is **never cred-gated**. `M_IOCTLOPS` is only an accounting tag;
the zone is chosen by size alone (identical `bextr 0xd10`/`cmp 0x81`/malloc in 13.60 per C1). This is
the whole of candidate 1: a blocking handler converts the already-confirmed *transient* ioctl-copyin
reclaim into a **persistent, fully-verbatim** one, from a dedicated thread (`thr_new` console-confirmed).

Why no generic fd gives this for free: an *unknown* command returns `ENOTTY` immediately (no sleep), so
the buffer frees at once. We need a device that **recognises** a 2047–4094 `IOC_IN` command **and
sleeps** on it. That is a property of specific drivers (see §4).

## 3. Candidate evaluation (confirm/reject, with disassembly)

### 3a. Blocking ioctl — CONFIRMED mechanism; concrete command is a console item
- dce sibling `0xc0188213 → 0x80a777c0` **sleeps on the dce event table** but is **cred-gated**
  (`0x808a1e6e: mov rdi,[r14+0x140]; call 0x80811680; test eax,eax; je EINVAL`) and `IOCPARM_LEN=0x18`
  — **rejected on both counts**. `0x40d08214`(208)/`0x9ce88211`(7400) are also cred-gated, and
  `0x9ce88211`'s 7400 bytes land in the **8192** zone, not 4096. So **dce yields no usable blocking
  holder**. The reachable blocking command must be in the other sandbox-open devices (gc/ajm/hid/zlib),
  found on-console.

### 3b. `readv`/`writev` (`copyinuio`) — CONFIRMED 4096-zone verbatim holder; SUB-only
`copyinuio` @ **14.22 `0x80991a30`** / **13.60 `0x809928a0`** (byte-identical shape):
```
cmp esi,0x400 ; ja EINVAL          ; iovcnt <= UIO_MAXIOV (1024)
shl r12d,4                          ; iovcnt*16
lea rax,[r12+0x30]                  ; size = iovcnt*16 + sizeof(struct uio)=0x30
call malloc (0x80e34bd0 / 0x80e18b50 ; M_IOV, WAITOK)
lea r15,[rax+0x30]                  ; iov = alloc+0x30
copyin(uap->iovp, iov, iovcnt*16)   ; VERBATIM user content at +0x30
mov [r14+0x00],r15                  ; uio_iov
mov [r14+0x08],iovcnt
mov qword[r14+0x10],0xffffffffffffffff  ; *** uio_offset = -1  (== EOP+0x10) ***
```
`sys_readv` (`0x806f52f0`) frees this one allocation (`free …,M_IOV` at `0x806f53a5`) **after**
`dofileread`/`fo_read` (`0x806f53e0`) returns. On an empty pipe/socketpair read end, `fo_read` sleeps
(`sbwait`/`piperd`) indefinitely, so the buffer is **held**. `iovcnt=129 → malloc(0x840)` (4096 zone,
same as the EOP). The iovec region `[+0x30, +0x30+iovcnt*16)` is **fully user-controlled 8-byte-granular**
(`iov_base`,`iov_len` pairs), with **no kernel writeback while blocked**.
- **As EOP holder: REJECTED** — `alloc[+0x10] = uio_offset = -1`, and the dce match is `cmp
  dword[EOP+0x10], id` with `id∈[0x10,0x3f]` (`0x808a0fe0`), so the forged EOP is never found.
  `preadv`/`pwritev` would let us set `uio_offset`, but they require a seekable fd → cannot block.
- **As SUB holder / `[EOP+0x830]` target: IDEAL** — lay the 0x18 SUB anywhere in the verbatim iovec
  region; `cap=[SUB+0]`, `head=[SUB+4]`, `tail/idx=[SUB+8]` all fully controlled; `head≠tail` trivially
  arranged; the per-call 4-byte writeback `[SUB+8]=…` lands in a parked iovec (harmless). This solves
  the SUB-persistence half outright, generically and non-priv.

### 3c. IP_MSFILTER / MCAST source filters — REJECTED
The persistent store is **not** a contiguous buffer. Each source is an individual node:
```
14.22 0x80b1c7b7 / 0x80b1ccee:  mov edi,0x30 ; lea rsi,[ip_msource mtype 0x827903b0] ; mov edx,0x101
                                 call 0x80e34bd0   ; node = malloc(0x30, M_IPMSOURCE, NOWAIT|ZERO)
0x80b1cce0:  cmp qword[rdi+0x58],0x200   ; per-socket source cap = 512
```
`malloc(0x30)` = 48 bytes → **"64" zone**, one per source, held in an RB tree; the `in_mfilter` head
(`mtype 0x827903e0`) is fixed-size. Nothing contiguous, nothing in 2047–4094, content is
family-validated sockaddrs. Cannot alias or carry the EOP. (A transient copyin of the source array
during `setsockopt` is the same throwaway class as the ioctl copyin — not persistent.)

### 3d. `poll`/`select` — REJECTED
Both `malloc` a user-sized element array and block, but the kernel **writes the result field of every
element back into that buffer**: `poll` sets `revents` (2 bytes at `+6/+7` of every 8-byte `pollfd`),
`select` rewrites the output `fd_set`s. A `pollfd` buffer reaching 4096 (`nfds≈256`) therefore has its
`+0x836/+0x837` bytes (top of the `+0x830` pointer slot) zeroed → the SUB pointer becomes non-canonical.
Usable only as a degraded SUB holder; useless for the EOP's `+0x830`.

### 3e. Others swept (all reject for a persistent contiguous 4096 kmem holder)
- `IP_OPTIONS` caps at `MAX_IPOPTLEN=40`; `SOL_SOCKET`/`TCP` options store inline/fixed-small values.
- SysV IPC / POSIX mqueue: **nosys/missing** (master audit). `sendmsg`/`SCM_RIGHTS` and large sends:
  **mbuf/cluster** zones, not general kmem. AIO/named-obj/socket: **dedicated UMA zones**. `extattr`:
  uio path + needs writable fs. None is a general-kmem contiguous 2047–4094 user-content store.
- **General principle established:** the uio family (`readv/writev/recvmsg/sendmsg`) always prepends a
  `struct uio` header; `poll/select` always writeback; only a **device-specific** blocking
  ioctl-copyin or `d_write`-with-`copyin` yields a **header-free** persistent 4096 chunk. So the EOP
  holder is inherently a per-driver console hunt, not a generic syscall.

## 4. Why static per-device enumeration stalls (and the console method)

Device handlers are reached via an 8-byte `jmp rel32` **thunk table**, not a plain-pointer `cdevsw`:
`ptr(dce dispatcher 0x808a1cf0)` finds nothing, but there is a `jmp 0x808a1cf0` thunk at `0x80473b90`,
and the dispatch record that references that thunk sits at `0x80fc2100` inside a `{0x08, thunk_ptr,
data_ptr}`-triple table (`0x80fc20c8…`). Walking this to d_ioctl for gc/ajm/hid/zlib and then proving a
*blocking* large-`IOC_IN` command is lengthy and, for the "does it sleep" part, runtime-dependent.
**On-console enumeration is the right tool:** from the sandbox, for each open device fd, issue
`ioctl(fd, _IOW('?',cmd,buf4096), buf)` sweeping `cmd` and watch for one that **does not return
promptly** (blocks) — that call is holding a verbatim 4096-zone copyin buffer for as long as it blocks.

## 5. Non-priv proofs
- **ioctl-copyin:** malloc+copyin precede `fo_ioctl` (§2); no cred check on that path. `ioctl(2)` is used
  by the chain already.
- **`readv`/`writev`:** plain file syscalls (sysent[120]/[121], narg=3), no gate; empty pipe via
  `pipe2`/`socketpair` (generic). 
- Neither touches `priv_check`/authid; both are class-1 "generic syscall" in the master sweep. (dce's
  blocking sibling is the counter-example — cred-gated at `0x80811680`, WebKit fails it.)

## 6. Firmware stability (13.60 ↔ 14.22)
- `copyinuio`: identical structure — `cmp esi,0x400`/`shl r12d,4`/`lea [r12+0x30]`/malloc/`lea [rax+0x30]`
  /`uio_offset=-1`. 14.22 `0x80991a30` (malloc `0x80e34bd0`) / 13.60 `0x809928a0` (malloc `0x80e18b50`).
  So `iovcnt=129 → 0x840 → 4096 zone` and the `+0x10 = -1` fact both hold on 13.60, high confidence 14.00.
- `sys_ioctl` malloc-before-handler / free-after-handler: same shape both kernels (C1 confirmed
  `bextr 0xd10`/`cmp 0x81`/malloc; this report adds the 14.22 free at `0x806f612a` after `fo_ioctl`).
- dce id-match `cmp dword[EOP+0x10],id` and `EOP=malloc(0x840)` / `SUB=malloc(0x18)`: byte-identical per
  D1/D2 (13.60 `0x808a49f0`). `ip_msource = malloc(0x30)`: same in both (the audit-wide stable net code).
- `kmemzones` 2046|4094 boundary: byte-identical (C2 §3). So "4096 zone = request 2047–4094" holds 14.00.

## 7. Must be confirmed on-console
1. **The concrete blocking ioctl (the EOP holder).** Enumerate open devices (gc/ajm/hid/zlib; dce is
   out) for an `IOC_IN`, `IOCPARM_LEN∈[2047,4094]` command whose handler blocks — the §4 sweep. Until
   found, the EOP body's *persistent verbatim* reclaim is the one open primitive. (`d_write`+`copyin`
   blocking paths count equally.)
2. **`readv` SUB holder liveness + aliasing.** That a blocked `readv(empty_pipe, iov, 129)` from a
   `thr_new` child keeps its `0x840` M_IOV chunk in the 4096 zone precisely while `ioctl(op2)` runs, and
   that it can be sprayed to land where `[EOP+0x830]` points (needs the EOP/heap-addr leak — the
   separate standing gap).
3. **Zone-header premise** (shared with C2 §5): that 14.00 `malloc` adds no per-request header before
   bucket selection, so `malloc(2112)` and a 2047–4094 request share the 4096 zone.

---

### Appendix — addresses (14.22 / 13.60, unslid)
`sys_ioctl` 0x806f5f70 / 0x806fcf40 (IOCPARM `bextr …,0xd10`; malloc 0x80e34bd0/0x80e18b50 @ `…602a`;
copyin 0x80460c20; `fo_ioctl` wrapper 0x806f6170; free 0x80e34e80 @ `0x806f612a`) · dce op handler
0x808a0ee0 / 0x808a49f0 (id match `cmp dword[rax+0x10],ebx` @ 0x808a0fe0; `EOP=malloc(0x840)` @
0x808a0f55; `SUB=malloc(0x18)` @ 0x808a0f8a, stored `[r15+0x830]`) · dce dispatcher 0x808a1cf0 (thunk
0x80473b90; record @ 0x80fc2100) · dce blocking sibling 0x80a777c0 (cred gate 0x80811680 @ 0x808a1e23/
e4b/e75) · `copyinuio` 0x80991a30 / 0x809928a0 (`cmp esi,0x400`; `lea [r12+0x30]`; `uio_offset=-1`) ·
`sys_readv` 0x806f52f0 / 0x806fc2c0 (copyinuio call; free M_IOV @ 0x806f53a5 after dofileread 0x806f53e0)
· `ip_msource` malloc(0x30) sites 0x80b1c7b7 / 0x80b1ccee (mtype 0x827903b0) · `in_mfilter` mtype
0x827903e0 · `kmemzones` 0x82e3c390 / 0x82e0b8d0.
