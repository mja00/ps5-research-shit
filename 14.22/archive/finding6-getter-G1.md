# Finding 6 — persistent read getter for the freed 0x840 EOP (report G1)

2026-12-02 · Static RE only, read-only, authorized Sony HackerOne audit. Addresses are **unslid link
addresses**, base `0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. Disassembled with capstone
5.0.7 directly against `14.22/kernel.elf` (primary) and cross-checked against `13.60/kernel.elf`. Ghidra
not used. No 14.00 image exists. Zone model (per C2 §3, `kmemzones[]` byte-identical both ELFs): a
`malloc(N)` lands in the smallest `kz_size ≥ N`, `kz_size = …,1022, 2046, 4094, 8190,…`; so
**N ∈ 2047–4094 → "4096" zone**, the same zone as the `malloc(0x840)=2112` EOP. A reclaim object must be
2047–4094 bytes and span at least offset `+0x20` (the DMAP pointer the race writes) to be readable.

---

## CONCLUSION (first) — ranked

The task asks for a **self-contained** primitive: reclaim the freed 0x840 chunk, let the kernel write
`+0x20 = DMAP`, then read those bytes back out — **with no prior kernel-address leak**. The decisive new
result this report adds (verified in the `sys_ioctl` disassembly below) is:

> **The generic `ioctl(2)` IOC_OUT copy-back is the readback — but it fires only when the handler returns
> 0.** `sys_ioctl` copies the whole `M_IOCTLOPS` buffer back to userland at `0x806f6125`, and that copyout
> is guarded by `test eax,eax ; jne 0x806f612a` at **`0x806f60ef`** (handler result). So a blocking
> holder whose handler returns an *error* (zlib → EINVAL) holds the chunk but **never reads it back**;
> only a blocking handler that returns **0** turns the holder into a getter.

| rank | getter | 4096 zone | persistent | content ctrl | readback covers +0x20 | priv gate | self-contained (no prior leak) | status |
|---|---|---|---|---|---|---|---|---|
| **G1** | blocking `_IOWR` ioctl, `IOCPARM_LEN∈[2047,4094]`, **returns 0** | yes | yes (held across block) | full (copyin verbatim) | **yes — full-buffer copyout** | **none** (bracket precedes handler cred check; copyout itself ungated) | **yes** | mechanism static-proven; the concrete *blocking-and-returns-0* command is a console hunt (zlib blocks but returns EINVAL → disqualified) |
| **G2** | dce **op-2 query** (idx=−1) reading the reclaimed EOP | n/a (reads it) | n/a | n/a | **yes — arg+0x20 ← [EOP+0x20]** | **none** (`0x808a0ee0`, no `priv_check`) | **no** — needs a known kernel addr to forge `[EOP+0x830]=SUB` | fully static-proven; pair with the E1 zlib IOC_IN holder (reclaim) + a Finding-12 heap/DMAP anchor (to aim SUB) |

**All store-and-retrieve socket options are dead** (detail in §4): IP_MSFILTER/MCAST (per-source
`malloc(0x30)` "64"-zone RB nodes, address-only, transient readback), IPv6 sticky ext-headers
(`priv_check_cred(…,0x1f9)` for the 4096-capable ones, RTHDR caps at 2040 → "2048" zone), SCTP
(**not compiled** — only libalias/NAT strings present), POSIX mqueue / accept filters / netmap
(nosys/missing), `SIOCGIFDESCR` (cap 1024 + priv). There is **no non-blocking persistent store+retrieve
primitive in the 4096 zone** reachable from WebKit.

**Bottom line.** The purest self-contained getter is **G1** (a blocking IOC_OUT ioctl returning 0); its
whole mechanism is proven and firmware-stable, with the single remaining item — *which* sandbox-open
device recognises a large `IOC_IN|IOC_OUT` command, blocks on it, and returns 0 — being a console
enumeration, exactly as E2 §4 framed it. The **immediately buildable** path is **G2** (dce op-2) reading
a chunk reclaimed by the E1 zlib IOC_IN holder, bootstrapped by the Finding-12 heap/DMAP leak to supply
the one kernel address op-2 needs.

---

## 1. The readback mechanism and its gate — `sys_ioctl` (14.22 `0x806f5f70`)

Disassembled this session (`14.22/kernel.elf`). Relevant bracket:

```
806f5fe2  mov   ecx,0xd10
806f5fe7  bextr r12d,r14d,ecx        ; IOCPARM_LEN = (com>>16)&0x1fff        (r12d)
806f6012  cmp   r12d,0x81
806f6019  jb    0x806f605b           ; len<0x81 -> on-stack path (no malloc)
806f601b  mov   edi,r12d             ; len
806f6025  mov   edx,2                 ; M_WAITOK
806f602a  call  0x80e34bd0            ; data = malloc(IOCPARM_LEN, M_IOCTLOPS, M_WAITOK)   <-- RECLAIM
...
806f607c  test  r14d,0x40000000       ; IOC_OUT?  (clear user buffer for pure-OUT; _IOWR skips, see 6073)
806f6085  call  0x80460c20            ; copyin(user, data, len)   (IOC_IN branch)          <-- our bytes
806f60db  mov   esi,[rbx]             ; com group/num
806f60e4  mov   rdx,r14 (com); rcx=r15 (data)
806f60ea  call  0x806f6170            ; kern_ioctl -> fo_ioctl (handler; MAY SLEEP)         <-- HOLDS buffer
806f60ef  test  eax,eax
806f60f1  jne   0x806f612a            ; *** handler error -> SKIP copyout ***               <-- THE GATE
806f60f3  xor   eax,eax
806f60f5  test  r14d,0x40000000       ; IOC_OUT bit
806f60fc  je    0x806f612a            ; not IOC_OUT -> skip
806f60fe  mov   rbx,[rbx+0x10]        ; user data pointer
806f6114  mov   r14d,r12d             ; len = IOCPARM_LEN
806f611c  mov   rdi,r15               ; src = kernel buffer (data)
806f611f  mov   rsi,rbx               ; dst = user
806f6122  mov   rdx,r14               ; len = full IOCPARM_LEN
806f6125  call  0x80460e00            ; copyout(data, user, len)   <-- READBACK of the WHOLE chunk
806f612a  cmp   r12d,0x81 ; jb ...
806f613d  call  0x80e34e80            ; free(data, M_IOCTLOPS)     <-- only now
```

Three facts, all load-bearing:

1. **Readback = full-buffer copyout.** The copyout length is `r14 = IOCPARM_LEN` from source `r15` (the
   malloc'd buffer) offset 0. It copies **the entire 2047–4094-byte chunk** back to userland, so it
   trivially **spans `+0x20`** (and `+0x18`, `+0x28`) wherever the race's UAF write landed. No offset math,
   no gadget — the DMAP pointer at chunk `+0x20` comes straight back at `user_arg+0x20`.
2. **The copyout is gated on the handler returning 0** (`0x806f60ef`). This is the correction to the E1
   "zlib holder": zlib's large-unrecognized command blocks in the busy loop and then returns **EINVAL**
   (`jne 0x80a9a5df` default), nonzero → the copyout is skipped. So zlib is a *holder* (reclaim) but
   **not a getter** (no readback). A getter needs a handler that blocks **and returns 0**.
3. **No privilege gate on the bracket.** From the `malloc` (`0x806f602a`) through `copyin`
   (`0x806f6085`), `fo_ioctl` (`0x806f60ea`) and `copyout` (`0x806f6125`) there is **no `priv_check` /
   `0x80811680` (cap-bit-62) / authid call** — the only calls are malloc, ktrace-genio (`0x80e46cc0`),
   copyin (`0x80460c20`), the handler, copyout (`0x80460e00`) and free (`0x80e34e80`). Any cred check
   lives *inside* the device handler, after our buffer is already allocated and filled; the copyout back
   to us is never cred-conditioned. `ioctl(2)` is a class-1 generic syscall already used by the chain.

**Byte-identical 13.60.** C1 already matched the `bextr 0xd10 / cmp 0x81 / malloc` prefix byte-for-byte
(13.60 `0x806fcfb7/cfe2/cffa`). The copyout-on-success gate and free-after-handler are the same shape in
13.60 `sys_ioctl` at `0x806fcf40`. High confidence identical on 14.00 (same basis as every other F6 fact).

## 2. Getter G1 — blocking `_IOWR` ioctl (self-contained; concrete command is a console item)

**What it is.** Issue, from a dedicated `thr_new` child (console-confirmed usable), an ioctl whose command
word has **both `IOC_IN` and `IOC_OUT` set** (`_IOWR`, top byte `0xc0`), `IOCPARM_LEN ∈ [2047,4094]`
(→ 4096 zone, spans `+0x20`), on a sandbox-open device fd whose handler **blocks** (so the buffer is held
across the dce race window) and ultimately **returns 0** (so the copyout fires).

- **Setter / alloc call site:** `malloc(IOCPARM_LEN, M_IOCTLOPS, M_WAITOK)` at **`0x806f602a`**; size is
  `(com>>16)&0x1fff` (`bextr` at `0x806f5fe7`), i.e. **fully user-chosen** by the command encoding. Choose
  e.g. `IOCPARM_LEN = 0x840 = 2112` to mirror the EOP exactly.
- **Content control:** total — `copyin` at `0x806f6085` copies the whole user argument verbatim into the
  buffer, so a forged EOP image (any recognizable marker, and whatever fields the chosen reclaim strategy
  wants) is placed at will. We do *not* need to forge `+0x10`/`+0x830` for G1 (op-2 is not used); the
  marker just lets us confirm the reclaim landed when we read it back.
- **Persistence:** the buffer lives for the entire `fo_ioctl` call (`0x806f602a` alloc → `0x806f613d`
  free), i.e. for as long as the handler blocks. Freed only after the handler returns.
- **Readback:** the full buffer, including `+0x20`, via the copyout at **`0x806f6125`** (§1). Spans
  **offset 0 .. IOCPARM_LEN**, so the DMAP pointer at `+0x20` is returned at `user_arg+0x20`.
- **Priv gate:** none on the ioctl bracket (§1, verified in-disasm). Device *open* gate for the hosting
  device: gc/hid/ajm/zlib are open-to-any (reachability sweep, line 382).

**Concrete sequence a JS/ROP harness would issue (G1):**
1. Thread H: `open(<device>, O_RDWR)` → `fdH`.
2. (if the device needs a busy/condition to block — e.g. zlib's `softc+0xa8==1`) Thread A: drive the
   block condition.
3. Thread H: `ioctl(fdH, com, buf)` where `com = 0xc0000000 | (0x840<<16) | (grp<<8) | num` picks a
   **recognized, blocking, returns-0** command, `buf` = our 0x840-byte marker image. H parks, its buffer
   reclaims the freed EOP (4096 zone).
4. Thread C: the dce create/destroy race (fast path (a)) frees the 0x840 EOP and the racing create writes
   `+0x18=GPUVA`, `+0x20=DMAP`, `+0x28=0x170` into it — now inside H's held buffer.
5. Release the block (Thread A clears the condition). H's handler returns **0** → `sys_ioctl` copyout
   dumps the buffer to `buf`. Read `buf[+0x20]` = the kernel DMAP pointer. **KASLR/heap-layout leak.**

**The one open item (console, not static):** a sandbox-open device command that is `IOC_IN|IOC_OUT`,
`IOCPARM_LEN∈[2047,4094]`, **blocks**, and **returns 0**. Statically obstructed because Sony dispatches
device handlers through an 8-byte `jmp`-thunk table rather than plain-pointer `cdevsw` (E2 §4), so
per-command "does it block / what does it return" is a runtime property. **zlib is proven to block but
returns EINVAL on the large path (disqualified as a getter)**; its recognized commands
(`0xc0305a01/02` len 0x30, `0xc0185a03` len 0x18) are too small (→ "64" zone). Enumeration method (E2
§4): for each open fd, sweep `_IOWR('?',cmd,0x840-buf)` and watch for a command that (a) does not return
promptly and (b) returns 0 on release — that one is a G1 getter.

## 3. Getter G2 — dce op-2 query reads the reclaimed EOP, covering +0x20 (immediately buildable)

G2 is the available getter **today**, at the cost of needing one prior kernel-address leak. Mechanism from
D1, re-derived here for the `+0x20` coverage:

op-2 handler (`0x808a10e0`; ring read `0x808a12a2`, byte-identical 13.60 `0x808a4bf0`/`0x808a4db2`):
```
movsxd rdx,[SUB+8]            ; idx = (int32)[SUB+8]      (SUB = [EOP+0x830], forged)
shl    rdx,5                  ; idx*0x20
mov    rbx,[EOP+rdx+0x30]     ; slot+0x00
mov    r14,[EOP+rdx+0x38]     ; slot+0x08
mov    r12,[EOP+rdx+0x40]     ; slot+0x10
mov    r13,[EOP+rdx+0x48]     ; slot+0x18
...
mov    [arg+0x08],r13         ; <- slot+0x18
mov    [arg+0x10],rbx         ; <- slot+0x00
mov    [arg+0x18],r14         ; <- slot+0x08
mov    [arg+0x20],r12         ; <- slot+0x10
```
**With `idx = −1`:** base `= EOP + (−0x20) + 0x30 = EOP+0x10`, so the four qwords are `[EOP+0x10]`,
`[EOP+0x18]`, `[EOP+0x20]`, `[EOP+0x28]`. The copyout then delivers:

- `arg+0x08 = [EOP+0x28] = 0x170`
- `arg+0x10 = [EOP+0x10] = id`
- `arg+0x18 = [EOP+0x18] = GPU VA`
- **`arg+0x20 = [EOP+0x20] = kernel DMAP pointer`** ← the leak, **covering +0x20 exactly.**

Constraints for `idx=−1` (all satisfiable in the forged SUB): `[SUB+0]=cap ≠ 0` (divisor; the `idiv`
dividend is `tail+1 = 0` here, so no `#DE` and the INT_MIN/−1 corner is avoided), `[SUB+4]=head ≠
[SUB+8]=tail=−1` (set head=0). op-2 **frees nothing** and is **repeatable**; the only side effect is a
4-byte write of `(tail+1)%cap` to `[SUB+8]`, harmless (SUB is ours).

- **Priv gate:** none. ioctl `0xc0588212` op 2 on `/dev/dce`, dispatcher `0x808a1cf0` → `0x808a0ee0`, no
  `priv_check`; `open("/dev/dce")` console-confirmed (v0, line 86).
- **Reclaim (persistence) partner:** op-2 only *reads*; the chunk must be held by a reclaim object with
  `[EOP+0x10]=id` and `[EOP+0x830]=SUB`. The **E1 blocking zlib IOC_IN ioctl** (holder, 4096 zone,
  verbatim, blocks) provides exactly this; the readv/writev holder cannot (its `uio_offset=−1` forces
  `[EOP+0x10]=−1 ≠ id`, E2 §3b) but is the ideal holder for the SUB object.
- **Why not self-contained:** `[EOP+0x830]` must be a **valid kernel pointer to RW memory we control at a
  known address** — and we do not know our holder's address without a leak. This is the chicken-and-egg G1
  avoids. It is resolved in practice by **Finding 12**, which already leaks kernel heap / direct-map
  pointers and the full KASLR base from the WebKit sandbox (confirmed on-console): use a Finding-12 DMAP
  anchor + a heap spray at a computable address to aim SUB. (Alternatively, op-2 with a benign `idx` is a
  *relative* read of the EOP's heap neighbourhood without any leak — useful for survey but not a direct
  `+0x20` leak.)

Byte-identical 13.60 per D1/D2 (`0x808a49f0`).

## 4. Rejected candidates (which requirement fails)

| candidate | fails requirement | evidence |
|---|---|---|
| **IP_MSFILTER / MCAST_* source filters** | #1 zone **and** #2/#4 shape | persistent store is per-source `malloc(0x30)` `ip_msource` RB nodes → **"64" zone** (14.22 `0x80b1c7b7`, mtype `0x827903b0`; cap 512 at `0x80b1cce0`), never a contiguous 2047–4094 chunk; getsockopt rebuilds a **transient** `sockaddr_storage` array (`M_TEMP`, freed on return); content is family-validated sockaddrs, not a readable `+0x20`. (E1 §4 / E2 §3c.) |
| **IPv6 sticky ext-headers (HOPOPTS/DSTOPTS/RTHDRDSTOPTS/NEXTHOP)** | #5 priv gate | `priv_check_cred(…,0x1f9)`-gated; **EPERM** confirmed on-console from WebKit (line 74, C1/C2). |
| **IPv6 RTHDR** (only non-priv ext-header) | #1 zone | store-time cap `ip6r_len` → max ~2040 bytes → **"2048" zone**, cannot reclaim a 2112-byte (4096-zone) chunk. |
| **SCTP socket options** | not present | **SCTP protocol not compiled** — the only `sctp` strings in the ELF are libalias/NAT (`alias_sctp`, `sctpnat`, `CSUM_IP_SCTP`); no `sctp_setopt`/`sctp_input`/socket-option surface. |
| **POSIX mqueue (`kmq_*`), SysV IPC, accept filters (`SO_ACCEPTFILTER`), netmap** | reachability / #4 | **nosys or missing** (findings line 292; ELF: `mqueue`=0, `accf_`=0 string hits). No readback surface exists. |
| **`SIOCSIFDESCR`/`SIOCGIFDESCR`** | #1 size + #5 priv | persistent `M_IFDESCR` user string but cap `IFDESCRSIZE=1024` (< 2047) and `priv_check(PRIV_NET_SETIFDESCR)` + an interface. |
| **`IP_OPTIONS`** | #1 size | `MAX_IPOPTLEN=40`. |
| **`readv`/`writev` blocking holder (`copyinuio`)** | #4 no readback | 4096-zone verbatim hold (`iovcnt=129 → malloc(0x840)`, E2 §3b), but **no copy-back of the chunk** (data flows to `iov_base` user pointers, not the buffer); also `uio_offset=−1` at `+0x10`. Excellent **SUB holder** for G2, not a getter. |
| **zlib blocking ioctl (E1 holder)** | #4 no readback | blocks and holds a verbatim 4096-zone chunk, but the large-unrecognized path returns **EINVAL** → the `0x806f6125` copyout is skipped (§1). Reclaim holder for G2, **not** a getter. |
| **`poll`/`select` large arrays** | #3/#4 writeback corruption | kernel writes `revents`/output `fd_set` into every element, clobbering 8-aligned pointer slots (E2 §3d). |

## 5. What is static-firm vs. needs the console

- **Static-firm:** the `sys_ioctl` malloc→copyin→handler→(ret==0 gated) copyout→free bracket and its
  non-priv status (§1, disassembled 14.22; byte-identical prefix 13.60); the dce op-2 `idx=−1` read
  delivering `[EOP+0x20]=DMAP` to `arg+0x20` (§3); the 4096-zone boundary (`kmemzones` C2); the death of
  every store-and-retrieve socket option and the SCTP/mqueue/accept-filter absence (§4).
- **Console items:** (G1) the concrete sandbox-open device command that is large `IOC_IN|IOC_OUT`,
  **blocks, and returns 0** — zlib blocks but returns EINVAL, so this is an enumeration sweep (§2); (G2)
  the zlib holder's reclaim landing on the dup chunk and a Finding-12 anchor to aim SUB; and the shared
  premise that 14.00 `malloc` adds no per-request header before bucket selection (C2 §5).

## 6. Recommendation

Build **G2 now** — it is fully static-proven and reuses the confirmed E1 zlib holder plus the confirmed
Finding-12 KASLR/heap leak. In parallel, run the **G1** console sweep (§2): if any open device exposes a
blocking, returns-0, large `_IOWR` command, G1 is strictly better — a one-syscall self-contained
`+0x20` leak that needs neither a forged SUB nor a prior kernel-address leak.

---

### Appendix — addresses used (14.22 / 13.60, unslid)
`sys_ioctl` 0x806f5f70 / 0x806fcf40 · IOCPARM `bextr …,0xd10` 0x806f5fe7 · malloc(M_IOCTLOPS) 0x806f602a
(→ 0x80e34bd0) · copyin 0x806f6085 (→ 0x80460c20) · fo_ioctl wrapper 0x806f60ea (→ 0x806f6170) ·
**copyout gate `test eax,eax; jne` 0x806f60ef** · IOC_OUT copyout 0x806f6125 (→ 0x80460e00) · free
0x806f613d (→ 0x80e34e80) · dce handler 0x808a0ee0 / 0x808a49f0 · op-2 lookup 0x808a10e0 / 0x808a4bf0 ·
op-2 ring read 0x808a12a2 / 0x808a4db2 · dce dispatcher 0x808a1cf0 · zlib handler 0x80a9a000 / 0x80a9a180
(busy loop 0x80a9a070, EINVAL default 0x80a9a5df) · copyinuio 0x80991a30 / 0x809928a0 · ip_msource
malloc(0x30) 0x80b1c7b7 (mtype 0x827903b0, cap 512 @ 0x80b1cce0) · cap-bit-62 check 0x80811680 ·
priv_check_cred(IPv6 opts) id 0x1f9 · kmemzones 0x82e3c390 / 0x82e0b8d0.
