# Finding 6 — persistent 4096-zone user-content holder for the forged EOP+SUB (report E1)

2026-12-02 · Static RE only, read-only, authorized Sony HackerOne audit. Addresses are **unslid link
addresses**, base `0xffffffff80210000`; short `0x80a…` = `0xffffffff80a…`. Verified with capstone
5.0.7 against `14.22/kernel.elf` and `13.60/kernel.elf` only (Ghidra NOT opened — parallel agent holds
the lock). No 14.00 image exists. Zone model per the task/C1 correction (byte-identical `kmemzones[]`):
`kz_size = …,1022, 2046, 4094, 8190,…` (each `2ⁿ−2`); a `malloc(N)` lands in the smallest `kz_size ≥ N`,
so **N = 2047…4094 → "4096" zone** (the same zone as the `malloc(0x840)=2112` EOP). The holder must
also be ≥ `0x838` so it spans the `+0x830` sub-object pointer the read gadget forges.

---

## CONCLUSION (first)

**Best holder: a blocking `ioctl(2)` on `/dev/zlib` that parks its `M_IOCTLOPS` copyin buffer in the
4096 zone while the handler sleeps.** The mechanism is proven end to end:

1. `sys_ioctl` allocates the ioctl data buffer with `malloc(IOCPARM_LEN, M_IOCTLOPS, M_WAITOK)`,
   `copyin`s the **entire** user argument into it, calls `fo_ioctl` with that buffer, and only frees it
   **after** `fo_ioctl` returns (disassembled bracket, §1). **So for the whole duration of `fo_ioctl`
   the buffer is a live, fully user-controlled chunk.** Choose `IOCPARM_LEN ∈ [0x838, 0xffe]` (2104–4094)
   with the `IOC_IN` bit set → the buffer is in the **4096 zone**, spans offset `0x830`, and holds our
   bytes verbatim.
2. The `/dev/zlib` `d_ioctl` handler (14.22 `0x80a9a000` / 13.60 `0x80a9a180`) — **before it looks at the
   command number or validates any size** — loads its softc, takes the softc lock, and enters a
   **command-independent `msleep` wait loop** that blocks while `softc+0xa8 == 1` (device busy):
   `cmp dword[softc+0xa8],1 / jne proceed / _sleep(chan=softc+0xa8, lk=softc+8, pri=0x1000,
   wmesg, timo=0x100) / test eax / je loop` (§2). An **unrecognized** command (any com that is not
   zlib's three handled values) still reaches this loop, blocks there, and only falls through to the
   `EINVAL` default *after* it wakes. While blocked, the 4096-zone copyin buffer is held.
3. **Non-privileged.** `/dev/zlib` is open-to-any-process (device-open gating, findings sweep); the
   handler runs **no `priv_check`/authid gate before the wait loop**; and the companion "submit a job"
   command used to drive the device busy is itself non-priv — its only cred test (`0x80811710`,
   `ucred+0x58 == 0x4800000000010003`) merely **sets a flag in the job** (`[job+0x170] = match?2:0`), it
   does **not** gate the submit (§3). Cred bit 62 is never consulted on this path.
4. **Content control: FULL** — the whole 2104–4094-byte buffer is our `copyin` data, so `[holder+0x830]`
   (the forged sub-object pointer) and the 0x18-byte SUB are placed at will. This is strictly better than
   the multicast/IPv6 options, which at best control address bytes, never an arbitrary pointer at `+0x830`.
5. **Firmware-stable.** The `sys_ioctl` bracket and the zlib head wait-loop are **structurally identical**
   in 13.60 and 14.22 (same `softc+0xa8==1` test, same `_sleep(pri=0x1000, timo=0x100)`, same lock-then-
   loop shape); only call targets and rip displacements differ (§6).

**Persistence model.** The hold lasts as long as `softc+0xa8 == 1`. That bit is the engine-busy flag set
by an in-flight zlib (de)compression job (submit command `0xc0305a01`/`0xc0305a02`, §2). Plan: thread A
submits a job (or a sustained stream of jobs / one large job) to pin the engine busy; thread B issues the
large unrecognized `IOC_IN` ioctl and parks in the wait loop holding the forged EOP+SUB; thread C runs the
dce `ioctl(op 2)` kernel-read against the reclaimed slot; then thread A lets the job drain to release the
holder. `msleep` priority `0x1000` does **not** include `PCATCH (0x100)`, so the holder is **not
signal-interruptible** — it stays parked until the busy flag clears, giving a clean, controllable window.

**Runner-up:** the already-documented **generic `ioctl(2)` → `M_IOCTLOPS` copyin buffer** on any fd
(C1 §4a). Same full-content 4096-zone chunk, but **transient** (freed on ioctl return). Use it for the
*timed write-over-EOP* reclaim during the race; the zlib variant is the same buffer made *persistent* by
blocking the return. There is **no good non-blocking persistent store** candidate: every persistent
general-kmem socket-option/fd buffer either is priv-gated, too small, a dedicated zone, or address-only
(§4–§5).

**Single thing to confirm on-console:** that a WebKit-issued zlib submit actually drives `softc+0xa8` to
`1` and holds it long enough to overlap the op-2 read (the submit is non-priv in disassembly; the exact
busy-set and its duration are dynamic). Everything else is static-firm.

---

## 1. The holder mechanism — `sys_ioctl` malloc→copyin→fo_ioctl→free bracket (proven)

`sys_ioctl` @ **0x806f5f70** (14.22) / 0x806fcf40 (13.60). `IOCPARM_LEN = bextr(com, 0xd10) =
(com>>16)&0x1fff`. For `IOCPARM_LEN ≥ 0x81` and no `IOC_VOID`:

```
806f601b mov edi,r12d (=len); mov edx,2 (M_WAITOK)
806f602a call 0x80e34bd0        ; data = malloc(IOCPARM_LEN, M_IOCTLOPS, M_WAITOK)   <- buffer
806f6075 mov r15,[rbp-0xb8]      ; r15 = data
806f6085/88 mov esi,len; mov rdi,r15
806f608b call 0x80460c20        ; copyin(user_arg, data, len)  for IOC_IN            <- our bytes
806f60e4 mov rdx,r14(=com); mov rcx,r15(=data)
806f60ea call 0x806f6170        ; kern_ioctl(fd, com, data, td)                      <- holds buffer
   └─ 0x806f6383 call r12 ; r12=[fileops+0x18]=fo_ioctl (CFI-guarded indirect)
806f6125 call 0x80460e00        ; copyout(data, user_arg) for IOC_OUT (post-handler)
806f613d call 0x80e34e80        ; free(data, M_IOCTLOPS)                             <- only now
```

The buffer is allocated at `0x806f602a`, filled by `copyin` at `0x806f608b`, and **freed only at
`0x806f613d`, after `fo_ioctl` returns.** Any `fo_ioctl` that sleeps therefore holds a full-content
4096-zone chunk (when `IOCPARM_LEN ∈ 2047–4094`). Confirmed byte-identical size/alloc path in 13.60 (C1).
Socket (`soo_ioctl`) and pipe ioctls do not sleep; the sleep must come from a device handler — which is
where zlib comes in.

## 2. `/dev/zlib` handler — command-independent `msleep` wait loop (14.22 0x80a9a000 / 13.60 0x80a9a180)

cdevsw located by `d_version == 0x17122009`, name `"zlib"`, `d_ioctl` behind an 8-byte jmp thunk:
14.22 cdevsw `0x82786c70` → thunk `0x80473d18` → **handler `0x80a9a000`**; 13.60 cdevsw `0x82756500` →
thunk `0x8047d4e8` → **handler `0x80a9a180`**. (Method validated against dce: cdevsw `0x82434d90` →
thunk `0x80473b90` → dispatcher `0x808a1cf0`, matching the known F6 path.)

14.22 handler head — **before any command comparison**:
```
80a9a01f mov rbx,[rdi+0xa8]      ; rbx = softc
80a9a029 je  0x80a9a0d4          ; softc NULL -> error (ENXIO), no block
80a9a02f lea rdi,[rbx+0x20]
80a9a033 mov r12,rsi             ; r12 = com (saved, NOT yet examined)
80a9a036 mov [rbp-0x48],rdx      ; rdx = data buffer (the M_IOCTLOPS chunk)
80a9a04c call 0x806cf8d0         ; acquire softc lock (lock-object name arg)
80a9a055 lea r15,[rbx+0xa8]      ; r15 = &softc->busy
80a9a070 cmp dword[r15],1        ; *** WAIT WHILE busy==1 ***      <loop top>
80a9a074 jne 0x80a9a0de          ; not busy -> proceed to dispatch
80a9a076 mov rdi,r15; mov rsi,r13(=softc+8); mov edx,0x1000; mov rcx,wmesg
80a9a084 mov dword[rsp],0x100    ; timo = 0x100 ticks
80a9a091 call 0x80e322f0         ; _sleep(chan=&busy, lk=softc+8, pri=0x1000, wmesg, timo)  <- BLOCKS
80a9a096 test eax,eax; je 0x80a9a070   ; re-check busy, loop
```
`0x80e322f0` is `_sleep`/`msleep` (prologue does the CFI/interruptibility checks `0x80d2f990`,
`[td_proc+0x338]&0x40`, `[td+0xec]&4`, then enters the sleepqueue via `0x8023f210`). On wake it drops to
`0x80a9a0de` → release lock `0x806cfe70` → command dispatch: `cmp com,0xc0185a03 … 0xc0305a01 …
0xc0305a02 / jne 0x80a9a5df` (**EINVAL default for any unrecognized com**). So our large unmatched
`IOC_IN` command parks in the wait loop and returns `EINVAL` only after the busy flag clears — exactly the
hold we want.

13.60 handler head (`0x80a9a180`) is the same shape instruction-for-instruction: `mov rbx,[rdi+0xa8] /
je error / lea rdi,[rbx+0x20] / call 0x806d6a00 (lock) / lea r13,[rbx+0xa8] / cmp dword[r13],1 / jne
proceed / _sleep(r13, softc+8, 0x1000, wmesg, {timo 0x100}) = 0x80e16260 / test eax / je loop`. Only the
lock (`0x806d6a00`) and sleep (`0x80e16260`) targets differ.

**Busy flag source (non-priv):** the submit command `0xc0305a01` (14.22 body `0x80a9a180`) requires only a
user field (`user_arg+8 == 1`), allocates a job (`0x80a9a9d0`), `copyin`s 0x138 bytes, tags it
`0x87030800`, and submits to the engine (`0x80a9ab10`); this is what drives `softc+0xa8` busy. Its single
cred reference (`call 0x80475518 → 0x80811710`) tests `ucred+0x58 == 0x4800000000010003` and merely
**stores the boolean as a job flag** (`setne bl; add ebx,ebx; mov [job+0x170],ebx`) — it is **not** a
gate. An ordinary-authid WebKit process can submit, so it can create the busy state.

**Holder command encoding.** Any `com` with `IOC_IN` set, `IOCPARM_LEN ∈ [0x838, 0xffe]`, and a
group/number not in {`0xc0185a03`,`0xc0305a01`,`0xc0305a02`}. E.g. `com = 0x80000000 | (0x840<<16) |
('Z'<<8) | 0x7e = 0x8840_5a7e` → `IOCPARM_LEN = 0x840 = 2112` (exactly mirrors the EOP, 4096 zone,
spans `+0x830`), `IOC_IN`, unrecognized → EINVAL after wake. The full 0x840 bytes are our `copyin` data.

## 3. Non-privilege proof (zlib holder path)

- **Device open:** `/dev/zlib` is in the open-to-any-process set (findings "Device open gating"); only the
  system-capability devices require cred bit 62. (Console-confirm the node is present like dce's `stat`.)
- **No gate before the wait loop:** the handler head (§2) is softc-load → lock → wait loop; there is no
  `priv_check`/`0x80811680`(bit62)/`0x80811710`(authid) call on that path. Contrast hid (§5), which
  `priv_check`s several commands at `0x80811680`.
- **Submit path non-priv:** the `0x80811710` authid test only sets a job flag (§2), does not fail the call.

So reaching and parking in the wait loop, and driving the engine busy, are both available to the WebKit
cred (proc type 2, no system capability, ordinary app authid — per the on-console cred read).

## 4. Candidate #2 — IP/IPv6 multicast source filters: **REJECTED**

The socket-level source filters do **not** produce a single persistent 2047–4094 general-kmem chunk, and
they cannot host an arbitrary `+0x830` pointer:
- **Per-source nodes, not one chunk.** The kernel has distinct malloc types `in_mfilter`, `in6_mfilter`,
  and `ip6_msource` (malloc_type name strings at `0xffffffff8152cf19 / 0x81576d13 / 0x814d9b65`, each
  reachable only via a `malloc_type` struct, i.e. **general-kmem malloc tags, not `uma_zcreate` zone
  names** — confirmed by the absence of any direct `lea`-to-string xref such as `uma_zcreate` uses). This
  matches the upstream FreeBSD model: the socket filter is an RB-tree of individually-malloc'd
  `in[6]_msource` nodes (each ~0x30–0x40 B → "64" zone), **not** a contiguous array in the 4096 zone.
- **Bounded count.** The socket source count is capped (`net.inet.ip.mcast.maxsocksrc`, upstream default
  128), so even the aggregate cannot be steered to a single 4096-zone object.
- **The large buffer is transient.** The `setsockopt(MCAST_MSFILTER/IP_MSFILTER)` copyin of the user
  source array goes into an `M_TEMP` buffer that is **freed when the sockopt returns** — same transience
  class as the generic ioctl-copyin, and this path does **not** block.
- **Content is address-only.** Stored sources are canonicalised `sockaddr`s (family/len fixed, only the
  address bytes vary); there is no way to place an arbitrary 8-byte pointer at offset `0x830`. Even if the
  sizing worked, it could at best be a *controlled-content write-over-EOP*, never the SUB-pointer holder
  the read gadget needs.
- **SA-26:29 note:** the "multicast source filters (copyin before lock)" fix is present (findings §Fixed);
  it reorders copyin vs lock and does not change the zone/persistence story.

(Exact per-node `malloc` size and the `maxsocksrc` value could be pinned with deeper RE or on-console, but
the architecture already disqualifies this candidate on persistence, zone-granularity, and content shape.)

## 5. Other candidates swept — all rejected

| candidate | why it fails the 4096-zone persistent-full-content-nonpriv test |
|---|---|
| **hid ioctl** (`0x808a5080`) | pure command-table dispatch (coms 0x08–0x3b B, all `< 0x81` → on-stack, no malloc); several commands `priv_check` at `0x80811680`. No head wait loop. |
| **ajm/ajmi ioctl** (`0x808b00b0`) | validates `IOCPARM_LEN == 0x28` (40 B) up front → on-stack buffer, never mallocs. |
| **gc ioctl** (`0x809300a0`) | entry `0x809301c0` does a per-process context lookup under lock; commands route to `0x80926970`; buffers are small descriptors (large payloads are separate user pointers, copied outside the `M_IOCTLOPS` buffer). No command-independent large-buffer sleep found. |
| **dce sibling ioctls** | the blocking/large ones (`0xc0188213` arg 0x18; `0x9ce88211` arg 0x1ce8=7400→8192 zone; `0x40d08214` arg 0xd0) are all `priv_check`-gated at `0x80811680` (D1 §4). dce op-2 itself doesn't block. |
| **IPv6 sticky/ancillary options** | RTHDR caps at `len=2040` → 2048 zone; HOPOPTS/DSTOPTS/RTHDRDSTOPTS/NEXTHOP reach 2048→4096 but are `priv_check_cred(…,0x1f9)`-gated (console-confirmed **EPERM** from WebKit). Also copied back verbatim (no forgeable `+0x830`). (C1/C2.) |
| **IP_OPTIONS** | `MAX_IPOPTLEN = 40` → far below 2047. |
| **interface descr (`SIOCSIFDESCR`)** | persistent `M_IFDESCR` user string, but cap `IFDESCRSIZE = 1024` (< 2047) and needs an interface + priv. |
| **BPF program (`BIOCSETF`)** | persistent, user-content, general-kmem, right size — but needs `/dev/bpf`, which is **not** in the sandbox open-to-any set. |
| **SysV/POSIX IPC, aio, mqueue, sendmsg control** | dedicated UMA zones or mbuf/cluster, or nosys (findings §Missing). Do not alias the 4096 malloc zone. |

The only mechanism that satisfies **all** of {4096 zone, full content, persistent-at-read-time,
non-priv, firmware-stable} is the blocking-ioctl holder, and zlib is the concrete reachable instance.

## 6. Firmware stability (13.60 ↔ 14.22)

- `sys_ioctl` malloc/copyin/fo_ioctl/free bracket: identical shape; C1 already confirmed the
  `bextr 0xd10 / cmp 0x81 / malloc` prefix byte-identical (14.22 `0x806f5fe7/6012/602a`, 13.60
  `0x806fcfb7/cfe2/cffa`).
- zlib head wait loop: **structurally identical** — same `softc+0xa8` layout, same `cmp …,1 / jne /
  _sleep(pri=0x1000, timo=0x100) / test / je` loop, same lock-then-loop ordering. Differing only in
  targets: lock `0x806cf8d0`↔`0x806d6a00`, sleep `0x80e322f0`↔`0x80e16260`, handler `0x80a9a000`↔
  `0x80a9a180`, cdevsw `0x82786c70`↔`0x82756500`, thunk `0x80473d18`↔`0x8047d4e8`.
- Submit command set (`0xc0185a03/0xc0305a01/0xc0305a02`) and the non-gating authid test present in both.

High confidence identical on 14.00 (no image to prove), same basis as every other F6 fact.

## 7. On-console confirmations required

1. **`/dev/zlib` openable from the WebKit sandbox** (expected per device-open gating; confirm with a
   `stat`/`open` like the dce check, extending the proven F12 payload — do not use a standalone probe).
2. **Busy-flag drive.** Confirm a WebKit-issued zlib submit (`0xc0305a01`, `user_arg+8==1`, valid 0x138-B
   job) sets `softc+0xa8 → 1` and that it stays 1 long enough (one large job or a sustained stream) to
   overlap the op-2 read window. This is the one dynamic dependency; the submit itself is non-priv in
   disassembly.
3. **Reclaim timing.** The holder thread must win the freed-EOP slot: issue the large zlib ioctl so its
   `malloc(0x840-zone)` copyin lands on the dup-alloc'd EOP chunk during F6's window, *then* keep it parked
   via the busy flag while op-2 reads. (Same 4096-zone aliasing premise as C1; re-confirm no per-request
   malloc header shifts the bucket — the single measurement that could move any of this.)
4. **Safety.** The parked holder is non-signal-interruptible (`pri 0x1000`, no `PCATCH`), so it won't bail
   early; verify the eventual `EINVAL` wake path frees cleanly and that holding the softc lock across the
   sleep does not deadlock a needed concurrent zlib submit (msleep drops `softc+8` while sleeping, so the
   submit thread can still set the flag — confirm the lock objects match).

---

### Appendix — addresses used (14.22 / 13.60, unslid)
`sys_ioctl` 0x806f5f70 / 0x806fcf40 · kern_ioctl 0x806f6170 · fo_ioctl indirect `call r12` 0x806f6383 ·
`malloc` 0x80e34bd0 · `copyin` 0x80460c20 · `free` 0x80e34e80 · zlib cdevsw 0x82786c70 / 0x82756500 ·
zlib d_ioctl thunk 0x80473d18 / 0x8047d4e8 · **zlib handler 0x80a9a000 / 0x80a9a180** · zlib wait loop
0x80a9a070 / 0x80a9a1f0 · `_sleep`/msleep 0x80e322f0 / 0x80e16260 · softc lock acq 0x806cf8d0 / 0x806d6a00 ·
lock rel 0x806cfe70 · zlib submit path 0x80a9a180(14.22 body) · job alloc 0x80a9a9d0 · engine submit
0x80a9ab10 · authid test 0x80811710 (`ucred+0x58==0x4800000000010003`, flag-only) · bit-62 cap check
0x80811680 · dce cdevsw 0x82434d90 / 0x82404630 → dispatcher 0x808a1cf0 / 0x808a5800 (method check) ·
hid handler 0x808a5080 / 0x808a8bd0 · ajm handler 0x808b00b0 / 0x808b3c40 · gc handler 0x809300a0 /
0x809322c0 · multicast malloc types in_mfilter 0x8152cf19 / in6_mfilter 0x81576d13 / ip6_msource
0x814d9b65 · cdevsw `d_version` 0x17122009.
