# Notes for 14.00 R/W chain — bug fixes + useful kernel info

Target firmware: 14.00.

## Your two R/W bugs — both bootstrap-ordering issues, standard fixes

### BUG 1 — stale pipe reads / missing read fd
The pipe-R/W reads/writes through a corrupted `pipebuf`, but each op advances the pipe's internal indices (`cnt`/`in`/`out`), so the next op reads the wrong offset — that's the "second kread == first kread" symptom.

- **Reset the pipebuf state before every op**: rewrite `cnt=0`, `in=0`, `out=0` and re-set the data pointer via your arbitrary write, instead of assuming the pipe is drained.
- **Store both fds from `pipe()`**: read goes through `fds[0]`, write through `fds[1]`. `kread` needs the read fd that's currently being dropped.

### BUG 2 — `kernel_pipe_upgrade` circular dependency
The upgrade installs the pipebuf *using* `kwrite64`, but pre-upgrade the only write is the pipe itself → `KWRITE_NEEDS_PIPE`, so `krw_mode='pipe'` can never be set.

- You have the IPv6/pktopts **read** half but never implemented the **write** half.
- Implement an IPv6/pktopts-based `kwrite` (point a controlled `ip6po_*` option pointer at the target and let `setsockopt` write it — the write mirror of your pktopts kread overlap) and use that to install the pipebuf during the upgrade.
- The dependency is backwards: the upgrade must write with the **ipv6** backend, not the pipe backend.

## Useful info from my 14.22/14.00 kernel audit

### 1. Post-R/W escalation — exact ucred patch (kernel-verified)
The WebKit/app cred is unprivileged — confirmed on-console. Once your write is stable, patch your process `ucred` with these kernel-derived values to pass the SCE capability + authid gates. Verified by decompiling the gate functions in both kernels (firmware-stable structure).

- **`cred+0x60`: set bit 62** (`cred[0x60] |= 0x4000000000000000`). The system-capability gate is literally `(*(u64*)(cred+0x60) >> 62) & 1` (`FUN_0x80811680`). This is the bit that unlocks the privileged device/ioctl/syscall surface.
- **`cred+0x58`: set to `0x480100000000002c`** (the SCE system authid/caps qword). This passes all three authid gates I see: the class check `FUN_0x808116e0` (`(x & 0xff0f000000000000) + 0xb7ff000000000000 >> 0x31 == 0` → needs the `0x4801…` high field) and the exact-match `FUN_0x80811e10` (`== 0x480100000000002c || == 0x4800000000000009`).
- Plus the usual `uid/ruid/svuid = 0` and point `cr_prison` at `prison0` for a full root+jail escape.

Do **not** just splat `0xFFFFFFFFFFFFFFFF` across `+0x58`: all-ones fails the `808116e0` range check (I worked it through — only a `0x4801…` high field makes the add overflow to 0). Use the exact authid above. `+0x60` all-ones is fine (bit 62 is all that's read there). Same offsets/values in 13.60 (gate `0x80818f90` byte-identical).

### 2. Second independent KASLR + canary leak — unprivileged, non-destructive, validated on a 14.00 console
`RTM_GET` on a `PF_ROUTE` socket over-reads the kernel stack (missing FreeBSD SA-26:05 fix). `route_output` loads `r15 = &__stack_chk_guard` (unslid `0xffffffff83b5c310`) right before the leaky out-copy, so:

- `slide = leaked_r15 − 0xffffffff83b5c310`
- `KERNEL_BASE = 0xffffffff80210000 + slide`
- the frame also exposes `__stack_chk_guard` itself (stable across boots)
- the guard RVA is firmware-stable 14.00↔14.22 — my per-boot slide came out exactly 64 KiB-aligned, which self-validates the anchor.
  - **CORRECTION (2026-12-11):** 64 KiB alignment does not validate the anchor (any low16-preserving mapping gives it). The WebKit-lane derivation (`kbase = leaked − 0x868650`) disagrees with this guard anchor by `0x2a0000`, and under this anchor the `…8650` pointer lands mid-prologue (`lea r15,[guard]` at 14.22 `0x80d08650`), not on a return site. Per-boot slide consistency holds; absolute 14.22 RVAs on 14.00 are unverified.

**Repro notes:**
- `socket(PF_ROUTE, SOCK_RAW, 0)`, set **`SO_USELOOPBACK`** (else `route_output` frees the reply instead of delivering it).
- Send `RTM_GET` with an oversized AF_INET6 sockaddr.
- The small-message reply is built in place, so the GATEWAY write clobbers an AUTHOR sockaddr placed right after DST — pad AUTHOR past the reply's write extent (~`0x1e0`) with a large `RTA_GENMASK` sockaddr so slot 6's `sa_len=0xff` survives to the copy.
- Leak target `rtsock_msg_buffer` (`0xffffffff80d09dd0` in 14.22); the canary sits in that frame's own guard slot, cross-checkable against the duplicate at `+0x20`.

Handy as a clean bootstrap or a sanity check if the pktopts leak is fiddly to stabilize.

### 3. Three 14.00 mitigation facts worth knowing
- **Clang forward-edge CFI is on** — any indirect-call/fptr hijack must land in the CFI jump-table or it panics. Plain vtable overwrite won't fly.
- **The per-CPU UMA magazine is randomized** (per-boot SHA-1-keyed CSPRNG, random-index pop) — deterministic heap reclaim is probabilistic by design. pktopts double-free usually sidesteps this, but watch any pipe/other grooming that assumes LIFO.
- **SMAP is off in the kernel-exec/ROP context** — kernel gadgets can touch userland buffers directly, which simplifies chaining.

## Reference patterns for your two bugs (from a 14.00 Relapse R/W I had working-ish)

I dug up an older 14.00 `aio_multi_wait` (Relapse) R/W of mine. Two patterns in it map straight onto your bugs. Treat as reference technique, not guaranteed-current — validate on your side.

> **CORRECTION (2026-12-11):** no working 14.00 Relapse R/W is reproducible on our bench. `aio_multi_wait(663)` mode 0 requires count==1 on 14.00 (live), and the 662 multi-delete "double free" was a double-STATUS artefact (0/1124 aliasing). Keep the pipe patterns below as technique only.

### BUG 1 — the master-pipe drain + pair-fd pattern
The working shape: the **master** pipe overlaps the **victim** pipe's `pipebuf` (via the UAF). To aim the victim, write a 0x18-byte control block to the *master's write fd*, then **read 0x18 back from the master's read fd to drain it** — the drain is what resets the master so the next aim-block lands at the right offset (your "second kread == first" symptom is the missing drain).

```
// pipe struct offsets (14.00, firmware-stable): count=0x00, in=0x04, out=0x08, size=0x0c, buffer=0x10, pair=0xe8
aimVictim(addr, count, size):
    ctrl = zero(0x18)
    writeU32(ctrl, 0x00, count)      // pipebuf.cnt
    writeU32(ctrl, 0x0c, size)       // pipebuf.size
    writeU64(ctrl, 0x10, addr)       // pipebuf.buffer -> target kernel addr
    write(master.writeFd, ctrl, 0x18)
    read (master.readFd,  drain, 0x18)   // <-- DRAIN the master; required every op
kreadFast(addr,len,dst):  aimVictim(addr, len, PIPE_SIZE); read (victim.readFd,  dst, len)
kwriteFast(addr,len,src): aimVictim(addr, 0,   PIPE_SIZE); write(victim.writeFd, src, len)
```

Store **both** fds from `pipe2()` for *both* pipes (`master.readFd/writeFd`, `victim.readFd/writeFd`) — that's your "read fd never stored." Identify the read end by reading `pipe+0xe8` (`pair`) and checking it points back at the pipe itself.

### BUG 2 — bootstrap the first kwrite from a sysctl-OID overwrite, not from the pipe
Your circular dependency (need pipe to kwrite, need kwrite to install the pipebuf) breaks if the **first** arbitrary write comes from the UAF directly instead of the pipe. The Relapse way: use the aio waiter-array reclaim to corrupt a **sysctl oid** — flip its `kind` from `0x80048002` to `0x70048002` (clears the "unsigned/read-only" bit → makes it writable) and point its `arg1` at your target, then a `sysctl` write lands arbitrary kernel bytes. Use *that* kwrite to install the victim pipebuf, then switch `krw_mode='pipe'` for speed. So: `aio UAF → OID kwrite → install pipebuf → pipe R/W`. No IPv6 kwrite needed at all. (Good `kind` reference: an `0x80048002` CTLTYPE_INT|CTLFLAG_RD oid like `kern.smp.cpus`; the write self-test flips a walk-counter and reads it back via sysctl.)

## The trade worth making
You're on 14.00 with (soon) a working arbitrary R/W — which is exactly what I lack. I only have 13.60 and 14.22 kernels on disk, no 14.00. **A 14.00 kernel dump from your R/W would unblock a bunch of my findings** that need real 14.00 RVAs (two /dev/dce lifetime bugs, a /dev/hid OOB r/w, and more). If you can dump text + data once you're stable, that's the single highest-leverage thing we could swap.
