# Magazine-free sweep: copyin stack-overflow hunt + session closures (2026-12-05, offline)

Authorized Sony HackerOne audit. Static, capstone 5.x on `14.22/kernel.elf`. Goal: a **magazine-free**
kernel write primitive (the randomized UMA magazine blocks every UAF-reclaim chain). A copyin with a
user-controlled length into a fixed kernel **stack** buffer = stack smash; combined with the proven
**F12 canary leak**, that defeats the stack protector → kernel RIP control. No reclaim needed.

## Verified primitive map (reusable — several were previously unlabeled/misidentified)

| VA | Primitive | ABI |
| --- | --- | --- |
| `0x80460eb0` | **copyin** (bulk, user→kernel) | `rdi=uaddr, rsi=kaddr, rdx=len`; validates `rdi+len ≤ 0x800000000000`. Its stack guard (`cmp rsi+rdx,rsp`) protects **only copyin's own frame**, NOT the caller's locals — so a caller's undersized stack buffer IS overflowable. |
| `0x80460e00` | **copyout** (kernel→user) | `rdi=kaddr, rsi=uaddr, rdx=len`; validates `rsi`. |
| `0x80460f90` | **casueword32** (NOT copyin) | `rdi=uaddr, esi=exp, ecx=new, rdx=res`; `lock cmpxchg dword [rdi]`. |
| `0x80461000` | **casueword64** | same, 64-bit. |
| `0x804610f0`,`0x804613c0`,… | **fuword/fubyte** family | fixed 1/2/4-byte user fetches. |
| `0x80460ce0` | **bcopy** (kernel memcpy, no SMAP) | — |
| `0x80460c20` | **bzero** | `rep stos`. |

⚠ Two misidentifications this session cost real time: (1) `0x80460f90` is casueword32, not copyin — an
earlier "umtx copyin stack overflow" lead was void (those are 4-byte atomics). (2) The HID forwarder's
type gate (see finding-14). **Lesson: confirm a primitive's ABI from its own disassembly before
building a sweep on it.**

## Sweep result (copyin `0x80460eb0`, 439 call sites)

Method: for every copyin site, aligned-backtrack `rsi`(dst)/`rdx`(len); flag **stack dest (`lea
rsi,[rbp-X]`) + non-constant len**. 152 stack-dest sites; after removing constant-length (fixed-struct
copyins, inherently bounded) the residue is **pure-register lengths**. Self-synced re-disassembly of
those:

| site | fn | buf | len | status |
| --- | --- | --- | --- | --- |
| `0x80481484` | `0x80481130` | `rbp-0xc8` | **`0x98` const** | bounded (false positive) |
| `0x80761256` | `0x807610d0` | `rbp-0x90` | `r14=[rdi+0x10]` | **helper, caller-validated len** (dozens of callers) — not a bug |
| `0x80a7a208` | `0x80a7a150` | (reg dst) | `r15` | unverified |
| `0x80a7a401` | `0x80a7a280` | `rbp-0x108` | `rbx` | unverified |
| `0x80c15ede` | `0x80c15bc0` | `rbp-0xd0` | `rdx`(earlier) | unverified |
| `0x80c867be` | `0x80c85a76` | `rbp-0x670` | `rbx` | unverified (large buf) |
| `0x80ece7c1` | `0x80ecdbe0` | `rbp-0xf0` | `r15` | unverified |
| `0x80eb5496` | `0x80eb5380` | (reg dst) | `r14` | unverified |

**No confirmed unbounded stack copyin.** Every survivor inspected so far was either constant-length,
a disassembly-desync artifact (e.g. `0x809172a0` decoded as `len=[rbx+0x18]` but is actually `len=0x30`
const into `rbp-0x280`), or a widely-called helper whose length is a caller-validated descriptor field.

## RELIABLE RE-RUN via IDA Hex-Rays (2026-12-05) — avenue CLOSED

The capstone caveat below is resolved: I opened the repo's fully-analyzed `14.22/kernel.elf.i64`
(dsm IDA backend) and redid the sweep on decompiled pseudocode with **recovered function names**.
Result: **every sandbox-reachable (ungated) non-const copyin is bounded; every unbounded one is
cap-62 / sceSbl / priv gated → unreachable.** The avenue is clean.

Reachable (ungated) non-const copyin sites, verified bounded:
- `sys___sysctl` — `len=4*v4`, `v4∈[2,24]` (CTL_MAXNAME) into a 96B stack buf.
- `sys_streamwrite` (sc 709) — `len=v7∈[1,0x40]`.
- `sys_workspace_ctrl` (sc 722) — per-op size-validated (`v12==4/16/32/48`) before each copyin.
- `usb_dongle_ioctl` — rejects `v15>=0x4001`, buffer `malloc(0x4000)` (open gate `sub_808117C0`).
- `sys_utrace` — `v8<=0x800`, buffer `malloc(v8)`.
- `sys_sysarch` — constant 8/12-byte copyins.
- `sys_aio_multi_delete/poll/cancel` — count `v86=a2[2]`, bounded, `v17=v86` (single read, NO
  double-fetch), `alloca(4*v86)` matches `copyin(4*v17)`. Consistent with "AIO closed".
- socket `sys_bind/connect/getpeername/getsockname` — sockaddr len bounded (std FreeBSD).

Unbounded copyin found, but PRIVILEGE-GATED (unreachable from WebKit, no cap-62):
- `sys_mdbg_service` (sc 601) case 3/4 — `malloc((unsigned int)(v313+1))` + `copyin(.., v313)`:
  integer-overflow heap overflow if `v313==0xFFFFFFFF` (malloc(0) + 4 GiB copy). **Real bug, but the
  handler is cap-62-gated + debug-gated.** Worth noting for a privileged/debug context, not WebKit.
- `dpfs2m_ioctl` `copyin(.., &stack[0x670], 8*v528)`; opens gated (`priv_check`). `pltauth`/`mp3`
  opens gated (sceSbl / cap-62).

**Net:** the WebKit-reachable kernel copyin surface is uniformly size-validated (same Sony hardening
pattern as the HID handlers). No reachable stack/heap copyin overflow. Tooling that worked: dsm IDA
(`dsm.open("14.22/kernel.elf.i64")`, `pseudocode()`, `xrefs_to()`, sysent scan) — use it for the
remaining avenues (multicast arrays, user-indexed writes, copyout leaks) next session.

## Tooling limitation (the real blocker for this sweep)

capstone **linear** disassembly desyncs on jump-table / embedded-data regions inside `.text`, so
backtracked register/operand reads are unreliable and generate false candidates that dissolve on
self-synced re-read. A trustworthy shortlist needs **recursive-descent** disasm. The repo already has
`ghidra/ps5-kernels.rep` (Ghidra project) and `14.22/kernel.elf.i64` (IDA DB) — run the copyin-site +
length-provenance sweep there instead of hand-rolled capstone.

## Handoff — next offline step
1. In Ghidra/IDA, list xrefs to copyin `0x80460eb0`; for each, read the (decompiled) length expression
   and destination. Keep only: dest = fixed-size stack/heap buffer, len = user field with no `≤ size`
   check on the path. Prioritize the 7 "unverified" rows above (verify buf size + len bound + the
   containing function's syscall reachability).
2. Same pass for `copyout` `0x80460e00` with user length = aimable **info-leak** (complements F12).
3. The adjacency-overflow class (multicast `im6o_membership` arrays, cluster `0x80ca6a80..0x80caae80`,
   likely `ip6_setmoptions` = `0x80ca7090`) remains unswept — do it in the decompiler too.

## Session closures (negative, evidence-backed — do not retread)
- **Depot-import determinism** — dead (magazine randomizes at insertion; watermark trap). See prior.
- **gc `d_mmap` arbitrary-phys** — dead (`0x80930150` caps offset `0x3fff`, fixed 16KB, priv-gated).
- **F14 type-3 unlock** — falsified on-console (forwarder hardcodes type-0). See finding-14.
- **Type-3 HID ioctl surface** — swept clean (bounded jump tables, `[1,0x40]` counts). See finding-14.
- **_umtx_op (sc 454) "copyin overflow"** — void (the sites are casueword32 atomics, not bulk copyin).
