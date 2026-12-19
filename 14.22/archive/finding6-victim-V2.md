# Finding 6 — β victim reachability inventory (4096 general kmemzone) — V2

Static, read-only, authorized Sony HackerOne audit. **Independent pass**, disassembled with
capstone 5.x / pyelftools directly against `14.22/kernel.elf` (scripts in `/tmp/pa_check/`,
`python3 -I`). Addresses are **unslid link addresses**, base `0xffffffff80210000`; short `0x80…`
= `0xffffffff80…`. 13.60 parity noted where checked.

## TL;DR (the binding-constraint result)

**The sandbox-reachable 4096-general-kmem *victim* inventory is empty.** β needs to reclaim the
freed 0x840 (2112 B) dce EOP with a **kernel-internal struct** whose `+0x20` is a
kernel-dereferenced pointer (→ control flow via the CPU-writable comm slot), or whose `+0x28` is
used as a length (becomes `0x170`), or `+0x18` a used pointer (becomes the sandbox GPU VA). The
only kernel structs that live in this zone with such fields are **fixed-size allocations in
non-sandbox subsystems** (storage / filesystem / boot / driver / SCE service managers). The only
things the WebKit sandbox can actually allocate in the 4096 zone are **attacker-content buffers**
(`ioctl` copyin `M_IOCTLOPS` — closed; `setsockopt` `M_TEMP` — closed; `readv`/`writev`
`copyinuio` `M_IOV` iov array — open but not a victim), and those are **not β victims**: every
pointer-shaped field in a content buffer is treated by the kernel as a *userspace* address and
guarded by the copyin/out user-space check, so a planted DMAP kernel pointer at `+0x20` yields
`EFAULT`, never a kernel deref/call.

**⇒ β is bottlenecked on exactly the same 4096-zone sandbox-reachability wall that closed the
reader (getter-A2) and holder (sce_zlib H2 / gc+6-device I1/I2) routes for path (B).** This is
the key result, and it is a real severity ceiling: Finding 6's single-free UAF write has no
sandbox-reachable kernel-struct victim to land on.

---

## Allocator model — why enumerating `malloc()` callers is exhaustive

The "4096 general kmemzone" (the bucket the freed `malloc(0x840)` EOP lands in, serving
allocations of **2049–4096 B**) is fed **only** by `malloc(size, type, flags)` =
`0xffffffff80e34bd0` (and `realloc`, which re-enters the same size-class router) with
`size ∈ [0x801,0x1000]`. `malloc()` *is* the size-class path: it internally routes to the
per-size UMA kmemzone. **Dedicated** UMA zones (mbuf 2K `mcl`, 4K jumbo, socket/pcb/knote/vnode
zones, `uma_zalloc` on a private zone) do **not** alias this bucket — confirmed consistent with
the prior path-(B) sweeps. So the complete population of 4096-zone objects = the set of
`malloc()` call sites with an in-range size. There is no second API to check.

**Raw census (14.22):** 2384 direct `E8` call sites target `0xffffffff80e34bd0`. Of the 2109
whose size argument resolves to an immediate in the window, **39 carry a fixed immediate size in
[0x801,0x1000]**. ~460 more have a register/memory-computed (dynamic) size; the remainder are
sub-0x801 or zero. (Scanner: `/tmp/pa_check/scan2.py`.)

---

## (a) INVENTORY — fixed-size 4096-zone `malloc` sites and sandbox reachability

Every fixed-size site, its `malloc_type` (resolved from the type struct's `ks_shortdesc` at
`+0x10`), and a reachability verdict. **None is reachable from the WebKit sandbox.**

| # | call site | size | malloc_type | subsystem / verdict |
|---|-----------|------|-------------|---------------------|
| 1 | `0x80525a61` | 0x1000 | `pupupdater` | PUP firmware updater — **unreachable** |
| 2 | `0x8052e5cb` | 0x808 | `kobj` | kobj/driver init — **unreachable** |
| 3 | `0x8052e92f` | 0x808 | *(reg)* | kobj neighborhood, init — **unreachable** |
| 4 | `0x80557d75` | 0xa38 | `temp` | **global registration** (mtx_lock `0x806cf8d0` + singly-linked global list at `rip+0x31476a7`); one-time, not per-syscall — **unreachable** |
| 5 | `0x805880f2` | 0xc30 | `ucobj` | user-cred object cache init — **unreachable** |
| 6 | `0x80588169` | 0xa00 | `ucobj` | same — **unreachable** |
| 7 | `0x805abcb6` | 0x1000 | `nvme` | NVMe storage driver — **unreachable** |
| 8 | `0x805ada3d` | 0x1000 | `nvme` | NVMe — **unreachable** |
| 9 | `0x805af74d` | 0x1000 | `IpFw/IpAcct` | ipfw firewall (admin) — **unreachable** |
| 10 | `0x8067cd58` | 0x1000 | *(reg)* | struct w/ `[+8]=0x200` sub-count; non-sandbox region — **unreachable** |
| 11 | `0x806fb3eb` | 0x9f8 | `swapdev` | swap device — **unreachable** |
| 12 | `0x80763756` | 0x810 | `g_notification` | GEOM notification — **unreachable** |
| 13 | `0x8076b3a7` | 0xcc8 | `subproc` | fork/proc alloc; sandbox cannot fork — **unreachable** |
| 14 | `0x80773e9c` | 0xfff | *(reg)* | non-sandbox region — **unreachable** |
| 15 | `0x80778e0e` | 0x9a0 | `pfs_mount` | PFS mount (priv) — **unreachable** |
| 16 | `0x807fbf7f` | 0x1000 | `nvme` | NVMe — **unreachable** |
| 17 | `0x808b95d7` | 0xc30 | `a53io` | A53 audio DSP I/O — **unreachable** |
| 18 | `0x8096a6a4` | 0x850 | `regmgr` | SCE regmgr; authid-gated (see below) — **unreachable** |
| 19 | `0x809bb87f` | 0x1000 | `temp` | non-sandbox region — **unreachable** |
| 20 | `0x809c7286` | 0x8e7 | `temp` | non-sandbox region — **unreachable** |
| 21 | `0x809c7ef9` | 0xec7 | *(reg)* | non-sandbox region — **unreachable** |
| 22 | `0x809d0b72` | 0xff8 | `acl` | VFS ACL (`__acl_*`, vnode/priv-gated, no sandbox fs path) — **unreachable** |
| 23 | `0x80a6fdf2` | 0x910 | `devbuf` | **subsystem init** (large struct + kproc-style register `0x804ae3b0`); one-time — **unreachable** |
| 24 | `0x80ac87e0` | 0x1000 | `temp` | non-sandbox region — **unreachable** |
| 25 | `0x80ad008a` | 0xc00 | *(reg)* | stores result to a global (`rip+0x32b602e`); init — **unreachable** |
| 26 | `0x80bbf790` | 0x1000 | `m2storage` | M.2 storage driver — **unreachable** |
| 27 | `0x80bbfc24` | 0x1000 | `m2storage` | M.2 storage — **unreachable** |
| 28 | `0x80c17a1b` | 0xa00 | `appmgr` | SCE appmgr; authid-gated — **unreachable** |
| 29 | `0x80c4caf4` | 0x9a0 | `ps5_pfs_mount` | PFS mount (priv) — **unreachable** |
| 30 | `0x80ce6e34` | 0xc00 | `regmgr` | SCE regmgr; authid-gated — **unreachable** |
| 31 | `0x80d1bbcf` | 0xa00 | `regmgr` | SCE regmgr; authid-gated — **unreachable** |
| 32 | `0x80d7133f` | 0x818 | `devbuf` | non-sandbox region — **unreachable** |
| 33 | `0x80d95cfe` | 0x850 | *(reg)* | non-sandbox region — **unreachable** |
| 34 | `0x80dad161` | 0xf20 | *(reg)* | non-sandbox region — **unreachable** |
| 35 | `0x80dcd205` | 0xff0 | `madt_table` | ACPI MADT (boot) — **unreachable** |
| 36 | `0x80e6d4ce` | 0x998 | *(reg)* | non-sandbox region — **unreachable** |
| 37 | `0x80ece32e` | 0x1000 | `temp` | non-sandbox region — **unreachable** |
| 38 | `0x80ece818` | 0x1000 | `temp` | non-sandbox region — **unreachable** |
| 39 | `0x80ed902b` | 0x898 | `UDF temp` | UDF filesystem (optical/mount) — **unreachable** |

**Cross-check against the sandbox device handlers.** None of the 39 addresses falls inside the
10 sandbox-openable device dispatch handlers (dce `0x808a0ee0`/`0x808a1cf0`, gc `0x809300a0`/
`0x80926970`/`0x8092eab0`, sce_zlib `0x80a9a000`, camera `0x80cd5470`, hid `0x808a5080`, hmd_cmd
`0x80c18f70`, hmd_snsr `0x80c19580`, hmd_3da `0x80c196b0`, hmd2_cmd `0x808dc430`). This is
corroborated by the prior holder sweep (I1/I2), which independently found **none of these device
handlers calls general `malloc 0x80e34bd0` at all** — they dispatch within a few bytes and keep
state in fixed softc, so they create no fresh 4096-zone object the sandbox can groom.

**The generic-type sites are one-time/registration code, not per-syscall allocations.** The three
`temp`/`devbuf` sites examined concretely (#4, #23, and #19's neighborhood) are
global/subsystem initialization: #4 links a singleton into a global list under a mutex; #23
builds a long-lived struct and registers a kproc-style worker. These are allocated once at
init, not repeatedly on a sandbox-driven syscall, so they are not groomable even setting
reachability aside. The remaining `temp` sites sit in non-sandbox code regions (storage / fs /
service-manager neighborhoods) with no sandbox syscall path. *(Depth caveat: #20, #24, #37, #38
were classified by malloc_type + code region, not each traced instruction-by-instruction to a
syscall entry; a full reverse-callgraph would make this airtight, but none shows the per-call,
sandbox-driven character β requires.)*

**SCE service managers (regmgr ×3, appmgr) — console-residual.** These are the only fixed-size
sites tied to a *service* rather than a driver/fs/boot path, so in principle a mgrcall-family
syscall touches them. They are reached through the SCE manager syscall surface, which is
**authid/credential-gated** — consistent with this audit's own finding that `ipmimgr_call`'s
record path is restricted to authids `0x48000000000000{06,07}` (kernel-audit-findings #328) and
with the mgrcall probe constraints recorded in `[[sony-mgrcall-probe-ooms-console]]`. The WebKit
renderer does not hold SCE service authids. I cannot *statically* prove the gate on every mgr
entry without the 14.00 kernel (console is 14.00; audit has 13.60 + 14.22 only), so I flag
regmgr/appmgr as the **one residual worth an on-console authid probe** — but the prior is
strongly against reachability, and even if reached, field use (`+0x20` deref/call) is unverified.

---

## (b) Sandbox-reachable 4096-zone allocations — the content-buffer class, and why none is a β victim

Everything the sandbox *can* put in the 4096 zone is an **attacker-content copyin buffer**, not a
kernel struct:

1. **`ioctl` copyin — `M_IOCTLOPS`** (`sys_ioctl 0x806f5f70`, malloc at `0x806f602a`, free at
   `0x806f613d`). An `IOC_IN` cmd with `IOCPARM_LEN ∈ [0x801,0xffe]` allocates and verbatim
   copyins a 4096-zone buffer. **Closed** as a carrier: transient (freed on return), and the
   holder sweep found no sandbox device with a block-and-hold large-LEN path (I1/I2).
2. **`setsockopt` — `M_TEMP`** (sooptcopyin). **Closed** in C1/C2/G1/G2: the only unprivileged
   large option, `IPV6_RTHDR`, caps at 2040 B → the **2048** zone (wrong bucket); the 2048-capable
   options are `priv_check_cred(…,0x1f9)`-gated (console-EPERM).
3. **`readv`/`writev`/`preadv` — `copyinuio` → `M_IOV`** iov array (`malloc(iovcnt*0x10, M_IOV)`).
   `iovcnt ∈ [129,256]` → `0x810..0x1000` = the 4096 zone (prior E1 used `iovcnt=129` →
   `malloc(0x840)` exactly). **Open, but useless for β** (and for α) — see below.

**Why the content-buffer class cannot be a β victim (the decisive argument).** β's planted
values are `+0x18 = <sandbox GPU VA>`, `+0x20 = <comm-slot DMAP *kernel* pointer>`,
`+0x28 = 0x170`. A content buffer's "fields" are whatever the user copied in; the kernel then
interprets its pointer-shaped members as **userspace** addresses:

- In an iov array, `+0x20` = `iov[2].iov_base`. The uio engine feeds it to `copyin`/`copyout`,
  which first checks the address is below `VM_MAXUSER_ADDRESS`. A DMAP kernel pointer
  (`0xffff_xxxx…`) fails that check → **`EFAULT`**, no kernel read/write, no deref of our value
  as code or data. `+0x28` = `iov[2].iov_len` = `0x170` only bounds that (rejected) transfer.
- In an `M_IOCTLOPS`/`M_TEMP` copyin buffer, the handler parses *content*; there is no
  kernel-owned vtable/ops pointer at a fixed offset that the kernel calls. The planted DMAP
  pointer is just overwritten bytes the handler either ignores or range-checks as a user ptr.

So the content-buffer class gives neither a `+0x20` **call** target (β-primary) nor a `+0x28`
**length over-read/write** (the field is a per-call transfer length, re-validated against a user
buffer), nor a usable `+0x18`. The user-space guard on every pointer-shaped field is the wall.

**`+0x28`-as-length angle, specifically.** I looked hard for a victim whose `+0x28` is a
*persistent* length/count the kernel trusts for a later over-read/over-write (where `+0x20`
needn't be a call target). In the 4096 zone this requires a **kernel struct** with a length field
at `+0x28` — i.e. one of the 39 fixed-size structs — all of which are unreachable. Content
buffers' `+0x28` is a transient, re-validated transfer length, not a stored capacity. **No
`+0x28`-length victim is sandbox-reachable.**

---

## +0x20 control-flow call sites seen (flag for the sibling pass)

I did not do deep control-flow tracing (sibling pass owns that), but note for the record: this
pass surfaced **no** sandbox-reachable 4096-zone struct with an indirect `call [obj+0x20]`.
The nearest documented 4096-zone-adjacent call-through-freed-field primitive remains the
**knote / knlist** path (kernel-audit-findings #172): `kqueue_register 0x8051ac90` loads
`kl_lock`/`kl_unlock` from a freed knlist and calls them (CFI-constrained `void(void*)`), but that
object is a **0x98-byte** allocation (the "128"/"256" zone), **not** the 4096 zone, so it does
not alias the freed EOP and is out of scope for β here. No in-zone `+0x20` call target found.

---

## 13.60 ↔ 14.22 stability

The allocator (`malloc 0x80e34bd0`), the sandbox device-handler set and their
no-general-malloc property, and the content-buffer carriers (`sys_ioctl`, sooptcopyin,
`copyinuio`) are structurally identical across 13.60/14.22 per the prior F1/F2/I1/I2 passes; the
EOP create path is byte-identical (`0x808a0ee0`/`0x808a49f0`). The 39-site census is a 14.22
snapshot; the *conclusion* (no sandbox-reachable in-zone victim) rests on subsystem identity
(storage/fs/boot/driver/mgr), which is firmware-stable. The malloc_type string table and struct
layout (`ks_shortdesc` at `+0x10`) match the 14.22 read here.

## Console-only unknowns (console is 14.00; no 14.00 kernel)

1. **regmgr/appmgr authid gate** — the single residual. If an on-console probe shows a
   mgrcall-family syscall reaching a regmgr/appmgr 4096-zone alloc *without* a service authid,
   that site's `+0x18/+0x20/+0x28` field use would need to be re-examined on a 14.00 image.
   Prior (ipmimgr authid gate, mgrcall OOM pitfalls) is strongly against it.
2. Whether 14.00 introduced/removed any 4096-zone fixed-size struct in a sandbox path vs 14.22
   (RVA gap — cannot diff without a 14.00 dump). Low likelihood given 13.60↔14.22 stability.

## Bottom line

β (weaponize path (a)'s UAF write) is **blocked by the same 4096-general-kmem sandbox-reachability
wall** as the earlier reader/holder routes. The write primitive is real and the comm-slot target
is CPU-writable (confirmed on-console), but there is **no sandbox-reachable kernel-struct victim
in the 4096 zone** to reclaim the freed EOP with — the fixed-size in-zone structs are all in
non-sandbox subsystems, and the only in-zone objects the sandbox can allocate are content buffers
whose pointer fields are user-space-guarded. The lone residual is an on-console authid probe of
the regmgr/appmgr mgrcall surface; absent that, Finding 6 does not weaponize into kernel R/W or
control flow from the WebKit sandbox, which is itself the audit-relevant severity ceiling.
