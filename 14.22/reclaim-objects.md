# Reclaim object for the GPU-DMA UAF (14.22) — which kernel alloc to land in our freed 0x4000

**Scenario.** WebProcess (container-0) has a hardware GPU-DMA R/W over a freed, GPU-mapped
`0x4000` (4 contiguous pages). We free it, then issue a kernel allocation from the sandbox whose
object slab reclaims those exact pages. Handle must come back in `rax` → `socket()` /
`socketpair()` / `kqueue()` / `open()` (NO pipe). We then GPU-read to leak and GPU-write to pivot
to arb kernel R/W, final target `ucred+0x60 |= 1<<62` (cap-62), `cr_uid` at `ucred+0x04`.

All offsets below are read out of the 14.22 kernel decompiler, not stock FreeBSD assumptions.

---

## Verdict: `struct socket` (socket()/socketpair()) — single best reclaim object.

### Why socket wins on BOTH axes

**1. Kernel-pointer-bearing content, verified from `soalloc`/`socreate`.**
`so_create_sockbuf_locks_and_state` (0xffffffff80710480, "soalloc") does
`uma_zalloc(zone @ qword_FFFFFFFF837B0AF8, …)` — a **dedicated `socket` UMA zone**.
`gc_cred_port_attach` (0xffffffff807100f0, the socreate body; called by `kern_socket`
0xffffffff80738910, `sys_socketex` 0xffffffff80738b00, `sys_socketpair_create_fds`
0xffffffff8073a6e0) fills these fields (object base = `so`):

| off    | field       | content                                                   | use |
|--------|-------------|-----------------------------------------------------------|-----|
| 0x000  | so_count    | `*(_DWORD*)so = 1`                                         | ref-count marker to find live objects |
| 0x004  | so_type     | = `a3` (SOCK_* you pass)                                   | tag/ID to recognize OUR sprayed objects via GPU read |
| 0x018  | so_pcb      | inpcb/unpcb ptr (written by `pru_attach` `v38`)            | **heap ptr** → fake-pktopts / fake-pcb arb R/W pivot |
| 0x028  | so_proto    | `*(_QWORD*)(so+40) = v15` = `protosw*`                     | **FIXED kernel .data/.rodata ptr → instant KASLR slide** (protosw VA is static) |
| 0x318  | so_cred     | `*(so+99) = crhold(a5)` = caller `ucred*`                  | **points straight at the cap-62 target (`ucred+0x60`)** |

So one reclaimed socket page simultaneously leaks (a) the kernel slide via `so_proto@0x28`
and (b) a live pointer to our own `ucred` via `so_cred@0x318` — the exact object we must flip.
No other reachable object hands you both a static-anchored KASLR pointer and a direct ucred
pointer in its own body.

**2. Page-aligned placement.** `struct socket` is large — fields run out to `so+1360`
(so_cred@0x318, knlists@152/480, callout@1104, monotonic clock@1360) → item ≈ **0x560 bytes**,
so the keg uses a **multi-page slab with an OFF-page header (vtoslab)**. With an off-page header,
**object[0] starts at slab page-offset 0 → page-aligned**. Therefore after reclaim:
`so_proto` is at `page0+0x28`, `so_cred` at `page0+0x318`, both inside the first page of our
GPU-readable region at fixed offsets. object[1] at +0x560, object[2] at +0xAC0, … all computable.
Very plausibly the socket keg's `uk_ppera` is **4 pages = 0x4000** (keg_small_init grows ppera
until waste ≤ ~10%: 1pg=33% waste, 2pg=16%, 3pg=10.4%, 4pg→11 items, 7.6% waste ≤10%), i.e. a
single fresh slab consumes exactly our freed 4 pages. Confirm `uk_ppera` at runtime via GPU read
(stride between so_type==our tag markers), but it does not change the method.

**3. Reliably pulls FRESH slabs (the cross-cache requirement).**
- Dedicated zone, **no hidden background churn**: only socket()/socketpair()/accept() create
  these. The kernel does not spontaneously allocate sockets for the sandbox, so our spray count
  is the allocation count — deterministic.
- Large item → **few items per slab (~8–11)** and **small per-CPU bucket count** → the per-CPU
  cache + current partial slab drain in a handful of allocs, so the zone crosses into
  `keg_alloc_slab → page allocator` quickly and often. That is exactly what we need to make a
  post-free alloc grab our just-freed pages.

### Why NOT the others
- **`struct file` (open/falloc)** — `falloc_noinstall` (0xffffffff8093a5e0) actually has *great*
  content at even smaller offsets: `f_ops@0x08 = &off_FFFFFFFF82445EE8` (fixed .data → KASLR) and
  `f_cred@0x10 = crhold(td_ucred)` (direct ucred ptr), `f_count@0x28=1`, zone = file magazine
  cache `qword_FFFFFFFF83BC1E90`. BUT item is tiny (~0x80), and the **file zone is the single
  most churned zone on the system** — *every* fd-creating syscall (open, socket, kqueue, dup,
  accept, …) allocs a file, including the ones we issue and whatever the kernel/other threads do.
  That constant alloc/free traffic refills caches and shuffles partial slabs, destroying
  fresh-slab timing and layout determinism. Note: socket() allocs a file too, so file-zone noise
  is unavoidable collateral even when we spray sockets. Reject as the *primary* reclaim object.
- **`kqueue()`** — `struct kqueue` is `malloc(…, M_KQUEUE, M_WAITOK|M_ZERO)` → lands in a **shared
  general-purpose malloc bucket zone** (size-class shared with unrelated allocations) → poor
  cross-cache precision, and it is `M_ZERO`'d with few stable kernel pointers (kq_fdp is a heap
  ptr, no .data anchor like so_proto). Reject.

---

## Cross-cache tuning (budget: static ROP ≈ 440 total syscalls)

Each `socket()`/`socketpair()` = 1–2 syscalls, 1–2 socket objects. We can comfortably issue
~300–400 sockets and keep margin for the free + the GPU leak/write steps.

Drain math for the socket zone (large item, so small caches):
- per-CPU alloc+free buckets for a large-item zone hold ≈ low-tens of items (bound by UMA's
  item-size-scaled `uz_count`, single-digit to ~20).
- current partial slab holds ≤ items_per_slab ≈ 8–11 free items.
- ⇒ **~40 consecutive socket() calls** guarantee per-CPU cache + current slab are empty, so the
  *next* alloc calls `keg_alloc_slab` and pulls a **fresh page group** from the page allocator.

Procedure:
1. **Prime (≈64 sockets):** spray to force several fresh-slab pulls up front, leaving the zone at
   a known boundary (cache near-empty, current slab nearly full). Tag each with a distinct
   `so_type`/SOCK_* so GPU reads can identify ours.
2. **Free** the GPU-mapped `0x4000` region → its 4 pages go to the page allocator free list
   (LIFO head).
3. **Reclaim (≈40–80 sockets, back-to-back):** once cache + partial slab exhaust, the next
   `keg_alloc_slab` returns the just-freed pages (LIFO) as a new socket slab → our 4 pages now
   hold page-aligned sockets.
4. **GPU-read** page0: find object0 by `so_count==1 / so_type==tag`, read `so_proto@+0x28`
   (→ slide), `so_cred@+0x318` (→ our ucred VA). Repeat at +0x560 stride for object1..N and to
   recover `uk_ppera`.
5. **GPU-write** a reclaimed socket (corrupt `so_pcb@+0x18` → fake inpcb/pktopts, or overwrite
   so_proto dispatch) to bootstrap arb kernel R/W, then `ucred+0x60 |= 1<<62`.

Total syscalls ≈ 64 + 1(free) + ~80 + leak/write ≈ well under 440. Plenty of headroom; bump the
reclaim batch if runtime `uk_ppera`/bucket sizes come out larger than estimated.

---

## One-line answer
**Reclaim with `struct socket` (socket()/socketpair()).** It is a dedicated, churn-free UMA zone
with large multi-page off-page-header slabs (object[0] page-aligned), it crosses into fresh-slab
page pulls within ~40 allocs so a post-free spray lands in our 4 freed pages, and its body carries
both a static-anchored KASLR pointer (`so_proto@+0x28`) and a direct pointer to the cap-62 target
ucred (`so_cred@+0x318`) — verified in 14.22 `soalloc`/`socreate`.
