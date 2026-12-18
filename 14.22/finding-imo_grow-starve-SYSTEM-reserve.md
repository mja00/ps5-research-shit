# FINDING: How to FAIL the 2048-zone SYSTEM-class slab fetch (imo_grow realloc#2 trigger)

Target: `14.22/kernel.elf`, unslid base `0xffffffff80210000`, FreeBSD 11.0-based (PS5 14.22).
All addresses are UNSLID (add the running KASLR slide). Every claim below is from Hex-Rays
decompile / raw bytes of this kernel, verified this session (StarveMechOpus, 2026-12-17).

PAGE_SIZE = **0x4000 (16 KiB)** — proven by the UMA keg slab unit `*(keg+200)=0x4000` and
`ppera = (sz+0x3FFF)>>14` in the keg ctor @0x80642c50, by the vm_fault page unit, and by the 16 KiB
GPU dummy page in the existing GPU findings.

---

## TL;DR VERDICT

- **P1 (GPU/shm wiring): RULED OUT.** Mapping an ftruncate'd shm with `PROT_RW|GPU_R|GPU_W` wires the
  backing pages through the **CPU fault path** (`vm_map_wire → vm_fault_hold @0x80912ff0`), which allocates
  with a req class of **VM_ALLOC_NORMAL (class 0)** for any user-context thread. The gbase GPU layer only
  *mirrors* the already-faulted `m->phys_addr` and draws its own PT pages from a **fixed PTB carve-out**, never
  from the container free list. GPU/shm is therefore **identical to mlock** — NORMAL-class, floors at
  `v_free_reserved`, cannot reach the SYSTEM reserve band. **Cannot fail realloc#2.**

- **P2 (reserve structure): SYSTEM floor = `v_interrupt_free_min` = 2 pages (constant).**
  NORMAL floor = `v_free_reserved = page_count/768 + 26` pages. **Gap = free_reserved − 2 ≈ page_count/768 + 24
  pages ≈ RAM_domain/768 bytes** (single-digit MiB for a few-GB domain). This is the amount of SYSTEM-class
  pages that must be consumed *below where NORMAL (mlock) bottoms out* to make a SYSTEM alloc fail.

- **P3 (best SYSTEM consumer): socket-buffer mbuf-cluster stuffing.** Queued socket-buffer data allocates
  **wired `mbuf_cluster`/`mbuf_jumbo_*` UMA pages whose keg `uk_allocf` is the SAME default thunk
  (`0x80473878 → pmap_alloc_range_free_wrapper 0x80646f60`) as the 2048 malloc zone** → same default container,
  **VM_ALLOC_SYSTEM**. One socket buffer caps at `sb_max` = **6 MiB** (= 384 × 16 KiB pages). Clusters are
  kernel-wired → the pagedaemon cannot reclaim them. **This is the one reachable mechanism that CAN cross the
  SYSTEM reserve band, unlike mlock.**

- **RECOMMENDED STARVE (below).** mlock-to-wire-all-pageable, then stuff a few socket buffers with jumbo16
  clusters, then fire grow#32 — one ROP batch. Gap is only a few MiB; sb_max×2–3 sockets covers it with room.
  No *external* memory pressure is required, but the pagedaemon must be out-raced (hence mlock first to strip
  pageable memory it could reclaim).

---

## P2 — Container reserve structure  (`vm_page_alloc` @0xffffffff80db4a40)

The per-container accounting array is `vm_dom[]` @`0xffffffff83775ea0`, **stride 136 bytes (34 dwords)** per
container. The dump routine @0x8048c120 (base `0x83775f10 = vm_dom[0]+112`, `v7 += 34`) pins the field map:

| vm_dom[i] byte off | dword (dump) | field | used in vm_page_alloc as |
|---|---|---|---|
| +112 | v7[0] | v_page_count | — |
| **+116** | v7[1] | **v_free_reserved** (NORMAL floor) | `*(base+136*i+116)` |
| +120 | v7[2] | v_free_target | — |
| +124 | v7[3] | v_free_min | — |
| **+128** | v7[4] | **v_free_count** | `v12` (free-count part 1) |
| **+148** | v7[9] | **v_cache_count** | `v13` (free-count part 2) |
| **+156** | v7[11] | **v_interrupt_free_min** (SYSTEM floor) | `*(base+136*i+156)` |
| +160 | v7[12] | v_free_severe | — |

**Class selection** (vm_page_alloc, top): `v7 = req & 3` (unless curthread == pagedaemon `0x83b43d28`, which
forces 2). **0 = VM_ALLOC_NORMAL, 1 = VM_ALLOC_INTERRUPT, 2 = VM_ALLOC_SYSTEM.**

**Reserve gate** (decompile, `free = v12+v13 = v_free_count + v_cache_count`):
```c
if ( free > *(base+136*i+116) )          goto SUCCESS;        // v_free_reserved  — anyone
v16 = base+136*i+28;
if ( v7 == 2 /*SYSTEM*/ ) {
    if ( free > *(base+136*i+156) )      goto SUCCESS;        // v_interrupt_free_min
}
else if ( v7 == 1 /*INTERRUPT*/ )        goto LABEL_42;       // only needs free>0
// NORMAL (v7==0), or SYSTEM that failed the +156 test → fall through → FAIL (m=0)
```
So: **NORMAL fails when `free ≤ v_free_reserved`; SYSTEM fails only when `free ≤ v_interrupt_free_min`.**

**Numeric reserves** — init @`0xffffffff8089ee10` (called from init @0x8046ad70), writing vm_dom[0] absolute:
```c
dword_83775F3C /*+156 v_interrupt_free_min*/ = 2;                         // SYSTEM floor = 2 pages, CONSTANT
v1 = dword_83775F10 /*v_page_count*/ / 0x300 + dword_82434B48;            // dword_82434B48 = 16 (static .data)
dword_83775F14 /*+116 v_free_reserved*/ = v1 + 10;                        // = page_count/768 + 26
dword_83775F40 /*+160 v_free_severe*/   = (v0>>1) + v1 + 10;
```
`dword_82434B48` read from the static image = **16**. `v_page_count` is boot-computed (0xffffffff in the static
image). Therefore, for container 0:
- **v_interrupt_free_min (SYSTEM floor) = 2 pages = 32 KiB.**
- **v_free_reserved (NORMAL floor) = page_count/768 + 26 pages.**
- **STARVE GAP = v_free_reserved − v_interrupt_free_min = page_count/768 + 24 pages.**
  In bytes this is `(RAM_domain/16384/768)*16384 = RAM_domain/768`. Example: a ~5.3 GB domain0
  (page_count ≈ 323k) → v_free_reserved ≈ **447 pages ≈ 7.3 MiB**; gap ≈ **445 pages ≈ 7.3 MiB**.

This matches the on-console fact: NORMAL mlock(128 MiB) drains `free` down to `v_free_reserved` and ENOMEMs
there, while the SYSTEM-class 2048 slab keeps succeeding because `v_free_reserved (hundreds of pages) ≫ 2`.

---

## P1 — GPU/shm wiring class  (ruled out)

`mmap(...,PROT_RW|GPU_R|GPU_W, MAP_SHARED)` on an shm fd runs `vm_map_insert_entry_locked @0x804cf9c0`:
when GPU prot bits are set it **wires the entry first** (`vm_map_wire_entry_locked`), then calls
`vm_map_gvmsw_map_range @0x804d1d20` to install the GPU PTE. The wire is a plain CPU fault-wire reaching
`vm_fault_hold @0x80912ff0`. Inside vm_fault_hold the page req is:
```c
// @0x80913... (single vm_page_alloc call site, arg3 = req)
v39 = (*(_DWORD*)(curthread_td + 176) >> 14) & 2;   // bit14 of td flags → 0 or 2
if (obj_type != 2 && obj_type != 7) { v40 = v39 + 64; if (obj+176 != 0) v40 = v39; v39 = v40; }
v33 = vm_page_alloc(v34 /*obj*/, v135 /*pindex*/, v39 /*req*/);   // 0xffffffff80db4a40
```
The class (`v39 & 3`) is **0 (NORMAL)** for any thread without the bit-14 td flag (only the pagedaemon / killed
procs get 2). The optional `+64` is `VM_ALLOC_ZERO`, not a class change. A sandbox/WebKit/game thread faulting
shm pages → **VM_ALLOC_NORMAL**, exactly like mlock.

The gbase GPU side allocates **no** container-0 data pages:
- `vm_map_gvmsw_map_range @0x804d1d20` resolves phys **only** from the entry's already-owned page
  (`vm_map_entry_radix_lookup → m->phys_addr`), else the fixed 16 KiB dummy `qword_82F9C000`.
- GPU PT pages come from the fixed **PTB physical carve-out** (`gpu_vm_map_range_alloc_pt @0x80bf7420`,
  PTB pool `qword_83dea170`), never vm_phys/container-0 (per `finding-gpudma-hv-reach-VERDICT.md`, re-confirmed).
- The gbase direct-fault callers of vm_fault_hold (`0x80c46f00/0x80c49fa0/0x80c4a640`) still allocate through
  the same `v39 = td-flag` class → NORMAL in our thread context.

**Conclusion:** a large GPU/shm mapping wires NORMAL-class pages that floor at `v_free_reserved` (just like
mlock, already proven on-console to leave grow#32=0). It **cannot** drive `free` below the SYSTEM reserve and
**cannot** fail realloc#2. RULED OUT.

---

## P3 — Best SYSTEM-class consumer reachable from the sandbox

mbuf zones are created by `mbuf_init @0x80633ed0` via `uma_zcreate @0x80643f40`:
`mbuf_cluster`(2048), `mbuf_jumbo_page`(0x2000), `mbuf_jumbo_9k`(9216), `mbuf_jumbo_16k`(0x4000=1 page).
A standard UMA keg gets its page allocator from the keg ctor @0x80642c50:
```c
*(_QWORD *)(keg + 160) = &sub_FFFFFFFF80473878;   // uk_allocf DEFAULT, unconditional
```
`0x80473878` is a CFI thunk `jmp 0x80646f60` (= **pmap_alloc_range_free_wrapper**, the *same* default allocf the
2048 malloc zone uses). That path is `pmap_alloc_range_free_wrapper → kmem_malloc_arena_back 0x8070ce20 →
vm_page_alloc(default container, **VM_ALLOC_SYSTEM**) 0x80db4a40` (proven for the 2048 zone this session;
identical here). mbuf_cluster/jumbo keep this default (they pass no UMA_ZONE_VM/offpage override).

⇒ **Queued socket-buffer clusters are SYSTEM-class, default-container, and WIRED** (kmem_malloc wires the
pages → the pagedaemon cannot reclaim them). This is the lever mlock lacks.

**Per-fd budget:** `kern.ipc.maxsockbuf` (`sb_max`) sysctl oid @0x82792890 → data `0x827927e8` = **6 291 456 =
6 MiB**. One socket buffer, once filled, holds up to 6 MiB of clusters. A loopback/unix send with large writes
goes through `m_getm2`, preferring the largest cluster ≤ MJUM16BYTES → **16 KiB jumbo16 = 1 full page each** →
up to **384 wired SYSTEM pages per socket buffer**. Global ceiling is irrelevant here: `maxmbufmem ≈
physmem/2` (`tunable_mbinit @0x80633840`), far above the few-MiB gap.

**Comparison of reachable consumers (pages of SYSTEM container-0 memory per fd/syscall):**
| mechanism | class | reclaimable? | per-fd cap | verdict |
|---|---|---|---|---|
| **SO_SNDBUF/RCVBUF + queue data (mbuf jumbo16)** | **SYSTEM** | **no (wired)** | **sb_max 6 MiB = 384 pg** | **BEST** |
| IPV6_RTHDR / M_IP6OPT 2040 B | SYSTEM | no | 1 live/fd ≈ 0.12 pg; ×100 fds ≈ 13 pg | drains the 2048 zone, too little page volume |
| pipe() + write (BIG_PIPE) | SYSTEM | no | 64 KiB = 4 pg | far weaker than sockets |
| SysV shm (shmget+shmat) / anon mmap faulted | NORMAL | yes (pageable) | — | floors at v_free_reserved; RULED OUT |
| mlock | NORMAL | n/a (wired) | — | floors at v_free_reserved (proven) |

---

## RECOMMENDED CONCRETE STARVE (deterministic, one ROP batch)

Gap to cross = `v_free_reserved − 2` ≈ `page_count/768 + 24` pages ≈ **RAM_domain/768 bytes** (≈ 7 MiB for a
~5 GB domain). Budget: fd ≤ ~100, ≤ ~256 syscalls.

1. **Wire all easily-pageable memory (strip the pagedaemon).** `mlock()` a large region (or loop mlock until
   ENOMEM). This bottoms `free` at `v_free_reserved` (NORMAL, proven) and removes pageable pages the daemon
   could otherwise reclaim to refill. ~2–8 syscalls.
2. **Drain the 2048 zone free items** so `malloc(1512,M_NOWAIT)` needs a fresh slab (existing step: IPV6_RTHDR /
   M_IP6OPT 2048 spray). ~N setsockopt.
3. **Stuff socket buffers to cross the SYSTEM reserve band.** For `k` = `ceil(gap / 384)` sockets (k ≈ 2–3 for a
   ~7 MiB gap):
   - `socketpair(AF_UNIX, SOCK_STREAM)` (or UDP sock + `sendto(self)` into SO_RCVBUF),
   - `setsockopt(SO_SNDBUF, 6 MiB)` (clamped to sb_max),
   - set O_NONBLOCK, `send()` a large (~6 MiB) buffer repeatedly until EWOULDBLOCK → fills the buffer with
     wired jumbo16 clusters (SYSTEM, default container). ~4 syscalls/socket.
   This drives `free` from `v_free_reserved` down toward **2** (the SYSTEM floor). Because the clusters are
   wired and are the same class/container as the 2048 slab, the band is actually crossed (mlock could not).
4. **Fire grow#32 immediately in the same batch:** the 32nd `IP_ADD_MEMBERSHIP` → `imo_grow` →
   `realloc(1512, M_NOWAIT)` → 2048-zone fresh-slab fetch → `vm_page_alloc(default container, SYSTEM)` sees
   `free ≤ 2` → returns 0 → `keg_fetch_slab` NULL → `realloc` returns NULL → partial-realloc double-free fires
   (num stays 31, imo_membership dangles — the HAVE bug).

Tuning knob: stuff sockets until a `send()`/cluster alloc first returns ENOBUFS *for the free-count reason*
(not the nmbclusters cap — which is RAM/2, never hit first here); at that instant the SYSTEM reserve is at the
floor and the very next SYSTEM alloc (our 2048 slab) fails too. Keep steps 3→4 contiguous (no long yield) so the
pagedaemon on another CPU cannot refill between the stuff and the fire.

**Is external pressure required? NO.** A purely sandbox-reachable path exists (socket-buffer jumbo16 stuffing,
SYSTEM/container-0/wired) that crosses the only reserve band mlock cannot. The sole non-structural risk is
racing the pagedaemon; neutralize it by wiring pageable memory first (step 1) and keeping the stuff→fire window
tight. The crossing distance is tiny (a few MiB), so a handful of 6 MiB socket buffers over-covers it.

### Residual caveats / open items
- `v_page_count` (hence the exact `v_free_reserved` page count) is boot-computed; only a runtime read gives the
  exact gap. The **formula and SYSTEM floor (=2) are static-proven**; the gap is single-digit-MiB for any
  plausible domain0 size, so the recipe sizes itself (`k = ceil(gap/384)`, over-provision to ~4 sockets).
- Default container domain index is a runtime value (`default_container+336` = 0xff/round-robin in the static
  image). The 2048 slab and the mbuf clusters use the **same default container / policy**, so they co-locate in
  the same domain(s); the class thresholds (`interrupt_free_min = 2`) are domain-invariant constants.
- Reachability of `socketpair`/`send`/`sendto`/`connect` from the ROP chain is assumed (standard syscalls; the
  chain can issue any syscall). If only `socket`/`setsockopt`/`sendto` are wired, use the UDP-to-self + SO_RCVBUF
  variant (one fd, sendto never recv'd).
