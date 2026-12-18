# Finding 1 — Blockpool entry-split physical UAF: instruction-level verification and 14.00 portability

2026-12-02. Static RE for the PS5 14.22 kernel audit (authorized, Sony HackerOne). Read-only analysis against `14.22/kernel.elf` and `13.60/kernel.elf` (both link base `0xffffffff80210000`). All addresses are unslid link addresses. Disassembly done with capstone 5.0.7 directly on the ELFs (program-header vaddr→offset mapping).

## Verdict (conclusion first)

- **The entry-split desync is real and byte-for-byte identical in 13.60 and 14.22.** `sys_blockpool_map`, `sys_blockpool_unmap`, and the move/batch range-handler compute the pool slot from `entry->start` alone (`(addr - entry->start) >> 0x10`), ignoring `entry->offset` (+0x58). `vm_map_clip_start/clip_end` shift the tail entry's offset by the split distance, and `mtypeprotect` compensates correctly with `addr + (offset - start)`. The split is reachable because `minherit`/`madvise`/`mlock` clip blockpool (object-type-`0xb`) entries with no type guard, unlike `vm_map_protect`/`vm_map_delete`/`mname`.
- **The trigger is firmware-stable and needs NO 14.00 text RVAs.** It is pure syscalls (`blockpool_open 653`, `blockpool_map 654`, `minherit 250`/`madvise 75`, `blockpool_unmap 655`/`munmap 73`) operating on a FreeBSD-11-derived `vm_map_entry` whose relevant offsets are identical across both on-disk kernels. The galberik ROP forwards syscall numbers (stable), so the console PoC does not depend on 14.00 function addresses to *fire* the bug.
- **But F1 by itself is a DMEM physical-UAF / aliasing primitive, NOT yet a kernel read.** Blockpool blocks are 64 KiB **Direct Memory (DMEM)** physical blocks (strings: `BlkPool`, `dmem_aod_alloc_block`, `aod_pool`, `Direct Memory`), shared into both the CPU pmap and the GPU VM (`gbase_gvmsw_blockpool_*`). A freed block returns to the blockpool's **own internal free list** (`0x80aff320`), to be re-handed by the next `blockpool_map` — it does **not** land in a kernel malloc/UMA zone. So the natural, RVA-free primitive is a stale writable mapping that aliases *another DMEM block* (same or, if the pool is shared, another consumer), not kernel heap.
- **To become a kernel-READ bootstrap, one physical fact must hold on-console:** a freed blockpool/DMEM 64 KiB page must be recyclable into **kernel-owned** backing (page-table page, large UMA slab, jumbo mbuf cluster, pipe/sendfile page) rather than only cycling within DMEM. If it can, the read step itself is still RVA-free (scan the aliased window for canary/pointer patterns). If it cannot, F1 stays a DMEM/GPU aliasing bug and is not a kernel read on its own. **This physical-reuse step — not any text RVA — is the hinge, and it is the single most important on-console test.**

So: **buildable RVA-free as a trigger; its promotion to a kernel read hinges on one unproven, console-testable physical-memory behavior, plus the reservation-offset-0 assumption.**

---

## 1. The desync at the instruction level (14.22)

### 1a. Buggy path — `sys_blockpool_unmap` (`0xffffffff80bb9680`, syscall 655)

uap: `addr = [rsi]`, `len = [rsi+8]`, `flags = [rsi+0x10]` (must be 0). `rbx = map` (`p+0x200 → vmspace vm_map`). After `vm_map_lookup_entry` (`0x804cec10`) returns the entry in `[rbp-0x38]`:

```
80bb9719: test byte [rax+0x60], 2         ; entry->eflags  (+0x60)
80bb971f: mov  rsi, [rax+0x50]            ; entry->object  (+0x50)
80bb972e: cmp  byte [rsi+0x9d], 0xb       ; object type == OBJT_BLOCKPOOL
80bb9737: mov  rax, [rax+0x28]            ; entry->end     (+0x28)
80bb973b: sub  rax, r14                   ; end - addr
80bb973e: cmp  rax, r15 ; jb EINVAL       ; len must fit
80bb9753: shr  r15, 0x10                  ; nslots = len >> 16   (64 KiB block)
80bb975e: mov  rdx, [rax+0x20]            ; entry->start   (+0x20)
80bb9762: sub  r14, rdx                   ; r14 = addr - entry->start     <-- NO + offset
80bb9765: shr  r14, 0x10                  ; start_slot = (addr - start) >> 16
80bb9769: add  r15d, r14d                 ; end_slot
80bb976c: mov  ecx, r14d                  ; arg: start_slot
80bb976f: mov  r8d, r15d                  ; arg: end_slot
80bb9772: call 0xffffffff80bb7ae0         ; blockpool_unmap_slots(map, obj, entry->start, start_slot, end_slot)
```

The base handed to `blockpool_unmap_slots` is `entry->start` (`rdx=[rax+0x20]`) and the slot index is `(addr - entry->start) >> 16`. **`entry->offset` (+0x58) is never read.**

### 1b. Buggy path — `sys_blockpool_map` (`0xffffffff80bb8de0`, syscall 654) — same omission

```
80bb8f68: mov  rdx, [rcx+0x20]            ; entry->start
80bb8f74: shr  r15, 0x10                  ; len >> 16
80bb8f82: sub  r14, rdx                   ; addr - entry->start           <-- NO + offset
80bb8f85: shr  r14, 0x10                  ; start_slot
80bb8f95: call 0xffffffff80bb9010         ; map-slots helper
```

### 1c. Buggy path — move/batch range-handler (`0xffffffff80bbabc7` region) — same omission, two ranges

```
80bbabc7: cmp  byte [rsi+0x9d], 0xb
80bbabdf: mov  rdx, [rcx+0x20]            ; entry->start
80bbac0a: sub  r14, rdx                   ; src_off  = addr  - start
80bbac0d: sub  r15, rdx                   ; dst_off  = addr2 - start
80bbac18: shr  r12, 0x10                  ; >> 16                          <-- NO + offset on either range
```

Strings confirm the family: `blockpool_open/map/unmap/batch/move` and the GPU twins `gbase_gvmsw_blockpool_map/unmap/move/protect/recreate/type_protect`. (The exact syscall numbers for batch/move were not pinned — sysent slots 656/657/658 resolve to non-blockpool handlers, so batch/move occupy other slots; they are present as code and share the desync.)

### 1d. Correct path — `mtypeprotect` (`0xffffffff804d56c0`) uses `offset - start`

```
804d592b: mov  rax, [r12+0x58]            ; entry->offset
804d5930: mov  rcx, [r12+0x20]            ; entry->start
804d593d: sub  rax, rcx                   ; rax = offset - start
804d5957: lea  rsi, [rax+rcx]             ; = clamped_addr + (offset - start) = TRUE object offset
804d596a: shr  rsi, 0xe                   ; (GPU gvmsw page = 16 KiB on this callee)
```

`mtypeprotect` reconstructs the object offset as `addr + offset - start`; the blockpool syscalls use `addr - start`, which is wrong by exactly `offset`. That is the whole bug.

### 1e. Why the split is possible — clip mechanics and the missing type guard

`vm_map_clip_start` (`0xffffffff804d38a0`) creates the head, then mutates the **original (tail)** entry:

```
804d3a2c: mov  [r12+0x28], r14            ; head->end = clippoint
804d3a31: mov  rax, r14
804d3a34: sub  rax, [rbx+0x20]            ; clippoint - tail->start
804d3a38: add  [rbx+0x58], rax            ; tail->offset += (clippoint - tail->start)   <-- the shift
804d3a3c: mov  [rbx+0x20], r14            ; tail->start = clippoint
```

So after a split the tail has `start = clippoint`, `offset = old_offset + (clippoint - old_start)`; the head keeps the original start/offset.

The **type-byte test** `cmp byte [obj+0x9d], 0xb` exists in `vm_map_delete` (`0x804d1448`), `mtypeprotect` (`0x804d57e3`) and the blockpool syscalls — but is **absent** from the split-inducing paths:
- `minherit` helper `0xffffffff804d69f0`: calls `clip_start` at `804d6ae1` and `clip_end` at `804d6b06`, no `+0x9d` test.
- `vm_map_madvise` `0xffffffff804d6590`: clip at `804d68ab` / `804d694e`, no `+0x9d` test.
- (`mlock` wire path `0x804d6ff0` also clips.)

`vm_map_simplify_entry` only re-merges entries whose inheritance (+0x68) and eflags match, so setting a different inheritance/advice on part of the reservation makes the split permanent.

### 1f. `vm_map_delete` over-unmap (`0x804d15c7`–`0x804d15ef`)

```
804d15c7: mov  rsi, [r15+0x20]            ; base = entry->start
804d15d7: mov  r8,  [r12+0x88]            ; object size
804d15df: mov  rdx, [r15+0x20]            ; entry->start (again, as base)
804d15eb: shr  r8, 2                      ; -> slot count
804d15ef: call 0xffffffff80bb7ae0         ; unmap ALL slots of shared object, base = this entry's start
```

`munmap` of a split tail tears down every slot of the shared object using the tail's `start` as base — over-unmap plus the same start/offset desync.

### 1g. Concrete exploit geometry

1. `blockpool_open(0)` → reservation object (OBJT_BLOCKPOOL); `mmap` it → one entry `[S, S+N)`, `offset = 0`. **CORRECTION (see `finding1-mmap-abi.md`): this `mmap` is NOT trivial.** It requires `prot=0x33` (GPU R/W bits — `prot=0x03` is rejected by `fo_mmap`'s `(prot&maxprot)⊇0x33` gate) AND the pool must first be populated with Direct Memory via `ioctl(fd, 0xc020a801, …)`; `mmap` commits existing pool blocks and returns `ENOMEM`/`MAP_FAILED` on a freshly-opened (empty) pool. Full ABI and the required `open → DMEM alloc → expand ioctl → mmap(prot=0x33) → blockpool_map` sequence are in `finding1-mmap-abi.md`.
2. `blockpool_map` a 64 KiB block so pool slot 0 is live at virtual `S`.
3. `minherit`/`madvise` at a 64 KiB-aligned `M > S` → split. Tail entry `[M, S+N)` now has `start = M`, `offset = M - S`.
4. `blockpool_unmap(M, 0x10000)`: `lookup(M)` returns the tail. Buggy slot = `(M - M) >> 16 = 0`; base = `tail.start = M`.
   - It **frees pool slot 0** (the block whose *virtual* home is `S`, in the head entry) back to the DMEM free list,
   - but it removes **PTEs at `M`** (the tail), not at `S`.
   - Correct slot would have been `(tail.offset + (M - M)) >> 16 = (M - S)/64K`.
5. Result: virtual `S` keeps a **live, writable PTE to a now-freed 64 KiB DMEM block**. The next `blockpool_map` (or any DMEM allocation that reuses that block) hands the same physical block out again → aliasing.

---

## 2. 13.60 equivalence and the stable-vs-divergent offset table

The blockpool functions sit at nearly the same link addresses in 13.60 and the critical code is byte-identical.

### 2a. 13.60 `sys_blockpool_unmap` (`~0xffffffff80bb9620`, slot calc here)

```
80bb96b8: test byte [rcx+0x60], 2         ; eflags  +0x60
80bb96c2: mov  rsi, [rcx+0x50]            ; object  +0x50
80bb96cf: cmp  byte [rsi+0x9d], 0xb       ; type == 0xb
80bb96dc: mov  rdx, [rcx+0x28]            ; end     +0x28
80bb96f4: mov  rdx, [rcx+0x20]            ; start   +0x20
80bb9700: shr  r8, 0x10                   ; len >> 16  (64 KiB)
80bb970f: sub  r14, rdx                   ; addr - start     <-- NO + offset  (identical bug)
80bb9712: shr  r14, 0x10
80bb971c: call 0xffffffff80bb97a0         ; blockpool_unmap_slots (13.60)
```

### 2b. 13.60 `vm_map_clip_start` offset shift (`0x804db66c`–`0x804db67c`) — byte-identical to 14.22

Bytes `48 2b 43 20 / 48 01 43 58 / 4c 89 73 20` (`sub rax,[rbx+0x20]; add [rbx+0x58],rax; mov [rbx+0x20],r14`) appear once in each kernel: 14.22 `0x804d3a34`, 13.60 `0x804db674`. Same tail-offset shift.

### 2c. 13.60 correct path `mtypeprotect` (`0x804dd666`) — byte-identical to 14.22 `0x804d592b`

```
804dd666: mov rax, [r12+0x58]  ; offset
804dd66b: mov rcx, [r12+0x20]  ; start
804dd67b: sub rax, rcx         ; offset - start   (correct, same as 14.22)
```

### 2d. Stable-vs-divergent offset table

| Item | 13.60 | 14.22 | FreeBSD-11 derived? | Stable for 14.00? |
| --- | --- | --- | --- | --- |
| `vm_map_entry->start` | +0x20 | +0x20 | yes | **STABLE** |
| `vm_map_entry->end` | +0x28 | +0x28 | yes | **STABLE** |
| `vm_map_entry->object` | +0x50 | +0x50 | yes | **STABLE** |
| `vm_map_entry->offset` | +0x58 | +0x58 | yes | **STABLE** |
| `vm_map_entry->eflags` (byte) | +0x60 | +0x60 | yes | **STABLE** |
| `vm_map_entry->inheritance` (byte) | +0x68 | +0x68 | yes | **STABLE** |
| `vm_object` type byte, value `0xb` = OBJT_BLOCKPOOL | obj+0x9d | obj+0x9d | Sony extension | identical in both → treat as STABLE (not FreeBSD-guaranteed) |
| Blockpool slot granularity | 0x10000 (64 KiB) | 0x10000 (64 KiB) | Sony/arch | **STABLE** (architectural) |
| Clip tail-offset shift semantics | identical bytes | identical bytes | — | **STABLE** |
| Slot-index computation (`addr-start`, no `+offset`) | identical | identical | — | **STABLE** (same bug both) |
| Blockpool softc ("blockpoolfd") fields (+0x160/+0x168/+0x190/+0x198 bitmaps, +0x1c4 counter, +0x117 flag, +0x1d8, +0x244) | used | used | Sony-specific | **NOT needed** for trigger/read; would need console confirm if a PoC touched softc directly |
| Function/gadget RVAs (`80bb*`, `804d*`, sysent base) | differ from 14.00 | differ from 14.00 | — | **DIVERGENT — do not rely on** |

**Conclusion for §2:** every offset the trigger and the stale-PTE read depend on (the `vm_map_entry` layout, the OBJT_BLOCKPOOL type byte, 64 KiB granularity, and the syscall ABI) is identical across the two on-disk kernels and FreeBSD-11-derived, so it is trustworthy on 14.00. Only text/function RVAs diverge, and the trigger does not use them.

---

## 3. blockpool ABI (from the 14.22 native sysent)

sysent base `0xffffffff810aa950`, stride 0x30, `sy_narg` int@+0, `sy_call` ptr@+8 (8-byte `jmp` thunks).

| # | name | narg | thunk → handler | argument shape (uap) |
| --- | --- | ---: | --- | --- |
| 653 | blockpool_open | 1 | `0x8046e2f0` → `0xffffffff80bb7590` | `(uint32 flags)` — `test flags, 0xffafffff` → only bits 20/22 may be set, else EINVAL; **no capability/privilege check**. Returns a blockpool handle/fd. `blockpool_open(0)` is a valid benign call. |
| 654 | blockpool_map | 5 | `0x8046e2f8` → `0xffffffff80bb8de0` | `(u64 addr, u64 len, u32 prot, u32 flags, u32 block_index)` — `addr` and `len` must be 64 KiB-aligned (low 16 bits zero) and `[addr,addr+len)` inside the reservation; uap fields at +0x00/+0x08/+0x10/+0x18/+0x20. |
| 655 | blockpool_unmap | 3 | `0x8046e300` → `0xffffffff80bb9680` | `(u64 addr, u64 len, u32 flags)` — `flags` (+0x10) must be 0; `addr`/`len` 64 KiB-aligned; `len <= end-addr`. |

Supporting: `minherit 250`, `madvise 75`, `munmap 73`, `mmap` — all generic, firmware-stable. Syscall numbers are identical 13.60↔14.22 (per the audit's sysent recovery) and the ABIs above are independent of firmware RVAs.

A minimal benign/trigger sequence (no privileged resource): `blockpool_open(0)` → `mmap(reservation)` → `blockpool_map(S, 0x10000, prot, 0, 0)` → `minherit(M, len, inh')` → `blockpool_unmap(M, 0x10000, 0)`.

---

## 4. Block granularity, allocation source, and candidate reuse targets

- **Granularity: 64 KiB** (`0x10000`) per blockpool slot — every slot index in the syscalls is `addr >> 0x10`; `blockpool_unmap_slots` batches up to `0x800` slots per iteration (`lea r14,[r13+0x800]`).
- **Source/sink: Direct Memory (DMEM), not the kernel heap.** Strings `BlkPool`, `dmem_aod_alloc_block`, `dmem_aod_free`, `aod_pool`, `Direct Memory`, `allocate_direct_memory2`, plus the per-slot teardown at `0x80bb7df0` (PTE removal at `(slot<<16)+base` via `0x80bfb8b0`) and the block return at `0x80aff320` (links the block descriptor back onto a per-pool free list indexed by `imul …,0x68`, under its own lock — **not** `malloc`/`uma_zfree`). The blocks are mapped into both the CPU pmap and the GPU VM (`gbase_gvmsw_blockpool_*`, `OBJT_BLOCKPOOL`, "failed to recreate GPU blockpool mappings").
- **Therefore a freed block normally cycles *within DMEM*,** re-handed by the next `blockpool_map`. The immediate, RVA-free primitive is **DMEM-to-DMEM aliasing** through the stale CPU PTE (and possibly a stale GPU mapping — the gvmsw twins have the same split exposure, flagged as a console item).
- **Candidate kernel objects — only relevant if a freed DMEM page can reach the system page allocator** (via pool decommit/close, process exit, or a cross-cache). If it can, 64 KiB-aligned physical reuse favors large/aligned allocations:
  - page-table pages (reading these leaks the whole address space);
  - large UMA slabs / per-CPU buckets for big zones;
  - jumbo mbuf clusters (page-multiple) and socket buffer pages;
  - pipe buffers and `sendfile`/vnode page-cache pages;
  - kernel stacks (`kstack`, 16 KiB — would need sub-block placement within the 64 KiB window).

  The 13.60 live capture can enumerate live UMA zone names/sizes to rank these, but that only matters once the DMEM→kernel physical-reuse question is answered yes; under plain map/unmap the block does not enter any of these zones. I did not find a static path by which a freed blockpool block is placed into a kernel zone — it returns to the DMEM pool.

---

## 5. Final verdict and the on-console tests that remain

**Is F1 buildable into a kernel-read primitive on 14.00 using firmware-stable offsets alone (no 14.00 text RVAs)?**

- **Trigger: YES, fully RVA-free.** It is syscalls (`653/654/655`, `250/75/73`) over a FreeBSD-11 `vm_map_entry` whose offsets (+0x20/+0x28/+0x50/+0x58/+0x60/+0x68), the OBJT_BLOCKPOOL type byte (obj+0x9d), 64 KiB granularity, and the clip/slot semantics are all confirmed identical in the only two kernels we have. The galberik ROP forwards syscall numbers, so no 14.00 function address is needed to fire the bug, and the read of the aliased window (pattern-matching for canary/pointers) is also RVA-free.
- **Kernel read: NOT ESTABLISHED by static analysis.** F1's natural product is a stale writable mapping to a freed **DMEM** block — a physical UAF/aliasing primitive within direct memory (and potentially GPU), not kernel heap. Promoting it to a *kernel* read requires the freed 64 KiB physical page to be reallocated as **kernel-owned** memory, which is not demonstrable offline.

**What still forces an on-console test (none of these is a text-RVA dependence):**
1. **Reservation initial offset == 0.** The geometry assumes the mmap'd reservation's entry has `offset = 0` (so pool slot 0 == virtual `S`). Statically plausible (mmap at file-offset 0 ⇒ `entry->offset = 0`), but it is runtime state — confirm by reading the entry after `blockpool_open`+`mmap`. **Note: the `mmap` step itself is non-trivial — it needs `prot=0x33` and a pre-populated pool; see `finding1-mmap-abi.md`.**
2. **Can a freed blockpool/DMEM page leave the pool into kernel-owned memory?** The hinge for a kernel read. Needs: free a block via the bug, then force a kernel allocation and test whether the stale window shows kernel data. (Equivalently: does pool decommit/close/process-exit return pages to the system allocator while the stale PTE persists?)
3. **Does the stale GPU (gvmsw) mapping go stale the same way?** The gvmsw blockpool twins share the split exposure; a stale GPU-writable mapping is a second, independent avenue worth probing.
4. **Sandbox reachability of `blockpool_open` from WebKit.** `blockpool_open` has no capability check (confirmed), but whether the sandbox `nosys`es it is unconfirmed; the audit's reachability sweep leaves this open. One errno probe (append `blockpool_open(0)` to the working Finding-12 payload) settles it.

If (1) and (2) hold on 14.00, F1 is a complete, RVA-free kernel-read bootstrap. If (2) fails, F1 is a DMEM/GPU physical-aliasing bug (strong for same-/cross-process DMEM disclosure and corruption) but not a standalone kernel read.
