# Sweep: Sony VM / direct-memory surface (14.22)

2026-12-05. Authorized Sony HackerOne audit, static only. Every address is an unslid 14.22 link
address (`0xffffffff80…`, base `0xffffffff80210000`) unless marked 13.60. Instruction-level checks
were done against `14.22/kernel.elf` (capstone + IDA) and cross-checked against `13.60/kernel.elf`.
Runtime values come from the 13.60 live RAM capture (`13.60/kernel-13.60-live.bin.gz`, slide
`0x1e1e0000`). F1 (blockpool split) and F3 (vm_map_delete straddle) are not re-reported; this sweep
found no new variant of either.

## Result

| # | Finding | Class | Primitive | WebKit reach | Confidence |
|---|---|---|---|---|---|
| **V1** | `/dev/dmem` ReleaseDirectMemory (`0x80108002` / `0x80108015`) takes the container index from the user address with no upper bound: index 0..11 into a 5-element global array | OOB global-array index → type confusion | Deterministic kernel panic from the sandbox in one ioctl (k=5: the lock word is a mutex's `lo_witness` = 0, so a NULL+0x400 read). No controlled-content path found. | **Reachable.** `/dev/dmem0..2` open from WebKit and the ioctl gate passes (both proven on the 14.00 console by the earlier `0xc0288011` reserve); this command has no further gate | High (instruction-verified; same code on 13.60) |
| — | Everything else in scope | — | — | — | Cleared or lead only (see below) |

**Top lead (not validated):** `/dev/dmem` ioctl `0x80188008` reaches `gbase_set_prt_aperture` with no capability check. The sandbox can reprogram the 3 global GPU PRT apertures and, by setting an aperture twice, unmap any GPU-VA range in `[0x1000000000, 0xFC00000000)` of the gbase VM (lead L1).

**Why none of this is a jailbreak.** V1 panics or hangs before it touches any attacker-shaped memory. The DMEM physical-lifetime questions come back clean: release blocks while any CPU mapping of the range exists, frees only the caller's own entries, and the WebKit sandbox has no CPU path to map DMEM anyway (§3).

---

## V1 — OOB container index in ReleaseDirectMemory

### Path and gates (WebKit verdict on each)

1. `open("/dev/dmem0"|"/dev/dmem2", O_RDWR)`, cdevsw `0xffffffff81cf7850`, d_open `0x805dac00`. Its only gates are `0x80811c50(ucred)` and `0x80811c90(ucred)` (ucred `+0x6f`&0x40 combined with `+0x82` bits). **PASS:** on-console, all three of `/dev/dmem0..2` opened from WebKit (fds 8/9/10, `poc/archive/bp_alloc.js`).
2. d_ioctl `0x805dac60`. It repeats the same `c50`/`c90` checks (`0x805dac84`, `0x805dac9e`). Then container match: `0x805dacae call 0x805db6e0` maps dev→container (dmem0→0, dmem1→`dword_0x83710e58`, **dmem2→4**). Then `cmp eax,4; je ok` / `cmp r12d,[proc+0x5c4]; je ok` / else need cap62 (`0x80811680`) or `proc+0x588&0x10`. **PASS:** with dmem2 unconditionally (container 4). With dmem0 it was proven by the console's successful reserve `0xc0288011` (`physOffset 0x2027a00000`), which goes through the same gate.
3. Second-tier privilege gate `0x805dace9`: `cmd-0xc0288010 ∈ {0,0xb,0xc}` (bitmask `0x1801`). `0x80108002`/`0x80108015` are outside it. **No gate.**
4. Dispatch: `0x805dade7 cmp rbx,0x80108001; jg 0x805daf93` → `cmp 0x80108002 / 0x80108015` → `0x805db0c3`. No other check.

### The bug (`0x805db0c3`, 14.22; byte-identical at 13.60 `0x805e2213`)

```asm
805db0c3: mov  rdx, [r14]                    ; arg[0] = address
805db0c6: mov  rdi, [rbp-0x30]               ; rdi = device container (0/1/4) — the one the gate checked
805db0ca: movabs rcx, 0xffffffdb00000000
805db0d4: movabs rsi, 0x07ffffdb00000000
805db0de: add  rsi, rdx                      ; rsi = addr - 0x2500000000 + 2^59
805db0e1: add  rcx, rdx                      ; rcx = addr - 0x2500000000
805db0e4: shr  rsi, 0x1b                     ; esi = (addr - 0x2500000000) >> 27
805db0e8: cmp  rcx, 0x58000001
805db0ef: cmovb edi, esi                     ; addr in [0x2500000000, 0x2558000000] -> container = 0..0xB  (NO bound to 4)
805db0ff: mov  rcx, [r14+8]                  ; arg[8] = len
805db10c: sete r8b ; add r8d,r8d             ; flags = 2 (0x80108002) or 0 (0x80108015)
805db113: call 0x805cdd10                    ; release(container, proc, addr, len, flags)
```

`0x805cdd10` (13.60 `0x805d4e40`) only validates `len>=0`, 16 KiB alignment, `addr>>36 < 5` and `len != 0` (`0x805cdd21`–`0x805cdd66`). All pass for `addr = 0x2500000000 + k*0x8000000`. It then indexes the descriptor array with no range check:

```asm
805cddf1: mov  eax, [rbp-0x44]               ; container from the cmov
805cde02: movsxd rax, ecx
805cde05: lea  r12, [rip+0x3143054]          ; &containers[0] = 0xffffffff83710e60 (5 x 0x138 B)
805cde17: imul r15, rax, 0x138
805cde1e: lea  rbx, [r12+r15]                ; desc = &containers[k], k up to 11
805cde25: call 0x805cc520                    ; per-proc record lookup on desc
```

`0x805cc520`: `mov eax,[rdi+0xbc]; and eax,[rsi+0x70]` (OOB read of `desc+0x70`), then `lea rdi,[rsi+0x18]` → `call 0x806cf8d0` = `mtx_lock(&desc->mtx_lock)`. The mutex fast path is `0x806cf8fd mov rax,[rdi]; cmp rax,4; jne slow`. Its slow path does `0x806cfb3b and r14,~7` → `0x806cfb41 mov eax,[r14+0x400]`, reading the "owner thread"'s `td_state`.

### What k=5..11 hit (14.22 static layout, 13.60 runtime values; layout is identical at +0x30010)

| k | desc | lock word @desc+0x18 | 13.60 value | outcome |
|---|---|---|---|---|
| 5 | `0x83711478` | `0x83711490` = `lo_witness` of the TEE-area mutex (`lock_object` at `0x83711480`, `mtx_lock` at `0x83711498`, MTX_SYSINIT entry `0x81cf76d8`); no writer anywhere | 0 | `[0+0x400]` → kernel #PF → **panic** (deterministic on retail: no WITNESS) |
| 6, 7 | `0x837115b0` / `0x837116e8` | no xrefs | 0 / 0 | panic |
| 8 | `0x83711820` | `qword_0x83711838`, a pointer returned by `0x8094bac0` and stored by `process_suspend_phase2` (likely a sysctl oid, [INFERENCE]) | heap ptr | turnstile wait on a fake owner (sets bit 1 in the global, priority-propagates into a non-thread) → hang/corruption; panic if 0 |
| 9 | `0x83711958` | `byte_0x83711970/71` flags (only 0/1 written) | 0 | panic |
| 10 | `0x83711a90` | field `+0x24` of a 0x50-stride record array (`0x805e1900`) | `0x1030000` | user-VA "owner" → SMAP fault → panic |
| 11 | `0x83711bc8` | — | kernel `.data` ptr | fake-owner hang |

No k gives the unowned value `4`, so execution never gets past the lock. If it did, `0x805cc520` would write a fresh kernel-heap node to `*(desc+0x28) + 8*(desc+0x70 & pid)`, a write whose location is derived from globals. That would be a stronger primitive, but it is not reachable with any observed value.

### Primitive, impact, trigger

- **Primitive:** unprivileged OOB index into the global DMEM container array; with these globals it yields a deterministic kernel panic (k=5) or an unkillable hang (k=8/11). It is not R/W: the first deref is a lock on non-attacker-controlled data.
- **Secondary effect:** for `addr` in the band the container comes from the address, not from the device the gate checked. A caller can therefore aim release at any in-range container 0..4, bypassing the container-match gate. It is harmless today because release frees only entries owned by the caller's per-process record (`0x805d90b0` owner test; `0x805d86f0` owner test for flags 0), but it is the same root cause.
- **Trigger sketch (destructive: panics the console; described only):** `fd=open("/dev/dmem2",O_RDWR)`; 16-byte `{u64 addr=0x2528000000 /*k=5*/, u64 len=0x4000}`; `ioctl(fd, 0x80108002, &arg)`.
- **Firmware:** identical on 13.60 (`0x805e2213` cmov, `0x805d4e40` release, array `0x836e0e50`), so expected on 14.00.
- **Fix:** bound the derived index (`< 5`), or drop the band derivation and use the gated device container.
- **Jailbreak relevance:** none on its own (DoS). Report as a sandbox-reachable kernel memory-safety bug (OOB array index / type confusion) with panic impact.

---

## Leads (unvalidated; labelled)

**L1 — sandbox can reprogram global GPU PRT apertures (`/dev/dmem` `0x80188008`).** Dispatch `0x805db2be` → `0x805dba30`. That function validates `base` 16 KiB-aligned and in `[0x1000000000, 0xFC00000000)`, `size` aligned with `base+size ≤ 0xFC00000000`, and `idx<3`, then calls `(*0x81cd67a8)->[0x30](idx+1, base, size)`. On the live 13.60 image that slot points to `set_prt` (`0x80c01be0` there; 14.22 `0x80c01080` → `gbase_set_prt_aperture 0x80bf6490`). There is **no capability or authid check** on this path. `gbase_set_prt_aperture` first clears the previous aperture of that index: `gbase_invalidate_tlb_internal_w…80bf6b40` → `gbase_unmap_one_2_2m64k 0x80c023e0`, which unmaps every PTE in the old range (any owner) and frees page-table pages whose use count drops to 0. It then writes PRT markers and page tables for up to ~1 TB of GPU VA.

The effect is a sandbox-controlled unmap of arbitrary ranges of the gbase GPU VM (set an aperture, then reset it), plus page-table memory exhaustion: a cross-process GPU integrity/DoS problem. **Caveat:** the whole body runs only when `*(u64*)0x83dea670 == 1`. In the 13.60 capture it was `0x20`, so set_prt would return ENOENT there. When the state is 1 is unresolved. The use counts looked consistent (unmap decrements only present entries), so a GPU page-table UAF was **not** found. Worth a dedicated GPU-VM pass.

**L2 — physhm grow drops the object lock mid-allocation.** `fo_truncate 0x80b2d500` → grow `0x80b2bbb0` allocates every page eagerly. On `vm_page_alloc` failure it does `rw_wunlock(obj+0x18); VMWait; rw_wlock`, while `obj->size` (`+0x88`) is published only at the end. A concurrent `ftruncate` on the same object starts from the stale size and inserts the same pindexes. `vm_page_alloc` → `vm_radix_insert 0x80a58f00` then panics with "key %jx is already present", and the budget is double-charged. This needs a system-wide free-page shortage, which WebKit's budget makes hard to reach. DoS at most.

**L3 — physhm truncate length arithmetic.** `0x80b2d514 add r15,0x3fff; sar r15,0xe`: lengths in `[0x7FFF…C001, 0x7FFF…FFFF]` wrap to `0xFFFE000000000000` pages, and the byte charge `v4<<14` lands near 2^63. The unsigned budget check in `0x804cdce0` rejects this for WebKit (physhm budget byte `+0x151` = proc ptype 2, which is ≥0). The check is skipped (`a1<0 → 0`) only for budget id −1, so the overflow is latent, not reachable from WebKit.

**L4 — physhm named-open race leaks a node.** Core `0x80b2be60` drops the dict mutex around create. On a duplicate-insert loss it drops one ref from the new node's refcount of 2 (`0x80b2c7c0`), leaving 1, so the node and its vm_object leak. Memory leak only (needs two racing opens of the same `/SceWebCore/` name).

**L5 — DMEM resource exhaustion through `/dev/dmem2` (container 4).** Allocate `0xc0288001` on dmem2 passes the gate (container 4) and the core `0x805cc730` accepts container 4 with `a2 = arg[0x24] ∈ [1,48]`. No per-process quota was found beyond the container's free space. Possible DMEM starvation of system users (DoS). Not validated.

**L6 — `batch_map` op 4 queues unbounded zone items.** `sys_batch_map 0x80ce3940` allocates one zone element (`0x83e37278`) per op-4 entry until a non-4 op or the end. The count is a user `int` (up to 2^31). This is kernel memory pressure (DoS) if the user can back a large entry array cheaply.

**L7 — `/dev/dmem1` device-id assert.** `0x805db6e0` panics ("invalid DMEM device id") when `dword_0x83710e58 == -1`. Its only writers store the game-container id or 0, so I did not find a way to make it −1.

---

## Cleared (what was checked)

| Item | Where | Verdict |
|---|---|---|
| `mmap_dmem` (628) | `0x80ce5020` | WebCore-denied: `0x80ce50cb call 0x808119c0` (authid ∈ {`0x4800000010000004`+{0,13,14,15}, `0x4800000000001010`}) → `"[KERNEL] nonsecure WebCore process can't map DMEM"`, EPERM. |
| `batch_map` op 0 (map direct) | `0x80ce3940` | Calls `sys_mmap_dmem` (same gate) or the plain mmap worker with the caller's fd; `/dev/dmem` has no `d_mmap`/`d_mmap_single` (cdevsw dump), so that branch can't map DMEM. op 1 = munmap, op 3 = anon mmap, op 4 = mtypeprotect batch (memtype `<0x15`, `0x80ce3e90`). |
| `/dev/dmem` map-to-address `0xc0208024` | `0x805db361` | WebCore-denied (`0x808119c0`). |
| `/dev/dmem` map `0xc028801b/1c`, alloc `0xc0288010` | `0x805dace9` | Need cap62 or `proc+0x588&0x10`. |
| `/dev/dmem` `0xc018800d/0e` (control_release), `0x8018801f`, `0xc030801e` | `0x805db14f`, `0x805db1a0`, `0x805dc180`, `0x805dbef0` | Cap62 / `0x588&0x10`; the last two also need container 4. |
| `/dev/dmem` resize segment `0xc010801a` | `0x805d06b0` | Needs `proc+0x5d0 ≤ 1` (WebKit ptype = 2) and container 1..3. |
| `/dev/dmem_cnt` | open `0x805d9eb0` | Open returns 1 (EPERM) unconditionally. |
| `dmem_set_pid_and_prot` `0xc018800f` | `0x805ce7e0` | Ungated, but only on caller-owned entries (`entry+0x20 == caller record`, else EPERM). ACL elements are unlinked from the grantee's record at its exit (`0x805da5b0` walks `rec+0x18`). |
| DMEM release lifetime | `0x805cdd10`, `0x805d86f0`, `0x805d8a60`, `0x805d90b0` | Frees only caller-owned entries. Pre-pass `0x805d8a60` walks every vm_map of the container's DMEM object (`desc+0x40`, list `+0xf0`) and sleeps (`vmmaps`) while any CPU mapping of the range exists, then retries. No stale-PTE path found. |
| DMEM allocate arithmetic | `0x805cc730` | Sign/alignment/power-of-2/overflow checks (`v18 >= v16`, window `≥ len`). |
| per-proc pool handles `0x80048022`, `0xc0108026` | `0x805d3250`, `0x805dc550` | Index bounded by the signed count. |
| `0xc018801d` table index | `0x805db52d` | `[1,48]` bound. |
| `dmem_container` (586), `set_vm_container` (559) | `0x805d6ef0`, `0x80ce3ff0` | Changing the container needs `priv_check(0x2ad)`; the query path is bounded (`≤4` / `∈{-1,0,1}`). |
| `reserve_2mb_page` (675) | `0x804db8f0` | Ungated, but sets globals to their only/disabled values (`0x81cd67a0=1` is the .data default; limit `0x82fa16f8=-1` behaves as disabled, like 0, under the signed `>0` gates; the counter reset is unused when disabled). Effectively a no-op on retail. |
| `get_phys_page_size` (705) | `0x804db930` | Gated by `0x80812030`; own pmap only. |
| `mincore` | `0x80ce09f0` | FreeBSD 11 `kern_mincore`: all writes via `subyte` to user `vec`, map timestamp revalidated. |
| `madvise` / `minherit` | `0x80ce0930`, `0x80ce08d0`, `0x804d6590`, `0x804d69f0` | Upstream logic. `vm_object_madvise` (`madvpo 0x8066c450`) uses `vm_page_alloc(…, 0x600 = IFCACHED|NOBUSY)`, which is upstream (it reactivates cached pages only). Clip-without-blockpool-check = F1 (known). |
| `mname` | `0x80ce40d0` → `0x804d2640` | Skips clips on blockpool entries and on submaps; name `strlcpy` 32. |
| `mmap` / `mmap2` Sony flags | `0x80cdff60`, `0x80ce1a40` | Length/offset rounding overflow-checked (`(off&0x3fff)^~0x4000 < len`); MAP_FIXED range/overflow checks; alignment byte `∈[14,63]`; `mmap2` extra arg must be 0 for files and `<3` for anon; prot ⊄ maxprot is downgraded, never raised. |
| physhm open/unlink/mmap/close/stat | `0x80b2be60`, `0x80b2c900`, `0x80b2d6d0`, `0x80b2d650`, `0x80b2d5c0` | Named opens are restricted to `/SceWebCore/` for WebCore (anon is allowed). Refs are taken under the dict mutex; unlink removes the node before dropping its ref; mmap holds its own object ref, refuses MAP_PRIVATE, and maxprot never includes EXEC. Out-of-size faults are SIGBUS (pages are allocated eagerly, shrink returns EOPNOTSUPP, and the getpages-panic pager is unreachable). |
| `mtypeprotect` | `0x80ce3860` → `0x804d56c0` | memtype `<0x15`; DMEM-object-only, ownership callback `0x804754b0`; blockpool offset handled correctly (F1 note). |
| jitshm × mprotect/mlock | `0x80912710`, `0x804d4170` | jitshm = swap object, maxprot from the handle; vm_map_protect enforces max_protection (prior audit). |
| budget syscalls, `set_phys_fmem_limit` | `0x807afd20`… `0x80ce5410` | cap62-gated (except self `budget_get_ptype`). |

## Checks to run (on-console, owner's discretion)

- V1 can only be confirmed destructively (it panics). Benign pre-check: use `0x80108015` (flags 0,
  owner-checked) with `addr = 0x2500000000` (k=0) on `/dev/dmem0`. Expect 0 or an errno (ENOENT
  when no owned entry covers it) and no crash, which shows the band parse is reached. Avoid k=4
  through dmem0: it runs container 4 without that container's pre/post hooks (`desc4+0x58/+0x60`).
  A single k=5 run (`addr = 0x2528000000`) then confirms the panic.
- L1: read `*(u64*)0x83dea670` (14.00 RVA needed) through the existing arbitrary-read chain to see whether the gbase VM is ever in state 1 while WebKit runs.
