# Finding 1 — the exact blockpool mmap ABI, and why `mmap(fd)` alone fails

2026-12-02. Static RE for the PS5 14.22 kernel audit (authorized, Sony HackerOne).
Read-only disassembly of `14.22/kernel.elf` (and `13.60/kernel.elf` for the
logic-identical note), unslid link base `0xffffffff80210000`. All addresses are
unslid. This report answers the four ABI questions for Finding 1 and **corrects
the unvalidated "just mmap the fd" assumption** in `finding1-blockpool-analysis.md`.

## Verdict (conclusion first)

The on-console observation — `mmap(0, 0x200000, prot, MAP_SHARED, blockpool_fd, 0)`
returns `MAP_FAILED` for both `prot=0x03` and `prot=0x33` — is explained by **two
independent gates, in order**:

1. **prot gate (explains the `prot=0x03` failure).** blockpool `fo_mmap`
   (`0x80bbc360`) requires `(prot & maxprot) ⊇ 0x33` (bits `READ|WRITE|GPU_READ|GPU_WRITE`).
   `maxprot` is **hard-wired to `0x3f7`** by the native mmap's `fget_mmap`
   (`0x8093bea0`) — it is *not* derived from the fd — so `maxprot` already contains
   the GPU bits. The caller therefore controls the outcome purely through `prot`:
   **`prot` must be `0x33`**. `prot=0x03` fails the gate (missing `0x30`); `prot=0x33`
   passes it. So `prot=0x03` dying is the prot gate; it is a *caller* error, not a
   blockpool-specific impossibility.

2. **empty-pool gate (explains the `prot=0x33` failure).** With `prot=0x33` the prot
   gate passes and control reaches the blockpool pager allocator, which **reserves
   `size/64KiB` physical DMEM blocks from the pool** (`0x80bbb590`). A pool that was
   just `blockpool_open(0)`ed holds **zero** blocks, so the reserve returns `ENOMEM`
   (`0xc`) and `mmap` returns `MAP_FAILED`. **`mmap` does not create an empty
   reservation; it commits already-owned pool blocks into the CPU address space.**
   The pool must be filled first, via the blockpool **expand ioctl `0xc020a801`**,
   which maps caller-supplied **Direct Memory** into the pool (`0x805cc730`).

So the single correct sequence is `blockpool_open` → **allocate Direct Memory** →
**`ioctl(fd, 0xc020a801, …)` to expand the pool** → `mmap(…, prot=0x33, …)` →
(optional) `blockpool_map`. The hinge for the WebKit sandbox is **not** any prot/flag/
address detail — it is whether the sandbox can obtain a **Direct-Memory budget and a
per-process GPU-VM context**, which blockpool fundamentally needs. `fo_ioctl` itself
has **no `priv_check`**, so the barrier is resource/GPU-VM, not credential. This is
decisively console-testable (see §6).

---

## 1. Call graph (14.22, unslid)

```
sys_mmap            0x80cdfef0  → worker 0x80cdff60
  worker prot/flags transform ....... 0x80ce0135‑0x80ce0255
  fget_mmap ......................... 0x8093bea0   (*maxprot := 0x3f7, unconditional)
  fd path dispatcher ................ 0x80ce6500   (CFI; tail‑jmp fp->f_ops->fo_mmap, slot +0x68)
blockpool fileops ................... 0x827a0638
  fo_ioctl  (+0x18) → thunk 0x80470678 → 0x80bbbfb0   (expand 0xc020a801 / query 0x4010a802)
  fo_mmap   (+0x68) → thunk 0x804770b8 → 0x80bbc360
blockpool fo_mmap ................... 0x80bbc360
  prot/share/size gate .............. 0x80bbc371 (foff==0), 0x80bbc3b7 (MAP_SHARED),
                                       0x80bbc3c6‑d7 (prot&maxprot ⊇ 0x33), 0x80bbc3de (2MiB align)
  pager‑object create ............... call 0x80666870 (edi=OBJT_BLOCKPOOL 0xb, ecx=0x33)
      pagerops[0xb] @0x827a04f0, pgo_alloc +8 → thunk 0x80476fb8 → 0x80bb6e30
      blockpool pager alloc ......... 0x80bb6e30
          pool block reserve ........ 0x80bbb590   (ENOMEM 0xc @0x80bbb5e7 if free < requested)
          deferred‑free drain ....... 0x80bbbd80   (only recycles prior frees; never sources new DMEM)
  vm_map insert ..................... call 0x80ce1a10
blockpool_open syscall 653 .......... 0x80bb7590   (flag mask test 0xffafffff @0x80bb75b7)
pool expand → DMEM map .............. 0x805cc730   (maps Direct Memory into the pool's GPU VA)
```

---

## 2. Q1 — how `prot` and `maxprot` reach blockpool `fo_mmap`

### 2a. `maxprot` is hard-wired to `0x3f7`, independent of the fd

The native mmap worker calls `fget_mmap` at `0x80ce0498`:

```
80ce048a  lea  rcx, [rbp-0x72]          ; &maxprot (out)
80ce0498  call 0x8093bea0               ; fget_mmap(td, fd, &flagstruct, &maxprot, &fpp)
```

`fget_mmap` (`0x8093bea0`) does the real `fget` then writes a constant:

```
8093beae  call 0x8093bd70               ; fget w/ rights
8093beb8  mov  word ptr [rbx], 0x3f7    ; *maxprot = 0x3f7   (rbx = &maxprot) — UNCONDITIONAL
```

Back in the worker the value is masked and passed straight through:

```
80ce04d6  movzx r9d, word ptr [rbp-0x72]   ; 0x3f7
80ce04ea  and   r9d, 0x3f3                   ; maxprot = 0x3f3   (⊇ 0x33)
...
80ce04e6  mov   r8d, [rbp-0x80]              ; prot  (see 2b)
80ce0501  call  0x80ce6500                   ; dispatcher → fp->fo_mmap(..., r8d=prot, r9d=maxprot, ...)
```

`0x80ce6500` is only a CFI trampoline: `r11 = [f_ops+0x68]; movzx r8d,r8w; movzx
r9d,r9w; jmp r11`. It does **not** recompute `maxprot`. So blockpool `fo_mmap`
receives `maxprot = 0x3f3`, which **already contains the GPU bits `0x30`**. The GPU
max-prot does **not** come from the blockpool object, the fileops, or `blockpool_open`
flags — it is the native mmap's blanket default for every fd.

### 2b. `prot` is the transformed user prot; the user must supply `0x33`

Worker prot transform (`0x80ce0135`):

```
r8d = user_prot;  ecx = r8d;  r8d >>= 1
r13d = (r8d) & 0x101 ;  ecx &= 0x3f7 ;  r13d |= ecx     ; r13d = ((prot>>1)&0x101)|(prot&0x3f7)
... on the CPU/fileops path:
80ce0225  and r8d, 0x40 ; or r8d, r13d                   ; prot_eff = ((prot>>1)&0x40) | r13d
80ce0408  mov [rbp-0x80], r8d                            ; prot handed to fo_mmap
```

For `user_prot = 0x33`: `r13d = 0x33`, `prot_eff = 0x33`. For `user_prot = 0x03`:
`prot_eff = 0x03`.

### 2c. The gate (`0x80bbc3c6`)

```
80bbc3c6  and  r9d, r8d        ; prot & maxprot
80bbc3c9  not  r9d
80bbc3cc  test r9b, 0x33        ; (~(prot&maxprot)) & 0x33
80bbc3d0  setne r9b
80bbc3d4  or   r9b, r11b        ; r11b = ((flags & 3) != 1)  i.e. not MAP_SHARED
80bbc3d7  jne  0x80bbc37d        ; -> EINVAL (0x16)
```

- `prot=0x33, maxprot=0x3f3` → `prot&maxprot = 0x33` → `~… & 0x33 = 0` → **pass**.
- `prot=0x03, maxprot=0x3f3` → `prot&maxprot = 0x03` → `~… & 0x33 = 0x30` → **EINVAL**.

**Answer Q1:** maxprot is a fixed `0x3f3` from `fget_mmap` and always carries the GPU
bits, so it is never the blocker; the caller must pass **`prot = 0x33`**. This alone
accounts for the `prot=0x03` failure the console saw.

---

## 3. Q2 — MAP_FIXED, address, and alignment

blockpool `fo_mmap` after the prot/share gate:

```
80bbc3d9  test bl, 0x10          ; flags & MAP_FIXED
80bbc3dc  jne  0x80bbc3e9         ; FIXED path
; non-FIXED:
80bbc3de  mov r9,rcx ; shl r9,0x2b ; jne EINVAL   ; size must be 2^21 (2 MiB)-aligned
80bbc3e7  jmp  0x80bbc429
; FIXED path (0x80bbc3e9): *addr must be 2 MiB-aligned AND [*addr, *addr+size)
;   must sit inside the GPU-VA window ([*addr+size]>>0x1c < 0x7f / addr>>0x1c < 0xff).
```

And in the generic worker the CPU path (GPU-flag bits clear) explicitly allows
`addr == 0`:

```
80ce02b6  mov rcx, [rbp-0x80]     ; addr
80ce02ba  test rcx, rcx
80ce02bd  je 0x80ce0374           ; addr==0 OK -> kernel picks a base
```

(The `addr==0`-rejecting bounds checks at `0x80ce031d`/`0x80ce033d` are on the
**GPU-flag** branches `test r9b,0x10 / 0x20` at `0x80ce02a6/02ac`, where `r9b` are the
mmap-**flags** GPU-direction bits — not reached for a plain `MAP_SHARED` call.)

**Answer Q2:** **MAP_FIXED is not required.** `addr=0` is valid (CPU path); the kernel
picks the base. The only hard requirement is **size 2 MiB-aligned** (matching the
console's "smaller → EINVAL; 0x200000 works"). MAP_FIXED is only needed if you want to
place the mapping at a specific GPU-VA, and then `*addr` must be 2 MiB-aligned and
inside the GPU-VA window. There is no prot value that both takes a GPU branch and
satisfies the `0x33` gate from `addr=0` — but you don't need one: plain `MAP_SHARED`,
`addr=0`, `prot=0x33` is the correct CPU mapping.

---

## 4. Q3 — `blockpool_open` flag bits 20/22, and the real blocker (empty pool)

### 4a. The flag gate and what bits 20/22 are

```
80bb75b4  mov  r15d, [rsi]              ; user flags
80bb75b7  test r15d, 0xffafffff         ; only bits 20 (0x100000) and 22 (0x400000) may be set
80bb75be  jne  0x80bb7789               ; else EINVAL
...
80bb76b8  or   r15d, 2                  ; internal bit
80bb76ec  call 0x8093a500               ; falloc_noinstall, flags = r15d
80bb7751  call 0x8093bd50               ; finit(fp, flag=r15d, type=0x11, data=softc, ops=0x827a0638)
```

Bits 20/22 are merged (with bit 1) into the file's `f_flag` and nowhere else on the
open path. The CPU mmap's `maxprot` is the fixed `0x3f7` (§2a) and the pager allocator
keys off the **process** GPU-VM fields and the **pool** state, **not** `f_flag`. So
**neither bit 20 nor bit 22 is required to make the object CPU-mappable**, and setting
them does not change the prot gate. (They steer GPU-side behaviour/reservation sizing;
immaterial to a CPU read/write of the page.) `blockpool_open(0)` is sufficient for the
fd, exactly as observed on console (returned fd 5/8).

### 4b. Why `prot=0x33` still fails: the pool is empty

`fo_mmap` creates the pager object via `0x80666870` (dispatch on OBJT_BLOCKPOOL `0xb` →
`0x80bb6e30`), which reserves blocks from the pool through `0x80bbb590`:

```
; 0x80bbb590 (rdi = pool softc, esi = requested block count = ~size/64KiB)
80bbb5c4  mov  eax, [r14+0x4c]          ; free count, bitmap #2  (+0x20890)
80bbb5c8  mov  r15d, [r14+0x48]         ; free count, bitmap #1  (+0x70)
80bbb5d0  add  eax, r15d                ; total free blocks
80bbb5d3  cmp  eax, r13d                ; requested
80bbb5d6  jae  0x80bbb5f1               ; enough -> allocate from the bitmaps
80bbb5d8  ... (retry after drain 0x80bbbd80) ...
80bbb5e7  mov  ebx, 0xc                 ; ENOMEM  -> pager alloc returns NULL -> fo_mmap ENOMEM
```

`0x80bbbd80` ("drain") only folds the pool's deferred-free list back into the free
pool; it **never sources new DMEM**. A pool straight out of `blockpool_open(0)` has
`[softc+0x48] = [softc+0x4c] = 0` (the softc is `malloc`'d `M_ZERO`, `0x410b0` bytes,
and open never seeds these). Any `size ≥ 2 MiB` requests `≥ 0x20` blocks → `0 < 0x20`
→ `ENOMEM` → `MAP_FAILED`. **This is the `prot=0x33` failure.**

### 4c. How blocks enter the pool — the expand ioctl `0xc020a801`

blockpool `fo_ioctl` (`0x80bbbfb0`) exposes exactly two commands, **no `priv_check`**:

- **`0x4010a802`** (`_IOR`, 0x10-byte out): **query** — copies `[softc+0x4c], [softc+0x48],
  [softc+0x54], [softc+0x50]` to the user buffer (`0x80bbc03f`–`0x80bbc066`). Read-only.
- **`0xc020a801`** (`_IOWR`, 0x20-byte arg): **expand** — arg `{u64 addr@0, u64 @8,
  u64 @0x10, u32 enc@0x18, …}`; `addr` must be 64 KiB-aligned (`test r12w,r12w`), `enc`'s
  top byte ≥ 0x10 when nonzero. It calls the Direct-Memory mapper and, on success,
  **adds blocks to the pool**:

```
80bbc102  call 0x805cc730               ; map Direct Memory into the pool's GPU VA (flags 0x20000000)
80bbc10b  test eax, eax ; jne -> errno (ENOMEM 0xc or propagated)
80bbc16a  add  dword ptr [r15+0x4c], eax ; free count += (addr>>0x10) = block count
80bbc14e  lea  rdx, [r15+0x20890]         ; set bits in bitmap #2
```

`0x805cc730` is the standard Direct-Memory → GPU-VM map; its `addr` is a DMEM offset the
caller must already own (from `allocate_direct_memory2` / `sceKernelAllocateMainDirectMemory`),
and it maps into the process GPU VM whose reservation base is `[softc+0x30]` (set at
open by `0x805cc420`/`0x805cc490`).

**Answer Q3:** bits 20/22 are **not** required; the real precondition is that the pool
be non-empty, which requires an **expand ioctl `0xc020a801`** feeding it **Direct
Memory** — a resource (DMEM budget + GPU-VM context), not a credential/flag.

---

## 5. Q4 — required order, and the single concrete sequence

Order is forced by §4b: the pool must hold blocks **before** `mmap`. `blockpool_map`
operates on an **already-mmap'd** reservation (it assigns a committed block to a slot by
address), so it comes **after** `mmap`, not before. The exact userland sequence that
yields a CPU-readable/writable blockpool page:

```c
// 1. open the pool (flags 0 is fine; bits 20/22 optional, not required)
int fd = blockpool_open(0);                      // syscall 653

// 2. obtain >= 2 MiB of Direct Memory, 64 KiB-aligned  (DMEM syscall family)
//    off = allocate_direct_memory2(... len = 0x200000, align = 0x10000 ...)

// 3. commit that DMEM into the pool  (NO priv_check; needs DMEM + GPU-VM context)
struct { uint64_t addr; uint64_t a8; uint64_t a10; uint32_t enc; uint32_t pad[3]; } xp;
xp.addr = off;            // 64 KiB-aligned DMEM offset/handle
xp.enc  = 0x200000;       // size encoding (top byte >= 0x10 when nonzero)
ioctl(fd, 0xc020a801, &xp);                      // fo_ioctl expand

//    verify the pool is now non-empty (read-only):
struct { uint32_t free2, free1, c54, c50; } q;
ioctl(fd, 0x4010a802, &q);                       // free1+free2 must now be >= 0x20

// 4. map it into the CPU address space  —  prot MUST be 0x33, size 2 MiB-aligned,
//    MAP_SHARED, addr 0 (no MAP_FIXED needed), file offset 0
void *base = mmap(0, 0x200000, 0x33, MAP_SHARED, fd, 0);   // 0x33 = R|W|GPU_R|GPU_W
//    base is now CPU-readable/writable; *(volatile uint64_t*)base works.

// 5. (optional) pin a specific physical block into a specific 64 KiB slot
blockpool_map((uint64_t)base, 0x10000, 0x33, flags, block_index);  // syscall 654
```

`prot = 0x33` is mandatory (§2); `0x03` fails. `size` 2 MiB-aligned is mandatory (§3).
`MAP_FIXED` / nonzero `addr` are optional and only for GPU-VA placement. File offset
must be `0` (`0x80bbc371`).

This is also precisely what the Finding-1 exploit geometry needs: step 4 gives the
`[S, S+N)` reservation with `offset = 0`, step 5 lands a block at slot 0, and only then
can `minherit`/`madvise` split + `blockpool_unmap` desync the slot index from the PTE.

---

## 6. Is it reachable from the WebKit sandbox? (honest statement + console tests)

- **prot/size/flags/order:** fully determined above and RVA-free (pure syscall/ioctl
  numbers). Not the blocker.
- **The blocker is steps 2–3:** the pool only becomes mappable once it is backed by
  **Direct Memory mapped through the process GPU VM** (`0x805cc730`, and the open-time
  reservation `[softc+0x30]`). A WebKit/browser sandbox process that never initialized
  graphics has no DMEM budget and no GPU-VM context, so the expand ioctl (or the DMEM
  allocation before it) is expected to fail and the pool stays empty — which is exactly
  why `mmap(prot=0x33)` returns `MAP_FAILED` on console. `fo_ioctl` has **no credential
  check** (`0x80bbbfb0`), so if the sandbox *does* carry a DMEM/GPU-VM budget the whole
  chain is unprivileged; the question is purely whether that budget exists.

**FINAL (14.00, 2026-12-02): F1 BLOCKED from the WebKit sandbox.** Full bring-up tested
on-console: /dev/dmem0 open OK, DMEM reserve 0xc0288011 OK for BOTH WB_ONION (memType 0)
and WC_GARLIC (memType 3) (ret 0, phys 0x2027a00000), blockpool_open OK — but the
blockpool expand (0xc020a801) always returns -1 and the pool free count stays 0, for both
memory types. Root cause (`finding1-dmem-path.md` §5a–§5c): the pool GPU-VA window is a
container aperture (container+0x98) that no reserve/map ioctl creates — only graphics/Gnm
VA init builds it; a container switch needs priv_check(0x2ad) the sandbox lacks. So expand
can never populate the pool → mmap can't map a block → the physical-UAF trigger is
unreachable from WebKit without a prior EoP. (The expand error code 12-vs-16 could not be
read directly: the chain's errno read is broken — validated by close(badfd) giving ret -1
but errno 0 — so the GARLIC free-count test was used as the errno-free disambiguator.)

**Probe 1 CONSOLE-CONFIRMED (14.00, 2026-12-02):** `bp_query.js` ran
`blockpool_open(0)` (fd 5) → `ioctl(fd, 0x4010a802, &q)` (ret 0) and read
`free1=0 free2=0 total_free_blocks=0`. The pool is empty on a fresh open and the
query ioctl is reachable unprivileged — the empty-pool half of the diagnosis is
proven on-console. The remaining question is purely steps 2–3 (DMEM budget).

Three non-destructive on-console probes settle it definitively (append to the working
Finding-12 payload; all return errno/values, none can panic):

1. [DONE — see above] `ioctl(fd, 0x4010a802, &q)` right after `blockpool_open(0)` →
   got `free1=free2=0`, proving the empty-pool diagnosis and that mmap cannot work yet.
2. `allocate_direct_memory2(…0x200000…)` errno → whether the sandbox has any DMEM budget.
3. `ioctl(fd, 0xc020a801, &xp)` errno with a real DMEM offset → whether expand succeeds;
   re-run probe (1) to see `free` jump by `0x20`. If both succeed, `mmap(prot=0x33)`
   will then succeed and Finding 1 is a fully unprivileged, RVA-free primitive.

If (2)/(3) fail from the sandbox, Finding 1's trigger still *fires* on any process that
can populate a pool, but it is **not reachable from the WebKit sandbox unprivileged** —
and the earlier `finding1-blockpool-analysis.md` §5 item "can a freed block leave the
pool into kernel memory" remains the separate kernel-read hinge.

---

## 7. 13.60 logic-identical note

Byte/structure-identical. Confirmed cross-matches:

| Element | 14.22 | 13.60 |
| --- | --- | --- |
| blockpool `fo_mmap` `0x33` prot gate (`test r9b,0x33; setne r9b`) | `0x80bbc3cc` | `0x80bbcacc` |
| blockpool `fo_ioctl` query ioctl imm `0x4010a802` | `0x80bbbfd2` | `0x80bbc6a5` |
| blockpool `fo_ioctl` expand ioctl imm `0xc020a801` | `0x80bbbfe0`/`0x80bbc6b6`-region | `0x80bbc6b6` |

Both kernels expose the same two ioctls (query `0x4010a802`, expand `0xc020a801`), the
same `(prot&maxprot) ⊇ 0x33` gate with the same hard-wired `0x3f7`/`0x3f3` maxprot, the
same 2 MiB-align requirement, and the same "pool reserve → ENOMEM when empty" pager
path. Only function RVAs differ; the ABI (`blockpool_open` 653, `blockpool_map` 654,
`blockpool_unmap` 655, ioctls `0xc020a801`/`0x4010a802`, DMEM alloc family, `mmap`) is
firmware-stable, so the sequence in §5 is portable to the 14.00 console without 14.00
text RVAs.

---

## 8. Correction applied to `finding1-blockpool-analysis.md`

That report's §1g step 1 ("`blockpool_open(0)` → reservation object; `mmap` it → one
entry `[S, S+N)`, `offset=0`") and §5 treated `mmap` as a trivial, always-available
operation on a freshly opened fd. That is **wrong**: `mmap` of a blockpool fd (a) requires
`prot=0x33` (GPU bits), not a plain `PROT_READ|PROT_WRITE`, and (b) requires the pool to
be **pre-populated with Direct Memory via `ioctl(fd, 0xc020a801, …)`** — `mmap` commits
existing pool blocks into the CPU map and returns `ENOMEM`/`MAP_FAILED` on an empty pool.
A one-line note has been added there pointing to this report.
