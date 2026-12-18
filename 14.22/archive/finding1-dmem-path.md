# Finding 1 — the Direct-Memory / GPU-VM path behind the blockpool expand ioctl

2026-12-02. Static RE of `14.22/kernel.elf` (unslid link base `0xffffffff80210000`,
no symbols), with a 13.60 firmware-stable note. All addresses unslid. Read-only
disassembly only. This answers the ONE remaining F1-reachability blocker: can an
unprivileged WebKit sandbox obtain enough Direct Memory (DMEM) + GPU-VM context to
`ioctl(fd,0xc020a801,…)` (expand) and then `mmap` a blockpool? It supersedes the
`xp.addr` description in `finding1-mmap-abi.md` §4c (that field is a **size**, not an
address — see §3 below).

## Verdict (conclusion first)

**Reachable in principle with ZERO privileged calls — IF and only if the browser's
DMEM container already holds ≥2 MiB of free physical DMEM. The expand path itself has
no credential check.** Concretely:

- `blockpool_open(0)` (syscall 653) **by itself** builds the complete per-process
  GPU-VM reservation the expand needs. It copies the caller's DMEM **container id**
  from `proc+0x5c4` into `softc+0x60`, reserves a GPU-VA window into `softc+0x38/0x40`,
  and stores the GPU-VM handle at `softc+0x30` (via `0x805cc420`/`0x805cc490`). **No
  graphics/VM init that a browser never performs is required** for the reservation.
  (`0x80bb7609`–`0x80bb766a`.)
- The expand ioctl handler (blockpool `fo_ioctl` `0x80bbbfb0`) and the shared DMEM→GPU-VM
  mapper it calls (`0x805cc730`) contain **no `priv_check` / `sceSblACMgr*` / capability
  test**. The mapper indexes the global DMEM-container array by `proc+0x5c4` (a plain
  integer field) and maps physical DMEM out of **that container** into the pool's GPU-VA
  window. So if the container is non-empty, the whole `open → expand → mmap` chain is
  unprivileged and RVA-free.
- **The only gate is a resource gate, not a credential gate:** the container
  `containers[proc+0x5c4]` must contain free physical DMEM. Populating a container with
  physical DMEM is normally done by `sceKernelAllocateDirectMemory`, which goes through
  the **`/dev/dmem` device ioctl** (handler `0x805dac60`) — and *that* path **is**
  credential-gated (§4). Whether the browser already has a DMEM grant, or can open
  `/dev/dmem` and allocate, cannot be resolved from the static image (the sandbox's
  `ucred` bits and its boot-time DMEM budget are runtime state). **This is the hinge and
  it is directly console-probeable (§6).**

> **CONSOLE UPDATE 2026-12-02 — the above "Path A" is refuted; see §5a.** On 14.00
> the DMEM *reserve* `ioctl(dmem0,0xc0288011,…)` **succeeded** (physOffset `0x2027a00000`,
> memoryType 0/WB_ONION), `blockpool_open(0)`→fd 8, but the expand then returned **-1 with
> the free-count still 0**. Root cause (traced §5a): a successful **reserve is not a map** —
> it adds physical DMEM to the container budget but creates **no GPU-VA region**, so the
> pool's reserved GPU-VA window `[softc+0x38,softc+0x40]` snapshotted at open is **empty**,
> and `0x805cc730` dies at its window-width check (`0x805cc881`/`0x805cc89b`) returning
> `0x23`, which `fo_ioctl` rewrites to **ENOMEM (12)**. The real precondition is a
> container **GPU-VA aperture spanning the pool base**, established **before** `blockpool_open`.
>
> **CONSOLE-FOLLOWUP VERDICT (2026-12-02, §5b) — LIKELY BLOCKED.** The pool window comes
> from a container **aperture** (`container+0x98[]`, `0x805cc420`), and apertures are
> **not** created by any DMEM *reserve* (`0xc0288011`) or *map* (`0xc028801b`) ioctl —
> `0x805cc730` writes only the mapping red-black tree, never the aperture table. The map
> ioctl additionally **forces** its GPU-VA into the `0x2500000000` band (`0x805dae89`
> overwrites the caller's VA unconditionally — no MAP_FIXED), so a user map can never land
> at the pool base (`0x4000000000` for container 0 / `0` otherwise). Apertures are built
> only by a separate container VA-reservation path (`0x805d0800`-region, keyed on
> `0x4000000000`) that a non-graphics process never drives, and switching to another
> container needs `priv_check(0x2ad)` the sandbox lacks. **So unless the browser's existing
> container was born with a base-covering aperture, no reserve+map sequence from the
> sandbox can populate the pool.** The single fact that flips blocked↔reachable is the
> exact errno of the failed expand: **ENOMEM (12) ⇒ empty window ⇒ blocked** (expected);
> any other errno ⇒ the window existed and the failure is a later, possibly-fixable
> physical/type issue. Capture it first (§6 probe 1).

---

## 1. The DMEM allocation entrypoint (Q1)

There is **no `allocate_direct_memory` syscall**. On PS5, `sceKernelAllocateDirectMemory`
/ `sceKernelAllocateMainDirectMemory` / `sceKernelMapDirectMemory` are **ioctls on the
`/dev/dmem{0,1,2}` character device**, plus one syscall that selects which container the
process uses:

| name | number | handler (unslid) | role |
| --- | --- | --- | --- |
| `dmem_container` | 586 / 0x24a | `0x805d6ef0` | **set/get** the process DMEM container id (`proc+0x5c4`); setting requires `priv_check(td, 0x2ad)` |
| `mmap_dmem` | 628 / 0x274 | `0x80ce5020` | mmap a DMEM range into the CPU AS (separate from blockpool mmap) |
| `set_phys_fmem_limit` | 637 / 0x27d | `0x80ce5410` | flexible-memory limit |
| `blockpool_open` | 653 / 0x28d | `0x80bb7590` | the pool fd (console-proven: returns fd 5) |
| `reserve_2mb_page` | 675 / 0x2a3 | `0x804db8f0` | 2 MiB page reservation |
| `batch_map` | 548 / 0x224 | `0x80ce3940` | batched VA mapping |

**DMEM device.** `cdevsw name='dmem'`, `d_ioctl = 0x805dac60` (via CFI thunk
`0x80473a58`). (`cdevsw` at `0xffffffff81cf7850`; a companion `dmem_cnt` cdev at
`0xffffffff81cf7750`.) The handler `0x805dac60` is one large ioctl dispatcher; the
allocate/map commands are `_IOW/_IOWR` numbers in the `0x80188000…0xc0288011` range, e.g.
`0x80188025`, `0x80288011`, and a `0xc028801x` *map* command that at `0x805dae6b`→
`0x805daed5` **calls the very same mapper `0x805cc730`** used by the blockpool expand. So
`/dev/dmem` map and blockpool expand share one physical-DMEM→GPU-VM mapper; they differ
only in who supplies the container and GPU-VA window.

Userland flow a normal title uses:
`dmem_container(type)` (optional; sets `proc+0x5c4`) → `fd=open("/dev/dmem0")` →
`ioctl(fd, <allocate cmd>, &args)` to reserve physical DMEM into the container →
`ioctl(fd, <map cmd>, &args)` or `mmap_dmem` to map it. The blockpool expand ioctl is an
*alternative consumer* of the same container that skips the `/dev/dmem` map step.

> Not resolved statically: the exact decimal command→`sceKernel*` name mapping (no
> symbols/strings). I identified the command *ranges* and that the map command reuses
> `0x805cc730`; the precise allocate-command arg struct would need a 14.00/known-good
> libkernel cross-check. It is **not needed** for the F1 probe, which never calls
> `/dev/dmem` on the first attempt.

---

## 2. GPU-VM context — established entirely by `blockpool_open` (Q4)

`blockpool_open` (`0x80bb7590`), after `malloc(0x410b0, M_ZERO)` of the softc:

```
80bb7609  mov  rax, [curthread+8]          ; proc
80bb7610  mov  edi, [proc+0x5c4]           ; the process DMEM container id
80bb7616  mov  [softc+0x60], edi           ; pool inherits the process container
80bb761a  mov  [softc+0x64], r13d          ; r13d = [proc+0x5d0]  (app/type id)
80bb761e  call 0x805cc700
80bb7625  cmp  dword [softc+0x60], 0        ; container 0?
80bb763a  shl  rsi, 0x26                     ; base = (container==0) ? 1<<0x26 : 0  = 0x4000000000 or 0
80bb763e  mov  [softc+0x38], rsi            ; GPU-VA reservation base
80bb7642  call 0x805cc420                   ; reserve GPU-VA window  -> [softc+0x40] end
80bb7665  call 0x805cc490                   ; -> GPU-VM handle
80bb7671  mov  [softc+0x30], rax            ; GPU-VM handle (the object 0x805cc730 maps into)
```

So **the open establishes `softc+0x30` (GPU-VM handle), `softc+0x38/0x40` (GPU-VA
window), and `softc+0x60` (container id) with no caller action beyond `blockpool_open(0)`**.
`0x805cc730` does **not** dereference any browser-initialized graphics state; it
dereferences `containers[ softc+0x60 ]` — i.e. the global DMEM-container descriptor array
indexed by the id the open copied from `proc+0x5c4` (see `0x805cc8bd`:
`if (container_arg == -1) container = [proc+0x5c4]; desc = containers_base + container*0x138`).

**Answer Q4:** the open’s reservation is sufficient GPU-VM context; no separate graphics
init is needed. The target `0x805cc730` walks is the container descriptor
`containers[proc+0x5c4]` (0x138 bytes each, ids 0..4) and its GPU-VA red-black tree.

---

## 3. The expand ioctl input (Q2) — CORRECTED `xp` layout

From blockpool `fo_ioctl` `0x80bbbfb0`, the `0xc020a801` branch (`0x80bbbfee`–`0x80bbc102`):

```
80bbbfee  r12 = [rdx+0x00]                 ; xp[0]
80bbbff1  esi = [rdx+0x18]                 ; xp.enc
80bbbff9  test r12w,r12w ; setne           ; xp[0] low 16 bits must be 0 (64 KiB multiple) ...
80bbc000  test esi,0xffffff ; setne        ; ... AND xp.enc low 24 bits must be 0; else EINVAL
80bbc00f  r8 = [rdx+0x08]                  ; xp.gpuva_lo
80bbc013  r9 = [rdx+0x10]                  ; xp.gpuva_hi
80bbc017  if esi==0 -> esi=0x10            ; enc default shift = 0x10 (64 KiB page)
80bbc01b  else esi>>=0x18 ; if esi<0x10 -> EINVAL   ; enc top byte = page shift, must be >= 0x10
80bbc09e  r8 = max(xp.gpuva_lo, [softc+0x38])       ; clamp window start up to reservation base
80bbc0b9  r9 = min(xp.gpuva_hi, [softc+0x40])       ; clamp window end down to reservation end
80bbc0cd  rax = 1<<esi                     ; page size (0x10000 for shift 0x10)
80bbc102  call 0x805cc730                  ; (edi=container=[softc+0x60], flags 0x20000000)
80bbc16a  add dword [softc+0x4c], (xp[0] >> 0x10)   ; free-block count += xp[0]/64KiB  <-- xp[0] IS A SIZE
```

**Therefore `xp[0]` is the number of bytes to add to the pool (a size), not an address.**
The block count added to `softc+0x4c` is `xp[0] >> 16`. `xp.gpuva_lo/hi` are the GPU-VA
sub-window to populate (clamped into the pool's own reservation), and `xp.enc` encodes the
page shift in its top byte. There is **no physical-address input** — the physical pages
come from the process's container (§2).

### Exact bytes for `ioctl(fd, 0xc020a801, &xp)` to add 2 MiB (32 × 64 KiB blocks)

```c
struct bp_expand {           // 0x20 bytes, _IOWR('a',1,0x20)
    uint64_t size;           // +0x00  bytes to add; 64 KiB-aligned, nonzero. blocks = size>>16
    uint64_t gpuva_lo;       // +0x08  GPU-VA window start (clamped UP to softc+0x38)
    uint64_t gpuva_hi;       // +0x10  GPU-VA window end   (clamped DOWN to softc+0x40)
    uint32_t enc;            // +0x18  page-shift in top byte; 0 => default 0x10 (64 KiB)
    uint32_t pad[1];         // +0x1c
} xp = {
    .size     = 0x200000,    // 2 MiB -> 0x20 blocks
    .gpuva_lo = 0,           // -> clamped to the pool's reservation base
    .gpuva_hi = 0x5000000000,// -> clamped to the pool's reservation end (0x5000000000 is the GPU-VA ceiling checked in 0x805cc730)
    .enc      = 0,           // -> 64 KiB pages
    .pad      = {0},
};
```

On success the handler returns 0 and `softc+0x4c` jumps by `0x20`; re-run the query ioctl
`0x4010a802` (§finding1-mmap-abi) and `free1+free2` will be `>= 0x20`. On an empty
container the mapper returns its internal `0x23`, which `fo_ioctl` rewrites to **`0xc`
(ENOMEM)** at `0x80bbc10f`–`0x80bbc119`; any other mapper error propagates verbatim.

---

## 4. The credential / budget gate (Q3)

Two places can gate DMEM. **Only one of them is on the F1 path, and that one has no
credential check:**

### 4a. On the F1 path (blockpool expand) — NO credential check

`fo_ioctl` `0x80bbbfb0` and the mapper `0x805cc730` perform **no `priv_check`, no
`sceSblACMgr*`, no capability-bit test**. `0x805cc730` selects the container purely from
`proc+0x5c4` / `softc+0x60` (an integer), and allocates GPU-VA + binds physical pages from
that container's arena (`0x805cc520`/`0x805cc270`/`0x805ccfd0`/`0x805cd020`). The budget is
implicit: **whatever free physical DMEM the container already holds.** If the container is
empty, the GPU-VA bind fails and you get ENOMEM — a *resource* failure, not EPERM.

### 4b. On the `/dev/dmem` path (needed only to first populate the container) — credential-gated

The `/dev/dmem` ioctl handler `0x805dac60` gates **every** command up front
(`0x805dac74`–`0x805dace3`), using `ucred = [td+0x140]`:

```
80dac84  call 0x80811c50(ucred)   ; returns 1 if (ucred[0x6f]&0x40) && (ucred[0x82]&0x80)
80dac8f  test eax,eax ; jne ret    ; -> if so, return r15d = 1 (EPERM)
80dac9e  call 0x80811c90(ucred)   ; returns 1 if (ucred[0x6f]&0x40) && (ucred[0x82]&0x40)
80daca3  test eax,eax ; jne ret    ; -> EPERM
; then a container-match requirement:
80dacae  call 0x805db6e0(dev)      ; r12d = this /dev/dmemN's container id
80dacb6  cmp r12d,4 ; je ok        ; container 4 ("any") -> allowed
80dacbf  cmp r12d,[proc+0x5c4]; je ok   ; dev container must equal the process container
80daccf  call 0x80811680(ucred)    ; else need ucred[0x60] bit 0x3e (a capability)
80dacdc  test byte [proc+0x588],0x10 ; ... or proc flag 0x588 & 0x10
80dace3  je  ret                    ; else EPERM (1)
```

And the container selector `dmem_container` (syscall 586, `0x805d6ef0`) requires
`priv_check(td, 0x2ad)` (`0x805d6f2a`: `mov esi,0x2ad; call 0x80d079b0`; a nonzero return
is propagated as the errno) to **change** `proc+0x5c4`; passing `-1` only queries.

So to populate an empty container a process must (i) not carry the restrictive `ucred`
bits `[0x6f]&0x40` with `[0x82]&0x80`/`0x40`, and (ii) either already be on the matching
container or hold the `ucred[0x60]` bit `0x3e` / `proc` flag `0x588&0x10`, and (iii) to
switch containers, pass `priv_check(0x2ad)`.

**Whether the WebKit sandbox clears 4b cannot be determined from the static image** — it
depends on the browser process's `ucred` capability bytes and its assigned container,
which are set at process launch from the SELF authinfo and are runtime state. Flag:
unknown statically. (The relevant `ucred` offsets are `+0x60` caps qword, `+0x6f` and
`+0x82` capability bytes.)

---

## 5a. Why the console expand returned -1 (instruction-level) — and the coupling

**The four facts, decoded against the ELF:**

**(Q4) Exact failing branch + errno.** With `xp={size=0x200000, gpuva_lo=0,
gpuva_hi=0x5000000000, enc=0}` the expand passes every early arg check in `0x805cc730`
(container-id, `size>0`, `enc`/align power-of-two, the `0x3fff` mask, the `bextr` flag
test) and reaches the **GPU-VA window-width check**:

```
80cc85d  mov  r15d, 0x23                 ; the error that will be returned
80cc867  andn r14, (r8>>63), r8          ; r14 = r8        (= max(xp.gpuva_lo, softc+0x38))
80cc870  movabs rax, 0x5000000000 ; cmp r9,rax ; cmovl rax,r9   ; rax = min(r9, 0x5000000000)
                                          ; r9 already = min(xp.gpuva_hi, softc+0x40) from fo_ioctl
80cc881  cmp  rax, r14 ; setle r9b        ; FAIL flag if window_hi <= window_lo
80cc887  sub  r11, r12 ; setl r10b        ; r11 = window_hi - size
80cc892  or   r10b, r9b ; jne 0x805ccd5a  ; -> return r15d = 0x23
80cc89b  cmp  r8, r11  ; jg  0x805ccd5a   ; or if window_lo > window_hi - size  -> 0x23
```

i.e. it requires `(window_hi - window_lo) >= size`. `0x805ccd5a` returns `eax=r15d=0x23`;
blockpool `fo_ioctl` then does `cmp eax,0x23 / mov eax,0xc / cmovne` (`0x80bbc10f`) →
**the ioctl returns `0xc` = ENOMEM (errno 12)**, and because it failed it never reaches
`add [softc+0x4c], size>>16`, so the free count stays 0 — exactly the console result.

**The window is empty.** `window_lo = softc+0x38`, `window_hi = softc+0x40`. Both are
fixed at `blockpool_open` (`0x80bb763e`/`0x80bb7651`/`0x80bb7661`):
`softc+0x38 = (container==0) ? 0x4000000000 : 0` (the pool base), and
`softc+0x40 = base + L`, where `L` is the **length of the container GPU-VA region that
contains `base`**, found by `0x805cc420` scanning the container descriptor's region table
(`container+0x98[+k*0x20]` = region start, `+0xa8` = region length, count at
`container+0x8e`). **If no region contains `base`, `0x805cc420` returns nonzero and
`softc+0x40 = base` → zero-width window → the check above fails.**

**(Q3) Reserve is not a map — this is the whole bug.** The successful
`ioctl(dmem0,0xc0288011,…)` runs `0x805db3b8`: it computes a physical offset in the band
selected by `memoryType` and writes it to `arg[0]`, calling the physical reserver
`0x80c1b420`. **It never calls `0x805cc730` and never touches the container's GPU-VA
region table (`container+0x98`).** So after reserve the container has +2 MiB of physical
*budget* but still **zero GPU-VA regions**, so `0x805cc420` finds nothing, the pool window
is empty, and expand ENOMEMs. A GPU-VA region is created only by a **map** —
`sceKernelMapDirectMemory`, the `/dev/dmem` ioctls **`0xc028801b`/`0xc028801c`**, which in
the dispatcher (`0x805dae6b`) call the same mapper `0x805cc730` and whose binding helper
`0x805cd020` walks exactly that `container+0x98` region table. **The map must precede
`blockpool_open`, because open snapshots the window from the regions that already exist.**

**(Q1) memoryType is NOT the cause of this -1 (but is a latent second gate).** memoryType
only selects the physical band (type 0/WB_ONION → the `0x2000000000` band, matching the
returned `0x2027a00000`; `0x805db402` `r15=0x2000000000`). The current failure is upstream
of any physical bind or cache-type check — the window check fires first — so switching to
GARLIC would **not** fix this -1. Whether blockpool additionally requires a GPU
(GARLIC) type is **unverified statically** because execution never reaches the bind
(`0x805cd020`/`0x80ee3840`). Flag.

**(Q2) `gpuva_lo`/`gpuva_hi` semantics.** `gpuva_lo` (xp+0x08) and `gpuva_hi` (xp+0x10)
are a **GPU-VA sub-window request** (hi is an **absolute end address, not a length**),
each clamped into the pool window: `r8 = max(gpuva_lo, softc+0x38)`,
`r9 = min(gpuva_hi, softc+0x40)` (`0x80bbc0b2`/`0x80bbc0b9`). **`gpuva_lo=0` is valid** (it
clamps up to the base); `gpuva_hi=0x5000000000` is valid (clamps down to `softc+0x40`).
Our inputs are therefore *correct in principle* — they fail only because the clamp window
is itself empty. There is no field in `xp` for the physical offset, and none is needed:
`0x805cc730` binds physical from the container's budget keyed by GPU-VA, so the
`physOffset` from reserve does **not** get threaded into the expand `xp`.

## 5b. The map struct, the forced VA band, the aperture source — and the verdict

**(Q1) `0xc028801b` / `0xc028801c` map arg struct — fully recovered.** The ioctl
`_IOC` size is `0x28` (`(0xc028801b>>16)&0x1fff = 0x28`), so copyin is a **40-byte**
buffer. Only these fields are touched (dispatcher `0x805dae6b`→`0x805daed5`, callee
`0x805cc730`):

| off | sz | dir | meaning |
| --- | --- | --- | --- |
| +0x00 | u64 | **OUT** | assigned GPU-VA start (overwritten — see below) |
| +0x08 | u64 | **OUT** | assigned GPU-VA end |
| +0x10 | u64 | IN | **length** (→ `r12`/`size` in `0x805cc730`) |
| +0x18 | u64 | IN | **alignment** (→ `r13`; power-of-two) |
| +0x20 | u32 | IN | **type/attr index**, `0..0x14`, must `!= -1` (`0x805dae6f`; → `ebx`, feeds cache-attr via `0x805ccfd0`) |
| +0x24 | u32 | — | not read (padding) |

**There is NO physOffset field.** The map does **not** take, and does **not** re-reserve,
a physical offset — it binds physical from the container's budget internally, keyed by the
GPU-VA it assigns. So the `physOffset` returned by the prior `0xc0288011` reserve is **not
threaded** into the map at all; the two are linked only through the shared container
budget. (Matches §3: expand likewise has no phys field.)

**(Q2a) The map VA is FORCED — no MAP_FIXED.** Before calling `0x805cc730` the handler
does, *unconditionally* (`0x805dae78`–`0x805dae9f`):
```
rdi = [global vа counter] ; rcx = rdi<<0x1b ; r8 = rcx + 0x2500000000 ; r9 = r8 + 0x4400000
[arg+0x00] = r8 ; [arg+0x08] = r9        ; caller's +0x00/+0x08 are discarded
```
So every `0xc028801b` map lands in the **`0x2500000000` band** and the caller cannot steer
it. `0xc028801c` is the same path (adjacent command bit). **A user map therefore can never
be placed at the pool base `0x4000000000` (container 0) or `0` (other containers).**

**(Q2b/Q2c) The pool window comes from an APERTURE, which no map ioctl creates.** The pool
window `[softc+0x38,softc+0x40]` is sized at open by `0x805cc420`, which scans the
container **aperture table** `container+0x98[k*0x20]` (start `+0x98`, length `+0xa8`,
count `+0x8e`) for the aperture **containing** the base. `0x805cc730`'s success tail
(`0x805ccc2b`–`0x805ccd0f`) inserts only into the container's mapping **red-black tree**
(`0x805cd540`/`0x805cd700`) — it **never writes `container+0x98`/`+0x8e`**. Apertures are
built only by a separate container VA-reservation routine (`0x805d0800`-region, which
operates on `container+0x98` keyed on the immediate `0x4000000000`), reached through a
container-management path a graphics driver drives at init — not by `reserve` and not by
`map`. **Conclusion: the pool window can be non-empty only if the browser's container was
*born* with an aperture that contains the pool base; the sandbox has no ioctl that can add
one.** Because the map band (`0x25…`) never contains the base, even a successful map does
not help the window.

**(Q4 restated) Which errno, and whether open flags matter.** The empty-window case
returns `0x23` at `0x805cc881`/`0x805cc89b` → `fo_ioctl` → **ENOMEM (12)**. `blockpool_open`
flags/arg do not change this — the window is derived purely from the container's
pre-existing apertures, independent of open flags; only the (unprivileged-unchangeable)
container id selects base `0x4000000000` vs `0`.

### Verdict

**LIKELY BLOCKED for the unprivileged WebKit sandbox.** The exact gate: *the pool's GPU-VA
window is an aperture (`container+0x98`) that is not creatable by any DMEM reserve or map
ioctl, and the map command forces its VA into the `0x2500000000` band that never contains
the pool base — so the sandbox cannot manufacture a pool-window-covering aperture, and
cannot switch to a container that might have one (`dmem_container` switch needs
`priv_check(0x2ad)`).* The only way this is NOT blocked is if the browser's current
container already carries a base-covering aperture from process setup — in which case the
console expand would have failed **after** the window check with a non-ENOMEM errno. **The
errno of the already-observed failed expand is therefore the decider**; capture it (§6
probe 1) before spending the risky map call.

> **Flags (explicitly not determined statically):** (1) whether the browser's container
> has any aperture and whether one covers the base — needs the container-init path (a
> `0x805d0800`-region caller) fully traced, or the console errno; (2) the exact meaning of
> the `+0x20` type index `0..0x14` in the map struct (cache/attribute class) and whether
> blockpool requires a GARLIC class — unreached because the window check fires first; (3)
> the `0x805d0800` aperture-reservation routine's reachability (which ioctl/syscall, and
> whether it is sandbox-callable) — not traced to an entrypoint here.

## 5. End-to-end sequence (conditional on the §6 errno)

```c
// --- IF probe-1 errno != 12 (window existed): the map step below MIGHT populate it ---
// 1. reserve >= 2 MiB physical DMEM (console-proven to work from the sandbox)
int dm = open("/dev/dmem0", O_RDWR);
struct { uint64_t searchStart, searchEnd, len, align; uint32_t memType; } al =
    { 0, 0x5000000000, 0x200000, 0x200000, /*memType*/0 };     // memType 0 = WB_ONION
ioctl(dm, 0xc0288011, &al);                        // -> al.searchStart = physOffset

// 2. map (40-byte arg; +0x00/+0x08 are OUT, VA forced to 0x25.. band; NO phys field)
struct { uint64_t vaOut, vaEndOut, len, align; uint32_t type; uint32_t _pad; } mp =
    { 0, 0, 0x200000, 0x200000, /*type*/0, 0 };    // type in 0..0x14, != -1
ioctl(dm, 0xc028801b, &mp);                        // -> mp.vaOut in 0x2500000000 band

// 3. open AFTER any aperture exists, then expand (xp exactly as §3), then mmap prot 0x33
int fd = blockpool_open(0);
struct bp_expand xp = { .size=0x200000, .gpuva_lo=0, .gpuva_hi=0x5000000000, .enc=0 };
if (ioctl(fd, 0xc020a801, &xp) == 0) {
    void *base = mmap(0, 0x200000, 0x33, MAP_SHARED, fd, 0);    // prot MUST be 0x33
}

// --- IF probe-1 errno == 12 (ENOMEM, expected): BLOCKED. The map cannot help, because
//     it lands in the 0x25.. band, never the pool base, and apertures are not userland-
//     creatable. F1-via-blockpool is then unreachable from the sandbox without first
//     obtaining a container aperture over the pool base (graphics/Gnm path, priv'd). ---
```

The map step (2) is included only to test the non-ENOMEM branch; per §5b it is **not
expected to rescue the ENOMEM case**. `prot=0x33`, size 2 MiB-aligned, `MAP_SHARED`,
`addr=0`, `offset=0` for the final `mmap` are unchanged from `finding1-mmap-abi.md`.

---

## 5c. Return-path analysis — the console `ret=-1, errno=0` is a measurement artifact

Console (14.00): the expand returns **-1 with errno 0** and free stays 0, consistently.
I traced **every** userland-visible return path for cmd `0xc020a801` instruction-level
through blockpool `fo_ioctl` (`0x80bbbfb0`), `kern_ioctl` (`0x806f6170`), and `sys_ioctl`
(`0x806f5f70`). The complete set of outcomes is:

| outcome | kernel return | td_retval / xp / free | userland (via cerror stub) |
| --- | --- | --- | --- |
| **success** (mapper `0x805cc730`→0) | `kern_ioctl` returns **0** | `softc+0x4c += size>>16` (=0x20); `fo_ioctl` writes **xp+0x08 = new extent** (`0x80bbc277`); `_IOWR` copyout returns it | **ret 0**, errno untouched |
| mapper window/aperture fail (`0x805cc881`/`0x89b`, r15d=0x23) | `fo_ioctl` remaps 0x23→**0xc** (`0x80bbc10f`) | no xp write, free unchanged | **ret -1, errno 12** |
| mapper pmap/insert fail (r15d=0x10) | **0x10** | no xp write | **ret -1, errno 16** |
| early arg reject (size low16≠0, or enc low24≠0, or enc top-byte<0x10) | **0x16** | no xp write | **ret -1, errno 22** |
| wrong cmd (neither query nor expand) | **0x19** | — | **ret -1, errno 25** |

Key facts established by the trace:
- **`td_retval[0]` is never written** by `fo_ioctl`, the mapper, or `kern_ioctl` (grep for
  `+0x408` / gs-retval stores = none). So a *successful* ioctl returns `td_retval[0]=0` ⇒
  userland ret **0**, not -1.
- **On every FAILURE path the kernel returns a nonzero errno** (12/16/22/25); `kern_ioctl`
  (`0x806f621b`→`0x806f6279`) passes `fo_ioctl`'s value straight through, and on failure it
  **skips the copyout** (`0x806f628b` block runs only when `eax==0`), so **the xp buffer is
  NOT modified on failure — there is no status field written back into xp.**
- The only xp write-back is on **success** (`xp+0x08`), returned via `_IOWR` copyout.

Therefore **`ret=-1 AND errno=0` corresponds to NO kernel return path.** A cerror stub only
runs on carry (error≠0) and then sets errno to that nonzero value; a no-carry (success)
return yields `ret = td_retval[0] = 0`. The observed pair is impossible from the expand
logic itself. Conclusion: **the `-1/errno=0` is produced at the harness/libc layer, and the
real kernel errno is being masked** — most likely the harness reads `errno` from a
different/stale TLS location than the one libkernel's `cerror` writes, so the true code
(which *will* discriminate blocked-vs-fixable) is lost. (This matches the on-console
pitfall notes about custom-probe fragility.)

**What this means for the verdict.** The xp layout is confirmed correct and is *not*
rejected before the mapper (§5a/§3), so the call does reach `0x805cc730`. The genuine
kernel result is therefore one of: **12** (empty window/aperture ⇒ F1 blocked, expected),
**16** (got *past* the window to a pmap bind ⇒ the aperture EXISTS ⇒ potentially fixable
via memType), or **22** (xp still malformed — unlikely given §3). **We cannot tell which
while errno reads 0.** The next probe must recover the raw kernel return, not `errno`.

---

## 6. Non-destructive on-console probes (14.00), with concrete args

All return an fd/errno/values; none can panic. Wire into the working Finding-12 payload.
Beacon the raw return + errno; do not reuse chain global names (per on-console pitfalls).

**Order: safest-first. Probe 1 decides the verdict; only run probe 3 if probe 1 is
non-ENOMEM.**

1. **Recover the RAW kernel return (the decisive probe — errno is unreliable, §5c).** The
   harness `errno` read is masking the true code; capture the kernel's rax directly. Invoke
   the expand through the **raw syscall path** and beacon the value *before* any cerror
   translation:
   ```
   // call sys_ioctl (54) directly via native_syscall, NOT a libc ioctl wrapper:
   let r = native_syscall(54, bp_fd, 0xc020a801n, xp_ptr);   // xp exactly as §3
   beacon("EXPAND_RAW", r);          // r is asIntN(64) of rax
   ```
   If the chain's `syscall_wrapper` itself runs cerror (so `r` comes back as -1), instead
   read the errno from the SAME pointer cerror writes: `let e = read32(call(__error_ptr))`
   and beacon `e`; or use a raw-`syscall`-instruction gadget with no cerror so `r` is the
   kernel errno directly. The goal is a value in `{0,12,16,22}`:
   - **0** ⇒ expand SUCCEEDED; re-query `0x4010a802` — `free` must now be `>=0x20` and
     `xp+0x08` holds the new extent. (If so, the earlier "-1" was purely the errno-read
     artifact and F1 is reachable.)
   - **12** (ENOMEM) ⇒ empty window/aperture ⇒ **VERDICT BLOCKED** (§5b): the map step
     cannot help (its VA never covers the pool base; apertures aren't userland-creatable).
   - **16** ⇒ the window EXISTED and we reached the pmap bind, which failed ⇒ the aperture
     is present; retry with a GARLIC `memType` in the reserve (probe 3) — potentially
     fixable, NOT the aperture block.
   - **22** ⇒ xp still malformed (unlikely per §3) — re-verify offsets size@0 / lo@8 /
     hi@0x10 / enc@0x18.
   This single value settles blocked-vs-fixable; do it before the risky map call.

2. **Read the container id — SAFE ABI (`dmem_container`, syscall 586).** Decoded ABI
   (`0x805d6ef0`): **arg0 is the container id BY VALUE** (handler reads it as the first
   syscall-arg slot, `[uap+0]`; it is **not** a user pointer, so no bad-pointer fault).
   Passing **`0xffffffff` (-1) queries without switching** — it skips `priv_check(0x2ad)`
   and the write entirely and returns 0. **Switching to any `0..4` needs `priv_check(0x2ad)`**
   (the sandbox will fail it) **and** the target container must be initialized
   (`desc+0x38!=0`). Caveat: the query path does **not** return the exact id — it sets the
   2nd retval to a boolean `(current ∈ {1,2,3})` and returns 0, so it is safe but only
   tells you "is the current container one of 1/2/3".
   ```
   long rb = syscall(586, (long)0xffffffffffffffff);   // query-only; safe, no deref
   beacon("DMEM_CONT_Q", rb, errno);                   // rb(2nd retval)=1 => container in {1,2,3}
   ```
   Use this to learn whether base is `0x4000000000` (container 0/4) or `0` (1/2/3) when
   interpreting a non-ENOMEM probe-1 result.

3. **(ONLY if probe 1 was non-ENOMEM) map, then re-open+expand.** The window existed, so a
   map may bind physical into it. With `dmem0_fd` open and the reserve done:
   ```
   mp = {len:0x200000, align:0x200000, type:0};  // 40-byte arg: +0x10,+0x18,+0x20 (§5b)
   rm = ioctl(dmem0_fd, 0xc028801b, &mp);  beacon("MAP", rm, errno, mp.vaOut);  // vaOut in 0x25.. band
   bp = blockpool_open(0);
   re = ioctl(bp, 0xc020a801, &xp);  beacon("EXPAND2", re, errno);
   ioctl(bp, 0x4010a802, &q);        beacon("FREE", q.free1, q.free2);
   ```
   - `re==0`, `free1+free2>=0x20` ⇒ proceed to `mmap(0,0x200000,0x33,MAP_SHARED,bp,0)`.
   - `rm!=0` ⇒ try `type=3` (GARLIC) then `0xc028801c`; the `+0x20` type index (0..0x14)
     is only partially understood (§5b flag).
   NOTE: `0xc028801b` is the one write ioctl here; its 40-byte struct is recovered (§5b)
   but the `+0x20` type semantics are not fully resolved — beacon tightly around it.

---

## 7. 13.60 firmware-stable note

ABI is stable; only RVAs move. Confirmed cross-matches:

| element | 14.22 | 13.60 |
| --- | --- | --- |
| blockpool `fo_ioctl` expand imm `0xc020a801` | `0x80bbbfe0`-region | `0x80bbc6b6` |
| `/dev/dmem` cdevsw `d_ioctl` thunk | `0x80473a58` → `0x805dac60` | `0x8047d228` → (13.60 handler) |
| `dmem_cnt` cdevsw | `0xffffffff81cf7750` | `0xffffffff81cc7260` |

The syscall ABI is identical across both (`dmem_container` 586, `mmap_dmem` 628,
`blockpool_open` 653, expand/query ioctls `0xc020a801`/`0x4010a802`). The structural
facts this report relies on — open inherits `proc+0x5c4` into `softc+0x60` and builds the
GPU-VA reservation itself; expand has no priv_check and pulls physical DMEM from the
process container; the `/dev/dmem` path carries the only credential gate — are expected to
hold on 14.00 as well, so the §5/§6 sequence is portable to the 14.00 console without
14.00 text RVAs (every step is syscall/ioctl-number only).

---

## 8. What could not be determined statically (flagged)

- The WebKit sandbox's `ucred` capability bytes (`+0x60` bit 0x3e, `+0x6f`&0x40,
  `+0x82`&0x80/0x40) and `proc+0x588` flags — so whether §4b passes is **unknown
  statically**; probe 2 answers it.
- **(updated by console result)** Physical reserve is confirmed reachable from the
  sandbox (`0xc0288011` returned 0). The open question is now narrower: whether the sandbox
  can create a **container GPU-VA region that spans the pool base** (`0x4000000000` for
  container 0, else `0`). The map ioctl `0xc028801b` assigns VA in the `0x2500000000` band
  (`0x805dae89`), which does **not** cover the container-0 base — so it is **not clear
  statically** that a browser can place a region at the required VA. Probe 2+3 settle it.
- The exact arg struct of the `/dev/dmem` **map** command `0xc028801b`/`0xc028801c`
  (offsets `+0x10` len, `+0x18` align, `+0x20` prot/flags, VA written back to `+0x00/+0x08`
  are recovered; the **physOffset-linkage field is not** — no symbols). This is the one
  write ioctl whose layout should be re-confirmed against 14.00 libkernel before firing.
- Whether blockpool's physical bind (`0x805cd020`/`0x80ee3840`) additionally requires a
  **GARLIC** memory type — unverified, because the window check fails before the bind is
  reached. Re-test with `memType` 3 (WC_GARLIC) if probe 2's map succeeds but a later
  stage rejects WB_ONION.
