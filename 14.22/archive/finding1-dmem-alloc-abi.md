# Finding 1 — the `/dev/dmem` allocate ioctl ABI (populating the DMEM container)

2026-12-02. Static RE of `14.22/kernel.elf` (unslid link base `0xffffffff80210000`,
no symbols), 13.60 firmware-stable note. All addresses unslid. Read-only disassembly
only. This resolves the **last** F1 blocker left open by `finding1-dmem-path.md` §1/§8:
the exact `/dev/dmem` command that reserves physical Direct Memory into the process
container, so the subsequent blockpool expand (`ioctl(bp_fd,0xc020a801,…)`) + `mmap`
can succeed. It supersedes the "command range only / arg struct unknown" note there.

## Verdict (conclusion first)

- The DMEM allocator is **`ioctl(dmem_fd, 0xc0288001, &args)`** — `_IOWR(0x80, 1, 0x28)`,
  a **0x28-byte** struct. It is the backend of `sceKernelAllocateDirectMemory`. A second
  no-search-range variant **`0xc0288011`** (`sceKernelAllocateMainDirectMemory`) takes the
  same struct. Both dispatch into the DMEM-container core allocator **`0x805cc730`** and,
  on success, **write the allocated physical DMEM offset back into `args[0x00]`** (the
  `searchStart` field, overwritten). Return 0 on success.
- The arg struct is byte-identical to the **public PS4 `sceKernelAllocateDirectMemory`
  signature** `(off_t searchStart, off_t searchEnd, size_t len, size_t alignment, int
  memoryType, off_t *physOut)` packed into one buffer — strong cross-validation (§6).
- **`0xc0288001` and `0xc0288011` are NOT in the extra-privilege set** of the `d_ioctl`
  gate (only `0xc0288010`, `0xc028801b`, `0xc028801c` are). They require only the same top
  `ucred` + container-match gate that `open("/dev/dmem0")` already passed on-console. So if
  the sandbox's `open` succeeded (proven: fds 8/9/10), the allocate ioctl is reachable with
  no further privilege — **the allocation carves from the system-global container pool, not
  a per-process pre-grant.** The only failure is a resource failure (pool exhausted → the
  allocator's internal `0x23`, surfaced as an errno), not EPERM.
- End-to-end F1 bring-up (§7): `open /dev/dmemN` → `ioctl(0xc0288011 or 0xc0288001)` to get
  `physOff` → `blockpool_open(0)` → `ioctl(0xc020a801,{size=0x200000, gpuva_lo=0,
  gpuva_hi=0x5000000000, enc=0})` → `mmap(0,0x200000,0x33,MAP_SHARED,bp_fd,0)`.

---

## 1. `/dev/dmem` `d_ioctl` (`0x805dac60`) — full command switch

`cdevsw name='dmem'`, `d_ioctl = 0x805dac60` (via CFI thunk `0x80473a58`), cdevsw at
`0xffffffff81cf7850`. Every command first passes the gate (§4), then one of three
dispatch tiers: direct `cmp` chain, jump table 1 (`0xc018800c…0xc018801d`, base
`0xffffffff817478d8`), jump table 2 (`0xc0288004…0xc0288024`, base `0xffffffff81747920`).
Decimal→`sceKernel*` names are inferred from arg shape + the PS4 public ABI; HIGH
confidence on the allocate/query/free rows, MEDIUM on the rest (no symbols/strings).

| ioctl cmd | enc (dir/size/grp/num) | handler | purpose (inferred) |
| --- | --- | --- | --- |
| **`0xc0288001`** | `_IOWR 0x28 g0x80 #1` | →`0x805cc730` @`0x805db3dc`/`0x805db49a` | **AllocateDirectMemory** (explicit search range). container 0 → range auto-overridden to system window |
| **`0xc0288011`** | `_IOWR 0x28 g0x80 #0x11` | →`0x805cc730` @`0x805db3b8` | **AllocateMainDirectMemory** (container 1–3: range = `[0, container_max@r10+0xa8]`) |
| `0xc0288010` | `_IOWR 0x28 g0x80 #0x10` | →`0x805cc730` @`0x805db0ae` | allocate, global-flag gated (`[rip+0x3135da4]`); **extra-priv** |
| `0xc0288020` | `_IOWR 0x28 g0x80 #0x20` | →`0x805cc730` @`0x805db43d` | allocate + extra flag byte `[arg+0x2b]&0x30` (larger struct) |
| `0xc0308020` | `_IOWR 0x30 g0x80 #0x20` | →`0x805db042` | allocate, 0x30-byte variant |
| `0xc028801b` / `0xc028801c` | `_IOWR 0x28 g0x80 #0x1b/#0x1c` | →`0x805cc730` @`0x805daed5` | **map/allocate into a fixed GPU-VA window** (`0x2500000000`-based); **extra-priv**. Same core as blockpool expand |
| `0xc030801e` | `_IOWR 0x30 g0x80 #0x1e` | →`0x805dbef0` @`0x805db21b` | requires container==4; map-all variant |
| `0xc0288004` | `_IOWR 0x28 g0x80 #4` | →`0x805db790` @`0x805daf6e` | **AvailableDirectMemorySize** query (out: `arg[0x08]`=start, `arg[0x10]`=size, `arg[0x18]`=align of largest free region, keyed by `arg[0]`=memoryType) |
| `0xc0288016` | `_IOWR 0x28 g0x80 #0x16` | →`0x805d0130` @`0x805db303` | query/map (out `arg[0x18]`) |
| `0xc0288021` | `_IOWR 0x28 g0x80 #0x21` | →`0x805d2e50` @`0x805db326` | requires `arg[0x10]==0x10000`; typed map |
| `0xc0288024` | `_IOWR 0x28 g0x80 #0x24` | →`0x805d39a0` @`0x805db361` | map-to-address (priv `0x808119c0`) |
| `0x4008800a` | `_IOR 0x08 g0x80 #0xa` | →`0x805ce170` @`0x805db241` | **GetDirectMemorySize / total** (out `arg[0]`=rax) |
| `0x40048023` | `_IOR 0x04 g0x80 #0x23` | →`0x805dc2f0` @`0x805db29e` | get id/count (out u32, zeroed first) |
| `0x80048022` | `_IOW 0x04 g0x80 #0x22` | →`0x805d3250` @`0x805dae1d` | set u32 (`edx=arg[0]`) |
| `0x80188025` | `_IOW 0x18 g0x80 #0x25` | →`0x80cdfe50`+`0x805dc4a0` @`0x805daf1e` | **ReleaseDirectMemory / free** (`arg[0]`=phys, `arg[8]`=len, `arg[0x10]`=type) |
| `0x80188008` | `_IOW 0x18 g0x80 #8` | →`0x805dba30` @`0x805db2be` | typed op (`arg[0],arg[8],arg[0x10]`) |
| `0x8018801f` | `_IOW 0x18 g0x80 #0x1f` | →`0x805dc180` @`0x805db25a` | requires container==4 |
| `0x80108001` / `0x80108015` | `_IOW 0x10 g0x80 #1/#0x15` | →`0x805cdd10` @`0x805db0c3` | type map (`arg[0]`,`arg[8]`) |
| `0x80108002` | `_IOW 0x10 g0x80 #2` | →`0x805cdd10` @`0x805db0c3` | type map (r8d=2 flavour) |
| `0x80108017` | `_IOW 0x10 g0x80 #0x17` | →`0x805fdc20` @`0x805dafbd` | set (`arg[0]`,`arg[8]`,`arg[0xc]`) |
| `0xc010801a` | `_IOWR 0x10 g0x80 #0x1a` | →`0x805d06b0` @`0x805db280` | inout query |
| `0xc0108026` | `_IOWR 0x10 g0x80 #0x26` | →`0x805dc550` @`0x805db002` | inout (`arg[0]`,`arg[4]`) |
| `0x80288012` | `_IOW 0x28 g0x80 #0x12` | sub-switch →`0x805cf9c0`/`0x80465040` @`0x805db2d9` | set pool config (`arg[0]`∈{0,1,2}) |
| `0xc018800c` | `_IOWR 0x18 g0x80 #0xc` | →`0x805dbae0` @`0x805dadbe` | query (`rsi=arg[8]`,`edx=arg[0x10]`) |
| `0xc018800d` | `_IOWR 0x18 g0x80 #0xd` | →`0x805dbb50` @`0x805db1a0` | priv op |
| `0xc018800e` | `_IOWR 0x18 g0x80 #0xe` | →`0x805cf4b0` @`0x805db14f` | priv op |
| `0xc018800f` | `_IOWR 0x18 g0x80 #0xf` | →`0x805ce7e0` @`0x805db120` | 4-arg op |
| `0xc018801d` | `_IOWR 0x18 g0x80 #0x1d` | →`0x805cc270` @`0x805db1f1` | set container affinity (`softc+0x50 = curproc`) |

All other numbers in the swept ranges fall through to EINVAL (`r12d=0x16` @`0x805db4e5`).

---

## 2. The ALLOCATE command — exact number + byte-exact arg struct

**Command: `0xc0288001`** (`_IOWR`, type/group `0x80`, number `0x01`, payload size `0x28`).
The no-range main variant is **`0xc0288011`** (number `0x11`), same struct.

Copied in/out: **0x28 (40) bytes**. Field layout (confirmed from the call frame built at
`0x805db49a`–`0x805db4d6` and consumed in `0x805cc730`):

```c
struct dmem_alloc {              // 0x28 bytes; _IOWR(0x80, 1, 0x28)
    uint64_t searchStart;        // +0x00  r8  : low bound of phys search; OUT: receives physOffset
    uint64_t searchEnd;          // +0x08  r9  : high bound (clamped to 0x5000000000 ceiling)
    uint64_t len;                // +0x10  : bytes to reserve; must be > 0, 64 KiB-multiple
    uint64_t alignment;          // +0x18  : 0 or a single power-of-two; forced up to >= 0x10000 (64 KiB)
    uint32_t memoryType;         // +0x20  : 0..0x14 (PS4: 0=WB_ONION, 3=WC_GARLIC, 6=WB_GARLIC, 0xa special)
    uint32_t align_hi_or_rsvd;   // +0x24  : used only when container==4 (passed as esi); else 0
};
```

Register/stack mapping into the core allocator `0x805cc730`
`f(edi=container, esi, edx=appId, rcx=proc, r8=searchStart, r9=searchEnd, [rbp+0x10]=len,
[rbp+0x18]=alignment, [rbp+0x20]=memoryType, [rbp+0x28]=flags, [rbp+0x30]=physOut)`:

- `edi` (container) = `proc+0x5c4` for `0xc0288001`; `[rbp+0x30]` physOut = the user arg buffer.
- `flags` (`[rbp+0x28]`) is **0** for `0xc0288001`/`0xc0288011` (register `r15` zeroed at
  `0x805db4ba`); it is not read from the struct for these two commands.
- `edx` = `proc+0x5d0` (application id); `esi` = 0 (non-container-4 path).

### Validation the core allocator enforces (`0x805cc730`, `0x805cc741`–`0x805cc8ac`)

- `len > 0` (`test r12,r12; setle → EINVAL 0x16`).
- `alignment >= 0` and at most one bit set (`blsr`+`sete`); `< 0x10001` is bumped to
  `0x10000` → **minimum granularity 64 KiB**.
- `(alignment | len)` low 14 bits must be 0 (`and …,0x3fff`) → 64 KiB-aligned length.
- `memoryType` in `0..0x14` (`cmp ebx,0x15; setb`); `0xa` is special-cased at `0x805ccaa6`.
- `searchStart >= 0`, `searchEnd` clamped to **`0x5000000000`** (`0x805cc870`); region of
  `len` must fit in `[searchStart, searchEnd)`.
- For container `0` (main) via `0xc0288001`, when `searchStart <= 0xf_ffff_ffff` and a global
  flag is clear, the kernel **rewrites** `searchStart/End` to the system window
  `[0x2000000000, 0x2000000000 + sizeof_main (via 0x80c1b420)]` (`0x805db3dc`–`0x805db439`).

### The output (physical offset)

On success (`0x805ccd3b`):

```
805ccd3b  mov rax, qword [rbp+0x30]     ; physOut = &args
805ccd3f  mov rcx, qword [rbp-0x30]     ; chosen physical DMEM start offset
805ccd43  mov qword [rax], rcx          ; args.searchStart <- physOffset   (read this back)
```

**Success signal = read `args[0x00]` after the ioctl; it now holds the physical DMEM
offset.** Return value is 0 on success, else the allocator's errno: `0x16` EINVAL (bad
field), `0x23` (no free region of requested size/type — pool exhausted), `0x10` (GPU-VM
sub-step failed).

---

## 3. Where the physical pages come from / success vs fail (Q2)

`0x805cc730` indexes the **system-global container descriptor array** at
`0xffffffff83710e60` (stride `0x138`, ids 0..4; same base the dispatcher uses at
`0x805dad2b` and the blockpool expand path walks). `container = containers[edi]`, and for
`edi==-1` it uses `containers[proc+0x5c4]`. It then walks that container's **free-space
red-black tree** (desc fields: `+0x48` tree root, `+0x38/+0x40` children, `+0x50` region
start, `+0x58` region size, `+0x60` key) for a `len`-sized, `alignment`-aligned hole inside
`[searchStart, searchEnd)` of the requested `memoryType` (type pool check
`0x805ccfd0`/`0x805cd020`), reserves it, inserts it, and returns the phys offset.

- **Succeeds** iff the container's free tree has a qualifying hole. The container is a
  **system-global physical pool**, populated by the system allocator — there is **no
  requirement that the calling process pre-own the pages**; the ioctl carves fresh pages
  from the shared pool into the process's reservation. This is why `open` + allocate is
  enough and no graphics init is needed.
- **Fails ENOMEM-style** (`0x23`) only when the pool for that `memoryType` is genuinely
  exhausted, or the `[searchStart,searchEnd)`/type/alignment constraints exclude every free
  region. No credential error at this layer.
- `dmem_container(N)` (syscall 586, `0x805d6ef0`, `priv_check(td,0x2ad)`) only matters if
  you must **switch** which container id `proc+0x5c4` selects; passing `-1` queries it.
  Allocation itself uses whatever container the process already has — you do **not** need
  `dmem_container` first unless the sandbox's current container has no free DMEM and a
  different container does.

---

## 4. The gate (Q3) — allocate is reachable at the open privilege level

`d_ioctl` runs the gate at `0x805dac74`–`0x805dace3` for every command:

1. `0x80811c50(ucred)` — fail (EPERM 1) if `(ucred[0x6f]&0x40) && (ucred[0x82]&0x80)`.
2. `0x80811c90(ucred)` — fail if `(ucred[0x6f]&0x40) && (ucred[0x82]&0x40)`.
3. container-match (`0x805dacae`): this `/dev/dmemN`'s container id (`0x805db6e0`) must be
   `4` ("any"), or equal `proc+0x5c4`, or hold `ucred[0x60]` cap `0x3e`, or `proc+0x588&0x10`.

Then a **second, narrower** priv tier at `0x805dace9` applies **only** to commands in the
set `{0xc0288010, 0xc028801b, 0xc028801c}` (bitmask `0x1801` over `cmd-0xc0288010`): those
additionally need `0x80811680` cap or `proc+0x588&0x10`.

**`0xc0288001` and `0xc0288011` are outside that narrower tier** (verified: `0xc0288011`→
`rax=1`, bit 1 of `0x1801` clear → skips; `0xc0288001`→ out of `0..0xc` range → skips). So
they require **only the same gate `open("/dev/dmemN")` already cleared on-console** (fds
8/9/10). No extra privilege, no `dmem_container` priv. The map/fixed-VA commands
(`0xc028801b/c`) and the flag-gated allocate (`0xc0288010`) are the privileged ones — we do
not need them: plain allocate feeds the blockpool expand just as well.

---

## 5. The map command cross-reference (`0x805daed5`)

`0xc028801b`/`0xc028801c` (`0x805dae6b`–`0x805daed5`) build a **fixed GPU-VA window**
(`r8 = (global<<0x1b)+0x2500000000`, `r9 = that + 0x4400000`), write it into `arg[0]`/`arg[8]`,
and call the **same core `0x805cc730`** with `memoryType = arg[0x20]` (≤0x14), `len =
arg[0x10]`, `alignment = arg[0x18]`, flags 0. This is the `/dev/dmem` equivalent of the
blockpool expand's own `0x805cc730` call (`0x80bbc102`, flags `0x20000000`): both route
physical DMEM from the process container into a GPU-VA window. The blockpool expand path is
just an alternate consumer that supplies its own window (`softc+0x38/0x40`) and needs no
`/dev/dmem` fd — which is exactly why, once the container holds DMEM, F1 needs no map ioctl.

---

## 6. Public PS4/PS5 ABI cross-check

- **Struct matches PS4 libkernel exactly.** Public PS4 `sceKernelAllocateDirectMemory(off_t
  searchStart, off_t searchEnd, size_t len, size_t alignment, int memoryType, off_t
  *physAddrOut)` maps field-for-field onto the 0x28 struct here (`+0,+8,+0x10,+0x18,+0x20`),
  with `physAddrOut` returned in `args[0]`. `sceKernelAllocateMainDirectMemory` drops
  searchStart/End — matching the auto-range `0xc0288011` variant. The 64 KiB granularity and
  `memoryType` enum (WB_ONION/WC_GARLIC/…) are the documented PS4 values; PS5 widened the
  enum to `0..0x14`. This is strong corroboration of the reversed layout.
- **Divergence from PS4 transport.** On PS4 these were **dedicated syscalls** (the
  `sys_*_direct_memory` 473–488 block). On **PS5 they are `/dev/dmem` `d_ioctl` commands**
  (this report); only the container selector survives as a syscall (`dmem_container` 586).
  `mmap_dmem` (628), `set_phys_fmem_limit` (637), `blockpool_open/map/unmap` (653/654/655)
  remain syscalls. This agrees with `finding1-dmem-path.md` §1.
- **Could not pin from this workspace:** the chain's `core.js` has **no** dmem references and
  the `ps5wiki` mirror's `Devices.html`/`Syscalls.html` only list the device node, not the
  ioctl numbers. So the decimal→`sceKernel*` *name* mapping is inferred from arg shape + the
  PS4 ABI, not from a PS5-specific public source here. The **numbers and struct are
  kernel-derived (HIGH confidence); the English names are inference (MEDIUM).** Recommend a
  final confirm against a 14.00 libkernel `sceKernelAllocateDirectMemory` disasm before the
  write ioctl fires (a wrong struct on a write ioctl is the riskiest call — see §8).

---

## 7. Complete end-to-end userland sequence

```c
// 1. open the DMEM device (proven to succeed from the sandbox: fds 8/9/10)
int dm = open("/dev/dmem0", O_RDWR);                 // try dmem0/1/2; pick the one whose
                                                     // container id == dmem_container(-1)
// 2. reserve >= 2 MiB of physical DMEM into proc's container.
//    Prefer the no-range main variant 0xc0288011 (sceKernelAllocateMainDirectMemory):
struct dmem_alloc a = {0};
a.searchStart = 0;                 // +0x00  (ignored for 0xc0288011; OUT physOffset lands here)
a.searchEnd   = 0x5000000000ULL;   // +0x08  (ignored for 0xc0288011)
a.len         = 0x200000;          // +0x10  2 MiB, 64 KiB-multiple
a.alignment   = 0x200000;          // +0x18  2 MiB (power-of-two, >= 64 KiB)
a.memoryType  = 0;                 // +0x20  WB_ONION (main); 3 = WC_GARLIC if GPU-only needed
int r = ioctl(dm, 0xc0288011, &a); // r==0 => success; a.searchStart now = physOffset
uint64_t physOff = a.searchStart;  // read the out-field

//    (explicit-range variant, if 0xc0288011 is unavailable:)
//    a.searchStart=0; a.searchEnd=0x5000000000; ... ; ioctl(dm, 0xc0288001, &a);

// 3. open the blockpool and expand it from the now-populated container
int bp = blockpool_open(0);                          // syscall 653
struct bp_expand { uint64_t size, gpuva_lo, gpuva_hi; uint32_t enc, pad; } xp = {
    .size = 0x200000, .gpuva_lo = 0, .gpuva_hi = 0x5000000000ULL, .enc = 0,
};
ioctl(bp, 0xc020a801, &xp);                          // expand: pulls DMEM from proc container
                                                     // NOTE: expand takes NO physOffset — it
                                                     // sources from the container the alloc filled;
                                                     // physOff is not plumbed into xp (they are
                                                     // coupled only through the shared container).
struct { uint32_t free2, free1, c54, c50; } q;
ioctl(bp, 0x4010a802, &q);                           // verify free1+free2 >= 0x20 (0x20 blocks)

// 4. map into the CPU AS — prot MUST be 0x33, size 2 MiB-aligned, MAP_SHARED, addr 0, off 0
void *base = mmap(0, 0x200000, 0x33, MAP_SHARED, bp, 0);   // per finding1-mmap-abi
```

Key coupling note (Task 4): the expand ioctl's `xp.gpuva_lo/hi` are a **GPU-VA** window
(clamped into the pool's own reservation `softc+0x38/0x40`), **not** the physical offset
from step 2. Physical pages reach the pool because the expand's `0x805cc730` call pulls them
from `containers[proc+0x5c4]` — the same container the allocate just filled. There is no
field to pass `physOff` into `xp`; the two steps are coupled only by sharing the process
container. Keep `gpuva_lo=0, gpuva_hi=0x5000000000` (full window) so the clamp selects the
pool's reservation.

---

## 8. Next non-destructive on-console probe (14.00), byte-exact

The galberik raw syscall wrapper returns −1 and **drops errno**, so read back an out-field
as the success signal. Allocate is a write ioctl (riskiest), so the struct must be exact.

Order: first run the already-specified **expand-first** probe (`finding1-dmem-path.md` §6.1).
Only if it returns ENOMEM, run this allocate probe.

```
// probe DMEM-ALLOC (run after DMEM_OPEN succeeded, with dm = the matching fd)
u8 a[0x28] = {0};                       // zero-init all 40 bytes
*(u64*)(a+0x10) = 0x200000;             // len = 2 MiB
*(u64*)(a+0x18) = 0x200000;             // alignment = 2 MiB
*(u32*)(a+0x20) = 0;                    // memoryType = 0 (WB_ONION / main)
// (searchStart/End left 0 — fine for 0xc0288011; for 0xc0288001 set a+0x08 = 0x5000000000)
r = ioctl(dm, 0xc0288011, a);           // syscall 54
beacon("DMEM_ALLOC", r, *(u64*)(a+0x00));   // success: r==0 AND a[0x00] != 0 == physOffset
```

- `r==0` and `a[0x00]` nonzero ⇒ **container populated; physOffset in hand.** Re-run the
  expand+free-count probe: `free1+free2` should now reach `>= 0x20`, then `mmap(0x33)`
  succeeds ⇒ **F1 is a fully unprivileged, RVA-free primitive.**
- `r==-1` ⇒ either EPERM (gate; but open already passed §4, so unlikely) or ENOMEM/`0x23`
  (pool has no 2 MiB of type 0 — retry with `memoryType=3` WC_GARLIC, or `len=0x10000`).
  To disambiguate without errno, first fire the **available-size query** (read-only, safe):
  ```
  u8 qbuf[0x28] = {0}; *(u32*)(qbuf+0x00) = 0;   // memoryType = 0
  ioctl(dm, 0xc0288004, qbuf);
  beacon("DMEM_AVAIL", *(u64*)(qbuf+0x10) /*largest-free size*/, *(u64*)(qbuf+0x08) /*start*/);
  ```
  A nonzero free size with a failing alloc points at a field/type mismatch, not exhaustion.

All three ioctls are reversible/read-only in effect (allocate is undone by the
`0x80188025` release command and on process exit); none can panic. Do not reuse chain
global names (per on-console pitfalls); beacon raw return + the out-field only.

---

## 9. 13.60 firmware-stable note

ABI is stable; only RVAs move. The allocate dispatch exists identically in 13.60: the
`0xc0288011` command immediate is present in the 13.60 dmem `d_ioctl` at
`0xffffffff805e21e3` (14.22: `0xffffffff805db093`), i.e. the 13.60 handler sits around
`0x805e2xxx` (14.22 `0x805dbxxx`). Command numbers, the `_IOWR 0x28 g0x80` encodings, the
0x28-byte struct, the 64 KiB granularity, the `memoryType 0..0x14` range, the
`0x5000000000` search ceiling, and the `args[0]`←physOffset write-back are all
firmware-stable. The §7/§8 sequence is pure ioctl/syscall numbers and therefore portable to
the 14.00 console with no 14.00 text RVAs.

| element | 14.22 | 13.60 |
| --- | --- | --- |
| dmem `d_ioctl` thunk → handler | `0x80473a58` → `0x805dac60` | `0x8047d228` → (`~0x805e2xxx`) |
| `0xc0288011` allocate dispatch immediate | `0x805db093` | `0x805e21e3` |
| global container descriptor array | `0x83710e60` (stride 0x138) | (analogous; not needed — number-only path) |

---

## 10. What could not be pinned statically (flagged)

- Decimal→`sceKernel*` **names** are inferred from arg shape + PS4 ABI (numbers/struct are
  kernel-derived, HIGH confidence; names MEDIUM). No PS5 public source in this workspace
  confirms them — confirm against a 14.00 libkernel before the write ioctl if possible.
- Whether the sandbox's current container (`proc+0x5c4`) has free DMEM of `memoryType 0`, and
  which `/dev/dmemN` matches it — runtime state; §8 query + probe answer it on-console.
- The exact `memoryType` the blockpool/GPU map needs (0 vs 3 vs 6) is not forced by the alloc
  path; pick per the expand result. The `0xc0288020`/`0xc0308020` larger-struct allocate
  variants read a flag byte at `arg[0x2b]`/beyond — not needed for F1 and not fully decoded.
