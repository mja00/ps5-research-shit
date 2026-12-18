# Finding 6 — getter (A2): sandbox-device `d_ioctl` sweep for a block-and-return-0 4096-zone command

2026-12-02 · Static RE only, read-only, authorized Sony HackerOne audit. Addresses are **unslid link
addresses**, base `0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. Disassembled with capstone
5.x directly against `14.22/kernel.elf` (primary), cross-checked against `13.60/kernel.elf`. Ghidra not
used; no 14.00 image exists.

This report closes the one open item from G1/G2 / audit line 126 ("getter (A)"): *which, if any, of the 9
sandbox-openable devices (`poc/devsweep.js`, A1) exposes an `IOC_OUT` ioctl command whose **native**
encoded length lands in the **4096 malloc zone**, that **blocks**, **returns 0**, and has **no priv gate**,
so the generic `sys_ioctl` copyout (`0x806f6125`, gated on handler==0 + IOC_OUT) reads the reclaimed EOP's
`+0x20` DMAP pointer straight back.*

---

## VERDICT (first)

**NONE of the 9 devices yields a getter.** This is a firm negative result (valid per the task): fall back
to **G2 / getter (B)** — the dce op-2 relative-read reader fed by a blocking holder + a Finding-12 anchor.

The decisive fact is a **zone gap, not a subtle gating question**. To reclaim the freed ~0x840 (2112-byte)
EOP you must allocate in the **same malloc zone** = the "4096" zone, which per the C2 `kmemzones` model is
allocations of **2047–4094 bytes** (`IOCPARM_LEN ∈ [0x7ff,0xffe]`). The **largest copyout-capable
(`IOC_OUT`) ioctl command across all 9 devices is gc `0xc0848119`, native len `0x84` = 132 bytes** — that
is the **256 zone**, ~16× too small. No command of any device reaches even 1 KiB, let alone 2047 B.
(The audit's shorthand "`IOCPARM_LEN ∈ [0x81,0xffe] → 4096 zone`" at line 126 is loose: `0x81` is only the
`sys_ioctl` malloc-vs-stack threshold `0x806f6012 cmp r12d,0x81`; landing in the *4096* zone needs
`≥ 0x7ff`. Under either reading the result is negative — see §4.)

Independently, every device's command surface is also wrong-direction and/or priv-gated (table below), so
even the loose reading has no survivor.

### Ranking (best-to-worst against the 5 getter requirements)

| rank | device | d_ioctl (14.22) | max `IOC_OUT` native len | 4096-zone cmd? | priv/authid gate | verdict |
|---|---|---|---|---|---|---|
| 1 | **gc** | `0x809300a0`→disp `0x80926970` | **0x84** (`0xc0848119`, 256 zone) | **no** | entry authid `0x80811e10` + per-cmd `bt [softc+0x36c]` + `0xc0848119` cred `0x808116e0`+arg | fail (zone + priv) |
| 2 | **hid** | `0x808a5080` | 0x48 (`0xc0484851`, 128 zone) | no | **dozens** of `capbit62` `0x80811680` | fail (zone + priv) |
| 3 | **camera** | `0x80cd5470` | **none** (all `IOC_IN`, len 0x2e) | no | — | fail (no copyout, zone) |
| 4 | **hmd2_cmd** | `0x808dc430` | **none** (VOID + `IOC_IN` 0x108) | no | many `capbit62` `0x80811680` | fail (no copyout, priv) |
| 5 | **hmd_cmd** | `0x80c18f70` | **none** (`IOC_IN`, len 1–0x18) | no | `capbit62` on some | fail (no copyout) |
| 6 | **hmd_3da** | `0x80c196b0` | **none** (VOID; manual copyin/out via embedded ptrs) | no | `capbit62` | fail (no generic copyout) |
| 7 | **hmd_snsr** | `0x80c19580` | **none** (VOID only) | no | — | fail (no copyout) |
| 8 | **hmd_dist** | **`d_ioctl = 0`** | — | — | — | fail (no ioctl handler) |
| 9 | **notification0** | **`d_ioctl = 0`** | — | — | — | fail (no ioctl handler) |

---

## 1. Method (reproducible)

Sony does **not** use the stock FreeBSD `cdevsw` magic. Its `struct cdevsw` is:

```
+0x00  d_version = 0x17122009   (+0x04 d_flags)
+0x08  d_name  (char*)
+0x10  d_open    +0x18 d_fdopen  +0x20 d_close  +0x28 d_read  +0x30 d_write
+0x38  d_ioctl   +0x40 d_poll    +0x48 d_mmap
```

`d_ioctl` is **not** a direct function pointer: it points into an 8-byte **jmp-thunk table**
(14.22 `0x80473xxx`, 13.60 `0x8047dxxx`), each slot `jmp rel32; int3·3`. Resolving the thunk gives the real
handler. Verified end-to-end against the known dce entry: dce `cdevsw=0x82434d90`, `d_ioctl=0x80473b90`,
thunk `0x80473b90: jmp 0x808a1cf0` = the audit's dce dispatcher (→ handler `0x808a0ee0`). 152 cdevsw found
by scanning all segments for the `0x17122009` magic.

`sys_ioctl` reminder (G1 §1, ELF-confirmed): for `IOCPARM_LEN ≥ 0x81` it `malloc`s `IOCPARM_LEN`
(`M_IOCTLOPS`, `0x806f602a`), `copyin`s verbatim, calls `fo_ioctl` (`0x806f60ea`), and copies the **whole
buffer** back out (`0x806f6125`) **iff** handler returns 0 (`0x806f60ef test eax,eax; jne`) **and** IOC_OUT
set (`0x806f60f5 test r14d,0x40000000; je`). So a getter command must have **IOC_OUT** in its encoding, a
**native IOCPARM_LEN in the 4096 zone**, **block** inside `fo_ioctl`, and **return 0**.

**Constraint confirmed, not circumventable here.** Every one of these handlers dispatches on the **full**
`cmd` word (`cmp r14, <full _IOWR const>` / `mov eax,<const>; cmp`), often via range-checks + a `movsxd
[tbl+idx*4]; jmp` jump table keyed on the low cmd bits. None masks `cmd` down to the number only, so you
**cannot** inflate an existing small command's length to reach the 4096 zone — the handler would not match
it and returns `ENOTTY`/`EINVAL` (nonzero → copyout gated off).

## 2. Target device cdevsw + resolved handlers (14.22)

| device | cdevsw | thunk (d_ioctl+0x38) | real handler |
|---|---|---|---|
| gc | `0x824454b0` | `0x80473c50`→ | `0x809300a0` (acquire ctx, blockable) → dispatch `0x80926970` |
| camera | non-magic struct `0x82ac91e0`\* | (struct+0x20) `0x80479878`→ | `0x80cd5470` (d_ioctl); d_open = `0x80ccea00` |
| hmd_cmd | `0x827a5d48` | `0x80473df0`→ | `0x80c18f70` |
| hmd_snsr | `0x827a5e70` | `0x80473df8`→ | `0x80c19580` |
| hmd_3da | `0x827a5f30` | `0x80473e00`→ | `0x80c196b0` |
| hmd_dist | `0x827a5ff0` | **`d_ioctl = 0`** | none |
| hmd2_cmd | `0x82438168` | `0x80473bc0`→ | `0x808dc430` |
| notification | `0x81d19820` | **`d_ioctl = 0`** | none |
| hid | `0x82435630` | `0x80473ba0`→ | `0x808a5080` |

\* camera is **not** registered as a magic-`0x17122009` cdevsw; it uses a bespoke struct at `0x82ac91e0`
("camera", thunk to d_open `0x80ccea00`, and the ioctl handler `0x80cd5470`). Its ioctl handler switches on
`cmd` exactly like a normal `d_ioctl` (signature `(dev,cmd,data,fflag,td)`), so the analysis is identical.

## 3. Per-device detail

### gc — closest, still disqualified (zone + priv)
- Top handler `0x809300a0` acquires a per-process gc context through a **blockable** `msleep` state
  machine (`0x809301c0`, sleeps at `_sleep 0x80e322f0`, `pri 0x100`), then calls the real dispatcher
  `0x80926970` and returns its result. So gc **can** be made to block (hold a contended context), but that
  is moot given the zone/priv failures below.
- **Entry authid gate** `0x80926970 → 0x809269c8 call 0x80811e10`: returns true only if `ucred+0x58` ∈
  `{0x4800000000000009, 0x480100000000002c}` (Sony system authids). WebKit lacks these; the result is
  carried into the dispatch and used per-command.
- **Command surface** (all group `0x81`, from `0x80926970`): `IOC_OUT`/`_IOWR` commands only up to
  **len 0x84** (`0xc0848119`, num 0x19), then `0x48` (`0xc0488131`), `0x40` (`0xc0408120/21`), `0x30`,
  `0x28`, `0x20`, `0x18`, down. `IOC_IN`-only tops at `0x88` (`0x80888123`). **Max = 0x84 = 132 B → 256
  zone.** None in `[0x7ff,0xffe]`.
- **`0xc0848119` is credential-gated**: its path (`0x80927430`) does `call 0x808116e0` (authid-class check
  on `ucred+0x58`, top-byte mask `0xff0f…`) and requires `arg[0] == 0x18001`; the other site
  (`0x80927089`) gates via `0x8053c030`. Per-command caps elsewhere via `bt mask, [softc+0x36c]`
  (`0x80926a4e`). → not unprivileged.

### hid — wrong zone + heavily priv-gated
- Group `0x48` ('H'). `_IOWR` commands up to **len 0x48** (`0xc0484851`, 128 zone); most are 0x8/0xc/0x18/
  0x20. **Max = 0x48 = 72 B.** Dozens of `capbit62` (`0x80811680`, `ucred+0x60` bit 62) checks gate the
  command paths — WebKit lacks cap-bit-62. (Also lowest-priority: HID I/O is `read(2)`.)

### camera — no copyout path, wrong zone
- Handler `0x80cd5470` recognizes `IOC_IN`-only commands `0x802e0010`, `0x802e00ff` (len 0x2e = 46 B).
  **Zero `IOC_OUT` commands** → the generic copyout never fires regardless of length, and 46 B is the
  "64" zone anyway.

### hmd2_cmd — no copyout path, priv-gated
- Group `0xbc`. Commands are **VOID** (`0x2000bc14/2f/66/67`, len 0) plus one large **`IOC_IN`-only**
  `0x8108bc32` (len 0x108 = 264 B, "512" zone — and IN-only, so no copyout). 11+ `capbit62` gates.

### hmd_cmd — no copyout path
- Range-check + jump-table dispatch over group `0xa0` commands, all **`IOC_IN`** with len ∈ {1,4,8,0x10,
  0x14,0x18} (e.g. `0x8008a00c`, `0x8010a009`, `0x8018a010`). IN-only → no copyout. Small zone.

### hmd_snsr / hmd_3da — VOID only
- Commands are **VOID** `_IO(0xa0,…)` (len 0, group 0xa0): hmd_snsr `0x2000a034/35`, hmd_3da
  `0x2000a03e/3f/46/47`. VOID ⇒ `IOCPARM_LEN=0 < 0x81` ⇒ `sys_ioctl` uses the on-stack path, **no malloc,
  no 4096-zone reclaim, no copyout**. (hmd_3da does some manual `copyin`/`copyout` `0x80c19b95…0x80c19f37`
  via **embedded user pointers**, which copies to/from the caller's own buffers, not the generic
  `M_IOCTLOPS` chunk — so it cannot read back the reclaimed EOP.)

### hmd_dist / notification0 — no ioctl handler
- Both cdevsw have **`d_ioctl = 0`** in 14.22 (in 13.60 they point at a shared slid stub
  `0x…9e65d3e8`, i.e. a dead/ENOTTY handler). No command surface at all.

## 4. Why both length readings give the same answer

- **Strict (correct) zone model** (C2 `kmemzones`, byte-identical both ELFs): 4096 zone = alloc 2047–4094
  B = `IOCPARM_LEN ∈ [0x7ff,0xffe]`. Max OUT command anywhere = 0x84. **No survivor.**
- **Loose reading** ("`≥0x81`"): the only `IOC_OUT` command `≥0x81` on any device is gc `0xc0848119`
  (len 0x84). It is (a) credential-gated and (b) a 132-B alloc → **256 zone**, so it cannot reclaim the
  2112-B EOP even if the priv gate were passed. **No survivor.**

`IOC_IN`-only large commands (gc `0x80888123` 0x88; hmd2 `0x8108bc32` 0x108) are irrelevant: the copyout at
`0x806f6125` fires only with **IOC_OUT** set (`0x806f60f5`). A pure-IN command holds a buffer (a *holder*,
like the sce_zlib E1 one) but never reads it back — exactly the G1 distinction.

## 5. Byte-identical / firmware-stable note (the negative result holds on 14.00)

Cross-checked in `13.60/kernel.elf`:
- Same Sony `cdevsw` magic `0x17122009`; the full target-device set is present with the same names:
  gc `cdevsw=0x82414d50` (thunk `0x8047d420` → d_ioctl top `0x809322c0` → dispatch `0x809291f0`), hid
  `0x82404ed0`, hmd2_cmd `0x82407a08`, hmd_cmd `0x827755d8`, hmd_snsr `0x82775700`, hmd_3da `0x827757c0`,
  hmd_dist `0x82775880` (`d_ioctl` = slid stub `0x…9e65d3e8`), notification `0x81ce91a0` (same slid stub).
- gc's dispatcher `0x809291f0` has the **identical** command inventory: largest `_IOWR` is again
  `0xc0848119` (len 0x84), next `0xc0488131` (0x48), `0xc0408121` (0x40). Same group-`0x81` set.

So "no sandbox device exposes a 4096-zone, IOC_OUT, block-and-return-0, ungated ioctl command" is stable
across 13.60↔14.22 and needs no 14.00 kernel to trust — the device/command topology and the gate macros
(`0x80811680` cap-bit-62, `0x80811e10`/`0x808116e0` authid) are the same shape in both.

## 6. Consequence / recommendation

Getter **(A)** (self-contained blocking IOC_OUT ioctl) is **not realizable** on any of the 9 sandbox-open
devices: the command surfaces top out at a 256-byte (`gc 0x84`) copyout, ~16× below the 2047-byte floor of
the 4096 zone, and the only large `IOC_OUT` command is credential-gated. Proceed with **G2 / getter (B)**:
the dce op-2 relative read (`idx=−1` ⇒ `arg+0x20 ← [EOP+0x20]` DMAP, handler `0x808a10e0`, ring copy
`0x808a12a2`, no cred gate) off a chunk reclaimed by the blocking **`/dev/sce_zlib`** `IOC_IN` holder
(E1), with the forged `+0x830` SUB aimed by a Finding-12 heap/DMAP anchor. The sce_zlib holder remains the
only confirmed way to park a full-content 4096-zone chunk across the dce race; none of these 9 devices
improves on it, and none turns it into a self-contained readback.

### Appendix — addresses (14.22 / 13.60, unslid)
cdevsw magic `0x17122009` (d_name +0x08, d_ioctl +0x38; thunk tables `0x80473xxx` / `0x8047dxxx`). gc:
cdevsw `0x824454b0`/`0x82414d50`, top `0x809300a0`/`0x809322c0`, dispatch `0x80926970`/`0x809291f0`,
ctx-acquire `0x809301c0`, `_sleep 0x80e322f0`. gc gates: authid `0x80811e10` (ucred+0x58 ∈
{0x4800000000000009, 0x480100000000002c}), authid-class `0x808116e0`, cap-bit-62 `0x80811680` (ucred+0x60
bit 62). camera d_ioctl `0x80cd5470`, d_open `0x80ccea00`. hmd_cmd `0x80c18f70`, hmd_snsr `0x80c19580`,
hmd_3da `0x80c196b0`, hmd2_cmd `0x808dc430`, hid `0x808a5080`. gc max OUT cmd `0xc0848119` (len 0x84).
sys_ioctl copyout gate `0x806f60ef`/IOC_OUT `0x806f60f5`/copyout `0x806f6125` (per G1).
