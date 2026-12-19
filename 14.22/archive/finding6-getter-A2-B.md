# Finding 6 — Getter (A) device sweep, independent pass A2-B

2026-12-02 · Static RE only, read-only, authorized Sony HackerOne audit. Addresses are **unslid link
addresses** (base `0xffffffff80210000`); short `0x80…` = `0xffffffff80…`. Disassembled directly against
`14.22/kernel.elf` (primary) with capstone 5.x; cross-checked against `13.60/kernel.elf`. Independent of
the G1/G2 pass — same conclusion reached from the binaries.

## Task

Getter (A) from the Finding-6 analysis is a **self-contained** leak: an `ioctl(2)` on a sandbox-open
device whose command is `_IOWR` (so `sys_ioctl` copies the whole `M_IOCTLOPS` buffer back out at
`0x806f6125`), whose native encoded `IOCPARM_LEN` lands in the **4096 malloc zone** (so the buffer
reclaims the freed `malloc(0x840)=2112`-byte dce EOP), that **blocks** (holds the chunk across the dce
create/destroy race) and **returns 0** (so the gated copyout fires), with **no priv gate**.

The decisive gate is the zone requirement. The EOP is `malloc(0x840)=2112`; per `kmemzones`
(byte-identical both ELFs, `14.22 0x82e3c390`) the 4096 zone is `malloc(2047..4094)`. So the reclaim
ioctl's `IOCPARM_LEN` (bits 16..28 of the command word) must be in **`[0x7ff,0xffe]` (2047..4094)**.
`sys_ioctl` uses the **caller-encoded** length for the malloc/copyout, but a FreeBSD handler switches on
the **full** `cmd` word — an unrecognized command returns `ENOTTY`/`EINVAL` (nonzero → no copyout), so
you cannot inflate a small command's length. The native encoded length of a **recognized** command is
what must be in the 4096 zone.

## VERDICT — NONE of the 9 devices yields a 4096-zone getter

**No command on any of the nine sandbox-openable devices has a native `IOCPARM_LEN` in `[0x7ff,0xffe]`.**
The block / return-0 sub-questions are therefore moot: every recognized command fails the zone
requirement before block/return behaviour matters. Getter (A) is **not realizable** on these devices.
**Fall back to the dce op-2 reader (path B / report G2)** — the immediately buildable getter — paired with
a blocking holder (`sce_zlib` IOC_IN copyin / `readv` `copyinuio`) and a Finding-12 kernel-address anchor.

The largest ioctl argument exposed by **any** of the nine is **273 bytes** (`hmd_cmd` cmd `0x81110103`),
which lands in the **512** zone — a full three buckets below the 4096 zone. The result is firmware-stable:
the same devices in `13.60/kernel.elf` carry the same small command tables (checked, below).

## Method

For each device name: located the backing `struct cdevsw` by scanning the RW segment for the FreeBSD
`D_VERSION_03` marker `0x17122009` (152 instances) and matching `d_name` at `cdevsw+0x08`; read the
`d_ioctl` pointer at `cdevsw+0x38`. Every PS5 `d_ioctl` is an 8-byte `jmp`-thunk in `0x804739xx..0x80473fxx`;
resolved each to its real handler. Disassembled each handler (full function, stop at padding) and collected
every 32-bit immediate compared against the command register (`cmp cmdreg,imm` and `mov r,imm; cmp cmdreg,r`),
decoding `dir = cmd>>29`, `IOCPARM_LEN = (cmd>>16)&0x1fff`, `group = (cmd>>8)&0xff`, `num = cmd&0xff`.
`/dev/camera` has no `cdevsw.d_name=="camera"`; its `/dev` node name is a `make_dev_p` (`0x808eba60`) format
arg — the `devsw` argument (3rd arg, `rdx`) at both call sites (`0x80ccf5be`, `0x80cd537c`) is the cdevsw at
`0x82ac92a0` (d_name `"luke"`).

## Per-device results (14.22)

| device | cdevsw | d_ioctl thunk → handler | cmd group | max arg len | 4096-zone cmd? | reason |
|---|---|---|---|---|---|---|
| **gc** | `0x824454b0` | `0x80473c50` → `0x809300a0`; worker `0x80926970` | `0x81` | `0x88` (136) | **no** | all cmds ≤136 B (256 zone). Largest `0x80888123`. Wrapper also takes a cap check at `0x80811e10`. |
| **camera** (`luke`) | `0x82ac92a0` | `0x80473e38` → `0x80cd6ef0` | `0x8e` | `0x46` (70) | **no** | all cmds ≤70 B (128 zone). Largest `0xc0468e02`. |
| **hmd_cmd** | `0x827a5d48` | `0x80473df0` → `0x80c18f70` | `0xa0`,`0x01` | `0x111` (273) | **no** | largest arg of all nine; `0x81110103` → 512 zone. |
| **hmd_snsr** | `0x827a5e70` | `0x80473df8` → `0x80c19580` | `0xa0` | `0x20` (32) | **no** | 64 zone. |
| **hmd_3da** | `0x827a5f30` | `0x80473e00` → `0x80c196b0` | `0xa0` | `0x10` (16) | **no** | 32 zone. |
| **hmd_dist** | `0x827a5ff0` | **`d_ioctl == NULL`** | — | — | **no** | no ioctl handler at all → `ENOTTY` (nonzero) for every cmd, never copies out. |
| **hmd2_cmd** | `0x82438168` | `0x80473bc0` → `0x808dc430` | `0xbc` | `0x108` (264) | **no** | `0x8108bc32` → 512 zone. (The `0x8a72xxxx` values my first scan flagged are firmware mailbox opcodes `mov rax,0xffffffff8a72…`, not ioctl cmds.) |
| **notification0** | `0x81d19820` | **`d_ioctl == NULL`** | — | — | **no** | no ioctl handler → `ENOTTY`, never copies out. |
| **hid** | `0x82435630` | `0x80473ba0` → `0x808a5080` | `0x48`(`'H'`) | `0x68` (104) | **no** | all cmds ≤104 B (128 zone). Largest `0x80684830`. |

Full-function sweep (window to padding, all nine) for any recognized command with
`IOCPARM_LEN ∈ [0x7ff,0xffe]`: **empty for every device.**

### Why block/return-0 is moot here
Getter (A) needs a *recognized* `_IOWR` command (so the handler returns 0 and `IOC_OUT` fires the
`0x806f6125` copyout). Unrecognized commands hit each dispatcher's default → `ENOTTY`/`EINVAL` (nonzero) →
the copyout at `0x806f6125` is skipped (gate `test eax,eax; jne 0x806f612a` at `0x806f60ef`, verified in
G1/this audit). The set of recognized commands is exactly the dispatcher's `cmp`-table, enumerated above,
and its maximum encoded length is 273 B. So no recognized command can reclaim the 2112-byte (4096-zone)
EOP, regardless of whether its path sleeps or returns 0. Two devices (`hmd_dist`, `notification0`) have no
ioctl handler at all and are doubly disqualified.

## Firmware stability (13.60 cross-check)

Same devices, same negative result in `13.60/kernel.elf` (handler addresses differ; command tables do not):

| device | 13.60 cdevsw | 13.60 handler | 4096-zone cmd? |
|---|---|---|---|
| gc | `0x82414d50` | `0x809322c0` (wrapper) | no |
| hid | `0x82404ed0` | `0x808a8bd0` | no (max `0x68`) |
| hmd_cmd | `0x827755d8` | `0x80c16140` | no |
| hmd_snsr | `0x82775700` | `0x80c16750` | no (max `0x111`) |
| hmd2_cmd | `0x82407a08` | `0x808dff50` | no (max `0x108`) |
| camera (`luke`) | `0x82a98820` | `0x80cbf3a0` | no (max `0x46`) |

The absence of a 4096-zone command on the sandbox-open device set is therefore not a 14.22-vs-14.00 RVA
artefact — it holds in both decrypted kernels, so no 14.00 image is needed to trust it.

## Consequence / recommendation

Getter (A) — the purest self-contained `+0x20` leak — has **no carrier** among the nine sandbox-open
devices. Build **getter (B) / G2**: the dce **op-2 relative read** (`ioctl(dceFd, 0xc0588212, {op=2,…})`,
handler `0x808a10e0`, ring read `0x808a12a2`, byte-identical 13.60 `0x808a4bf0`/`0x808a4db2`, no priv
gate), reading a 4096-zone chunk reclaimed by a **blocking holder** (`sce_zlib` IOC_IN copyin, handler
`0x80a9a000`, blocks on `softc+0xa8==1` at `0x80a9a070`/msleep `0x80a9a091` → `0x80e322f0`; or
`readv(iovcnt≈129)` via `copyinuio` `0x80991a30` for the SUB), bootstrapped by a Finding-12 heap/DMAP/KASLR
anchor to aim the forged `[EOP+0x830]=SUB`. With `idx=−1`, op-2 delivers `arg+0x20 ← [EOP+0x20]` = the
DMAP pointer the race writes — the exact leak (A) would have produced, at the cost of one prior leak.

## Appendix — addresses (14.22, unslid)

cdevsw scan marker `D_VERSION_03 = 0x17122009` · `make_dev_p` `0x808eba60` · ioctl-thunk region
`0x804739xx..0x80473fxx` · `sys_ioctl` `0x806f5f70`, IOCPARM `bextr …,0xd10` `0x806f5fe7`,
`malloc(M_IOCTLOPS)` `0x806f602a`, copyout gate `test eax,eax; jne` `0x806f60ef`, IOC_OUT copyout
`0x806f6125`, free `0x806f613d` · gc `0x809300a0`/worker `0x80926970`, cap check `0x80811e10` ·
camera/luke `0x80cd6ef0` · hmd_cmd `0x80c18f70` · hmd_snsr `0x80c19580` · hmd_3da `0x80c196b0` ·
hmd2_cmd `0x808dc430` · hid `0x808a5080` · sce_zlib handler `0x80a9a000` (busy `0x80a9a070`, msleep
`0x80a9a091` → `0x80e322f0`) · dce op-2 handler `0x808a10e0`, dispatcher `0x808a1cf0` · `kmemzones`
`0x82e3c390`.
