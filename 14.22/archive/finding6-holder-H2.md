# Finding 6 — Holder mechanics of /dev/sce_zlib (independent pass H2)

Target: `14.22/kernel.elf` (unslid base `0xffffffff80210000`), cross-checked against
`13.60/kernel.elf`. All addresses unslid. Static only; disassembled directly with
capstone/pyelftools (read-only).

## TL;DR — the holder premise is BROKEN (loudly)

**/dev/sce_zlib canNOT hold a 4096-zone `M_IOCTLOPS` buffer under sandbox control.**
The zlib ioctl handler has **exactly one** sleep, and it is a **pre-dispatch system-suspend
barrier**, not a per-command block. It fires only while `obj->frozen (obj+0xa8) == 1`, and
that flag is set to 1 **only by the device-suspend power-management callback**
(`0x80a99a80`) and cleared + woken **only by the resume callback** (`0x80a99b50`). Neither
is reachable from an ioctl; there is no `open`/ioctl path, privileged or not, that sets
`obj+0xa8 = 1`. In normal (non-suspended) operation `obj+0xa8 == 0`, so a large
`IOC_IN` ioctl does **not** block — it falls straight through to command dispatch, returns
`-3` (`0xfffffffd`) for an unrecognized `cmd`, and `sys_ioctl` frees the copyin buffer
immediately. The three real commands are fully synchronous (no sleep anywhere in their
bodies) and their native arg sizes are `0x18`/`0x30` (the "32"/"64" malloc zones), nowhere
near the 4096 zone.

**Consequence for F6 path (B):** E1/E2's "blocking /dev/zlib ioctl holds the forged-EOP
copyin buffer for the duration of a block" is not realizable as described. The msleep E1
found is real and is pre-dispatch and command-independent — but its gate is a suspend flag,
not anything the WebKit sandbox can raise. H2 corrects E1 on this point. A persistent
4096-zone holder must come from somewhere other than sce_zlib.

---

## 1. cdevsw / handler (CONFIRMED, with a name correction)

14.22 cdevsw for the zlib node, located via the Sony magic `0x17122009`:

```
cdevsw @ 0xffffffff82786c70
  +0x00 d_version  = 0x17122009                     (Sony magic)
  +0x08 d_name     = 0xffffffff814d4475 -> "zlib"    (NOT "sce_zlib")
  +0x10 d_open     = 0xffffffff80472570  -> jmp 0x80a99bd0
  +0x20 d_close    = 0xffffffff80472578  -> jmp 0x80a99d90
  +0x38 d_ioctl    = 0xffffffff80473d18  -> jmp 0xffffffff80a9a000
```

- `d_ioctl` is the 8-byte jmp-thunk in `0x80473xxx` exactly as predicted; it tail-jumps to
  the real handler **`0xffffffff80a9a000`**. **E1's `0x80a9a000` is confirmed.**
- The cdevsw `d_name` is the string **`"zlib"`** (`@0xffffffff814d4475`), not `"sce_zlib"`.
  The `/dev` **node** name is `"sce_zlib"` (string `@0xffffffff814b0698`), supplied to
  `make_dev`; the cdevsw template name differs. This matches the on-console observation that
  `/dev/sce_zlib` opens (fd 10) while `/dev/zlib` does not — the audit's name correction
  stands.

## 2. Command inventory (the full handler)

`d_ioctl(dev, cmd, data, fflag, td)`: `rdi=dev`, `rsi=cmd`, `rdx=data` (= the `sys_ioctl`
copyin buffer), `r8=td`. `obj = *(u64*)(dev+0xa8)` (per-device softc sub-object); if NULL →
return `0x13` (ENXIO). After the pre-dispatch wait (§3) the handler releases its lock and
compares `cmd` against exactly three constants:

| cmd (hex)    | IOCPARM_LEN `(cmd>>16)&0x1fff` | dir bits        | malloc zone | handler branch | one-line |
|--------------|-------------------------------|-----------------|-------------|----------------|----------|
| `0xc0305a01` | `0x30` = 48 B                 | `0xc0000000` INOUT | 64 (0x40)  | `0x80a9a180`   | submit/process a (src,dst) compression job; validates+pins user pages, runs the engine synchronously, writes result sizes back to `arg+0x24`/`arg+0x28` |
| `0xc0305a02` | `0x30` = 48 B                 | `0xc0000000` INOUT | 64 (0x40)  | `0x80a9a12a`   | query/reap a job by id (`arg[0]`): walk the per-fd job list `[obj+0x80]` via `+0x1c8`, match on `job+0x20`, unlink and copy results out |
| `0xc0185a03` | `0x18` = 24 B                 | `0xc0000000` INOUT | 32 (0x20)  | `0x80a9a24b`   | register/validate a user dst buffer region (`arg[0]=base`, `arg+8=len`), page-aligned range + VM-map bounds check |
| anything else | n/a                          | n/a             | n/a         | `0x80a9a117`→`ret` | **unrecognized → `eax = 0xfffffffd` (-3), returns immediately** |

All three real commands live in the **32/64 malloc zones**. None reaches the 4096 zone
(`> 2048 B`, i.e. native `IOCPARM_LEN > 0x800`).

## 3. The "blocking command" — it is a suspend barrier, not a command

The only sleep in the whole handler is at the **top, before any `cmd` comparison**
(command-independent):

```
0x80a9a01f  mov  rbx, [rdi+0xa8]          ; rbx = obj  (NULL -> return 0x13)
0x80a9a02f  lea  rdi, [rbx+0x20]
0x80a9a04c  call 0x806cf8d0               ; lock(obj+0x20)
0x80a9a055  lea  r15, [rbx+0xa8]          ; r15 = &obj->frozen
0x80a9a070  cmp  dword [r15], 1           ; frozen == 1 ?
0x80a9a074  jne  0x80a9a0de               ;   no  -> release lock, go dispatch cmd
0x80a9a076  mov  rdi, r15                 ;   yes -> sleep:
0x80a9a079  mov  rsi, r13                 ;     r13 = obj+8   (interlock lock_object)
0x80a9a07c  mov  edx, 0x1000              ;     priority 0x1000, NO PCATCH
0x80a9a081  mov  rcx, <"zlib_ioctl">      ;     wmesg = "zlib_ioctl" (@0x814cf456)
0x80a9a084  mov  dword [rsp], 0x100       ;     flags=0x100; sbt=0,pr=0 -> INDEFINITE
0x80a9a091  call 0xffffffff80e322f0       ;     _sleep(ident=obj+0xa8, lock=obj+8, ...)
0x80a9a096  test eax, eax
0x80a9a098  je   0x80a9a070               ;     woke with 0 -> re-check frozen (loop)
```

- **Sleep site:** `0xffffffff80a9a091`, `call 0xffffffff80e322f0` (`_sleep`/`msleep`).
- **Wait channel:** `obj+0xa8`. **Condition:** blocks while `*(u32*)(obj+0xa8) == 1`.
- **Interlock:** `obj+0x08`; priority `0x1000` (no `PCATCH`, i.e. not signal-interruptible);
  `sbt = 0` → **no timeout, indefinite**; wmesg `"zlib_ioctl"`.
- **Ordering vs the buffer:** this sleep is inside `fo_ioctl`, i.e. *after* `sys_ioctl`
  malloc'd + copyin'd the arg and *before* it frees it (see §6). So **if** the handler ever
  slept here, it would hold the copyin buffer for the whole sleep — the mechanism E1
  described is genuine.

**But the gate `obj+0xa8` is a suspend/freeze flag, not sandbox-settable.** The only writers
in the entire kernel of an immediate `1` to `+0xa8` of this object, and the only matching
clear+wakeup, are:

```
SUSPEND  0x80a99a80 : lock(g+0x20); mov dword [g+0xa8], 1 ; unlock      (sets frozen)
RESUME   0x80a99b50 : lock(g+0x20); mov dword [g+0xa8], 0 ;
                      lea rdi,[g+0xa8]; call 0xffffffff80e329b0 (wakeup); unlock
```

where `g` is the global zlib softc (`g = *[rip+...]`, one of two globals chosen by a
device-auth branch). Both functions take a **`device_t`** (`rsi`), test `[dev+0x5d0]`, and
call `0x80811f80` (Sony device auth/match) — they are **newbus/power-management device
methods (suspend/resume)**, invoked by the kernel device framework, never from `d_ioctl`.
`wakeup` is `0xffffffff80e329b0`, targeting the exact channel `obj+0xa8` the handler sleeps
on — a clean sleep/wakeup pair, confirming the semantics.

`d_open` (`0x80a99bd0`) does **not** touch `obj+0xa8` (it inits `obj+0x80..0x98` and a
`0x7600`-byte job table, sets `obj+0xa0 |= 1`). So after a normal `open`, `frozen == 0`, and
the handler never sleeps.

**Answer to the task's pointed question:** the only blocking site is this suspend barrier,
and it has **no native `IOCPARM_LEN` at all** (it is pre-`cmd`); the *recognized* commands
that could in principle define an arg size are `0x18`/`0x30` (32/64 zones). **No sce_zlib
command, blocking or otherwise, carries a 4096-zone (>0x800) native arg.** The holder premise
is broken on both counts: (a) the block is not sandbox-armable, and (b) even the pre-dispatch
block, were it armable, would accept any crafted `cmd` size — so the *size* is not the
blocker, the *arm* is.

## 4. The "wake / submit" command

There is **no ioctl submit/wake pair** for this flag. The arm is `SUSPEND (0x80a99a80)` and
the release is `RESUME (0x80a99b50)` → `wakeup(0x80e329b0, obj+0xa8)`, both power-management
callbacks outside the ioctl surface. (The command `0xc0305a01` is a *compression* "submit"
and `0xc0305a02` a *reap*; neither touches `obj+0xa8`, and the job path is synchronous —
submit pins pages, runs the engine, and returns results inline, with no sleep and no
asynchronous completion thread setting the flag.)

## 5. Gates

- **open (`/dev/sce_zlib`, handler `0x80a99bd0`):** no `priv_check`/`priv_check_cred`/authid
  in the open path. It requires `*(dev+0xa8) != 0` and `(u8)[dev+0x58] < 2`, and may call an
  init path `0x8074dbc0`; returns `0x13`/`0x10`/`0xe` on failure. **Effectively ungated** —
  console `devsweep.js` confirmed `open` succeeds (fd 10) from the WebKit sandbox.
- **ioctl commands `0x5a01/0x5a02/0x5a03`:** no `priv_check` in the handler bracket; reached
  from the unprivileged sandbox.
- **suspend/resume (`0x80a99a80`/`0x80a99b50`):** call `0x80811f80` with `[dev+0x40]` — a
  device auth/match check — but these are in the **power path only**, not ioctl-reachable.

## 6. Buffer fate (sys_ioctl)

The chunk a blocking handler would hold is the **generic `M_IOCTLOPS` copyin buffer**, not a
softc-retained copy. `sys_ioctl` (large-arg path):

```
0x806f602a  call 0x80e34bd0   ; malloc(IOCPARM_LEN, M_IOCTLOPS)   [when IOCPARM_LEN > 0x80]
0x806f60d2  call 0x80460eb0   ; copyin(user_arg -> buf)           (verbatim)
0x806f60ea  call ...          ; fo_ioctl -> zlib handler          <-- buffer live here
0x806f60f5  test IOC_OUT; 0x806f6125 call 0x80460e00  ; copyout (only if IOC_OUT & ret==0)
0x806f613f  call 0x80e34e80   ; free(buf)                         (always, on return)
```

So the buffer is held across the handler call and freed **only on handler return**
(`0x806f613f`). This bounds any reclaim window to the handler's execution time. For
sce_zlib that time is sub-microsecond (no sleep in normal operation) — far too short to be a
"persistent holder." The 4096 zone is reached only if we craft `IOCPARM_LEN ∈ [0x801,0x1000]`
with `IOC_IN`; that works for the *allocation*, but the handler won't *hold* it.

## 7. Concrete two-thread sequence — and why it does not work here

What E1's design would have the harness issue (holder thread H + waker thread W):

```
Thread A (arm):    -- NONE AVAILABLE --   ; nothing sets sce_zlib obj+0xa8 = 1 via ioctl
Thread H (holder): fd = open("/dev/sce_zlib", O_RDWR)            // fd 10, ungated
                   cmd = 0x80000000 | (0x840<<16) | ('Z'<<8) | 0x7f   // = 0x88407a7f
                                                                 //   IOC_IN, len 0x840 (4096 zone)
                   buf = 2112 bytes = forged EOP:
                         [+0x10] = id          (0x10..0x3f)
                         [+0x830] = &SUB       (controlled sub-object ptr)
                         marker  = 0x4850324831..  ("HP2H1") somewhere recognizable
                   ioctl(fd, cmd, buf)         // EXPECTED: park in _sleep holding buf
Thread W (wake):   ioctl(fd, <wake cmd>, ...)  // EXPECTED: clear obj+0xa8, wakeup
```

**Static result:** Thread H does **not** park. With `obj+0xa8 == 0` (normal state), the
pre-dispatch loop falls through immediately; the handler compares `cmd=0x88407a7f` against
`0xc0305a01/02`,`0xc0185a03`, matches none, sets `eax=0xfffffffd`, returns; `sys_ioctl`
frees `buf` at `0x806f613f`. Net hold time ≈ one lock/unlock + three compares. There is **no
wake cmd** because there is nothing to wake. The only way to make `obj+0xa8 == 1` is a real
device suspend (and during suspend the attacker is suspended too). So the sequence cannot be
realized from the sandbox.

For completeness, the arg `cmd` encoding that *does* land a 4096-zone `M_IOCTLOPS` chunk
(useful only if a genuine holder is found elsewhere): `cmd = IOC_IN | (len<<16) | (grp<<8) |
num` with `len ∈ [0x801,0x1000]`; `len=0x840` → `cmd = 0x88400000 | (grp<<8) | num`.

## 8. 13.60 parity note

Not byte-identical, but **functionally identical** (helper RVAs and register allocation
differ; no KASLR-independent structural difference):

- cdevsw `@0xffffffff82756500`, `d_name="zlib"`, `d_ioctl` thunk `0xffffffff8047d4e8`.
- Handler **`0xffffffff80a9a180`** (E1's 13.60 address confirmed). Same head: `obj=*(dev+0xa8)`
  → NULL→`0x13`; lock `obj+0x20` (via `0x806d6a00`); `r13 = obj+0xa8`; pre-dispatch
  `cmp dword[obj+0xa8],1` busy-wait with `_sleep` at `0x80a9a212` (`call 0xffffffff80e16260`,
  priority `0x1000`).
- Same three commands present verbatim: `0xc0305a01`, `0xc0305a02`, `0xc0185a03`.

The suspend-barrier design, the command set, and the arg sizes are the same across both
firmwares, so the "no holder" conclusion is firmware-stable and does not need a 14.00 kernel
to trust.

## Addresses (14.22, unslid)

- cdevsw: `0x82786c70`; d_ioctl thunk `0x80473d18` → handler `0x80a9a000`; d_open thunk
  `0x80472570` → `0x80a99bd0`; d_close thunk `0x80472578` → `0x80a99d90`.
- Node string `"sce_zlib"` `0x814b0698`; cdevsw `d_name "zlib"` `0x814d4475`; wmesg
  `"zlib_ioctl"` `0x814cf456`.
- Handler sleep `0x80a9a091` → `_sleep 0x80e322f0`; wakeup `0x80e329b0`.
- Flag writers: suspend `0x80a99a80` (set `+0xa8=1`), resume `0x80a99b50` (clear `+0xa8=0`
  + wakeup); device-auth helper `0x80811f80`.
- Commands: submit `0xc0305a01` @`0x80a9a180`; query `0xc0305a02` @`0x80a9a12a`; dst-register
  `0xc0185a03` @`0x80a9a24b`; unrecognized → `0x80a9a117` (`ret -3`).
- sys_ioctl: malloc `0x806f602a`(`0x80e34bd0`), copyin `0x806f60d2`(`0x80460eb0`), handler
  call `0x806f60ea`, copyout `0x806f6125`(`0x80460e00`), free `0x806f613f`(`0x80e34e80`).
- 13.60: cdevsw `0x82756500`; handler `0x80a9a180`; sleep `0x80a9a212`(`0x80e16260`).
