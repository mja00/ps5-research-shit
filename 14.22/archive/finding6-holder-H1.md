# Finding 6 — holder mechanics pinned exactly (report H1)

2026-12-02 · Static RE only, read-only, authorized Sony HackerOne audit. Addresses are **unslid link
addresses**, base `0xffffffff80210000`; short `0x80a…` = `0xffffffff80a…`. Verified with capstone against
`14.22/kernel.elf` and `13.60/kernel.elf` only (Ghidra not opened). No 14.00 image exists. Zone model
(byte-identical `kmemzones[]`, per C1/E1): `kz_size = …,1022, 2046, 4094, 8190,…`; `malloc(N)` lands in
the smallest `kz_size ≥ N`, so **N = 2047…4094 → "4096" zone** (same zone as the `malloc(0x840)=2112` EOP).
To also span the forged `+0x830` sub-pointer the buffer must be ≥ `0x838`.

This report confirms, corrects, and tightens E1/E2. **Net result: the holder mechanism is real and the
4096-zone premise holds — but the block is NOT a user-driven software latch. It is a race window whose
length equals an in-flight hardware (de)compression job. The task's "wake command sets softc+0xa8=1 to
release" is inverted; see §4.**

---

## 1. cdevsw / handler — CONFIRMED (0x80a9a000)

- The real sandbox node is **`/dev/sce_zlib`** (A1 on-console: opened fd 10; `/dev/zlib` does NOT open).
  The cdevsw's internal `d_name` string is **`"zlib"`** (`0xffffffff814d4475`); the `"sce_zlib"` string
  lives separately at `0xffffffff814b0698` (the make_dev node name; no direct `lea`/pointer xref is present
  in `.text`/rodata, consistent with a `make_dev(..., "sce_zlib")` format-arg). **E1/E2's "zlib" handler
  references are correct for the handler; only the devfs node name should read `sce_zlib`.**
- cdevsw **`0x82786c70`**, `d_version == 0x17122009` (Sony magic) confirmed at struct+0x00.
  - `d_open` +0x10 = `0x80472570` → thunk → **`0x80a99bd0`**
  - `d_close` +0x20 = `0x80472578`
  - `d_ioctl` +0x38 = **`0x80473d18`** → `jmp 0x80a9a000` → **handler `0x80a9a000`** ✓ (confirms E1)
- Method cross-checked against dce (cdevsw `0x82434d90` → dce path), same thunk scheme.
- **13.60:** cdevsw `0x82756500`, `d_ioctl` thunk `0x8047d4e8` → `jmp 0x80a9a180` → handler **`0x80a9a180`**.
  Confirmed by disassembly (thunk resolved + head shape identical). ✓

## 2. Command inventory (complete)

The handler recognises exactly **three** full 32-bit command values; everything else returns `EINVAL`
(`0x16`) via the default at `0x80a9a5df`. `IOCPARM_LEN=(cmd>>16)&0x1fff`.

| cmd (hex) | IOCPARM_LEN | dir bits | grp/num | body | what it does |
|---|---|---|---|---|---|
| `0xc0185a03` | `0x18` = 24 B (32 zone) | `0xc0000000` INOUT | 'Z'/0x03 | `0x80a9a24b` | Register/validate a user memory region: reads `arg+0x00`=uaddr, `arg+0x08`=len, page-aligns (`&~0x3fff`, `+0x3fff`), checks against the proc vm map (`gs:[0]→td→proc→+0x200`). "pin/map src buffer." |
| `0xc0305a01` | `0x30` = 48 B (64 zone) | `0xc0000000` INOUT | 'Z'/0x01 | `0x80a9a180` | **SUBMIT a (de)compression job.** Requires `arg+0x08 == 1` (else EINVAL). Allocs a job (`0x80a9a9d0`), zeroes/fills `job+0x38` (0x138 B), tags `job+0x38=0x87030800`, takes `arg+0x10`→`job+0x1a0` (src) and `arg+0x20`→`job+0x1a8` (len), maps the pages (`0x80a9ab10`) and dispatches to the engine (`0x80a9a3ec`→`0x804612c0`). |
| `0xc0305a02` | `0x30` = 48 B (64 zone) | `0xc0000000` INOUT | 'Z'/0x02 | `0x80a9a12a` | Cancel/unlink a job: walks the per-context job list (`softc-ctx+0x80`, link `job+0x1c8`), matches `job+0x20 == arg[0]`, unlinks it. |
| (any other) | — | — | — | `0x80a9a5df` | default → `EINVAL` (0x16). **This is the holder path.** |

The submit/cancel arg structs are **48 bytes → "64" zone** natively — they can never be the 4096-zone
holder by themselves. The holder uses the *default* path with a **caller-chosen** `IOCPARM_LEN` (§3).

## 3. The blocking path — command-INDEPENDENT head wait loop (holds the buffer)

The block is at the **head of the handler, before any command comparison** (14.22):

```
80a9a01f mov rbx,[rdi+0xa8]          ; rbx = softc  (softc = *(dev+0xa8))
80a9a029 je  0x80a9a0d4              ; softc==NULL -> ENXIO (no block)
80a9a02f lea rdi,[rbx+0x20]          ; lock object = softc+0x20
80a9a033 mov r12,rsi                 ; r12 = cmd (saved, NOT yet examined)
80a9a036 mov [rbp-0x48],rdx          ; rdx = data = the M_IOCTLOPS copyin buffer
80a9a03e lea r13,[rbx+8]             ; r13 = softc+8  (sleep interlock)
80a9a04c call 0x806cf8d0             ; acquire softc lock
80a9a055 lea r15,[rbx+0xa8]          ; r15 = &softc->busy
80a9a070 cmp dword[r15],1            ; *** WHILE busy==1 ***        <loop top>
80a9a074 jne 0x80a9a0de              ; busy!=1 -> proceed to dispatch (NO block)
80a9a076 mov rdi,r15; rsi,r13; edx,0x1000; rcx,wmesg
80a9a084 mov dword[rsp],0x100        ; timo = 0x100 ticks
80a9a091 call 0x80e322f0             ; _sleep(chan=&busy, lk=softc+8, pri=0x1000, wmesg, timo=0x100)
80a9a096 test eax,eax; je 0x80a9a070 ; re-check busy, loop
```

- Sleep site: **`call 0x80e322f0`** at **`0x80a9a091`** = `_sleep`/`msleep`. Wait channel = **`softc+0xa8`**;
  condition spun on = **`*(u32*)(softc+0xa8) == 1`**; priority `0x1000` (**no `PCATCH` 0x100** →
  non-signal-interruptible); `timo=0x100` ticks (periodic re-check, so it will not hang forever even if a
  wakeup is missed). Interlock mutex passed to `_sleep` is `softc+8` (the acquired lock object is
  `softc+0x20`; these are offsets into the same Sony lock region).
- **Ordering vs `sys_ioctl` — buffer is held across the block (confirms E1 §1).** `sys_ioctl`
  (`0x806f5f70`): `malloc(IOCPARM_LEN,M_IOCTLOPS,M_WAITOK)` at `0x806f602a` → `copyin` the whole user arg
  at `0x806f608b` → `fo_ioctl` (→ this handler) at `0x806f60ea` → (`copyout` if ret==0 & IOC_OUT) →
  `free` at `0x806f613d`. The block above happens *inside* `fo_ioctl`, i.e. **after** malloc+copyin and
  **before** the handler returns — so the 4096-zone copyin buffer is live and fully controlled for the
  entire block.
- **Native IOCPARM_LEN reaching the 4096 zone? YES — and caller-chosen.** Because the block is before the
  command check, the holder uses an **unrecognised** command with a **chosen** `IOCPARM_LEN`. Pick
  `IOC_IN` set and `IOCPARM_LEN ∈ [0x838, 0xffe]` (2104–4094): `sys_ioctl` mallocs that many bytes
  (`≥0x81` → heap, not stack) → **4096 zone**, spans `+0x830`, verbatim user content. The holder premise
  is **intact** — unlike the (A2) self-contained-getter search, where no device had a large `IOC_OUT`
  command, the holder only needs `IOC_IN` + a large chosen length, which is unconstrained here.

Example holder cmd: **`0x88405a7e`** → `IOCPARM_LEN=0x840`=2112 (mirrors the EOP, 4096 zone, spans
`+0x830`), dir bits `0x80000000` = **IOC_IN only** (copyin happens; copyout irrelevant since the handler
returns EINVAL≠0), grp 'Z'/num 0x7e, not in {`0xc0185a03`,`0xc0305a01`,`0xc0305a02`}.

## 4. The "wake"/release — CORRECTION: softc+0xa8 is engine-managed, not a user wake command

**None of the three ioctl commands writes `softc+0xa8`.** Exhaustive search of the whole zlib driver text
(`0x80a9a000`..`0x80aab000`) found **no `mov dword[…+0xa8], imm` store and no wakeup keyed on softc+0xa8**
in the handler or its command bodies (the `+0xa8` qword stores that do exist are to unrelated structs).
The only accesses to `softc+0xa8` in the ioctl handler are the **reads** in the wait loop.

Therefore `softc+0xa8` is the device **engine-busy flag**, set/cleared by the **asynchronous compression
engine job lifecycle** (dispatch sets it; the hardware-completion ISR/taskqueue clears it and
`wakeup()`s channel `softc+0xa8`), *not* by any user ioctl directly. Consequences:

- **The block only occurs while a job is actually in flight** (`busy==1`). If the device is idle, a
  holder ioctl falls straight through `jne 0x80a9a0de` to dispatch and returns **without blocking** —
  no hold.
- **To make a thread park:** another thread must have a job in flight — i.e. issue **submit `0xc0305a01`**
  (`arg+0x08=1`, `arg+0x10`=large src, `arg+0x20`=large len) first. Submit is what *creates* the busy
  state (engine start), not what releases it.
- **Release is implicit on job completion:** when the engine finishes, the ISR clears `softc+0xa8` and
  wakes the sleepers; the holder re-checks, sees `!=1`, proceeds to dispatch, returns `EINVAL`, and
  `sys_ioctl` frees the buffer.
- So the task's framing ("a submit command sets `softc+0xa8=1` to *release* the block") is **backwards**:
  setting =1 (a job in flight) is the **prerequisite that causes** the block; clearing =0 (job done)
  **releases** it. There is **no separate user "wake" ioctl**.

**This is the material weakening to flag:** the holder's live window is **bounded by the hardware job's
execution time**, i.e. a race window, not a deterministic software-held latch. To overlap it with the dce
op-2 read you must keep a job (or a sustained stream of jobs) in flight long enough — the single dynamic
dependency E1 already flagged, now confirmed to be *inherent* (there is no software latch to hold open).
`timo=0x100` also means each sleeper re-polls every 256 ticks, so the engine need only keep `busy==1`
continuously across the read.

## 5. Gates — NONE on the reachable paths (confirms E1 §3)

- **Open path** (`d_open 0x80a99bd0`): first 0x80 bytes contain exactly one call, `0x806cf8d0` (the softc
  lock acquire) — **no `priv_check` / `priv_check_cred` / cap-bit / authid call**. Open is ungated at the
  driver; the sandbox devfs ruleset governs node access, and A1 on-console confirms `/dev/sce_zlib` opens
  from the WebKit sandbox (fd 10).
- **Holder path** (head wait loop): softc-load → lock → wait loop. **No gate** before/at the block.
- **Submit `0xc0305a01`:** its only cred reference is `call 0x80475518` (→ authid test `0x80811710`,
  `ucred+0x58 == 0x4800000000010003`) whose result is only `setne bl; add ebx,ebx; mov [job+0x170],ebx`
  — a **job flag, not a gate** (verified: `test eax,eax` at `0x80a9a1b6` feeds only the `setne`, no branch
  to an error). An ordinary WebKit authid can submit. Cap bit 62 (`0x80811680`) is never consulted on
  any of these paths.

Reachable end-to-end from the unprivileged WebKit sandbox.

## 6. Buffer fate

The held chunk is the **generic `sys_ioctl` M_IOCTLOPS copyin buffer** (allocated `0x806f602a`, filled
`0x806f608b`), **not** a softc-retained copy: for the unrecognised holder command the handler reads
nothing from the buffer and just returns `EINVAL`. It is freed at **`0x806f613d`** immediately after the
handler returns (i.e. the instant the engine job completes and the holder wakes). **Reclaim window =
duration the holder is parked = the in-flight job's execution time.** No copyout occurs (handler returns
nonzero, and we use IOC_IN only), so the buffer content is never disturbed while held.

## 7. Concrete two-thread (three-role) byte-level sequence

`fd = open("/dev/sce_zlib", O_RDWR)`. All three roles share the same `fd` (busy flag is per-softc).

**Role A — pump (keep the engine busy / create the block):** repeatedly, or with one large job:
```
submit_arg (48 bytes, _IOWR('Z',1), cmd = 0xc0305a01):
  +0x00: <job id / out>        (8)   ; returned job handle
  +0x08: 0x0000000000000001    (8)   ; REQUIRED == 1, else EINVAL
  +0x10: <uaddr of a large src buffer>   (8)
  +0x18: 0                     (8)
  +0x20: <large length>        (8)   ; bigger = longer busy window
  +0x28: 0                     (8)
ioctl(fd, 0xc0305a01, &submit_arg);   // engine start -> softc+0xa8 = 1
```
Issue these in a tight loop (or size one job large) so `softc+0xa8` stays `1` across the read.

**Role B — holder (parks while A keeps busy, holds the forged EOP):**
```
holder_buf = malloc-equivalent 0x840 user buffer, fully initialised:
  +0x00 .. : filler / recognizable marker (e.g. 0x48314831 "H1H1" repeated)
  +0x10: <forged EOP id>            (the value dce op-2 matches on)
  +0x830: <forged SUB pointer>      (what the op-2 read gadget dereferences)
  (rest: marker bytes so the reclaimed chunk is identifiable in a dump)
cmd = 0x88405a7e   // IOC_IN | (0x840<<16) | ('Z'<<8) | 0x7e ; unrecognised
ioctl(fd, 0x88405a7e, holder_buf);
  // sys_ioctl: malloc(0x840,M_IOCTLOPS) -> 4096 zone ; copyin holder_buf (verbatim)
  // handler head: busy==1 -> _sleep, PARKED holding the 4096-zone chunk
```
Issue B *after* A has the engine busy. While parked, B's buffer is the live 4096-zone chunk that must land
on the double-freed/dup-alloc'd EOP slot.

**Role C — reader (unchanged F6 path):** run the dce `ioctl(op 2)` relative read against the reclaimed
slot while B is parked; then let A drain / stop submitting → engine clears `softc+0xa8` → B wakes, returns
`EINVAL`, buffer freed at `0x806f613d`.

**Choreography note:** because release is engine-completion-driven (not a user command), the window is a
race: C must read *before* the job finishes. Use a long/large A job (or a continuous stream) and start C
as soon as B is confirmed parked.

## 8. Firmware-identical note (13.60 ↔ 14.22)

Structurally identical, not byte-identical (different call targets / rip displacements). 13.60: cdevsw
`0x82756500`, `d_ioctl` thunk `0x8047d4e8` → handler **`0x80a9a180`**; head is the same shape instruction
pattern — `mov rbx,[rdi+0xa8]` (`0x80a9a1a2`), lock `0x806d6a00`, `lea r13,[rbx+0xa8]` (`0x80a9a1d5`),
`cmp dword,1 / jne / _sleep(0x80e16260, pri=0x1000, timo=0x100) / test / je`. The `sys_ioctl`
malloc/copyin/free bracket is the C1-confirmed byte-identical prefix. Same three-command set and the same
non-gating authid test are present in both. High confidence identical on 14.00 (no image to prove), same
basis as every other F6 fact.

## Appendix — addresses used (14.22 / 13.60, unslid)
sce_zlib devfs-name string `0x814b0698` · cdevsw-internal name "zlib" `0x814d4475` / `0x814af4c8` ·
zlib cdevsw `0x82786c70` / `0x82756500` (magic `0x17122009`) · d_open thunk `0x80472570`→`0x80a99bd0` ·
d_ioctl thunk `0x80473d18` / `0x8047d4e8` → **handler `0x80a9a000` / `0x80a9a180`** · wait loop top
`0x80a9a070` · `_sleep`/msleep `0x80e322f0` / `0x80e16260` (sleep call `0x80a9a091`) · softc lock acq
`0x806cf8d0` / `0x806d6a00` · lock rel `0x806cfe70` · submit body `0x80a9a180` · job alloc `0x80a9a9d0` ·
buffer map `0x80a9ab10` · engine dispatch `0x80a9a3ec`→`0x804612c0` · authid test thunk `0x80475518`
(→`0x80811710`, flag-only) · cap bit 62 `0x80811680` · `sys_ioctl 0x806f5f70` (malloc `0x806f602a`,
copyin `0x806f608b`, fo_ioctl `0x806f60ea`, free `0x806f613d`) · commands `0xc0185a03` (24B),
`0xc0305a01` (48B, submit), `0xc0305a02` (48B, cancel); example holder cmd `0x88405a7e`.
