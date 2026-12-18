# F7 reclaim vehicle redesign — generic sys_ioctl M_IOCTLOPS burst (no 0xD0, no device cmd) (2026-12-11)

Goal: a 256-zone reclaim carrier for O (the dce softc, knlist victim — proven dce-only/256-band and
non-relocatable, `kernel-audit-findings.md` Axis 2) that does a **single** 256-zone `malloc` of **fully
user-controlled** content with **no companion alloc**, unlike the RTHDR carrier whose unconditional 0xD0
companion makes it a ~50/50 HIT/panic lottery (`finding-f7-knote-fire-dead.md` ROOT CAUSE).

## The blocking-hold avenue is dead (device RE result, 2026-12-11)
Re-confirmed against `kernel-audit-findings.md` Axis 1 and a fresh scan of the decomp:
- A decomp scan for `IOC_IN` ioctl commands with `IOCPARM_LEN` 129..254 on reachable devices returned **zero
  genuine candidates** (the two raw-constant hits, `0xe0f0ff00`/`0xa0d0c00c`, are not valid ioctl dir-bit
  encodings — top-3 dir bits are VOID|OUT|IN, non-standard — i.e. coincidental constants, not commands).
- The only **holding (blocking) ioctl** that mallocs then sleeps is **gc** (`0x809301c0`), which is
  **authid/cap-gated** and not reachable from WebKit. camera/hid/hmd handlers show **no pre-dispatch
  malloc+sleep**. So there is no reachable device+cmd that both copyins 129..254 bytes and blocks.
=> A *persistent hold* via a device-specific blocking ioctl is unavailable. Do not keep hunting it.

## The viable vehicle — generic transient burst (no device command needed)
`sys_ioctl` (`0x806f5f70`) is **generic** (confirmed, `kernel-audit-findings.md` line 122, ELF-verified):
for any passed cmd it decodes dir/len, and when `IOCPARM_LEN(cmd) >= 0x81` it `malloc(IOCPARM_LEN,
M_IOCTLOPS, M_WAITOK)` and (if `IOC_IN`) `copyin`s the verbatim user arg **before** calling `fo_ioctl`, then
frees **after** the handler returns (free `0x806f613d`). Prior analysis states it is "reached by **any
unrecognized large IOC_IN command**" — so the device does **not** need to recognize the cmd: for an unknown
cmd `fo_ioctl` returns ENOTTY/EINVAL *fast, without touching our buffer*, and the malloc+copyin already
happened. (For the **256**-zone the threshold is the `>=0x81`/129-byte one; the `>0x800` floor in the F6
notes was specific to reclaiming the 4096-zone EOP — not relevant here.)

### Why transient kills F6 but not F7 (the key distinction)
F6 needed the reclaimed content alive for a **separate, later** `ioctl(op-2)` read syscall — by then the
transient buffer was freed, which is why F6 required a *persistent* holder (and why the dead sce_zlib block
mattered there). **F7 is different: the fire (re-EV_ADD) is concurrent with the reclaim**, racing on another
thread in real time, not a later syscall. So F7 only needs the content live *during the burst*, which the
LIFO-pinned burst below guarantees — no persistent holder required.

So on **any open fd**, `ioctl(fd, cmd, buf)` with `cmd = _IOW(0xFF, 0xFF, <129..254 byte struct>)` (group/num
chosen so no device claims it) does a single 256-zone `malloc` + verbatim `copyin` of `buf` (our forged
knlist: `kl_lock`=WRITE_STUB at +0x38, `kl_lockarg`=arm at +0x58, within the first 152 B) and **no companion
alloc**. No ip6 pktopts, no 0xD0.

### Why transient is still clean here — LIFO freelist + per-CPU isolation pin O
The buffer frees after each `fo_ioctl`, returning O to the **head** of the 256 freelist. The *next* ioctl's
`malloc` draws the head = **the same O**, re-copying our content. So an **unrolled burst** of ioctls on R
keeps redrawing and refilling O: O is pinned to our content for essentially the whole burst, with only
sub-microsecond free gaps during which O's content is still ours (free does not clear).
**Per-CPU UMA isolation makes this robust:** O is freed by `close(bt_fd)` **on R (core 9)**, so it lands in
**core 9's per-CPU 256 bucket**; R's burst allocs (also core 9) redraw it LIFO. The main-thread fire runs on
**core 11** — `kqueue_register` (`0x8051ac90`) on the re-EV_ADD modify path has **no alloc site** (verified:
0 malloc/knote_alloc in its 212-line decomp; modify reuses the existing knote), and even if it did a core-11
alloc draws core 11's bucket, **not O**. So the only thing that can draw O is R's own burst (our content).
The fire lands mid-burst → `kl_lock(arm)` = WRITE_STUB → HIT. No 0xD0 → an O-reach is a HIT or benign miss —
**never a panic**.

## Chain integration (replaces the RTHDR socket-pool arm)
Current child R: `close(bt_fd)` (frees O) → socket pool arm (RTHDR setsockopt, the 0xD0 lottery).
New child R: `close(bt_fd)` → **unrolled ioctl burst**: N× `ioctl(fd, CMD, forged_buf)` back-to-back, where
`fd` is any pre-opened fd (reuse an existing one), `CMD` has `IOCPARM_LEN` ~200 + `IOC_IN`, `forged_buf` is
our 152B knlist. Main fires during the burst (same nanosleep alignment as today). No socket pool, no P
thread arm churn, no 0xD0 — far less 256-zone disturbance than the current arm.
- ROP cost: each ioctl = pop rax(SYS_IOCTL=0x36), pop rdi(fd), pop rsi(CMD), pop rdx(buf), syscall ≈ 9 words.
  A 128-deep burst ≈ 1152 words ≈ 0x2400 B — fits child_rop (0x10000). Tune N vs arena.
- `forged_buf` built once in the stage (same bytes as the current RTHDR sbuf +0x30/0x38/0x58/0x60 layout,
  minus the ip6r_len/segleft header constraints — ioctl copyin has **no structural validation**, so ALL 152
  bytes are free, including +0x30 SLIST head and +0x58 arm that RTHDR had to thread around ip6r fields).

## Advantages over RTHDR, and the one open question
- No 0xD0 companion → O-reach is HIT-or-benign-miss, not ~50/50 panic. A single boot can take the whole
  burst (many reclaim draws) without panicking until a HIT — turns the reboot-grind lottery into a
  near-deterministic in-boot reclaim.
- Full 152-byte control (no ip6r header constraints).
- OPEN (needs one console run to measure): does the fire reliably land while O is pinned by the burst, and
  does `kqueue_register`'s own path do any 256-malloc that could draw O mid-fire with non-our content? (knote
  alloc is the knote zone, not 256-malloc, so expected clean — verify on console.) Tune burst depth N and
  the fire nanosleep to overlap the burst.

## CONSOLE VALIDATION 2026-12-11 (3 runs; not yet a HIT — progress + remaining issue)
- Run 1 (tsw=60ms, N_EXTRA=200): first armed groom → NOSIGNAL, **console stayed UP** (WebProcess crash).
- Run 2 (tsw=60ms): first armed groom → **console powered OFF** (kernel panic, Pi lost USB power).
- **Timing bug found + fixed:** tsw was 60ms (a holdover from RTHDR's *sticky* buffer). The ioctl buffer is
  TRANSIENT — O holds our content only while the ~1-3ms burst runs — so the 60ms-late fire always landed
  after the burst freed O (empty/reused) → crash, every armed groom (2/2, exactly consistent). Fixed:
  N_EXTRA 200→600 (~2-3ms burst), tsw 60ms→0.8ms, so the fire lands **mid-burst**.
- Run 3 (tsw=0.8ms, N_EXTRA=600): armed groom → NOSIGNAL, **console stayed UP** (WebProcess crash, not
  kernel panic). The shift kernel-panic→WebProcess-crash is consistent with the fire now landing in the
  burst window: the selftest gadget writes MARKER to the *userland* `*(udst)`, so a fire on an O that has
  WRITE_STUB (+0x38) but a wrong `arm` (+0x58) writes to a garbage **userland** address → WebProcess crash,
  not a kernel fault. i.e. the fire fires but O isn't holding clean/complete content at fire time.
- **Static audit (no bug in the burst ROP):** P's fd patching is in-bounds (armRdi[599]=child_rop+0xD778 <
  0x10000), entry layout 9w=EXTRA_B, one socket + rax preserved across 600 store_rax; the 0xFF/0xFF socket
  ioctl returns EOPNOTSUPP before any buffer-pointer deref.
- **Remaining issue (the real lever): O-draw, not torn writes.** Under LIFO the same O is redrawn and the
  same sbuf bytes rewritten, so a torn copyin self-corrects after the first complete fill — torn writes
  shouldn't explain the crash. The likely cause is the **burst not cleanly drawing the freed O**: the dce
  close/dtor path may itself do a 256-zone alloc that takes O's bucket-head slot before the first ioctl, so
  O never gets our content and the fire derefs the stale dce softc. NEXT: audit the dce close/dtor
  (`0x808a1bfb` region) for post-free 256-zone allocs; if present, add a drain/offset so the burst's first
  malloc lands on O. Blocked on cheap on-console observability (armed-groom crashes eat the beacon; the
  Guide reload after a WebProcess crash needs control-center nav, which is disruptive).
- Operational note: the Guide WebProcess exits to the **home screen** on a crash, so recovery needs the
  control center (PS) — the normal between-attempt reload (circle/cross back to the Guide menu) does not.
  Driver updated to distinguish WebProcess-crash (Pi up → renavigate) from kernel-panic (Pi down → wait).

## IMPLEMENTED 2026-12-11 (`dce_cap62.js`, lint-clean, dry-run verified)
## IMPLEMENTED 2026-12-11 (`dce_cap62.js`, lint-clean, dry-run verified)
- Constants: `SYS_IOCTL=0x36`, `IOCTL_CMD=0x8098FFFF` (`_IOW(0xFF,0xFF,152)`, IOCPARM 152 → 256-zone copyin).
- R ARM phase: `setsockopt(RTHDR)` → `ioctl(fd, IOCTL_CMD, sbuf)` burst (9 words/entry, `EXTRA_B` 104→72).
- P sub-loop 2: N_EXTRA fresh sockets → ONE scratch socket, fd patched into all N_EXTRA arm rdi slots
  (rax survives `store_rax`, so one `socket()` + N `(pop_rdi; store_rax)`). `EXTRA_A_ARM` removed.
- `sbuf` reused unchanged (ioctl copyin has no structural validation; the old ip6r header bytes are now inert;
  +0x38 WRITE_STUB / +0x58 arm fields unchanged). N_FILL=0 so close→O is drawn first (LIFO).
- Verified: no STAGE_STOP, poc_run builds 89 MAIN syscalls, stage peak 0x22e70 < arena 0x28000; child_rop
  ~0x6700 and pool_rop ~0x1308 at N_EXTRA=200, both well under 0x10000.
- NEXT (console): one run to confirm HIT (udst==MARKER) with no panics; tune N_EXTRA (burst depth) and the
  fire nanosleep overlap. Set `FILL_SWEEP=true` (grid `[[0,200]]`) to drive it; host-gating + fire-free leak
  loads already in place.

## Build steps (next session, mostly static)
## Build steps (next session, mostly static)
1. Confirm `SYS_IOCTL`=0x36 and that an unknown-group cmd returns ENOTTY without reading buf (read
   `sys_ioctl` `0x806f5f70` decomp end-to-end to confirm malloc->copyin->fo_ioctl->free ordering and the
   `IOCPARM_LEN >= 0x81` branch; it was absent from the batch corpus — decompile it directly).
2. Replace the child R arm (`EXTRA_A_ARM` socket+store, or the old RTHDR setsockopt) with the ioctl burst;
   reuse an already-open fd (e.g. one of the dce fds or a scratch socket) as `fd`.
3. Keep host-gated arming + the now fire-free leak loads. Run the in-boot burst; measure HIT vs miss (should
   be ~no panics). If clean, advance the selftest->kread->kwrite stage chain.
3. Keep host-gated arming + the now fire-free leak loads. Run the in-boot burst; measure HIT vs miss (should
   be ~no panics). If clean, advance the selftest->kread->kwrite stage chain.

## STATIC AUDIT 2026-12-12 (console-free; resolves two open items, refutes the leading hypothesis)

### 1. `sys_ioctl` mechanism — ELF-verified end-to-end (raw asm `0x806f5f70`..`0x806f616e`)
Build-step-1 done. Exact ordering and addresses from disassembly (not corpus; the corpus merged it):
- cmd = `uap+0x08` (r14d). `IOCPARM_LEN = bextr(cmd, start=16, len=13)` = r12d (`bextr r12d,r14d,0xd10`).
- `cmp r12d,0x81; jb <stack-buf>` (`0x806f6012`): **IOCPARM_LEN >= 129 takes the heap path**:
  `malloc(len, M_IOCTLOPS=&0x81d0cfb0, M_WAITOK=2)` via **`0x80e34bd0`** (`0x806f601b`).
- IOC_IN = sign bit (`test r14d,r14d; js`): `copyin(uarg=[uap+0x10], buf, len)` via **`0x80460eb0`**
  (`0x806f60d2`). **No bzero on IN-only** (bzero `0x80460c20` runs only for IOC_OUT-without-IN) → our bytes
  land verbatim, uncleared.
- dispatch `kern_ioctl` = **`0x806f6170`** (`0x806f60ea`). Unknown group/num → fast ENOTTY/EINVAL, **buf
  untouched**; malloc+copyin already happened.
- IOC_OUT → copyout `0x80460e00`. Then `cmp r12d,0x81; jb skip; free(buf)` via **`0x80e34e80`**
  (`0x806f613f`) — free-after-return confirmed. Vehicle mechanism fully sound.

### 2. Zone identity — structurally proven (not inferred)
dce O alloc thunk `0x80e1c6e0` → `jmp 0x80e34bd0` = **the exact same `malloc` the ioctl path calls**. Same
`malloc(size,type,flags)`; size→zone is deterministic (`size <= kmem_zmax [0x82e3c8f0]` → zone bucket, else
large kmem). dce softc 152 B and ioctl IOCPARM ~200 B **both** fall in the 256 bucket. Free is the shared
`0x80e34e80`. So the ioctl reclaim lands in O's exact zone on the same core — LIFO redraw of O is valid.

### 3. dce close post-free audit — REFUTES "the close dtor steals O's slot before ioctl #1"
dce close `0x808a1ec0`, full disasm:
- refcount `dec dword [O+0x28]; jnz skip-free` (`0x808a1f3e`) — frees O only on the last ref.
- teardown BEFORE the free: `0x808a0c00` (drains the **O+0x68** list, NOT O+0x30 knotes), `0x80a74a80`
  (frees `[O+0x18]`), `0x80e755c0` (tag release) — none is a 256-zone alloc.
- free of O at **`0x808a200f`**: `free(O, M_dce=&0x82434c60, 152)` (thunk `0x80e1c6f0`→`0x80e34e80`).
- **AFTER the free: only lock `0x806d0060`, wakeup `0x80e329b0`→`0x80e46a70`, unlock `0x806d03f0`
  (tail jmp). NO malloc, NO 256-zone alloc.**
=> The dce destructor does NOT re-draw O's slot after freeing it. The "close-dtor 256-alloc buries O before
the burst's first ioctl" theory (the doc's leading remaining-issue hypothesis) is **FALSE**. O returns to
core-9's 256 LIFO head and the first ioctl `malloc` draws it. (The generic `close()` syscall tail after the
dtor cannot explain run 3 either: it would bury O under frees or draw it with foreign content, but run 3's
fire found **our WRITE_STUB at O+0x38** — foreign content would not.)

### 4. Forged buffer + fire + CFI + selftest gadget — all correct (so a clean reclaim HITs, never crashes)
- Fire (`kqueue_register` modify `0x8051ac90`): `r15=[kn+0x10]=O+0x30` → `rbx=*(O+0x38)=kl_lock` →
  CFI-range-check (WRITE_STUB idx `0x710 <= 0x8ca` PASSES) → `rdi=*(O+0x58)=kl_lockarg=arm` → `call rbx`.
- WRITE_STUB `0x804699e0` (CFI thunk → write gadget `0x806377a0`). Selftest arm (probe lines 160-168) sets
  `arm+0x00=udst-0x10` (rax), `arm+0x18=arm`→`*(arm+0x88)=MARKER` (rcx) ⇒ gadget writes `*(udst)=MARKER`.
  Verified correct.
=> **A clean reclaim of O with our 152 B produces a clean HIT (`*(udst)=MARKER`), not a crash.** Run 3's
crash (write to a userland garbage addr) therefore means O was NOT fully-consistent at the fire instant:
O+0x38 held our WRITE_STUB (ours) but the O+0x58/arm chain was inconsistent.

### 5. Run-3 crash diagnosis + the real lever (bounded static reasoning)
### 6. kqueue_register fire-path 256-malloc question — RESOLVED STATIC (2026-12-12, named-DB decompile)

Full decomp of `kqueue_register` `0x8051ac90` + all five knote helpers (`0x8051abc0`, `0x8051cd20`,
`0x8051ede0`, `0x8051ffb0`, `0x8051fdf0`) via Ghidra headless DumpDecomp (the `kernel_named.i64` is an
IDA DB; the PS5_1422 Ghidra project decompiled the same VAs):

- **Exactly ONE malloc in the whole fire path**: `0x101`/`0x102` B (257/258) → **512 zone**, issued once at
  function top. Nothing ≤256 B anywhere; helpers contain zero mallocs. The fire path cannot draw O's
  256-zone bucket — the open question ("does kqueue_register's own path do a 256-malloc that could draw O
  mid-fire?") is answered **clean**.
- Fire deref confirmed at the EV_ADD modify branch: `plVar14 = knote[2]` (= kn+0x10 = O+0x30 knl) →
  `pcVar6 = plVar14[1]` (= *(O+0x38) = kl_lock) → CFI range check vs `0x8046d260` table (≤0x8ca) →
  `(*pcVar6)(plVar14[5])` (= kl_lock(*(O+0x58))). A second block calls `plVar14[2]` (= *(O+0x40) =
  kl_unlock, same CFI table) with the same arg.
- **Newly spotted hazard (forged buffer already safe)**: after kl_unlock, if `(int)plVar14[6] != 0 &&
  *plVar14 == 0` the path zeroes and FREES `plVar14` (= the knl pointer, i.e. O+0x30!) from
  `DAT_ffffffff81cd94b0`. Our forged sbuf keeps `*(O+0x60)=0` (autodestroy qword) and `*(O+0x30)=0`
  (SLIST head), so `bVar18=false` → no free. A forged buffer with nonzero +0x60 and zero +0x30 would
  double-free O mid-fire — keep both fields as-is.

- RTHDR (sticky buffer) achieved real HITs with the SAME arm/gadget → the arm design, SMAP, and
  userland-arm mapping are all proven good. The ONLY changed variable is the transient reclaim timing.
- Consistent story: the fire snapshotted O during its FIRST copyin (foreign dce bytes still at +0x58, our
  WRITE_STUB already written at +0x38) — a torn foreign→ours transition. After O's first *complete* fill,
  O stays clean-ours through every post-free gap for the rest of the burst (free does not clear), so
  subsequent fires would HIT.
- **FIX is runtime timing, not a code bug.** Make the fire land after O's first full fill:
  (a) PRIME: issue a few ioctls into O *before* opening the fire window so O is clean-ours before any fire;
  (b) MULTI-FIRE: fire repeatedly across the burst so clean samples outnumber the one torn first-fill;
  (c) a short pre-burst then the fire. All are probe-side (no new kernel RE). Recommend (a)+(b) together.

## CONSOLE VALIDATION 2026-12-12 (multi-fire + PRIME bias; 2 armed grooms, 2 panics, 0 HITs)

Applied (a)+(b): tsw 0.8 -> 1.0ms (PRIME) + N_FIRE=4 batches spaced 0.5ms (span ~1.5ms after the last
add). Also resolved §5's open question statically (§6 above) and hardened drive_f7.py reach_menu with a
to_guide fallback (panic recovery had parked at home/USER_SELECT and the driver could not self-navigate).

- Load 1 (leak, arm=0): slide=STALE 0x41bd0000 -> heal + disarm (expected after the prior boot).
- Load 2 (leak, arm=0): slide=OK -> driver armed.
- Armed groom #1 (14:34): NOSIGNAL -> **kernel panic**. Driver recovery stalled at USER_SELECT (no
  to_guide fallback then); fixed in drive_f7.py.
- Armed groom #2 (14:42): NOSIGNAL -> **kernel panic** again.
- Read: 4 fires spanning adds-end+1.0..2.5ms panicked 2/2 — same signature as run 2's single late 60ms
  fire (post-burst foreign reuse), NOT run 3's torn-instant WebProcess crash. The 600-ioctl burst is
  evidently ~1ms warm-cache, so fires #2-4 land after the burst ends, when O sits freed at the freelist
  head and any core-9 foreign alloc can rewrite it before the fire reads it.
- Reverted to N_FIRE=1 (single fire @ tsw=1.0ms, PRIME bias kept) to isolate the variable. Outcomes:
  HIT -> advance stage; benign miss -> sweep tsw; panic -> fire still lands torn/late, sweep tsw or add
  burst-length observability.
