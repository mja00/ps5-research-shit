# UPDATE 2026-12-17 (on-console) — shm carrier REJECTED; socketpair is the WINNER

Main's on-console test is decisive: the `shm_open(SHM_ANON)+pwrite+pread` carrier **HANGS**
— BATCH1 never completes (stops at C1_SAVE / SETTER_RETURN pass=1, never reaches poc_run2),
on fresh post-restart memory and with RECLAIM 64→16 (so **not** batch-size/OOM). The pread
blocks; the WebProcess is OOM-killed. ⇒ **SHM_ANON `fo_read`/`fo_write` are not synchronous
copyin/copyout in this firmware** — my static read (`object-uiomove, no msleep`) was wrong
on hardware. The static sysent/fileops evidence below stands for *reachability*, but the
runtime behavior of the shm object path does not match it.

**New carrier (WINNER): `socketpair(PF_LOCAL,SOCK_STREAM) + write + read`** — the former
fallback. UNIX socket `write()`/`read()` are genuinely synchronous (soo_write/soo_read, no
gate, no bind); plant lands verbatim at WBUF+0. See `poc/plant_copy_v2.js` for the exact
integration (`resolve_copy_socketpair` + `build_plant_copy_socketpair`) and the drop-in
block. The two-fd problem is solved by a one-shot self-contained `native_call` (socketpair
copyouts both fds to `rsv`; JS reads them via `read32` of the live kernel VA) driven by the
`poc_copy_setup` hook added to `native/boot.js` **before** the fire pass loop.

**Integration status:** `native/boot.js` hook applied (inert until `poc_copy_setup` exists;
node --check OK). `poc/plant_copy_v2.js` is the node-checked reference. The dce_cap62.js
edits (steps 1-4 in the module) are **BLOCKED by pi-automode (SOFT_DENY on every `edit` to
the fire PoC)** and need direct user authorization to apply.

---

# Bind-free arena→WBUF 0x500 plant copy — carrier selection (PS5 14.00 dce_cap62 bench)

READ-ONLY kernel audit. dce_cap62.js was **not** edited. New artifact:
`galberik-userland/document/en/ps5/src/poc/plant_copy_v2.js` (node --check clean).
All kernel evidence from `14.22/kernel.elf` (stripped; CFI-thunk sysent).

---

## Verdict (one line)

**[SUPERSEDED — see the on-console UPDATE above. The shm carrier HANGS; the WINNER is
`socketpair(PF_LOCAL,SOCK_STREAM)+write+read`.]** Original static verdict below for the
record: shm_open(SHM_ANON)+ftruncate+pwrite+pread — bind-free, single forwarded fd, verbatim
at WBUF+0; the static sysent/fileops evidence held but the shm object I/O does **not** behave
synchronously on-console.

---

## Kernel recon anchors

- `sysent[]` @ `0xffffffff810aa950` (rodata), 48-byte stride, `sy_narg`@+0, `sy_call`@+8.
  Each `sy_call` is an 8-byte CFI thunk (`jmp real; int3…`). The **shared nosys thunk**
  (`0xffffffff8046daf0 → 0xffffffff8076b0a0`) fills 239 slots; any syscall whose thunk is
  **not** that address is implemented.
- Confirmed implemented (distinct thunks): read #3, write #4, open #5, pread #475,
  pwrite #476, ftruncate #480, shm_open #482, socketpair #135, pipe #42, pipe2 #542,
  socket #97, setsockopt #105, getsockopt #118, bind #104. **Sysent-enabled ≠
  sandbox-allowed** — bind is enabled yet runtime-blocked (bind=0xffffffff on-console),
  so each path must be checked for a runtime gate.

---

## (WINNER) shm_open(SHM_ANON) → ftruncate → pwrite → pread

**Trace (one in-chain segment, 5 syscalls, fd forwarded):**
`shm_open(SHM_ANON,O_RDWR)` → rax=fd → `ftruncate(fd,0x1000)` → `pwrite(fd,scratch,0x500,0)`
(arena→shm) → `pread(fd,WBUF,0x500,0)` (shm→WBUF, rax→COPYLEN gate) → `close(fd)`.

**Evidence the sandbox allows every step:**

- **shm_open(SHM_ANON)** — `sys_shm_open` @ `0xffffffff80a1ce60`. The sandbox gate it
  carries is a **named**-shm check: `sub_808119C0(td_cred)` (is-in-sandbox) `&&
  sub_80AE1A90(name,"/SceWebCore/",12)` (name-prefix). SHM_ANON takes the `v4==1`
  (anonymous) branch, which **never reaches** that name check. Matches the live
  `dce_cap62.js:179` SHM_ANON use.
- **shm fileops are real I/O** — `shm_ops` @ `0xffffffff8277fc98`:
  `fo_read=0xffffffff80a1b9f0`, `fo_write=0xffffffff80a1ba80`. Both are genuine readers/
  writers (NOT `invfo_rdwr` EINVAL stubs): each foffset-locks (`808bcb90`), range-locks
  (r:`80604ca0` / w:`80604dd0`), calls the shared object-uiomove helper
  **`0xffffffff80a1c0e0`**, range-unlocks, foffset-unlocks, returns the error. This is a
  **synchronous memory-object copy** — no msleep, no disk, cannot block inside the fire
  chain. (Sony's base backports shm_read/shm_write; this is NOT the FreeBSD-9 EINVAL
  posixshm.)
- **pread/pwrite have no gate** — `sys_pread` @ `0xffffffff806f5150`, `sys_pwrite` @
  `0xffffffff806f5770`. Each builds a uio from `uap->{buf,nbyte,offset}` and tail-calls
  `kern_p{read,write}v` → `dofile{read,write}` → `fo_{read,write}`. The only branch is a
  length cap (`0x7fffffff` vs `0x7fffffffffffffff`); **0x500 passes either way**. No
  authid/sandbox/socket-address check.
- **ftruncate** — already proven on-console (dce_cap62 stale-PTE groom).
- **WBUF is CPU-writable** — mmap'd `PROT_RW|GPU_R` (`dce_cap62.js:114`), so pread's
  copyout into WBUF faults in writable anon pages normally; `GPU_R` does not impede it.

**Why it wins:** no bind; no two-fd problem (shm_open returns the fd in rax, forwarded to
all four consumers' arg0); no nanosleep (shm I/O is synchronous, unlike netisr-deferred
UDP loopback that needed a 20 ms settle); plant lands at **WBUF+0** verbatim (no rthdr
8-byte shift); drop-in at the copy site with zero change to plant materialization or the
BATCH2 plant-landed gate.

**Drop-in** (replaces the dead UDP block, dce_cap62.js ~154-168):
```js
let copy_scratch = 0;
if (TERMTEST && DOFIRE) {
  copy_scratch = malloc(0x500);
  build_plant_copy_shm(c, sc, copy_scratch, WBUF, COPYLEN, 0x500);
}
```

---

## (FALLBACK) socketpair(PF_LOCAL,SOCK_STREAM) → write → read

**Allowed:** `sys_socketpair` @ `0xffffffff8073a6e0` has **no authid/sandbox gate**. It
`socreate()`s two sockets via the same `socreate` (`sub_807100F0`) that `socket` uses,
`falloc`s+`finit`s them, and **`copyout()`s both fds to `uap->rsv`** (`sub_80460E00`,
"copyout", 8 bytes). The bind block is bind-specific (inside `kern_bind` `sub_807395D0` /
MAC, reached only from `sys_bind` `sub_80739470`), so the generic socket path and
socketpair are not caught by it. `write`/`read` on a unix socket hit `soo_write`/`soo_read`
(socket fileops `0xffffffff81cf9ce8`, fo_read `805fc9b0` / fo_write `805fc9d0`) with no gate.

**Two-fd problem, solved across native_calls:** socketpair copyouts BOTH fds to memory
(`rsv`), so a setup `native_call` creates the pair and JS reads both fds with `read32(rsv)`
/ `read32(rsv+4)` — the RUNTIME-EXACT numbers, no `PIPEFD+1` guess. Those constants are then
baked as immediates into `write(wfd,scratch,0x500)`+`read(rfd,WBUF,0x500)` in the fire chain.
`pipe()` cannot do this: its raw syscall returns fd0 in rax and fd1 in **rdx**, and rdx is
uncapturable with the store_rax-only gadget set — which is exactly why `PIPEFD+1` was
unreliable. STREAM sockbuf default (8192) > 0x500, so write buffers without blocking and
read drains synchronously. Delivers at WBUF+0 verbatim. (`make_copy_socketpair` +
`build_plant_copy_socketpair` in the module.)

---

## Options evaluated and rejected

1. **open(regular file)+pwrite+pread** — pread/pwrite work on vnodes too, but needs a
   **writable+readable** path in the WebProcess jail. open() is proven only for **device**
   nodes (`/dev/null`, `/dev/gc`); `/dev/null` can't round-trip (pread→0/EOF). Arbitrary
   writable paths are sandbox-restricted (the same is-in-sandbox machinery `sub_808119C0`
   gates named shm; analogous jail-prefix rules apply to open). **Unproven, path-dependent
   → inferior to shm, which needs no path.**
2. **shm double-mmap "no-copy" alias** — INFEASIBLE. `write64` is bounded to the stage
   arena (`stage_offset` throws outside `base+HEAP_OFFSET..base+STAGE_SIZE`), and the stage
   arena is a JSC ArrayBuffer backing, **not** an shm object. No bounded write can populate
   any shm mapping, so a copy syscall is unavoidable. The **viable** form of option 2 is the
   chosen pread/pwrite-on-shm (fo_read/fo_write confirmed real above).
3. **setsockopt→getsockopt round-trip (IPV6_RTHDR)** — setsockopt IPV6_RTHDR (≤2040B) and
   getsockopt are PROVEN working, BUT IPV6_RTHDR is **type-0 format-validated**: optlen must
   equal `(ip6r_len+1)<<3`, `ip6r_len` (byte1) must be even & nonzero, `ip6r_type` (byte2)
   must be 0, and getsockopt returns the 8-byte rthdr header **before** the body — so the
   plant would land at **WBUF+8**, forcing the fire's WBUF source to +8 (an edit to
   dce_cap62). No other large opt round-trips arbitrary bytes (IP_OPTIONS ≤40B,
   IPV6_PKTINFO 20B, SO_*/TCP_* small). **Viable only with an 8-byte shift → inferior.**
4. **socketpair / pipe two-fd** — socketpair is the FALLBACK above (clean dual-fd capture);
   pipe is strictly worse (rdx-fd uncapturable).

---

## Caveats / next step

- No slide dependency in the copy itself (all operands are user VAs: in-arena scratch, WBUF,
  COPYLEN). The only on-console unknown is the usual "does this specific syscall return as
  expected in the live sandbox" — but shm_open(SHM_ANON)+ftruncate are already proven, and
  pread/pwrite are gate-free in the decompiled path, so risk is low.
- **Decisive next step:** drop `build_plant_copy_shm` into the copy site and fire once —
  the existing BATCH2 plant-landed gate (`rxlen = read32(COPYLEN)` ~dce_cap62.js:418) reads
  **0x500** iff pread succeeded; `0`/negative ⇒ ABORT (panic-safe), which would then warrant
  the socketpair fallback.
