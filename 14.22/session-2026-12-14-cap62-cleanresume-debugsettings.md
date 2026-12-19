# Session 2026-12-14 — cap-62 clean-resume, Debug Settings write, and the delayed hard-lock

Authorized Sony HackerOne research. Firmware 14.00 (static RE on 14.22). This is the full
record of one session's work on turning the GPU stale-PTE kernel-code-execution primitive
into a visible jailbreak (the "★ Debug Settings" page), and the reliability wall we hit.

Probe: `galberik-userland/document/en/ps5/src/poc/dce_cap62.js`. Live status/checkpoints:
`galberik-userland/.checkpoints/CLEAN-RESUME-STATUS.txt`.

---

## 0. Starting state

- **cap-62 CONFIRMED set in-kernel** (prior sessions: user-confirmed + sti-differential + sc587
  privileged-branch flip). `*(ucred+0x60) |= 1<<62` via `ucred = *(td+0x140)`.
- **Clean resume DESIGNED + WORKS ~2/3**: the hijacked select()-parked kstack runs our ROP in
  kernel mode (cap-62 RMW in scratch C = S-0x400), then resumes into the kernel `_sleep` teardown
  at `[S+0x80] = 0xffffffff80e4710c+slide` (which does `mtx_unlock_spin` + `spinlock_exit popfq` =
  releases the tdq spin-mutex and restores IF). Our chain touches no lock/critnest/IF directly.

## 1. The exploit mechanism (unchanged this session)

1. mmap victim page P (GPU_R), free it so a kernel object reclaims the physical page, leaving P's
   GPU PTE stale. Spray 128 `thr_new` threads, each parked in a BLOCKING `select()` on a pipe; one
   reclaimed thread's KERNEL STACK lands on P's stale-mapped physical page.
2. A SEPARATE `mprotect` (GPU_R → GPU_W, attr-only via `gbase_gvmsw_set_attr`) makes the stale GPU
   PTE writable without re-wiring. GPU DMA-WRITE plants the ROP: an ENTRY pivot at `[S+0x30..0x80]`
   (S = the select frame's saved cpu_switch RA, page-offset `WOFF=0x34b8`) and a BODY at scratch
   C = `[S-0x400]`. `[S+0x80]` is force-written to the `_sleep` teardown VA.
3. WAKE: write 1 byte to the pipe → all 128 `select()`s return. The hijacked thread resumes through
   `[S]`, runs the BODY in kernel mode, then clean-resumes. The other 127 run a post-select `thr_exit(0)`.

Verified gadgets (static VA, runtime = +slide):
`G_LEARAX(lea rax,[rsp+8])=0x80459440`, `G_PIVOT(lea rsp,[rsi+0x30])=0x804586c9`,
`G_RAX2RBP(push rax;pop rbp)=0x804bbaf6`, `G_RESUME(mov rsp,rbp;pop rbp;ret)=0x80a86882`,
`G0(mov rax,r15;pop rbx,r12,r14,r15,rbp)=0x804a59c3`, `GDEREF(mov rax,[rax])=0x8063310f`,
`GOR(or [rax],rcx)=0x80a19154`, `GST(mov [rax+0x60],rcx)=0x8058ea87`, `GPC(pop rcx)=0x804993ba`,
`G_POPRAX(pop rax)=0x80498da9`, `G_RAXRCX(push rax;pop rcx)=0x81ef4d7d`. Resume target
`0x80e4710c` is inside `_sleep`.

## 2. Single-batch is mandatory (two dead ends)

The cap-62 stale-PTE write MUST be ONE `native_sequence` batch (`poc_run`'s plan). Proven twice:

- **Two-phase `fire_cap62`** (mprotect-flip in `poc_run`, DMA write later in `fire_cap62` after
  `poc_main` JS): PANIC. The writable stale GPU PTE does not survive the flip→write gap.
- **pass-3 boot-loop split** (reclaim+read in pass-2, flip+write+wake in pass-3): FAULT every fire →
  WebProcess crash-loop. Same root: splitting reclaim from flip/write breaks the stale-PTE→kstack
  mapping. REVERTED (boot.js back to `pass < 3`).

Root insight for the pass-3 detour: `native_call`/`native_sequence` are **depth-specific**. The
boot loop captures a valid setter-callback RSP (`c1`) at its body depth; reusing it from a deeper
frame mis-pivots. See §6.

## 3. Clean-resume reliability fixes

Two grounded fixes went in this session to push past the ~1/3 panic:

- **Settle nanosleep (15 ms) after the `thr_new` spray, before flip/write** (all paths). `thr_new`
  returns as soon as the thread is created; it must then be scheduled and BLOCK in `select()` before
  its kstack holds the stable frame we hijack. Without the dwell the blind write races a thread still
  mid-entry → `RECLAIMED_NONPTR`/`DMA_WRITE_MISS` on recon, and ~1/3 fire panics. Proven need: recon
  without it hit `RECLAIMED_NONPTR`.
- **Resume target to the FULL 64-bit VA**. The chain force-wrote `[S+0x80] = g(0x80e4710cn)` =
  `0x00000000_989239fc` (32-bit; **a userland RA** → SMEP panic when the DMA landed). The fresh leak
  proved `[S+0x80]` should be `0xffffffff_989239fc = 0xffffffff80e4710c + slide`. Fixed to
  `g(0xffffffff80e4710cn)`. The gadget convention is always the full `0xffffffff…` form (gadgets work;
  the resume VA had been the odd one out).

Per-boot slide re-leak is mandatory (ASLR reseeds on reboot): `slide = S − 0xffffffff80e32b24`,
cross-checked by `sleepqRA − 0xffffffff80e472c7` and `SP80 == 0x80e4710c+slide`. This session's slides:
`0x17adc8f0` (20:38 boot), `0x47e6c8f0` (21:36 boot, now dead).

## 4. Debug Settings target (DebugSettings agent — 138-ref port-verified)

`securityFlags (14.22) = 0xffffffff81c94064` = kbase `0xffffffff80210000` + `0x1a84064`.
Derived: `targetId = SF+0x09`, `qaFlags = SF+0x24` (128-bit), `utokenFlags = SF+0x8C`.

Kernel gate (decompiled, accessor cluster `0x807adcc0..0x807aeb92`):
```c
if (*(u8*)(securityFlags+0x00) & 0x04) {       // 0x807adcd7 QA-flags-VALID master gate
    memcpy(local16, securityFlags+0x24, 0x10);  // copy 128-bit qaFlags
    return (local16[k] & bit) != 0;             // test one qaf bit
}
return 0;                                        // retail: gate clear ⇒ all qaf = 0
```
SceShellUI asks the kernel RCMgr (`sceSblRcMgrIsAllow…`), so **patching securityFlags in kernel is
sufficient — no ShellUI patch**. Minimal enable: `*(SF)|=0x04` + set qaFlags; superset (guaranteed to
include the debug-menu bit): `qaFlags[0..15] = 0xFF`. Optional dev spoof: `targetId=0x82`,
`utokenFlags=1`. The exact `rcmgr_debug_menu` bit index is NOT resolvable from `kernel.elf` alone
(the qaf-name strings have zero code xrefs / RELA pointers) → use the all-FF superset.

## 5. The write goes IN the ROP (no post-elevation syscall exists)

DebugSettings Part B corrected a central premise:
- **sc573 (`sys_internal_workbench`) is `nosys` on 14.00** — the "sc573 arbitrary R/W" claim does not
  hold. `sysent[573].sy_call = 0x8046daf0` (the nosys thunk, ENOSYS).
- **mdbg (sc601) exposes no kernel-range write**: cmd 0x18 is a cap-62-gated READ; the `debug_rwmem`
  engine (cmd 0x21) is a read-only 2-byte oracle restricted to the caller's own GPU/DMEM window.
- No clean `write(kaddr,buf,len)` syscall is reachable, even with cap-62+authid.

**But our ROP already runs in kernel mode**, so its `GOR`/`GST` gadgets patch any kernel VA directly.
The Debug-Settings write is just more cells appended to the BODY, in the same single batch:
```
*(SF+0x00) |= 0x04                      # GOR   QA-flags-VALID gate
*(SF+0x24) = 0xFFFFFFFFFFFFFFFF         # GST   qaFlags[0..7]  (GST=mov[rax+0x60] ⇒ rax=SF+0x24-0x60)
*(SF+0x2C) = 0xFFFFFFFFFFFFFFFF         # GST   qaFlags[8..15]
*(SF+0x08) |= 0x8200                    # GOR   targetId byte SF+0x09 |= 0x82 (OR-only; retail base unknown)
*(SF+0x88) |= 0x100000000              # GOR   utokenFlags byte SF+0x8C bit0
```
Appending cells shifts the resume `G_LEARAX` index, so its GADD delta must be re-derived each time:
`delta = 0x478 − (idx+2)*8` (reaches S+0x78). Values used: 30-cell BODY → idx22/0x3B8;
+15 cells → idx37/0x340; +10 cells → idx47/0x2F0.

## 6. Harness blocker: `poc_main` cannot issue syscalls (SYSTEST-confirmed)

A `SYSTEST` probe (SAFE recon, no fire) proved `native_syscall`/`native_call` DO NOT WORK in `poc_main`:
- default (fresh stack capture): throws `NATIVE_RETURN_ADDRESS` (`call.js:76`; `[rsp]` isn't code at
  that depth).
- forced-slot (reuse boot.js-saved `c1@0x3F00` + `c1ret@0x3F08`, the path boot.js explicitly saved
  "for poc_main"): crashes the WebProcess (mis-pivot). The `c1`/`c1ret` are valid (c1ret is module
  code); it is purely a depth problem — the boot-loop stack is already unwound when `poc_main` runs.

**Consequence:** a slopkit-style stable R/W (a JS `read64`/`write64` loop over `get/setsockopt`) is NOT
achievable with this harness. Any kernel R/W must run at boot-loop depth, inside `poc_run`'s
`native_sequence` — i.e. one-shot, build-time-fixed addresses. See Plan B (§9).

## 7. StableRW: the pktopts master/slave R/W recipe (fully mapped, blocked by §6)

For a future harness that can drive it, the IPv6 `pktopts` arbitrary R/W is fully offset-mapped from
the named 14.22 DB:

- fd→socket walk: `td+0x08`=proc; `proc+0x48`=p_fd; `p_fd+0x00`=fdt; `fdt+0x08+0x30*fd`=file;
  `file+0x00`=socket; `socket+0x18`=inpcb.
- `inpcb+0x120`=`in6p_outputopts` (`ip6_pktopts`, `malloc(0xD0)`); `pktopts+0x10`=`ip6po_pktinfo` →
  aim at a kaddr ⇒ 20-byte R/W.
- `socket(AF_INET6=28, SOCK_DGRAM=2, IPPROTO_UDP=17)`; level `IPPROTO_IPV6=41`, optname
  `IPV6_PKTINFO=46` for BOTH get and set (`2292PKTINFO=19` is NOT a data setter on this build).
- `getsockopt(.,41,46,buf,&20)` = read20(`*pktinfo`); `setsockopt(.,41,46,buf,20)` = write20(`*pktinfo`).
  Master/slave: `master->pktinfo = &slave->pktinfo`; aim via `setsockopt(master)`, R/W via `get/set(slave)`.
- Dispatch landmines (defeat by window-shifting the aim to `kaddr-N`): (1) an all-zero 20-byte buffer
  through an aimed socket FREES the aimed kaddr — never; (2) first byte `0xFF` ⇒ EINVAL; (3) a read
  whose byte0 is `0xFE/0xFF` has out[2:4] zeroed by a ucode length-swap.

Full writeup: `agent://StableRW` / `history://StableRW`.

## 8. The core failure: a DELAYED kernel hard-lock (recurred 3×)

The fire "succeeds" — the hijacked thread resumes, the WebProcess keeps running, `poc_main` beacons
(`TERMCHK SURVIVED`, `SETTER_RETURN pass=2`) — but the **kernel hard-locks a few seconds later**
(power button dead). Three occurrences this session; the last was the full write fire at 21:40.

- **Loop-firing makes it worse.** An earlier reload loop fired the hijack 3× in quick succession and
  hard-hung the console. Hard rule: **fire ONCE per objective, verify, NEVER loop reload+fire.** Each
  fire hijacks a live kernel thread; at ~2/3 clean resume, repeated fires compound a lock-wedge.
- **Key clue.** Every post-fire kstack read shows the select-frame region (`S..S+0x28` at page-offset
  `0x34b8`) ZEROED, while GKPTR still finds ~40 ucred pointers elsewhere on the same page — so the
  hijacked thread's frame specifically gets torn up after our forged resume.

Three root-cause hypotheses under investigation (swarm agents, `history://<name>`):
1. **ResumeIntegrity** — the forged `_sleep` resume skips `select()`/sleepq/selinfo cleanup → a
   dangling kernel entry → delayed use-after-free.
2. **WriteTargetSafety** — a securityFlags write (targetId `SF+0x08|=0x8200`, utokenFlags
   `SF+0x88|=1<<32`, or all-FF qaFlags) lands on a field a periodic kernel path later derefs/loops on.
3. **WakeReclaimHazard** — the reclaimed page has two owners (userland P + a kernel kstack) →
   double-free, or the 127 simultaneous `thr_exit`s race the pipe's selinfo/sleepq/tdq.

Likely fix shape: make the fire NOT leave a resource dangling — don't wake all 128, don't let the
reclaimed-page thread exit, or resume via a target that performs full `select()` cleanup.

## 9. Plan B (deferred): a true stable JS R/W

Unblock §6 by adding a post-fire hook in `boot.js` that runs R/W `native_sequence` batches AT
BOOT-LOOP DEPTH: extend the pass loop with command-driven R/W passes that read a target addr from a
stage slot (JS writes it) and return the result in a result slot (JS reads it) → JS-driven
`read64`/`write64` without `poc_main` syscalls. Then install StableRW's pktopts primitive and port the
full jailbreak patch set (mmap RWX, dynlib, etc.). Its own project; deferred by user decision.

Note on slopkit (`jordyidk/slopkit`): it is a TEMPLATE only. Its `mem.js` is a WebKit userland R/W and
its kernel R/W is Lapse (a compiled `kexp` blob, 9.00–12.00) — not portable. Our kernel-code-execution
primitive is stronger; we build the R/W from it, not from Lapse.

## 10. What is proven vs. open

Proven this session:
- `securityFlags` VA `0xffffffff81c94064` is **mapped R/W** — the SFREAD read-back fire survived (its
  `GDEREF` reads didn't fault) and the write fire's writes didn't fault. So the VA is not the
  Debug-Settings blocker.
- The in-ROP Debug-Settings write set applies and the fire survives (beacons).
- Arbitrary kernel read (`GDEREF`) and write (`GST`/`GOR`) both work in the one-shot ROP.

Open:
- **The delayed hard-lock** (§8) — the gating reliability problem; swarm in progress.
- **Debug Settings visibility UNVERIFIED** — the write set was applied but the console hard-locked
  before Settings could be checked. (A fresh Settings open earlier, with only qaFlags+gate, showed
  nothing; targetId/utokenFlags were added but never verified.)
- A general stable R/W (Plan B).

## Checkpoints (`galberik-userland/.checkpoints/`)

- `dce_cap62.WRITE-fire-slide47e6c8f0.js` — full cap-62+authid+securityFlags write fire.
- `dce_cap62.SFREAD-fire-slide47e6c8f0.js` — read-only securityFlags read-back diagnostic.
- `dce_cap62.SAFE-recon-post-hang.js` / `.SAFE-systest*.js` — safe recon variants.
- `dce_cap62.cap62-plus-authid.js` — the proven single-batch cap-62+authid clean-resume.
- `dce_cap62.pass3-gated-fire.js` + `boot.pass3.js` — the pass-3 dead end (do NOT redeploy).
