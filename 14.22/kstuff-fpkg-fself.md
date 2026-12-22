# kstuff NG on PS5 14.00/14.22: FPKG, FSELF, and kernel-hook status

This consolidates the kstuff FPKG (fake package install) and FSELF (fake self load) investigation on PS5 firmware 14.00, with 14.22 static reference data. Retail 14.xx firmware turns every CPL0 `#DB` and every guest debug-register write into `#SX`, so all TF/DR-based kstuff hooks are dead. The working path is now a set of no-TF primitives. On console, the async r0gdb panic is fixed and kstuff installs cleanly on 14.00. A fake-package mount has reached the license step (`CE-100096-6` moved to `CE-100002-3` and then to the RIF refresh message). Everything after the mount (FSELF, P3 concurrency, the Blue Prince hang, KlogKernel on 14.00) is static or unproven on console. Current authority is HANDOFF.md at the repo root (2026-12-21).

## Status

| Finding / approach | Status | Reason |
|---|---|---|
| Async r0gdb panic (copyout leaves pipe buffer repointed) | confirmed on console | Variant B: all 30 heartbeats survived, "FIX CONFIRMED". Fix is resetting the pipe after copyout. |
| Variant A: idle inherited pipe, `r0gdb_init`, resume gate as panic cause | dead (ruled out) | Early-return heartbeat with zero copyouts survived 3 s on console. |
| Offset error as panic cause (`kdata_base`) | superseded | `kdata_base=0xffffffff83fc0000` confirmed two ways (static). Four earlier 14.00 offset fixes were wrong and reverted. |
| DR-based kernel hooks (TF stepping, DR watchpoints) | dead | HV rewrites CPL0 `#DB` and guest DR writes to `#SX` (vector 30, error -22). Static analysis; consistent with on-console DR failures. |
| r0gdb kernel calls via int9 + ret into `add_rsp_iret` | confirmed on console (no-TF build, safe2/safe3) | Used for the stable base install. |
| kekcall + ShellCore patches only (`kstuff_1400_safe2.elf`) | confirmed on console | First clean install on 14.00, console survived. |
| FPKG ShellCore mount wrapper + ShellUI patcher with widened max_prot (`kstuff_1400_safe3.elf`) | confirmed on console | Full install, A53 FPKG patch installed (74/74 records), console survived. |
| mprotect fix by widening `vm_map_entry` max_prot (+0x66) | confirmed on console (Fire 12) | Required for ShellCore and ShellUI remote mprotect. |
| A53 FPKG install on 14.00 | confirmed on console (installs) | Validation rc=0 in Fire 12. Earlier "A53 is the 14.00 panic cause" verdict is superseded. |
| FPKG verifyImage hook (P1 probe + P2 return hijack) | confirmed on console | Fire 13: `DIAG GP hit`, `hijacks=1 emulated=1 last_fail=0x0`. Error moved CE-100096-6 to CE-100002-3. |
| FPKG index allocator hook (`get_xts_index` / `get_cmac_index`) | confirmed on console (Fire 16) | `gp_hits=2 emulated=2 last_fail=0x0`. Mount succeeded. |
| FPKG ClearKey unmount hook (p2clear) | confirmed on console | The first build leaked `armed` and the second launch froze. Fixed by `cc68dc8` + `a63e702` (`p2heal2`): Blue Prince launch, back out, relaunch works. |
| FPKG license / RIF ("access might need to be refreshed") | open | `SetEndTime() ret = 80e9000f`. A real expired PS Plus entitlement on the main profile shadows the fake RIF; a second profile gets past it. |
| npdrm ioctl emulation (0xC0204E0D/0E/16) | open (planned) | Ranked fix if license is not the entitlement. No trap site yet. |
| FSELF without debug registers (`KSTUFF_FSELF_P3`) | confirmed on console (`fself5`, 2026-12-21) | Always-armed poison of `auth sm sx`. Katamari booted: `native=0 deny=0 last_fail=0x0`. |
| FSELF XO-route fix (`KSTUFF_FSELF_P3_NOXO`, `kstuff_1400_prxpath.elf`) | confirmed on console (`combo3`, 2026-12-21) | Adds FSELF PAID to no-XO list. Blue Prince boots with it. |
| Blue Prince hang as FSELF P3 / XO route | confirmed cause | Four XO-capable fake FSELF modules in Blue Prince only. The NOXO fix in `combo3` cleared the hang. |
| Blue Prince hang as P2 gameplay-mount poison | dead (static + log) | P2 cannot touch gameplay mounts (two gates). Katamari's 15 savedata mounts unaffected. |
| P3 concurrency defects D1-D4 | static only | The fixes are in combo3, which booted Blue Prince; no individual fix was isolated. |
| P3 watchdog (`stuck_holds`, `strands`, 1000 ms) | static only | Combo3 counter-name bug fixed (static assert). In combo3; watchdog output not recorded. |
| KlogKernel (UELF writes P2/P3 lines into `kern.msgbuf`) | superseded by combo6 (host-tested, no console result recorded) | combo5 wrote lines on console, but to FreeBSD's msgbufp ring; `kern.msgbuf` reads Sony's PRIVLOG ring. See `swarm-KlogKernel.md`. |
| klogtail (userland `sysctl("kern.msgbuf")` streamer) | confirmed on console | Cannot panic; captured 1701+ lines on 14.00. |
| klogsrv-ps5.elf (bind :3232 under elfldr) | open | Failed to bind; cause undecided. |
| SIGILL in `SceSpZeroConfMain` (r0gdb core gadgets, 14.00 offsets) | open, on console via klogtail | `signal 4 SIGILL`, reason privileged instruction. Points at `14_00.h` core gadgets; 14.22 is not a 14.00 proxy. |
| `push_pop_all_iret` (-0xa86fa8) offset | open (static suspect) | Only unverified r0gdb gadget. Decisive check: whether copyout uses int1/push_pop_all or kekcall path. |
| Resume-gate probe (`fpkg_manager_prepare_resume_gate`) | dead (static) | Writes no kernel memory; runs before `r0gdb_init`. |
| CR0 via unverified high-region gadgets | superseded (static proposal) | Replace with resumectx entry `0xffffffff8045a5c3` (14.22). Not run. |
| DR watchpoints W1-W5 in `swarm-nondr-fself-syscallfix` | superseded (static) | Replace with non-DR primitives. Decrypt watchpoint return table off by 9 (see facts). |
| A53 14.00 MSGBUF profile as cause | static, NEEDS-DATA | Byte-identical to 13.00 values, no version gate. Not yet isolated. |
| Blue Prince PKG segment count / -35 gate | dead (static) | All FSELF data segments are 0x4000-block, plain, uncompressed; gate passes. |
| Kernel XO route on Blue Prince (HANDOFF) | confirmed failure path (on console) | No-XO PAID fix is the candidate. |
| 14.00 live kernel metadata (text/data bases) | confirmed on console | kdump v2 `.data` dump works. kdump v1 `.text` copyout panicked console. |
| 14.22 `kernel.elf` as 14.00 proxy | conflict, unresolved | See Conflicts. |

## Confirmed facts

### Firmware and kernel bases

| Item | Value | Firmware | Source state |
|---|---|---|---|
| Firmware id | `0x14000039` | 14.00 | live, on console |
| text_base (slid) | `0xffffffff96e70000` | 14.00 | live, on console |
| text_base (unslid) | `0xffffffff80210000` | 14.00 | live, on console |
| KASLR slide | `0x16c60000` | 14.00 | live, on console |
| data_base (slid) | `0xffffffff97b50000` | 14.00 | live, on console |
| DATA_BASE (unslid) | `0xffffffff80ef0000` | 14.00 | static; consistent with slid value (`0x80ef0000 + 0x16c60000 = 0x97b50000`) |
| kdata_base | `0xffffffff83fc0000` | 14.00 | static, confirmed two ways |
| `sceSblServiceMailbox` global | `K+0xDEC490` = integer 3 | 14.22 | static, not a pointer |

kdump v1 (`kernel_copyout(TEXT_BASE, buf, 0x10000)`) panicked the console on the first chunk. kdump v2 dumps `.data` in 0x1000 chunks to PC :9099. Use v2 only.

### r0gdb copyout bug and fix (confirmed on console)

- `r0gdb.c:167` (copyout) repoints the kernel `struct pipe` buffer pointer (rpipe+15) to the kernel source address and never resets it.
- A later callout dereferences it. Panic is async.
- Fix: reset pipe to empty (cnt=0) after copyout.
- Affects kstuff r0gdb only, not probe757.

### Stable build recipe

```
PS5_PAYLOAD_SDK=/tmp/ps5sdk/ps5-payload-sdk make FPKG_FW_14_PLUS=1 KSTUFF_KELF_NO_TF=1 KSTUFF_FPKG_P2=1 "FPKG_A53_LD=$PS5_PAYLOAD_SDK/bin/clang -fuse-ld=lld -Wl,--image-base=0"
```
- FSELF adds `KSTUFF_FSELF_P3=1`. SDK v0.50 lives in `/tmp` and may need re-download.
- Fire with `scripts/fire_kstuff.sh <elf> <tag>` after a cold boot. Run a klog receiver with a size guard. Unmount storms can write 400+ MB.

### Design rules (HV)

- Retail HV injects `#SX` (vector 30, error -22) for any CPL0 `#DB` (TF step or DR hit). CPL3 `#DB` is reflected normally.
- Every guest DR write (exits 0x30-0x3f) gets `#SX/-22` and is not performed. Kernel DR breakpoints cannot be armed on retail 14.xx.
- Replacements: r0gdb kernel calls via int9 + ret into `add_rsp_iret`; KELF CR3 via savectx/resumectx; UELF gadgets return via `jmp_int3` (#BP); FPKG hooks via sx lock-owner poisoning (#GP) plus return hijack.
- Kernel #GP delivery into KELF/UELF is proven on 14.00 (Fire 10). #BP (Fire 8) is proven. #DB is dead.
- UELF's generic #GP fixer ORs `0xffff` into GPRs whose top 16 bits are `0xdeb7`. New poisons must use a different tag (for example `0xdeb6`).
- TF stepping could be recovered by hooking IDT[30] with an error-code frame. Low priority.

### FPKG hooks (on console on 14.00)

| Hook | Mechanism | Lock / address | Result |
|---|---|---|---|
| P1 probe | plant owner `0xdeb6c0ffee000000` in `SblPfs:sx` | 14.00 `kdata+0x2091250` (flags 0x2330000, word +0x18 == 1 free). Same offset as 14.22 `0xffffffff82f81250`. | `DIAG GP hit rip=kdata-0x7a646 reg=12 (R13) rbx=SblPfs:sx` |
| P2 verifyImage | hijack `sx_xlock` return at `lr_verifyImage-0x1b6` (= `kdata-0xa61372`, 14.00/14.22 `0xffffffff8048ec8e`) | 14.22 `verifyImage` 0x8048eb20 | Fire 13: `hijacks=1 emulated=1 last_fail=0x0`; Fire 16: `hijacks=3 emulated=1` |
| Index allocator | `get_xts_index` / `get_cmac_index` | 14.00 `kdata+0x2821968` (word +0x18 = 1). 14.22 swarm address `kdata+0x2821978` (.bss, may be 0x10 off). 14.22 lock `0xffffffff83711978`. | Fire 16: `gp_hits=2 emulated=2 last_fail=0x0` |
| ClearKey (p2clear) | hijack ClearKey `sx_xlock` return at `clear_key_missing-0x259` (= `0x80490088`), return 0 for FD/FC pair via `clear_key_missing+0xa` | 14.22 ClearKey `0x80490040` | inner unmount clean; `armed` leaked (ArmedLeak). Fix `cc68dc8`. |
| SetKeys / verifySuperBlock | same sx lock family | 14.22 SetKeys `0x8048f720`, verifySuperBlock `0x804907f0` | static proposal |

Lock family (14.22, static): the `SblPfs:sx` lock at `0xffffffff82f81250` guards verifyImage, SetKeys, ClearKey, and verifySuperBlock.

### P2 scope (static, confirmed by log)

- nmount arms `SblPfs:sx` and kms only when `is_fpkg` and `current_fpkg_plaintext_session_pending()` both hold (`fpkg.c:2885-2890`).
- Plaintext check requires `PPRPLAIN-NOAUTH!` at sblock+0x370.
- Katamari log: 15 encrypted savedata mounts, `sbl_foreign=0 kms_foreign=0`.
- Blue Prince log: `DIAG P2 clear emulated=0 stock=1`.

### P2 relay lines

- `DIAG P2 armed= hijacks= pending= emulated= last_fail=` (verifyImage).
- `DIAG P2 clear emulated= stock=` (ClearKey).
- `DIAG P2 cleanup/life/locks` (cc68dc8).

### ArmedLeak mechanism (static, from on-console hang)

- Emulated ClearKey lets `ppr_pfs_unmount` reach `cleanup_a53io_pkg_keys`.
- A53 rejects synthetic 0xfe/0xff puts (-40). ctx+0x38/0x3c never become -1.
- Cleanup and the a53io worker sleep on each other forever.
- Fix `cc68dc8`: one-shot ctx-mutex poison writes the -1s; per-scope idempotent arming; short windows; waiter-safe restores.

### FSELF XO route (14.22 decompile, static)

- `sceSblAuthMgrIsPS5Title` (`0x8049b7d0`) computes `xo = ((w>>8)&0xf) + ((w>>20)&0xf00) - 0x101 <= 1` on dword +8.
- The 14.00 PAID fallback list at `kdata+0x20a4690` (count 10) is consulted after this check.
- XO route functions: `sceSblAuthMgrLoadMultipleBlocks` (`0x8049b420`), `sceSblAuthMgrReserveMemory` (`0x8049bc50`, cmd 0x600), `sceSblAuthMgrPinExecutableMemory` (`0x8049bca0`, cmd 0x601).
- `KSTUFF_FSELF_P3_NOXO` (`fself_p3_deny_xo()` in `src/uelf/fself.c`) writes PAID `0x3100000000000002` into the list at `lock + 0x48`, caps count at 200, sets fail bit 0x800 on error.
- Expected log: `verify xo id=2 n=11 v=0x10000101`, then `DIAG P3 xo eligible=4 listed=1 present=3` for Blue Prince.
- Build artifact: `elfldr-bootstrap/kstuff_1400_prxpath.elf`, sha256 `4ecbf3d1...`.

### Blue Prince vs Katamari (static, PkgDiff and PrxPath)

| Item | Blue Prince (PPSA25009) | Katamari (PPSA21906) |
|---|---|---|
| XO-capable fake FSELF modules | 4: `Media/Modules/PS5Util.prx`, `fakelib/libSceAgc.sprx`, `fakelib/libSceAgcDriver.sprx`, `fakelib/libScePsml.sprx`; each `w=0x10000101`, PAID `0x3100000000000002` | none |
| Blue-only files | `fakelib/libSceAgc.sprx`, `libSceAgcDriver.sprx`, `libScePsml.sprx`, `sce_sys/disc_info.dat`, `PS5AudioSpatializer.prx`, `PS5Util.prx` header type C | `libSceJobManager.prx`, `libScePfs.prx`, `cri_ware_unity.prx`, `right.sprx` (retail-encrypted `ptype=5`) |
| `param.json` | `kernel.flexibleMemorySize=1073741824`, `attribute3=4194304` | not recorded |
| FSELF structure | all 26 FSELFs: `n=12`, ELF at `0x1a0`, `ex[1]=1` | same |
| Eboot blocks | 1562 blocks = 196 calls | 1780 blocks = 223 calls |
| `FSELF_P3_MAX_BLOCKS` | 8 (`fself.c:684`) | 8 |
| SELF magic | PS4 `0x4F153D1D` on 10 of 14 files | PS5 magic on 12/13 |

Magic correlation is correlated, not shown causal. Structure parity supports "no structural P2 difference".

### Blue Prince PKG blocks (static)

- All FSELF data segments are 0x4000-block, plain, uncompressed. The -35 gate passes. Large segment counts are not a failure mode.

### P3 mailbox and klog reading (static)

- Three token buckets: ROUTINE 64 burst, 1 per 2^24 ticks; URGENT 64, 1 per 2^21; BULK 32, 1 per 2^25.
- Every line carries `#seq`, so gaps are drops.
- Line format: `kstuff-k: #<seq> t=<rdtsc>>20> <event>`.
- A `P3 <site> mailbox` with no following event implies a hang inside a SAMU call.
- `P3 sleep` with no `wake` implies an auth sm sx wedge.
- Blue Prince last events before hang: `ev 3196 segment emulated id=2`, `ev 3197-3199 multi emulated`.

### P3 defects D1-D4 (static, in Combo3 patch)

| ID | Severity | Defect | Fix |
|---|---|---|---|
| D1 | critical | A woken Giant-holding contender is misrouted, leaving the shadow WOKEN forever | route the woken contender |
| D2 | - | Stale rax/rcx lock tags after an unwind | refresh tags |
| D3 | - | Per-CPU header/context cache aliases across recycled SAMU slots | flush per-CPU cache on recycle |
| D4 | - | Return-trap give-up released without a handoff | hand off before release |

- Watchdog DIAG (Combo3): `DIAG FSELF P3 watchdog tsc_per_ms=...`, `stuck_ms=1000`, `watch_va=0x<kva>`; counters `stuck_holds` and `strands`.
- Combo3 bug fixed: `s_p3_outcome_names[]` had 5 entries for outcome 5. Names cover all 8 outcomes now, with static assert.
- Watch lines (static): `DIAG FSELF P3 watchdog tsc_per_ms=<~1.6e6..3.5e6> stuck_ms=1000 watch_va=0x<kva> (armed)`; `DIAG P3 watch stuck=0 ... strands=0 ... woken_giant=0 holder=0x...`. Printed only when the relay runs, so not while the game is foreground or after a hard hang. Failure signatures: `P3 <site> stuck id=...` (site 3 = verify, 4..6 = load/decrypt, 7..11 = x400..x700); `P3 - strand id=0 ...`; `woken_giant=N` > 0 means D1 was hit.
- Combo3 log names: `P3 watchdog stuck td=... site=... age_ms=... word=... shadow=... holds=...` and `P3 watchdog strand age_ms=... strands=...` at ages 1, 2, 4, 8 ... s; `P3 giant n=...` on every D1 hit.
- Verified OK (static, no change): shadow lost-wakeup ordering (sleepq chain lock; waker's `sx_xunlock` takes the same lock before its store of 1); `sx_xunlock` on the shadow stores 1, so shadow = 5 never happens; td_locks balanced; adaptive budget `[rbp-0x48] < 10` is per call; barrier frame confirmed; context-id drops under lock; trace ring is lossy by design.
- Residual risks (not fixed): R1 native-owner periods with `fake|4` sleepers wait for the next UELF acquisition (reported as `strand`); R2 a real-lock frame that exhausts its 10 owner reads can starve a sleeper (`heals`); R3-R4 unreachable re-fault loops; R5 a pass-through SAMU call that never returns holds the lock forever, as stock would.
- Ranked Blue Prince hang hypotheses (P3 view, [INFERENCE]): (1) not the lock protocol in the logged regime (sleeps == wakes, no handover/heal/spin, last_fail 0), so "no ping" points at a CPU/HV-level stop rather than a lost wakeup; (2) D1 during gameplay page-in under Giant, which could let a second SAMU mailbox user run concurrently with the holder; (3) a stuck pass-through (SAMU never answers a swapped verifyHeader or x4xx-x7xx call).
- Combo3 integration (static): tree `/tmp/kswarm/Combo3` (900b376 + working changes), `dist/swarm/Combo3.patch` = `git diff 1b4e0d9`, build `kstuff_1400_combo3.elf` (P2+P3+NOXO, KLOGK=1 default, sha256 `ded32b21...d9f7`). Conflicts resolved in `fself.c` trace block, `shared_area.h` (both field sets kept), `src/main.c`. NOXO `fself_p3_deny_xo` writes the IsPS5Title PAID list under the UELF-held lock; the watchdog only reads the lock word, so it does not touch that window.

### PrxPath verdict (static)

- No new SAMU entry point.

- Missing stock behaviours on no-TF: aslr_fix (ineffective on 14.x), `fix_app_wire_flag` (no-op on 14.x), mprotect max_prot skip.
- None explains a hard hang.

### KlogKernel msgbufp design (superseded; current design in `swarm-KlogKernel.md`)

- UELF writes P2/P3 event lines into `kern.msgbuf` under the msgbuf spin lock.
- Build flag `KSTUFF_KLOGK` defaults to 1 when P2 or P3 is set.
- Magic is `0x63062`. klogtail's `0x63061` is wrong.
- `msgbufp` = kdata+0x2f18a80. The 14.00 dump at that address is a DMAP pointer, not a .data struct.
- 14.22 `msgbuf_addstr` `0xffffffff80e61ad0`, `msgbuf_addchar` `0xffffffff80e61a60`, `msgbuf_reinit` `0xffffffff80e61900`.
- struct msgbuf: ptr +0x00; magic u32 +0x08 (0x063062); size +0x0c; wseq +0x10; rseq +0x14; cksum +0x18; seqmod +0x1c; lastpri +0x20; flags +0x24; mtx +0x28 (owner word +0x40, 4 = unowned).
- On 14.00 klogk self-disables: `msgbuf not found ... magic=0x63062 size=0x17fb8`.
- Every line gets a sequence number `#n` before any drop decision, so each gap in `#n` is a dropped line. Counters that can storm (`spin`, `acquired`, `copy`, `handover`, `rearm`) log only at n = 1, 2, 4, 8, ….
- Three token buckets, refilled from rdtsc [static, rates are [INFERENCE] at 1.6 GHz]: ROUTINE (burst 64, 1 per 2^24 ticks, ~95 lines/s; P3 trace, P3 lock counters, all P2 events); URGENT (burst 64, 1 per 2^21, ~760 lines/s; P3/P2 failures, P3 `denied`, nonzero verify returns, P2 heals); BULK (burst 32, 1 per 2^25, ~48 lines/s; every signed SAMU call via `mailbox`).
- Line format `kstuff-k: #<seq> t=<rdtsc>>20> <event>`; `t` is in 2^20-tick units (~0.65 ms [INFERENCE]). Only differences matter.
- Risks (static): 9 `kread8` on the msgbufp target, only on 14.00-14.23. Writes are limited to the ring, `wseq`, `cksum`, `lastpri`, `flags` and the owner word, all under the real lock. About 1-5 µs extra per event while locked. Logging results are ignored, so it cannot change P2/P3 decisions. `shared_area` grows by 136 bytes (`struct kstuff_klogk`), still within 16 KiB.
- Files (patch, static): `src/uelf/klogk.c`, `klogk.h` (new); `src/uelf/shared_area.h`; `src/uelf/fself.c`; `src/uelf/fpkg.c`; `src/core/core_main.c`; `src/main.c`; `Makefile` (`KSTUFF_KLOGK`, requires NO_TF).

### r0gdb gadget audit (static)

- kdata_base `0xffffffff83fc0000` confirmed two ways.
- `push_pop_all_iret` (-0xa86fa8) is the only residual unverified suspect.
- Resume-gate probe ruled out: `fpkg_manager_prepare_resume_gate` (`fpkg_manager.c:1225-1268`) writes no kernel memory and runs before `r0gdb_init` (`core_main.c:1599`).

### FSELF syscall-fix (static, 14.22)

| Item | Address / value | Verification |
|---|---|---|
| W1 mailbox DR0 | `0x807ad6a0` | static |
| W2 SmIsLoadable2 | `0x80540360` | static |
| W3 aslr_fix | `0x8059869a` | static |
| W4 mprotect_fix | `0x804d45dd` | static |
| W5 epilogues | `0x80540a64`, `0x80540bfc`, `0x8054132d` | [V] |
| decrypt watchpoint return | real call return `0x80540b82`, jz target `0x80540b8b` | [V]; table off by 9 (corrected above) |

- Replacement proposals (static): mprotect via per-entry `max_prot` (+0x66) widening; ASLR via data knobs `K+0x2F117F0`, `K+0xDA4064`, regmgr keys `0x78028600`/`0x78028b00` (side effects unknown [INFERENCE]).
- 14.00 cluster shifts are [INFERENCE] and unverified. Source shift table (labelled [I]): SBL `0x360`, mailbox `0x790`, mprotect `0x2f0`, aslr `0x485`, get_info `0x16f0`. W1-W4 14.00 addresses: `-0x742960`/`-0x7430f0` (mailbox), `-0x9b0000` (SmIsLoadable2), `-0x957deb` (aslr), `-0xa1bd13` (mprotect).
- Mailbox path (static, 14.22): `0x809c0610` -> `0x809c0640` -> `0x8063e6e0`; the last returns -37 when `[0x83739ff8] == 0` (14.00 dump has 1). 14.00 dump: `K+0xDEC490` holds integer 3, not a pointer.
- SBL globals (static): kva_A `K+0x20A4620` (= `0xffffff8007ab8000` in 14.00 dump), kva_B `K+0x20A4628`, pa_A `K+0x20A4630` (= `0x6bcb0000`), pa_B `K+0x20A4638`. ASLR byte `K+0xDA4064` (14.00 dump `0x17`). Mprotect `max_prot` is u16 at entry `+0x66`.
- Decrypt return-address DEF off by 9 [I]: 14.22 `-0x9af475` should be `-0x9af47e`; 14.00 `-0x9af7d5` should be `-0x9af7de`. Frame slot `frame[3]` vs `[rsp+40]` unexplained.
- Not analysed: DM and verifyHeader callers; the mdbg_call path through `aslr_fix_start`; `0x80d0f0a0`, `0x80cf4570`, `0x80811d80` (undecoded; ASLR condition is a reconstruction); why get_self_auth_info, get_sdk_compiled_version and dynlib_load_prx arm DRs (assumed same SmIsLoadable2 path).
- Per-watchpoint replacement: W4 S+D, W3 D/P and wire flag, W2 kva_A poison, W1 LS/decrypt/DM/verifyHeader, W5 disappears. Early return is not equivalent for LS. Not recommended: PTE-NX, ring pointer poison, zeroing `K+0x2849FF8`.

### FPKG (static) on 14.22 vs 14.00

- Low regions of 14.00 and 14.22 are layout-identical, not byte-identical.
- Proposed P1 probe and P2 return hijack are the same mechanism as the on-console hooks above.
- 14.00 takes `install_msgbuf` (`install_patch()` at `fpkg_manager.c:666`, branch `firmware < 0x11600000 ? install_sdbgp : install_msgbuf`), not SDBGP `WRITE_MEMORY`. Static [I] only. `fpkg_write_enable()` rejects `firmware > 0x11400000` (`fpkg_write_backend.c:154`).
- `14_22.h` SHA-256 `c2ee77…b17d`; 38 of 78 core offsets differ from `14_00.h` (static).
- The prior `fpkg-14.00-verdict.md` static sign-off on event_head, phase3/4, worker and mailbox is void (see Conflicts 6 and the worker/mailbox note below).
- `core_main()` installs r0gdb and UELF on load with unguarded writes. `relocated_worker = sceSblServiceMailbox_runtime + (worker − mailbox)`; `worker − kdata = −0x96ed80`; `event_head = 0x83bda778`; `phase3/4 = 0x804655a0/a8`; `worker_offset = 0x198`, `pending_offset = 0x1a0`, `pfs_xts/cmac = 0x474/0x478` (static).
- A53 steps (static): `read_dispatch_window` validation; `far_write` of worker blob at `worker_va 0x123608 + 0x87f00000`; `publish_data`; `invoke_backtrace`. Records apply to A53 VA ranges `[0x04e00000,0x04f00000)` and `[0x06400000,0x06500000)`.
- Worker/mailbox verdict is INCONCLUSIVE from static data, not demonstrably wrong. In 14.22, `sceSblServiceMailbox = 0x807ad6a0`; its caller `lr_verifySuperBlock` is at constant `kdata − 0xa5f574`. The mailbox offset moves `−0x7430f0 / −0x7430f0 / −0x742f50 / −0x742960` across 14.00/14.10/14.20/14.22.
- DrSenior 13.60 confirms transport and command numbers: `GET_CONF 0x01010010`, `READ_MEMORY 0x01040021`, `GET_BACKTRACE 0x01050030`, `GET_MSGBUF 0x01190201`. Read primitives are PROVEN. The 13.60 A53 ELF is a golden diff reference. DrSenior never cracked the A53 write path.

### A53 MSGBUF profile (static, NEEDS-DATA)

- 14.00 A53 MSGBUF profile (`fpkg_msgbuf_profiles.inc:34`) is byte-identical to the 13.00 values (`fpkg_msgbuf_profiles.inc:22`). The region was shifted 11.60 → 12.00 → 13.00 and copied verbatim to 14.00. It is NOT re-derived.
- `install_msgbuf` has no A53-version gate. Only `install_sdbgp` is gated (`fpkg_manager.c:631-639`).
- 14.22 mailbox difference (`+0x790`) is a real per-firmware relocation.
- Ranked suspects: (1) A53 MSGBUF profile, `fpkg_msgbuf_profiles.inc:34`; (2) UELF core offsets, e.g. `syscall_cfi_table_jmp_int3 = −0xa7e300`, shell_site `text+0x6a09b0`; (3) x86 FPKG profile, e.g. `mailbox = −0x7430f0`, `worker = −0x96ed80`, `phase3/4 = −0xa8aa60/58`, `event_head = +0x2cea778`.
- Verdict: NEEDS-DATA.
- Plan (from the source): Step 0, FPKG-off bisect and kernel msgbuf ring capture. Step 1, A53 read-only recon (`GET_CONF` build string at `+0xa8`, bounds `+0x18 = 0x31000`, `+0x28 = 0xb6000`). Step 2, x86 live offset verification via `kernel_copyout`. Step 3, fix and re-test. Step 4, A53 worker/records check.

### Summaries of the documents kept in full

- `swarm-synthesis-nondr.md`: HV `#SX` rule; Fire 11 (safe2) clean install; Fire 12 (safe3) full install with A53 FPKG patch; Fire 13 verifyImage hook; Fire 16 first fake-package mount; ClearKey and license notes. Source header cites `89be9ef` and `98751bc`.
- `fself-notf-14.00.md`: FSELF without debug registers on 14.00 (`KSTUFF_FSELF_P3`); trap point is `auth sm sx`. Blue Prince took the non-XO path (only `sbl-load-multiple`/`sbl-load-block` lines printed); the `dipsw(161)` option is rejected on retail, so that route is a dead end. fself4 (NPTXO hang) and fself5 (trace ring, `DIAG P3 hb`) are planned but results are not recorded.
- `kstuff-offset-fixes-14.00.md`: four earlier 14.00 offset fixes, rizin-checked against a 14.22 proxy. Superseded: HANDOFF says they were wrong and reverted.
- `npdrm-license-14.00.md`: FPKG license failure and a DR-free npdrm replacement. Scope `feat/14.00-no-tf` @ `b59bce2`.
- `kstuff-rik-probe-result.md`: RIK probe 2026-12-20. First `run_in_kernel` wall is `#DB`, not int9. Build `kstuff_1400_rik.elf`.

## Dead ends

- **Variant A / idle pipe primitive**: an early-return heartbeat with zero copyouts survived 3 s. The idle inherited pipe, `r0gdb_init`, and the resume gate are not the panic cause.
- **Resume gate probe**: `fpkg_manager_prepare_resume_gate` writes no kernel memory and runs before `r0gdb_init`. Ruled out statically. Bisect build `-DKSTUFF_BISECT_DISABLE_RESUME_GATE` was never run.
- **DR watchpoints (W1-W5 in the older syscall-fix plan)**: all DR use is refused by the HV. Replace with non-DR primitives.
- **TF stepping / `#DB` hooks**: rewritten to `#SX` on retail 14.xx. Dead.
- **Four 14.00 offset "fixes"**: wrong, reverted. Upstream `14_00.h` is correct.
- **A53 SDBGP path as the 14.00 FPKG blocker**: superseded. `install_msgbuf` (not SDBGP) is the 14.00 path (a53 analysis section 0). A53 install is now confirmed on console.
- **P2 hijacking gameplay mounts**: two gates prevent it. Only plaintext fPKG images with `PPRPLAIN-NOAUTH!` at sblock+0x370 are armed. Gate 1 is per-thread ShellCore scope (four GOT imports). Unmount always arms SblPfs:sx, and `fpkg_p2_emulate_clear_key` (`fpkg.c:2738`) passes real handle pairs through. kms reserves indices 0xfe/0xff/0x100. The Katamari savedata log and the Blue Prince post-exec log show no PFS mount activity, so the gameplay mount is not the hang (static + log).
- **Blue Prince PKG segment layout as hang cause**: all data segments pass the -35 gate. Dead.
- **Heavy chain `r0gdb_kmalloc` loop (`for i<0x300: r0gdb_kmalloc(0x100)`)**: on console, after the pipe fix, H1 got past the original panic; the new wall is this loop, before H3. Not a dead end yet, but blocks the heavy chain.
- **KELF/UELF `#DB` path**: dead (`#SX`).
- **p2idx pool refill before H9**: panicked because KELF's #GP entry uses TSS IST3, the same IST as r0gdb's int9 gate. Fix `b59bce2` grows and freezes the pool.
- **p2clear first build**: left `armed` at 1; second launch froze (forced power-off x2 on console). Fixed in `p2heal2`, verified on console.
- **FSELF poison-and-skip**: probably skip. AniketosHEN covers homebrew FSELF on 14.00 (proven).
- **`klogtail` as a panic source**: userland, cannot panic. Not a dead end; a working tool.

## Open questions

1. **klogk on 14.00**: does the combo6 PRIVLOG writer produce `kstuff-k:` lines in klogtail on console?
2. **FPKG license**: npdrm ioctl emulation (0xC0204E0D/0E/16) for profiles whose real entitlement shadows the fake RIF. Plan in `npdrm-license-14.00.md`.
3. **`push_pop_all_iret` (-0xa86fa8)**: does copyout use the int1/push_pop_all trampoline or the kekcall path? Decisive check still pending.
4. **A53 MSGBUF profile**: is the byte-identical 13.00 profile a cause on 14.00? Needs isolation test.
5. **Legacy fake-key fPKG and npdrm**: not done.
6. **MotoSquid report**: `a63e702` plus AniketosHEN crashes ShellUI about 6 s after Toolbox injection (`CE-108262-9`). `ceb9959` is reported fine. Not reproduced here.
7. **`klogsrv-ps5.elf` bind failure on :3232 under elfldr**: cause undecided.
8. **Heavy-chain `r0gdb_kmalloc` loop**: why does the `0x300` allocation loop stall before H3?
9. **14.22 `kernel.elf` relationship to 14.00**: see Conflicts.

## Sources

All sources are in git history at commit `d2b502e`. Show one with `git show d2b502e:<original path>`. Swarm topic files are under `14.22/kstuff-swarm/`. The rest are directly under `14.22/`. HANDOFF.md is at the repo root.

| Source | Detail left behind |
|---|---|
| `HANDOFF.md` (repo root) | 2026-12-21 status authority: branch `feat/14.00-no-tf` at `1b4e0d9`, Combo3 build, fire procedure, design rules, open items. |
| `14.22/kstuff-swarm/FIX-CONFIRMED.md` | On-console confirmation of the pipe-reset fix (Variant B, 30 heartbeats). |
| `14.22/kstuff-swarm/SWARM-SYNTHESIS.md` | Synthesis of the async panic swarm; offset hypothesis verdict. |
| `14.22/kstuff-swarm/VARIANT-A-RESULT.md` | On-console result: early-return heartbeat survived, ruling out idle pipe and resume gate. |
| `14.22/kstuff-swarm/finding-async-bisect.md` | Async-panic bisect plan, static, INCONCLUSIVE on root cause. Static trace rules out r0gdb trace gates (`r0gdb_setup` not reached before `fwver`), a cpu_switch hook, the resume-gate worker and TSS writes. Variant A (early-return heartbeat) survived 3 s on console (*10). |
| `14.22/kstuff-swarm/finding-r0gdb-gadget-audit.md` | r0gdb gadget audit: kdata_base confirmed, `push_pop_all_iret` suspect. |
| `14.22/kstuff-swarm/finding-resume-gate-probe.md` | Resume-gate probe ruled out; `fpkg_manager.c:1225-1268` and bisect define. |
| `14.22/a53-fpkg-14.00-analysis.md` | A53 analysis: MSGBUF profile (`fpkg_msgbuf_profiles.inc:34`), `install_msgbuf` path, section 0. |
| `14.22/fpkg-14.00-core-sigill-diagnosis.md` | SIGILL in r0gdb core gadgets; 38/78 core offsets differ from 14.22. |
| `14.22/fpkg-14.00-verdict.md` | Earlier static FPKG verdict (A53/SDBGP panic path); superseded. |
| `14.22/fpkg-diag-progress.md` | Progress log of FPKG diagnostics across fires. |
| `14.22/klog-capture-method.md` | klogtail capture method; contains the conflicting `.text`-identical claim for 14.22. |
| `14.22/live-14.00-kernel-metadata.md` | On-console 14.00 bases and slide `0x16c60000`; kdump v1 `.text` copyout panicked. kdump v2 was only staged in this note; a 50 MB `.data` dump was captured later. Its ".text identical" note is superseded. |
| `14.22/swarm-GameplayMounts.md` | P2 gameplay-mount scope: two gates, Katamari savedata log. |
| `14.22/swarm-KlogKernel.md` | Rewritten in `14.22/` for combo6 (PRIVLOG ring). The original msgbufp design is at `d2b502e`. |
| `14.22/swarm-P3Concurrency.md` | P3 defects D1-D4, watchdog counters, ranked hang hypotheses. |
| `14.22/swarm-PkgDiff.md` | Static only. Blue Prince vs Katamari PKG structure diff; H1 and H2. |
| `14.22/swarm-PrxPath.md` | Static only. Four XO-capable Blue Prince modules; NOXO fix build (`KSTUFF_FSELF_P3_NOXO`); PrxPath verdict; call graph. |
| `14.22/swarm-nondr-fpkg.md` | Static FPKG hook map: sx lock family, index allocator, P1/P2 plan, #GP tag collision. |
| `14.22/swarm-nondr-fself-syscallfix.md` | 14.22 addresses W1-W5; decrypt watchpoint table off by 9; non-DR replacement proposals. |
| `14.22/swarm-synthesis-nondr.md` | Kept doc: HV `#SX` rule, fires 10-16 outcomes, replacement ranking. |
| `14.22/fself-notf-14.00.md` | Kept in `14.22/`: FSELF without debug registers on 14.00; `auth sm sx` trap point; shadow-sx design; fself4/fself5 plan. |
| `14.22/kstuff-offset-fixes-14.00.md` | Kept in `14.22/`: four earlier 14.00 offset fixes; superseded and reverted. |
| `14.22/npdrm-license-14.00.md` | Kept in `14.22/`: license failure and DR-free npdrm plan; scope `b59bce2`. |
| `14.22/kstuff-rik-probe-result.md` | Kept in `14.22/`: RIK probe result, first `run_in_kernel` wall at `#DB`. |

## Conflicts (unresolved unless stated)

1. **14.22 `kernel.elf` vs 14.00**: `klog-capture-method.md` says 14.22 `kernel.elf` is `.text`-identical to 14.00 and gives unslid `DATA_BASE = 0xffffffff80ef0000`. Superseded: `.text` matches only in the low entry region (an on-console call to a 14.22 address above it panicked), and 38/78 core offsets differ. Check anything else on console or against the 14.00 `.data` dump.
2. **DIAG crash point**: earlier on console, the last marker was `IDT int1 ok` (IDT=0xffffffffc4e44300), then an async panic. A later note says `DIAG shellcore_patches n=35 ptr=200a2e360` is the last line. Both recorded; unresolved.
3. **FPKG panic cause**: earlier static verdict (A53/SDBGP path, `fpkg_manager.c:702` "A53 state may be modified; reboot is required") is superseded by the on-console A53 install success and the 14.00 `install_msgbuf` path. Later evidence wins.
4. **Offset hypothesis**: swarm verdict says not an offset bug; partly superseded by the four-offset-fix revert. Both recorded; the revert wins per HANDOFF.
5. **Source commit references**: `nondr-fpkg` header cites `89be9ef`; `npdrm-license-14.00.md` cites `b59bce2`; `swarm-synthesis-nondr.md` cites `89be9ef`/`98751bc`. HANDOFF gives `1b4e0d9` for the current branch head. Differing references; not reconciled.
6. **A53 MSGBUF profile vs 14.22 mailbox offset**: static analysis says the 14.00 profile is byte-identical to 13.00 with no version gate, while the 14.22 mailbox differs by `+0x790`. Both recorded; the 14.00 profile is NEEDS-DATA.
7. **NOXO verify value for XO-capable modules**: `swarm-PrxPath.md` (section 8) expects `verify swapped v=0xa40` (header 0x530 + meta 0x510), marked [I] by analogy. `swarm-PkgDiff.md` uses `v=0xa40` too, but PrxPath section 1a gives header sizes 0x530 (XO modules) and 0x560 (others). The eboot's `v=0xa70` = 0x560 + 0x510 fits the second. Not reconciled; check the first live `verify swapped` line.

