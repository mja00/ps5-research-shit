# Cap-62 kernel ROP, plant delivery and wake/return epilogue

This document consolidates the cap-62 kernel ROP work: a stack-frame overwrite of a parked `select()` thread that is meant to grant the WebProcess a capability bit and a ucred identity, plus the plant delivery path, the wake/return epilogue that must survive the overwrite, and the ucred recipe. The current verdict is that the plant is delivered on the console (confirmed 2026-12-18), but the console still panics on wake. The leading explanations are an unwitnessed plant write and a possible panic at a later pass, not the epilogue itself. The corrected body (`finding-jailbreak-plan-CORRECTED.md`) supersedes the earlier plan, and the shared-memory carrier has been replaced by a socketpair on the console. Several analysis claims remain static-only. Mistral-authored sources carry lower authority.

Firmware labels follow the sources: 14.00 is the retail target and the console, 14.22 is the static proxy (`14.22/kernel.elf`), and 13.60 appears only in historical references. No 14.00 kernel dumps or SPRXs exist or will be obtained; all console facts come from the console itself.

## Status

| Finding / approach | Status | Reason |
|---|---|---|
| Cap-62 park frame is `_cv_wait_sig`'s `select()` park, pristine | static only, corroborated by second static pass | `wake-fault-rank` §1 and `frame-type-mistral` §2-3 agree; no on-console frame dump |
| Zeros at `[S+0x68]` and `[S+0x70]` are legitimate | static only | r14 is a Giant count (0 when not held), r15 is a sleep-mutex cookie (0 for select's `sellck`) |
| "Non-pristine frame" hypothesis | dead | Refuted by frame identity analysis above |
| Plant delivery into the frame | confirmed on console (2026-12-18) | `fire-state-2026-12-18`: `WBUF-LANDED=YES`, `WBUF[0]` matches expected |
| Wake (return through epilogue) | open, still panics; plant delivery confirmed (`WBUF-LANDED=YES`), cause unknown. Live gaps: BODY@C never verified in a live fire (only ENTRY landed; NOWAKE `PLANTCHK` only); §6.2 DMA ENTRY-write overrun (write >0x10 bytes corrupts `[S+0x88..0xA0]`) untested live. Second frame (slide `0x498fc8f0`, `S=ca72f414`, same session): `[S+0x08]`=`[S+0x60]`=curthread (`ffffbfdd42d48d20`), `[S+0x68]`=`[S+0x70]`=0, `[S+0x30]`=`0x80e472c7`+slide | `fire-state-2026-12-18`; `wake-fault-rank` ranks #1 plant delivery unwitnessed (BODY not verified), #2 death inside pass-4 ROP (MEDIUM-HIGH, absence of evidence), #3 ENTRY overrun, #4 resume refuted. Static RE; no on-console test of the ranking |
| Epilogue restore window `[S+0x30..S+0x80]` (11 qwords) | static only, high confidence | `wake-return-epilogue-analysis` §3 and `plant-mapping-values-analysis` §1 |
| Resume target `0x80e32b24`, `RSP=S+8`, `pop rsp; ret` pivot `0x8049974a` | static only | `review-epilogue-2026-12-17`; the `0x8047af6b` start pivot is superseded (low-medium drift) |
| Deterministic kstack-cache reclaim (drain ≥160 `thr_new`, `ftruncate` to arm stale PTE, one victim) | static design, not run | `finding-reliable-jailbreak-plan` Deliverable 1; `vm_thread_new` `0xffffffff80743450`, watermark `0x80` |
| Post-fire resume (restore `[S+0x30..S+0x80]`, `RSP=S+8`, `jmp 0x80e32b24+slide`) | static design, not on console | `finding-reliable-jailbreak-plan` Deliverable 2; rejects re-park and raw `thread_exit` |
| Durable R/W (ucred recipe, then IPv6 `pktopts` self-reference) | static design, not run | `finding-reliable-jailbreak-plan` Deliverable 3; sysent nosys route rejected (CFI, XOM) |
| PLANTPROBE (BODY to `S-0x400`, ENTRY to dead slot `S-0x100`, GPU read-back of page 3) | proposal, not applied | `wake-fault-rank` §3; edits target `galberik-userland/.../dce_cap62.js` |
| `sleepq_wait_block_thread_switch` tail-jump to `mi_switch` | static only | `review-epilogue-2026-12-17` |
| Plant must not write at or above `[S+0x80]` | static only, follows from window | `review-epilogue-2026-12-17` item 2 |
| Plant upper bound: `[S+0x80]` is consumed as a return address at `ret 0x80e473ce` (→ `0x80e4710c+slide`), so a plant covering 10 qwords stops at `[S+0x78]` (DMA-buf `0x34e8..0x3530`); `[S+0x80]` (DMA-buf `0x3538`) must not be written, or use 11 qwords | static only, FAIL on window boundary as written | `review-epilogue-2026-12-17` claim 4 |
| Restore and resume run with the td lock held and IF=0 (no faulting gadget, no sleeping call, no `sti`/`cli`) | static only | `review-epilogue-2026-12-17` claim 3 |
| `pc_deadthread` branch `0x80e32b30` → reaper `0x80dbbb40` does not consume `[S+0x30]`; a missed beacon is a retry, not a failure | static only, low-probability non-determinism | `review-epilogue-2026-12-17` claim 2 |
| Page offset of the kstack frame is `0x4b8`; `0x34b8` is the DMA-buf offset, not the kstack offset | static correction | `review-epilogue-2026-12-17` claim 1 |
| `TD = *(S+0x60)` (saved r13) as thread pointer | `*(S+0x08)` applied in `dce_cap62.js:338` and fired on console 2026-12-18; wake still panics, so this is not the sole cause. `*(S+0x60)` is the suspect that was replaced | `wake-return-epilogue-analysis` §6.1 (HIGH that it is caller-dependent); `fire-state-2026-12-18` |
| Corrected cred body (TD, ucred, `+0x60 |= 1<<62`, authid, `+0x04 = 0`) | static, current | `finding-cap62-body-validate` §5, `review-unjail` §2c/2d |
| Session `0x80e4710c` (gadget list) vs `0x80e32b24` (epilogue resume) | unresolved conflict; both kept, labelled by source | `session-2026-12-14` §3, `review-epilogue-2026-12-17` |
| Authid `0x480100000000002c` | static, passes class gate | `finding-cap62-body-validate` §2; class-range gate `0x808116e0` (`(([ucred+0x58] & 0xff0f000000000000) + 0xb7ff000000000000) >> 49 == 0`) passes `0x480100000000002c`, fails `0x4800000000000010` and `0x4800000000000009`. Exact-match checkers: `0x80811820` (`0x480000000000000f`), `0x80811840` (`0x4800000000000010`), `0x80811860` (`0x4800000000000015`), `0x80811710` (`0x4800000000010003`), `0x80811e10` (`{0x4800000000000009, 0x480100000000002c}`) |
| zzb ucred recipe (`+0x58`, `+0x30=&prison0`, blanket caps) | superseded by CORRECTED | `review-unjail` §2c/2d; zzb is not on-console |
| Un-jail (`cr_prison = &prison0`) | dead, not needed | `prison0` dereference dropped in the corrected body |
| Blanket `caps[1] = 0xFFFF...` | dead | Sets `ucred+0x6f` bit `0x20`, a socket-deny term |
| Socket-deny predicate `(ucred+0x6f & 0x20) && (ucred+0x82 & 0x80)` | static | `review-unjail` §1, `addr-verify-impl` §2; suggested fix `ucred+0x82 &= ~0xC0` (not applied) |
| Single-batch rule: the whole chain must fire in one batch; a two-phase `fire_cap62` panicked, and a pass-3 split faulted (reverted) | on-console result (session 2026-12-14) | `session-2026-12-14` §2 |
| Settle: `nanosleep` 15 ms after the `thr_new` spray before the fire | on-console setting | `session-2026-12-14` §3 |
| Delayed kernel hard-lock: 3 occurrences, cause unresolved. Hypotheses: ResumeIntegrity, WriteTargetSafety, WakeReclaimHazard. Rule: fire once per objective | open, on-console | `session-2026-12-14` §8 |
| Delayed hard-lock, cred-body part: `finding-cap62-body-validate` refutes WriteTargetSafety for the cred body (no written field is a pointer; no collision with `cr_uidinfo`/`cr_ruidinfo`/`cr_prison`; `cr_ref` untouched). Source attributes the lock to resume/frame-teardown (POSTUNLOCK/MINPOST). HIGH confidence per source, static only; on-console cause still open | static | `finding-cap62-body-validate` (verdict) |
| Debug Settings write: `securityFlags` at `0xffffffff81c94064` (VA mapped RW); kernel gate `0x807adcd7`; fields `targetId=SF+0x09`, `qaFlags=SF+0x24`, `utokenFlags=SF+0x8C`; exact rcmgr bit not resolvable from `kernel.elf`; the write set was applied, but Settings visibility was never checked before the hard-lock | static offsets; visibility unverified | `session-2026-12-14` §4, §10 |
| `sc573` is `nosys` on 14.00 (`sysent[573].sy_call=0x8046daf0`); `mdbg` cmd `0x18` is read-only; an in-ROP write is the only route | static, plus on-console `nosys` | `session-2026-12-14` §5 |
| `poc_main` cannot issue syscalls (NATIVE_RETURN_ADDRESS, or the WebProcess crashes); StableRW blocked; Plan B deferred | on-console observation | `session-2026-12-14` §6 |
| pktopts R/W recipe via `IPV6_PKTINFO=46` (static offset map, dispatch landmines); the referenced writeup `agent://StableRW` is not a repo file | static, unverified | `session-2026-12-14` §7 |
| Reclaim by block-forever `select(NULL)` | static design, 3/4 KSTACK_RECLAIM_OK; kstack reclaim ~50%/run (kptrs=24) | `finding-cap62-rop` §8b. Wake from outside via shared pipe (preferred) or `thr_kill`; fire needs a cold heap (reboot). |
| Timed `select` reclaim | dead | Allocates per-thread callout that wins the freed page; RECLAIMED_ZERO 0/5 vs block-forever 3/4 (A/B by TIMED_PARK toggle) (`finding-cap62-rop` §8b) |
| Deterministic reclaim (P≈1 free→grab, `0x837C9DD0` self-check) | dead, superseded | Buddy lane is FIFO; spray+scan race with 16 candidates, `RECLAIM=192` (`review-reclaim`) |
| shm_open(SHM_ANON)+pwrite+pread plant carrier | dead on console | BATCH1 stops at C1_SAVE / SETTER_RETURN pass=1 even with RECLAIM 64→16 (`bind-free-copy` UPDATE) |
| Socketpair carrier (`socketpair` + write + read) | Recommended after shm hang; not yet applied to `dce_cap62.js` (edits blocked by automode per source). No on-console landing recorded in this source | `bind-free-copy`; reference `poc/plant_copy_v2.js` |
| Two-fd socketpair handoff for plant | dead | No memory-to-register load gadget in `native_context.targets` (`boot.js:236-245`) |
| Single-rax-fd UDP self-loopback carrier | static, `build_call_sequence` replica only | `plant-delivery-inbatch`; not on console |
| Body landing gate (`DST[0x30b8]` re-read, `BODYGATE`) | static proposal, scratch copy only; no live fire can see BODY@C in current code | `body-landing-gate`: `DST[0x30b8]` written once (`dce_cap62.js:401`) before BODY plant (`:531`); `PLANTCHK` dead under `NOWAKE=true`; `node --check` OK, not applied |
| Lean fire (single `native_sequence` via `build_call_sequence`) | static proposal, not applied | `finding-lean-fire` |
| Imperative `native_call` pass-3 batch | static proposal, not applied; pass-3 path dead end | `finding-imperative-call-fix`; session tail notes dead end |
| PCBLAND "OOM" as JS-heap exhaustion | refuted | Real cause: blocking `read(PIPEFD=9)` in park chain (`finding-pcbland-oom-fix`); fix proposed, not applied |
| PCBLAND triangulation (static) | kstack recon and CREDGROOM reach poc_main; PCBLAND with thr_new spray plus `read(9)` park dies at `TRIG_PRE pass=2` (64 and 256 threads identically) | Only the `read(PIPEFD=9)` park differs. PCBLAND plan never creates the pipe (`dce_cap62.js:322` gate). `finding-pcbland-oom-fix` §1-2. Static, HIGH confidence on the cause; fd 9 identity is INFERENCE |
| PCBLAND fix proposal (primary) | static proposal, not applied | Create an owned pipe in PCBLAND (`store_abs: [RFD, park+0x208]`) before the thr_new loop so the runtime rfd patches the park `PIPEFD` immediate in the same run. Keeps `RECLAIM=128`. Secondary (c) split pass only if the single test still hangs. `finding-pcbland-oom-fix` §3-4 |
| PCBLAND reclaim density (static) | minimum workable ~64-96 threads | `finding-pcbland-oom-fix` §3; `RECLAIM=128` kept (about 40%/fire, cited from floodwrite-primitive). Estimates from `p(N)=1-(1-f)^N`, not measured |
| Debug Settings write (securityFlags `|= 0x04`, qaFlags all-FF) | write applied, fire survived, console hard-locked before Settings checked | `session-2026-12-14` §4-5; visibility UNVERIFIED |
| Debug Settings visible after qaFlags + gate only | dead | Fresh Settings open showed nothing (`session-2026-12-14` §4-5) |
| StableRW / pktopts path via `poc_run` | blocked by depth issue | `session-2026-12-14` §6-7; conflicts with CORRECTED item 4 |
| Pktopts R/W from `poc_main` | conflict, unresolved | See Open questions |
| Kexp plan (probe722 `patch_qa_flags()`, Option A jitshm port) | plan chosen | `jailbreak-plan-kexp` |
| Cap-62 fire, fire-once discipline | on console (lesson) | `session-2026-12-14` §8: repeated reload+fire compounds hard-lock |

## Confirmed facts

Values are as stated by the sources. Firmware label in brackets. "Slide" means the runtime KASLR offset added to unslid 14.00 kernel.elf values. The 14.22 kernel.elf is the static proxy.

### Frame and addresses (on console 2026-12-18, slide `0x562EC8F0`)

| Item | Value | Source |
|---|---|---|
| Frame base `S` (runtime) | `ffffffffd711f414` | `fire-state-2026-12-18` |
| `[S+0x30]` original | `ffffffffd7133bb7` | `fire-state-2026-12-18` |
| `[S+0x80]` original | `ffffffffd71339fc` | `fire-state-2026-12-18` |
| `[S+0x28]` | `ffffff80abc97530` (= S+0x78) | `fire-state-2026-12-18` |
| WBUF landed | `WBUF-LANDED=YES`, `recvlen=0x500`, `WBUF[0]=0xffffffffd678603a` | `fire-state-2026-12-18` |
| DMA page 3 of P: `S` | `0x34b8` | `plant-mapping-values-analysis` |
| `C = S-0x400` | `0x30b8` | `plant-mapping-values-analysis` |
| `[S+0x30]` / `[S+0x80]` offsets in page | `0x34e8` / `0x3538` | `plant-mapping-values-analysis` |
| Dead-slot probe `S-0x100` | `0x3b8` | `wake-fault-rank` §3.2 |
| TD cross-check slots | `[S+0x20]` (`0x34d8`, r15), `[S+0x60]` (`0x34f8`, saved r13) | `plant-mapping-values-analysis` |
| Anchors (example boot slide `0x1FFAC8F0`, not reusable across reboots) | `pg3+0x4b8 == 0x8c45f414` (mi_switch post-call), `pg3+0x4e8 == 0x8c473bb7` (sleepq_catch_signals post-call) | `finding-cap62-rop` §8b |

Session 2026-12-14 slides: `0x17adc8f0` (20:38 boot), `0x47e6c8f0` (21:36 boot, dead). Slide relation: `slide = S - 0xffffffff80e32b24` (static `mi_switch` post-call).

### Frame layout (`_cv_wait_sig` park, static, corroborated)

| Offset | Content | Source |
|---|---|---|
| `[S+0x08]` | curthread (`= TD`) | `frame-type-mistral` §2 |
| `[S+0x20]` | r15 (equals `[S+0x58]` identity) | `frame-type-mistral` §2 |
| `[S+0x28]` | catch rbp = `S+0x78` (on console) | `fire-state-2026-12-18` |
| `[S+0x30]` | resume control cell `0x80e472c7+slide` region (restore window start) | `plant-mapping-values-analysis` §1 |
| `[S+0x38..0x48]` | `sleepq_catch_signals` locals (`sub rsp,0x18`); `[S+0x38]`, `[S+0x40]`, `[S+0x48]` dead | `wake-return-epilogue-analysis` §3 |
| `[S+0x58]` | saved r12 (cv pointer) | `frame-type-mistral` §2 |
| `[S+0x60]` | saved r13 (curthread, equals `[S+0x08]`) | `frame-type-mistral` §2 |
| `[S+0x68]` | r14 (Giant count; 0 when not held) | `frame-type-mistral` §2 |
| `[S+0x70]` | r15 (sleep-mutex unlock cookie; 0 for select sellck) | `frame-type-mistral` §2 |
| `[S+0x78]` | caller rbp = `S+0x98` (corrected; earlier note said self-pointer) | `frame-type-mistral` §1 |
| `[S+0x80]` | `0x80e4710c+slide` (catch epilogue return) | `wake-return-epilogue-analysis` |
| `[S+0x88..0xA0]` | consumed by `pop rbx; pop r14; pop rbp; ret` at `0x80e4716c-0x80e47170` | `wake-return-epilogue-analysis` §3 |
| `[S+0x98]` | `S+0xf8` (rbp chain) | `frame-type-mistral` §1 |
| `[S+0xa0]` | `0x8094c6a2+slide` (`_cv_wait_sig`); `[S+0xa0]=0` jumps to NULL | `wake-return-epilogue-analysis` §4 |
| `[S+0xf8]` | `S+0x308` (select body rbp) | `frame-type-mistral` §1 |
| `[S+0x100]` | return address `0x806f6f8d` or `0x806f7b91` (select body) | `frame-type-mistral` §1 |
| Select body saves | rbx `S+0x2e0`, r12 `S+0x2e8`, r13 `S+0x2f0`, r14 `S+0x2f8`, r15 `S+0x300`, rbp `S+0x308`, RA `S+0x310` (body `0x806f6580`, `sub rsp,0x1d8`) | `frame-type-mistral` §2 |

Note on the rbp chain: `[S+0x78]=S+0x98` is the caller rbp. Catch's own rbp is `S+0x78`. The earlier wake-return-epilogue-analysis statement that `[S+0x78]` is a self-pointer is superseded by `frame-type-mistral`.

Second select body: `0x806f7600` uses `S+0x298` for its frame (same chain shape).

### Epilogue and resume (14.00 unslid, add slide at runtime)

| Address | Role | Source |
|---|---|---|
| `0x80e32b24` | mi_switch post-call; resume target (`jmp 0x80e32b24`, `RSP=S+8`) | `review-epilogue-2026-12-17` |
| `0x80e32b4a` | pop rbx `[S+8]` | `wake-return-epilogue-analysis` §3 |
| `0x80e32b4b` | pop r12 `[S+0x10]` | same |
| `0x80e32b4d` | pop r14 `[S+0x18]` | same |
| `0x80e32b4f` | pop r15 `[S+0x20]` | same |
| `0x80e32b51` | pop rbp `[S+0x28]` | same |
| `0x80e32b52` | ret `[S+0x30]` (control cell `0x80e472c7+slide`) | same |
| `0x80e47180` | `sleepq_catch_signals` prologue (`sub rsp,0x18`, `rbp_scs = S+0x78`) | `plant-mapping-values-analysis` §1 |
| `0x80e472c7` | sleepq_catch_signals post-call | gadget list |
| `0x80e473bd` | `add rsp,0x18` | `review-epilogue-2026-12-17` |
| `0x80e473ce` | consumes `[S+0x80]` (`0x80e4710c+slide`) | `review-epilogue-2026-12-17` |
| `0x80e4716c-0x80e47170` | `pop rbx; pop r14; pop rbp; ret` (overrun path, consumes `[S+0x88..0xA0]`) | `wake-return-epilogue-analysis` §3 |
| `0x80e46fd0` | `sleepq_switch` / `sleepq_wait_block_thread_switch` (tail-jumps to mi_switch) | `review-epilogue-2026-12-17` |
| `0x80e32a30` | `mi_switch` | `plant-mapping-values-analysis` §1 |
| `0x80e47100` | `sleepq_wait_sig` | `plant-mapping-values-analysis` §1 |
| `0x8094c500` | `_cv_wait_sig` | `plant-mapping-values-analysis` §1 |
| `0x808c1db0` | `sched_switch` | `wake-return-epilogue-analysis` |
| `0x80459d60` | `cpu_switch` | `wake-return-epilogue-analysis` |
| `0x80dbbb40` | reaper (pc_deadthread branch via `gs:[0x18]`, skips `[S+0x30]`) | `review-epilogue-2026-12-17` |

Resume must use the full 64-bit `0xffffffff80e4710c+slide`. A 32-bit form caused an SMEP panic (session notes via `wake-return-epilogue-analysis`).
- Clean-resume design (`finding-cap62-rop` §7, static): rsp-relative, no baked kstack VA. Entry pivot planted at `[S+0x30..0x60]`; C body at `C=S-0x400`; resume target `0x80e4710c` with `rsp=S+0x88`, reached via `mov rsp,rbp; pop rbp; ret` (`0x80a86882`).
- Chosen disposal (`finding-cap62-rop` §8.3 #1, static): resume through the real catch_signals epilogue at `0x80e473bd` (`jmp 0x80e473bd` after `call sleepq_switch` at `0x80e472bc`). §8.4 tail sets `*(S+0x30)=0x80e472c7`, `rbp=S+0x28`, runs `0x80a86882`, then the epilogue pops and `ret`s to `0x80e4710c`. This supersedes the §7 skip-epilogue path.

### Gadgets (14.00 slide-relative; runtime = static + slide)

| Gadget | Address | Source |
|---|---|---|
| `pop rsp; ret` (pivot, chosen) | `0x8049974a` | `review-epilogue-2026-12-17` |
| start pivot (superseded, low-medium drift) | `0x8047af6b` | `review-epilogue-2026-12-17` |
| `pop rax; ret` | `0x80498da9` | `finding-cap62-rop` |
| `pop rcx; ret` | `0x804993ba` | `finding-cap62-rop` |
| `add rax,rcx; ret` | `0x80b67b0d` | `finding-cap62-rop` |
| `mov [rax+0x60],rcx; ret` | `0x8058ea87` | `finding-cap62-rop` |
| `or [rax],rcx; ret` | `0x80a19154` | `finding-cap62-rop` |
| `mov rax,[rax]; ret` | `0x8063310f` | `finding-cap62-rop` |
| `lea rax,[rsp+8]; rep ret` | `0x80459440` | `finding-cap62-rop` |
| `leave; ret` | `0x80512073` | `finding-cap62-rop` |
| `mov rsi,rax; pop rbp; sub eax,esi; ret` | `0x80a5aa36` | `finding-cap62-rop` |
| `lea rsp,[rsi+0x30]; ret` | `0x804586c9` | `finding-cap62-rop` |
| `mov rax,r15; pop rbx,r12,r14,r15,rbp; ret` | `0x804a59c3` | `finding-cap62-rop` |
| `mov rsp,rbp; pop rbp; ret` | `0x80a86882` | `finding-cap62-rop` |
| `push rax; pop rbp; ret` | `0x804bbaf6` | `finding-cap62-rop` |
| `push rax; pop rcx; ret` | `0x81ef4d7d` | `finding-cap62-rop` |
| `wk_store_rax_ret` (only store gadget in native_context) | `0x385af` | `finding-lean-fire` |

Address verification (`addr-verify-impl`, static GO): all 20 code addresses decode as claimed. The gadgets were executed by the cap-62 fire, so they are EMPIRICAL for that boot. Corrected body references no static data address (`prison0` `0x82e36fe0` dropped).

Pre-fire checklist (`addr-verify-impl`, static, proposed): slide assert against the console-measured slide; control cell check; TD cross-check `[S+0x20] == [S+0x60]`; `[S+0x80] == 0x80e4710c + slide`. Epilogue window is `[S+0x30..S+0x80]`, 11 qwords.

Explicit `r13` gadget (Correction B in `addr-verify-impl`) is outside the assigned gadget set and is redundant given the pristine `[S+0x60]` restore. Not added.

### Epilogue restore window and touch map (static, high)

- Complete restore window for `sleepq_catch_signals`' frame: `[S+0x30..S+0x80]` inclusive (11 qwords). The earlier 10-qword wording omitted `[S+0x80]`.
- Plant must not write at or above `[S+0x80]`; alternative is to clamp the highest written qword to `[S+0x78]`.
- `[S-0x50, S)` is don't-care on the wake-return path.
- `[S+0x38]`, `[S+0x40]`, `[S+0x48]` are dead locals.
- `[S+0xA0]` and `[S+0x100]` are fatal RAs above the window, reached only on ENTRY overrun.
- ENTRY has 0x58 bytes of headroom before `[S+0x88]`.
- No stack canary on the wake-return path.
- `pop rsp` lands `rsp` at `S` for the chain tail; the pivot lands at `C` by design.
- `[S+0x60]` loads r13, which is required by `_cv_wait_sig`.
- Clean-resume minimum clobber (`finding-cap62-rop` §7): `[S+0x50]`, `[S+0x58]`, `[S+0x60]` (dead rbx/r12/r13 saves). `[S+0x68..0x80]` must stay intact. No gadget set allows zero writes to `[S+0x50..0x80]` (§7.1, static).

### Plant layout (proposed for the in-batch plant; static)

| Item | Value | Source |
|---|---|---|
| BODY | 94 cells, 0x2f0 bytes, written to `C = S-0x400`; writes `[S-0x400, S-0x110)` | `body-landing-gate`, `wake-return-epilogue-analysis` §5 |
| ENTRY | 2 cells, 0x10 bytes, to `[S+0x30]`; writes `[S+0x30, S+0x40)` | same |
| BODY tail | `[S-0x400+0x2e8] = S` | `wake-return-epilogue-analysis` §4 |
| BODY samples | `C+0x000 = g(G_LEARAX)`, `C+0x008 = g(GPC)`, `C+0x010 = 0x3f8` | `wake-return-epilogue-analysis` §4 |
| Expected DST | `[S+0x60]` at `DST 0x3518`; `[S+0xA0]` at `0x3558` (`0x8094c6a2+slide`); `[S+0x88]`, `[S+0x90]`, `[S+0x98]` at `0x3540/0x3548/0x3550` | `wake-return-epilogue-analysis` §4 |
| `P+WOFF+0x30` aliases `[S+0x30]` | confirmed | `plant-mapping-values-analysis` |
| `Sval = bb(0x34e0)-0x78`, `K = 0x78`, `Cval = Sval-0x400` | derived | `plant-mapping-values-analysis` |

### Corrected cred body (current; `finding-cap62-body-validate` §5, cells `[0..26]`)

| Step | Operation | Source |
|---|---|---|
| 1 | TD = `*(S+0x08)` (applied on console 2026-12-18; wake still panics). Earlier `*(S+0x60)` was the suspect | `finding-cap62-body-validate` §5; `wake-return-epilogue-analysis` §6.1; `fire-state-2026-12-18` |
| 2 | ucred = `*(TD+0x140)` | same |
| 3 | `*(ucred+0x60) |= 1<<62` (cap-62 gate `0x80811680`, `shr 0x3e` on `[rdi+0x60]`). Second cap qword `ucred+0x68` bit 57 is tested at `0x80811e40` (`shr 0x39`) and is not set by the minimal body. Full-cap write (`0xFFFFFFFFFFFFFFFF` into `+0x60`/`+0x68`) NOT recommended (`review-unjail`: FAIL). `cr_prison` (`+0x30`) is a pointer: do not write unless jail escape is needed | `finding-cap62-body-validate` §5; static |
| 4 | `*(ucred+0x58) = 0x480100000000002c` (authid; class gate `0x808116e0`) | `finding-cap62-body-validate` §2 |
| 5 | `*(ucred+0x04) = 0` | same |

No `cr_prison` write, no `prison0` dereference, no blanket `caps[1]`.

### Ucred and kernel offsets

| Item | Value | Source |
|---|---|---|
| `td_ucred` | `td+0x140` (`sys_getuid` `0xffffffff804b0cb0`) | `zzb-ucred-recipe`, `finding-cap62-body-validate` |
| `p_ucred` | `proc+0x40` | `zzb-ucred-recipe` |
| `td_proc` | `td+0x08` | `zzb-ucred-recipe` |
| `cr_uid` / `cr_ruid` / `cr_svuid` / `cr_prison` | `+0x04` / `+0x08` / `+0x0c` / `+0x30` | `zzb-ucred-recipe` |
| `cap[1]` | `+0x68`; bit 57 gate `0x80811e40` | `finding-cap62-rop` |
| Socket-deny gates | `ucred+0x6f & 0x20` and `ucred+0x82 & 0x80` via `0x80811c30` | `review-unjail` §1, `addr-verify-impl` §2 |
| Class gate | `[ucred+0x58] & 0xff0f000000000000`; then `+0xb7ff000000000000`; `>>49 == 0` | `finding-cap62-body-validate` §2 |
| Reclaim | `vm_thread_new 0x80743450`; `kstack_pages [0x81d13f98]=1`; watermark `[0x81d11d40]=0x80`; counter `[0x837c9dd0]=0` (static image; total allocated kstacks, live plus cached, not cache occupancy; only its FRESH-path writer and DISPOSE writer touch it) | `finding-cap62-rop`, `review-reclaim` §1.1 |
| Buddy insert / alloc head | `0x8081ddc7` / `0x8081df8b` (FIFO) | `review-reclaim` |
| `vm_page_alloc_container_pindex` lock | `0x83fc1718` | `review-reclaim` |
| Batch-free gate | `0x83b43d5c` = 0 | `review-reclaim` |

### Harness constants

| Item | Value | Source |
|---|---|---|
| `thr_param` size | 0x68 bytes | `finding-cap62-rop` |
| `thr_new` | `sc(0x1c7,[dtp,0x68])` (`dce_cap62.js:491`) | `finding-cap62-rop` |
| `DRAIN_N` | 160 (`dce_cap62.js:473`) | `review-reclaim` |
| Reclaim race | `RECLAIM=192`, `ReclaimRace` (`dce_cap62.js:20,22`) | `review-reclaim` |
| `build_call_sequence` | `rop.js:24`; `sc()` at `rop.js:30-110`; ends with `pop_rsp c1; ret` (`rop.js:140`) | `finding-imperative-call-fix`, `plant-delivery-inbatch` |
| Pass-3 insertion point | `boot.js:356-403` | `finding-imperative-call-fix` |
| Native target list | `native_context.targets` `boot.js:228-246`; no bulk copy gadget | `plant-delivery-inbatch` |
| Body landing read | `dce_cap62.js:401` (BATCH1); BODY plant `:531` (pass 4); `PLANTCHK` `:641-647` NOWAKE-gated, dead | `body-landing-gate` |
| Socketpair plant reference | `poc/plant_copy_v2.js` (`node --check` clean) | `bind-free-copy` |
| `poc_copy_setup` hook | applied in `native/boot.js`, inert until the function exists | `bind-free-copy` |

### Debug Settings (14.22 VA; static design, console partial)

| Item | Value | Source |
|---|---|---|
| securityFlags VA | `0xffffffff81c94064` | `session-2026-12-14` §4 |
| Gate | `*(SF+0x00) & 0x04` | same |
| qaFlags | `SF+0x24` (128-bit) | same |
| targetId | `SF+0x09` (suggested `0x82`) | same |
| utokenFlags | `SF+0x8C` | same |
| Kexp target values | security `|= 0x14`, target `= 0x82`, qa `|= 0x10300`, utoken `|= 1` | `jailbreak-plan-kexp` |
| sc573 | nosys on 14.00 (`sysent[573]=0x8046daf0`) | `session-2026-12-14` §5 |

### Console fire results (2026-12-18)

- Plant delivery confirmed: `WBUF-LANDED=YES`, `recvlen=0x500`, `WBUF[0]` as above.
- Wake still panics. `[S+0x68]` and `[S+0x70]` read zero (expected per frame identity, not a failure signal).
- Debug Settings write set applied, fire survived (beacons seen), console hard-locked before Settings could be checked.

### Static findings from `wake-return-epilogue-mistral.md` (static-only, not on-console)
- `[S+0x30..S+0x80]` is not the full wake-return frame. The normal select wake also reads `[S+0x00..S+0x28]` below the window and `[S+0x88..S+0x578]` above it.
- Canary checks on the normal C return path: `[S+0x2d8]` (kern_select, check 0xffffffff806f73f0..0x806f73f8, fail call 0xffffffff80909b60 at 0x806f74ca); `[S+0x328]` (sys_select_copyin_args, check 0x806f755d..0x806f7565); `[S+0x438]` (native dispatcher, check 0x805f89ca..0x805f89d8).
- Assembly `sysretq` trapframe reads span `[S+0x500..S+0x578]`. User RIP `[S+0x560]`, user RFLAGS `[S+0x570]`, user RSP `[S+0x578]`.
- Current plant write spans (static count of `dce_cap62.js`: ENTRY length 2, BODY length 94): ENTRY DMA `P+WOFF+0x30`, 0x10 bytes (`[S+0x30..S+0x3f]`); BODY DMA `P+WOFF-0x400`, 0x2f0 bytes (`[S-0x400..S-0x111]`); StableEpilogue ROP 11 qwords (`[S+0x30..S+0x87]`).
- `nr=12` in the beacon is a placeholder count, not 12 restored qwords: ten SAVEDk (k=0,1,3..10) plus SVA_MAGIC and SVA_M30_MAGIC; eleven GST writes because k=2 is the skipped `0xc0de` marker.
- The CLEAN gate checks only `nc!=0 && nr!=0`, not exact `nc==1 && nr==12`, and checks only `[S]` and `[S+0x80]`.
- Proposed stronger frame-validation chain (not applied): `[S+0x28]=S+0x78`, `[S+0x78]=S+0x98`, `[S+0x98]=S+0xf8`, `[S+0xf8]=S+0x308`, `[S+0x308]=S+0x358`, `[S+0x358]=S+0x468`; return-address slots `[S+0x30]`, `[S+0x80]`, `[S+0xa0]`, `[S+0x100]`, `[S+0x310]`, `[S+0x360]`, `[S+0x470]`; `[S+0x60]=TD`; canaries `[S+0x2d8]`, `[S+0x328]`, `[S+0x438]`.
- Static conclusion: for this panic, inspect reclaim/frame integrity and plant mapping rather than lengthening the restore.
- Conflicts recorded, not resolved: TD source `*(S+0x60)` (mistral) vs `*(S+0x08)` (other analysis source); wake panic location (see `wake-fault-rank` section 2); WBUF[1] patch and ENTRY-before-BODY ordering; `munmap` at BATCH3 tail; pktopts reachability (CORRECTED item 4 here vs `session-2026-12-14` section 6); socket-deny fix `ucred+0x82 &= ~0xC0` not applied.

### Static findings from `plant-mapping-values-analysis.md` (static-only, not on-console)
- Verdict, high confidence (static proof): `P+WOFF+0x30` maps exactly to `[S+0x30]`.
- Verdict, high confidence: `Sval = bb(0x34e0)-0x78`, `Cval = Sval-0x400`, `SAVED_k = bb(0x34e8+8k)` for k=0..10, with K=0x78 and the 11-slot window.
- Frame chain: mi_switch `0xffffffff80e32a30` with `[S]=0x80e32b24`; `[S+0x30]=0x80e472c7` (sleepq_catch_signals `0xffffffff80e47180`); `[S+0x80]=0x80e4710c` (sleepq_wait_sig `0xffffffff80e47100`); `rbp_scs=S+0x78`.
- `*(S+0x60)` is curthread: r13 = curthread at `0x8094c6a2`'s predecessor (`mov r13, gs:[0]` at `0x8094c511`, in the `seltdwait`/`kern_select` prologue `0xffffffff8094c500`), saved to `[S+0x60]` across `sleepq_wait_sig` (`0x8094c69d → 0x80e47100`). `finding-cap62-body-validate` §1c and §5 support the current absolute `*(S+0x60)` read, and `[curthread+0x140]` (td_ucred) is witnessed at `0xffffffff80d554a9` and `route_output @0x80d0ab58`. This is the static basis for the TD-slot conflict above; it is not reconciled with `*(S+0x08)`. Static only.
- Gadgets verified statically: G_POPRSP `0x8049974a`, G_LEARAX `0x80459440`, GST `0x8058ea87`.
- Stale prose: the WOFF note says "page3 +0x4b8" and `0x8c45f414`. Those assume 4 KiB pages and an older boot's slide. The code uses 16 KiB pages, where the constant is `0x34b8`. The constant is correct; the prose is stale.
- Residual panic suspects. These are ranked hypotheses from the source, NOT observations:
  - S1: WBUF[1] patch is never verified (only WBUF[0] and COPYLEN are checked). Proposed: assert WBUF[1] !== C_MAGIC.
  - S2: frame image may be up to two passes stale at plant time. Proposed: re-read in BATCH3 before iocW.
  - S3: ENTRY (iocW) is written before BODY (iocW2). Proposed: swap the order.
  - S4: `munmap(P, SZ)` at the BATCH3 tail. Proposed: drop it for one diagnostic fire. See the munmap conflict above.
  - S5: the gate checks frame shape, not the sleep path. Proposed extra invariants at DST+0x3558, +0x3550, +0x3518.
- Source's recommended next step: add the WBUF[1] assertion, swap iocW/iocW2, then re-fire. Not applied; no on-console result exists for it.
### Static findings from `plant-mapping-values-mistral.md` (static-only, not on-console)
- Offsets re-verified statically: `P+WOFF+0x30` = `[S+0x30]`; `Sval = bb(0x34e0)-0x78`; `Cval = Sval-0x400`; SAVED k=0..10 at DST `0x34e8+8k`. Pivot chain: ENTRY `pop rsp` consumes `[S+0x38]=C`; BODY's final pivot consumes `SVA_MAGIC=S`, sets `[S]=0x80e32b24+slide`, leaving `rsp=S+8`. Epilogue `0x80e473bd` ends the window inclusively at `[S+0x80]`.
- Address note: `G_POPRSP = 0xffffffff8049974a`. The name `0x80e4603a` is wrong for G_POPRSP; 14.22 decodes it as `adc ecx,ebp`.
- Restore template deviation (static): the BODY template writes 10 of the 11 window qwords. `k=2` (`[S+0x40]`) is `0xC0DE`, not the pristine value, so `restores=12` is 10 SAVED + SVA_M30 + SVA, with `nc=1` counted separately. The spec says restore all 11. The `0xC0DE` qword is not popped on the observed path (`add rsp,0x18` at `0x80e473c0` skips `[S+0x38..S+0x48]`), so this is not the panic mechanism. Strict fix (not applied): write `SAVED_BASE|2` at k=2 and expect `nr=13`.
- Verification bug (static, not applied): `poc_main` lines 610 and 616 expect ENTRY[0] = `G_LEARAX+SLIDE`. ENTRY[0] is `G_POPRSP`; `poc_wbuf_verify` (504-505) is correct. Proposed: change both expectations to `G_POPRSP+SLIDE`. `BODY0=G_LEARAX` stays correct.
- Stale diagnostics (static): BATCH3 submits only `iocW/iocW2` (P writes) and never refreshes DST. HITGATE/PLANTCHK compare `bb(0x34e8)` and `bb(0x30b8)` against a BATCH1 capture, so they cannot prove CMDW/CMDW2 landed. Proposed: a fresh `src=P, dst=DST, size=DMALEN` read after `iocW/iocW2` and GPU settlement, then compare to the patched WBUF image. Until that exists, these are stale-capture diagnostics, not plant verification.
- Gate hardening (proposed, not applied): require `[S+0x30] === 0x80e472c7+slide` in the CLEAN gate, and require exact `nc===1 && nr===12` (or 13 after the k2 fix). Current gate passes on `nc!=0 && nr!=0` and checks only `[S]` and `[S+0x80]`. Read back every patched WBUF qword before submission.
- Bottom line (static): do not move WOFF or change the SAVED endpoint; the offsets check out. The next useful evidence is a fresh post-plant P->DST readback.
### Static findings from `plant-delivery-inbatch-2026-12-17.md` (static-only, node-checked, not on console)
- Two-fd socketpair handoff is a dead end: the native builder has no memory-to-register load gadget in `native_context.targets` (`native/boot.js:236-245`; `native/rop.js:40`). Not needed.
- Proposed in-batch carrier: single-rax-fd UDP self-loopback. `socket(AF_INET, SOCK_DGRAM, 0)` with `{socket:true}`, then `bind`, `sendto`, and `recvfrom` (`SYS_RECVFROM=0x1d`, `MSG_DONTWAIT_F=0x80`, `CPORT=0xBEEF`) with `{fd:true}`. `recvfrom` carries `store_abs:[COPYLEN]`. Builder check: dependents `[3,4,5]`; arg immediates at offsets `0x210`, `0x2a0`, `0x330`.
- Proposed edit A (not applied): neutralize `poc_copy_setup` in `dce_cap62.js` (~92): `if (!DOFIRE) return;` becomes `return;`.
- Proposed edit B (not applied): replace the copy block (`dce_cap62.js` ~177-187) with the 4-call UDP carrier. Batch delta +2 calls, +45 words, +360 B; span `ROP_LIMIT-ROP_H = 0xf800`.
- Source's status claim: the current fire chain passed on console (FIRE BATCH2 proven). The UDP carrier is untested on console. Only node checks exist (`/tmp/copyblock_check.js`, `/tmp/seqsim.js`); the source ran no builds.
- Source's next step: a `FORCELEAK=true` dry run, then a `FORCELEAK=false` fire. The BATCH2 gate reads `COPYLEN==0x500`.
### Static findings from `wake-return-epilogue-analysis.md` (static-only, except where marked)
- Whole region `[S-0x50, S)` is don't-care on the wake-return path. Only `[S-0x68, S-0x48)` matters, as scratch for post-resume code. Static.
- Window `[S+0x30..S+0x80]` (11 qwords) is exactly `sleepq_catch_signals`' frame: 3 locals, 6 saved registers, return address. Nothing is missing at either edge. A missing-restore bug is refuted as the panic cause. Static.
- Above the window, `sleepq_wait_sig` sits at `[S+0x88..S+0x98]`, with its return address at `[S+0xA0]` = `0x8094c6a2+slide`. These slots are unrestored but live. They are safe only while the ENTRY write is at most 0x58 bytes. The first fatal slot is `[S+0x88]` at +0x58. Static.
- No stack canary on this path. The `gs:0x28` uses are cputick accounting before `call sched_switch`. Static.
- Plant geometry: ENTRY 2 cells = 0x10 bytes at `[S+0x30..S+0x40)`. BODY 94 cells = 0x2F0 bytes at `[S-0x400, S-0x110)`. Margin 0xA8. A 0x400-rounded BODY write ends exactly at S and survives; a 0x500-rounded write is fatal. Static.
- Gadgets byte-verified in 14.22 `.text`: `0x804993ba` pop rcx;ret; `0x80b67b0d` add rax,rcx;ret; `0x8063310f` mov rax,[rax];ret; `0x80a19154` or [rax],rcx;ret; `0x8058ea87` mov [rax+0x60],rcx;ret; `0x80459440` lea rax,[rsp+8];rep ret; `0x8049974a` pop rsp;ret; `0x80498da9` pop rax;ret. Static.
- On-console fire log, slide `0x562ec8f0` (the source's §2.1, values copied as logged): `gate=CLEAN|S=ffffffffd711f414` matches `[S]` = `0x80e32b24`; `[S+0x30]orig=ffffffffd7133bb7` matches `0x80e472c7`; `[S+0x80]orig=ffffffffd71339fc` matches `0x80e4710c`; `[S+0x28]=ffffff80abc97530` = `S+0x78`, consistent with `rbp_scs`. The frame model is confirmed on-console by these values.
- TD slot conflict, recorded not resolved: the source's §6.1 ranks `TD = *(S+0x60)` as the highest-value suspect. `[S+0x60]` is saved r13 via `_cv_wait_sig` (`0x8094c500`), so it is caller-dependent. `_sleep` (`0x80e1e050`) passes an integer priority in r13, which makes `[S+0x60]` a small integer there. A wrong caller would fault the body's first `mov rax,[rax]` with IF=0 while holding the spin lock. This is a static hypothesis, not observed. The other analysis source and this source's proposed fix use `*(S+0x08)` instead.
- Proposed fix, not applied: take TD from `[S+0x08]`, which the source claims is curthread for any caller. This is a one-cell change: replace the first `GPC 0x450n` with `GPC 0x3f8n`, making rax = S+0x08.
- Proposed NOWAKE dry run, not fired: beacon `[S+0xA0]` at DST 0x3558 (expect `0x8094c6a2+slide`); `[S+0x60]` at DST 0x3518 (expect a kernel heap pointer); `[S+0x88]`, `[S+0x90]`, `[S+0x98]` at DST 0x3540, 0x3548, 0x3550 (expect unchanged). No on-console result exists.

### Static findings from `review-unjail-2026-12-17.md` (static-only, nothing fired)
- Un-jail (`cr_prison=&prison0`) as a sandbox lift is FAIL. The socket/network gate is capability/attribute-based, not prison-based.
- `kern_socket` @`0x80738910` calls predicate `0x80e63080`, which wraps `0x80811c30`. Deny iff `(ucred+0x6f & 0x20) && (ucred+0x82 & 0x80)`. Sibling predicates: `0x80811c50` (`+0x6f&0x40`, `+0x82&0x80`), `0x80811c70` (`+0x6f&0x20`, `+0x82&0x40`), `0x80811c90` (`+0x6f&0x40`, `+0x82&0x40`).
- The pktopts path is reachable without un-jail: IPv6 `socket` and `setsockopt(PKTINFO)` have no `priv_check` on that path. Suggested order: kR/W, then leak, then self-reference, then optional un-jail. This bears on the CORRECTED pktopts item and is unresolved against `session-2026-12-14` §6.
- Network-lift option (not applied): `ucred+0x82 &= ~0xC0`. The recipe's `ucred+0x80 |= (1<<24)|(1<<25)` writes bits 24/25 (byte `+0x83`), which these gates never read.
- Recipe authid `0x4800000000000010` is FAIL: it fails class gate `0x808116e0`. Correct value `0x480100000000002c` (matches `finding-cap62-body-validate.md` §2 and `dce_cap62.js`).
- Recipe `caps[1]=0xFFFFFFFFFFFFFFFF` is FAIL (regression risk): it sets `ucred+0x6f` bit `0x20` and can newly deny network ops. Keep the minimal `OR 1<<62` into `ucred+0x60`.
- Caveats (static): `cr_uid`/`cr_ruid` offsets are canonical FreeBSD plus ZZB, not witnessed in-kernel here. Per-thread `td_ucred` elevation is transient; a persistent primitive needs a global write (securityFlags), orthogonal to this validation.
- Offsets PASS: `td+0x140` (td_ucred), `proc+0x40` (p_ucred), `td+0x08` (td_proc), `cr_uid +0x04`, `cr_ruid +0x08`, `cr_prison +0x30`, cap-62 `+0x60` bit 62, authid `+0x58`.
- Pktopts PASS: `inpcb+0x120` = outputopts; `pktopts+0x10` = `ip6po_pktinfo`; 20-byte size; byte0 `0xFF` gives EINVAL; all-zero clears.
- Harness note appears stale: `native/boot.js` (≈L455) says `native_syscall` works in `poc_main`, not `poc_run`. The plan's stated blocker needs re-checking.
- Gadgets PASS (delta-0): `0x80e32b24`, `0x80e32b4a–52`, GST `0x8058ea87`, G_POPRAX `0x80498da9`, G_LEARAX `0x80459440`, G_PIVOT `0x804586c9`, G_RESUME `0x80a86882`. The plan's "GPC pop rcx" is absent. The harness uses `G_POPRAX` plus `G_RAXRCX 0x81ef4d7d`; confirm that gadget is executable.
- Data addresses UNVERIFIED (14.22 DB, not leak-confirmed): `prison0 0x82e36fe0` (critical), `kstack_cache_head 0x837C9DC8`, mtx `0x837C9DC0`, live-cnt `0x837C9DD0`, watermark `0x81D11D40`, `kstack_pages 0x81D13F98`, sysent `0x810aa950`. The team already hit a 14.22 vs 14.00 `.rodata` mismatch (`SLEEP_WMESG 0x814cebe3`).
- Epilogue resume: stack/RSP is byte-faithful, but r13 is NOT restored, and `kern_select` uses `[r13+0x08]`/`[r13+0xec]` after sleep. Hard-lock risk. Proposed fix: restore r13 from `[S+0x60]` before `jmp 0x80e32b24`, or prove the body never writes r13. Not applied.
- Fix list from this review (none applied): (1) drop un-jail from the one-shot; (2) authid to `0x480100000000002c`; (3) no blanket caps; (4) guarantee r13=TD at resume; (5) reverse ordering; (6) leak-verify data addresses, `prison0` first; (7) correct the harness note.

### Static findings from `finding-imperative-call-fix.md` (static-only, not on-console)
- Scope: galberik-userland WebKit harness, 14.00 probe fork. Files: `src/native/call.js`, `src/native/rop.js`, `src/native/boot.js`, `src/main.js`, `src/core.js`, `src/userland.js`, `src/poc/dce_cap62.js`, `src/poc/payload.js`.
- Verdict claimed by the source: imperative `native_call` is not reliably fixable. It fires the controlled call twice (capture trigger, then call trigger), each through heavy re-arm (`arm_stage`: `setLineDash(FAKE_PROPERTIES)`, `configure_map_face`, `target.family=`, `pack_callback_graph`). Re-arm works only while boot-time heap grooming is intact.
- Failure modes in `poc_run`: `STACK_CAPTURE_NOT_EXECUTED`, `NATIVE_RETURN_ADDRESS`. Older build: `CAPTURE_RETRY_EXHAUSTED`. Refs: `src/poc/reach_sweep.js:3`, `14.22/finding-gpu-exec-CONFIRMED.md:92-93`.
- Forced slot `c1` in `poc_main`: a stale-frame return crash is claimed (static claim).
- Proposed pass-3 batch in `src/native/boot.js` (about 4 edits, not applied): loop bound 4 when `poc_run2` exists; results to `RESULT_OFF2 = RESULT_OFF + 0x1000` (0x15000); beacons `POC2 ret=…` / `POC2 not executed`. Dispatch count ≥3 proven; a 4th is `[INFERENCE]`. Unverified on console.
- Fallback proposed (not applied): 5 passes with re-capture verify before pivot 2.
- Conflict, unresolved: the source proposes pass-3; lines 259-260 of this doc record that path as a dead end ("do NOT redeploy"). Do not redeploy without reconciliation.

### Static findings from `finding-lean-fire.md` (static-only, not on-console)
- Scope: drop-in change to `galberik-userland/document/en/ps5/src/poc/dce_cap62.js`. The source says not to touch core `native/*.js`.
- Claim: OOM is driven by the count of `native_call`s (each runs the font pipeline twice plus `arm_stage`). Empirically the WebProcess dies after about 3. `fire_cap62` issues 31.
- Proposed fix (not applied): a new `native_sequence(calls)` in payload scope using `build_call_sequence` (`rop.js:24`) for one ROP chain and one trigger. `fire_cap62` becomes one plan: 2 WBUF pivot/chain writes, a 16-qword chain via `st()`, 2 CMDW DMA_DATA packets, `open /dev/gc`, 2 `ioctl` submits, `write(wfd)`, `nanosleep`. Claimed count 31→1 heavy trigger.
- Source §2: no bulk-copy gadget exists; only `wk_store_rax_ret = 0x385af` is in the offsets table. The memcpy-based option is rejected.
- Source §5 fallback (not applied): `readv` pipe copy with 8 `native_call`s (or 7).
- Premise not checked here: the proposal assumes a `poc_run`-style single-trigger plan survives in `poc_main` (boot-pass precedent, `boot.js:380-394`). This doc's own account of the OOM and the 3-call ceiling has not been reconciled with it.
- Unverified on console. Fire beacons: `FIRE` `enter`, `armed(seq)`, `survived seq`. Failure: `SEQ_*` errors. Sanity gate in the code: `S` must be a kernel `.text` return address with slide match `0x80e32b24` (`0x34b8`) and sleepq return address `0x80e472c7` (`0x34e8`).

## Dead ends

- **Deterministic reclaim with P≈1 free→grab and `0x837C9DD0` self-check.** Rejected: buddy lane is FIFO. Replaced with spray+scan race (`review-reclaim`, `finding-reliable-jailbreak-plan` superseded). The `0x837C9DD0` self-check is also not actionable: the counter is total kstacks, not cache occupancy, the static fire batch has no runtime branch, and a GPU-DMA read reaches only frame F, not arbitrary KVA (`review-reclaim` §1.1, Q3).
- **Timed `select()` for the park.** The timed select allocates a per-thread callout that wins the freed page, so the reclaim misses. Use block-forever `select(NULL)`, woken from outside via a shared pipe write (`finding-cap62-rop` §8b).
- **Skip-the-epilogue resume.** Crashed: r12/r13/r14/r15 not restored; `seltdwait` `0x8094c500` dereferences r13/r12, causing a hard lock (`finding-cap62-rop` §8). Superseded by full normal return through the catch_signals epilogue `0x80e473bd`.
- **Re-park with `_sleep` forever (no unlock).** Hangs: the woken thread still owns the td_lock spin mutex. Unlock is `call 0x806d03f0` at `0x80e4715e` (`finding-cap62-rop` §8).
- **Start pivot `0x8047af6b`.** Low-medium drift; superseded by `pop rsp; ret` `0x8049974a` (`review-epilogue`).
- **`mov rsp,rbp; pop rbp; ret 0x80a86882` as the pivot.** Not chosen (`review-epilogue`).
- **zzb ucred recipe as written.** Conflicts with CORRECTED on `ucred+0x58`, `+0x30=&prison0`, and blanket caps. Superseded (`review-unjail` §2c/2d).
- **Blanket `caps[1] = 0xFFFF...`.** Sets `ucred+0x6f` bit `0x20`, a socket-deny term (`review-unjail`).
- **Authid `0x4800000000000010` (zzb).** Fails class gate `0x808116e0` (`finding-cap62-body-validate` §2).
- **Un-jail (`cr_prison = &prison0`).** Not needed; dropped (`review-unjail`).
- **Cap-62 "non-pristine frame" explanation for the wake panic.** Refuted; zeros at `[S+0x68]`/`[S+0x70]` are legitimate (`wake-fault-rank` §1, `frame-type-mistral`).
- **Two-fd socketpair handoff for plant.** No memory→register load gadget in `native_context.targets` (`plant-delivery-inbatch`).
- **shm_open(SHM_ANON)+pwrite+pread carrier.** Hangs on console at BATCH1 C1_SAVE / SETTER_RETURN pass=1, even with RECLAIM 64→16 (`bind-free-copy` UPDATE). The earlier static claim that shm fo_read/fo_write were synchronous is superseded.
- **Pass-3 gated fire (`dce_cap62.pass3-gated-fire.js` + `boot.pass3.js`).** Recorded dead end; do NOT redeploy (`finding-imperative-call-fix`, session tail).
- **Imperative `native_call` from `poc_run` or `poc_main`.** Fails in `poc_run` (`STACK_CAPTURE_NOT_EXECUTED`, `NATIVE_RETURN_ADDRESS`) and `poc_main` (stale-frame return). Works only in the boot groom window through heavy `arm_stage` re-arm (`finding-imperative-call-fix`).
- **`thr_new` in the same batch as fire.** Hangs at pass=2 (`dce_cap62.js:22`, TRIG_PRE) (`session-2026-12-14` §8).
- **Repeated reload+fire.** Compounds into a hard-lock; fire once per objective (`session-2026-12-14` §8).
- **PCBLAND plan "OOM" fix as JS-heap exhaustion.** Refuted; WebProcess dies from blocking `read(PIPEFD=9)` in the park chain (`finding-pcbland-oom-fix`). PCBLAND plan never creates the pipe (`dce_cap62.js:322` gate excludes PCBLAND).
- **`thread_unlock`-free re-park loop.** See above.
- **Debug Settings visible from qaFlags + gate only.** Fresh Settings open showed nothing (`session-2026-12-14` §4-5).
- **StableRW / pktopts via `poc_run`.** Blocked by depth issue (`session-2026-12-14` §6-7).
- **sc573 as Debug Settings hook on 14.00.** nosys (`session-2026-12-14` §5).
- **Lean fire bulk-copy gadget.** Absent from `native_context.targets`; only `wk_store_rax_ret = 0x385af` (`finding-lean-fire`).

## Open questions

1. **`TD` source.** Current body uses `TD = *(S+0x60)` (saved r13). `wake-return-epilogue-analysis` §6.1 (HIGH) says this is caller-dependent: for `_sleep` it is a priority int. Proposed `TD = *(S+0x08)` via one `GPC` cell change (`0x450n` → `0x3f8n`). Not applied and not verified on console. Unresolved.
2. **Wake panic location.** `wake-fault-rank` §2 ranks: #1 plant delivery unwitnessed (no GPU read after plant); #2 panic may be at pass-4 plant submit, not the wake (medium-high, absence of evidence); #3 ENTRY DMA overrun (low-medium); #4 epilogue fault (low, largely refuted). Unresolved; `TRIG_PRE pass=4` / `TRIG_DONE pass=4` log grep is the proposed narrowing.
3. **WBUF[1] patch.** `poc_wbuf_verify` checks only WBUF[0] and COPYLEN (plant-mapping S1). Not witnessed. Proposed assertion `WBUF[1] !== C_MAGIC`. Not applied.
4. **ENTRY-before-BODY ordering.** S3: ENTRY (`iocW`) is written before BODY (`iocW2`). Proposed swap; not verified.
5. **BATCH1 frame image staleness at BATCH3 plant time (S2).** Proposed in-batch re-read; not applied.
6. **`munmap(P,SZ)` at BATCH3 tail (S4).** May panic before DIAG is read. Proposed dropping it for one fire. Conflicts with the standing rule at `finding-gpu-exec-CONFIRMED.md:135`. Unresolved.
7. **Frame gate checks shape only (S5).** Three invariants proposed on `[S+0xA0]`, `[S+0x98]`, `[S+0x60]`. Not applied.
8. **Body landing (BODY@C inertness).** The lone BODY@C inertness claim is reasoned, not measured (`body-landing-gate`).
9. **`host.log` BODY_LANDED lines.** Come from a pre-split layout (historical), not the current code path (`body-landing-gate`). Unresolved which layout produced the console logs.
10. **Pktopts reachability.** CORRECTED item 4 says pktopts R/W is reachable from `poc_main` (`native_syscall` works there; harness `native/boot.js` ≈L455). `session-2026-12-14` §6 says `poc_main` cannot issue syscalls. Both recorded; unresolved.
11. **Debug Settings visibility.** UNVERIFIED. Console hard-locked before the Settings check.
12. **Socket-deny suggested fix** `ucred+0x82 &= ~0xC0`: proposed in `review-unjail` §1 and `addr-verify-impl` §2. Not verified on console.
13. **Imperative pass-3 dispatch count.** The 4th dispatch is `[INFERENCE]` (`finding-imperative-call-fix`).
14. **Lean fire OOM cause.** Driven by count of ~31 `native_call`s in `fire_cap62` (`finding-lean-fire`). Not verified against a single `native_sequence` fire.
15. **Cap-62 VERIFY.** Still open in `finding-cap62-rop` §8b. The block-forever park plus fire on a cold heap has not been verified on console.
16. **BATCH1 pipe+thr_new hang.** The harness comment (`dce_cap62.js:22`) says the single-batch pass-2 pipe plus `thr_new` config hangs at `TRIG_PRE pass=2` (64/256 both), while the CREDGROOM path without pipe or `thr_new` reaches `poc_main`. `review-reclaim` Q3 treats this as the blocker for any design that places the ≥160 `thr_new` drain inside the fire batch. Behavioural, not a syscall-count overflow; `SKIP_THRNEW`/`SKIP_PIPE` bisection not run. Unresolved.

### Static proposals from wake-fault-rank and body-landing-gate (not on console)
- Wake ranking (static, `wake-fault-rank-2026-12-18`): `[S+0x68]=[S+0x70]=0` is the pristine value for a `select()` park, so the "non-pristine frame" cause is refuted. Frame base on the 2026-12-18 console is `S = ffffffffd711f414`. Sleepq bucket index is 229.
- Body-landing gate (scratch copy `/tmp/bodygate/` only, `node --check` OK, not in repo): E1-E8 patch set. E2 samples BODY cells 0, 1, 2 and the tail into `BODY_CHK` at `0x30b8 + i*8`. E5 aborts when `!BODY_LANDED`. E6 calls the gate from `boot.js:441-443`, between pass 3 and pass 4.
- Gate outcomes: `YES`, `NO(PLANT-MISS)`, `NO(READBACK-STALE…)`, `NO(PARTIAL-READBACK)`, `NO(FRAME-MOVED)`, `NO (WBUF never landed / no BODY_CHK)`.
- Value table (static): BODY[0] `0x30b8` = `g(G_LEARAX)`; BODY[1] `0x30c0` = `g(GPC)`; BODY[2] `0x30c8` = `0x3f8`; BODY[93] `0x33a0` = `S`. BODY is 94 cells = `0x2f0` bytes at `C = P+0x30b8`; `WOFF = 0x34b8`.
- PLANTPROBE (proposal only): BODY to `C = S-0x400`, ENTRY to dead slot `S-0x100` (page 3 `+0x3b8`), GPU read-back of page 3 into DSTB, diff against the pre-plant image.
- Jailbreak plan deliverables 1-3 are static design, not run on console; see Status rows.

## Sources

Each file below is in git history. To view the original text: `git show d2b502e:<original path>`, where the path is the file under `14.22/` as listed.

| File | Detail left behind |
|---|---|
| `addr-verify-impl-2026-12-17.md` | Static verification of 20 code addresses, socket-deny predicate, corrected body without `prison0`. GO verdict. |
| `bind-free-copy-2026-12-17.md` | Carrier evolution: shm hang on console (rejected), socketpair recommended (static; dce_cap62 integration blocked, no on-console landing recorded), `plant_copy_v2.js` reference, `poc_copy_setup` hook, options 1–4 rejected (open/regular file, shm alias, IPV6_RTHDR +8 shift, pipe two-fd). |
| `body-landing-gate-2026-12-18.md` | `DST[0x30b8]` readback proposal, BODYGATE decision table, edits E1-E8 in scratch copy only (`node --check` OK, not applied). |
| `finding-cap62-body-validate.md` | Cred body cells `[0..26]` validation, authid class gate, WriteTargetSafety refuted for cred body. |
| `finding-cap62-rop.md` | Full cap-62 ROP chain, gadget list, reclaim and clean-resume designs (sections 7/8), timed-select finding. |
| `finding-imperative-call-fix.md` | Imperative `native_call` pass-3 proposal, failure modes in `poc_run` / `poc_main`. |
| `finding-jailbreak-plan-CORRECTED.md` | Current corrected plan: reclaim race, 11-qword window, authid, pktopts path. Supersedes the reliable plan. Claims already covered above, no dedicated static block. |
| `finding-lean-fire.md` | Lean single-sequence fire proposal, bulk-copy gadget absence. |
| `finding-pcbland-oom-fix.md` | PCBLAND "OOM" is a blocking pipe read; owned-pipe fix proposal. Static only. |
| `finding-reliable-jailbreak-plan.md` | Earlier plan, superseded by CORRECTED. Deliverable 1 (deterministic reclaim, static), Deliverable 2 (post-fire resume design, static), Deliverable 3 (ucred + pktopts R/W route, static), end-to-end recipe (design only). |
| `fire-state-2026-12-18.md` | On-console fire result: plant landed, wake still panics, `[S+0x68]`/`[S+0x70]` zero. |
| `frame-type-mistral-2026-12-18.md` | Frame identity (`_cv_wait_sig` park), slot names, rbp chain correction. Mistral-authored; lower authority. |
| `jailbreak-plan-kexp.md` | Kexp plan for probe722: `patch_qa_flags()`, jitshm Option A chosen over Option B. Out of scope for cap62 (different exploit path), recorded here as reference. |
| `plant-delivery-inbatch-2026-12-17.md` | Static only: single-rax-fd UDP self-loopback carrier (proposed, not applied, node-checked), edits A and B; two-fd handoff impossible. |
| `plant-mapping-values-analysis.md` | Plant-to-frame aliasing, `Sval`/`K`/`Cval`, 11-slot window, residual panic suspects S1-S5. Static proofs; S1-S5 are hypotheses. |
| `plant-mapping-values-mistral.md` | Mistral-authored plant mapping review. Lower authority; its findings are static-only. |
| `review-epilogue-2026-12-17.md` | Resume `jmp 0x80e32b24`, `pop rsp; ret` pivot `0x8049974a`, `sleepq_wait_block_thread_switch` tail jump (`0x80e4705c`), `pc_deadthread` reaper caveat, window-boundary FAIL on `[S+0x80]`, lock/IF constraint. Static only. |
| `review-reclaim-2026-12-17.md` | Reclaim is spray+scan race; FIFO buddy lane; 16 candidates, `RECLAIM=192`. |
| `review-unjail-2026-12-17.md` | Unjail not needed; socket-deny predicate; zzb vs CORRECTED conflicts (`ucred+0x58`, `+0x30`, caps). |
| `session-2026-12-14-cap62-cleanresume-debugsettings.md` | Session log: Debug Settings write design and console result, fire discipline, StableRW depth issue, pktopts conflict. |
| `wake-fault-rank-2026-12-18.md` | Ranked wake-panic hypotheses (#1 plant delivery unwitnessed, #2 death inside pass-4 ROP, #3 ENTRY overrun, #4 resume refuted), frame identity (`[S+0x68]`/`[S+0x70]` zero is pristine), PLANTPROBE proposal (not applied). |
| `wake-return-epilogue-analysis.md` | Epilogue touch map, restore window, blast radius, TD caller-dependence (§6.1), NOWAKE dry-run proposal. |
| `wake-return-epilogue-mistral.md` | Mistral-authored wake-return review. Lower authority; its findings are static-only. |
| `zzb-ucred-recipe.md` | Older ucred recipe (`ucred+0x58`, `+0x30=&prison0`, blanket caps). Conflicts with corrected body (authid `0x4800000000000010` vs kept `0x480100000000002c`; un-jail not needed). Rejected for cap62. Static, not on-console. |

Notes on this doc's own sources: `HANDOFF.md` (repo root, 2026-12-20 status) was read; the cap-62 fire result is absent from HANDOFF.
