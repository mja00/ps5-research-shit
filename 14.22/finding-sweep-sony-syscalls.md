# Sweep: Sony-specific syscalls reachable without cap-62 (14.22)

2026-12-05 · static only (IDA `kernel.elf.i64` + Hex-Rays corpus `/tmp/kdec`). Authorized Sony HackerOne audit.
Addresses are unslid 14.22 link addresses. "WebKit" = the sandboxed content process (proc type 2, no cap-62,
ordinary app authid). Gate helpers used below:
`80811680` = cred+0x60 bit 62 (cap-62) · `80811800` = authid 0x4800000000000007 · `80811840`/`80475510` =
authid 0x4800000000000010 (shellcore) · `808117C0`/`80811730`/`80475518` = other system authids ·
`80D2F940`/`80D2F990`/`807ADD20` = constant 0 on retail (dead) · `80CF4B80`/`80CF4BC0` = devkit/testkit
target-ID check (false on retail).

## Summary

| # | Syscall / site | Class | Primitive | WebKit reachable? | Confidence | Jailbreak value |
| --- | --- | --- | --- | --- | --- | --- |
| S1 | **notify_app_event (714)** `0x80c0d830` — no cred gate | Missing authorization (logic) | Fire `app_post_suspend` / `app_pre_resume` event handlers on **any** app object (global app table, 16-bit ids, enumerable) → deterministic **kernel panic** via cpumode asserts; cross-app CPU-mode / VCN-codec / scheduler-class tampering | Statically ungated (sandbox syscall mask unverified on console) | High (gate absence, instruction-verified); panic needs a live `custom_music_core` app or two mode-carrying apps | DoS only. No R/W. |
| S2 | **mdbg_service (601) cmd 8 → cmd 0xA** | Gate bypass (logic) | Ungated cmd 8 sets `td+0x528 \|= 0x100`; cmd 0xA skips its cap-62 check when that bit is set → event-descriptor registration open to WebKit: ≤257 persistent kernel `malloc` buffers of chosen size (1..0x10001) with chosen content, held until process exit | Yes (601 confirmed callable on console 2026-12-05) | High (instruction-verified) | Heap-shaping/reclaim spray only (no individual free). No corruption. |
| S2b | prior claim "mdbg cmd 0xA `v313` integer-overflow heap bug" | — | **Falsified**: length is bounded `cmp dword [rbp-0x54], 0x10000; ja → 63` at `0x80ecfbab` on every path to `malloc(v313+1)` | — | High | none |
| S3 | mdbg cmd 9 with caller already flagged | Self-livelock | Thread loops forever waiting for "no thread with 0x100"; itself has it → unkillable process / CPU spin | Yes | Medium (exit-path behaviour is [INFERENCE] from FreeBSD 11 sleep semantics) | DoS (self) |
| S4 | opmc_set_hw (625) / opmc_get_hw (626) | Missing authorization | Program and read the **global L3 PMC MSRs** `0xC0010230+2*i` (i≤5) from any process | Statically ungated | High | Side channel only |
| S5 | set_chicken_switches (643) | Ungated policy relax | `proc+0xA34 \|= user` → relaxes the GPU/DMEM multiple-mapping policy (`sub_805D42E0`) for own process | Yes | High | None for WebKit (cannot map DMEM) |

Blind spot (important for every audit pass, not just this one): **`kernel.elf` has a 2.36 MB region
`0xffffffff80210090–0xffffffff80450d7b` that is 0xCC (int3) filler** (2,362,584 × 0xCC, 19 × 0x00). It has
593 code xrefs from live functions (AIO multi-* trace hooks, a53io, apr_resolve_vnode, thr_set_name, the
mdbg crash hook thunk area…). **trace_ctrl (734)'s sysent handler `0x8030edd0` lies inside it**, so 734
cannot be audited statically. See Leads L1.

Top lead for R/W: none new from this sweep. S1 is the most reportable new bug (unprivileged kernel panic +
cross-app control); S2 is a gate bypass whose only real primitive is a hold-only heap spray.

---

## Method

1. Enumerated the native sysent (`0xffffffff810aa950`, stride 0x30, 735 entries), resolving each 8-byte
   `jmp` thunk to its target and pairing it with syscallnames (`0xffffffff8278c280`). Sony slots: 99, 101,
   102, 113, 114, 125, 141, 379, 532–734 (non-nosys). Only one handler starts with 0xCC: 734 trace_ctrl.
2. For each Sony handler: located the first cred/authid/debug gate (list above) and whether it precedes all
   work; audited every ungated body; for mdbg, every ungated `switch` case plus the helpers it reaches
   (`mdbg_pevt_MTX`, `sub_80ECCFE0`→`0x80eccd70`, the exit destructor `0x80ed0a60`, the exec reset
   `0x80ec8890`, consumers of `td+0x578..0x590` and debug-ctx fields).
3. Instruction-level confirmation in IDA for every finding (addresses quoted inline).

---

## S1 — notify_app_event (syscall 714) lets any process fire app suspend/resume handlers on any app

**Entry.** sysent[714] (narg 2) → thunk `0x8046e800` → handler `app_post_suspend` @ `0x80c0d830`
(Hex-Rays name; syscallnames says `notify_app_event`). Args: `a2[0]` = app id (u32), `a2[1]` (offset 8) =
event (1 = post-suspend, 2 = pre-resume).

**No gate** — complete prologue to the dispatch:
```
0x80c0d859  mov  esi, [rsi]                       ; app id
0x80c0d85b  test esi, esi ; jz → ESRCH
0x80c0d863  mov  rdi, cs:qword_FFFFFFFF827A4530    ; GLOBAL app id-table
0x80c0d86e  mov  edx, 8010h                        ; object type "app"
0x80c0d873  call __mtx_unlock_flags_wffffffff805a2ad0   ; id-table lookup (no owner check)
0x80c0d891  call sx_xlock (unk_83DEDFB0)           ; app-manager lock
0x80c0d8b2  mov  eax, [r14+8] ; cmp eax,2 ; jz pre_resume ; cmp eax,1 ; jnz → EINVAL
0x80c0d8ce  lea  rdi, "app_post_suspend" ; call eventhandler_find_list (0x8094c060)
            ... for each handler: CFI check, call handler(arg, app)
```
Every sibling that touches the same table is gated (app_save/app_restore/saved_app_delete/app_state_change:
shellcore authids; fgcinfo_*: `80475510`/`80811730`; acinfo_*: `80811800`). 714 is the outlier.

Id-table lookup `0x805a2ad0`: id ≤ 0xFFFF, index = id & 0x1FFF, 3-bit generation = id >> 13, entry state
must be 3 and type must equal 0x8010. It does **not** check the caller. So the app-id space is 65,536 values
and enumerable **non-destructively**: `notify_app_event(id, 0)` returns `3` (ESRCH) for a dead id and `22`
(EINVAL, after a successful lookup) for a live one.

**Handlers reached** (registered with `eventhandler_register(…, "app_post_suspend"/"app_pre_resume", …)`):
`cpumode_app_post_suspend` (`0x80906810`), `cpumode_app_pre_resume` (`0x809069d0`), `svmd_stop/start_handler`
(`0x807505a0`/`0x80750600`), `wt_application_suspend/resume_callback` (`0x808b91d0`/`0x808b9070`),
`sceCodecKmdAppSuspend/Resume` (`0x80bb31a0`/`0x80bb3200`), `lvd_sync_all`, `vfs_stat_handler`. The handler
receives the looked-up app object as its 2nd argument — i.e. a foreign app chosen by the caller.

**Deterministic panic (needs the `custom_music_core` app, type 0x2000100, to exist).** Both cpumode
handlers key on `app+96 == 0x2000100` ("custom_music_core" per `rnps_media` `0x80c0dad0`) and assert on the
global CMC state `dword_8243BB30`:
```
cpumode_app_pre_resume 0x809069d0:
  0x809069e1 cmp eax, 2000100h
  0x809069fa cmp cs:dword_8243BB30, 0   ; running already → panic "pre_resume : cmc is already running"
  0x80906a03 mov eax, cs:dword_8243BB34  ; ==1 → panic "pre_resume : cpu15 is already CMC mode"
  0x80906a0e mov cs:dword_8243BB30, 1
  0x80906aa1 call sub_FFFFFFFF80EC8050    ; __noreturn panic
cpumode_app_post_suspend 0x80906810:
  0x80906825 cmp eax, 2000100h
  0x80906842 cmp cs:dword_8243BB30, 0   ; stopped already → panic "pre_resume : cmc is already stopped"
  0x809069c4 call sub_FFFFFFFF80EC8050
```
Whatever the current CMC state, one of {event 1, event 2} on the CMC app panics on the first call, and two
calls of the same event always panic.

**Conditional panic for game-type apps (app+96 ≤ 0xFFFFFF).** pre-resume calls
`cpumode_change(app+200)` and post-suspend calls `cpumode_change(4)` (`0x80906b00`), a state machine that
panics on an illegal transition (`"cpumode_change: invalid mode %d -> %d"`, panic at `0x8090703f`; legal:
0→4, 1→{2,4}, 2→4, 3/5→4, 4→{0,1,2,3,5}). With two live apps of this class whose per-app modes differ
(e.g. 0 and 2), pre-resume(A) then pre-resume(B) is an illegal transition → panic. With a single game app
the sequence stays legal (no panic), but the caller still flips the **global** CPU mode under the running
game.

**Cross-app tampering without a panic.** `sceCodecKmdAppSuspend` marks every VCN session whose owner equals
`app+16` as suspended and saves/zeros its budget (`0x80a160e0`); resume restores the saved budget
(`0x80a161b0`) — spoofable for another app's sessions. `wt_*` rewrites scheduler work-time class globals
(`qword_83B50268`, `off_824367E0`); `svmd_*` toggles the svmd run flag.

- **Class:** missing authorization → kernel panic (DoS) + cross-process state tampering. No memory corruption
  found in the handlers reached.
- **Reachability:** handler has no cred/authid/cap gate (instruction-verified above). Remaining unknown: a
  per-process syscall mask in the sandbox. 601 (also "ungated") was confirmed callable from WebKit on
  2026-12-05, so the mask, if any, does not cover the Sony range wholesale.
- **Trigger sketch (described only, destructive):** enumerate ids with event 0 (EINVAL = live). For each live
  id call event 1, then event 2. If `custom_music_core` is running, the first or second call panics. A
  non-destructive confirmation of reachability is just `notify_app_event(id, 0)` returning 22 for some id.
- **Jailbreak relevance:** none (DoS / integrity of other apps' lifecycle). Reportable as a medium DoS +
  authorization bug.

---

## S2 — mdbg_service: ungated cmd 8 self-grants the "debug-handler" flag that bypasses cmd 0xA's cap-62 gate

**cmd 8 sets the flag unconditionally** (`a1`/`r8` = `td` from entry `mov r8, rdi` at `0x80ecdc2a`):
```
0x80ece87f  mov  r12, [r8+8]              ; jumptable case 8 ; td->td_proc
0x80ece883  mov  [rbp+var_118], r8         ; td
0x80ece88d  call mdbg_pevt_MTX             ; allocate proc+0x568 debug ctx if absent
0x80ece8a3  call __mtx_lock_sleep (proc+0x148)
0x80ece8a8  mov  rax, [rbp+var_118]
0x80ece8c2  or   qword ptr [rax+528h], 100h   ; td+0x528 |= 0x100  (no condition)
```
It then waits on the ctx cv only if `ctx+136 == 0`; calling **cmd 9 first** sets `ctx+136 = 1`
(`case 9`), so cmd 8 returns immediately (copyout ≤40 bytes of `ctx+96..135`). Nothing on this path clears
bit 0x100 (the exec reset `0x80ec8890` masks with `0xFE8CCFFD`, which keeps it).

**cmd 0xA's only gate is skipped when the bit is set:**
```
0x80ece280  test byte ptr [r8+529h], 1      ; td+0x528 bit 8
0x80ece288  jnz  loc_80ECECC3               ; → canary check → jmp loc_80ECF8E0 (0xA body)
0x80ece29b  call sub_FFFFFFFF80811680       ; cap-62 — only on the unflagged path
```
Inside the 0xA body (`0x80ecf8e0`): `copyin(60 bytes)`, then `test eax,100h ; jnz 0x80ecfaef` skips the
type whitelist (`bt 0B8h` = types 3,4,5,7) and the remove-entry branch, i.e. a flagged thread may register
**any** type but can never remove one.

**What cmd 0xA then gives WebKit** (all on its own proc's debug ctx; list at `ctx+64`, count `ctx+48`,
capped by `cmp ebx,100h ; jg → 28` at `0x80ecfb88`, so ≤257 entries):
- types 3/4: `malloc(len+1, M_ZERO)` + `copyin(user, buf, len)` with `len ≤ 0x10000`
  (`0x80ecfbab cmp dword [rbp+var_54],10000h ; ja → 63`); entry (88 B) + buffer stay linked until process
  exit (freed only in the process_exit handler `0x80ed0a60`). Type 3 first runs a kernel `namei`/access on
  the string with the caller's own creds (`0x80ed13f0`); when that helper returns 0 the buffer is freed and
  no entry is linked.
- type 7: ≤16 entries (bitmap `ctx+488`, index ≤0xF), buffer ≤0x100 bytes of user content.
- type 1: one 512 KiB kernel log buffer (`ctx+88`) filled by copyin (bounded by `ctx+80` under the ctx lock).
- type 100: copyin ≤4096 bytes and print it to the kernel log (log spam).
- cmd 0x15 (requires the same bit) also opens: copies out 112 bytes, of which only `fuword64(fsbase+16)` of
  a thread found by `tdfind(ctx+140, pid = -1)` and a status word are non-zero.

- **Class:** authorization bypass (a self-settable per-thread bit substitutes for cap-62).
- **Primitive:** controlled-size, controlled-content, long-lived kernel heap allocations from the sandbox
  (any malloc size class up to 64 KiB, all bytes controlled except the final NUL). Not individually
  freeable → good for "hold" sprays after a free, not for free-and-reclaim cycling.
- **Reachability:** 601 callable from WebKit (console 2026-12-05). cmd 8/9/0xA need no other state.
- **Confidence:** high (asm above).
- **Jailbreak relevance:** indirect — a better reclaim spray than RTHDR for some size classes, but it does not
  touch kernel pointers or create corruption by itself.
- **Trigger sketch:** same thread: `mdbg(0xB)` (create ctx) → `mdbg(9, 0, 0)` → `mdbg(8, &out40, 40)` →
  `mdbg(0xA, &desc60, &res8)` with `desc.type=4, desc.len=N, desc.ptr=userbuf`.

**S2b — prior "v313 integer overflow" is not real.** Every path to `malloc((unsigned)(v313+1))` for types
3/4 passes `0x80ecfb9f lea ecx,[rax-3] ; cmp ecx,2 ; jnb …` → `0x80ecfbab cmp dword ptr [rbp+var_54],
10000h ; ja → 63 (EOVERFLOW)`. Also true on the flagged path. Correct finding-copyin-stackoverflow-sweep.md
and finding-mdbg-debug-rwmem.md accordingly.

## S3 — mdbg cmd 9 livelock when the calling thread already holds bit 0x100

cmd 9 (case entry `0x80ece11b`, loop `0x80ece200 bt dword ptr [rax+528h], 8`) walks `p_threads` and, while any thread
has bit 0x100, does `while (nanslp(td, 1 ms) == EINTR) ;` and recounts. If the caller itself ran cmd 8 first,
the count never reaches 0. [INFERENCE] On SIGKILL/exit, `sleepq_catch_signals` returns EINTR immediately for
a `P_SINGLE_EXIT` process, so the loop turns into a kernel busy-spin and `thread_single` never completes →
unkillable, CPU-burning process. Self-DoS; low.

## S4 — opmc_set_hw / opmc_get_hw: ungated global L3 PMC access

`sys_opmc_set_hw` `0x8080c3f0` case 0xD: `idx ≤ 5`, value must satisfy `(v & 0xF0FFF0FF7F0000) == 0`, then
`wrmsr(0xC0010230 + 2*idx, v)` on the current and the other CCX (orbis_pmc.c:778/794). No cred/authid gate
anywhere in the handler (only `td`-pinning helpers). Thread-level opmc_* (563–567) restrict `tdfind` to the
caller's pid; the `_hw` variants program **chip-wide L3 counters**. Value: cross-process cache side channel.
Low.

## S5 — set_chicken_switches (643)

`0x80c4a5a0`: `printf(...); proc+0xA34 |= *uap;` — no gate. Only reader: `sub_805D42E0` (bit0 → policy 1,
bit1 → 2, bit2 → 3) used by `vm_map_protect` (`0x804d4170`) when adding GPU access to a DMEM mapping
(multiple-mapping warning/enforcement). Own process only; WebKit cannot map DMEM → no impact. Noted for
VmDmemAudit.

---

## Cleared (checked, no reportable bug)

**mdbg_service (601), every case:**

| cmd | gate | result |
| --- | --- | --- |
| 0 | none | copyout `proc+0x560` (flags word, not a pointer) |
| 1 | none | 72-byte copyin; NUL-terminated name at byte 71; strncmp lengths ≤23 inside the 24-byte field; writes fixed offsets of the 216-byte `ctx+240` buffer under the proc lock |
| 3, 4, 0x1B, 0x27 (and 0x11/0x1E tail) | none (4/0x1B devkit-branching) | `sub_80ECCFE0` → `0x80eccd70`: posts `msg_mdbg_process_stopped`, sets `proc+0x560 \|= 0x4000`, `psignal(p, SIGSTOP)` → self-crash path |
| 7 | none | copyinstr 4096 → kernel log |
| 8, 9 | none | see S2/S3 |
| 0xA | cap-62 **or td bit 0x100** | S2 |
| 0xB | none | create debug ctx (`mdbg_pevt_MTX`) |
| 0xC | none | wait on ctx cv |
| 0xD, 0x13, 0x14, 0x1D | none | flag/field writes on own td/ctx |
| 0xE, 0xF, 0x24, 0x25, 0x26 | `80D2F940` | dead on retail |
| 0x10 | none | coredump-mode flags on own proc |
| 0x11, 0x1E | none | store a fresh 1152-byte (and 64-byte) kernel buffer in `td+0x578/0x580`, set bit 0x400; old buffers overwritten without free (1–2 KiB leak per call) but the call always ends in the SIGSTOP path, so not repeatable |
| 0x12 | none | needs bit 0x400; copyout 1152 from `td+0x578`, free both; bit cleared under the proc lock before the free; all writers are `curthread` → no cross-thread race; exit hook frees only when bit 0x400 is set |
| 0x15 | td bit 0x100 | S2 note |
| 0x17 | `807ADD20` (returns 0) | TESTING dead |
| 0x18, 0x1F | cap-62 | — |
| 0x19, 0x20 | authid 0x…10 / 0x…07 | — |
| 0x1A | none | copyout 4 bytes `ctx+232` |
| 0x1C, 0x27 | none | store 2–4 user qwords in `td+0x578..0x590` with bit 0x1000000 only if bit 0x400 is clear. All consumers (`internal_workbench` `0x809b95d0`, `0x80ecb910`, `0x80ecc090`, exit hook) deref those slots only when bit 0x400 is set and additionally require `≥ 0x800000000001`; with 0x1000000 they are copied as data. No user-pointer deref, no free of user values |
| 0x21 | none | known debug_rwmem 2-byte oracle |
| 0x23 | none | `8*n` copyin with `n ∈ [2,15]` into a 120-byte zeroed area; copyinstr 4096 → `malloc(len)`; stored once (refuses overwrite); reader `0x809bb7f0` bounds `len ≤ 0xFFF` and copies `len` from the same allocation |

Debug-ctx lifetime: freed only by the `process_exit` handler `0x80ed0a60` (clears `proc+0x568` under the proc
lock, drains its two tasks at ctx+272/+304, frees list/buffers). The exec handler `0x80ec8890` only resets
fields. Callers that drop the proc lock and keep using the ctx can't race the free because exit
single-threads first. `mdbg_pevt_MTX` (`0x80ec8600`) and the 0xA type-1 buffer allocation are
check-then-allocate races that can only leak one object (the loser is overwritten, never freed, never
referenced again) — no UAF.

**Other Sony syscalls:**

| Syscall | Verdict |
| --- | --- |
| ksem_* (400–408) | Same as FreeBSD 11 `uipc_sem.c`: `ksem_init` = falloc → copyout id → `ksem_alloc` → `finit`; `ksem_destroy` requires `KS_ANONYMOUS`, refuses while `ks_waiters != 0` under `sem_lock`, sets `KS_DEAD`, `kern_close`, `fdrop`. Sony only adds an early `KS_DEAD → EINVAL`. No lifetime divergence |
| dynlib_dlsym (591) | copyinstr ≤2560 into a 2560-byte stack buffer; symbol policy checks only; sx-locked |
| dynlib_get_list / get_list2 (592/659), get_list_for_libdbg (672, devkit) | `copyout_module_handle_list`: loop guard `v21 <= obj_count` would write 4 bytes past a `4*obj_count` buffer only if the object list were longer than `obj_count` under the dynlib sx lock (not observed) — see L4 |
| dynlib_get_info (593) | fixed 352-byte buffer; size must equal 352 |
| dynlib_unload_prx (595) | handle lookup + unload + handle removal all under the dynlib sx xlock |
| dynlib_do_copy_relocations (596) | `check_copy_relocations` only rejects `R_X86_64_COPY` (EINVAL); no writes |
| dynlib_prepare_dlclose (597), get_info_for_libdbg (656) | devkit gate `80CF4B80` |
| dynlib_get_proc_param (598) | two 8-byte copyouts of own dynlib fields |
| dynlib_process_needed_and_relocate (599) | one-shot (`dp+344`), no user input |
| dynlib_dlopen/dlclose (589/590), test_debug_rwmem (619), thr_set_ucontext (635), set_uevt (640) | return ENOSYS/0 |
| dl_get_metadata (604), dynlib_get_lid_mid_info (724), dl_get_list/info (535/536), dl_get_info_2 (717) | system-authid gated |
| app_save (710), app_restore (711), saved_app_delete (712), app_state_change (648), begin/end_app_mount (706/707) | shellcore / system authids |
| fgcinfo_add/delete (729/730) | authid 0x…10; fgcinfo_get_all_for_coredump (731) `80811730` |
| acinfo_* (718–720) | authid 0x…07 |
| get_authinfo (587) | buffer zeroed; `p_cansee`; without priv returns only whitelisted authids + cap bits 60–62 |
| get_proc_type_info (612) | bzero 16 then fill |
| get_self_auth_info (607) | output struct (reuses the VOP_OPEN args buffer — would hold `vop_open_desc`, vnode, cred, td pointers) is sanitized field-by-field by `sub_808122F0` before copyout; non-shellcore callers without cred+0x6F bit0 get no copyout. See L3 for the parser surface |
| randomized_path (602) | setter `priv_check(687)`; getter copies ≤256 bytes and honors user size |
| rdup (603) | `priv_check(683)` first |
| workaround8849 (605) | whitelisted ids → value lookup |
| debug_init (560) | write-once global with no readers |
| is_in_sandbox (585), is_development_mode (606), get_vm_map_timestamp (624), get_sdk/ppr_sdk versions | trivial |
| mname (588) | own map, range bounded by map min/max, 32-byte name |
| free_stack (620) | `madvpo(entry->object, offset_pindex, npages, 5)`; `madvpo` skips NULL objects and non-anonymous / non-ONEMAPPING objects; own map only (user rsp picks the entry) |
| kqueueex (141) | name copyinstr 0x1F into 296-byte kq at +248 |
| utc_to_localtime / localtime_to_utc (638/639) | binary search bounded by table count under sx |
| ktrace (45) / utrace (335) | `80D2F990` = 0 → dead |
| cpumode_yield (676) | only for procs with `proc+3201 == 0`; transitions only from documented states |
| thr_get_ucontext (634) | flag 0x100 bypasses the "target suspended" requirement but tdfind is limited to own pid |
| suspend/resume_process (561/562), prepare_* (614/651), resume_internal_hdd (631), budget_* , get_*_usage, set_timezone_info, ioreq, ampr_ctrl_debug, virtual_query_by_pid, process_terminate, mdbg_call (573), sandbox_path (600) | cap-62 |
| suspend_system (621) | `808117C0` |
| get_resident_fmem_count2 (733) | index ∈ {0,10} into a 176-byte buffer; `getres` cross-pid needs cap-62 |
| notify_a53_bind_progress (723) | authid |
| reserve_2mb_page (675) | ungated write of three VM globals (left to VmDmemAudit) |
| virtual_query_all (674) | own map; see L5 |

---

## Leads (unverified — do not report as-is)

- **L1 — trace_ctrl (734) and the int3 hole.** `0x80210090–0x80450d7b` is int3 filler in our ELF, and
  sysent[734] jumps straight into it (`0x8030edd0`) with no gate in front. Every other xref I sampled into the
  hole is guarded by a retail-dead debug gate (`sub_80D2F940` at `0x805b8ebb` aio_multi_delete,
  `0x80641a81` thr_set_name). If the shipped kernel really contains int3 there (the non-page-aligned edges
  suggest a deliberate fill of debug-only code rather than a dump hole), syscall 734 from any process executes
  `int3` in ring 0 → fatal trap → panic. If the region is a dump artefact, 734 is unaudited. Either way this
  2.36 MB hole should be recorded as a coverage gap for all prior "closed/clean" verdicts that touch callees in
  it (AIO multi-* call two hooks each there, but only behind the debug gate).
- **L2 — VCN suspend via S1 with an app whose `app+16` is 0.** `0x80a160e0` matches every VCN session slot
  whose owner field equals `app+16` and writes `*(*(slot+760)+12) = 1`. If an app object with owner 0 exists
  (app created, process not yet spawned / already gone) and unused slots have owner 0 with a NULL `+760`
  pointer, this is a NULL write → panic. Slot initialisation not located.
- **L3 — get_self_auth_info (607) reaches the SELF auth path for any readable file.** `namei` on a user path
  → `self_pager_activate` (`0x8083c940`) → `sceSblAuthMgrIsLoadable`. If WebKit can name a file whose bytes it
  controls, kernel-side SELF header handling runs on attacker data. Not traced into AuthMgr.
- **L4 — `copyout_module_handle_list` (`0x80554140`) `<=` loop bound.** 4-byte heap overflow iff the dynlib
  object list can be longer than `obj_count` while the sx lock is held (e.g. a load path that links before
  incrementing). Not found.
- **L5 — virtual_query_all (674).** copyouts happen while holding the map read lock (recursive `sx_slock`
  on fault behind a waiting writer → self-deadlock), and an explicit panic "Infinite loop is detected" fires
  if two outer iterations return the same end address. Own-map only; DoS at most.
- **L6 — mdbg cmd 0x15** (needs bit 0x100) uses `tdfind(ctx+140, pid = -1)`; after the recorded tid exits
  and is reused by another process, it reads `fuword64(foreign_td->pcb_fsbase + 16)` from **our** address
  space — at best a weak oracle for another process's TLS base. Not worth reporting.
