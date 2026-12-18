# F-timer — kqueue EVFILT_TIMER lifetime audit: CLEAN (no magazine-free UAF)

2026-12-04 · Authorized Sony HackerOne audit, static read-only. Verified with capstone 5.x
directly against `14.22/kernel.elf` (primary) and `13.60/kernel.elf` (cross-check). Unslid link
base `0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. Nothing edited outside this note.

## Verdict

**No magazine-free, sandbox-reachable UAF exists in the EVFILT_TIMER path, on either firmware.**
Load-bearing fact: `filt_timerdetach` calls `_callout_stop_safe(c, CS_DRAIN, NULL)` — the
**synchronous** drain that blocks while the callout is executing — **before** it frees anything.
The classic stop-then-free timer UAF is absent. And the only lifetime objects are two tiny
`M_KQUEUE` small-malloc chunks (8 B and 0x40 B), so any hypothetical UAF here would require exactly
the controlled-content small-malloc reclaim that is the standing wall (F6/F7) — drain removes even
the window. This is the §10 "SA-26:85 EVFILT_TIMER" lead from the DMEM/physhm writeup; it comes
back clean. It was on the "not yet covered" list in `kernel-audit-findings.md`.

## Evidence (14.22, unslid VAs; every address independently re-disassembled)

### sysfilt_ops + filterops resolution
- `kqueue_register` @ `0x8051ac90`. Dispatch: `filter` (signed16) → `idx = ~filter`, bounds-checked
  (`lea ecx,[rax-1]; cmp ecx,-0x22; jb EINVAL`), `sysfilt_ops` base `0x81cd98d0`, 16-byte entries
  `{ filterops* for_fop; int for_nolock; int for_refcnt; }`.
- EVFILT_TIMER = -7 → idx 6 → entry `0x81cd9930` → **timer filterops @ `0x81cd9b58`**:
  `f_isfd=0`, `f_attach→filt_timerattach 0x8051f180`, `f_detach→filt_timerdetach 0x8051f490`,
  `f_event→filt_timer 0x8051f4f0`, **`f_touch=NULL`**. (filterops fn pointers go through Clang-CFI
  jump thunks grouped by signature, consistent with the audit-wide CFI finding.)
- `f_isfd=0` ⇒ timer keys on a user-chosen `ident`, not a real fd — nothing to possess/unlock.

### filt_timerattach @ `0x8051f180` — two small allocs, count-gated, no priv
- Count gate first: `kq_ncallouts (0x830a92e0, bss)` vs `kq_calloutmax (0x81cd96e8 = 4096)`,
  `jae → return 0xc (ENOMEM)`; atomic `lock cmpxchg` increment.
- `malloc(8, M_KQUEUE, M_WAITOK)` → `kn[0x60]` (sbt interval buffer); `malloc(0x40, …)` → `kn[0x70]`
  (the `struct callout`); `callout_init(&c,1)`; `callout_reset_sbt_on(...)` to arm.
  (Re-disassembled: `mov edi,8 … call 0x80e34bd0 ; mov [r13+0x60],rax ; mov edi,0x40 … call 0x80e34bd0`.)
- **Non-stock:** Sony split the stock single embedded `kq_timer_cb_data` into two separate M_KQUEUE
  allocations. Both ≤64 KB → magazine regime, not a dedicated zone.
- No `priv_check`. (A Sony per-proc byte `cmp byte[td_proc+0xc81],0` only sets a kn flag — behavioral.)

### filt_timerdetach @ `0x8051f490` — drain BEFORE free (re-verified byte-for-byte)
```
mov  r14,[rdi+0x70]            ; callout
mov  esi,1 ; xor edx,edx        ; CS_DRAIN, drain_fn=NULL
call 0x80dc6330                 ; _callout_stop_safe == callout_drain  (WAITS)
call 0x80e34e80 (rdi=r14)       ; free(callout, M_KQUEUE)
mov  rdi,[rbx+0x60]; call 0x80e34e80  ; free(sbt buf, M_KQUEUE)
lock dec dword [kq_ncallouts]
or   byte [rbx+0x50], 8
```
`_callout_stop_safe` @ `0x80dc6330` drain proof (re-verified): `test byte[rbp-0x34],1` (CS_DRAIN
bit0) → if set and `cc_exec_curr==c`, sleep + `pause` spin until the in-flight callout finishes.
detach passes bit0=1, so it blocks; the object cannot be freed until the callout returns.

### filt_timerexpire (callout) @ `0x8051f500` — no post-drop race
Periodic re-arm re-derefs `kn`, `kn[0x70]`, `kn[0x60]` after dropping `kq_lock`, but strictly inside
the callout's own execution; concurrent detach drains (blocks on `cc_exec_curr==c`), so the free
cannot overtake the self-reschedule. `filt_timer` @ `0x8051f4f0` is trivial (`[kn+0x40]!=0`).

### EV_ADD/EV_DELETE/re-add — no double-free/double-arm
f_attach fires only on the newly-allocated-knote branch of `kqueue_register`; the existing-knote
branch routes to update/f_event, not re-attach. `f_touch=NULL` ⇒ re-adding a timer takes the generic
update path (kn_sdata/kn_sfflags only) — no re-arm, no kn_hook reuse.

### Reachability
kqueue()/kevent() reachable; attach has no priv_check; `f_isfd=0` (arbitrary ident). Unprivileged,
up to 4096 outstanding timers — but no primitive, since there is no lifetime bug to drive.

## 13.60 cross-check — firmware-stable
`filt_timerdetach` @ `0x80526d80`: identical shape — `esi=1/edx=0` drain via `0x80daafd0` **before**
both `free`s (`0x80e18df0`), same `kn[0x60]`/`kn[0x70]` two-alloc layout, same `kq_ncallouts--`.
No divergence 13.60 ↔ 14.22, so the 14.00 console is structurally the same.

## Bottom line
Record EVFILT_TIMER as audited-clean; do not pursue. Remaining §10 UAF leads untouched: multicast
imo/im6o option arrays, Sony socket level 0xfffe options, the two unidentified selrecord callers
(`0x807556e0`, `0x80b31750`), and the F14 /dev/hid type-3 live-class-table route.
