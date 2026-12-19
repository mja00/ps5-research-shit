# PS5 14.00 KASLR slide — PINNED (byte-exact)

## Answer
- **Slide S (DB-static → running) = `0xB62C8F0`**
- **Running kernel .text base (DB base 0xffffffff80200000 + S) = `0xffffffff8B82C8F0`**
- Mapping rule for every DB address: `running = static + 0xB62C8F0`

The slide is pinned to the **byte** by three independent, mutually-consistent
exact post-call matches on the deterministic blocked-`select` sleep chain.
(The "16 KB-aligned" assumption in the brief is FALSE: `0xB62C8F0 & 0x3FFF =
0x28F0`. Exact post-call matching pins the slide regardless of alignment, so
alignment is moot. DB segment base 0x80200000 is therefore not the true
image link base, but the `+0xB62C8F0` static→running map is exact and is all
the ROP builder needs.)

## Method
Byte-exact post-call matching against the whole 14.22 .text failed (max 5/16 =
pure noise) → confirms 14.00↔14.22 byte drift in most functions. Switched to the
**deterministic sleep-chain** method: a thread blocked in
`select(0,NULL,NULL,NULL,NULL)` always has the same nested call chain, and the
deepest sleepq/scheduler frames are stock FreeBSD code Sony does not touch, so
they did NOT drift. Each leaked return address R must equal
`static_postcall_site + S`. The three deepest leaked RAs all give the SAME S.

## Evidence (the running kernel's own kstack, R − S lands exactly after a `call`)

Nested chain: `sleepq_wait_sig → sleepq_catch_signals → sleepq_switch →(tail)→ mi_switch → cpu_switch`

| Leaked RA (running) | − S | = static site | function (14.22 DB) | instruction before site |
|---|---|---|---|---|
| `0xffffffff8c4739fc` | 0xB62C8F0 | `0xffffffff80e4710c` | `sleepq_wait_sig` (sleepq_wait_thread_resume_status, 0x80e47100) | `call sleepq_catch_signals` |
| `0xffffffff8c473bb7` | 0xB62C8F0 | `0xffffffff80e472c7` | `sleepq_catch_signals` (0x80e47180) | `call sleepq_wait_block_thread_switch` (=sleepq_switch) |
| `0xffffffff8c45f414` | 0xB62C8F0 | `0xffffffff80e32b24` | `mi_switch` (sched_mi_switch_accounting, 0x80e32a30) | `call thread_switch_to_next` (=cpu_switch) |

All three differences are byte-identical `0xB62C8F0`. They form a valid nested
call chain, so this is not coincidence:
- `sleepq_wait_sig` calls `sleepq_catch_signals`, RA = 0x80e4710c (+S = 0x8c4739fc) ✓
- `sleepq_catch_signals` calls `sleepq_switch`, RA = 0x80e472c7 (+S = 0x8c473bb7) ✓
- `sleepq_switch` **tail-calls** `mi_switch` (`jmp`, no RA pushed → explains the absent 4th frame)
- `mi_switch` calls `cpu_switch`, RA = 0x80e32b24 (+S = 0x8c45f414) ✓  ← this is THE saved-RIP slot of any blocked thread.

Running extents confirm containment (leaked RA sits inside the running function body, right after the call):
- `sleepq_wait_sig`       run `0xffffffff8c4739f0` (RA +0x0c)
- `sleepq_catch_signals`  run `0xffffffff8c473a70` (RA +0x147)
- `mi_switch`             run `0xffffffff8c45f320` (RA +0xf4)

The other 13 leaked RAs belong to shallower frames (kern_select / seltdwait /
_sleep / selscan / malloc / fdalloc) whose 14.22 bodies drifted vs 14.00, so they
don't land on 14.22 post-call sites — expected, and not needed: three exact
nested matches pin S to the byte.

## Useful running addresses (static + 0xB62C8F0)
| function (DB name) | static | running |
|---|---|---|
| `kern_select` | 0xffffffff806f6580 | `0xffffffff8bd22e70` |
| `subr_trap_return_to_user` | 0xffffffff806f3290 | `0xffffffff8bd1fb80` |
| `cpu_switch` (thread_switch_to_next) | 0xffffffff808c1db0 | `0xffffffff8beee6a0` |
| `mi_switch` (sched_mi_switch_accounting) | 0xffffffff80e32a30 | `0xffffffff8c45f320` |
| `sleepq_switch` (sleepq_wait_block_thread_switch) | 0xffffffff80e46fd0 | `0xffffffff8c4738c0` |
| `sleepq_catch_signals` | 0xffffffff80e47180 | `0xffffffff8c473a70` |
| `sleepq_wait_sig` (sleepq_wait_thread_resume_status) | 0xffffffff80e47100 | `0xffffffff8c4739f0` |

For any other gadget/function: look up its static VA in `14.22/knw_names.txt`
and add `0xB62C8F0`.

> CAVEAT: these running addresses assume the 14.22 function *starts* sit at the
> same image offset as 14.00. The three sleepq/mi_switch anchors are proven
> correct. Shallower-frame functions (kern_select etc.) may be a few bytes off in
> 14.00; re-verify any non-anchor function's running address against a fresh leak
> if the ROP chain reuses it, or anchor new gadgets off the three proven frames.
