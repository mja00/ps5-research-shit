# F-selrecord — the two unidentified selrecord callers: CLEAN (no dangling-selinfo UAF)

2026-12-04 · Authorized Sony HackerOne audit, static read-only. Verified with capstone 5.x
directly against `14.22/kernel.elf` (primary) and `13.60/kernel.elf` (cross-check). Unslid link
base `0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. Nothing edited outside this note.

## Verdict

The two call sites flagged as "unidentified selrecord callers" in `kernel-audit-findings.md`
(`0x807556e0`, `0x80b31750`) are now **identified and both CLEAN** — standard FreeBSD poll helpers
whose selinfo is drained before the owning object is freed. No sandbox-reachable dangling-`selinfo`
UAF, and neither would be magazine-free even if it had one.

## selrecord resolved

`selrecord(td, sip)` = **`0x806f8120`** (CONFIRMED): reads `td->td_sel` at `td+0x68`, tests
`stp->st_flags & 0x2` (SELTD_CLOSED), owns panic string `"selrecord: No free selfd on selq"`
(present once in each firmware). Both audited VAs are *function entries that call* selrecord:
- `0x807556e0` → selrecord at `0x8075573e`
- `0x80b31750` → selrecord at `0x80b317d8`

## Site 1 — `0x807556e0` = vn_pollrecord (vnode poll) — CLEAN

Reached via VOP vector → `vop_stdpoll` (`0x805390e0`) → `0x807556e0(vp, td, events)`. Lazily allocs
`vp->v_pollinfo` at `vp+0x170` via `v_addpollinfo` (`0x80755530`, malloc tag `"vnode pollinfo"`),
then `selrecord(td, *(vp+0x170)+0x20)` (vpi_selinfo) when not already ready.

Reachable: `poll(2)`/`select(2)` on any vnode fd with the default VOP_POLL, incl. sandbox-openable
char devices (`/dev/dce`, `/dev/hid`, …). No priv_check.

Free-path drain (CONFIRMED): `vdropl` (`0x80752600`) on last-ref/doomed teardown does, on
`vp->v_pollinfo != 0`: `knlist_clear(vpi+0x30)` → **`seldrain(vpi+0x20)`** (`0x806f7f40`) →
`knlist_destroy` → `mtx_destroy` → `free(vpi, M_VNODEPOLL)`. `seldrain` @ `0x806f7f40` is the
drain-only thunk `mov esi,-1; jmp 0x806f7f50` (doselwakeup(sip,-1)) — re-verified. Drained address
`vpi+0x20` is byte-identical to what vn_pollrecord records into. **Drain precedes free.**

Zone: dedicated `M_VNODEPOLL` tag — not a shared content-controlled small-malloc bucket anyway.

## Site 2 — `0x80b31750` = per-sockbuf poll helper (Sony socket, sopoll-style) — CLEAN

Reached via `sopoll` (`0x80a3d760`) which calls `0x80b31750(sb, events, td)` once per sockbuf
endpoint; records `selrecord(td, sb->sb_sel)` where `sb_sel` = `sb+0x98` (accessor `0x80cf34a0`:
`return sb+0x98`). Reachable via `poll/select` on a socket fd (sandbox already uses UDP loopback).

Free-path drain (CONFIRMED on the wakeup path): the sowakeup-equivalent `0x80b34e70` calls
**`selwakeup(sb+0x98, PSOCK)`** (`0x806f8240`, tail-calls doselwakeup) on state change, waking and
draining `si_tdlist`. Endpoints are pool-recycled (`0x809c49d0` alloc / `0x809c4cc0` release marks
`"<UNUSED>"`, no raw kernel free), via the standard soisdisconnected → sorwakeup/sowwakeup →
selwakeup ordering. CLEAN. (The sibling pipe poll path — `pipe_poll 0x80a117c0` / `pipeclose
0x80a11ef0`, selinfo at pipe+0x58 — was also spot-checked and drains via selwakeup+seldrain.)

## 13.60 cross-check — firmware-stable
Both ELFs carry exactly one each of `"selrecord: No free selfd on selq"`, `"vnode pollinfo"`, and
`"vdrop: holdcnt"` — same FreeBSD-derived structure and drain ordering in both; no divergence.

## Bottom line
Record both as audited-clean. Remaining §10 "New UAF surface" leads still open: multicast
imo/im6o option arrays, Sony socket level `0xfffe` options.
