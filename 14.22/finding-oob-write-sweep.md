# OOB-write sweep (attacker index/offset/length into heap) — 2026-12-12

Authorized Sony HackerOne audit. Static 14.22 (Hex-Rays full-kernel dump `decomp_all.jsonl`,
19,318 functions) + raw-asm (rizin) + kxref. Strategy option 2: find ONE OOB write with
attacker-controlled index/offset/length, reachable unprivileged, ideally into a 257..512 malloc
buffer (ucred's 512 bucket) → **data-only cap-62 set, no gadget/CFI/RVA needed**.

## Why option 2 (vs the dead write-primitives)
Every fire-based write path is walled: S1 cross-cache can't win from WebKit; bt knlist panics right
after the write; dce F7 fire never reaches the gadget; the cred-alias free-primitive hunt (2026-12-06)
was negative. An OOB *store* with a controlled index/length sidesteps all of that: it needs no UAF
reclaim race and no CFI-valid function pointer. Land one into a neighbouring cred (or any 512 object
we can forge) and cap-62 falls out.

## Surface swept (all copy/zero/store shapes)
Scanners: `oob_write_scan.py` (copyin/memcpy/memmove/qmemcpy, computed dst or var len → 190),
`oob_string_zero_scan.py` (bzero `0x80460C20`, memcpy `0x80460CE0` → 687). Plus a computed-index-store
pass (`*(T*)(base+var)=…`, 1460 fns) cross-filtered to copyin-bearing and literal-malloc functions.

| Shape | Count triaged | Result |
|---|---|---|
| copyin length (`16*v`, `32*a3`, caller len) | 109 (`oob-copyin-lengths.md`) | 65 SAFE, 2 GATED, 6 generic wrappers → caller-traced below |
| array-insert memmove (attacker index) | 7 (`oob-insert-memmoves.md`) | all SAFE (counts kernel-maintained, `0x10001` clamps) |
| qmemcpy/indexed store, computed offset | ~20 (own triage) | all SAFE/GATED (clamped index or shell_core gate) |
| bzero/memcpy zero-fill, `CONST - var` len | 687 (`oob-string-zero.md`) | all guarded or kernel-internal (page/block aligned) |

## Generic copyin-wrapper callers (the last open class) — traced 2026-12-12
The 6 UNRESOLVED wrappers in `oob-copyin-lengths.md` just forward `copyin(user,dst,len)`; safety is
per-caller. Closed:
- `0x8051c1c0`: sole real caller clamps count to 8 recs into a 0x100 **stack** chunk. CLOSED.
- `0x80e1b1f0` (`pslinkSys_copyin`, 12 callers): all fixed-length (0x1/0x4/0x14/0x3e/0x40) except two
  variable sites (`0x807327f5`, `0x80cccc05`). pslink = DualSense **adapter/HID/DFU control** path; the
  userland copyin caller is a **privileged system process (ShellCore/SysCore)**, not the WebKit/game
  sandbox. GATED (privileged control path). [Variable sites land in a truncated megafunction + a
  jump-table desync region; not chased further given the gate.]
- `0x80ba0d40` (18 callers, camera/audio/hid-deviceinfo): representative sites are fixed-length —
  camera `sceCameraDevSetAttributeSingle` `0x804e46a3` = **16 bytes into a stack buffer** (SAFE);
  hid device-info `0x80cd9a45` = const `1152` into object field `a2+1112` (fixed-struct, not attacker
  length). No attacker-length site found.
- `0x80ba0660`, `0x805500e0`, `0x8066ed80`: remaining generic wrappers; callers in `0x8080fxxx`/
  `0x80e0axxx` not exhaustively length-traced. **Only genuinely-open residue** (low priority: these
  are error-translating wrappers, and every sampled caller so far is fixed-length).

## Named-DB reachability confirmation (2026-12-12)
The prior sweep guessed reachability from VA regions. Re-done against the **named** IDA DB
(`kernel_named_next_work.i64`, ~25k real function names; headless via `tools/ida_decomp.py`,
name map `knw_names.txt`). Joined names onto every variable-length copyin site and filtered to
sandbox/game-reachable subsystems (sys_*, ioctl, sock, dmem, gpu, hid, camera, dce, umtx, aio,
ip6). Every reachable site decompiled with real context resolves bounded or gated:
- `copyin_array_umtx_wake_queue` (0x8058b0b0): copyin `min(count,128)*8` into a 128-qword **stack**
  buffer. Bounded. (umtx op, reachable.)
- `sce_dmem_copyin_range_dispatch`/`_pager_dispatch` (0x80589e30/0x8058a620): fixed 16/24 B into
  stack. Bounded. (Actually umtx ops; name is mislabeled.)
- `a53io_scf_ioctl` (0x80be3e60): `malloc(0x48)` then `copyin(72*count)` — but `count` forced `== 1`
  (`*(a3+10) != 1` → EINVAL) AND the path is `sys_is_devmode_enabled()`-gated. Balanced + GATED.
- `gbase_pipe_copyin_buffer` / s3da (0x80a40c20): copyin `a3` clamped `<= 0xA000` into the fixed
  `s3daTempBuff` staging buffer of that size. Bounded.
- `hid_copyin_user` (0x805500e0, a general wrapper despite the name) and `camera_copyin_checked`
  (0x80ba0d40): every sampled caller passes a fixed length into a sized object field or stack buffer.
- `pslink_sys_copyin` (0x80e1b1f0): privileged ShellCore control path. GATED.

Net: no reachable unclamped attacker-length copyin into a heap object. The negative is now
**reachability-confirmed**, not inferred.

## Conclusion — NO clean OOB-write primitive on the reachable surface
No unprivileged, unclamped, attacker-length/-index heap write found. Every candidate is one of:
bounded by an internal count/clamp, a stack destination (out of scope, swept prior), privileged
(shell_core / pslink / cap-62), or a fixed constant length. Consistent with the project's standing
wall: cap-62 is reachable only through a genuinely new bug.

## Remaining leads (ranked)
1. **`0x80ba0660`/`0x805500e0`/`0x8066ed80` callers** in `0x8080fxxx`/`0x80e0axxx` — finish the
   length-trace; the only unaudited copyin-length residue.
2. **Fixed-length driver copyins into object fields** (e.g. `0x80cd9a45`: 1152 into `obj+1112`) —
   different bug class: object-overflow if a destination struct is undersized. Low probability but
   mechanically checkable (compare each const length vs the allocation size of its destination type).
3. `0x8068da50`/`0x80e804c0` (`0x10000 - a4` FS zero-fill) — only if a filesystem/buffer path lets an
   unprivileged caller drive block offset `a4` past the block size.

## Named IDA DB (major tooling upgrade, 2026-12-12)
`kernel_named_next_work.i64` (1.1 GB) has ~25k **real** function names from a prior RE session —
vastly better than the stock `sub_`-named `decomp_all.jsonl` this sweep originally used. No live IDA
holds it (stale 0-byte lock). Reusable headless access:
- `tools/ida_decomp.py <fullVA>...` — Hex-Rays pseudocode + named callers, via idalib against a
  scratch copy (real .i64 untouched). `PYTHONPATH=/home/matta/ida-pro-9.4/python python3 …`.
- `knw_names.txt` — VA→name map; grep to pick targets by subsystem.
Only 5 structs are applied (names, not types). This DB should drive all further kernel audit; the
unnamed decomp is obsolete.

Artifacts: `oob_write_scan.py`, `oob_string_zero_scan.py`, `oob_candidates.jsonl`,
`oob_sz_candidates.jsonl`, `oob-copyin-lengths.md`, `oob-insert-memmoves.md`, `oob-string-zero.md`,
`knw_names.txt`, `tools/ida_decomp.py`.
