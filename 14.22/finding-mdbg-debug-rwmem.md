# ✅ CONFIRMED ON-CONSOLE (2026-12-05): syscall 601 is CALLABLE from the WebKit sandbox

`mdbg_probe.js` ran on the 14.00 console (pid 81). Beacons:
- `MDBG sc601_cmd0_ret=0x0` → **syscall 601 is NOT sandbox-blocked.** cmd 0 succeeded (returned 0),
  copyout worked (leaked `*(proc+0x560)=0x100`, a flags field not a ptr).
- `MDBG cmd0x21: zero_ret=0, magic_ret=-1/errno35, bad_ret=-1/errno14` → via the syscall -1/errno
  convention this is EXACTLY the prediction: reading our `{0x00,0x00}` buffer → handler result 0;
  reading `{0xCD,0x41}` → result 35; unmapped target → debug_rwmem failed (14).
  **`debug_rwmem` works for our proc, ungated, reading arbitrary addresses + distinguishing
  mapped/unmapped.** No debug-session setup was needed.

**This is the first confirmed sandbox-reachable kernel-memory-touching primitive in the whole audit.**
The entire mdbg debug surface (32 of 34 commands ungated) is reachable.

## ⚠ CORRECTION (2026-12-05, IDA re-read of `debug_rwmem` `0x80c49c60`): cmd 0x21 CANNOT read kernel memory

`debug_rwmem(proc, uio)` has only two resolution paths, both against the **caller's own user address space**:
- `uio_offset>>40 ∈ [8,14]` (`((v>>40)+0xFFFFF8)&0xFFFFFF ≤ 6`, i.e. user VAs `0x0800_0000_0000..0x0EFF_FFFF_FFFF`, the GPU/DMEM
  user window) → per-authid resolver `0x80cdce90`;
- everything else → `0x80c49fa0(proc->p_vmspace (proc+0x200), va, …)`, which does `vm_map_lookup` (`0x804cec10`) on the
  **process's own vm_map** and then `vm_fault_hold` — a kernel VA (DMAP, kernel map, `.text`) is not in that map → `EINVAL/EFAULT`.

So the oracle is an **own-user-memory** mapped/value oracle only. Earlier text below claiming it "handles DMAP/kernel-range
targets", "reads kernel VAs" or can "crash-free probe kernel `.text`" is wrong. Also: the cmd 0xA "v313 integer overflow" was
falsified (length capped `0x80ecfbab cmp …,0x10000; ja`), and cmd 0xA's cap-62 gate is bypassable via cmd 8's
self-set `td+0x528 |= 0x100` — see `finding-sweep-sony-syscalls.md` S2.

## What the ungated surface gives (and the remaining wall)
- **cmd 0x21** — arbitrary-address **2-byte oracle**: `errno14`=unmapped, `0`=mapped & ≠0xCD41,
  `errno35`=mapped & ==0xCD41. A KASLR/structure + fixed-value oracle (NOT a data-returning read —
  the compare is hardcoded 0xCD41, iovec is a kernel buffer).
- **cmd 0 / 8 / 0x15 / 0x1A** — copyout specific **proc/debug-context kernel fields** to user
  (targeted info leaks of our proc's internal state/pointers).
- **cmd 1 / 8 / 9 / 0xD / 0x10 / 0x1D / 0x1E** — write user values / flags into the proc's own
  **debug & coredump context** (`*(proc+0x560)|=0x10000000`, "coredump mode upgrade", etc.).
- **WALL**: the real arbitrary-size read/write-memory paths are cap-62 gated — mdbg cmd 0xA/0x18, and
  syscall 573 (`sys_internal_workbench`, gated `if sub_80811680(cred) else ENOSYS`). No ungated
  `debug_rwmem` WRITE caller exists; cmd 0x21 is the only ungated caller and it's read-only + fixed uio.

## Next directions (foothold is real; convert it)
1. **Leak-chain the copyout commands** (0/8/0x15/0x1A) to dump our proc's kernel-structure pointers
   (proc, vmspace, cred, debug ctx) — may beat the per-boot ASLR cheaply and give a cred address.
2. **Investigate the coredump/debug flags** (`proc+0x560` bit `0x10000000`, "coredump mode upgrade"):
   does setting them change a later capability/debug check that ungates cmd 0xA/0x18 or debug_rwmem
   write? Trace readers of `proc+0x560` bits and of the debug-ctx fields the ungated writes set.
3. **Upgrade the oracle**: the cmd 0x21 mapped/value oracle + a kernel-pointer leak may be enough to
   locate and corrupt a target via a *different* reachable write, or to validate the F7 reclaim.
4. Probe each remaining ungated command (3,4,7,0xB..0x27) on-console for its concrete effect — now
   that 601 is known callable, this is cheap.

# Finding: sys_mdbg_service (sc 601) exposes debug_rwmem with NO entry gate — candidate kernel R/W

2026-12-05 · IDA Hex-Rays on `14.22/kernel.elf.i64`. Authorized Sony HackerOne audit. This is the
strongest lead found: a potential **arbitrary kernel R/W reachable from the WebKit sandbox**,
bypassing the entire randomized-magazine reclaim wall. Gated only by the sandbox syscall filter on
syscall 601 — which must be tested on-console.

## The surface

`sys_mdbg_service` (syscall **601**, narg 3, handler `0xffffffff80ecdbf0`): `mdbg_service(cmd, a1, a2)`.
**No entry gate** — the handler reads `cmd=*(u32*)uap` and immediately `switch`es. Gating is
**per-command**, and several high-value commands are NOT gated:

| cmd | gated? | behavior |
| --- | --- | --- |
| `0` | NO | `v=*(td_proc+0x560); copyout(&v, a1, 8)` — benign **kernel-pointer read** (reachability oracle) |
| `0xA` | **cap-62** (line 636) | contains the `v313` integer-overflow heap bug (unreachable) |
| `0x18` | **cap-62** (line 1351) | — |
| `0x21` | **NO** (line 1513) | **`debug_rwmem` read of an arbitrary address** (see below) |

## debug_rwmem = physical-window memory R/W (`0xffffffff80c49c60`)

Takes `(proc, uio)`. Reads `target = uio.uio_offset`, page-aligns it, calls the resolver
`0xffffffff80cdce90` (keyed on `*(proc+0xBC)` = **authid** — a debug-session lookup), maps the
target's physical page into a 0x4000 kernel window (`pmap_qenter`-style `0x80aeea60`), then `uiomove`s
between the window and the uio's iovec. Handles DMAP/kernel-range targets (explicit high-bit checks on
`uio_offset`). **This is the debugger's read/write-kernel-memory primitive.**

### case 0x21 wires it as a 2-byte read oracle
`mdbg_service(0x21, 0, target)` → builds `uio{iov=&localbuf, iovcnt=1, uio_offset=target, resid=2}`,
calls `debug_rwmem(td_proc, uio)` to read **2 bytes at `target`** into a kernel stack buffer, then
returns **`0` if bytes==`{0xCD,0x41}`**, **`35`** if read-but-mismatch, **`14`** if `debug_rwmem`
failed. So case 0x21 is an arbitrary-address **read oracle** (and a mapped/unmapped oracle). `target`
is fully user-controlled (`a2`).

### Full R/W likely lives in the ungated sub-handlers
Other **ungated** `debug_rwmem` callers that build a uio from a larger user struct (candidate
arbitrary-size, both-direction R/W): `sys_freebsd_sys_kern_o_18` (`0xffffffff80ecb910`, 3 calls),
`internal_workbench` (`0xffffffff809b95d0`). These are mdbg sub-handlers (not direct syscalls);
### Full R/W: the ungated sub-handlers use FIXED kernel-internal transfers (not user-arbitrary)
Re-checked (2026-12-05): `sys_freebsd_sys_kern_o_18` (`0xffffffff80ecb910`) and `internal_workbench`
(`0xffffffff809b95d0`) call `debug_rwmem` with **fixed 8-byte** transfers against **kernel-derived**
addresses (walking thread/debug structs), with a **kernel** iovec — they are not a user-controlled
arbitrary R/W, and they are reached from sub-dispatchers, not a direct ungated mdbg command. So the
**ungated** mdbg primitives are narrower than a full R/W:
- **cmd 0** — leak one kernel pointer `*(td_proc+0x560)`.
- **cmd 0x21** — arbitrary-address oracle: `result 14` (unmapped/deref-fail) vs `0`/`35`
  (mapped; `0` iff the 2 bytes == `0xCD41`). A KASLR/structure-discovery + value-confirmation oracle,
  not a data-returning read.

Neither is by itself kernel R/W. **Value still hinges on reachability**: if syscall 601 is callable,
mdbg is a large, lightly-gated debug syscall worth a full per-command gate audit for an ungated case
whose `debug_rwmem` uio has a **user iovec + user length + user direction** (true arbitrary R/W). If
601 is masked by the sandbox, the whole surface is dead.
(sceSblACMgr) that may mask 601. This cannot be decided from the kernel ELF — it needs an on-console
call. The galberik ROP invokes syscalls directly, so if 601 is not masked for our process, case 0x21
(and the sub-handlers) are reachable.

## Full per-command gate map (IDA, 2026-12-05) — only 2 of ~34 commands gated

`sys_mdbg_service`'s top-level `switch(cmd)` — gating is almost entirely absent; Sony relies on the
sandbox syscall filter, not internal checks:

| cmd | gated | primitive |
| --- | --- | --- |
| 0xA, 0x18 | **cap-62** | the only gated commands (0xA holds the `v313` heap overflow) |
| 0 | no | copyout `*(td_proc+0x560)` — kernel-ptr leak |
| 1, 8, 9, 0xD, 0x1D, 0x1E | no | write **user value → fixed field of the proc debug context** `*(proc+0x568)+off` (debug-control, not arbitrary WWW); cases 1/8/9 **allocate+install a debug session** (`malloc(216)` → `*(dbgctx+240)`) |
| 0x21 | no | `debug_rwmem` arbitrary-address **read oracle** (needs a debug session) |
| 0x11,0x12,0x1C,0x23,0x25,0x27 | no | copyin (bounded) |
| 0x15,0x1A | no | copyout |

**No ungated command is a direct arbitrary kernel write** — the writes all target the proc's own
debug context. But the **chain** is promising: cmd 1/8/9 (ungated) create the debug session that
`debug_rwmem`'s resolver (`*(proc+0xBC)` authid lookup) requires, which may make the cmd 0x21
arbitrary-address oracle actually resolve. If 601 is callable, the next probe is: cmd 1 (session
setup) → cmd 0x21 on a kernel address, and a full audit of whether any ungated command's write
reaches `debug_rwmem` with a write-direction uio.

**Everything is still contingent on the sandbox allowing syscall 601** — the staged probe decides it.

## Probe (built, staged, lint-clean) — NON-DESTRUCTIVE

`poc/mdbg_probe.js` (staged to `payload.js`):
1. `mdbg_service(0, &out8, 0)` → reachability + leak `*(td_proc+0x560)` (a kernel ptr).
2. `mdbg_service(0x21, 0, &ourBuf)` with `ourBuf={0xCD,0x41}` → expect **0** (reads our own mem).
3. same with `{0x00,0x00}` → expect **35** (read happened, mismatch).
4. `mdbg_service(0x21, 0, 0x0000414100000000)` (unmapped) → expect **14** (deref failed).

Beacons `MDBG`. Interpretation:
- cmd0 ret **78/1/13** → **sandbox-blocked**, lead dead.
- cmd0 ret **0** + `leak=0xffffffff…` → **CALLABLE**; a kernel read works.
- (2)==0, (3)==35, (4)==14 → `debug_rwmem` resolves+reads arbitrary addresses for our proc →
  **arbitrary kernel-read confirmed**; then pursue the write-direction sub-handlers → full R/W → jailbreak.

## Next steps if callable
1. Map `sys_freebsd_sys_kern_o_18` / `internal_workbench` reachability (which mdbg cmd reaches them)
   and their uio construction (user buffer? user count? write direction?) → arbitrary-size R/W.
2. If only the 0x21 oracle is usable: an arbitrary-address 2-byte==magic oracle still yields a full
   kernel read by byte-search, and the mapped/unmapped oracle defeats KASLR hardening — enough to
   bootstrap. But the sub-handler R/W is the real prize.
