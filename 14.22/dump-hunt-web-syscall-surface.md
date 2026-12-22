# WebKit content-process syscall / device surface on 14.00

**Date:** 2026-12-20 · **Scope:** decrypted 14.00 userland only (`libkernel_web.sprx`, `libkernel.sprx`,
`libkernel_sys.sprx`, `NKWebProcess.self`, `libScePosixForWebKit.sprx`, `libSceNKWeb*.sprx`,
`gpu-net/libSce{GnmDriver,VideoOut,Net,NetCtl}.sprx`). Static analysis only; no console/network use.
Addresses are unslid 14.22 link addresses unless marked RVA (module-relative). Tags: **[V]** verified
by disassembly/bytes this session, **[D]** derived, **[I]** inference.

## Ranked TL;DR

| # | Candidate / result | What it yields | Reachability | Determinism | Single next step |
|---|---|---|---|---|---|
| 1 | **Signed-index OOB in the GPU register-shadow accessors** `0xffffffff80bf43d0` (write), `0xffffffff80bf46b0`/`0xffffffff80bf3570` (read), `0xffffffff80bf4720` (write3). Disasm has `cmp r14, 0x20000; jl` (signed) then `mov dword ptr [rax + r14*4], ebx` / `mov ebx, [rax + rbx*4]`. A negative index bypasses the bound and gives an OOB kernel dword write/read relative to the 0x20000-entry shadow array (`DAT_ffffffff83dea538`). | Arbitrary-relative 4-byte kernel R/W **if a caller forwards a user-controlled index**; none does in the audited WebKit-reachable path. | **Not reachable today** via the audited gc/dce ioctls: every caller in `gc_ioctl_internal` and its helpers passes constant indices (`0x31c7..0x31cf`, `0x20ad..0x20b0`, `0x2232/2233`, `0x2262/226e/2278`, `0x203a`, `0x2004`). All 1313/116/295/1173 callers must still be screened for a variable index. | N/A (latent) | Static: grep all call sites of the four helpers for an argument derived from `uap`/copyin (not a constant); if found in any gc/dce/other ioctl, it is a clean upgrade from a single small write to full kernel R/W. |
| 2 | **`libkernel_web` is not a reduced syscall library** — it is `libkernel` with 8 exports removed. All 331 unique syscall stubs are also in `libkernel` (339) and `libkernel_sys` (443); export NIDs are identical; 1280 web exports are a strict subset of 1316 kernel exports (0 web-only). | WebProcess can invoke every normal app-accessible wrapper, including all Sony numbers (e.g. `regmgr_call` 532 → NID `7NwggrWJ5cA`, `jitshm_create` 533 → `avvJ3J0H0EY`, `blockpool_open/map/unmap` 653/654/655 → `JVgZfJt3ZqQ`/`99XpfyBTg9c`/`KZchfealTT4`, `mdbg_service` 601 → `LYbbZxXNAns`, `ioctl` 54 → `PfccT7qURYE`/`wW+k21cmbwQ`). No userland wrapper filtering exists; only kernel gates apply. | Determined statically from decrypted libraries; kernel gates decide per process authid. | N/A | None needed for the library itself; treat every kernel gate in prior audits as the real boundary. |
| 3 | **Previously unaudited wrapper entries examined here are clean or ENOSYS:** `__cap_rights_get` 515, `test_debug_rwmem` 619, `thr_resume_ucontext` 635, `cap_rights_limit` 678, `cap_ioctls_limit` 679, `cap_ioctls_get` 680, `cap_fcntls_limit` 681, `cap_fcntls_get` 682 all return **78 (ENOSYS)**; `set_uevt` 640 is a `return 0` no-op. `procctl` 689, `getgroups` 79, `setgroups` 80, `setlogin` 50, `revoke` 56, `dmem_container` 586, `reserve_2mb_page` 675, `chflagsat` 685, `cpuset_getaffinity/setaffinity` 487/488, `mname` 588, `get_authinfo` 587, `set_vm_container` 559, `mmap2` 725 (covered by prior VM sweep) show fixed/bounded copyins and/or privilege gates. | No new primitive; no upgrade path. | Mostly gated (`priv_check`, cap62, credential visibility) or user-owned data. | Deterministic/none. | None. |
| 4 | **Device/ioctl inventory:** 53 unique `/dev/gc` requests (group 0x81), 8 `/dev/dce` (group 0x82), 4 `/dev/dipsw` (group 0x88), 7 `/dev/bpf0` (group 0x42), 1 `/dev/wlanbt` (group 0x74), 21 socket `SIOC*` requests (group 0x69), 1 unresolved group-0x50 request `0x802450c9`. All 53 gc dispatcher cases were mapped; the ones not already in `gc-exec-ioctl-map.md` are GPU register shadow reads/writes with constant indices, user values masked (≤7 bits or page-aligned), fixed-state queries, or EINVAL/unsupported (`0xc104810f` has no case in the kernel dispatcher). DCE common handler `0x80a751e0` was previously cleared in `finding-frameshift-class.md`; our dispatcher re-check matches (sensitive subcommands cap62-gated). | GPUs state/register control only; no user-controlled kernel pointer/length; no path to full kernel R/W. | gc/dce reachable; bpf/wlanbt/dipsw blocked in the live sandbox open sweep (finding-large-kmem). | N/A | If interested in GPU-side primitives, audit `0xc010812c` (`gc_pm4_clearstate_patch`, M∈{2,3}-gated, copies a validated user patch list of ≤1024×8 bytes into clearstate buffers) only if a gen-2/3 context is reachable from WebKit. |

**Bottom line:** this surface adds no deterministic primitive that upgrades the F12 single-write/KASLR leak
or bypasses the GPU stale-PTE race. The one non-trivial new datum is the signed-index bug in the GPU
register-shadow helpers; it is not reachable from the WebKit-exposed ioctls we inventoried, and its
reachability reduces to a static caller screen.

---

## 1. Syscall surface extraction and diff

Method: parsed `PT_LOAD` executable segments, matched the PS5 syscall-stub pattern
`48 c7 c0 <imm32> 49 89 ca 0f 05` (plus `b8 <imm32> 0f 05` fallback), and decoded the immediate **[V]**.

| Module | Stub sites | Unique numbers | Range | Notes |
|---|---:|---:|---|---|
| `libkernel_web.sprx` | 335 | 331 | 1–733 | duplicates: 1, 59, 340, 454 appear at two stub RVAs each |
| `libkernel.sprx` | 343 | 339 | 1–733 | superset of web |
| `libkernel_sys.sprx` | 447 | 443 | 1–734 | superset of kernel/web |

Set differences **[V]**:
- `libkernel_web − libkernel = ∅`.
- `libkernel − libkernel_web = 8`: 700 `apr_submit`, 701 `apr_resolve`, 702 `apr_stat`, 703 `apr_wait`,
  704 `apr_ctrl`, 709 `streamwrite`, 712 `saved_app_delete`, 715 `ioreq`.
- `libkernel_sys − libkernel_web = 112` (link/mount/chroot/ktrace/kld/... and extra Sony/service entries);
`libkernel_sys − libkernel = 104`.

Export-symbol comparison (by NID base) **[V]**: `libkernel_web` has 1280 exports, `libkernel` 1316;
all 1280 web NIDs exist in `libkernel`, and no NID maps to different syscall numbers. Therefore the web
library is byte-for-byte the same wrapper API minus 36 exports; the kernel, not this library, is the
WebProcess boundary.

Sony/extended numbers: 149 of the 331 numbers are ≥ 499 (Appendix A). Export NID mapping covers 273 of
331 numbers directly; 58 numbers are hidden/alias stubs with no export symbol at that exact RVA (marked `–`
in Appendix A). Examples of NID→number pairs verified from the symbol table: `ioctl` 54 =
`PfccT7qURYE`/`wW+k21cmbwQ`; `open` 5 = `6c3rCVE-fTU`; `regmgr_call` 532 = `7NwggrWJ5cA`;
`jitshm_create` 533 = `avvJ3J0H0EY`; `blockpool_open` 653 = `JVgZfJt3ZqQ`; `blockpool_map` 654 =
`99XpfyBTg9c`; `blockpool_unmap` 655 = `KZchfealTT4`; `mdbg_service` 601 = `LYbbZxXNAns`.

Other requested libraries contain **zero raw `syscall` instructions** and import libkernel wrappers:
`NKWebProcess.self` (96 imports), `libScePosixForWebKit.sprx`, `libSceNKWebKit.sprx`,
`libSceNKWebKitRequirements.sprx`, `libSceNKWeb.sprx`, `libSceNKWebCdlgInjectedBundle.sprx`, and the
gpu-net libraries **[V]**. Their kernel surface is therefore the libkernel (`libkernel_web` in the web
process) export set above; their device/ioctl surface is in §3.

## 2. Prior coverage and the entries not previously audited

Prior coverage was cross-checked with `rg` over all `14.22/*.md` and `14.22/archive/*.md` (Appendix A
`prior hits` column). Most zero-hit names are either benign standard FreeBSD syscalls (`chdir`, `chmod`,
`getgid`, `clock_gettime`, ...), already covered under subsystem reports (`evf`/`osem`/`namedobj` in
`finding-namedobj-groom-victim-sweep.md`; `ksem_*`/`dynlib_*`/`mname`/`thr_get_ucontext`/`virtual_query_all`
in `finding-sweep-sony-syscalls.md`; `aio_*` in `kernel-audit-findings.md`; `cpuset_*` in
`finding-syscall-corruption-hunt-2026-12-17.md`; `mmap`/`mmap2` and `dmem_container`/`set_vm_container`/
`reserve_2mb_page` in `finding-sweep-vm-dmem.md`; `workspace_ctrl` in
`finding-copyin-stackoverflow-sweep.md` and `finding-kmem-large-alloc-forward.md`; `ffclock` etc. trivial).

### 2.1 Handlers newly checked (missing from the earlier named sweeps)

| # | Syscall | Handler (14.22) | Finding |
|---:|---|---|---|
| 515, 619, 635, 678–682 | `__cap_rights_get`, `test_debug_rwmem`, `thr_resume_ucontext`, `cap_*` | `0x806a4210`, `0x80c4a590`, `0x806421e0`, `0x806a4200/220/230/240/250` | All are `return 78` (ENOSYS) **[V]**. Also `set_uevt` (640) at `0x80cb5740` is `return 0` **[V]**. |
| 50 | `setlogin` | `0x804b3700` | `priv_check(td,0xa1)` first; `copyinstr` into 0x21-byte request, copies 0x21 bytes into the session login buffer under locks; no overflow/OOB **[V]**. |
| 56 | `revoke` | `0x80b0c4c0` | `priv_check(td,683)` before `namei`/vnode work; gated **[V]**. |
| 79 | `getgroups` | `0x804b0d30` | Reads `ngroups` from cred (+0x10), `copyout(cred->cr_groups, user_ptr, ngroups*4)` after requiring user `gidsetsize >= ngroups`. Array/pointer are consistent with `setgroups`; no unchecked length **[V]**. |
| 80 | `setgroups` | `0x804b1a70` | Rejects `ngroups > max+1`, allocates the new 0x168 cred with either inline 16-entry array or a power-of-two/rounded user-count buffer (`ngroups < 0x1000` path), copies exactly `ngroups*4`, insertion-sorts within bounds, swaps under the proc lock, frees old cred. No copyin/OOB mismatch found **[V]**. *(Allocation is in the 512 kmem bucket, already covered by the cred-zone audit.)* |
| 487 / 488 | `cpuset_getaffinity` / `cpuset_setaffinity` | `0x80a4ccf0 → 0x80a4cd00`; `0x80a4d0c0 → 0x80a4d0d0` | Standard FreeBSD cpuset copyin/copyout with size check `0x11 ≤ size` and cpuset lookup/refcounts; not re-reported (already in cpuset sweep) **[V]**. |
| 586 | `dmem_container` | `0x805d6ef0` | Query sets the return value only; set path is `priv_check(td,0x2ad)`, requires container id < 5 and a live container entry. Bounded **[V]** (matches `finding-sweep-vm-dmem.md`). |
| 588 | `mname` | `0x80ce40d0` | Range-checks address+length against the caller's map min/max (own map), `copyinstr` 0x20 bytes, then bounded PMAP update; no arbitrary kernel pointer **[V]**. |
| 589–593, 604, 656, etc. | `dynlib_*` | prior Sony sweep | Already audited; only 535/536 list/info entries and some devkit-gated ones remain, no new issue. |
| 675 | `reserve_2mb_page` | `0x804db8f0` | Writes three fixed globals to disabled/default values (`1`, `-1`, `0`); effectively a no-op on retail **[V]** (matches VM sweep). |
| 685 | `chflagsat` | `0x80b096d0` | Rejects flags with bits outside `~0x200` (`(flags & 0xfffffdff)!=0` → EINVAL), then calls the file-flag core; no user pointer/len issue **[V]**. |
| 689 | `procctl` | `0x80d0b5f0` → `0x80d0b7e0` | Copies fixed sizes only: op 1/7 copyin 4 bytes, 5 → 72 bytes, 6 → 80 bytes, 4/8 copyout 80/4 bytes; operations 1–8 dispatched under the procctl lock, pid lookup with `p_cansee`; no user-controlled length or kernel pointer found **[V]**. |
| 725 | `mmap2` | `0x80ce0610 → 0x80cdff60` | Thin wrapper to the `mmap` core; length/offset/rounding checks and maxprot downgrade were audited in `finding-sweep-vm-dmem.md` (line 128) **[V]** (re-verified wrapper only). |
| 559 | `set_vm_container` | `0x80ce3ff0` | `priv_check(...,685)` before changing; accepts only -1/0/1 and an existing container entry; query returns current. Bounded **[V]**. |

### 2.2 Other remaining zero-hit entries

The remaining zero-hit names in Appendix A were triaged as either:
- standard FreeBSD configuration/identity syscalls (`chdir` 12, `chmod` 15, `chflags` 34, `fchflags` 35,
  `getegid` 43, `getgid` 47, `getlogin` 49, `setreuid/setregid/setegid/seteuid` 126/127/182/183,
  `getitimer/setitimer` 86/83, `setpriority/getpriority` 96/100, `getrusage` 117, `settimeofday` 122,
  `adjtime` 140, `setgroups` already above, ...), which are either privileged through their own `priv_check`
  or copyout into caller-owned memory with fixed sizes; or
- already audited in the subsystem sweeps cited above.

No entry in this set showed a user-controlled kernel pointer, unchecked copyin/copyout length, OOB index,
or refcount/lifetime divergence.

## 3. Device paths and ioctls

Full listings are in Appendix B. Summary of what the WebKit-side libraries actually open **[V]**:

| Library | Paths | Ioctl classes / request groups | Prior audit |
|---|---|---|---|
| `libSceGnmDriver.sprx` | `/dev/gc` (RVA 0xffb4, xrefs 0x4efe/0x576e/0x593d) | 53 unique group-0x81 requests via PLT `0x84f0` | `gc-exec-ioctl-map.md` covered 19; **we mapped the full dispatcher `0xffffffff80926970` this session** |
| `libSceVideoOut.sprx` | `/dev/dce`, `/dev/dipsw` | 8 unique group-0x82 (dce), 4 unique group-0x88 (dipsw) | dce ungated subset in `finding-dev-ioctl-hunt-2026-12-17.md`; flip-control `0x80a751e0` cleared in `finding-frameshift-class.md`; dipsw open-blocked live |
| `libSceNet.sprx` | `/dev/bpf0`, `/dev/notification4`, `/dev/wlanbt` | 7 group-0x42 (`bpf`), 1 group-0x74 (`wlanbt`), 21 group-0x69 socket `SIOC*`, 1 group-0x50 (`0x802450c9`) | bpf/wlanbt/dipsw not openable live (`finding-large-kmem-exploit-hunt.md`); network stack covered in `finding-sweep-net*.md` |
| `libSceNetCtl.sprx` | none | no ioctl import | — |
| `libSceNKWeb*.sprx`, `libScePosixForWebKit.sprx`, `NKWebProcess.self` | `/dev/null`, `/dev/urandom`, `/app0/*`, `/tmp` only | no ioctl import, no raw syscall | — |
| `libkernel_web.sprx` | internal helper strings only (`/dev/dmem%d`, `/dev/notification%d`, `/dev/gbase`, `/dev/a53mm`, `/dev/icc_*`, ...; see Appendix B.1) | no fixed request immediates; generic ioctl wrapper | — |

### 3.1 `/dev/gc` dispatcher (`0xffffffff80926970`) — commands not in prior table

Prior `gc-exec-ioctl-map.md` mapped the submit/queue/frame commands. Our decompile of the full dispatcher
resolves the remaining group-0x81 requests **[V]**:

- **Read/query (ungated or gen 2/3):** `0x4004812b` reads GPU reg `0x226c` into a user ushort pair;
  `0x40048135` writes `FUN_80bf3570(0x203a)` (GPU reg read) to user; `0x4004813d` queries ring state;
  `0x4004813e` reads reset status; `0x40108129` reads regs `0x2278/0x226e/0x2262` into 16 user bytes;
  `0x40088137` returns a 64-bit GPU/VMem value via `FUN_80682be0`; `0xc0048113` returns
  `dev+0x41160`/status; `0xc0048115` returns and zeroes `dev+0x41164`; `0xc004812e` returns ctx booleans.
  These are information-only; none leak kernel memory outside fixed device state **[V]**.
- **State/GPU-shadow writes (user value bounded/masked):**
  `0x80048126` (gen 2/3) sets ctx flags/`ring+0xa0` from user bool;
  `0x8004812a` writes user bits `(u16 & 0x1ff | 3<<9)` to GPU shadow reg `0x226c`;
  `0x80048134` sets `ring+0xd1` bool; `0x8004813c` calls `0x80928380`;
  `0x80088136` (gen 2/3) sets ctx queues `ctx+9/10` and `ring+0xe0` from user value `<2`;
  `0x80108128` (gen 2/3) writes three GPU shadow regs `0x2278/0x226e/0x2262` from user dwords
  (top-24/whole-dword/shifted-2); `0x80088140` is system-authid only and calls `0x806a1460` with a user
  value `≥0xc080`; `0xc00c8110` writes GPU shadow regs `0x2232/0x2233` with page-aligned user values
  constrained to `0x4000..0x8000`; `0xc030811e` (`0x80928ad0`) accepts an 8-bit flag mask plus seven
  user dwords, masks each to 7 bits, writes ctx fields and GPU shadow regs `0x31c7..0x31cf` **[V]**.
- **Gated or fixed:** `0xc010812c` (`gc_pm4_clearstate_patch`, gen 2/3) validates count `<0x401` and
  entry-buffer size `<0x2000`, copyins a user patch list and patches the clearstate buffer; no kernel
  OOB in the checked path. `0xc0848119`: `*arg=0x18001` is cap62-gated (`FUN_808116e0(cred+0x40)`) and
  sets a global index after index `<0x21`/bitmask check; `*arg=0x10001` is ungated but writes fixed GPU
  shadow regs `0x20ad..0x20b0` with page-aligned/masked user values. `0xc010810b` writes two fixed
  64-bit constants to the user buffer. `0xc0408121` (`gc_init_queue_context`) and `0xc0488131` were
  previously mapped. `0xc104810f` has **no comparison/case in the 14.22 dispatcher** (byte search for the
  constant returns 0), so the library request is unimplemented on this kernel **[V/I]**.
- **Trivial/unimplemented:** `0xc0288130` calls `0x805b32d0` (`return 0`); `0xc0048114` merely does the
  debug lock/unlock; `0xc0048118` is system-authid-only; `0xc0048116` (gen<2) only increments a counter /
  calls `0x8053c270`; `0xc004811d` (gen<2) sets ctx flags 0/1; `0xc004811f`/`0xc0108120` return fixed
  status; `0xc0088109` copies out 4 zero bytes from stack to a user pointer via `0x80991330`.
- `0x80088138`, `0x8004813f` target system-authid checks (`iVar4 != 0`) and are not WebKit-reachable.

The register-shadow helpers themselves are the only noteworthy bug-shaped thing found:
`0x80bf43d0` at `0xffffffff80bf43f5` has signed `cmp r14,0x20000; jl`, then at `0xffffffff80bf440e`
`mov [rax+r14*4], ebx`; `0x80bf46b0` at `0xffffffff80bf46f4` reads `[rax+rbx*4]` under the same signed
test; `0x80bf3570`/`0x80bf4720` have the same pattern. All indices observed in the WebKit-exposed
dispatcher paths are constants; no user-controlled index is passed to any of them here **[V for
bounds/disasm, D for reachability]**. Screening all callers of these four helpers for a variable index is
the only open static step that could turn this into a kernel R/W primitive.

### 3.2 `/dev/dce`

Dispatcher `0xffffffff808a1cf0` **[V]**:
- `0x40d08214`, `0x9ce88211`, `0xc0188213`: cap62-gated (`FUN_80811680`) to flip/scanout helpers.
- `0x80088209`: ungated knote/drop by user dword → `0x80e755c0` (prior cleared).
- `0x80288208`: ungated `0x80e752f0` event dispatch (prior cleared).
- `0xc0588212` (`usereop_dequeue`, 4 sites): ungated `0x808a0ee0` (F6 scope; prior audited).
- `0x80208218`, `0x80308217`, `0xc0208219`: ungated into `0x80a751e0` (flip/control handler, cleared in
  `finding-frameshift-class.md`; our re-check finds `0xc0208219` subcommands 2/4/0x18/0x2b are
  cap62-gated, subcommand 0x1a is ungated and returns a handle from `0x80483f20`; `0x80308217` is a
  user-handle switch over 1..0x43 with bounded 8-byte copyout in the `0x2b` path). No new kernel pointer
  or length bug found.
- dipsw group (`0x40048806`, `0x40048807`, `0x40088808`, `0x40088809`) comes from VideoOut's `/dev/dipsw`
  open helper; `/dev/dipsw` is not openable in the WebProcess sandbox sweep, and the handler was not
  re-decompiled here.

### 3.3 `libSceNet` devices and socket ioctls

`/dev/bpf0` (bpf group 0x42: `0x40044266/8c`, `0x4008426f`, `0x8020426c`, `0x80e84290`, `0xc004428d/8e`),
`/dev/wlanbt` (group 0x74: `0x40047400`), `/dev/notification4` (open/read, no ioctl near its xrefs), and
21 group-0x69 `SIOC*` socket requests (e.g. `0x80206910`, `0x8028697b`, `0xc0206911`, `0xc028697b`,
`0xc1146975`). These are standard FreeBSD BPF/interface ioctls; bpf and wlanbt are live-open-blocked, and
the network stack was swept in `finding-sweep-net*.md`. The single group-0x50 request `0x802450c9` is
issued through local wrapper `0x8210` → `ioctl` NID `wW+k21cmbwQ`, on a descriptor from helper `0x74b0`
(called with the string `SceNetInit`). Its full 32-bit constant is absent from the kernel `.text` byte
search, so the owning driver was not resolved **[I]**; it is not a pointer/length-bearing path in the
library and is not a WebKit kernel-memory candidate as far as this static view shows.

## 4. Explicit answer to the "upgrade a small write / F12 leak" question

- No syscall in the 331-wrapper surface was found that converts a one-dword kernel write or the F12
  `RTM_GET` over-read/KASLR leak into full arbitrary R/W without the GPU stale-PTE race. The two
  multi-write paths in the range (dmem container map / `mmap_dmem`, gc submit, `gc_pm4_clearstate_patch`)
  are either confined to the DMEM/GPU VMID (prior audits) or gated to gen 2/3, and the only new
  OOB-shaped code (GPU register-shadow signed index) has no user-controlled index on the WebKit-reachable
  paths.
- Newly checked wrappers add no write primitive: ENOSYS or bounded own-process state.
- The biggest correction to the working model is that `libkernel_web` exposes the same 331 syscall
  wrappers as the normal `libkernel` minus 8 apr/iostore entries; the WebKit sandbox cannot be reasoned
  about from the library imports — only from kernel gates/authid.

## Residual coverage gaps

1. All callers of `0x80bf43d0`/`0x80bf46b0`/`0x80bf3570`/`0x80bf4720` outside the gc dispatcher (other
   GPU/VM ioctls, debug paths) for a user-controlled signed index — one static grep/arg analysis.
2. `gc_pm4_clearstate_patch` inner validator `0x808032b0` only matters if a gen-2/3 (Agc) context is
   reachable from WebKit on 14.00; live evidence so far was legacy mode (gen 0/1) for the loader/current
   title.
3. `libSceNKWeb`/`libSceNKWebKit` import a large set of libkernel exports; we did not enumerate every
   imported NID to confirm which subset of the 331 wrappers each actually calls at runtime — the
   *available* surface is the full libkernel_web set regardless.
4. `0x802450c9` (Net, group 0x50) owning kernel driver unconfirmed.

---

## Appendix A — full libkernel_web syscall inventory (331 unique stubs, 335 stub sites)

RVA is the stub address inside the text segment (vaddr base 0, file offset = RVA + 0x4000). `NID` is the libkernel export symbol wrapping the stub (base64 NID, `#`-variant stripped; `–` = hidden/alias stub with no export symbol at that exact RVA; multi-NID stubs export aliases). `hits` = literal occurrences of the syscall name in prior `14.22/*.md` + `14.22/archive/*.md`; 0 means never named in prior reports (not proof it was never audited — names like evf/osem are covered under subsystem audits).

| # | syscall name | export NID(s) | stub RVA(s) | kern | sys | prior hits |
|---:|---|---|---|---|---|---:|
| 1 | exit | 6Z83sYWFlA8,bSDxEpGzmUE | 0x1bd0a,0x1c720 | Y | Y | 114 |
| 2 | fork | – | 0x1d720 | Y | Y | 39 |
| 3 | read | AqBioC2vF3I,DRuBt2pvICk,L6WLBSYfL6k | 0x1b8d0 | Y | Y | 1581 |
| 4 | write | +P6FRnQJc1E,2RBVSWjzL74,FN4gaPmuFV8,FxVZqBAA7ks,I111PPn2g18,OG8xRaGIpqk,TmkVz5YgHg8,u8M56qpqTtw | 0x1b830 | Y | Y | 1242 |
| 5 | open | +P6FRnQJc1E,2RBVSWjzL74,6c3rCVE-fTU,8Ejov5Yq8ck,A1zOC17L80g,EA4bmgm02o8,I111PPn2g18,L6WLBSYfL6k,TmkVz5YgHg8,V0ey5Vz5F7k,cH6vM6sF5YA,iUohlUDiGac,tSFK-c43YAI,wuCroIGjt2g | 0x1bed0 | Y | Y | 453 |
| 6 | close | +P6FRnQJc1E,2RBVSWjzL74,I111PPn2g18,L6WLBSYfL6k,NNtFaKJbPt0,TmkVz5YgHg8,bY-PO6JhzhQ | 0x1c500 | Y | Y | 323 |
| 7 | wait4 | NKF4F8SQyx4,RFlsu7nfopM | 0x1b0d0 | Y | Y | 2 |
| 10 | unlink | AUXVxWeJU-A,OiunYlyJUvc,VAzswvTOCzI | 0x1d250 | Y | Y | 77 |
| 12 | chdir | 6mMQ1MSPW-Q | 0x1cbc0 | Y | Y | 0 |
| 15 | chmod | fgIsQ10xYVA,z0dtnPxYgtg | 0x1c580 | Y | Y | 0 |
| 20 | getpid | 9thKyBzyAR4,AmJ0mn2l4lM,GGeRJk1XdWc,HoLVWNanBBc,IJnZ6pAGPcA,NH6xARDOVv8,TC+IFjP+pJc,WB66evu8bsU,WkwEd3N7w0Y,YJ7JscWubcU,ciYlptMdvhc,eSgYzXvTPQI,q-2Uxlg-faU,sp+h-CJV1Ns,xRwvvcfZfHM,z0qKN5kkVj0 | 0x1ba50 | Y | Y | 16 |
| 23 | setuid | JVmUZwK-HJU | 0x1b530 | Y | Y | 21 |
| 24 | getuid | kg4x8Prhfxw | 0x1cba0 | Y | Y | 15 |
| 25 | geteuid | tvpHe5kBO4E | 0x1bf10 | Y | Y | 2 |
| 27 | recvmsg | PcKApW9kVoQ,hI7oVeOluPM | 0x1bfb0 | Y | Y | 5 |
| 28 | sendmsg | +L22kkFiXok,aNeavPDNKzA | 0x1c1e0 | Y | Y | 20 |
| 29 | recvfrom | gPcQ3OrFBUA,lUk6wrGXyMw | 0x1cd70 | Y | Y | 20 |
| 30 | accept | 3e+4Iv7IJ8U,B+zfF7bMswI | 0x1b430 | Y | Y | 21 |
| 31 | getpeername | TXFFFiNldU8,rTNM7adVYog | 0x1b250 | Y | Y | 3 |
| 32 | getsockname | 6Gwl39KKUEI,RenI1lL1WFk | 0x1d3f0 | Y | Y | 3 |
| 33 | access | 8vE6Z6VEYyk | 0x1cf10 | Y | Y | 29 |
| 34 | chflags | ixrw0h2tWuI | 0x1d090 | Y | Y | 0 |
| 35 | fchflags | UJrQCyYpyic | 0x1ca40 | Y | Y | 0 |
| 36 | sync | Y2OqwJQ3lr8 | 0x1d950 | Y | Y | 14 |
| 37 | kill | W0xkN0+ZkCE | 0x1beb0 | Y | Y | 18 |
| 39 | getppid | e6ovBo9ZvJc | 0x1b950 | Y | Y | 9 |
| 41 | dup | iiQjzvfWDq0 | 0x1cf70 | Y | Y | 146 |
| 42 | compat10.pipe | -Jp7F+pXxNg | 0x1b8a0 | Y | Y | 0 |
| 43 | getegid | 72rYuYoDTWk | 0x1d5b0 | Y | Y | 0 |
| 44 | profil | CpF21FIEKVQ | 0x1d910 | Y | Y | 0 |
| 47 | getgid | AfuS23bX6kg | 0x1b3d0 | Y | Y | 0 |
| 49 | getlogin | 78FiHequa9U,AfMxh2e9V3Q | 0x1b3b0 | Y | Y | 0 |
| 50 | setlogin | – | 0x1cca0 | Y | Y | 0 |
| 53 | sigaltstack | sHziAegVp74 | 0x1b5f0 | Y | Y | 0 |
| 54 | ioctl | +MZfwzH65JQ,+ooJjRJ+xR4,-uPq82VbRMI,0gkGdPk8dXw,1v23w7Rnkic,1vCEy8EP+gc,1wxFFk3xIhA,2+KZ4mZKp6E,2ICp74QsULo,2XwZJG3Dkss,2wKjID0iGVM,3+E-5EFZxDo,3Fj1v0puUz4,3GqBPApWgPY,3jw-vq4gYLs,45Yurf7lZmU,4AMTAyz32fk,4nAp4pZgV1A,4zUh1kGuaiw,5OEl1mRhUm0,6bX1434czj4,7Q-U-8yN1Hk,7Sd1vnnqEqU,7ga3x+36xrU,8Ejov5Yq8ck,8qHfcUe-Nbo,8uGeBlkKoDE,98LV9dS2Fvw,9yxlvURJU6U,A+S5E4RCh7Y,A1zOC17L80g,ApbTseKUKCI,B+vc2AO2Zrc,B70jHzr4Jj4,BC+OG5m9+bw,BHouLQzh0X0,BJvWKKfmj4w,BjmZn9pYSuk,BohYr-F7-is,C0f7TJcbfac,C3ToW2CA+hM,C8wi8QOUQQk,CA5jcDb2vYI,CEbYeyYuiPQ,EA4bmgm02o8,EaepepH-LmI,Eye1lgCj9yo,FNigDX9ue0g,FeBOnMEm0SY,FxHW5NuEXsY,H59T7YvKI5M,IJQeoUQ3pb4,IJnZ6pAGPcA,Ipau2b5eaHM,Ishr1Sdu024,KoDy4Jazz40,L0v2Go5jOuM,L4GARHYRW0U,LFbwY8r50o8,La7xW-jcZwQ,LdcAla8x5QI,MBuItvba6z8,MCdZ06CSUOc,MKlp-bW1bz8,N9SrpMINuLw,NtOA+0RApBg,OG8xRaGIpqk,PA6ZwQM5tNQ,PBq-OUg5A5s,PGdGn+-opZg,PS5hxxGEVB8,PfccT7qURYE,RA5mXLPd5V4,RDjusrvQ-44,RP9ImTNDfP8,RfzgytiWey0,SOWF3EWyJlo,Sesgl6Zl8YI,T4osaR3EDkI,TC+IFjP+pJc,UhDIvuRtbHc,V-DUYmkNleQ,V0ey5Vz5F7k,V4f3CEBQyuM,WyZULCQhjdY,X4R-jzzFYac,YKT49TOLQWs,YMuesZTyTl4,YikqzdTOmxY,YkwlupG-S4E,Z+8fq02NpM0,Z7NoR9m5SVo,ZB9HZnouJrc,ZqxPUMisNkY,ahy8NSXrSbs,ak6t3JzhOtg,bQ+8uJVyxII,bvD+95Q6asU,c8J3uxxQTl4,cBp0Ad-24LA,cH6vM6sF5YA,dkBx0YqFQ+Y,eV6oaavMeI0,fNoviuIwykc,gO98NioN5FM,gQXxz1IoL5U,gpgi-GwE2Is,gvq6XRoDogE,hwVSPCmp5tM,iBQ2omlTuls,iUohlUDiGac,jESbu+uFJYU,jMuNoBRCPUg,k+J3KBjfkNk,k1jIkFHa9OU,kHOS+St2y7M,km8Fr2Jn4Gg,kyifJypWYrM,kz6S+-e2e74,lIw5lVusKXQ,ll8I9K4RtUM,ncrollDo5u4,o4NI2wpFhbI,oYr9L7WSCww,pAI+17im1o0,pO96TwzOm5E,qCSfqDILlns,qHVs+dxCumg,qSleeVC6lwI,qWoGe2XqwVw,qbx9P0mc2Bk,qiL4fFObAxM,rC7zr-oAHCo,rLBfsmdAuvo,rTXw65xmLIA,s2PjRq4By9U,tCQzG0iC8zw,tSFK-c43YAI,tkZiGUoRJok,uV+YilcHqAs,usHTMoFoBTM,v+qTlNjF6kE,vXE-dIUIZlE,wNeGsNes5ck,wW+k21cmbwQ,wXmx+vN8puE,x+JkNr3eoxs,xXj0rnNUYIk,xpB6yv8NhhE,zLEuSU+hl-w,zzKyvoELf4I | 0x1b770 | Y | Y | 536 |
| 55 | reboot | 2wKjID0iGVM,bXxVDD3VuWc | 0x1ca80 | Y | Y | 51 |
| 56 | revoke | – | 0x1c980 | Y | Y | 0 |
| 59 | execve | -3nj+K1elI0,KaK52lYTBIs,kdguLiAheLI | 0x1c19d,0x1cc80 | Y | Y | 17 |
| 65 | msync | tZY4+SZNFhA | 0x1c5e0 | Y | Y | 3 |
| 73 | munmap | +P6FRnQJc1E,5gXnxR+pdUo,UqDGjXA5yUM,cQke9UuBQOk | 0x1bdd0 | Y | Y | 62 |
| 74 | mprotect | YQOfxL4QfeU,vSMAm3cxYTY | 0x1cb80 | Y | Y | 108 |
| 75 | madvise | Jahsnh4KKkg,teiItL2boFw | 0x1bcc0 | Y | Y | 17 |
| 78 | mincore | +hFjyohmOU0 | 0x1be90 | Y | Y | 4 |
| 79 | getgroups | 3yjZbSvan2g | 0x1b330 | Y | Y | 0 |
| 80 | setgroups | M8VZ3iIlmyg | 0x1b8f0 | Y | Y | 0 |
| 83 | setitimer | hPWDGx8ioXQ | 0x1b310 | Y | Y | 1 |
| 86 | getitimer | J1H1QRCJf2Q | 0x1b130 | Y | Y | 0 |
| 89 | getdtablesize | sZuwaDPATKs | 0x1c9e0 | Y | Y | 0 |
| 90 | dup2 | W8f1adVl+48,wdUufa9g-D8 | 0x1cdf0 | Y | Y | 16 |
| 92 | fcntl | 8nY19bKoiZk,SoZkxZkCHaw,t0fXUzq61Z4 | 0x1c3e0 | Y | Y | 20 |
| 93 | select | T8fER+tIGgk,vXE-dIUIZlE | 0x1bf30 | Y | Y | 172 |
| 95 | fsync | juWbTNM+8hw | 0x1b370 | Y | Y | 4 |
| 96 | setpriority | TUC9xC1YQjs | 0x1c2c0 | Y | Y | 0 |
| 97 | socket | TU-d9PfIHPM,mkawd0NA9ts | 0x1bb10 | Y | Y | 498 |
| 98 | connect | KFDGyLj80MY,XVL8So3QJUk | 0x1cbe0 | Y | Y | 18 |
| 99 | netcontrol | zsTvhCDrOjQ | 0x1d570 | Y | Y | 16 |
| 100 | getpriority | miQ1wVwSexE | 0x1b0f0 | Y | Y | 0 |
| 101 | netabort | UTR6wAkajxk | 0x1d190 | Y | Y | 0 |
| 102 | netgetsockinfo | Wx2+2t1mX1E | 0x1d510 | Y | Y | 0 |
| 104 | bind | 4boImm4wxu0,KuOmgKoqCdY | 0x1d210 | Y | Y | 54 |
| 105 | setsockopt | a4KKvF-ME4M,fFxGkxF2bVo | 0x1c420 | Y | Y | 152 |
| 106 | listen | 6EYF3tXjXbU,pxnCmagrtao | 0x1b710 | Y | Y | 26 |
| 113 | socketex | pG70GT5yRo4 | 0x1c740 | Y | Y | 1 |
| 114 | socketclose | t+rTx5NW+qU | 0x1c0f0 | Y | Y | 1 |
| 116 | gettimeofday | -o5uEDpN+oY,0NTHN1NKONI,Nr+3bRBygw0,ejekcaNQNq0,kOcnerypnQA,n88vx3C5nW8 | 0x1d930 | Y | Y | 1 |
| 117 | getrusage | hHlZQUnlxSM | 0x1da10 | Y | Y | 0 |
| 118 | getsockopt | 6O8EwYOgH9Y,cL2QUlo9Vnk | 0x1b0b0 | Y | Y | 58 |
| 120 | readv | +WRlkKjZvag,I7ImcLds-uU | 0x1c360 | Y | Y | 29 |
| 121 | writev | YSHRBRLn2pI,Z2aKdxzS4KE | 0x1c1c0 | Y | Y | 10 |
| 122 | settimeofday | ChCOChPU-YM,VdXIDAbJ3tQ | 0x1ce50 | Y | Y | 0 |
| 124 | fchmod | UtszJWHrDcA,n01yNbQO5W4 | 0x1bd50 | Y | Y | 18 |
| 125 | netgetiflist | X86Q0qQJ1m0 | 0x1c5c0 | Y | Y | 0 |
| 126 | setreuid | 6w8tPp+Yk6E | 0x1d4f0 | Y | Y | 0 |
| 127 | setregid | ROILLZdYZPc | 0x1c0b0 | Y | Y | 0 |
| 128 | rename | 52NcYU9+lEo,NN01qLRhiqU | 0x1d070 | Y | Y | 1 |
| 131 | flock | +P6FRnQJc1E,9eMlfusH4sU,YDg-SQj66AQ | 0x1c030 | Y | Y | 0 |
| 133 | sendto | lvDhwhUC05E,oBr313PppNE | 0x1d970 | Y | Y | 19 |
| 134 | shutdown | TUuiYS2kE8s | 0x1d7a0 | Y | Y | 5 |
| 135 | socketpair | MZb0GKT3mo8 | 0x1cb00 | Y | Y | 48 |
| 136 | mkdir | 1-LFLmRFxxM,JGMio+21L4c | 0x1c880 | Y | Y | 0 |
| 137 | rmdir | c7ZnT7V1B98,naInUjYt3so | 0x1bab0 | Y | Y | 1 |
| 138 | utimes | 0Cq8ipKr9n0,GDuV00CHrUg | 0x1afa0 | Y | Y | 0 |
| 140 | adjtime | 2t3V7tfWY5s | 0x1d4b0 | Y | Y | 0 |
| 141 | kqueueex | 2M+dFM8Wmq4 | 0x1c5a0 | Y | Y | 2 |
| 147 | setsid | – | 0x1c820 | Y | Y | 1 |
| 165 | sysarch | 3SVaehJvYFk,b7uXQmnfB2s | 0x1b2d0 | Y | Y | 0 |
| 182 | setegid | 4oKwKmeOKjM | 0x1d2f0 | Y | Y | 0 |
| 183 | seteuid | HTxb6gmexa0 | 0x1b110 | Y | Y | 2 |
| 188 | stat | E6ao34wPw+U,eV9wAD2riIA | 0x1d350 | Y | Y | 30 |
| 189 | fstat | +P6FRnQJc1E,A0O5kF5x4LQ,kBwCPsYX-m4,mqQMh1zPPT8 | 0x1d760 | Y | Y | 3 |
| 190 | lstat | DRGXpDDh8Ng | 0x1c0d0 | Y | Y | 0 |
| 191 | pathconf | mkawd0NA9ts | 0x1b7d0 | Y | Y | 0 |
| 192 | fpathconf | cZq1zIzFN7s | 0x1cac0 | Y | Y | 1 |
| 194 | getrlimit | Wh7HbV7JFqc,mkawd0NA9ts | 0x1c010 | Y | Y | 1 |
| 195 | setrlimit | 4X0QwvuCfjc | 0x1bbf0 | Y | Y | 11 |
| 196 | getdirentries | f09KvIPy-QY,sfKygSjIbI8,taRWhTJFTgE | 0x1d270 | Y | Y | 0 |
| 202 | __sysctl | – | 0x1d050 | Y | Y | 1 |
| 203 | mlock | 3k6kx-zOOSQ,mTBZfEal2Bw | 0x1c6a0 | Y | Y | 121 |
| 204 | munlock | OG4RsDwLguo,xQIIfJ860sk | 0x1d0f0 | Y | Y | 3 |
| 206 | futimes | +0EDo7YzcoU,NLq2b1jOaN0 | 0x1bb50 | Y | Y | 1 |
| 209 | poll | ku7D4q1Y9PI | 0x1c130 | Y | Y | 23 |
| 232 | clock_gettime | 4J2sUJmuHZQ,4SbrhCozqQU,B2n8aDorSH4,Hc4CaR6JBL0,PZQhiiLXRFs,QBi7HCK03hw,XgVs4jRehcY,dFym5b41JLU,fzyMKs9kim0,hjErHT1CwJM,lLMT9vJAck0,w5IHyvahg-o | 0x1b1d0 | Y | Y | 0 |
| 233 | clock_settime | d7nUj1LOdDU,da6-yq0GbLg | 0x1c660 | Y | Y | 0 |
| 234 | clock_getres | smIj7eqzZE8,wRYVA5Zolso | 0x1d6d0 | Y | Y | 0 |
| 235 | ktimer_create | SFjw4+HOVOQ | 0x1d290 | Y | Y | 0 |
| 236 | ktimer_delete | Uyss1eAFtWo | 0x1b9b0 | Y | Y | 0 |
| 237 | ktimer_settime | ZWNwgNgglzA | 0x1d780 | Y | Y | 0 |
| 238 | ktimer_gettime | mZlElqorITk | 0x1cc00 | Y | Y | 0 |
| 239 | ktimer_getoverrun | tj-nUlJCp-8 | 0x1bd70 | Y | Y | 0 |
| 240 | nanosleep | NhpspxdjEKU,nSSPVGJLMjE,yS8U2TGCe1A | 0x1d150 | Y | Y | 48 |
| 241 | ffclock_getcounter | – | 0x1c960 | Y | Y | 0 |
| 242 | ffclock_setestimate | – | 0x1b910 | Y | Y | 0 |
| 243 | ffclock_getestimate | – | 0x1c7c0 | Y | Y | 0 |
| 247 | clock_getcpuclockid2 | – | 0x1d1f0 | Y | Y | 0 |
| 251 | rfork | bSDxEpGzmUE | 0x1bce9 | Y | Y | 6 |
| 253 | issetugid | AxUhC3zNrhk | 0x1cd90 | Y | Y | 0 |
| 272 | getdents | 2G6i6hMIUUY,j2AIqSqJP0w | 0x1d550 | Y | Y | 0 |
| 289 | preadv | ZaRzaapAZwM,yTj62I7kw4s | 0x1cc40 | Y | Y | 2 |
| 290 | pwritev | FCcmRZhWtOk,mBd4AfLP+u8 | 0x1c150 | Y | Y | 1 |
| 310 | getsid | S76vfDNu6eI,gokWod7GAH4 | 0x1be50 | Y | Y | 1 |
| 315 | aio_suspend | – | 0x1d370 | Y | Y | 0 |
| 324 | mlockall | EfqmKkirJF0,x7g7Ebeo8-U | 0x1b9d0 | Y | Y | 1 |
| 325 | munlockall | NpLBpgVV7PU,lvD71jP2Mnk | 0x1ce10 | Y | Y | 0 |
| 327 | sched_setparam | yawdym+zDvw | 0x1bad0 | Y | Y | 0 |
| 328 | sched_getparam | O6gKl8uvGyE | 0x1c760 | Y | Y | 0 |
| 329 | sched_setscheduler | puT82CSQzDE | 0x1b270 | Y | Y | 0 |
| 330 | sched_getscheduler | SD7oNCIQWvE | 0x1c110 | Y | Y | 0 |
| 331 | sched_yield | 6XG4B33N09g,B5GmVDKwpn0 | 0x1bf70 | Y | Y | 1 |
| 332 | sched_get_priority_max | CBNtXOoef-E | 0x1b4f0 | Y | Y | 0 |
| 333 | sched_get_priority_min | m0iS6jNsXds | 0x1b610 | Y | Y | 0 |
| 334 | sched_rr_get_interval | PrsRaaSO-X0 | 0x1b860 | Y | Y | 0 |
| 340 | sigprocmask | 6xVpy0Fdq+I,EDyhWelj7UY,KZ-4qlqlpmo,KiJEPEWRyUY,OjWstbIRPUo,UDCI-WazohQ,aPcyptbOiZs | 0x1b000,0x1d883 | Y | Y | 0 |
| 341 | sigsuspend | 9zpLsLESzTs,EDyhWelj7UY,KZ-4qlqlpmo | 0x1b040 | Y | Y | 0 |
| 343 | sigpending | hpoDTzy9Yy0 | 0x1cf90 | Y | Y | 0 |
| 345 | sigtimedwait | D2-dIoJ0ZtE | 0x1d0b0 | Y | Y | 1 |
| 346 | sigwaitinfo | Uq5BGthgbl4 | 0x1ccd0 | Y | Y | 0 |
| 362 | kqueue | D0OdFMjp46I,nh2IFMgKTv8 | 0x1d2d0 | Y | Y | 65 |
| 363 | kevent | 4R6-OvI2cEA,57ZK+ODEXWY,8skggWXlSqM,F6e0kwo4cnk,Ij+ryuEClXQ,J+LF6LwObXU,JxJ4tfgKlXA,LJDwdSNTnDg,NhL5qID2iho,OwjivtyfODU,R-tyYMpYaxY,R74tt43xP6k,RW-GEfpnsqg,U-zqHonxxm4,UmXngHKB6is,VHCS3rCd0PM,WDszmSbWuDk,YJ7JscWubcU,YWQFUyXIVdU,bBfz7kMF2Ho,bMmid3pfyjo,cBGTk8S92XM,cG3t15OK4Ow,fzyMKs9kim0,lRD35KDvDzE,vuae5JPNt9A | 0x1b4b0 | Y | Y | 48 |
| 379 | mtypeprotect | 9bfdLIyuwCY | 0x1b450 | Y | Y | 9 |
| 392 | uuidgen | 8PS6UDzj-xY,PlmVIwQdarI,Xjoosiw+XPI | 0x1b570 | Y | Y | 0 |
| 393 | sendfile | YA0r4LCkfeY | 0x1da50 | Y | Y | 17 |
| 397 | fstatfs | 17Mfe1B3X6U | 0x1ba30 | Y | Y | 0 |
| 400 | ksem_close | pv9M2jHJ6iw | 0x1b5d0 | Y | Y | 0 |
| 401 | ksem_post | s8gWJrY1W-k | 0x1c380 | Y | Y | 0 |
| 402 | ksem_wait | rQvMIxmFD6A | 0x1cc60 | Y | Y | 0 |
| 403 | ksem_trywait | gVaofuRvLdU | 0x1da30 | Y | Y | 0 |
| 404 | ksem_init | TEwqtzAmezo | 0x1b730 | Y | Y | 1 |
| 405 | ksem_open | k5QQrJEpRYY | 0x1d1b0 | Y | Y | 0 |
| 406 | ksem_unlink | tvkQRDe6hNo | 0x1ce70 | Y | Y | 0 |
| 407 | ksem_getvalue | rOT0UMvtCCA | 0x1b590 | Y | Y | 0 |
| 408 | ksem_destroy | asSKL30+heA | 0x1ce30 | Y | Y | 1 |
| 416 | sigaction | KiJEPEWRyUY,UDCI-WazohQ | 0x1d330 | Y | Y | 0 |
| 417 | sigreturn | mo0bFmWppIw | 0x1cfd0 | Y | Y | 1 |
| 421 | getcontext | dar03AOn+nM | 0x1bc54 | Y | Y | 0 |
| 422 | setcontext | 2VRU7xiqLO8 | 0x1c9c0 | Y | Y | 1 |
| 423 | swapcontext | EXH1U-UBywI | 0x1cae0 | Y | Y | 0 |
| 429 | sigwait | mrbHXqK8wkg | 0x1bca0 | Y | Y | 0 |
| 430 | thr_create | – | 0x1b350 | Y | Y | 1 |
| 431 | thr_exit | – | 0x1b6d0 | Y | Y | 16 |
| 432 | thr_self | – | 0x1c070 | Y | Y | 0 |
| 433 | thr_kill | 0t0-MxQNwK4,iWAnZ3ger+8 | 0x1b6f0 | Y | Y | 1 |
| 441 | ksem_timedwait | vE+WlomLSh4 | 0x1cd50 | Y | Y | 0 |
| 442 | thr_suspend | – | 0x1b020 | Y | Y | 0 |
| 443 | thr_wake | – | 0x1b970 | Y | Y | 0 |
| 444 | kldunloadf | – | 0x1ca20 | Y | Y | 0 |
| 454 | _umtx_op | 04AjkP0jO9U,4SbrhCozqQU,IKP8typ0QUk,w5IHyvahg-o | 0x1b0a0,0x1d740 | Y | Y | 2 |
| 455 | thr_new | – | 0x1d470 | Y | Y | 92 |
| 456 | sigqueue | TJG6tf+yJlY | 0x1d3d0 | Y | Y | 0 |
| 464 | thr_set_name | 8UVYwy0F2Hk,9vyP6Z7bqzc,oxMp8uPqa+U | 0x1cd10 | Y | Y | 4 |
| 466 | rtprio_thread | 2I2RV6LyNng,WS7uPTZ0WCs | 0x1c280 | Y | Y | 3 |
| 475 | pread | – | 0x1ba10 | Y | Y | 15 |
| 476 | pwrite | – | 0x1cb60 | Y | Y | 11 |
| 477 | mmap | – | 0x1d450 | Y | Y | 206 |
| 478 | lseek | – | 0x1cf50 | Y | Y | 1 |
| 479 | truncate | – | 0x1bf90 | Y | Y | 7 |
| 480 | ftruncate | – | 0x1b9f0 | Y | Y | 45 |
| 481 | thr_kill2 | – | 0x1afc0 | Y | Y | 8 |
| 482 | shm_open | QuJYZ2KVGGQ | 0x1d9d0 | Y | Y | 21 |
| 483 | shm_unlink | tPWsbOUGO8k | 0x1d430 | Y | Y | 0 |
| 486 | cpuset_getid | DGY7qWLcHGA | 0x1bc10 | Y | Y | 0 |
| 487 | cpuset_getaffinity | Jb2uGFMr688,Pdgml4rbxYk,Ucsu-OK+els | 0x1d840 | Y | Y | 0 |
| 488 | cpuset_setaffinity | 0Ma-LQjv6So,5KWrg7-ZqvE | 0x1cff0 | Y | Y | 14 |
| 499 | openat | bGVEgWXy6dg | 0x1b390 | Y | Y | 0 |
| 515 | __cap_rights_get | – | 0x1caa0 | Y | Y | 0 |
| 522 | pselect | ZO2nWoTAv60 | 0x1c4a0 | Y | Y | 0 |
| 532 | regmgr_call | 7NwggrWJ5cA | 0x1c560 | Y | Y | 13 |
| 533 | jitshm_create | avvJ3J0H0EY | 0x1c2e0 | Y | Y | 12 |
| 534 | jitshm_alias | MR221Mwo0Pc | 0x1c8e0 | Y | Y | 8 |
| 535 | dl_get_list | XujojypwYYc | 0x1b7b0 | Y | Y | 1 |
| 536 | dl_get_info | YbAunrti+54 | 0x1c600 | Y | Y | 0 |
| 538 | evf_create | BpFoboUJoZU | 0x1c540 | Y | Y | 1 |
| 539 | evf_delete | 8mql9OcQnd4 | 0x1b990 | Y | Y | 0 |
| 540 | evf_open | 1vDaenmJtyA | 0x1c900 | Y | Y | 0 |
| 541 | evf_close | s9-RaxukuzQ | 0x1c4c0 | Y | Y | 0 |
| 542 | evf_wait | JTvBflhYazQ | 0x1c7a0 | Y | Y | 0 |
| 543 | evf_trywait | 9lvj5DjHZiA | 0x1cfb0 | Y | Y | 0 |
| 544 | evf_set | IOnSvHzqu6A | 0x1c920 | Y | Y | 0 |
| 545 | evf_clear | 7uhBFWRAS60 | 0x1ced0 | Y | Y | 0 |
| 546 | evf_cancel | PZku4ZrXJqg | 0x1bc80 | Y | Y | 0 |
| 547 | query_memory_protection | WFcfL2lzido,yDBwVAolDgg | 0x1c780 | Y | Y | 1 |
| 548 | batch_map | 2SKEx6bSq-4,kBJzF8x4SyE | 0x1c050 | Y | Y | 5 |
| 549 | osem_create | 188x57JYp0g | 0x1c260 | Y | Y | 0 |
| 550 | osem_delete | R1Jvn8bSCW8 | 0x1b210 | Y | Y | 0 |
| 551 | osem_open | MwhHNKdBXq8,kPGXeSQeoWc | 0x1b190 | Y | Y | 0 |
| 552 | osem_close | HBkUky2PZPA,raO+bB7q2cY | 0x1d820 | Y | Y | 0 |
| 553 | osem_wait | Zxa0VhQVTsk | 0x1c860 | Y | Y | 0 |
| 554 | osem_trywait | 12wOHk8ywb0 | 0x1ce90 | Y | Y | 0 |
| 555 | osem_post | 4czppHBiriw | 0x1cb20 | Y | Y | 0 |
| 556 | osem_cancel | 4DM06U2BNEY | 0x1c3c0 | Y | Y | 0 |
| 557 | namedobj_create | -wUggz2S5yk,2Tb92quprl0,3CNY4Z0Luc8,5dgOEPsEGqw,6ULAa0fq4jA,D0OdFMjp46I,EZ8h70dtFLg,GEnUkDZoUwY,Uwxgnsi3xeM,WwRRAkhjARM,cmo1RIYva9o,nTxZBp8YNGc,qH1gXoq71RY | 0x1c170 | Y | Y | 1 |
| 558 | namedobj_delete | +Pqub9HZCPo,-wUggz2S5yk,1471ajPzxh0,E7CmfLfeSuQ,EZ8h70dtFLg,RXXqi4CtF8w,Uwxgnsi3xeM,WwRRAkhjARM,cDW233RAwWo,jpFjmgAC5AE,ltCfaGr2JGE,nTxZBp8YNGc | 0x1be70 | Y | Y | 0 |
| 559 | set_vm_container | R7Xj-th93gs | 0x1dab0 | Y | Y | 8 |
| 560 | debug_init | zdaF5N-Xe2M | 0x1b930 | Y | Y | 1 |
| 563 | opmc_enable | MGrj20+EK+U | 0x1c2a0 | Y | Y | 0 |
| 564 | opmc_disable | iZFJYJJoZS8 | 0x1b2f0 | Y | Y | 0 |
| 565 | opmc_set_ctl | vS-RnoD1BSY | 0x1c320 | Y | Y | 0 |
| 566 | opmc_set_ctr | ztNqqNCl1Tw | 0x1c340 | Y | Y | 0 |
| 567 | opmc_get_ctr | h+4DJpAXs4I | 0x1cdd0 | Y | Y | 0 |
| 572 | virtual_query | rVjRvHJ0X6c | 0x1bbb0 | Y | Y | 2 |
| 585 | is_in_sandbox | WaThXSvAQNc | 0x1d230 | Y | Y | 1 |
| 586 | dmem_container | – | 0x1bd90 | Y | Y | 13 |
| 587 | get_authinfo | igMefp4SAv0 | 0x1c640 | Y | Y | 13 |
| 588 | mname | 0ttVHjPWLsE,4h6F1LLbTiw,8cAlCzoOiic,DGMG3JshrZU,NcaWUxfMNIQ,QS0AbROQuJM,mL8NDH86iQI,mkgXxsoxWHg,n7I71nQgO3M | 0x1b170 | Y | Y | 5 |
| 591 | dynlib_dlsym | LwG8g3niqwA | 0x1b790 | Y | Y | 1 |
| 592 | dynlib_get_list | IuxnUuXk6Bg,u+mlUkWpU3Y | 0x1ba90 | Y | Y | 1 |
| 593 | dynlib_get_info | kUpgrXIrz7Q | 0x1d590 | Y | Y | 1 |
| 594 | dynlib_load_prx | nZHk+lpqwVQ | 0x1c440 | Y | Y | 3 |
| 595 | dynlib_unload_prx | GQli4UAXTfQ,QKd0qM58Qes | 0x1b410 | Y | Y | 1 |
| 596 | dynlib_do_copy_relocations | – | 0x1d310 | Y | Y | 1 |
| 597 | dynlib_prepare_dlclose | – | 0x1c6e0 | Y | Y | 1 |
| 598 | dynlib_get_proc_param | 959qrazPIrg | 0x1c240 | Y | Y | 1 |
| 599 | dynlib_process_needed_and_relocate | – | 0x1d5f0 | Y | Y | 1 |
| 600 | sandbox_path | ASVb7Y-pR4Y | 0x1afe0 | Y | Y | 1 |
| 601 | mdbg_service | +YX0z-GUSNw,+iVwFsjXaFQ,-W4xI5aVI8w,1v6DjTPunjs,32KQRUK13kI,3BwLcdWeZLs,5nc2gdLNsok,6nv1h9JH1Lk,8rHK-6bbvqM,8zLSfEfW5AU,9JYNqN6jAKI,CgfvQDFAtYU,DKWTYfo-jMY,Dbbkj6YHWdo,DoKHmUw1yiQ,FMvo0UFMf-o,HbRSpVkdVF0,Jrs7UUkGOFo,LYbbZxXNAns,MEJ7tc7ThwM,OMDRKKAZ8I4,ShChva57wIM,U5HG6wD4smU,WtA8Aq-0cyY,XECwgo2nbek,cfwBSQyr5Ys,dei8oUx6DbU,fFkhOgztiCA,gzLt9Qrauk0,hUN72ocX6gM,kK0DUW1Ukgc,mIkJUpP5vKo,nsyWCTsI3MY,ulVjluL9TzM,x0DQK0TXDk0,zE-wXIZjLoM | 0x1bb70 | Y | Y | 11 |
| 602 | randomized_path | JGfTMBOdUJo,n0ErFZ2hmKs,p2suRCR4KqE | 0x1c200 | Y | Y | 1 |
| 603 | rdup | 9Iem9Wk07xU,LxIacrWiJ3w | 0x1d0d0 | Y | Y | 1 |
| 604 | dl_get_metadata | 7OpNDDNMJyo | 0x1b650 | Y | Y | 2 |
| 605 | workaround8849 | jTPE1AS7uak | 0x1bdb0 | Y | Y | 1 |
| 606 | is_development_mode | O-hEvSnv2o4 | 0x1b550 | Y | Y | 1 |
| 607 | get_self_auth_info | p2xgfB-30g8 | 0x1c700 | Y | Y | 5 |
| 608 | dynlib_get_info_ex | HZO7xOos4xc,RpQJJVKTiFM,f7KBOafysXo | 0x1d9f0 | Y | Y | 2 |
| 610 | budget_get_ptype | +g+UP8Pyfmo | 0x1da90 | Y | Y | 1 |
| 611 | get_paging_stats_of_all_threads | 7hsMq4oz0Sc | 0x1b880 | Y | Y | 0 |
| 612 | get_proc_type_info | nG-FYqFutUo | 0x1d800 | Y | Y | 4 |
| 613 | get_resident_count | Q30w46WtYQw | 0x1af80 | Y | Y | 0 |
| 615 | get_resident_fmem_count | – | 0x1c300 | Y | Y | 0 |
| 616 | thr_get_name | 4vkZwDJbMx0,9HzfhdtESio,fUJRLEbJOuQ | 0x1d410 | Y | Y | 1 |
| 617 | set_gpo | – | 0x1ca00 | Y | Y | 0 |
| 618 | get_paging_stats_of_all_objects | NSw6bEcrtWo | 0x1c6c0 | Y | Y | 0 |
| 619 | test_debug_rwmem | EeVthQocE3Y | 0x1b490 | Y | Y | 1 |
| 620 | free_stack | -PNB3tfnD8c | 0x1b5b0 | Y | Y | 1 |
| 622 | ipmimgr_call | Hk7iHmGxB18 | 0x1b1b0 | Y | Y | 7 |
| 623 | get_gpo | 6sy3Y9QjOJw | 0x1c620 | Y | Y | 0 |
| 624 | get_vm_map_timestamp | Hx-KCms9n4s | 0x1da70 | Y | Y | 1 |
| 625 | opmc_set_hw | PIt9WYaoBqU | 0x1d010 | Y | Y | 2 |
| 626 | opmc_get_hw | IglowNcOePQ | 0x1baf0 | Y | Y | 2 |
| 627 | get_cpu_usage_all | ToISj0q68Qg,ssmH9nMYO4o | 0x1b150 | Y | Y | 0 |
| 628 | mmap_dmem | BQQniolj9tQ | 0x1c800 | Y | Y | 7 |
| 629 | physhm_open | n371J5cP+uo | 0x1bb90 | Y | Y | 3 |
| 630 | physhm_unlink | AUqJNkobQ1c | 0x1c3a0 | Y | Y | 0 |
| 632 | thr_suspend_ucontext | cfjAjVTFG6A | 0x1d9b0 | Y | Y | 0 |
| 633 | thr_resume_ucontext | QRdE7dBfNks | 0x1be30 | Y | Y | 0 |
| 634 | thr_get_ucontext | ShChva57wIM,YkGOXpJEtO8,qCDIxJL+IN8 | 0x1bdf0 | Y | Y | 1 |
| 635 | thr_set_ucontext | el9stmu6290 | 0x1bef0 | Y | Y | 1 |
| 636 | set_timezone_info | cxdklXtQcqA | 0x1bb30 | Y | Y | 1 |
| 637 | set_phys_fmem_limit | BDLSyH7y6Mo,mm0znr-xjqI | 0x1c8a0 | Y | Y | 3 |
| 638 | utc_to_localtime | -o5uEDpN+oY | 0x1bc30 | Y | Y | 1 |
| 639 | localtime_to_utc | 0NTHN1NKONI | 0x1dad0 | Y | Y | 1 |
| 640 | set_uevt | ByogDrS-Xw8 | 0x1cc20 | Y | Y | 1 |
| 641 | get_cpu_usage_proc | QbdkmhQQfIM,VS45LnNqyCo,XkEs5rH1bSk | 0x1b750 | Y | Y | 0 |
| 642 | get_map_statistics | n2nyhRL5uUg | 0x1bfd0 | Y | Y | 4 |
| 643 | set_chicken_switches | RbhD-epf6c0,usHTMoFoBTM,v4V7yvdU9zo | 0x1cdb0 | Y | Y | 3 |
| 646 | get_kernel_mem_statistics | L7aj7caj8+s | 0x1d700 | Y | Y | 0 |
| 647 | get_sdk_compiled_version | 7BUHmsuhcq4,fi+JX2wq2XU,jgYD8N1DILg | 0x1c8c0 | Y | Y | 3 |
| 648 | app_state_change | 2z1Tkrqh8jE | 0x1b1f0 | Y | Y | 2 |
| 649 | dynlib_get_obj_member | 6eh9QGpaRWw,QKd0qM58Qes | 0x1d490 | Y | Y | 1 |
| 652 | process_terminate | – | 0x1b290 | Y | Y | 3 |
| 653 | blockpool_open | JVgZfJt3ZqQ | 0x1ba70 | Y | Y | 51 |
| 654 | blockpool_map | 99XpfyBTg9c,Vzl66WmfLvk | 0x1b810 | Y | Y | 15 |
| 655 | blockpool_unmap | KZchfealTT4,LXo1tpFqJGs | 0x1d2b0 | Y | Y | 9 |
| 656 | dynlib_get_info_for_libdbg | K7xiuldOPKw | 0x1cef0 | Y | Y | 0 |
| 657 | blockpool_batch | -pOg5A6Yr6g,YN878uKRBbE | 0x1bf50 | Y | Y | 1 |
| 658 | fdatasync | 30Rh4ixbKy4,KIbJFQ0I1Cg | 0x1b6b0 | Y | Y | 0 |
| 659 | dynlib_get_list2 | IuxnUuXk6Bg,P0jjY6bxakI,ZzzC3ZGVAkc | 0x1bbd0 | Y | Y | 0 |
| 660 | dynlib_get_info2 | QgsKEUfkqMA,nTc+tFajGqQ | 0x1d990 | Y | Y | 0 |
| 661 | aio_submit | – | 0x1d130 | Y | Y | 0 |
| 662 | aio_multi_delete | 5TgME6AYty4,Ft3EtsZzAoY | 0x1b630 | Y | Y | 5 |
| 663 | aio_multi_wait | KOF-oJbQVvc,lgK+oIWkJyA | 0x1c480 | Y | Y | 5 |
| 664 | aio_multi_poll | 2pOuoWoCxdk,o7O4z3jwKzo | 0x1b510 | Y | Y | 0 |
| 665 | aio_get_data | – | 0x1d030 | Y | Y | 0 |
| 666 | aio_multi_cancel | 3Lca1XBrQdY,fR521KIGgb8 | 0x1c460 | Y | Y | 0 |
| 667 | get_bio_usage_all | n0FvTzIPodM | 0x1b3f0 | Y | Y | 0 |
| 668 | aio_create | – | 0x1cb40 | Y | Y | 0 |
| 669 | aio_submit_cmd | HgX7+AORI58,XQ8C8y+de+E,lXT0m3P-vs4,xT3Cpz0yh6Y | 0x1d5d0 | Y | Y | 0 |
| 670 | aio_init | vYU8P9Td2Zo | 0x1d4d0 | Y | Y | 0 |
| 671 | get_page_table_stats | WtR7OVvUgSo,tZ2yplY8MBY | 0x1cf30 | Y | Y | 0 |
| 672 | dynlib_get_list_for_libdbg | vpo3SbGFuEk | 0x1d390 | Y | Y | 0 |
| 673 | blockpool_move | e1GIcX4AlY4 | 0x1d530 | Y | Y | 1 |
| 674 | virtual_query_all | f77qlxIbqu0 | 0x1d3b0 | Y | Y | 2 |
| 675 | reserve_2mb_page | VjWR6g9qL2k | 0x1c400 | Y | Y | 5 |
| 676 | cpumode_yield | BtJ3gH33xss | 0x1ccf0 | Y | Y | 1 |
| 677 | wait6 | – | 0x1c7e0 | Y | Y | 0 |
| 678 | cap_rights_limit | – | 0x1c220 | Y | Y | 0 |
| 679 | cap_ioctls_limit | – | 0x1b7f0 | Y | Y | 2 |
| 680 | cap_ioctls_get | – | 0x1c520 | Y | Y | 0 |
| 681 | cap_fcntls_limit | – | 0x1cd30 | Y | Y | 0 |
| 682 | cap_fcntls_get | – | 0x1b470 | Y | Y | 0 |
| 683 | bindat | – | 0x1d860 | Y | Y | 0 |
| 684 | connectat | – | 0x1bff0 | Y | Y | 1 |
| 685 | chflagsat | – | 0x1b230 | Y | Y | 0 |
| 686 | accept4 | – | 0x1b080 | Y | Y | 1 |
| 687 | pipe2 | – | 0x1b690 | Y | Y | 7 |
| 688 | aio_mlock | – | 0x1c090 | Y | Y | 0 |
| 689 | procctl | – | 0x1d7e0 | Y | Y | 0 |
| 690 | ppoll | – | 0x1ca60 | Y | Y | 0 |
| 691 | futimens | – | 0x1c9a0 | Y | Y | 0 |
| 692 | utimensat | – | 0x1d170 | Y | Y | 0 |
| 693 | numa_getaffinity | – | 0x1c680 | Y | Y | 0 |
| 694 | numa_setaffinity | – | 0x1c4e0 | Y | Y | 0 |
| 705 | get_phys_page_size | Zzxstsom9-w | 0x1b4d0 | Y | Y | 1 |
| 713 | get_ppr_sdk_compiled_version | R3QLLyp9MEU | 0x1d7c0 | Y | Y | 0 |
| 716 | openintr | Tzmvl2b3kLA,fTKdKh-J61s | 0x1bd30 | Y | Y | 0 |
| 717 | dl_get_info_2 | lCp17SqY3Nc | 0x1c840 | Y | Y | 1 |
| 718 | acinfo_add | – | 0x1be10 | Y | Y | 0 |
| 719 | acinfo_delete | – | 0x1b060 | Y | Y | 0 |
| 720 | acinfo_get_all_for_coredump | – | 0x1d110 | Y | Y | 0 |
| 721 | ampr_ctrl_debug | – | 0x1d1d0 | Y | Y | 1 |
| 722 | workspace_ctrl | – | 0x1b2b0 | Y | Y | 2 |
| 725 | mmap2 | QS0AbROQuJM,tGtH2GTWbyE | 0x1c940 | Y | Y | 3 |
| 732 | cffmgr_call | 8YkbXeSRxnM | 0x1ceb0 | Y | Y | 1 |
| 733 | get_resident_fmem_count2 | zx9n-9bt7IA | 0x1b670 | Y | Y | 1 |

### Appendix A.1 — Sony-specific (non-FreeBSD) syscalls inside libkernel_web

See rows ≥ 499 in Appendix A. Export NIDs for each are in Appendix A; the wrapper set is identical to `libkernel.sprx` for all these numbers.
## Appendix B — ioctl request inventory (device paths + immediate request constants)

Extracted from executable segments: `mov esi, imm32` values with `_IOC` dir bits 1–3, size 1..0x4000, followed by the libkernel `ioctl` PLT call (GnmDriver PLT `0x84f0`; VideoOut `0x1e950`; Net `0x315c0`, reached through local wrappers `0x8210`/`0x82c0`). False-positive immediates (high-bit arithmetic constants such as `0x81ffffff`, `0x80410109`) are excluded. `sites` is number of immediate load sites in the module; `first` is the first RVA. Group byte is byte 1 of the request (`_IOC` group on PS5/FreeBSD-style encoding used here by the libraries).

| module | device / class | request | dir | size | group | num | sites | first RVA |
|---|---|---|---:|---:|---:|---:|---:|---:|
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x4004812b` | 1 | 0x4 | 0x81 | 0x2b | 1 | 0x66d0 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x40048135` | 1 | 0x4 | 0x81 | 0x35 | 1 | 0x78fb |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x4004813a` | 1 | 0x4 | 0x81 | 0x3a | 1 | 0x7d9b |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x4004813d` | 1 | 0x4 | 0x81 | 0x3d | 1 | 0x7e72 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x4004813e` | 1 | 0x4 | 0x81 | 0x3e | 1 | 0x7ee2 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x40088137` | 1 | 0x8 | 0x81 | 0x37 | 1 | 0x7c96 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x40108129` | 1 | 0x10 | 0x81 | 0x29 | 1 | 0x65f0 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80048126` | 2 | 0x4 | 0x81 | 0x26 | 1 | 0x777e |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80048127` | 2 | 0x4 | 0x81 | 0x27 | 1 | 0x77ce |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x8004812a` | 2 | 0x4 | 0x81 | 0x2a | 1 | 0x6673 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80048134` | 2 | 0x4 | 0x81 | 0x34 | 1 | 0x7bfe |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80048138` | 2 | 0x4 | 0x81 | 0x38 | 2 | 0x7cf4 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x8004813c` | 2 | 0x4 | 0x81 | 0x3c | 1 | 0x7e04 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x8004813f` | 2 | 0x4 | 0x81 | 0x3f | 1 | 0x7f3e |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80088136` | 2 | 0x8 | 0x81 | 0x36 | 1 | 0x7c51 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80088140` | 2 | 0x8 | 0x81 | 0x40 | 1 | 0x7fd1 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80108128` | 2 | 0x10 | 0x81 | 0x28 | 1 | 0x659d |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80448124` | 2 | 0x44 | 0x81 | 0x24 | 2 | 0x74c1 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0x80888123` | 2 | 0x88 | 0x81 | 0x23 | 1 | 0x8323 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0048113` | 3 | 0x4 | 0x81 | 0x13 | 1 | 0x679b |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0048114` | 3 | 0x4 | 0x81 | 0x14 | 1 | 0x6804 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0048115` | 3 | 0x4 | 0x81 | 0x15 | 1 | 0x685b |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0048116` | 3 | 0x4 | 0x81 | 0x16 | 1 | 0x68c4 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0048117` | 3 | 0x4 | 0x81 | 0x17 | 1 | 0x6a84 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0048118` | 3 | 0x4 | 0x81 | 0x18 | 1 | 0x6c24 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc004811d` | 3 | 0x4 | 0x81 | 0x1d | 1 | 0x6a3e |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc004811f` | 3 | 0x4 | 0x81 | 0x1f | 1 | 0x6d0b |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0048125` | 3 | 0x4 | 0x81 | 0x25 | 2 | 0x7594 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc004812e` | 3 | 0x4 | 0x81 | 0x2e | 1 | 0x4f28 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0088101` | 3 | 0x8 | 0x81 | 0x01 | 2 | 0x59ee |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0088109` | 3 | 0x8 | 0x81 | 0x09 | 1 | 0x691f |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0088111` | 3 | 0x8 | 0x81 | 0x11 | 1 | 0x6751 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc008811b` | 3 | 0x8 | 0x81 | 0x1b | 1 | 0x696b |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc008812d` | 3 | 0x8 | 0x81 | 0x2d | 2 | 0x782b |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0088133` | 3 | 0x8 | 0x81 | 0x33 | 1 | 0x7b82 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc00c810e` | 3 | 0xc | 0x81 | 0x0e | 1 | 0x63c5 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc00c8110` | 3 | 0xc | 0x81 | 0x10 | 1 | 0x6511 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0108102` | 3 | 0x10 | 0x81 | 0x02 | 1 | 0x5a91 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc010810b` | 3 | 0x10 | 0x81 | 0x0b | 1 | 0x5bdf |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc010811c` | 3 | 0x10 | 0x81 | 0x1c | 1 | 0x69e1 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0108120` | 3 | 0x10 | 0x81 | 0x20 | 1 | 0x6d76 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc010812c` | 3 | 0x10 | 0x81 | 0x2c | 1 | 0x6de2 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0108139` | 3 | 0x10 | 0x81 | 0x39 | 2 | 0x7660 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc010813b` | 3 | 0x10 | 0x81 | 0x3b | 1 | 0x5c4f |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc018810a` | 3 | 0x18 | 0x81 | 0x0a | 1 | 0x5af1 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0188132` | 3 | 0x18 | 0x81 | 0x32 | 2 | 0x7a81 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc020810c` | 3 | 0x20 | 0x81 | 0x0c | 1 | 0x5b51 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0288130` | 3 | 0x28 | 0x81 | 0x30 | 1 | 0x798c |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc030811e` | 3 | 0x30 | 0x81 | 0x1e | 2 | 0x6ad7 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0408121` | 3 | 0x40 | 0x81 | 0x21 | 3 | 0x5d73 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0488131` | 3 | 0x48 | 0x81 | 0x31 | 1 | 0x7a1a |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc0848119` | 3 | 0x84 | 0x81 | 0x19 | 2 | 0x6cc0 |
| libSceGnmDriver.sprx | /dev/gc (gc) | `0xc104810f` | 3 | 0x104 | 0x81 | 0x0f | 1 | 0x64b9 |
| libSceVideoOut.sprx | /dev/dce (dce) | `0x40d08214` | 1 | 0xd0 | 0x82 | 0x14 | 1 | 0xef2a |
| libSceVideoOut.sprx | /dev/dce (dce) | `0x80088209` | 2 | 0x8 | 0x82 | 0x09 | 1 | 0xee0b |
| libSceVideoOut.sprx | /dev/dce (dce) | `0x80208218` | 2 | 0x20 | 0x82 | 0x18 | 42 | 0x4796 |
| libSceVideoOut.sprx | /dev/dce (dce) | `0x80288208` | 2 | 0x28 | 0x82 | 0x08 | 1 | 0xee99 |
| libSceVideoOut.sprx | /dev/dce (dce) | `0x80308217` | 2 | 0x30 | 0x82 | 0x17 | 61 | 0x407 |
| libSceVideoOut.sprx | /dev/dce (dce) | `0xc0188213` | 3 | 0x18 | 0x82 | 0x13 | 1 | 0xe8b5 |
| libSceVideoOut.sprx | /dev/dce (dce) | `0xc0208219` | 3 | 0x20 | 0x82 | 0x19 | 6 | 0xea60 |
| libSceVideoOut.sprx | /dev/dce (dce) | `0xc0588212` | 3 | 0x58 | 0x82 | 0x12 | 4 | 0x10e6d |
| libSceVideoOut.sprx | /dev/dipsw (dipsw) | `0x40048806` | 1 | 0x4 | 0x88 | 0x06 | 1 | 0x1e573 |
| libSceVideoOut.sprx | /dev/dipsw (dipsw) | `0x40048807` | 1 | 0x4 | 0x88 | 0x07 | 1 | 0x1e653 |
| libSceVideoOut.sprx | /dev/dipsw (dipsw) | `0x40088808` | 1 | 0x8 | 0x88 | 0x08 | 1 | 0x1e733 |
| libSceVideoOut.sprx | /dev/dipsw (dipsw) | `0x40088809` | 1 | 0x8 | 0x88 | 0x09 | 1 | 0x1e813 |
| libSceNet.sprx | /dev/bpf0 (bpf) | `0x40044266` | 1 | 0x4 | 0x42 | 0x66 | 1 | 0x93f4 |
| libSceNet.sprx | /dev/bpf0 (bpf) | `0x4004428c` | 1 | 0x4 | 0x42 | 0x8c | 1 | 0x93c6 |
| libSceNet.sprx | /dev/bpf0 (bpf) | `0x4008426f` | 1 | 0x8 | 0x42 | 0x6f | 1 | 0x9578 |
| libSceNet.sprx | /dev/bpf0 (bpf) | `0x8020426c` | 2 | 0x20 | 0x42 | 0x6c | 4 | 0x9070 |
| libSceNet.sprx | /dev/bpf0 (bpf) | `0x80e84290` | 2 | 0xe8 | 0x42 | 0x90 | 1 | 0x9295 |
| libSceNet.sprx | /dev/bpf0 (bpf) | `0xc004428d` | 3 | 0x4 | 0x42 | 0x8d | 2 | 0x941c |
| libSceNet.sprx | /dev/bpf0 (bpf) | `0xc004428e` | 3 | 0x4 | 0x42 | 0x8e | 1 | 0x9770 |
| libSceNet.sprx | (unknown fd) (unknown) | `0x802450c9` | 2 | 0x24 | 0x50 | 0xc9 | 1 | 0x47a1 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x80146980` | 2 | 0x14 | 0x69 | 0x80 | 1 | 0x290ea |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x80146981` | 2 | 0x14 | 0x69 | 0x81 | 1 | 0x2913a |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x80206910` | 2 | 0x20 | 0x69 | 0x10 | 6 | 0x1354a |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x80206919` | 2 | 0x20 | 0x69 | 0x19 | 2 | 0x14b21 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x80206934` | 2 | 0x20 | 0x69 | 0x34 | 2 | 0x14861 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x80206979` | 2 | 0x20 | 0x69 | 0x79 | 2 | 0x291f4 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x8028697b` | 2 | 0x28 | 0x69 | 0x7b | 11 | 0x27183 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x8040691a` | 2 | 0x40 | 0x69 | 0x1a | 8 | 0x14a49 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x8040696e` | 2 | 0x40 | 0x69 | 0x6e | 1 | 0x28fa2 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x805069a1` | 2 | 0x50 | 0x69 | 0xa1 | 1 | 0x290a1 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x8080691a` | 2 | 0x80 | 0x69 | 0x1a | 1 | 0x14381 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0x81206919` | 2 | 0x120 | 0x69 | 0x19 | 1 | 0x14782 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc0146974` | 3 | 0x14 | 0x69 | 0x74 | 1 | 0x29633 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc01469a4` | 3 | 0x14 | 0x69 | 0xa4 | 4 | 0x292bb |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc01469a6` | 3 | 0x14 | 0x69 | 0xa6 | 1 | 0x29750 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc0186955` | 3 | 0x18 | 0x69 | 0x55 | 1 | 0x14672 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc0186983` | 3 | 0x18 | 0x69 | 0x83 | 1 | 0x29432 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc0206911` | 3 | 0x20 | 0x69 | 0x11 | 7 | 0x13457 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc020697c` | 3 | 0x20 | 0x69 | 0x7c | 1 | 0x28f4e |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc028697b` | 3 | 0x28 | 0x69 | 0x7b | 25 | 0x270b9 |
| libSceNet.sprx | (socket) (socket SIOC*) | `0xc1146975` | 3 | 0x114 | 0x69 | 0x75 | 1 | 0x296ce |
| libSceNet.sprx | /dev/wlanbt (wlanbt) | `0x40047400` | 1 | 0x4 | 0x74 | 0x00 | 1 | 0x2506d |

Note: `0x802450c9` (`dir=2 size=0x24 grp=0x50 num=0xc9`) is issued through the local `ioctl` wrapper at Net RVA `0x8210` on an fd returned by helper `0x74b0` (called with the string `SceNetInit`), not tied to any `/dev/*` string in the module. It does not appear as a full 32-bit constant anywhere in `14.22/kernel.elf` (byte search), so its kernel owner is unresolved [I]. In libSceNet, the standard-group 0x69 requests are issued on sockets, not a `/dev` node.

### Appendix B.1 — filesystem/device path strings per module (from `strings` + RIP-relative xrefs)

| module | path strings found | note |
|---|---|---|
| libSceGnmDriver.sprx | `/dev/gc` (RVA 0xffb4; xrefs 0x4efe/0x576e/0x593d, open+ioctl group 0x81) | gc device |
| libSceVideoOut.sprx | `/dev/dce` (va 0x26974, xref 0x2ce3; group 0x82); `/dev/dipsw` (va 0x26b9f, xrefs 0x1e554/0x1e634/0x1e714/0x1e7f4; group 0x88) | dce + dipsw |
| libSceNet.sprx | `/dev/bpf0` (va 0x3c202, xref 0x8fea; group 0x42); `/dev/notification4` (va 0x3afc9, xrefs 0x240b1/0x24740/0x250dc; open+read path); `/dev/wlanbt` (va 0x3c105, xref 0x2504f; group 0x74); `/system_data/eap/wodata/telemetry_data.txt` | bpf/wlan/notification |
| libSceNKWebKit.sprx | `/app0/WebProcess.self`, `/app0/NetworkProcess.self`, `/dev/urandom`, `/tmp` | process/self paths; no `/dev` ioctl import |
| libSceNKWebKitRequirements.sprx | `/dev/null` (xrefs 0x492bf/0x685b3/0x687a9/0x6880c), `/dev/urandom` (xref 0x492b1), `/tmp`, `/app0/cert/`, `/app0/ceH` | no ioctl import |
| libSceNKWeb.sprx | `/dev/null` (xrefs 0x3e75f/0x5da53/0x5dc49/0x5dcac), `/dev/urandom` (xref 0x3e751), `/tmp` | no ioctl import |
| NKWebProcess.self | none (no `/dev/*` strings; no raw `syscall`) | imports 96 libs; uses libkernel exports |
| libScePosixForWebKit.sprx | none; no raw `syscall`; no ioctl import | POSIX layer over libkernel |
| libkernel_web.sprx | internal strings (rodata, not syscall stubs): `/dev/dmem%d`, `/dev/notification%d`, `/dev/gbase`, `/dev/a53mm`, `/dev/a53mmsys`, `/dev/console`, `/dev/cpuknob`, `/dev/deci5_sdk_eventlog`, `/dev/dipsw`, `/dev/evlg0/1`, `/dev/icc_*`, `/dev/iccnvs1/4`, `/dev/mp1`, `/dev/sbi`, `/dev/srtc`, `/tmp/SEMD`, `/system_I`, `/system_tmp/`, `/system/common/lib/libSceSysmodule.sprx` | helper code in libkernel; no group-specific ioctl immediates |
