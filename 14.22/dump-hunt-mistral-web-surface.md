# PS5 14.00 Web-facing syscall/device surface — independent static pass

2026-12-20 · Agent `MistralWebSurface` · Static only. No console command, payload, network connection, or new dump was used.

## Evidence tags and scope

- **[V]** Verified this session from module bytes, disassembly, ELF dynamic tables, EH function ranges, or the supplied live 14.00 data dump. Addresses are module RVAs unless a full kernel VA is shown.
- **[D]** Derived from those bytes, from the local syscall-name/NID corpora, or from prior documents cited inline. Prior console results are **not** represented as new console verification.
- **[I]** Inference or an explicit reachability/coverage limitation.

Targets were `libkernel_web.sprx`, `libkernel.sprx`, `libkernel_sys.sprx`, `NKWebProcess.self`, `libScePosixForWebKit.sprx`, and every nonempty `gpu-net/*.sprx`. The two zero-byte files `libSceGpuCapture.sprx` and `libSceGpuTrace.sprx` contain no analyzable surface **[V]**.

## Ranked TL;DR

**Bottom line: no new arbitrary or relative kernel R/W primitive, and no clean upgrade from the F12 leak or one small write to full R/W, survived this pass [V].** This is a negative result for the audited surface, not a proof that the whole kernel is bug-free. The existing one-write → `ip6_pktopts` master/slave plan in `RELIABILITY-nonracy-kernel-rw.md` remains the best post-bootstrap reliability step **[D]**.

| Rank | Candidate and resulting primitive | Reachability / determinism | Single next confirmation step |
|---|---|---|---|
| 1 | **Dynlib metadata copyouts** (`660 dynlib_get_info2`, `608 dynlib_get_info_ex`, `649 dynlib_get_obj_member`): user-module paths, sizes, flags, and user VAs; **no kernel R/W and no proven kernel-pointer leak** **[V]**. The apparent selector-8 OOB at object `+0x168` is falsified: the `0x160` allocation is only the sentinel, while returned module objects are `0x1b8` bytes **[V]**. | The handlers have no credential call in their bodies **[V]**; the content-sandbox syscall mask was not tested **[I]**. Object-size/list conclusions are deterministic statically **[V]**. | If this metadata is still of interest, run a whole-kernel xref for writes to module object `+0x168`; the load-region scan here found the field used but did not establish its semantic type **[V] [I]**. |
| 2 | **OPMC siblings** (`563–567`): own-thread PMC/MSR state read/write and a possible hardware side channel, **not kernel-memory R/W** **[V] [D]**. `set_ctl` and `set_ctr` accept only indices `0..5` (plus `0xffffffff` for all in `set_ctr`); `get_ctr` accepts `0..5` **[V]**. | The current-process/own-thread paths do not call cap-62; PID-targeted paths have process/sandbox checks **[V]**. Bounds are deterministic **[V]**. This extends the already documented `625/626` side-channel class rather than introducing R/W **[D]**. | Decompile `pmc_thread_sync_cpu_restore_msrs` at `0xffffffff8080b5d0` completely if the exact MSR side channel matters; only its entry and MSR write sequence were needed for this R/W triage **[V]**. |
| 3 | **`evlg0`/`evlg1` eventlog**: bounded kernel-event-log read/write, **not a WebKit primitive** **[V]**. User writes are capped at `0x400`; wrap writes split the same buffer into two pieces totaling at most `0x400`, and reads use the same cap **[V]**. | Registration uses mode argument `0x100`/`0x180` (octal `0400`/`0600`), while the same devfs internal API registers `gic`/`ddd` with `0x1b6` (octal `0666`) **[V]**. Thus these nodes are owner-only, not sandbox-open **[V] [D]**. | No further step for WebKit. For privileged eventlog research only, compare the on-disk ring header before and after a write; no such console action was performed **[I]**. |
| 4 | **Resident-fmem statistics** (`615`): two 8-byte counters for the caller's own process; cross-PID lookup takes the cap-62 path **[V]**. No pointer or R/W is returned **[V]**. | Own-PID statistics are deterministic; cross-PID access is gated **[V]**. | None for R/W. |
| 5 | **`a53io`**: trivial open returns zero, but the ioctl body has authid/context checks on the inspected commands **[V]**. No WebKit-reachable R/W was established **[V] [I]**. | Prior console coverage lists `a53io` as not openable from the sandbox **[D]**; static open success alone does not override devfs policy **[D]**. | Resolve the `a53io` devfs registration mode if this family must be fully closed statically; that registration was not decompiled in this pass **[I]**. |

### Most important negative results

- **Full internal stub census, not just exports:** 335/343/447 actual syscall instructions and 331/339/443 distinct numbers in Web/standard/sys. Every number was recovered from an exact stub; none remained unresolved **[V]**. The maps are strictly nested: Web 331 ⊂ standard 339 ⊂ sys 443 **[V]**.
- **14.00 table confirmation:** all 735 sysent entries match 14.22 in `sy_narg`, audit event, and flags, and every 14.00 `sy_call` is exactly `14.22 + 0x2b30` after unsliding **[V]**. All 147 validated `cdevsw` names occur at identical VAs in the two images **[V]**.
- **No hidden non-libkernel syscall engine:** `NKWebProcess.self`, `libScePosixForWebKit.sprx`, and every nonempty GPU/net module have zero actual `syscall` instructions inside EH-derived function ranges **[V]**. `NKWebProcess.self` depends on `libkernel.prx`, not `libkernel_web.prx` **[V]**.
- **Large ICC/SRTC request structures do not imply sandbox reachability:** the inspected ICC open handlers and SRTC open call cap-62 before their command bodies; cpuknob and SBI ioctl also call cap-62 before comparing commands **[V]**.
- **Apparent MAC/KMQ/capability surface is mostly absent:** MAC get/set and `__mac_execve`, `cap_enter`, `cap_getmode`, `__cap_rights_get`, and `cap_*` `678–682` are ENOSYS stubs; all six `kmq_*` slots share the SIGSYS/nosys path **[V]**.

## 1. Module and stub census

### 1.1 Method

The scan joined `PT_DYNAMIC` symbols and NIDs to the local SDK stub corpus, parsed `JMPREL` slots to `FF 25` import stubs, and used each module's `PT_GNU_EH_FRAME` binary-search table for function boundaries **[V]**. This avoids treating `0f 05` bytes inside immediates or data as instructions. All recovered libkernel stubs begin with `48 c7 c0 <imm32>`; the common continuation is `49 89 ca 0f 05` (`mov r10,rcx; syscall`) **[V]**.

| Module | Actual syscall sites | Distinct numbers | Exported raw-stub entries / distinct exported numbers | Actual syscall sites in non-libkernel modules |
|---|---:|---:|---:|---:|
| `libkernel_web.sprx` | 335 | 331 | 265 / 190 | 0 |
| `libkernel.sprx` | 343 | 339 | 265 / 190 | 0 |
| `libkernel_sys.sprx` | 447 | 443 | 331 / 253 | 0 |
| `NKWebProcess.self` | 0 | 0 | 0 / 0 | 0 |
| `libScePosixForWebKit.sprx` | 0 | 0 | 0 / 0 | 0 |
| `libSceGnmDriver.sprx` | 0 | 0 | 0 / 0 | 0 |
| `libSceLibcInternal.sprx` | 0 | 0 | 0 / 0 | 0 |
| `libSceNet.sprx` | 0 | 0 | 0 / 0 | 0 |
| `libSceNetCtl.sprx` | 0 | 0 | 0 / 0 | 0 |
| `libScePlayGoDialog.sprx` | 0 | 0 | 0 / 0 | 0 |
| `libSceVideoOut.sprx` | 0 | 0 | 0 / 0 | 0 |

All counts and zero results in this table are **[V]**. Four raw `0f 05` byte occurrences in `libSceLibcInternal.sprx` were rejected as non-instructions after EH-range disassembly **[V]**.

### 1.2 Exact nested differences

- Standard libkernel adds exactly eight numbers over Web: `700 apr_submit`, `701 apr_resolve`, `702 apr_stat`, `703 apr_wait`, `704 apr_ctrl`, `709 streamwrite`, `712 saved_app_delete`, and `715 ioreq` **[V]**.
- Sys adds 104 numbers over standard; Web adds no number absent from standard, and standard adds none absent from sys **[V]**.
- `709 streamwrite` copies `len ∈ [1,0x40]` into a 72-byte stack local and then requires command-specific sizes `0x18`, `8`, `0x10`, `8`, `0x28`, `0x20`, or `8`; no overflow was found **[V]** at `0xffffffff80eb5400` and the length check at `0xffffffff80eb546b`. Prior coverage also records this bound in `finding-copyin-stackoverflow-sweep.md` **[D]**.
- The APR family and `712/715` were already covered in `kernel-audit-findings.md` and `finding-sweep-sony-syscalls.md` **[D]**. `712` is shellcore/system gated and `715` is cap-62 gated in that prior analysis **[D]**.

### 1.3 WebProcess-specific exposure

`NKWebProcess.self` has no raw syscall stub and no device-path string **[V]**. Its imports include `sceKernelGetDirectMemorySize`, `sceKernelAllocateDirectMemory`, `sceKernelMapNamedDirectMemory`, `sceKernelMapNamedFlexibleMemory`, `sceKernelReleaseDirectMemory`, and `sceKernelMunmap`, plus `sceSystemServiceGetParentSocket`, `sceNetCtlInit/Term`, and `scePigletSetConfigurationVSH` **[V]**. Its `DT_NEEDED` list includes `libkernel.prx` **[V]**. Therefore the standard libkernel—not `libkernel_web`—is the relevant library for this executable, although raw syscall reachability from an already-native payload is a separate kernel/sandbox question **[D] [I]**.

`libScePosixForWebKit.sprx` likewise has no raw syscall or ioctl import. It has two recovered open call sites: `opendir` through `sceKernelOpen` at RVA `0x13d4`, and an NID-only wrapper through `open` at `0x23e8`; neither has a device-path string **[V]**.

## 2. Live 14.00 sysent and cdevsw confirmation

### 2.1 Dump mapping correction

`elfldr-bootstrap/kdump/kdump.c` writes a 40-byte header, but `recv_kdump.py` consumes only 32 bytes. The remaining eight bytes (the span) become the first eight bytes of `kernel_14.00.bin`; payload starts at file offset `0x8` **[V]**. The sidecar labels are consequently misleading: its `text_base` is the actual **data base** `0xffffffffe04c0000`, and its `span` is the actual **text base** `0xffffffffdf7e0000` **[V]**. File size `0x3200008` independently matches `0x3200000` payload bytes plus the unconsumed eight-byte header tail **[V]**.

The resulting KASLR slide is `0x5f5d0000`, with unslid text base `0xffffffff80210000` and unslid data base `0xffffffff80ef0000` **[V]**. For the live file, `unslid_VA = 0xffffffff80ef0000 + (file_offset - 8)` **[V]**.

### 2.2 Sysent

- 14.22 sysent: `0xffffffff810aa950`, file offset `0xeaa950` **[V]**.
- 14.00 sysent: `0xffffffff810aa830`, live file offset `0x1ba838` **[V]**.
- Across all 735 entries, `sy_narg`, audit event, and flags match exactly; every unslid 14.00 `sy_call` minus the corresponding 14.22 `sy_call` is `0x2b30` **[V]**.

This is strong table-level confirmation, but it does **not** make every 14.22 handler-body RVA a verified 14.00 RVA. Handler bodies below are therefore 14.22 proxy analysis unless a live table entry is explicitly cited **[D] [I]**.

### 2.3 Cdevsw and runtime defaults

Scanning for `d_version = 0x17122009`, a printable `d_name`, and text-ranged callbacks found 147 devices in each image, with identical names and identical cdevsw VAs **[V]**. The live image has many callbacks that are NULL in the raw 14.22 template. This is explained by `devfs_make_dev_internal_args` / its internal worker at `0xffffffff808eb880` / `0xffffffff808eb1b0`, which fills NULL open/close/read/write/ioctl/mmap/poll slots with common defaults **[V]**. Default open at `0xffffffff808ecd50` returns `0`; default ioctl at `0xffffffff808ed360` returns `0x13` (`ENODEV`) **[V]**. These generic live values must not be reported as new per-device handlers **[V] [D]**.

## 3. Handler audit details

### 3.1 Dynlib info copyouts and the falsified `+0x168` OOB

`dynlib_get_obj_member` at `0xffffffff80555bf0` walks the dynlib list under its lock and copies out eight bytes from selector-selected offsets `0xe8`, `0xf0`, `0xf8`, `0x108`, `0x78`, or `0x168`; selectors 5 and 6 take the error path **[V]**. The raw jump table at `0xffffffff816f7b38` maps selector 8 to `mov eax,0x168` at `0xffffffff80555cdc`, followed by the qword load at `0xffffffff80555d16` and an 8-byte copyout at `0xffffffff80555d51` **[V]**. No credential call appears in this handler **[V]**.

The initial `0x160` allocation at `0xffffffff80d4b18b` is a **sentinel**: initialization sets `next = NULL` and `tail = self`, initializes the lock at `+0x70`, and stores it at `proc+0x3e8` (`0xffffffff80d4b4c4`) **[V]**. The getter takes that sentinel's lock and advances before comparing handles (`0xffffffff80555c35–0xffffffff80555c61`) **[V]**. Actual module objects are allocated as `0x1b8` bytes at `0xffffffff80d52f88` and linked at the sentinel tail in `dynlib_load_object` **[V]**. Selector 8's `+0x168..+0x16f` read is therefore inside each returned module object, not an OOB read **[V]**.

The other exposed fields did not yield a kernel-pointer primitive in the inspected paths: `+0xe8/+0xf0/+0xf8` are populated from `rtld_do_dlsym` results at `0xffffffff80d4ef1a`, `0xffffffff80d4ef3a`, and `0xffffffff80d4ef5a`, while the main object's `+0x108` is initialized to the constant `0x20000000001` at `0xffffffff80d4b301–0xffffffff80d4b31d` **[V] [D]**. `dynlib_get_info2` also bounds its output to `0x160`; its trailing 20-byte copy ends exactly at `0x160` **[V]**.

### 3.2 `netgetiflist` (`125`)

The wrapper at `0xffffffff80738e90` reaches `0xffffffff808902d0` and then `0xffffffff8088f8a0` **[V]**. Before every `0x1e0`-byte record, the dispatcher checks `capacity <= index` and exits (`0xffffffff8088f9e7` region); negative capacities also exit on the first iteration **[V]**. A null buffer is used only for counting, and copyout is capped by the remaining user capacity **[V]**. No kernel overwrite or out-of-bounds kernel read was found **[V]**.

### 3.3 OPMC (`563–567`)

- `opmc_set_ctl` at `0xffffffff8080bc30` rejects index `>5` and masks the supplied value before writing the per-thread PMC shadow **[V]**.
- `opmc_set_ctr` at `0xffffffff8080be60` accepts only `0..5` and `0xffffffff`; the latter updates all six counter shadows **[V]**.
- `opmc_get_ctr` at `0xffffffff8080c120` rejects index `>5` and copies out exactly eight bytes **[V]**.
- Own-thread lookup uses `tdfind`; PID-targeted branches include process and sandbox-state checks **[V]**. These are hardware performance-counter semantics, not arbitrary kernel pointers or lengths **[V] [D]**.

### 3.4 OSEM and named-object lifetime

`osem_open` at `0xffffffff80e42740` uses a 32-byte name buffer, looks up type `0x120`, increments the object reference under lock, and unwinds the reference on ID-allocation failure **[V]**. `osem_close` at `0xffffffff80e428a0` performs a typed lookup, removes the ID, decrements the reference under lock, and frees only at zero **[V]**. `namedobj_delete` at `0xffffffff80ceefc0` forces the caller-supplied type to include bit `0x1000` before lookup/removal **[V]**. This agrees with the prior family-level EVF/OSEM refcount assessment in `kernel-audit-findings.md` **[D]**. No new lifetime bug was found in these paths **[V]**.

### 3.5 `physhm_unlink` (`630`)

The wrapper at `0xffffffff80b2ce30` copies at most `0x400` bytes of path, applies the `/SceWebCore/` policy check, and reaches `0xffffffff80b2c900` **[V]**. The helper holds the global lock while finding and removing the object and calls the per-object privilege check at `0xffffffff80755ad0` before unlinking **[V]**. The complex pointer manipulation is tree rebalancing, not a user-directed arbitrary write; no new primitive was established **[V] [D]**.

### 3.6 Thread ucontext (`632–635`)

Suspend/resume use `tdfind` with the current PID and reject the current thread itself **[V]**. Suspend drops the thread lock while waiting, re-looks up the thread, and requires pointer equality before continuing (`0xffffffff80641dfb–0xffffffff80641e32`) **[V]**. Resume changes state under the thread lock **[V]**. `thr_get_ucontext` uses a zeroed `0x500`-byte local and copies out `0x4c0` bytes **[V]**. `thr_set_ucontext` at `0xffffffff806421e0` is an ENOSYS stub **[V]**. No cross-process UAF was found in these paths **[V]**.

### 3.7 GPO and statistics

`set_gpo` at `0xffffffff80ae25e0` first calls the devkit/dipsw predicate at `0xffffffff80cf4b80`; only then does it reach the device I/O-port/MMIO helper at `0xffffffff808743d0` **[V]**. It is not an arbitrary kernel-memory write **[V] [D]**. `get_gpo` at `0xffffffff80ae2610` calls cap-62 at `0xffffffff80811680` before its copyout **[V]**.

The paging-statistics handlers at `0xffffffff80c499a0` and `0xffffffff80ce4bd0`, kernel-memory statistics at `0xffffffff80ce5ca0`, resident count at `0xffffffff80ce44f0`, CPU-usage handlers at `0xffffffff806ab9d0` / `0xffffffff806abf70` / `0xffffffff806ac330`, and PPR SDK version at `0xffffffff80ce6310` all take a cap-62 path before their substantive copyouts **[V]**. The kernel-memory statistics buffer is zeroed before its `0x3f8`-byte copyout, so it is not a stack leak **[V]**. `get_page_table_stats` at `0xffffffff80ce6390` bounds the selector to `<0xb`, requires cap-62 for an explicit non-default selector, and returns counters rather than pointers **[V]**.

### 3.8 Device gates

- Every inspected `icc_*` open handler except the separately noted button/fan variants calls cap-62 at `0xffffffff80811680` before returning; button and fan have additional context checks **[V]**. This includes configuration, power, indicator, thermal, Floyd, BDP drive, crash report, HDMI, NVS, and SC config **[V]**.
- SRTC open at `0xffffffff80707680` calls cap-62 before its ioctl body **[V]**. Cpuknob ioctl at `0xffffffff808a4f10` and SBI ioctl at `0xffffffff80eb1280` call cap-62 before comparing `0x4004af01/02` or `0x4004a501` / `0xc008a502` **[V]**.
- `dipsw_dev` open is a trivial return-zero stub, but its ioctl at `0xffffffff80cf4f10` calls cap-62 before command dispatch **[V]**. DECI5 tty-out open and read also call cap-62 **[V]**.
- `gbase` and `mp1base` open handlers call cap-62 before allocation/registration **[V]**, consistent with prior coverage **[D]**.
- `a53mm` open is per-PID/state based rather than a simple cap-62 check, while `a53mmsys` open calls cap-62 **[V]**. `a53mm` ioctl calls the devkit/dipsw predicate **[V]**. `a53io` open returns zero, but inspected ioctl commands have authid/context checks **[V]**. Prior console coverage lists these A53/DIPSW/wlanbt nodes as sandbox-blocked **[D]**; no contrary live test was performed **[I]**.

### 3.9 Eventlog bounds and mode

`eventlog_write` at `0xffffffff80dc29c0` limits the user copy to `min(resid,0x400)` **[V]**. Its helper at `0xffffffff80dc1f60` validates the on-disk header and, on wrap, writes `ring_size-write_offset` bytes followed by the remainder; the two source ranges cover exactly the original capped write, not an expanded length **[V]**. The sector helper at `0xffffffff80dc2300` rejects lengths outside `1..0x200` for its aligned path and uses bounded `0x200`/`0x400` buffers for unaligned reads/modify/writes **[V]**. `eventlog_read` at `0xffffffff80dc2590` also caps each staging copy at `0x400` **[V]**.

Registration at `0xffffffff80dc24a0` creates `evlg0` with argument `0x100` and `evlg1` with `0x180` **[V]**. The same internal registration call uses `0x1b6` for `gic` at `0xffffffff80cdfba2` and `ddd` at `0xffffffff80dcdd82`, establishing that this argument is the mode field **[V]**. Octal `0400`/`0600` therefore blocks the WebKit user from these nodes **[V] [D]**.

### 3.10 Absent and retail-disabled families

- MAC `384–389`, `409–411`, and `__mac_execve` `415` are 16-byte `return 0x4e` stubs; the apparent body after `__mac_execve` starts only after its `ret` at `0xffffffff808f194a` **[V]**.
- `515`, `516`, `517`, and `678–682` are likewise ENOSYS stubs **[V]**. `531` and `377` use the shared nosys path **[V]**.
- All `kmq_*` slots `457–462` resolve through `0xffffffff80b0c850` to the shared thunk `0xffffffff8046daf0` → `0xffffffff8076b0a0` **[V]**. That body calls the signal helper and moves `0x4e` into `eax` at `0xffffffff8076b12c`; it is the shared SIGSYS/nosys implementation, not an indirect `syscall(2)` dispatcher **[V]**. This confirms the prior mqueue-absent conclusion **[D]**.
- Every inspected `kld*` handler (`304–309`, `337`) calls `0xffffffff80d2f990` and takes ENOSYS when it returns false **[V]**. That predicate compares the global at `0xffffffff81b1be0c` with `4`; the supplied images contain `1` in 14.22 and `2` in live 14.00, so the inspected retail path is disabled **[V]**.
- `589 dynlib_dlopen` and `590 dynlib_dlclose` are ENOSYS stubs **[V]**. `734 trace_ctrl` still points into `0xcc` filler at `0xffffffff8030edd0` **[V]**; the prior int3-hole caveat remains unresolved **[D]**.
- `cpuset` and `cpuset_setid` call cap-62 at entry (`0xffffffff80a4c8b8` and `0xffffffff80a4ca14`) **[V]**. POSIX AIO has a separate prior cred/lifetime audit in `cred-audit-aio.md` **[D]**.

## 4. Prior-coverage diff and remaining limitations

### New contributions in this report

1. Full EH-validated internal stub census and exact nested diffs, rather than export-only coverage **[V]**.
2. Corrected live-dump mapping and all-735 sysent comparison, plus all-147 cdevsw name/VA comparison **[V]**.
3. Explanation of live cdevsw default callback filling, preventing false “new handler” claims **[V]**.
4. Direct device-string → function → request inventories and dynamic-request call sites **[V]**.
5. Dynlib sentinel-versus-module-object proof closing the apparent selector-8 OOB **[V]**.
6. Direct bounds/gate checks for netgetiflist, OPMC, OSEM, physhm, thread ucontext, GPO/statistics, eventlog, ICC/SRTC/cpuknob/SBI/DIPSW/DECI/A53, MAC/KMQ/KLD/capability stubs **[V]**.

### Limitations

- Handler bodies are analyzed in `14.22/kernel.elf`; live 14.00 table entries are confirmed as described above, but 14.00 `.text` remains unavailable and no body-level byte identity is claimed **[V] [I]**.
- Routine FreeBSD VFS/file calls added by the full internal stub scan were triaged by handler identity and prior audits rather than independently decompiled one by one. The prior copyin sweep (`finding-copyin-stackoverflow-sweep.md`), AIO cred audit (`cred-audit-aio.md`), VM/dmem documents, and Sony syscall sweep are relied on for those families **[D]**. This is not a new proof for every upstream FreeBSD handler **[I]**.
- Static open/mode/gate analysis does not replace the console's devfs sandbox rules or syscall mask. Where prior console reachability is cited, it is explicitly marked **[D]**, not rerun **[I]**.
- `trace_ctrl` (`734`) and any handler reached only through the known int3 filler remain unaudited **[V] [D]**.
- Ioctl request recovery proves constants at call sites, not always the fd's final device. A dash in the appendix means no same-function device-string xref; it does not prove that the request is harmless or unrelated to that device **[V] [I]**.

## Inventory appendix

The following tables are generated from this session's scans. **Stub presence/absence, RVAs, exported wrapper names, request values, call sites, and device-string xrefs are [V]**. Canonical syscall names are **[D]** from `vendor/PS5-14.10-Research/docs/sysent-names-13.60.csv`; missing export names were resolved by the documented salted-SHA1 NID algorithm **[V]**. `dir/len/group/num` decoding is **[D]**. A dash means absent from that module or no same-function device-string evidence, as appropriate **[V]**.

### A. Common syscall numbers (331; present in all three libkernel variants)

| Num | Canonical name | Web stub | libkernel stub | libkernel_sys stub | Exported wrapper name(s) |
|---:|---|---:|---:|---:|---|
| 1 | exit | 0x1bd0a<br>0x1c720 | 0x1ca<br>0x3b0 | 0x21a<br>0x400 | _exit, rfork_thread |
| 2 | fork | 0x1d720 | 0x3d0 | 0x420 | — |
| 3 | read | 0x1b8d0 | 0x3f0 | 0x440 | _read |
| 4 | write | 0x1b830 | 0x410 | 0x460 | _write |
| 5 | open | 0x1bed0 | 0x430 | 0x480 | _open |
| 6 | close | 0x1c500 | 0x450 | 0x4a0 | _close |
| 7 | wait4 | 0x1b0d0 | 0x470 | 0x4c0 | _wait4 |
| 10 | unlink | 0x1d250 | 0x490 | 0x500 | unlink |
| 12 | chdir | 0x1cbc0 | 0x4b0 | 0x520 | chdir |
| 15 | chmod | 0x1c580 | 0x4d0 | 0x580 | chmod |
| 20 | getpid | 0x1ba50 | 0x4f0 | 0x5c0 | getpid |
| 23 | setuid | 0x1b530 | 0x510 | 0x620 | setuid |
| 24 | getuid | 0x1cba0 | 0x530 | 0x640 | getuid |
| 25 | geteuid | 0x1bf10 | 0x550 | 0x660 | geteuid |
| 27 | recvmsg | 0x1bfb0 | 0x570 | 0x680 | _recvmsg |
| 28 | sendmsg | 0x1c1e0 | 0x590 | 0x6a0 | _sendmsg |
| 29 | recvfrom | 0x1cd70 | 0x5b0 | 0x6c0 | _recvfrom |
| 30 | accept | 0x1b430 | 0x5d0 | 0x6e0 | _accept |
| 31 | getpeername | 0x1b250 | 0x5f0 | 0x700 | _getpeername, getpeername |
| 32 | getsockname | 0x1d3f0 | 0x610 | 0x720 | _getsockname, getsockname |
| 33 | access | 0x1cf10 | 0x630 | 0x740 | access |
| 34 | chflags | 0x1d090 | 0x650 | 0x760 | chflags |
| 35 | fchflags | 0x1ca40 | 0x670 | 0x780 | fchflags |
| 36 | sync | 0x1d950 | 0x690 | 0x7a0 | sync |
| 37 | kill | 0x1beb0 | 0x6b0 | 0x7c0 | kill |
| 39 | getppid | 0x1b950 | 0x6d0 | 0x7e0 | getppid |
| 41 | dup | 0x1cf70 | 0x6f0 | 0x800 | dup |
| 42 | compat10.pipe | 0x1b8a0 | 0xf0 | 0x120 | pipe |
| 43 | getegid | 0x1d5b0 | 0x710 | 0x820 | getegid |
| 44 | profil | 0x1d910 | 0x730 | 0x840 | profil |
| 47 | getgid | 0x1b3d0 | 0x750 | 0x880 | getgid |
| 49 | getlogin | 0x1b3b0 | 0x770 | 0x8a0 | — |
| 50 | setlogin | 0x1cca0 | 0x120 | 0x150 | setlogin |
| 53 | sigaltstack | 0x1b5f0 | 0x790 | 0x8c0 | sigaltstack |
| 54 | ioctl | 0x1b770 | 0x7b0 | 0x8e0 | _ioctl, ioctl |
| 55 | reboot | 0x1ca80 | 0x150 | 0x180 | reboot |
| 56 | revoke | 0x1c980 | 0x7d0 | 0x900 | revoke |
| 59 | execve | 0x1c19d<br>0x1cc80 | 0x17d<br>0x7f0 | 0x1ad<br>0x960 | _execve, execve |
| 65 | msync | 0x1c5e0 | 0x810 | 0x9c0 | — |
| 73 | munmap | 0x1bdd0 | 0x830 | 0x9e0 | munmap |
| 74 | mprotect | 0x1cb80 | 0x850 | 0xa00 | mprotect |
| 75 | madvise | 0x1bcc0 | 0x870 | 0xa20 | madvise |
| 78 | mincore | 0x1be90 | 0x890 | 0xa40 | mincore |
| 79 | getgroups | 0x1b330 | 0x8b0 | 0xa60 | getgroups |
| 80 | setgroups | 0x1b8f0 | 0x8d0 | 0xa80 | setgroups |
| 83 | setitimer | 0x1b310 | 0x8f0 | 0xac0 | setitimer |
| 86 | getitimer | 0x1b130 | 0x910 | 0xb00 | getitimer |
| 89 | getdtablesize | 0x1c9e0 | 0x930 | 0xb20 | getdtablesize |
| 90 | dup2 | 0x1cdf0 | 0x950 | 0xb40 | _dup2, dup2 |
| 92 | fcntl | 0x1c3e0 | 0x970 | 0xb60 | _fcntl, fcntl |
| 93 | select | 0x1bf30 | 0x990 | 0xb80 | — |
| 95 | fsync | 0x1b370 | 0x9b0 | 0xba0 | — |
| 96 | setpriority | 0x1c2c0 | 0x9d0 | 0xbc0 | setpriority |
| 97 | socket | 0x1bb10 | 0x9f0 | 0xbe0 | socket |
| 98 | connect | 0x1cbe0 | 0xa10 | 0xc00 | _connect |
| 99 | netcontrol | 0x1d570 | 0xa30 | 0xc20 | __sys_netcontrol |
| 100 | getpriority | 0x1b0f0 | 0xa50 | 0xc40 | getpriority |
| 101 | netabort | 0x1d190 | 0xa70 | 0xc60 | __sys_netabort |
| 102 | netgetsockinfo | 0x1d510 | 0xa90 | 0xc80 | __sys_netgetsockinfo |
| 104 | bind | 0x1d210 | 0xab0 | 0xca0 | _bind, bind |
| 105 | setsockopt | 0x1c420 | 0xad0 | 0xcc0 | _setsockopt, setsockopt |
| 106 | listen | 0x1b710 | 0xaf0 | 0xce0 | _listen, listen |
| 113 | socketex | 0x1c740 | 0xb10 | 0xd00 | __sys_socketex |
| 114 | socketclose | 0x1c0f0 | 0xb30 | 0xd20 | __sys_socketclose |
| 116 | gettimeofday | 0x1d930 | 0xb50 | 0xd40 | gettimeofday |
| 117 | getrusage | 0x1da10 | 0xb70 | 0xd60 | getrusage |
| 118 | getsockopt | 0x1b0b0 | 0xb90 | 0xd80 | _getsockopt, getsockopt |
| 120 | readv | 0x1c360 | 0xbb0 | 0xda0 | _readv |
| 121 | writev | 0x1c1c0 | 0xbd0 | 0xdc0 | _writev |
| 122 | settimeofday | 0x1ce50 | 0xbf0 | 0xde0 | settimeofday |
| 124 | fchmod | 0x1bd50 | 0xc10 | 0xe20 | fchmod |
| 125 | netgetiflist | 0x1c5c0 | 0xc30 | 0xe40 | __sys_netgetiflist |
| 126 | setreuid | 0x1d4f0 | 0xc50 | 0xe60 | setreuid |
| 127 | setregid | 0x1c0b0 | 0xc70 | 0xe80 | setregid |
| 128 | rename | 0x1d070 | 0xc90 | 0xea0 | rename |
| 131 | flock | 0x1c030 | 0xcb0 | 0xec0 | flock |
| 133 | sendto | 0x1d970 | 0xcd0 | 0xf00 | _sendto |
| 134 | shutdown | 0x1d7a0 | 0xcf0 | 0xf20 | shutdown |
| 135 | socketpair | 0x1cb00 | 0xd10 | 0xf40 | socketpair |
| 136 | mkdir | 0x1c880 | 0xd30 | 0xf60 | mkdir |
| 137 | rmdir | 0x1bab0 | 0xd50 | 0xf80 | rmdir |
| 138 | utimes | 0x1afa0 | 0xd70 | 0xfa0 | utimes |
| 140 | adjtime | 0x1d4b0 | 0xd90 | 0xfc0 | 2t3V7tfWY5s |
| 141 | kqueueex | 0x1c5a0 | 0xdb0 | 0xfe0 | __sys_kqueueex |
| 147 | setsid | 0x1c820 | 0xdd0 | 0x1000 | setsid |
| 165 | sysarch | 0x1b2d0 | 0xdf0 | 0x1020 | sysarch |
| 182 | setegid | 0x1d2f0 | 0xe10 | 0x1040 | setegid |
| 183 | seteuid | 0x1b110 | 0xe30 | 0x1060 | seteuid |
| 188 | stat | 0x1d350 | 0xe50 | 0x1080 | stat |
| 189 | fstat | 0x1d760 | 0xe70 | 0x10a0 | _fstat, fstat |
| 190 | lstat | 0x1c0d0 | 0xe90 | 0x10c0 | lstat |
| 191 | pathconf | 0x1b7d0 | 0xeb0 | 0x10e0 | pathconf |
| 192 | fpathconf | 0x1cac0 | 0xed0 | 0x1100 | _fpathconf, fpathconf |
| 194 | getrlimit | 0x1c010 | 0xef0 | 0x1120 | getrlimit |
| 195 | setrlimit | 0x1bbf0 | 0xf10 | 0x1140 | setrlimit |
| 196 | getdirentries | 0x1d270 | 0xf30 | 0x1160 | _getdirentries, getdirentries |
| 202 | __sysctl | 0x1d050 | 0xf50 | 0x1180 | — |
| 203 | mlock | 0x1c6a0 | 0xf70 | 0x11a0 | mlock |
| 204 | munlock | 0x1d0f0 | 0xf90 | 0x11c0 | munlock |
| 206 | futimes | 0x1bb50 | 0xfb0 | 0x11e0 | futimes |
| 209 | poll | 0x1c130 | 0xfd0 | 0x1200 | — |
| 232 | clock_gettime | 0x1b1d0 | 0xff0 | 0x1220 | clock_gettime |
| 233 | clock_settime | 0x1c660 | 0x1010 | 0x1240 | clock_settime |
| 234 | clock_getres | 0x1d6d0 | 0x1030 | 0x1260 | clock_getres |
| 235 | ktimer_create | 0x1d290 | 0x1050 | 0x1280 | ktimer_create |
| 236 | ktimer_delete | 0x1b9b0 | 0x1070 | 0x12a0 | ktimer_delete |
| 237 | ktimer_settime | 0x1d780 | 0x1090 | 0x12c0 | ktimer_settime |
| 238 | ktimer_gettime | 0x1cc00 | 0x10b0 | 0x12e0 | ktimer_gettime |
| 239 | ktimer_getoverrun | 0x1bd70 | 0x10d0 | 0x1300 | ktimer_getoverrun |
| 240 | nanosleep | 0x1d150 | 0x10f0 | 0x1320 | __sys_nanosleep, _nanosleep |
| 241 | ffclock_getcounter | 0x1c960 | 0x1110 | 0x1340 | — |
| 242 | ffclock_setestimate | 0x1b910 | 0x1130 | 0x1360 | — |
| 243 | ffclock_getestimate | 0x1c7c0 | 0x1150 | 0x1380 | — |
| 247 | clock_getcpuclockid2 | 0x1d1f0 | 0x1170 | 0x13a0 | — |
| 251 | rfork | 0x1bce9 | 0x1a9 | 0x1f9 | rfork_thread |
| 253 | issetugid | 0x1cd90 | 0x1190 | 0x13c0 | issetugid |
| 272 | getdents | 0x1d550 | 0x11b0 | 0x1440 | getdents |
| 289 | preadv | 0x1cc40 | 0x11d0 | 0x14a0 | preadv |
| 290 | pwritev | 0x1c150 | 0x11f0 | 0x14c0 | pwritev |
| 310 | getsid | 0x1be50 | 0x1210 | 0x15a0 | getsid |
| 315 | aio_suspend | 0x1d370 | 0x1230 | 0x15e0 | — |
| 324 | mlockall | 0x1b9d0 | 0x1250 | 0x1640 | mlockall |
| 325 | munlockall | 0x1ce10 | 0x1270 | 0x1660 | munlockall |
| 327 | sched_setparam | 0x1bad0 | 0x1290 | 0x16a0 | sched_setparam |
| 328 | sched_getparam | 0x1c760 | 0x12b0 | 0x16c0 | sched_getparam |
| 329 | sched_setscheduler | 0x1b270 | 0x12d0 | 0x16e0 | sched_setscheduler |
| 330 | sched_getscheduler | 0x1c110 | 0x12f0 | 0x1700 | sched_getscheduler |
| 331 | sched_yield | 0x1bf70 | 0x1310 | 0x1720 | sched_yield |
| 332 | sched_get_priority_max | 0x1b4f0 | 0x1330 | 0x1740 | sched_get_priority_max |
| 333 | sched_get_priority_min | 0x1b610 | 0x1350 | 0x1760 | sched_get_priority_min |
| 334 | sched_rr_get_interval | 0x1b860 | 0x1370 | 0x1780 | sched_rr_get_interval |
| 340 | sigprocmask | 0x1b000<br>0x1d883 | 0x2ff<br>0x1390 | 0x34f<br>0x17e0 | __Ux86_64_setcontext |
| 341 | sigsuspend | 0x1b040 | 0x13b0 | 0x1800 | — |
| 343 | sigpending | 0x1cf90 | 0x13d0 | 0x1820 | sigpending |
| 345 | sigtimedwait | 0x1d0b0 | 0x13f0 | 0x1840 | — |
| 346 | sigwaitinfo | 0x1ccd0 | 0x1410 | 0x1860 | — |
| 362 | kqueue | 0x1d2d0 | 0x1430 | 0x18a0 | kqueue |
| 363 | kevent | 0x1b4b0 | 0x1450 | 0x18c0 | kevent |
| 379 | mtypeprotect | 0x1b450 | 0x1470 | 0x1920 | — |
| 392 | uuidgen | 0x1b570 | 0x1490 | 0x1a40 | uuidgen |
| 393 | sendfile | 0x1da50 | 0x14b0 | 0x1a60 | sendfile |
| 397 | fstatfs | 0x1ba30 | 0x14d0 | 0x1ac0 | _fstatfs, fstatfs |
| 400 | ksem_close | 0x1b5d0 | 0x14f0 | 0x1ae0 | ksem_close |
| 401 | ksem_post | 0x1c380 | 0x1510 | 0x1b00 | ksem_post |
| 402 | ksem_wait | 0x1cc60 | 0x1530 | 0x1b20 | ksem_wait |
| 403 | ksem_trywait | 0x1da30 | 0x1550 | 0x1b40 | ksem_trywait |
| 404 | ksem_init | 0x1b730 | 0x1570 | 0x1b60 | ksem_init |
| 405 | ksem_open | 0x1d1b0 | 0x1590 | 0x1b80 | ksem_open |
| 406 | ksem_unlink | 0x1ce70 | 0x15b0 | 0x1ba0 | ksem_unlink |
| 407 | ksem_getvalue | 0x1b590 | 0x15d0 | 0x1bc0 | ksem_getvalue |
| 408 | ksem_destroy | 0x1ce30 | 0x15f0 | 0x1be0 | ksem_destroy |
| 416 | sigaction | 0x1d330 | 0x1610 | 0x1c80 | — |
| 417 | sigreturn | 0x1cfd0 | 0x2b0 | 0x300 | sigreturn |
| 421 | getcontext | 0x1bc54 | 0x2d4 | 0x324 | getcontext |
| 422 | setcontext | 0x1c9c0 | 0x1630 | 0x1ca0 | — |
| 423 | swapcontext | 0x1cae0 | 0x1650 | 0x1cc0 | — |
| 429 | sigwait | 0x1bca0 | 0x1670 | 0x1ce0 | sigwait |
| 430 | thr_create | 0x1b350 | 0x1690 | 0x1d00 | — |
| 431 | thr_exit | 0x1b6d0 | 0x16b0 | 0x1d20 | — |
| 432 | thr_self | 0x1c070 | 0x16d0 | 0x1d40 | — |
| 433 | thr_kill | 0x1b6f0 | 0x16f0 | 0x1d60 | — |
| 441 | ksem_timedwait | 0x1cd50 | 0x1710 | 0x1d80 | ksem_timedwait |
| 442 | thr_suspend | 0x1b020 | 0x1730 | 0x1da0 | — |
| 443 | thr_wake | 0x1b970 | 0x1750 | 0x1dc0 | — |
| 444 | kldunloadf | 0x1ca20 | 0x1770 | 0x1de0 | — |
| 454 | _umtx_op | 0x1b0a0<br>0x1d740 | 0x390<br>0x1790 | 0x3e0<br>0x1e00 | _umtx_op |
| 455 | thr_new | 0x1d470 | 0x17b0 | 0x1e20 | — |
| 456 | sigqueue | 0x1d3d0 | 0x17d0 | 0x1e40 | sigqueue |
| 464 | thr_set_name | 0x1cd10 | 0x17f0 | 0x1f20 | — |
| 466 | rtprio_thread | 0x1c280 | 0x1810 | 0x1f60 | rtprio_thread |
| 475 | pread | 0x1ba10 | 0x1830 | 0x1f80 | — |
| 476 | pwrite | 0x1cb60 | 0x1850 | 0x1fa0 | — |
| 477 | mmap | 0x1d450 | 0x1870 | 0x1fc0 | — |
| 478 | lseek | 0x1cf50 | 0x1890 | 0x1fe0 | — |
| 479 | truncate | 0x1bf90 | 0x18b0 | 0x2000 | — |
| 480 | ftruncate | 0x1b9f0 | 0x18d0 | 0x2020 | — |
| 481 | thr_kill2 | 0x1afc0 | 0x18f0 | 0x2040 | — |
| 482 | shm_open | 0x1d9d0 | 0x1910 | 0x2060 | shm_open |
| 483 | shm_unlink | 0x1d430 | 0x1930 | 0x2080 | shm_unlink |
| 486 | cpuset_getid | 0x1bc10 | 0x1950 | 0x20e0 | cpuset_getid |
| 487 | cpuset_getaffinity | 0x1d840 | 0x1970 | 0x2100 | cpuset_getaffinity |
| 488 | cpuset_setaffinity | 0x1cff0 | 0x1990 | 0x2120 | cpuset_setaffinity |
| 499 | openat | 0x1b390 | 0x19b0 | 0x2240 | _openat |
| 515 | __cap_rights_get | 0x1caa0 | 0x19d0 | 0x22c0 | — |
| 522 | pselect | 0x1c4a0 | 0x19f0 | 0x2320 | — |
| 532 | regmgr_call | 0x1c560 | 0x1a10 | 0x2360 | __sys_regmgr_call |
| 533 | jitshm_create | 0x1c2e0 | 0x1a30 | 0x2380 | — |
| 534 | jitshm_alias | 0x1c8e0 | 0x1a50 | 0x23a0 | — |
| 535 | dl_get_list | 0x1b7b0 | 0x1a70 | 0x23c0 | __sys_dl_get_list |
| 536 | dl_get_info | 0x1c600 | 0x1a90 | 0x23e0 | __sys_dl_get_info |
| 538 | evf_create | 0x1c540 | 0x1ab0 | 0x2400 | — |
| 539 | evf_delete | 0x1b990 | 0x1ad0 | 0x2420 | — |
| 540 | evf_open | 0x1c900 | 0x1af0 | 0x2440 | — |
| 541 | evf_close | 0x1c4c0 | 0x1b10 | 0x2460 | — |
| 542 | evf_wait | 0x1c7a0 | 0x1b30 | 0x2480 | — |
| 543 | evf_trywait | 0x1cfb0 | 0x1b50 | 0x24a0 | — |
| 544 | evf_set | 0x1c920 | 0x1b70 | 0x24c0 | — |
| 545 | evf_clear | 0x1ced0 | 0x1b90 | 0x24e0 | — |
| 546 | evf_cancel | 0x1bc80 | 0x1bb0 | 0x2500 | — |
| 547 | query_memory_protection | 0x1c780 | 0x1bd0 | 0x2520 | — |
| 548 | batch_map | 0x1c050 | 0x1bf0 | 0x2540 | — |
| 549 | osem_create | 0x1c260 | 0x1c10 | 0x2560 | — |
| 550 | osem_delete | 0x1b210 | 0x1c30 | 0x2580 | — |
| 551 | osem_open | 0x1b190 | 0x1c50 | 0x25a0 | __sys_osem_open |
| 552 | osem_close | 0x1d820 | 0x1c70 | 0x25c0 | __sys_osem_close |
| 553 | osem_wait | 0x1c860 | 0x1c90 | 0x25e0 | — |
| 554 | osem_trywait | 0x1ce90 | 0x1cb0 | 0x2600 | — |
| 555 | osem_post | 0x1cb20 | 0x1cd0 | 0x2620 | — |
| 556 | osem_cancel | 0x1c3c0 | 0x1cf0 | 0x2640 | — |
| 557 | namedobj_create | 0x1c170 | 0x1d10 | 0x2660 | __sys_namedobj_create |
| 558 | namedobj_delete | 0x1be70 | 0x1d30 | 0x2680 | __sys_namedobj_delete |
| 559 | set_vm_container | 0x1dab0 | 0x1d50 | 0x26a0 | — |
| 560 | debug_init | 0x1b930 | 0x1d70 | 0x26c0 | __sys_debug_init |
| 563 | opmc_enable | 0x1c2a0 | 0x1d90 | 0x2720 | __sys_opmc_enable |
| 564 | opmc_disable | 0x1b2f0 | 0x1db0 | 0x2740 | __sys_opmc_disable |
| 565 | opmc_set_ctl | 0x1c320 | 0x1dd0 | 0x2760 | __sys_opmc_set_ctl |
| 566 | opmc_set_ctr | 0x1c340 | 0x1df0 | 0x2780 | __sys_opmc_set_ctr |
| 567 | opmc_get_ctr | 0x1cdd0 | 0x1e10 | 0x27a0 | __sys_opmc_get_ctr |
| 572 | virtual_query | 0x1bbb0 | 0x1e30 | 0x2840 | — |
| 585 | is_in_sandbox | 0x1d230 | 0x1e50 | 0x2880 | is_in_sandbox |
| 586 | dmem_container | 0x1bd90 | 0x1e70 | 0x28a0 | — |
| 587 | get_authinfo | 0x1c640 | 0x1e90 | 0x28c0 | get_authinfo |
| 588 | mname | 0x1b170 | 0x1eb0 | 0x28e0 | — |
| 591 | dynlib_dlsym | 0x1b790 | 0x1ed0 | 0x2940 | — |
| 592 | dynlib_get_list | 0x1ba90 | 0x1ef0 | 0x2960 | — |
| 593 | dynlib_get_info | 0x1d590 | 0x1f10 | 0x2980 | — |
| 594 | dynlib_load_prx | 0x1c440 | 0x1f30 | 0x29a0 | __sys_dynlib_load_prx |
| 595 | dynlib_unload_prx | 0x1b410 | 0x1f50 | 0x29c0 | GQli4UAXTfQ |
| 596 | dynlib_do_copy_relocations | 0x1d310 | 0x1f70 | 0x29e0 | — |
| 597 | dynlib_prepare_dlclose | 0x1c6e0 | 0x1f90 | 0x2a00 | — |
| 598 | dynlib_get_proc_param | 0x1c240 | 0x1fb0 | 0x2a20 | — |
| 599 | dynlib_process_needed_and_relocate | 0x1d5f0 | 0x1fd0 | 0x2a40 | — |
| 600 | sandbox_path | 0x1afe0 | 0x1ff0 | 0x2a60 | — |
| 601 | mdbg_service | 0x1bb70 | 0x2010 | 0x2a80 | mdbg_service |
| 602 | randomized_path | 0x1c200 | 0x2030 | 0x2aa0 | __sys_randomized_path |
| 603 | rdup | 0x1d0d0 | 0x2050 | 0x2ac0 | __sys_rdup |
| 604 | dl_get_metadata | 0x1b650 | 0x2070 | 0x2ae0 | __sys_dl_get_metadata |
| 605 | workaround8849 | 0x1bdb0 | 0x2090 | 0x2b00 | __sys_workaround8849 |
| 606 | is_development_mode | 0x1b550 | 0x20b0 | 0x2b20 | __sys_is_development_mode |
| 607 | get_self_auth_info | 0x1c700 | 0x20d0 | 0x2b40 | get_self_auth_info |
| 608 | dynlib_get_info_ex | 0x1d9f0 | 0x20f0 | 0x2b60 | — |
| 610 | budget_get_ptype | 0x1da90 | 0x2110 | 0x2ba0 | — |
| 611 | get_paging_stats_of_all_threads | 0x1b880 | 0x2130 | 0x2bc0 | — |
| 612 | get_proc_type_info | 0x1d800 | 0x2150 | 0x2be0 | __sys_get_proc_type_info |
| 613 | get_resident_count | 0x1af80 | 0x2170 | 0x2c00 | — |
| 615 | get_resident_fmem_count | 0x1c300 | 0x2190 | 0x2c40 | — |
| 616 | thr_get_name | 0x1d410 | 0x21b0 | 0x2c60 | — |
| 617 | set_gpo | 0x1ca00 | 0x21d0 | 0x2c80 | — |
| 618 | get_paging_stats_of_all_objects | 0x1c6c0 | 0x21f0 | 0x2ca0 | — |
| 619 | test_debug_rwmem | 0x1b490 | 0x2210 | 0x2cc0 | __sys_test_debug_rwmem |
| 620 | free_stack | 0x1b5b0 | 0x2230 | 0x2ce0 | — |
| 622 | ipmimgr_call | 0x1b1b0 | 0x2250 | 0x2d20 | ipmimgr_call |
| 623 | get_gpo | 0x1c620 | 0x2270 | 0x2d40 | — |
| 624 | get_vm_map_timestamp | 0x1da70 | 0x2290 | 0x2d60 | get_vm_map_timestamp |
| 625 | opmc_set_hw | 0x1d010 | 0x22b0 | 0x2d80 | __sys_opmc_set_hw |
| 626 | opmc_get_hw | 0x1baf0 | 0x22d0 | 0x2da0 | __sys_opmc_get_hw |
| 627 | get_cpu_usage_all | 0x1b150 | 0x22f0 | 0x2dc0 | — |
| 628 | mmap_dmem | 0x1c800 | 0x2310 | 0x2de0 | — |
| 629 | physhm_open | 0x1bb90 | 0x2330 | 0x2e00 | physhm_open |
| 630 | physhm_unlink | 0x1c3a0 | 0x2350 | 0x2e20 | physhm_unlink |
| 632 | thr_suspend_ucontext | 0x1d9b0 | 0x2370 | 0x2e60 | — |
| 633 | thr_resume_ucontext | 0x1be30 | 0x2390 | 0x2e80 | — |
| 634 | thr_get_ucontext | 0x1bdf0 | 0x23b0 | 0x2ea0 | — |
| 635 | thr_set_ucontext | 0x1bef0 | 0x23d0 | 0x2ec0 | — |
| 636 | set_timezone_info | 0x1bb30 | 0x23f0 | 0x2ee0 | — |
| 637 | set_phys_fmem_limit | 0x1c8a0 | 0x2410 | 0x2f00 | set_phys_fmem_limit |
| 638 | utc_to_localtime | 0x1bc30 | 0x2430 | 0x2f20 | — |
| 639 | localtime_to_utc | 0x1dad0 | 0x2450 | 0x2f40 | — |
| 640 | set_uevt | 0x1cc20 | 0x2470 | 0x2f60 | __sys_set_uevt |
| 641 | get_cpu_usage_proc | 0x1b750 | 0x2490 | 0x2f80 | — |
| 642 | get_map_statistics | 0x1bfd0 | 0x24b0 | 0x2fa0 | — |
| 643 | set_chicken_switches | 0x1cdb0 | 0x24d0 | 0x2fc0 | — |
| 646 | get_kernel_mem_statistics | 0x1d700 | 0x24f0 | 0x2fe0 | — |
| 647 | get_sdk_compiled_version | 0x1c8c0 | 0x2510 | 0x3000 | get_sdk_compiled_version |
| 648 | app_state_change | 0x1b1f0 | 0x2530 | 0x3020 | — |
| 649 | dynlib_get_obj_member | 0x1d490 | 0x2550 | 0x3040 | dynlib_get_obj_member |
| 652 | process_terminate | 0x1b290 | 0x2570 | 0x30a0 | — |
| 653 | blockpool_open | 0x1ba70 | 0x2590 | 0x30c0 | blockpool_open |
| 654 | blockpool_map | 0x1b810 | 0x25b0 | 0x30e0 | blockpool_map |
| 655 | blockpool_unmap | 0x1d2b0 | 0x25d0 | 0x3100 | blockpool_unmap |
| 656 | dynlib_get_info_for_libdbg | 0x1cef0 | 0x25f0 | 0x3120 | __sys_dynlib_get_info_for_libdbg |
| 657 | blockpool_batch | 0x1bf50 | 0x2610 | 0x3140 | blockpool_batch |
| 658 | fdatasync | 0x1b6b0 | 0x2630 | 0x3160 | fdatasync |
| 659 | dynlib_get_list2 | 0x1bbd0 | 0x2650 | 0x3180 | __sys_dynlib_get_list2 |
| 660 | dynlib_get_info2 | 0x1d990 | 0x2670 | 0x31a0 | __sys_dynlib_get_info2 |
| 661 | aio_submit | 0x1d130 | 0x2690 | 0x31c0 | — |
| 662 | aio_multi_delete | 0x1b630 | 0x26b0 | 0x31e0 | — |
| 663 | aio_multi_wait | 0x1c480 | 0x26d0 | 0x3200 | — |
| 664 | aio_multi_poll | 0x1b510 | 0x26f0 | 0x3220 | — |
| 665 | aio_get_data | 0x1d030 | 0x2710 | 0x3240 | — |
| 666 | aio_multi_cancel | 0x1c460 | 0x2730 | 0x3260 | — |
| 667 | get_bio_usage_all | 0x1b3f0 | 0x2750 | 0x3280 | — |
| 668 | aio_create | 0x1cb40 | 0x2770 | 0x32a0 | — |
| 669 | aio_submit_cmd | 0x1d5d0 | 0x2790 | 0x32c0 | — |
| 670 | aio_init | 0x1d4d0 | 0x27b0 | 0x32e0 | — |
| 671 | get_page_table_stats | 0x1cf30 | 0x27d0 | 0x3300 | get_page_table_stats |
| 672 | dynlib_get_list_for_libdbg | 0x1d390 | 0x27f0 | 0x3320 | __sys_dynlib_get_list_for_libdbg |
| 673 | blockpool_move | 0x1d530 | 0x2810 | 0x3340 | — |
| 674 | virtual_query_all | 0x1d3b0 | 0x2830 | 0x3360 | — |
| 675 | reserve_2mb_page | 0x1c400 | 0x2850 | 0x3380 | — |
| 676 | cpumode_yield | 0x1ccf0 | 0x2870 | 0x33a0 | — |
| 677 | wait6 | 0x1c7e0 | 0x2890 | 0x33c0 | — |
| 678 | cap_rights_limit | 0x1c220 | 0x28b0 | 0x33e0 | — |
| 679 | cap_ioctls_limit | 0x1b7f0 | 0x28d0 | 0x3400 | — |
| 680 | cap_ioctls_get | 0x1c520 | 0x28f0 | 0x3420 | — |
| 681 | cap_fcntls_limit | 0x1cd30 | 0x2910 | 0x3440 | — |
| 682 | cap_fcntls_get | 0x1b470 | 0x2930 | 0x3460 | — |
| 683 | bindat | 0x1d860 | 0x2950 | 0x3480 | — |
| 684 | connectat | 0x1bff0 | 0x2970 | 0x34a0 | — |
| 685 | chflagsat | 0x1b230 | 0x2990 | 0x34c0 | — |
| 686 | accept4 | 0x1b080 | 0x29b0 | 0x34e0 | — |
| 687 | pipe2 | 0x1b690 | 0x29d0 | 0x3500 | — |
| 688 | aio_mlock | 0x1c090 | 0x29f0 | 0x3520 | — |
| 689 | procctl | 0x1d7e0 | 0x2a10 | 0x3540 | — |
| 690 | ppoll | 0x1ca60 | 0x2a30 | 0x3560 | — |
| 691 | futimens | 0x1c9a0 | 0x2a50 | 0x3580 | — |
| 692 | utimensat | 0x1d170 | 0x2a70 | 0x35a0 | — |
| 693 | numa_getaffinity | 0x1c680 | 0x2a90 | 0x35c0 | — |
| 694 | numa_setaffinity | 0x1c4e0 | 0x2ab0 | 0x35e0 | — |
| 705 | get_phys_page_size | 0x1b4d0 | 0x2b70 | 0x36a0 | — |
| 713 | get_ppr_sdk_compiled_version | 0x1d7c0 | 0x2bd0 | 0x37a0 | — |
| 716 | openintr | 0x1bd30 | 0x2c10 | 0x3800 | openintr |
| 717 | dl_get_info_2 | 0x1c840 | 0x2c30 | 0x3820 | __sys_dl_get_info_2 |
| 718 | acinfo_add | 0x1be10 | 0x2c50 | 0x3840 | — |
| 719 | acinfo_delete | 0x1b060 | 0x2c70 | 0x3860 | — |
| 720 | acinfo_get_all_for_coredump | 0x1d110 | 0x2c90 | 0x3880 | — |
| 721 | ampr_ctrl_debug | 0x1d1d0 | 0x2cb0 | 0x38a0 | — |
| 722 | workspace_ctrl | 0x1b2b0 | 0x2cd0 | 0x38c0 | — |
| 725 | mmap2 | 0x1c940 | 0x2cf0 | 0x3920 | tGtH2GTWbyE |
| 732 | cffmgr_call | 0x1ceb0 | 0x2d10 | 0x3a00 | 8YkbXeSRxnM |
| 733 | get_resident_fmem_count2 | 0x1b670 | 0x2d30 | 0x3a20 | — |

### B. Standard-libkernel-only numbers (8; absent from Web)

| Num | Canonical name | Web stub | libkernel stub | libkernel_sys stub | Exported wrapper name(s) |
|---:|---|---:|---:|---:|---|
| 700 | apr_submit | — | 0x2ad0 | 0x3600 | — |
| 701 | apr_resolve | — | 0x2af0 | 0x3620 | — |
| 702 | apr_stat | — | 0x2b10 | 0x3640 | — |
| 703 | apr_wait | — | 0x2b30 | 0x3660 | — |
| 704 | apr_ctrl | — | 0x2b50 | 0x3680 | — |
| 709 | streamwrite | — | 0x2b90 | 0x3720 | — |
| 712 | saved_app_delete | — | 0x2bb0 | 0x3780 | — |
| 715 | ioreq | — | 0x2bf0 | 0x37e0 | — |

### C. Sys-only numbers (104; absent from Web and standard libkernel)

| Num | Canonical name | Web stub | libkernel stub | libkernel_sys stub | Exported wrapper name(s) |
|---:|---|---:|---:|---:|---|
| 9 | link | — | — | 0x4e0 | link |
| 13 | fchdir | — | — | 0x540 | fchdir |
| 14 | mknod | — | — | 0x560 | — |
| 16 | chown | — | — | 0x5a0 | chown |
| 21 | mount | — | — | 0x5e0 | mount |
| 22 | unmount | — | — | 0x600 | unmount |
| 26 | ptrace | — | — | 0xfc | ptrace |
| 45 | ktrace | — | — | 0x860 | ktrace |
| 57 | symlink | — | — | 0x920 | symlink |
| 58 | readlink | — | — | 0x940 | readlink |
| 60 | umask | — | — | 0x980 | umask |
| 61 | chroot | — | — | 0x9a0 | chroot |
| 66 | vfork | — | — | 0x1d1 | vfork |
| 82 | setpgid | — | — | 0xaa0 | setpgid |
| 85 | swapon | — | — | 0xae0 | swapon |
| 123 | fchown | — | — | 0xe00 | fchown |
| 132 | mkfifo | — | — | 0xee0 | — |
| 254 | lchown | — | — | 0x13e0 | lchown |
| 255 | aio_read | — | — | 0x1400 | aio_read |
| 256 | aio_write | — | — | 0x1420 | aio_write |
| 274 | lchmod | — | — | 0x1460 | lchmod |
| 276 | lutimes | — | — | 0x1480 | lutimes |
| 304 | kldload | — | — | 0x14e0 | kldload |
| 305 | kldunload | — | — | 0x1500 | kldunload |
| 306 | kldfind | — | — | 0x1520 | kldfind |
| 307 | kldnext | — | — | 0x1540 | kldnext |
| 308 | kldstat | — | — | 0x1560 | kldstat |
| 309 | kldfirstmod | — | — | 0x1580 | kldfirstmod |
| 314 | aio_return | — | — | 0x15c0 | aio_return |
| 316 | aio_cancel | — | — | 0x1600 | aio_cancel |
| 317 | aio_error | — | — | 0x1620 | aio_error |
| 326 | __getcwd | — | — | 0x1680 | __getcwd |
| 335 | utrace | — | — | 0x17a0 | utrace |
| 337 | kldsym | — | — | 0x17c0 | kldsym |
| 359 | aio_waitcomplete | — | — | 0x1880 | aio_waitcomplete |
| 377 | afs3_syscall | — | — | 0x18e0 | — |
| 378 | nmount | — | — | 0x1900 | nmount |
| 384 | __mac_get_proc | — | — | 0x1940 | — |
| 385 | __mac_set_proc | — | — | 0x1960 | — |
| 386 | __mac_get_fd | — | — | 0x1980 | — |
| 387 | __mac_get_file | — | — | 0x19a0 | — |
| 388 | __mac_set_fd | — | — | 0x19c0 | — |
| 389 | __mac_set_file | — | — | 0x19e0 | — |
| 390 | kenv | — | — | 0x1a00 | kenv |
| 391 | lchflags | — | — | 0x1a20 | lchflags |
| 395 | getfsstat | — | — | 0x1a80 | getfsstat |
| 396 | statfs | — | — | 0x1aa0 | statfs |
| 409 | __mac_get_pid | — | — | 0x1c00 | — |
| 410 | __mac_get_link | — | — | 0x1c20 | — |
| 411 | __mac_set_link | — | — | 0x1c40 | — |
| 415 | __mac_execve | — | — | 0x1c60 | — |
| 457 | kmq_open | — | — | 0x1e60 | kmq_open |
| 458 | kmq_setattr | — | — | 0x1e80 | kmq_setattr |
| 459 | kmq_timedreceive | — | — | 0x1ea0 | kmq_timedreceive |
| 460 | kmq_timedsend | — | — | 0x1ec0 | kmq_timedsend |
| 461 | kmq_notify | — | — | 0x1ee0 | kmq_notify |
| 462 | kmq_unlink | — | — | 0x1f00 | kmq_unlink |
| 465 | aio_fsync | — | — | 0x1f40 | aio_fsync |
| 484 | cpuset | — | — | 0x20a0 | cpuset |
| 485 | cpuset_setid | — | — | 0x20c0 | cpuset_setid |
| 490 | fchmodat | — | — | 0x2140 | fchmodat |
| 491 | fchownat | — | — | 0x2160 | fchownat |
| 493 | fstatat | — | — | 0x2180 | fstatat |
| 494 | futimesat | — | — | 0x21a0 | futimesat |
| 495 | linkat | — | — | 0x21c0 | linkat |
| 496 | mkdirat | — | — | 0x21e0 | mkdirat |
| 497 | mkfifoat | — | — | 0x2200 | — |
| 498 | mknodat | — | — | 0x2220 | — |
| 501 | renameat | — | — | 0x2260 | renameat |
| 502 | symlinkat | — | — | 0x2280 | symlinkat |
| 503 | unlinkat | — | — | 0x22a0 | unlinkat |
| 516 | cap_enter | — | — | 0x22e0 | — |
| 517 | cap_getmode | — | — | 0x2300 | — |
| 531 | obs_{ | — | — | 0x2340 | — |
| 561 | suspend_process | — | — | 0x26e0 | __sys_suspend_process |
| 562 | resume_process | — | — | 0x2700 | __sys_resume_process |
| 568 | budget_create | — | — | 0x27c0 | — |
| 569 | budget_delete | — | — | 0x27e0 | — |
| 570 | budget_get | — | — | 0x2800 | — |
| 571 | budget_set | — | — | 0x2820 | — |
| 573 | mdbg_call | — | — | 0x2860 | mdbg_call |
| 589 | dynlib_dlopen | — | — | 0x2900 | — |
| 590 | dynlib_dlclose | — | — | 0x2920 | — |
| 609 | budget_getid | — | — | 0x2b80 | — |
| 614 | prepare_to_suspend_process | — | — | 0x2c20 | — |
| 621 | suspend_system | — | — | 0x2d00 | — |
| 631 | resume_internal_hdd | — | — | 0x2e40 | __sys_resume_internal_hdd |
| 650 | budget_get_ptype_of_budget | — | — | 0x3060 | — |
| 651 | prepare_to_resume_process | — | — | 0x3080 | — |
| 706 | begin_app_mount | — | — | 0x36c0 | — |
| 707 | end_app_mount | — | — | 0x36e0 | — |
| 708 | fsc2h_ctrl | — | — | 0x3700 | — |
| 710 | app_save | — | — | 0x3740 | — |
| 711 | app_restore | — | — | 0x3760 | — |
| 714 | notify_app_event | — | — | 0x37c0 | — |
| 723 | notify_a53_bind_progress | — | — | 0x38e0 | — |
| 724 | dynlib_get_lid_mid_info | — | — | 0x3900 | — |
| 726 | get_aio_debug_submit_info | — | — | 0x3940 | — |
| 727 | get_aio_debug_request_info | — | — | 0x3960 | — |
| 728 | virtual_query_by_pid | — | — | 0x3980 | — |
| 729 | fgcinfo_add | — | — | 0x39a0 | — |
| 730 | fgcinfo_delete | — | — | 0x39c0 | — |
| 731 | fgcinfo_get_all_for_coredump | — | — | 0x39e0 | — |
| 734 | trace_ctrl | — | — | 0x3a40 | — |

### D. Libkernel ioctl requests (169 common constants)

| Request | dir/len/group/num | Web function | Web device-string evidence | libkernel function | libkernel_sys function |
|---:|---|---|---|---|---|
| 0x20007461 | 0/0x2000/0x74/0x61 | 0x3fd20 sub_3fd20 | /dev/console | 0x3fdb0 sub_3fdb0 | 0x40ac0 sub_40ac0 |
| 0x2000747a | 0/0x2000/0x74/0x7a | 0x198c0 tcsendbreak | — | 0x11850 tcsendbreak | 0x12560 tcsendbreak |
| 0x2000747b | 0/0x2000/0x74/0x7b | 0x198c0 tcsendbreak | — | 0x11850 tcsendbreak | 0x12560 tcsendbreak |
| 0x20009219 | 0/0x2000/0x92/0x19 | 0x2fc50 sub_2fc50 | /dev/icc_configuration | 0x26fc0 sub_26fc0 | 0x27cd0 HnWsxkpJya0 |
| 0x20009506 | 0/0x2000/0x95/0x6 | 0x3280 sceKernelIccIndicatorBootDone | /dev/icc_indicator | 0x254c0 sceKernelIccIndicatorBootDone | 0x261d0 sceKernelIccIndicatorBootDone |
| 0x20009507 | 0/0x2000/0x95/0x7 | 0x8280 sceKernelIccIndicatorShutdown | /dev/icc_indicator | 0x25530 sceKernelIccIndicatorShutdown | 0x26240 sceKernelIccIndicatorShutdown |
| 0x20009508 | 0/0x2000/0x95/0x8 | 0xc870 sceKernelIccIndicatorStandby | /dev/icc_indicator | 0x255a0 sceKernelIccIndicatorStandby | 0x262b0 sceKernelIccIndicatorStandby |
| 0x20009509 | 0/0x2000/0x95/0x9 | 0x18c70 sceKernelIccIndicatorStandbyShutdown | /dev/icc_indicator | 0x25610 sceKernelIccIndicatorStandbyShutdown | 0x26320 sceKernelIccIndicatorStandbyShutdown |
| 0x2000950a | 0/0x2000/0x95/0xa | 0x1aed0 sceKernelIccIndicatorStandbyBoot | /dev/icc_indicator | 0x25680 sceKernelIccIndicatorStandbyBoot | 0x26390 sceKernelIccIndicatorStandbyBoot |
| 0x20009701 | 0/0x2000/0x97/0x1 | 0xea70 sceKernelIccNvsFlush | /dev/icc_nvs | 0x25300 sceKernelIccNvsFlush | 0x26010 sceKernelIccNvsFlush |
| 0x20009908 | 0/0x2000/0x99/0x8 | 0xc1a0 2wKjID0iGVM | /dev/icc_power | 0x259c0 2wKjID0iGVM | 0x266d0 2wKjID0iGVM |
| 0x2000990a | 0/0x2000/0x99/0xa | 0x14a90 sceKernelClearBootReqNotifyCount | /dev/icc_power | 0x25ad0 sceKernelClearBootReqNotifyCount | 0x267e0 sceKernelClearBootReqNotifyCount |
| 0x2000ae20 | 0/0x2000/0xae/0x20 | 0xf30 2+KZ4mZKp6E | /dev/mp1 | 0x29390 2+KZ4mZKp6E | 0x2a0a0 2+KZ4mZKp6E |
| 0x2000ae26 | 0/0x2000/0xae/0x26 | 0x2c3a0 sub_2c3a0 | /dev/mp1 | 0x20eb0 sub_20eb0 | 0x21bc0 yWOJkfd-DhA |
| 0x2000ae27 | 0/0x2000/0xae/0x27 | 0x2c410 sub_2c410 | /dev/mp1 | 0x20f20 sub_20f20 | 0x21c30 r6qUkFmQFr0 |
| 0x2000c102 | 0/0x2000/0xc1/0x2 | 0x2f9f0 sub_2f9f0 | /dev/icc_crash_report | 0x26d60 sub_26d60 | 0x27a70 qq-gRlUwTPk |
| 0x2000c403 | 0/0x2000/0xc4/0x3 | 0x2ffb0 sub_2ffb0 | /dev/icc_bddrive | 0x27320 sub_27320 | 0x28030 pv+JNjlZJgI |
| 0x40019003 | 1/0x1/0x90/0x3 | 0x30190 sub_30190 | /dev/icc_thermal | 0x27500 sub_27500 | 0x28210 YP7qj+uSJwo |
| 0x40019209 | 1/0x1/0x92/0x9 | 0xb570 sceKernelIccGetBDDriveChuckingState | /dev/icc_configuration | 0x25f80 sceKernelIccGetBDDriveChuckingState | 0x26c90 sceKernelIccGetBDDriveChuckingState |
| 0x40019213 | 1/0x1/0x92/0x13 | 0x2ee20 sub_2ee20 | /dev/icc_configuration | 0x24b70 sub_24b70 | 0x25880 sceKernelIccGetEmcBtDownload |
| 0x40019217 | 1/0x1/0x92/0x17 | 0x70e0 7Sd1vnnqEqU | /dev/icc_configuration | 0x294c0 7Sd1vnnqEqU | 0x2a1d0 7Sd1vnnqEqU |
| 0x4001950d | 1/0x1/0x95/0xd | 0x18540 8uGeBlkKoDE | /dev/icc_indicator | 0x24ec0 8uGeBlkKoDE | 0x25bd0 8uGeBlkKoDE |
| 0x4001950f | 1/0x1/0x95/0xf | 0xfe00 qbx9P0mc2Bk | /dev/icc_indicator | 0x25020 qbx9P0mc2Bk | 0x25d30 qbx9P0mc2Bk |
| 0x40019512 | 1/0x1/0x95/0x12 | 0x11cb0 LdcAla8x5QI | /dev/icc_indicator | 0x25240 LdcAla8x5QI | 0x25f50 LdcAla8x5QI |
| 0x40019907 | 1/0x1/0x99/0x7 | 0x158c0 sceKernelIccGetPowerUpCause | /dev/icc_power | 0x25370 sceKernelIccGetPowerUpCause | 0x26080 sceKernelIccGetPowerUpCause |
| 0x40019c04 | 1/0x1/0x9c/0x4 | 0x10d00 sceKernelIccGetUSBPowerState | /dev/icc_device_power | 0x25d40 sceKernelIccGetUSBPowerState | 0x26a50 sceKernelIccGetUSBPowerState |
| 0x40019c08 | 1/0x1/0x9c/0x8 | 0x127f0 sceKernelIccGetBDPowerState | /dev/icc_device_power | 0x25ea0 sceKernelIccGetBDPowerState | 0x26bb0 sceKernelIccGetBDPowerState |
| 0x4001c101 | 1/0x1/0xc1/0x1 | 0x2f980 sub_2f980 | /dev/icc_crash_report | 0x26cf0 sub_26cf0 | 0x27a00 G0KaQ+fpNWY |
| 0x4001c201 | 1/0x1/0xc2/0x1 | 0x2f910 sub_2f910 | /dev/icc_cpbox | 0x26c80 sub_26c80 | 0x27990 W1Cg5WPD4IQ |
| 0x4001c301 | 1/0x1/0xc3/0x1 | 0x2f830 sub_2f830 | /dev/icc_hdmi | 0x26ba0 sub_26ba0 | 0x278b0 u9lxqerTKeA |
| 0x4001c404 | 1/0x1/0xc4/0x4 | 0x30020 sub_30020 | /dev/icc_bddrive | 0x27390 sub_27390 | 0x280a0 -sYN8ucoAWw |
| 0x4002c401 | 1/0x2/0xc4/0x1 | 0x2fe30 sub_2fe30 | /dev/icc_bddrive | 0x271a0 sub_271a0 | 0x27eb0 GADbvgNm4tY |
| 0x40047463 | 1/0x4/0x74/0x63 | 0x12020 tcgetsid | — | 0x11700 tcgetsid | 0x12410 tcgetsid |
| 0x40047477 | 1/0x4/0x74/0x77 | 0x1a530 tcgetpgrp | — | 0x116b0 tcgetpgrp | 0x123c0 tcgetpgrp |
| 0x40048023 | 1/0x4/0x80/0x23 | 0x2b9b0 sub_2b9b0 | — | 0x1bbb0 sub_1bbb0 | 0x1c8c0 sub_1c8c0 |
| 0x40048806 | 1/0x4/0x88/0x6 | 0x12e00 sceKernelEnableDmemAliasing<br>0x37650 sub_37650 | %s dipsw ioctl failed ret = %d, errno = %d, %s dipsw open failed ret = %d, errno = %d, /dev/dipsw | 0x1a200 sceKernelEnableDmemAliasing<br>0x366d0 sub_366d0 | 0x1af10 sceKernelEnableDmemAliasing<br>0x373e0 sub_373e0 |
| 0x40049303 | 1/0x4/0x93/0x3 | 0x13d80 jMuNoBRCPUg | — | 0x159c0 jMuNoBRCPUg | 0x166d0 jMuNoBRCPUg |
| 0x4004990b | 1/0x4/0x99/0xb | 0xe010 sceKernelGetBootReqNotifyCount | /dev/icc_power | 0x25b40 sceKernelGetBootReqNotifyCount | 0x26850 sceKernelGetBootReqNotifyCount |
| 0x4004a501 | 1/0x4/0xa5/0x1 | 0x3a70 sceKernelGetCpuTemperature | /dev/sbi | 0x29150 sceKernelGetCpuTemperature | 0x29e60 sceKernelGetCpuTemperature |
| 0x4004ae22 | 1/0x4/0xae/0x22 | 0x2c1d0 sub_2c1d0 | /dev/mp1 | 0x20be0 sub_20be0 | 0x218f0 sceKernelGetMemoryPstate |
| 0x4004ae23 | 1/0x4/0xae/0x23 | 0x2c290 sub_2c290 | /dev/mp1 | 0x20ca0 sub_20ca0 | 0x219b0 NhFlyw-77cY |
| 0x4004ae24 | 1/0x4/0xae/0x24 | 0x3540 IJQeoUQ3pb4 | /dev/mp1 | 0x293f0 IJQeoUQ3pb4 | 0x2a100 IJQeoUQ3pb4 |
| 0x4004ae25 | 1/0x4/0xae/0x25 | 0x2c320 sub_2c320 | /dev/mp1 | 0x20e30 sub_20e30 | 0x21b40 5KHFhRhBR78 |
| 0x4004af01 | 1/0x4/0xaf/0x1 | 0x172d0 sceKernelGetKnobs | /dev/cpuknob | 0x21040 sceKernelGetKnobs | 0x21d50 sceKernelGetKnobs |
| 0x4004c402 | 1/0x4/0xc4/0x2 | 0x2fef0 sub_2fef0 | /dev/icc_bddrive | 0x27260 sub_27260 | 0x27f70 1ns3nDImmno |
| 0x4008800a | 1/0x8/0x80/0xa | 0xbde0 sceKernelReserveSystemDirectMemory<br>0x10570 sceKernelGetDirectMemorySize<br>0x2aef0 sub_2aef0 | /dev/dmem%d | 0x17810 sceKernelGetDirectMemorySize<br>0x17890 sub_17890<br>0x1ac60 sceKernelReserveSystemDirectMemory | 0x18520 sceKernelGetDirectMemorySize<br>0x185a0 sub_185a0<br>0x1b970 sceKernelReserveSystemDirectMemory |
| 0x40088809 | 1/0x8/0x88/0x9 | 0x37870 sub_37870 | /dev/dipsw, dipsw ioctl failed ret = %d, errno = %d, dipsw open failed ret = %d, errno = %d | 0x36c90 sub_36c90 | 0x379a0 sub_379a0 |
| 0x400eb701 | 1/0xe/0xb7/0x1 | 0x2fad0 sub_2fad0 | /dev/icc_floyd | 0x26e40 sub_26e40 | 0x27b50 sceKernelIccGetFloydVersion |
| 0x40105303 | 1/0x10/0x53/0x3 | 0x30710 sub_30710 | /dev/srtc | 0x28770 sub_28770 | 0x29480 sub_29480 |
| 0x40105305 | 1/0x10/0x53/0x5 | 0x30650 sub_30650<br>0x309b0 sub_309b0<br>0x30a70 sub_30a70<br>0x30b30 sub_30b30<br>0x30bf0 sub_30bf0 | /dev/srtc | 0x286b0 sub_286b0<br>0x28a10 sub_28a10<br>0x28ad0 sub_28ad0<br>0x28b90 sub_28b90<br>0x28c50 sub_28c50 | 0x293c0 sub_293c0<br>0x29720 sub_29720<br>0x297e0 sub_297e0<br>0x298a0 sub_298a0<br>0x29960 sub_29960 |
| 0x4010a802 | 1/0x10/0xa8/0x2 | 0x5b70 sceKernelMemoryPoolGetBlockStats | — | 0x1a840 sceKernelMemoryPoolGetBlockStats | 0x1b550 sceKernelMemoryPoolGetBlockStats |
| 0x40188009 | 1/0x18/0x80/0x9 | 0x5780 sceKernelJitGetSharedMemoryInfo<br>0xb820 sceKernelJitMapSharedMemory | — | 0x18900 sceKernelJitMapSharedMemory<br>0x189a0 sceKernelJitGetSharedMemoryInfo | 0x19610 sceKernelJitMapSharedMemory<br>0x196b0 sceKernelJitGetSharedMemoryInfo |
| 0x402c7413 | 1/0x2c/0x74/0x13 | 0xe300 tcflow | — | 0x11950 tcflow | 0x12660 tcflow |
| 0x406cae01 | 1/0x6c/0xae/0x1 | 0x186b0 sceKernelGetSocClock | /dev/mp1 | 0x20d30 sceKernelGetSocClock | 0x21a40 sceKernelGetSocClock |
| 0x4180920e | 1/0x180/0x92/0xe | 0x2f1f0 sub_2f1f0 | /dev/icc_configuration | 0x26180 sub_26180 | 0x26e90 sceKernelIccGetBootTimestamp |
| 0x47e09215 | 1/0x7e0/0x92/0x15 | 0x2ed40 sub_2ed40 | /dev/icc_configuration | 0x24a90 sub_24a90 | 0x257a0 LPXIR37gw3c |
| 0x80018f0a | 2/0x1/0x8f/0xa | 0x2f6b0 sub_2f6b0 | /dev/icc_fan | 0x26a20 sub_26a20 | 0x27730 2YWCKF9-3gM |
| 0x80019206 | 2/0x1/0x92/0x6 | 0x173e0 sceKernelIccSetDownloadMode | /dev/icc_configuration | 0x249f0 sceKernelIccSetDownloadMode | 0x25700 sceKernelIccSetDownloadMode |
| 0x8001920a | 2/0x1/0x92/0xa | 0x1690 v+qTlNjF6kE | /dev/icc_configuration | 0x26040 v+qTlNjF6kE | 0x26d50 v+qTlNjF6kE |
| 0x8001920d | 2/0x1/0x92/0xd | 0x2f150 sub_2f150 | /dev/icc_configuration | 0x260e0 sub_260e0 | 0x26df0 sceKernelIccSetBootTimestamp |
| 0x8001920f | 2/0x1/0x92/0xf | 0x2f260 sub_2f260<br>0x2f260 sub_2f260<br>0x2f260 sub_2f260 | /dev/icc_configuration | 0x261f0 sub_261f0<br>0x261f0 sub_261f0<br>0x261f0 sub_261f0 | 0x26f00 c1xs7KJ+uf0<br>0x26f00 c1xs7KJ+uf0<br>0x26f00 c1xs7KJ+uf0 |
| 0x80019212 | 2/0x1/0x92/0x12 | 0x2f490 sub_2f490 | /dev/icc_configuration | 0x26420 sub_26420 | 0x27130 sceKernelIccSetWlanBtManuTestMode |
| 0x80019214 | 2/0x1/0x92/0x14 | 0x2eee0 sub_2eee0 | /dev/icc_configuration | 0x24c30 sub_24c30 | 0x25940 sceKernelIccSetEmcBtDownload |
| 0x80019501 | 2/0x1/0x95/0x1 | 0x19370 sceKernelIccSetBuzzer | /dev/icc_indicator | 0x24cd0 sceKernelIccSetBuzzer | 0x259e0 sceKernelIccSetBuzzer |
| 0x8001950c | 2/0x1/0x95/0xc | 0x126a0 UhDIvuRtbHc | /dev/icc_indicator | 0x24e20 UhDIvuRtbHc | 0x25b30 UhDIvuRtbHc |
| 0x8001950e | 2/0x1/0x95/0xe | 0x148b0 3Fj1v0puUz4 | /dev/icc_indicator | 0x24f80 3Fj1v0puUz4 | 0x25c90 3Fj1v0puUz4 |
| 0x80019511 | 2/0x1/0x95/0x11 | 0x14b20 SOWF3EWyJlo | /dev/icc_indicator | 0x251a0 SOWF3EWyJlo | 0x25eb0 SOWF3EWyJlo |
| 0x80019909 | 2/0x1/0x99/0x9 | 0x190e0 sceKernelSetBootReqNotify | /dev/icc_power | 0x25a30 sceKernelSetBootReqNotify | 0x26740 sceKernelSetBootReqNotify |
| 0x8001990d | 2/0x1/0x99/0xd | 0x2f0b0 sub_2f0b0 | /dev/icc_power | 0x25c00 sub_25c00 | 0x26910 JcG0kUg4TrE |
| 0x80019c03 | 2/0x1/0x9c/0x3 | 0x4470 sceKernelIccControlUSBPowerState | /dev/icc_device_power | 0x25ca0 sceKernelIccControlUSBPowerState | 0x269b0 sceKernelIccControlUSBPowerState |
| 0x80019c07 | 2/0x1/0x9c/0x7 | 0x1a0a0 sceKernelIccControlBDPowerState | /dev/icc_device_power | 0x25e00 sceKernelIccControlBDPowerState | 0x26b10 sceKernelIccControlBDPowerState |
| 0x8001c801 | 2/0x1/0xc8/0x1 | 0x30250 sub_30250 | /dev/icc_button | 0x275c0 sub_275c0 | 0x282d0 rqiBT75A1po |
| 0x80029204 | 2/0x2/0x92/0x4 | 0x16300 sceKernelIccSetCpuInfoBit | /dev/icc_configuration | 0x24890 sceKernelIccSetCpuInfoBit | 0x255a0 sceKernelIccSetCpuInfoBit |
| 0x80029211 | 2/0x2/0x92/0x11 | 0x2f3f0 sub_2f3f0 | /dev/icc_configuration | 0x26380 sub_26380 | 0x27090 sceKernelIccSetWlanBtGpio |
| 0x8002950b | 2/0x2/0x95/0xb | 0x6f90 sceKernelIccSetPriorityBuzzer | /dev/icc_indicator | 0x24d70 sceKernelIccSetPriorityBuzzer | 0x25a80 sceKernelIccSetPriorityBuzzer |
| 0x8002c405 | 2/0x2/0xc4/0x5 | 0x300e0 sub_300e0 | /dev/icc_bddrive | 0x27450 sub_27450 | 0x28160 jkLbtOA587w |
| 0x800466b6 | 2/0x4/0x66/0xb6 | 0x15560 sceKernelSetCompressionAttribute | — | 0x17100 sceKernelSetCompressionAttribute | 0x17e10 sceKernelSetCompressionAttribute |
| 0x80047410 | 2/0x4/0x74/0x10 | 0x2d80 tcflush | — | 0x118f0 tcflush | 0x12600 tcflush |
| 0x80047476 | 2/0x4/0x74/0x76 | 0x1d30 tcsetpgrp | — | 0x11660 tcsetpgrp | 0x12370 tcsetpgrp |
| 0x80048022 | 2/0x4/0x80/0x22 | 0x12560 rC7zr-oAHCo | — | 0x1bb30 rC7zr-oAHCo | 0x1c840 rC7zr-oAHCo |
| 0x80049510 | 2/0x4/0x95/0x10 | 0xd210 PGdGn+-opZg | /dev/icc_indicator | 0x250e0 PGdGn+-opZg | 0x25df0 PGdGn+-opZg |
| 0x8004ae21 | 2/0x4/0xae/0x21 | 0x5310 sceKernelSetMemoryPstate | /dev/mp1 | 0x20b30 sceKernelSetMemoryPstate | 0x21840 sceKernelSetMemoryPstate |
| 0x8004af02 | 2/0x4/0xaf/0x2 | 0x13230 sceKernelSetKnobs | /dev/cpuknob | 0x20f90 sceKernelSetKnobs | 0x21ca0 sceKernelSetKnobs |
| 0x800866b7 | 2/0x8/0x66/0xb7 | 0xf6e0 sceKernelLwfsSetAttribute | — | 0x17170 sceKernelLwfsSetAttribute | 0x17e80 sceKernelLwfsSetAttribute |
| 0x801066b8 | 2/0x10/0x66/0xb8 | 0x14bc0 sceKernelLwfsAllocateBlock | — | 0x171e0 sceKernelLwfsAllocateBlock | 0x17ef0 sceKernelLwfsAllocateBlock |
| 0x801066bc | 2/0x10/0x66/0xbc | 0x146d0 sceKernelLwfsTrimBlock | — | 0x17250 sceKernelLwfsTrimBlock | 0x17f60 sceKernelLwfsTrimBlock |
| 0x80108002 | 2/0x10/0x80/0x2 | 0x2ed0 sceKernelReleaseToolMemory<br>0x104d0 sceKernelReleaseDirectMemory<br>0x2b2f0 sub_2b2f0 | — | 0x182d0 sub_182d0<br>0x18360 sceKernelReleaseDirectMemory<br>0x1b360 sceKernelReleaseToolMemory | 0x18fe0 sub_18fe0<br>0x19070 sceKernelReleaseDirectMemory<br>0x1c070 sceKernelReleaseToolMemory |
| 0x80108015 | 2/0x10/0x80/0x15 | 0x480 sceKernelCheckedReleaseDirectMemory | — | 0x18400 sceKernelCheckedReleaseDirectMemory | 0x19110 sceKernelCheckedReleaseDirectMemory |
| 0x80188008 | 2/0x18/0x80/0x8 | 0x110f0 sceKernelSetPrtAperture | — | 0x17d10 sceKernelSetPrtAperture | 0x18a20 sceKernelSetPrtAperture |
| 0x8018801f | 2/0x18/0x80/0x1f | 0x1a3f0 B70jHzr4Jj4 | — | 0x1b670 B70jHzr4Jj4 | 0x1c380 B70jHzr4Jj4 |
| 0x80188025 | 2/0x18/0x80/0x25 | 0x230 4AMTAyz32fk | — | 0x1bd20 4AMTAyz32fk | 0x1ca30 4AMTAyz32fk |
| 0x80288012 | 2/0x28/0x80/0x12 | 0x2a90 sceKernelQueryToolMemory<br>0x151f0 sceKernelDirectMemoryQueryForId<br>0x17110 sceKernelDirectMemoryQuery | — | 0x197b0 sceKernelDirectMemoryQueryForId<br>0x19870 sceKernelDirectMemoryQuery<br>0x1b710 sceKernelQueryToolMemory | 0x1a4c0 sceKernelDirectMemoryQueryForId<br>0x1a580 sceKernelDirectMemoryQuery<br>0x1c420 sceKernelQueryToolMemory |
| 0x8404921a | 2/0x404/0x92/0x1a | 0x2fcc0 sub_2fcc0 | /dev/icc_configuration | 0x27030 sub_27030 | 0x27d40 cp8qj9i8zMM |
| 0xc0019901 | 3/0x1/0x99/0x1 | 0x1a7d0 sceKernelIccNotifyBootStatus | /dev/icc_power | 0x25920 sceKernelIccNotifyBootStatus | 0x26630 sceKernelIccNotifyBootStatus |
| 0xc0029203 | 3/0x2/0x92/0x3 | 0x4d10 sceKernelIccGetCpuInfoBit | /dev/icc_configuration | 0x24930 sceKernelIccGetCpuInfoBit | 0x25640 sceKernelIccGetCpuInfoBit |
| 0xc0029210 | 3/0x2/0x92/0x10 | 0x2f330 sub_2f330 | /dev/icc_configuration | 0x262c0 sub_262c0 | 0x26fd0 sceKernelIccGetWlanBtGpio |
| 0xc0044508 | 3/0x4/0x45/0x8 | 0x195c0 sceKernelSetGpuCu | /dev/gbase | 0x20a80 sceKernelSetGpuCu | 0x21790 sceKernelSetGpuCu |
| 0xc0044512 | 3/0x4/0x45/0x12 | 0x2c810 sub_2c810 | /dev/gbase | 0x21700 sub_21700 | 0x22410 sub_22410 |
| 0xc004ac01 | 3/0x4/0xac/0x1 | 0x35090 sub_35090 | — | 0x2ff30 sub_2ff30 | 0x30c40 sub_30c40 |
| 0xc004ac08 | 3/0x4/0xac/0x8 | 0xb170 A+S5E4RCh7Y | — | 0x31350 A+S5E4RCh7Y | 0x32060 A+S5E4RCh7Y |
| 0xc004ac0c | 3/0x4/0xac/0xc | 0x17230 X4R-jzzFYac<br>0x17500 V4f3CEBQyuM | — | 0x316f0 V4f3CEBQyuM<br>0x31790 X4R-jzzFYac | 0x32400 V4f3CEBQyuM<br>0x324a0 X4R-jzzFYac |
| 0xc004ac0d | 3/0x4/0xac/0xd | 0xb10 sceKernelWaitCommandBufferCompletion | — | 0x303d0 sceKernelWaitCommandBufferCompletion | 0x310e0 sceKernelWaitCommandBufferCompletion |
| 0xc004ac11 | 3/0x4/0xac/0x11 | 0x7910 sceKernelMapperSetPageTablePoolOccupancyNotificationThreshold | — | 0x32860 sceKernelMapperSetPageTablePoolOccupancyNotificationThreshold | 0x33570 sceKernelMapperSetPageTablePoolOccupancyNotificationThreshold |
| 0xc004ac13 | 3/0x4/0xac/0x13 | 0x124a0 C3ToW2CA+hM | — | 0x313e0 C3ToW2CA+hM | 0x320f0 C3ToW2CA+hM |
| 0xc004ae18 | 3/0x4/0xae/0x18 | 0x7e70 sceKernelSetBaseModeClock<br>0x7f30 sceKernelSetNeoModeClock<br>0x13180 cH6vM6sF5YA | /dev/mp1 | 0x20850 sceKernelSetBaseModeClock<br>0x20910 sceKernelSetNeoModeClock<br>0x209d0 cH6vM6sF5YA | 0x21560 sceKernelSetBaseModeClock<br>0x21620 sceKernelSetNeoModeClock<br>0x216e0 cH6vM6sF5YA |
| 0xc004b50c | 3/0x4/0xb5/0xc | 0x161b0 +ooJjRJ+xR4 | — | 0x320b0 +ooJjRJ+xR4 | 0x32dc0 +ooJjRJ+xR4 |
| 0xc004c802 | 3/0x4/0xc8/0x2 | 0x302f0 sub_302f0 | /dev/icc_button | 0x27660 sub_27660 | 0x28370 5uP89EdDbB0 |
| 0xc0085306 | 3/0x8/0x53/0x6 | 0x30840 sub_30840 | /dev/srtc | 0x288a0 sub_288a0 | 0x295b0 sub_295b0 |
| 0xc008530d | 3/0x8/0x53/0xd | 0x30900 sub_30900 | /dev/srtc | 0x28960 sub_28960 | 0x29670 sub_29670 |
| 0xc0088803 | 3/0x8/0x88/0x3 | 0x2bd70 sub_2bd70 | /dev/dipsw | 0x1e470 sub_1e470 | 0x1f180 sub_1f180 |
| 0xc008a502 | 3/0x8/0xa5/0x2 | 0x8050 sceKernelGetSocSensorTemperature | /dev/sbi | 0x291b0 sceKernelGetSocSensorTemperature | 0x29ec0 sceKernelGetSocSensorTemperature |
| 0xc008b509 | 3/0x8/0xb5/0x9 | 0x4530 Ishr1Sdu024<br>0x1aa50 jESbu+uFJYU | — | 0x326a0 Ishr1Sdu024<br>0x32740 jESbu+uFJYU | 0x333b0 Ishr1Sdu024<br>0x33450 jESbu+uFJYU |
| 0xc0099902 | 3/0x9/0x99/0x2 | 0x158c0 sceKernelIccGetPowerUpCause | /dev/icc_power | 0x25370 sceKernelIccGetPowerUpCause | 0x26080 sceKernelIccGetPowerUpCause |
| 0xc00c9904 | 3/0xc/0x99/0x4 | 0x6e10 sceKernelIccGetPowerNumberOfBootShutdown | /dev/icc_power | 0x25820 sceKernelIccGetPowerNumberOfBootShutdown | 0x26530 sceKernelIccGetPowerNumberOfBootShutdown |
| 0xc00cae1e | 3/0xc/0xae/0x1e | 0xed10 sceKernelGetCpuFrequency<br>0x17bb0 sceKernelGetCpuCoreClock<br>0x17bb0 sceKernelGetCpuCoreClock<br>0x17bb0 sceKernelGetCpuCoreClock<br>0x17bb0 sceKernelGetCpuCoreClock<br>0x17bb0 sceKernelGetCpuCoreClock<br>0x17bb0 sceKernelGetCpuCoreClock<br>0x17bb0 sceKernelGetCpuCoreClock<br>0x17bb0 sceKernelGetCpuCoreClock | /dev/mp1 | 0x205a0 sceKernelGetCpuFrequency<br>0x20640 sceKernelGetCpuCoreClock<br>0x20640 sceKernelGetCpuCoreClock<br>0x20640 sceKernelGetCpuCoreClock<br>0x20640 sceKernelGetCpuCoreClock<br>0x20640 sceKernelGetCpuCoreClock<br>0x20640 sceKernelGetCpuCoreClock<br>0x20640 sceKernelGetCpuCoreClock<br>0x20640 sceKernelGetCpuCoreClock | 0x212b0 sceKernelGetCpuFrequency<br>0x21350 sceKernelGetCpuCoreClock<br>0x21350 sceKernelGetCpuCoreClock<br>0x21350 sceKernelGetCpuCoreClock<br>0x21350 sceKernelGetCpuCoreClock<br>0x21350 sceKernelGetCpuCoreClock<br>0x21350 sceKernelGetCpuCoreClock<br>0x21350 sceKernelGetCpuCoreClock<br>0x21350 sceKernelGetCpuCoreClock |
| 0xc0105301 | 3/0x10/0x53/0x1 | 0x307b0 sub_307b0 | /dev/srtc | 0x28810 sub_28810 | 0x29520 sub_29520 |
| 0xc010801a | 3/0x10/0x80/0x1a | 0xbde0 sceKernelReserveSystemDirectMemory | — | 0x1ac60 sceKernelReserveSystemDirectMemory | 0x1b970 sceKernelReserveSystemDirectMemory |
| 0xc0108026 | 3/0x10/0x80/0x26 | 0x53c0 ApbTseKUKCI | — | 0x1bdb0 ApbTseKUKCI | 0x1cac0 ApbTseKUKCI |
| 0xc0109905 | 3/0x10/0x99/0x5 | 0x19540 sceKernelIccGetPowerOperatingTime | /dev/icc_power | 0x258a0 sceKernelIccGetPowerOperatingTime | 0x265b0 sceKernelIccGetPowerOperatingTime |
| 0xc010ac0a | 3/0x10/0xac/0xa | 0x18600 qHVs+dxCumg | — | 0x31520 qHVs+dxCumg | 0x32230 qHVs+dxCumg |
| 0xc010b504 | 3/0x10/0xb5/0x4 | 0x7c40 bQ+8uJVyxII<br>0xd600 pAI+17im1o0 | — | 0x31d80 pAI+17im1o0<br>0x31e20 bQ+8uJVyxII | 0x32a90 pAI+17im1o0<br>0x32b30 bQ+8uJVyxII |
| 0xc010b50b | 3/0x10/0xb5/0xb | 0x130 6bX1434czj4 | — | 0x32170 6bX1434czj4 | 0x32e80 6bX1434czj4 |
| 0xc0148f02 | 3/0x14/0x8f/0x2 | 0x2f750 sub_2f750 | /dev/icc_fan | 0x26ac0 sub_26ac0 | 0x277d0 sceKernelGetCurrentFanDuty |
| 0xc01866ba | 3/0x18/0x66/0xba | 0xb2e0 sceKernelLwfsLseek | — | 0x172c0 sceKernelLwfsLseek | 0x17fd0 sceKernelLwfsLseek |
| 0xc018800c | 3/0x18/0x80/0xc | 0x2900 sceKernelGetPrtAperture | — | 0x17db0 sceKernelGetPrtAperture | 0x18ac0 sceKernelGetPrtAperture |
| 0xc018800d | 3/0x18/0x80/0xd | 0xe3f0 1v23w7Rnkic | — | 0x193b0 1v23w7Rnkic | 0x1a0c0 1v23w7Rnkic |
| 0xc018800e | 3/0x18/0x80/0xe | 0x6ee0 sceKernelInternalResumeDirectMemoryRelease<br>0xc580 sceKernelResumeDirectMemoryRelease<br>0xee60 sceKernelSuspendDirectMemoryRelease<br>0x102d0 sceKernelInternalSuspendDirectMemoryRelease | — | 0x19450 sceKernelSuspendDirectMemoryRelease<br>0x194e0 sceKernelResumeDirectMemoryRelease<br>0x19e30 sceKernelInternalSuspendDirectMemoryRelease<br>0x19ee0 sceKernelInternalResumeDirectMemoryRelease | 0x1a160 sceKernelSuspendDirectMemoryRelease<br>0x1a1f0 sceKernelResumeDirectMemoryRelease<br>0x1ab40 sceKernelInternalSuspendDirectMemoryRelease<br>0x1abf0 sceKernelInternalResumeDirectMemoryRelease |
| 0xc018800f | 3/0x18/0x80/0xf | 0xbee0 Z+8fq02NpM0<br>0xedb0 sceKernelProtectDirectMemoryForPID<br>0x18e70 sceKernelProtectDirectMemory | — | 0x19570 sceKernelProtectDirectMemory<br>0x19610 sceKernelProtectDirectMemoryForPID<br>0x196c0 Z+8fq02NpM0 | 0x1a280 sceKernelProtectDirectMemory<br>0x1a320 sceKernelProtectDirectMemoryForPID<br>0x1a3d0 Z+8fq02NpM0 |
| 0xc018801d | 3/0x18/0x80/0x1d | 0x1ad20 sceKernelGetToolMemoryRange | — | 0x1af40 sceKernelGetToolMemoryRange | 0x1bc50 sceKernelGetToolMemoryRange |
| 0xc018ac09 | 3/0x18/0xac/0x9 | 0x10220 KoDy4Jazz40 | — | 0x31470 KoDy4Jazz40 | 0x32180 KoDy4Jazz40 |
| 0xc018ac0b | 3/0x18/0xac/0xb | 0xb6f0 ncrollDo5u4<br>0x11810 km8Fr2Jn4Gg | — | 0x315d0 ncrollDo5u4<br>0x31660 km8Fr2Jn4Gg | 0x322e0 ncrollDo5u4<br>0x32370 km8Fr2Jn4Gg |
| 0xc018ac0f | 3/0x18/0xac/0xf | 0x41e0 +MZfwzH65JQ<br>0xd170 RfzgytiWey0 | — | 0x31830 +MZfwzH65JQ<br>0x318c0 RfzgytiWey0 | 0x32540 +MZfwzH65JQ<br>0x325d0 RfzgytiWey0 |
| 0xc018ac10 | 3/0x18/0xac/0x10 | 0x40d0 sceKernelMapperGetUsageStatsData | — | 0x327e0 sceKernelMapperGetUsageStatsData | 0x334f0 sceKernelMapperGetUsageStatsData |
| 0xc018ac12 | 3/0x18/0xac/0x12 | 0x2bd0 MKlp-bW1bz8<br>0x2bd0 MKlp-bW1bz8 | — | 0x328f0 MKlp-bW1bz8<br>0x328f0 MKlp-bW1bz8 | 0x33600 MKlp-bW1bz8<br>0x33600 MKlp-bW1bz8 |
| 0xc018ac15 | 3/0x18/0xac/0x15 | 0x2100 PBq-OUg5A5s<br>0x13ba0 qSleeVC6lwI | — | 0x32ae0 qSleeVC6lwI<br>0x32b90 PBq-OUg5A5s | 0x337f0 qSleeVC6lwI<br>0x338a0 PBq-OUg5A5s |
| 0xc018b506 | 3/0x18/0xb5/0x6 | 0x16f80 gvq6XRoDogE | — | 0x323a0 gvq6XRoDogE | 0x330b0 gvq6XRoDogE |
| 0xc018b507 | 3/0x18/0xb5/0x7 | 0x6700 RA5mXLPd5V4<br>0x9670 RDjusrvQ-44 | — | 0x32470 RA5mXLPd5V4<br>0x32510 RDjusrvQ-44 | 0x33180 RA5mXLPd5V4<br>0x33220 RDjusrvQ-44 |
| 0xc018b508 | 3/0x18/0xb5/0x8 | 0x18310 xpB6yv8NhhE | — | 0x325c0 xpB6yv8NhhE | 0x332d0 xpB6yv8NhhE |
| 0xc01c8f07 | 3/0x1c/0x8f/0x7 | 0x109e0 gpgi-GwE2Is | /dev/icc_fan | 0x269a0 gpgi-GwE2Is | 0x276b0 gpgi-GwE2Is |
| 0xc01c8f08 | 3/0x1c/0x8f/0x8 | 0xfd70 uV+YilcHqAs | /dev/icc_fan | 0x26920 uV+YilcHqAs | 0x27630 uV+YilcHqAs |
| 0xc02066b9 | 3/0x20/0x66/0xb9 | 0x9a50 sceKernelLwfsWrite | — | 0x17340 sceKernelLwfsWrite | 0x18050 sceKernelLwfsWrite |
| 0xc0208004 | 3/0x20/0x80/0x4 | 0x3790 sceKernelGetDirectMemoryType | — | 0x187b0 sceKernelGetDirectMemoryType | 0x194c0 sceKernelGetDirectMemoryType |
| 0xc0208016 | 3/0x20/0x80/0x16 | 0xf90 sceKernelAvailableDirectMemorySize<br>0x75a0 BJvWKKfmj4w<br>0xc080 sceKernelAvailableToolMemorySize<br>0x2b5d0 sub_2b5d0 | — | 0x199d0 sub_199d0<br>0x19aa0 sceKernelAvailableDirectMemorySize<br>0x1b0b0 BJvWKKfmj4w<br>0x1b270 sceKernelAvailableToolMemorySize | 0x1a6e0 sub_1a6e0<br>0x1a7b0 sceKernelAvailableDirectMemorySize<br>0x1bdc0 BJvWKKfmj4w<br>0x1bf80 sceKernelAvailableToolMemorySize |
| 0xc0208021 | 3/0x20/0x80/0x21 | 0xdea0 L4GARHYRW0U | — | 0x1ba90 L4GARHYRW0U | 0x1c7a0 L4GARHYRW0U |
| 0xc0208024 | 3/0x20/0x80/0x24 | 0x9890 2XwZJG3Dkss | — | 0x1bc40 2XwZJG3Dkss | 0x1c950 2XwZJG3Dkss |
| 0xc020a801 | 3/0x20/0xa8/0x1 | 0xd960 sceKernelMemoryPoolExpand | — | 0x1a750 sceKernelMemoryPoolExpand | 0x1b460 sceKernelMemoryPoolExpand |
| 0xc020b506 | 3/0x20/0xb5/0x6 | 0x18d0 rLBfsmdAuvo<br>0x18db0 WyZULCQhjdY | — | 0x32220 WyZULCQhjdY<br>0x322e0 rLBfsmdAuvo | 0x32f30 WyZULCQhjdY<br>0x32ff0 rLBfsmdAuvo |
| 0xc020b50a | 3/0x20/0xb5/0xa | 0xb360 3jw-vq4gYLs | — | 0x32a00 3jw-vq4gYLs | 0x33710 3jw-vq4gYLs |
| 0xc0288001 | 3/0x28/0x80/0x1 | 0xc4c0 sceKernelAllocateToolMemory<br>0x11e30 sceKernelAllocateDirectMemory<br>0x2b270 sub_2b270 | — | 0x17e70 sub_17e70<br>0x17ef0 sceKernelAllocateDirectMemory<br>0x1aff0 sceKernelAllocateToolMemory | 0x18b80 sub_18b80<br>0x18c00 sceKernelAllocateDirectMemory<br>0x1bd00 sceKernelAllocateToolMemory |
| 0xc0288010 | 3/0x28/0x80/0x10 | 0x6540 sceKernelAllocateDirectMemoryForMiniApp<br>0x132e0 sceKernelAllocateDirectMemoryForApp | — | 0x18130 sceKernelAllocateDirectMemoryForApp<br>0x18200 sceKernelAllocateDirectMemoryForMiniApp | 0x18e40 sceKernelAllocateDirectMemoryForApp<br>0x18f10 sceKernelAllocateDirectMemoryForMiniApp |
| 0xc0288011 | 3/0x28/0x80/0x11 | 0x13a50 sceKernelAllocateMainDirectMemory | — | 0x18070 sceKernelAllocateMainDirectMemory | 0x18d80 sceKernelAllocateMainDirectMemory |
| 0xc028801b | 3/0x28/0x80/0x1b | 0x2b7e0 sub_2b7e0 | — | 0x1ae80 sub_1ae80 | 0x1bb90 HruYl9uBnNo |
| 0xc028801c | 3/0x28/0x80/0x1c | 0x2b720 sub_2b720 | — | 0x1adc0 sub_1adc0 | 0x1bad0 TVB77yVa+RU |
| 0xc028b502 | 3/0x28/0xb5/0x2 | 0x6820 Ipau2b5eaHM<br>0x14e00 2ICp74QsULo | — | 0x31be0 2ICp74QsULo<br>0x31cb0 Ipau2b5eaHM | 0x328f0 2ICp74QsULo<br>0x329c0 Ipau2b5eaHM |
| 0xc028b505 | 3/0x28/0xb5/0x5 | 0x13c90 kz6S+-e2e74 | — | 0x31fc0 kz6S+-e2e74 | 0x32cd0 kz6S+-e2e74 |
| 0xc030801e | 3/0x30/0x80/0x1e | 0xefd0 BjmZn9pYSuk | — | 0x1b540 BjmZn9pYSuk | 0x1c250 BjmZn9pYSuk |
| 0xc0308020 | 3/0x30/0x80/0x20 | 0x510 sceKernelAllocateDirectMemory2 | — | 0x17fc0 sceKernelAllocateDirectMemory2 | 0x18cd0 sceKernelAllocateDirectMemory2 |
| 0xc030ac02 | 3/0x30/0xac/0x2 | 0x8900 sceKernelGiveDirectMemoryToMapper | — | 0x30060 sceKernelGiveDirectMemoryToMapper | 0x30d70 sceKernelGiveDirectMemoryToMapper |
| 0xc030ac03 | 3/0x30/0xac/0x3 | 0x12c0 sceKernelCallIndirectBuffer3<br>0x56a0 sceKernelCallIndirectBuffer2<br>0xb0b0 sceKernelCallIndirectBuffer | — | 0x30160 sceKernelCallIndirectBuffer<br>0x30220 sceKernelCallIndirectBuffer2<br>0x30300 sceKernelCallIndirectBuffer3 | 0x30e70 sceKernelCallIndirectBuffer<br>0x30f30 sceKernelCallIndirectBuffer2<br>0x31010 sceKernelCallIndirectBuffer3 |
| 0xc038ac06 | 3/0x38/0xac/0x6 | 0x35120 sub_35120 | /dev/a53mm, A53MM: failed to open a53mm : %d, errno=%d | 0x2ffc0 sub_2ffc0 | 0x30cd0 sub_30cd0 |
| 0xc038ac14 | 3/0x38/0xac/0x14 | 0x4f50 EaepepH-LmI<br>0x8320 Sesgl6Zl8YI | — | 0x32c40 EaepepH-LmI<br>0x32d30 Sesgl6Zl8YI | 0x33950 EaepepH-LmI<br>0x33a40 Sesgl6Zl8YI |
| 0xc070ac05 | 3/0x70/0xac/0x5 | 0x18800 tkZiGUoRJok | — | 0x310d0 tkZiGUoRJok | 0x31de0 tkZiGUoRJok |
| 0xc070ae1f | 3/0x70/0xae/0x1f | 0x14980 sceKernelGetSocPowerConsumption | /dev/mp1 | 0x29280 sceKernelGetSocPowerConsumption | 0x29f90 sceKernelGetSocPowerConsumption |
| 0xc070b503 | 3/0x70/0xb5/0x3 | 0x16b40 k+J3KBjfkNk | — | 0x31ec0 k+J3KBjfkNk | 0x32bd0 k+J3KBjfkNk |
| 0xc1009903 | 3/0x100/0x99/0x3 | 0x6d10 sceKernelIccReadPowerBootMessage | /dev/icc_power | 0x25440 sceKernelIccReadPowerBootMessage | 0x26150 sceKernelIccReadPowerBootMessage |
| 0xc401c103 | 3/0x401/0xc1/0x3 | 0x2fa60 sub_2fa60 | /dev/icc_crash_report | 0x26dd0 sub_26dd0 | 0x27ae0 4NEVlgkAjNk |
| 0xc401c302 | 3/0x401/0xc3/0x2 | 0x2f8a0 sub_2f8a0 | /dev/icc_hdmi | 0x26c10 sub_26c10 | 0x27920 j6bGtwZkxOQ |
| 0xc404921b | 3/0x404/0x92/0x1b | 0x2fd40 sub_2fd40 | /dev/icc_configuration | 0x270b0 sub_270b0 | 0x27dc0 8B-r5ubQLZs |
| 0xc7e69218 | 3/0x7e6/0x92/0x18 | 0x2fb50 sub_2fb50 | /dev/icc_configuration | 0x26ec0 sub_26ec0 | 0x27bd0 Dv8In6FvzuM |

### E. Sys-only ioctl requests and dynamic-request call sites

#### E.1 Eight constants present only in `libkernel_sys.sprx`

| Request | dir/len/group/num | libkernel_sys function | Device-string evidence |
|---:|---|---|---|
| 0x2000ca02 | 0/0x2000/0xca/0x2 | 0x46000 SoN+jQ6T788 | /dev/autocap |
| 0x2000ca03 | 0/0x2000/0xca/0x3 | 0x45df0 4uDeONzVc04<br>0x460f0 TqLPe9eIbng | /dev/autocap |
| 0x2000ca04 | 0/0x2000/0xca/0x4 | 0x45df0 4uDeONzVc04 | /dev/autocap |
| 0x2000ca06 | 0/0x2000/0xca/0x6 | 0x46160 0t79VtA5FwY | /dev/autocap |
| 0x2000ca07 | 0/0x2000/0xca/0x7 | 0x46160 0t79VtA5FwY<br>0x46160 0t79VtA5FwY<br>0x46160 0t79VtA5FwY<br>0x46540 stvymc0mgcY | /dev/autocap |
| 0x4004ca08 | 1/0x4/0xca/0x8 | 0x46160 0t79VtA5FwY<br>0x46540 stvymc0mgcY | /dev/autocap |
| 0x4008ca05 | 1/0x8/0xca/0x5 | 0x45df0 4uDeONzVc04<br>0x46000 SoN+jQ6T788<br>0x46160 0t79VtA5FwY | /dev/autocap |
| 0x8008ca0a | 2/0x8/0xca/0xa | 0x45b90 A3MDcIJe1tg | /dev/autocap |

#### E.2 Requests computed in registers

These calls are not included in the immediate-constant tables. `insn` is the closest recovered request-write expression; `None` means the backward recovery did not identify one, not that the call lacks an instruction **[V]**.

| Module | Function and call RVA | Recovered expression |
|---|---|---|
| libkernel_web | 0x19c0 `tcsetattr`, call 0x1a25 | `or rsi, 2` |
| libkernel_web | 0x29e0 `ak6t3JzhOtg`, call 0x2a1e | None |
| libkernel_web | 0x75a0 `BJvWKKfmj4w`, call 0x76d6 | `mov rsi, qword ptr [rbp - 0x70]` |
| libkernel_web | 0x11190 `TC+IFjP+pJc`, call 0x11267 | `add rsi, 0x808f3` |
| libkernel_web | 0x11b90 `IJnZ6pAGPcA`, call 0x11c5f | `add rsi, 0x808f3` |
| libkernel | 0x115c0 `tcsetattr`, call 0x11625 | `or rsi, 2` |
| libkernel | 0x1b0b0 `BJvWKKfmj4w`, call 0x1b1e6 | `mov rsi, qword ptr [rbp - 0x70]` |
| libkernel | 0x312e0 `ak6t3JzhOtg`, call 0x3131e | None |
| libkernel | 0x31960 `TC+IFjP+pJc`, call 0x31a37 | `add rsi, 0x808f3` |
| libkernel | 0x31ac0 `IJnZ6pAGPcA`, call 0x31b8f | `add rsi, 0x808f3` |
| libkernel_sys | 0x122d0 `tcsetattr`, call 0x12335 | `or rsi, 2` |
| libkernel_sys | 0x1bdc0 `BJvWKKfmj4w`, call 0x1bef6 | `mov rsi, qword ptr [rbp - 0x70]` |
| libkernel_sys | 0x31ff0 `ak6t3JzhOtg`, call 0x3202e | None |
| libkernel_sys | 0x32670 `TC+IFjP+pJc`, call 0x32747 | `add rsi, 0x808f3` |
| libkernel_sys | 0x327d0 `IJnZ6pAGPcA`, call 0x3289f | `add rsi, 0x808f3` |
| libkernel_sys | 0x45b90 `A3MDcIJe1tg`, call 0x45d73 | `mov rsi, r15` |
| libkernel_sys | 0x45df0 `4uDeONzVc04`, call 0x45f21 | None |
| libkernel_sys | 0x46160 `0t79VtA5FwY`, call 0x46351 | None |
| libkernel_sys | 0x46160 `0t79VtA5FwY`, call 0x46431 | None |
| libkernel_sys | 0x46160 `0t79VtA5FwY`, call 0x4646f | None |
| libSceNet | 0x8210 `sub_8210`, call 0x823b | `mov rsi, r15` |
| libSceNet | 0x8f20 `sub_8f20`, call 0x9015 | `mov rsi, qword ptr [rbp - 0x70]` |
| libSceNet | 0x8f20 `sub_8f20`, call 0x9036 | `mov rsi, qword ptr [rbp - 0x68]` |
| libSceNet | 0x9330 `sub_9330`, call 0x94b2 | None |
| libSceNet | 0x9330 `sub_9330`, call 0x95b6 | `mov rsi, qword ptr [rbp - 0x70]` |
| libSceNet | 0x9730 `sub_9730`, call 0x9780 | None |
| libSceVideoOut | 0xd0 `sub_d0`, call 0x3a2 | `lea rsi, [rcx - 0xfffff]` |
| libSceVideoOut | 0x49e0 `Z699gIW4sok`, call 0x4ac5 | `lea rsi, [r13 - 0x7fdf7de8]` |
| libSceVideoOut | 0x93e0 `sub_93e0`, call 0x9d35 | `add rsi, 0x308210` |

### F. GPU/net ioctl call sites

#### F.1 `libSceGnmDriver.sprx` and `libSceNet.sprx`

| Module | Function | Request | dir/len/group/num | Device-string evidence in same function |
|---|---|---:|---|---|
| libSceGnmDriver.sprx | 0x66b0 sub_66b0 (call 0x66e9) | 0x4004812b | 1/0x4/0x81/0x2b | — |
| libSceGnmDriver.sprx | 0x78e0 sub_78e0 (call 0x7913) | 0x40048135 | 1/0x4/0x81/0x35 | — |
| libSceGnmDriver.sprx | 0x7d80 sub_7d80 (call 0x7db2) | 0x4004813a | 1/0x4/0x81/0x3a | — |
| libSceGnmDriver.sprx | 0x7e40 sub_7e40 (call 0x7e79) | 0x4004813d | 1/0x4/0x81/0x3d | — |
| libSceGnmDriver.sprx | 0x7eb0 sub_7eb0 (call 0x7ee9) | 0x4004813e | 1/0x4/0x81/0x3e | — |
| libSceGnmDriver.sprx | 0x7c80 sub_7c80 (call 0x7cae) | 0x40088137 | 1/0x8/0x81/0x37 | — |
| libSceGnmDriver.sprx | 0x65d0 sub_65d0 (call 0x660b) | 0x40108129 | 1/0x10/0x81/0x29 | — |
| libSceGnmDriver.sprx | 0x7760 sub_7760 (call 0x7785) | 0x80048126 | 2/0x4/0x81/0x26 | — |
| libSceGnmDriver.sprx | 0x77b0 sub_77b0 (call 0x77d5) | 0x80048127 | 2/0x4/0x81/0x27 | — |
| libSceGnmDriver.sprx | 0x6650 sub_6650 (call 0x667a) | 0x8004812a | 2/0x4/0x81/0x2a | — |
| libSceGnmDriver.sprx | 0x7be0 sub_7be0 (call 0x7c05) | 0x80048134 | 2/0x4/0x81/0x34 | — |
| libSceGnmDriver.sprx | 0x7ce0 sub_7ce0 (call 0x7d09) | 0x80048138 | 2/0x4/0x81/0x38 | — |
| libSceGnmDriver.sprx | 0x7d30 sub_7d30 (call 0x7d59) | 0x80048138 | 2/0x4/0x81/0x38 | — |
| libSceGnmDriver.sprx | 0x7df0 sub_7df0 (call 0x7e19) | 0x8004813c | 2/0x4/0x81/0x3c | — |
| libSceGnmDriver.sprx | 0x7f20 sub_7f20 (call 0x7f45) | 0x8004813f | 2/0x4/0x81/0x3f | — |
| libSceGnmDriver.sprx | 0x7c30 sub_7c30 (call 0x7c58) | 0x80088136 | 2/0x8/0x81/0x36 | — |
| libSceGnmDriver.sprx | 0x7fb0 sub_7fb0 (call 0x7fd8) | 0x80088140 | 2/0x8/0x81/0x40 | — |
| libSceGnmDriver.sprx | 0x6560 sub_6560 (call 0x65a4) | 0x80108128 | 2/0x10/0x81/0x28 | — |
| libSceGnmDriver.sprx | 0x74a0 sub_74a0 (call 0x74df) | 0x80448124 | 2/0x44/0x81/0x24 | — |
| libSceGnmDriver.sprx | 0x7510 sub_7510 (call 0x754f) | 0x80448124 | 2/0x44/0x81/0x24 | — |
| libSceGnmDriver.sprx | 0x6780 sub_6780 (call 0x67b3) | 0xc0048113 | 3/0x4/0x81/0x13 | — |
| libSceGnmDriver.sprx | 0x67f0 sub_67f0 (call 0x6819) | 0xc0048114 | 3/0x4/0x81/0x14 | — |
| libSceGnmDriver.sprx | 0x6840 sub_6840 (call 0x6873) | 0xc0048115 | 3/0x4/0x81/0x15 | — |
| libSceGnmDriver.sprx | 0x68b0 sub_68b0 (call 0x68d9) | 0xc0048116 | 3/0x4/0x81/0x16 | — |
| libSceGnmDriver.sprx | 0x6a70 sub_6a70 (call 0x6a99) | 0xc0048117 | 3/0x4/0x81/0x17 | — |
| libSceGnmDriver.sprx | 0x6c10 sub_6c10 (call 0x6c39) | 0xc0048118 | 3/0x4/0x81/0x18 | — |
| libSceGnmDriver.sprx | 0x6a20 sub_6a20 (call 0x6a45) | 0xc004811d | 3/0x4/0x81/0x1d | — |
| libSceGnmDriver.sprx | 0x6cf0 sub_6cf0 (call 0x6d23) | 0xc004811f | 3/0x4/0x81/0x1f | — |
| libSceGnmDriver.sprx | 0x7580 sub_7580 (call 0x75a9) | 0xc0048125 | 3/0x4/0x81/0x25 | — |
| libSceGnmDriver.sprx | 0x75d0 sub_75d0 (call 0x7602) | 0xc0048125 | 3/0x4/0x81/0x25 | — |
| libSceGnmDriver.sprx | 0x4ee0 sub_4ee0 (call 0x4f3b) | 0xc004812e | 3/0x4/0x81/0x2e | /dev/gc |
| libSceGnmDriver.sprx | 0x59d0 sub_59d0 (call 0x59fc) | 0xc0088101 | 3/0x8/0x81/0x1 | — |
| libSceGnmDriver.sprx | 0x7440 sub_7440 (call 0x746c) | 0xc0088101 | 3/0x8/0x81/0x1 | — |
| libSceGnmDriver.sprx | 0x6900 sub_6900 (call 0x6926) | 0xc0088109 | 3/0x8/0x81/0x9 | — |
| libSceGnmDriver.sprx | 0x6730 sub_6730 (call 0x6758) | 0xc0088111 | 3/0x8/0x81/0x11 | — |
| libSceGnmDriver.sprx | 0x6950 sub_6950 (call 0x6984) | 0xc008811b | 3/0x8/0x81/0x1b | — |
| libSceGnmDriver.sprx | 0x7810 sub_7810 (call 0x7843) | 0xc008812d | 3/0x8/0x81/0x2d | — |
| libSceGnmDriver.sprx | 0x7880 sub_7880 (call 0x78aa) | 0xc008812d | 3/0x8/0x81/0x2d | — |
| libSceGnmDriver.sprx | 0x7b60 sub_7b60 (call 0x7b97) | 0xc0088133 | 3/0x8/0x81/0x33 | — |
| libSceGnmDriver.sprx | 0x6390 sub_6390 (call 0x63cf) | 0xc00c810e | 3/0xc/0x81/0xe | — |
| libSceGnmDriver.sprx | 0x64f0 sub_64f0 (call 0x651f) | 0xc00c8110 | 3/0xc/0x81/0x10 | — |
| libSceGnmDriver.sprx | 0x5a70 sub_5a70 (call 0x5a9c) | 0xc0108102 | 3/0x10/0x81/0x2 | — |
| libSceGnmDriver.sprx | 0x5bc0 sub_5bc0 (call 0x5bf5) | 0xc010810b | 3/0x10/0x81/0xb | — |
| libSceGnmDriver.sprx | 0x69c0 sub_69c0 (call 0x69ef) | 0xc010811c | 3/0x10/0x81/0x1c | — |
| libSceGnmDriver.sprx | 0x6d60 sub_6d60 (call 0x6d8f) | 0xc0108120 | 3/0x10/0x81/0x20 | — |
| libSceGnmDriver.sprx | 0x6dc0 sub_6dc0 (call 0x6df0) | 0xc010812c | 3/0x10/0x81/0x2c | — |
| libSceGnmDriver.sprx | 0x7640 sub_7640 (call 0x767b) | 0xc0108139 | 3/0x10/0x81/0x39 | — |
| libSceGnmDriver.sprx | 0x76d0 sub_76d0 (call 0x7714) | 0xc0108139 | 3/0x10/0x81/0x39 | — |
| libSceGnmDriver.sprx | 0x5c30 sub_5c30 (call 0x5c65) | 0xc010813b | 3/0x10/0x81/0x3b | — |
| libSceGnmDriver.sprx | 0x5ad0 sub_5ad0 (call 0x5b06) | 0xc018810a | 3/0x18/0x81/0xa | — |
| libSceGnmDriver.sprx | 0x7a60 sub_7a60 (call 0x7a9e) | 0xc0188132 | 3/0x18/0x81/0x32 | — |
| libSceGnmDriver.sprx | 0x7ae0 sub_7ae0 (call 0x7b20) | 0xc0188132 | 3/0x18/0x81/0x32 | — |
| libSceGnmDriver.sprx | 0x5b30 sub_5b30 (call 0x5b6b) | 0xc020810c | 3/0x20/0x81/0xc | — |
| libSceGnmDriver.sprx | 0x7950 sub_7950 (call 0x7993) | 0xc0288130 | 3/0x28/0x81/0x30 | — |
| libSceGnmDriver.sprx | 0x6ac0 sub_6ac0 (call 0x6b2d) | 0xc030811e | 3/0x30/0x81/0x1e | — |
| libSceGnmDriver.sprx | 0x6b60 sub_6b60 (call 0x6be3) | 0xc030811e | 3/0x30/0x81/0x1e | — |
| libSceGnmDriver.sprx | 0x5ca0 sub_5ca0 (call 0x5d81) | 0xc0408121 | 3/0x40/0x81/0x21 | — |
| libSceGnmDriver.sprx | 0x5ef0 sub_5ef0 (call 0x5fd2) | 0xc0408121 | 3/0x40/0x81/0x21 | — |
| libSceGnmDriver.sprx | 0x6140 sub_6140 (call 0x6222) | 0xc0408121 | 3/0x40/0x81/0x21 | — |
| libSceGnmDriver.sprx | 0x79c0 sub_79c0 (call 0x7a23) | 0xc0488131 | 3/0x48/0x81/0x31 | — |
| libSceGnmDriver.sprx | 0x6c60 sub_6c60 (call 0x6cc7) | 0xc0848119 | 3/0x84/0x81/0x19 | — |
| libSceGnmDriver.sprx | 0x6e20 sub_6e20 (call 0x6e7f) | 0xc0848119 | 3/0x84/0x81/0x19 | — |
| libSceGnmDriver.sprx | 0x6470 sub_6470 (call 0x64c2) | 0xc104810f | 3/0x104/0x81/0xf | — |
| libSceNet.sprx | 0x9330 sub_9330 (call 0x9402) | 0x40044266 | 1/0x4/0x42/0x66 | — |
| libSceNet.sprx | 0x9330 sub_9330 (call 0x93d4) | 0x4004428c | 1/0x4/0x42/0x8c | — |
| libSceNet.sprx | 0x247f0 sub_247f0 (call 0x25079) | 0x40047400 | 1/0x4/0x74/0x0 | /dev/notification4, /dev/wlanbt |
| libSceNet.sprx | 0x9330 sub_9330 (call 0x9583) | 0x4008426f | 1/0x8/0x42/0x6f | — |
| libSceNet.sprx | 0x8f20 sub_8f20 (call 0x907d) | 0x8020426c | 2/0x20/0x42/0x6c | /dev/bpf0 |
| libSceNet.sprx | 0x8f20 sub_8f20 (call 0x90d1) | 0x8020426c | 2/0x20/0x42/0x6c | /dev/bpf0 |
| libSceNet.sprx | 0x8f20 sub_8f20 (call 0x9125) | 0x8020426c | 2/0x20/0x42/0x6c | /dev/bpf0 |
| libSceNet.sprx | 0x8f20 sub_8f20 (call 0x9179) | 0x8020426c | 2/0x20/0x42/0x6c | /dev/bpf0 |
| libSceNet.sprx | 0x9270 sub_9270 (call 0x92a2) | 0x80e84290 | 2/0xe8/0x42/0x90 | — |
| libSceNet.sprx | 0x9330 sub_9330 (call 0x942e) | 0xc004428d | 3/0x4/0x42/0x8d | — |
| libSceNet.sprx | 0x9330 sub_9330 (call 0x9480) | 0xc004428d | 3/0x4/0x42/0x8d | — |

#### F.2 `libSceVideoOut.sprx`

| Module | Function | Request | dir/len/group/num | Device-string evidence in same function |
|---|---|---:|---|---|
| libSceVideoOut.sprx | 0x1e540 sub_1e540 (call 0x1e585) | 0x40048806 | 1/0x4/0x88/0x6 | /dev/dipsw, dipsw [0x%02x]: %s failed, err = 0x%08x |
| libSceVideoOut.sprx | 0x1e620 sub_1e620 (call 0x1e665) | 0x40048807 | 1/0x4/0x88/0x7 | /dev/dipsw, dipsw [0x%02x]: %s failed, err = 0x%08x |
| libSceVideoOut.sprx | 0x1e700 sub_1e700 (call 0x1e746) | 0x40088808 | 1/0x8/0x88/0x8 | /dev/dipsw, dipsw [0x%02x]: %s failed, err = 0x%08x |
| libSceVideoOut.sprx | 0xef10 sceVideoOutGetCoredumpOutputMode (call 0xef36) | 0x40d08214 | 1/0xd0/0x82/0x14 | — |
| libSceVideoOut.sprx | 0xede0 sub_ede0 (call 0xee18) | 0x80088209 | 2/0x8/0x82/0x9 | — |
| libSceVideoOut.sprx | 0x4720 Ip78YCQUrTo (call 0x47c5) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0x4f50 sceVideoOutGetPortStatusInfo (call 0x5022) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0x5090 sceVideoOutGetPortStatusInfoByBusSpecifier_ (call 0x51a8) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0x6ae0 sceVideoOutGetVideoOutModeByBusSpecifier_ (call 0x6bfc) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0x6ee0 sub_6ee0 (call 0x6f88) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xbbd0 cFy4rRDKZjQ (call 0xbc29) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xbc70 mVJZobHnyiQ (call 0xbcd0) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xbd10 sub_bd10 (call 0xbd79) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xbe70 sub_be70 (call 0xbed9) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xbf20 T4ucGB8CsnM (call 0xbfaa) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xd860 NMhOpB9KTqA (call 0xd8d3) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xd930 sub_d930 (call 0xd992) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xdef0 sceVideoOutSysGetResolutionStatus2 (call 0xdf78) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xdff0 sceVideoOutSysGetResolutionStatus (call 0xe064) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xe0d0 sceVideoOutSysGetVblankStatus2 (call 0xe14f) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xe1c0 sceVideoOutSysGetVblankStatus (call 0xe24a) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xe430 sceVideoOutSysUpdateDisplayParameter (call 0xe51c) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xe550 sceVideoOutSysSetDimmer2 (call 0xe60f) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xe650 sceVideoOutSysSetDimmer (call 0xe6e1) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xe720 sceVideoOutSysSetColorMode (call 0xe7b4) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xe720 sceVideoOutSysSetColorMode (call 0xe814) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xefc0 sceVideoOutGetStatusForWebcore (call 0xf01d) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf080 pTxsULu4Nh0 (call 0xf0dc) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf130 -9YA0lVAq+U (call 0xf187) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf1d0 qWRDqFaC9GE (call 0xf236) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf290 P96+z-0vEqs (call 0xf2e0) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf320 99wK8O6hGtY (call 0xf370) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf3b0 0y3VgFMy99k (call 0xf406) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf450 LMgBlt8J+8A (call 0xf4a0) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf4e0 G0FPxnpizUc (call 0xf530) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf570 7gnD2bc0zvs (call 0xf5e2) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf630 sceVideoOutSysGetPipelineStatus (call 0xf69d) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf700 sceVideoOutGetPipelineStatus (call 0xf76d) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf7d0 sub_f7d0 (call 0xf81d) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf860 QLfXO66LPcI (call 0xf8be) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xf900 fWJeR0LHh1s (call 0xf94e) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xfa30 sKtbl0gCX64 (call 0xfa85) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xfad0 7ZOVeum-aAg (call 0xfb25) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xfb70 JpVPYbAVxRQ (call 0xfc02) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xfdc0 dcIKDMzAcUQ (call 0xfe8c) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xffb0 exQVaqCZypg (call 0x10009) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0x13a20 +ZuoGRI+U-g (call 0x13a9f) | 0x80208218 | 2/0x20/0x82/0x18 | — |
| libSceVideoOut.sprx | 0xee60 sub_ee60 (call 0xeec6) | 0x80288208 | 2/0x28/0x82/0x8 | — |
| libSceVideoOut.sprx | 0xd0 sub_d0 (call 0x447) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xd0 sub_d0 (call 0x4ba) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xd0 sub_d0 (call 0x54c) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xd30 sub_d30 (call 0xeb1) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xd30 sub_d30 (call 0xf29) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x12b0 sub_12b0 (call 0x137b) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x14f0 sub_14f0 (call 0x15c6) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x1620 sub_1620 (call 0x16dc) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x17c0 sub_17c0 (call 0x189e) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x2280 sub_2280 (call 0x234a) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x24a0 sub_24a0 (call 0x254c) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x25f0 sub_25f0 (call 0x2658) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x3830 sub_3830 (call 0x3ad9) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x3bc0 sub_3bc0 (call 0x3c1c) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x3c50 5vYEm0vWPxA (call 0x3d55) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x3e50 sceVideoOutSetWindowModeMargins (call 0x3f27) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x5210 VKBIGfxIuAA (call 0x5646) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x58b0 sceVideoOutSetBlankAfterResume (call 0x5964) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x59f0 -5AIEU9+11g (call 0x5a90) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x5d10 sceVideoOutAdjustColor_ (call 0x5e0a) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x5ef0 xqlbOlrMbBs (call 0x5f7f) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x6200 sceVideoOutSetGlobalBlendSpace (call 0x62e2) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x6620 sub_6620 (call 0x673f) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x6ff0 sceVideoOutSetDisplayEventPosition (call 0x7094) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7140 JDjWoYVTvdk (call 0x71d7) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7350 sub_7350 (call 0x7468) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7580 sub_7580 (call 0x7690) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x76d0 Y+0m4suevbk (call 0x7769) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x77b0 tHObJYt1qSM (call 0x789d) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7900 sceVideoOutSetAlphaControl (call 0x7a2e) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7aa0 8ZWscRWE6-s (call 0x7b58) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7c00 itbQplM5K74 (call 0x7d98) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7e00 zzi147PCXzI (call 0x7eb8) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7f20 sub_7f20 (call 0x7f7b) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x7fc0 WnHBARNFUyw (call 0x8068) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x8240 sub_8240 (call 0x82fb) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x8550 F3cj7Bea07w (call 0x860d) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x8cf0 sub_8cf0 (call 0x8e22) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x8cf0 sub_8cf0 (call 0x8e7a) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x9260 sub_9260 (call 0x92b7) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x92e0 sub_92e0 (call 0x934c) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xacc0 sub_acc0 (call 0xad62) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xacc0 sub_acc0 (call 0xae56) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xb4d0 sub_b4d0 (call 0xb749) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xb7e0 sub_b7e0 (call 0xba67) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xb7e0 sub_b7e0 (call 0xbad3) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xbb20 sub_bb20 (call 0xbb73) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xe2c0 sceVideoOutSysGetFlipStatus (call 0xe383) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xe930 sceVideoOutSysSetOverscanRatio (call 0xe9d6) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x18da0 sub_18da0 (call 0x18e8a) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x18fd0 sceVideoOutCursorSetHotSpot (call 0x190a1) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x191e0 sceVideoOutCursorSetPosition (call 0x192b1) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x193f0 sceVideoOutCursorSetPositionStereo (call 0x194c5) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x19560 sceVideoOutCursorSet2xMagnify (call 0x19628) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x19760 sceVideoOutCursorSetImageAddress (call 0x19833) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x19960 sceVideoOutCursorIsUpdatePending (call 0x19a21) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x19ac0 I7ms8YxoZio (call 0x19b9f) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x1b530 sub_1b530 (call 0x1b599) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x1be80 4SZjpc4U1es (call 0x1bf4c) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x1bfb0 sub_1bfb0 (call 0x1c01e) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0x1c090 rJmjlPlreu4 (call 0x1c125) | 0x80308217 | 2/0x30/0x82/0x17 | — |
| libSceVideoOut.sprx | 0xe850 sceVideoOutSysGetColorConversionStatus (call 0xe8c9) | 0xc0188213 | 3/0x18/0x82/0x13 | — |
| libSceVideoOut.sprx | 0xea20 sub_ea20 (call 0xea89) | 0xc0208219 | 3/0x20/0x82/0x19 | — |
| libSceVideoOut.sprx | 0xeae0 sceVideoOutSysReadCrc (call 0xeb4a) | 0xc0208219 | 3/0x20/0x82/0x19 | — |
| libSceVideoOut.sprx | 0xeba0 sceVideoOutSysReadCrc64 (call 0xec0a) | 0xc0208219 | 3/0x20/0x82/0x19 | — |
| libSceVideoOut.sprx | 0xec60 yGMBA0AKcgQ (call 0xeccc) | 0xc0208219 | 3/0x20/0x82/0x19 | — |
| libSceVideoOut.sprx | 0xed20 4E8qvHf7Cj0 (call 0xed89) | 0xc0208219 | 3/0x20/0x82/0x19 | — |
| libSceVideoOut.sprx | 0xf990 l-NHggThj7U (call 0xf9e6) | 0xc0208219 | 3/0x20/0x82/0x19 | — |
| libSceVideoOut.sprx | 0x106d0 sub_106d0 (call 0x10e74) | 0xc0588212 | 3/0x58/0x82/0x12 | — |
| libSceVideoOut.sprx | 0x121d0 sceVideoOutClose (call 0x12312) | 0xc0588212 | 3/0x58/0x82/0x12 | — |
| libSceVideoOut.sprx | 0x13860 sceVideoOutDriverGetFinishedEopHandle (call 0x138ba) | 0xc0588212 | 3/0x58/0x82/0x12 | — |
| libSceVideoOut.sprx | 0x13e20 sub_13e20 (call 0x13e8d) | 0xc0588212 | 3/0x58/0x82/0x12 | — |

### G. Device-path strings and function xrefs

| Module | Device string | Function RVA(s) and exported name(s) |
|---|---|---|
| libkernel_web.sprx | `/dev/` | 0x14220 sysconf |
| libkernel_web.sprx | `/dev/a53mm` | 0x35120 sub_35120 |
| libkernel_web.sprx | `/dev/a53mmsys` | 0x351c0 sub_351c0 |
| libkernel_web.sprx | `/dev/console` | 0x3fd20 sub_3fd20; 0x3fd20 sub_3fd20 |
| libkernel_web.sprx | `/dev/cpuknob` | 0x13230 sceKernelSetKnobs; 0x172d0 sceKernelGetKnobs |
| libkernel_web.sprx | `/dev/deci5_sdk_eventlog` | 0x5f00 sceKernelWriteSdkEventLog; 0x5f00 sceKernelWriteSdkEventLog; 0x10760 sceKernelWriteSdkEventLogV; 0x10760 sceKernelWriteSdkEventLogV |
| libkernel_web.sprx | `/dev/dipsw` | 0x12e00 sceKernelEnableDmemAliasing; 0x2bd70 sub_2bd70; 0x37650 sub_37650; 0x37870 sub_37870 |
| libkernel_web.sprx | `/dev/dmem%d` | 0x2aef0 sub_2aef0; 0x2aef0 sub_2aef0; 0x2aef0 sub_2aef0 |
| libkernel_web.sprx | `/dev/evlg0` | 0xa440 sceKernelEventLogRead |
| libkernel_web.sprx | `/dev/evlg1` | 0xa440 sceKernelEventLogRead; 0xba70 sceKernelEventLogWrite; 0xba70 sceKernelEventLogWrite |
| libkernel_web.sprx | `/dev/gbase` | 0x195c0 sceKernelSetGpuCu; 0x2c810 sub_2c810 |
| libkernel_web.sprx | `/dev/icc_bddrive` | 0x2fe30 sub_2fe30; 0x2fef0 sub_2fef0; 0x2ffb0 sub_2ffb0; 0x30020 sub_30020; 0x300e0 sub_300e0 |
| libkernel_web.sprx | `/dev/icc_button` | 0x30250 sub_30250; 0x302f0 sub_302f0 |
| libkernel_web.sprx | `/dev/icc_configuration` | 0x1690 v+qTlNjF6kE; 0x4d10 sceKernelIccGetCpuInfoBit; 0x70e0 7Sd1vnnqEqU; 0xb570 sceKernelIccGetBDDriveChuckingState; 0x16300 sceKernelIccSetCpuInfoBit; 0x173e0 sceKernelIccSetDownloadMode; 0x2ed40 sub_2ed40; 0x2ee20 sub_2ee20; 0x2eee0 sub_2eee0; 0x2f150 sub_2f150; 0x2f1f0 sub_2f1f0; 0x2f260 sub_2f260; 0x2f330 sub_2f330; 0x2f3f0 sub_2f3f0; 0x2f490 sub_2f490; 0x2fb50 sub_2fb50; 0x2fc50 sub_2fc50; 0x2fcc0 sub_2fcc0; 0x2fd40 sub_2fd40 |
| libkernel_web.sprx | `/dev/icc_cpbox` | 0x2f910 sub_2f910 |
| libkernel_web.sprx | `/dev/icc_crash_report` | 0x2f980 sub_2f980; 0x2f9f0 sub_2f9f0; 0x2fa60 sub_2fa60 |
| libkernel_web.sprx | `/dev/icc_device_power` | 0x4470 sceKernelIccControlUSBPowerState; 0x10d00 sceKernelIccGetUSBPowerState; 0x127f0 sceKernelIccGetBDPowerState; 0x1a0a0 sceKernelIccControlBDPowerState |
| libkernel_web.sprx | `/dev/icc_fan` | 0xfd70 uV+YilcHqAs; 0x109e0 gpgi-GwE2Is; 0x2f6b0 sub_2f6b0; 0x2f750 sub_2f750 |
| libkernel_web.sprx | `/dev/icc_floyd` | 0x2fad0 sub_2fad0 |
| libkernel_web.sprx | `/dev/icc_hdmi` | 0x2f830 sub_2f830; 0x2f8a0 sub_2f8a0 |
| libkernel_web.sprx | `/dev/icc_indicator` | 0x3280 sceKernelIccIndicatorBootDone; 0x6f90 sceKernelIccSetPriorityBuzzer; 0x8280 sceKernelIccIndicatorShutdown; 0xc870 sceKernelIccIndicatorStandby; 0xd210 PGdGn+-opZg; 0xfe00 qbx9P0mc2Bk; 0x11cb0 LdcAla8x5QI; 0x126a0 UhDIvuRtbHc; 0x148b0 3Fj1v0puUz4; 0x14b20 SOWF3EWyJlo; 0x18540 8uGeBlkKoDE; 0x18c70 sceKernelIccIndicatorStandbyShutdown; 0x19370 sceKernelIccSetBuzzer; 0x1aed0 sceKernelIccIndicatorStandbyBoot |
| libkernel_web.sprx | `/dev/icc_nvs` | 0xea70 sceKernelIccNvsFlush |
| libkernel_web.sprx | `/dev/icc_power` | 0x6d10 sceKernelIccReadPowerBootMessage; 0x6e10 sceKernelIccGetPowerNumberOfBootShutdown; 0xc1a0 2wKjID0iGVM; 0xe010 sceKernelGetBootReqNotifyCount; 0x14a90 sceKernelClearBootReqNotifyCount; 0x158c0 sceKernelIccGetPowerUpCause; 0x190e0 sceKernelSetBootReqNotify; 0x19540 sceKernelIccGetPowerOperatingTime; 0x1a7d0 sceKernelIccNotifyBootStatus; 0x2f0b0 sub_2f0b0 |
| libkernel_web.sprx | `/dev/icc_thermal` | 0x30190 sub_30190 |
| libkernel_web.sprx | `/dev/iccnvs1` | 0xa850 sceKernelHwHasWlanBt |
| libkernel_web.sprx | `/dev/iccnvs4` | 0x2c4f0 sub_2c4f0; 0x2c5b0 sub_2c5b0; 0x2c680 sub_2c680; 0x2c740 sub_2c740 |
| libkernel_web.sprx | `/dev/mp1` | 0xf30 2+KZ4mZKp6E; 0x3540 IJQeoUQ3pb4; 0x5310 sceKernelSetMemoryPstate; 0x7e70 sceKernelSetBaseModeClock; 0x7f30 sceKernelSetNeoModeClock; 0xed10 sceKernelGetCpuFrequency; 0x13180 cH6vM6sF5YA; 0x14980 sceKernelGetSocPowerConsumption; 0x17bb0 sceKernelGetCpuCoreClock; 0x186b0 sceKernelGetSocClock; 0x2c1d0 sub_2c1d0; 0x2c290 sub_2c290; 0x2c320 sub_2c320; 0x2c3a0 sub_2c3a0; 0x2c410 sub_2c410 |
| libkernel_web.sprx | `/dev/notification%d` | 0x2ba40 sub_2ba40 |
| libkernel_web.sprx | `/dev/sbi` | 0x3a70 sceKernelGetCpuTemperature; 0x8050 sceKernelGetSocSensorTemperature |
| libkernel_web.sprx | `/dev/srtc` | 0x30650 sub_30650; 0x30710 sub_30710; 0x307b0 sub_307b0; 0x30840 sub_30840; 0x30900 sub_30900; 0x309b0 sub_309b0; 0x30a70 sub_30a70; 0x30b30 sub_30b30; 0x30bf0 sub_30bf0 |
| libkernel.sprx | `/dev/` | 0x10f50 sysconf |
| libkernel.sprx | `/dev/a53mm` | 0x2ffc0 sub_2ffc0 |
| libkernel.sprx | `/dev/a53mmsys` | 0x31a80 sub_31a80 |
| libkernel.sprx | `/dev/console` | 0x3fdb0 sub_3fdb0; 0x3fdb0 sub_3fdb0 |
| libkernel.sprx | `/dev/cpuknob` | 0x20f90 sceKernelSetKnobs; 0x21040 sceKernelGetKnobs |
| libkernel.sprx | `/dev/deci5_sdk_eventlog` | 0x28390 sceKernelWriteSdkEventLog; 0x28390 sceKernelWriteSdkEventLog; 0x284e0 sceKernelWriteSdkEventLogV; 0x284e0 sceKernelWriteSdkEventLogV |
| libkernel.sprx | `/dev/dipsw` | 0x1a200 sceKernelEnableDmemAliasing; 0x1e470 sub_1e470; 0x366d0 sub_366d0; 0x36c90 sub_36c90 |
| libkernel.sprx | `/dev/dmem%d` | 0x17890 sub_17890; 0x17890 sub_17890; 0x17890 sub_17890 |
| libkernel.sprx | `/dev/evlg0` | 0x282f0 sceKernelEventLogRead |
| libkernel.sprx | `/dev/evlg1` | 0x281b0 sceKernelEventLogWrite; 0x281b0 sceKernelEventLogWrite; 0x282f0 sceKernelEventLogRead |
| libkernel.sprx | `/dev/gbase` | 0x20a80 sceKernelSetGpuCu; 0x21700 sub_21700 |
| libkernel.sprx | `/dev/icc_bddrive` | 0x271a0 sub_271a0; 0x27260 sub_27260; 0x27320 sub_27320; 0x27390 sub_27390; 0x27450 sub_27450 |
| libkernel.sprx | `/dev/icc_button` | 0x275c0 sub_275c0; 0x27660 sub_27660 |
| libkernel.sprx | `/dev/icc_configuration` | 0x24890 sceKernelIccSetCpuInfoBit; 0x24930 sceKernelIccGetCpuInfoBit; 0x249f0 sceKernelIccSetDownloadMode; 0x24a90 sub_24a90; 0x24b70 sub_24b70; 0x24c30 sub_24c30; 0x25f80 sceKernelIccGetBDDriveChuckingState; 0x26040 v+qTlNjF6kE; 0x260e0 sub_260e0; 0x26180 sub_26180; 0x261f0 sub_261f0; 0x262c0 sub_262c0; 0x26380 sub_26380; 0x26420 sub_26420; 0x26ec0 sub_26ec0; 0x26fc0 sub_26fc0; 0x27030 sub_27030; 0x270b0 sub_270b0; 0x294c0 7Sd1vnnqEqU |
| libkernel.sprx | `/dev/icc_cpbox` | 0x26c80 sub_26c80 |
| libkernel.sprx | `/dev/icc_crash_report` | 0x26cf0 sub_26cf0; 0x26d60 sub_26d60; 0x26dd0 sub_26dd0 |
| libkernel.sprx | `/dev/icc_device_power` | 0x25ca0 sceKernelIccControlUSBPowerState; 0x25d40 sceKernelIccGetUSBPowerState; 0x25e00 sceKernelIccControlBDPowerState; 0x25ea0 sceKernelIccGetBDPowerState |
| libkernel.sprx | `/dev/icc_fan` | 0x26920 uV+YilcHqAs; 0x269a0 gpgi-GwE2Is; 0x26a20 sub_26a20; 0x26ac0 sub_26ac0 |
| libkernel.sprx | `/dev/icc_floyd` | 0x26e40 sub_26e40 |
| libkernel.sprx | `/dev/icc_hdmi` | 0x26ba0 sub_26ba0; 0x26c10 sub_26c10 |
| libkernel.sprx | `/dev/icc_indicator` | 0x24cd0 sceKernelIccSetBuzzer; 0x24d70 sceKernelIccSetPriorityBuzzer; 0x24e20 UhDIvuRtbHc; 0x24ec0 8uGeBlkKoDE; 0x24f80 3Fj1v0puUz4; 0x25020 qbx9P0mc2Bk; 0x250e0 PGdGn+-opZg; 0x251a0 SOWF3EWyJlo; 0x25240 LdcAla8x5QI; 0x254c0 sceKernelIccIndicatorBootDone; 0x25530 sceKernelIccIndicatorShutdown; 0x255a0 sceKernelIccIndicatorStandby; 0x25610 sceKernelIccIndicatorStandbyShutdown; 0x25680 sceKernelIccIndicatorStandbyBoot |
| libkernel.sprx | `/dev/icc_nvs` | 0x25300 sceKernelIccNvsFlush |
| libkernel.sprx | `/dev/icc_power` | 0x25370 sceKernelIccGetPowerUpCause; 0x25440 sceKernelIccReadPowerBootMessage; 0x25820 sceKernelIccGetPowerNumberOfBootShutdown; 0x258a0 sceKernelIccGetPowerOperatingTime; 0x25920 sceKernelIccNotifyBootStatus; 0x259c0 2wKjID0iGVM; 0x25a30 sceKernelSetBootReqNotify; 0x25ad0 sceKernelClearBootReqNotifyCount; 0x25b40 sceKernelGetBootReqNotifyCount; 0x25c00 sub_25c00 |
| libkernel.sprx | `/dev/icc_thermal` | 0x27500 sub_27500 |
| libkernel.sprx | `/dev/iccnvs1` | 0x264c0 sceKernelHwHasWlanBt |
| libkernel.sprx | `/dev/iccnvs4` | 0x21210 sub_21210; 0x212d0 sub_212d0; 0x213a0 sub_213a0; 0x21460 sub_21460 |
| libkernel.sprx | `/dev/mp1` | 0x205a0 sceKernelGetCpuFrequency; 0x20640 sceKernelGetCpuCoreClock; 0x20850 sceKernelSetBaseModeClock; 0x20910 sceKernelSetNeoModeClock; 0x209d0 cH6vM6sF5YA; 0x20b30 sceKernelSetMemoryPstate; 0x20be0 sub_20be0; 0x20ca0 sub_20ca0; 0x20d30 sceKernelGetSocClock; 0x20e30 sub_20e30; 0x20eb0 sub_20eb0; 0x20f20 sub_20f20; 0x29280 sceKernelGetSocPowerConsumption; 0x29390 2+KZ4mZKp6E; 0x293f0 IJQeoUQ3pb4 |
| libkernel.sprx | `/dev/notification%d` | 0x1c020 sub_1c020 |
| libkernel.sprx | `/dev/sbi` | 0x29150 sceKernelGetCpuTemperature; 0x291b0 sceKernelGetSocSensorTemperature |
| libkernel.sprx | `/dev/srtc` | 0x286b0 sub_286b0; 0x28770 sub_28770; 0x28810 sub_28810; 0x288a0 sub_288a0; 0x28960 sub_28960; 0x28a10 sub_28a10; 0x28ad0 sub_28ad0; 0x28b90 sub_28b90; 0x28c50 sub_28c50 |
| libkernel_sys.sprx | `/dev/` | 0x11c60 sysconf |
| libkernel_sys.sprx | `/dev/a53mm` | 0x30cd0 sub_30cd0 |
| libkernel_sys.sprx | `/dev/a53mmsys` | 0x32790 sub_32790 |
| libkernel_sys.sprx | `/dev/autocap` | 0x45b90 A3MDcIJe1tg; 0x45df0 4uDeONzVc04; 0x46000 SoN+jQ6T788; 0x460f0 TqLPe9eIbng; 0x46160 0t79VtA5FwY; 0x46540 stvymc0mgcY |
| libkernel_sys.sprx | `/dev/console` | 0x40ac0 sub_40ac0; 0x40ac0 sub_40ac0 |
| libkernel_sys.sprx | `/dev/cpuknob` | 0x21ca0 sceKernelSetKnobs; 0x21d50 sceKernelGetKnobs |
| libkernel_sys.sprx | `/dev/deci5_sdk_eventlog` | 0x290a0 sceKernelWriteSdkEventLog; 0x290a0 sceKernelWriteSdkEventLog; 0x291f0 sceKernelWriteSdkEventLogV; 0x291f0 sceKernelWriteSdkEventLogV |
| libkernel_sys.sprx | `/dev/deci_stderr` | 0x44490 sub_44490 |
| libkernel_sys.sprx | `/dev/deci_stdin` | 0x44490 sub_44490 |
| libkernel_sys.sprx | `/dev/deci_stdout` | 0x44490 sub_44490 |
| libkernel_sys.sprx | `/dev/dipsw` | 0x1af10 sceKernelEnableDmemAliasing; 0x1f180 sub_1f180; 0x373e0 sub_373e0; 0x379a0 sub_379a0 |
| libkernel_sys.sprx | `/dev/dmem%d` | 0x185a0 sub_185a0; 0x185a0 sub_185a0; 0x185a0 sub_185a0 |
| libkernel_sys.sprx | `/dev/evlg0` | 0x29000 sceKernelEventLogRead |
| libkernel_sys.sprx | `/dev/evlg1` | 0x28ec0 sceKernelEventLogWrite; 0x28ec0 sceKernelEventLogWrite; 0x29000 sceKernelEventLogRead |
| libkernel_sys.sprx | `/dev/gbase` | 0x21790 sceKernelSetGpuCu; 0x22410 sub_22410 |
| libkernel_sys.sprx | `/dev/icc_bddrive` | 0x27eb0 GADbvgNm4tY; 0x27f70 1ns3nDImmno; 0x28030 pv+JNjlZJgI; 0x280a0 -sYN8ucoAWw; 0x28160 jkLbtOA587w |
| libkernel_sys.sprx | `/dev/icc_button` | 0x282d0 rqiBT75A1po; 0x28370 5uP89EdDbB0 |
| libkernel_sys.sprx | `/dev/icc_configuration` | 0x255a0 sceKernelIccSetCpuInfoBit; 0x25640 sceKernelIccGetCpuInfoBit; 0x25700 sceKernelIccSetDownloadMode; 0x257a0 LPXIR37gw3c; 0x25880 sceKernelIccGetEmcBtDownload; 0x25940 sceKernelIccSetEmcBtDownload; 0x26c90 sceKernelIccGetBDDriveChuckingState; 0x26d50 v+qTlNjF6kE; 0x26df0 sceKernelIccSetBootTimestamp; 0x26e90 sceKernelIccGetBootTimestamp; 0x26f00 c1xs7KJ+uf0; 0x26fd0 sceKernelIccGetWlanBtGpio; 0x27090 sceKernelIccSetWlanBtGpio; 0x27130 sceKernelIccSetWlanBtManuTestMode; 0x27bd0 Dv8In6FvzuM; 0x27cd0 HnWsxkpJya0; 0x27d40 cp8qj9i8zMM; 0x27dc0 8B-r5ubQLZs; 0x2a1d0 7Sd1vnnqEqU |
| libkernel_sys.sprx | `/dev/icc_cpbox` | 0x27990 W1Cg5WPD4IQ |
| libkernel_sys.sprx | `/dev/icc_crash_report` | 0x27a00 G0KaQ+fpNWY; 0x27a70 qq-gRlUwTPk; 0x27ae0 4NEVlgkAjNk |
| libkernel_sys.sprx | `/dev/icc_device_power` | 0x269b0 sceKernelIccControlUSBPowerState; 0x26a50 sceKernelIccGetUSBPowerState; 0x26b10 sceKernelIccControlBDPowerState; 0x26bb0 sceKernelIccGetBDPowerState |
| libkernel_sys.sprx | `/dev/icc_fan` | 0x27630 uV+YilcHqAs; 0x276b0 gpgi-GwE2Is; 0x27730 2YWCKF9-3gM; 0x277d0 sceKernelGetCurrentFanDuty |
| libkernel_sys.sprx | `/dev/icc_floyd` | 0x27b50 sceKernelIccGetFloydVersion |
| libkernel_sys.sprx | `/dev/icc_hdmi` | 0x278b0 u9lxqerTKeA; 0x27920 j6bGtwZkxOQ |
| libkernel_sys.sprx | `/dev/icc_indicator` | 0x259e0 sceKernelIccSetBuzzer; 0x25a80 sceKernelIccSetPriorityBuzzer; 0x25b30 UhDIvuRtbHc; 0x25bd0 8uGeBlkKoDE; 0x25c90 3Fj1v0puUz4; 0x25d30 qbx9P0mc2Bk; 0x25df0 PGdGn+-opZg; 0x25eb0 SOWF3EWyJlo; 0x25f50 LdcAla8x5QI; 0x261d0 sceKernelIccIndicatorBootDone; 0x26240 sceKernelIccIndicatorShutdown; 0x262b0 sceKernelIccIndicatorStandby; 0x26320 sceKernelIccIndicatorStandbyShutdown; 0x26390 sceKernelIccIndicatorStandbyBoot |
| libkernel_sys.sprx | `/dev/icc_nvs` | 0x26010 sceKernelIccNvsFlush |
| libkernel_sys.sprx | `/dev/icc_power` | 0x26080 sceKernelIccGetPowerUpCause; 0x26150 sceKernelIccReadPowerBootMessage; 0x26530 sceKernelIccGetPowerNumberOfBootShutdown; 0x265b0 sceKernelIccGetPowerOperatingTime; 0x26630 sceKernelIccNotifyBootStatus; 0x266d0 2wKjID0iGVM; 0x26740 sceKernelSetBootReqNotify; 0x267e0 sceKernelClearBootReqNotifyCount; 0x26850 sceKernelGetBootReqNotifyCount; 0x26910 JcG0kUg4TrE |
| libkernel_sys.sprx | `/dev/icc_thermal` | 0x28210 YP7qj+uSJwo |
| libkernel_sys.sprx | `/dev/iccnvs1` | 0x271d0 sceKernelHwHasWlanBt |
| libkernel_sys.sprx | `/dev/iccnvs4` | 0x21f20 sceKernelGetUpdatemode; 0x21fe0 sceKernelSetUpdatemode; 0x220b0 qe5JmcCj4zg; 0x22170 OZBJnWxt7d4 |
| libkernel_sys.sprx | `/dev/mp1` | 0x212b0 sceKernelGetCpuFrequency; 0x21350 sceKernelGetCpuCoreClock; 0x21560 sceKernelSetBaseModeClock; 0x21620 sceKernelSetNeoModeClock; 0x216e0 cH6vM6sF5YA; 0x21840 sceKernelSetMemoryPstate; 0x218f0 sceKernelGetMemoryPstate; 0x219b0 NhFlyw-77cY; 0x21a40 sceKernelGetSocClock; 0x21b40 5KHFhRhBR78; 0x21bc0 yWOJkfd-DhA; 0x21c30 r6qUkFmQFr0; 0x29f90 sceKernelGetSocPowerConsumption; 0x2a0a0 2+KZ4mZKp6E; 0x2a100 IJQeoUQ3pb4 |
| libkernel_sys.sprx | `/dev/notification%d` | 0x1cd30 sub_1cd30 |
| libkernel_sys.sprx | `/dev/sbi` | 0x29e60 sceKernelGetCpuTemperature; 0x29ec0 sceKernelGetSocSensorTemperature |
| libkernel_sys.sprx | `/dev/srtc` | 0x293c0 sub_293c0; 0x29480 sub_29480; 0x29520 sub_29520; 0x295b0 sub_295b0; 0x29670 sub_29670; 0x29720 sub_29720; 0x297e0 sub_297e0; 0x298a0 sub_298a0; 0x29960 sub_29960 |
| libkernel_sys.sprx | `/dev/ssd0.app_reserved` | 0x44790 sceKernelSetEmergencyErrorLog; 0x44870 sceKernelGetEmergencyErrorLog |
| libSceGnmDriver.sprx | `/dev/gc` | 0x4ee0 sub_4ee0; 0x5750 sub_5750; 0x5930 sub_5930 |
| libSceLibcInternal.sprx | `/dev/console` | 0x100 sub_100 |
| libSceLibcInternal.sprx | `/dev/deci_tty6` | 0x100 sub_100 |
| libSceLibcInternal.sprx | `/dev/null` | 0x75e00 daemon |
| libSceLibcInternal.sprx | `/dev/random` | 0x77de0 srandomdev |
| libSceNet.sprx | `/dev/bpf0` | 0x8f20 sub_8f20 |
| libSceNet.sprx | `/dev/notification4` | 0x23b20 sub_23b20; 0x24730 sub_24730; 0x247f0 sub_247f0 |
| libSceNet.sprx | `/dev/wlanbt` | 0x247f0 sub_247f0 |
| libSceVideoOut.sprx | `/dev/dce` | 0x2cd0 sub_2cd0 |
| libSceVideoOut.sprx | `/dev/dipsw` | 0x1e540 sub_1e540; 0x1e620 sub_1e620; 0x1e700 sub_1e700 |

### H. Target cdevsw entries confirmed in live 14.00 data

All addresses and NULL/default distinctions in this table are **[V]**. “Default” marks the generic callback installed by devfs, not a device-specific handler **[V]**. The 14.22 columns are raw template values; the 14.00 columns are unslid values recovered from `kernel_14.00.bin` **[V]**.

| Device | cdevsw VA (both) | 14.22 open | 14.00 live open | 14.22 ioctl | 14.00 live ioctl |
|---|---:|---:|---:|---:|---:|
| eventlog | 0xffffffff82e32e80 | NULL | 0xffffffff80474e30 (default) | NULL | 0xffffffff80473f78 (default) |
| notification | 0xffffffff81d19820 | NULL | 0xffffffff80474e30 (default) | NULL | 0xffffffff80473f78 (default) |
| srtc | 0xffffffff81d0e080 | 0xffffffff80472160 | 0xffffffff80474bd0 | 0xffffffff80473ad8 | 0xffffffff80473e38 |
| cpuknob | 0xffffffff82435570 | NULL | 0xffffffff80474e30 (default) | 0xffffffff80473b98 | 0xffffffff80473ef8 |
| sbi | 0xffffffff82e42320 | NULL | 0xffffffff80474e30 (default) | 0xffffffff80473ee8 | 0xffffffff80474248 |
| icc_configuration | 0xffffffff824302d8 | 0xffffffff80472260 | 0xffffffff80474cd0 | 0xffffffff80473b70 | 0xffffffff80473ed0 |
| icc_power | 0xffffffff82780610 | 0xffffffff804724e0 | 0xffffffff80474f50 | 0xffffffff80473cc0 | 0xffffffff80474020 |
| icc_indicator | 0xffffffff81d023d8 | 0xffffffff804720c8 | 0xffffffff80474b38 | 0xffffffff80473a80 | 0xffffffff80473de0 |
| icc_fan | 0xffffffff82e49e38 | 0xffffffff80472890 | 0xffffffff80475300 | 0xffffffff80473f18 | 0xffffffff80474278 |
| icc_crash_report | 0xffffffff827a21b8 | 0xffffffff80472640 | 0xffffffff804750b0 | 0xffffffff80473dc0 | 0xffffffff80474120 |
| icc_bddrive | 0xffffffff8277da98 | 0xffffffff804724b0 | 0xffffffff80474f20 | 0xffffffff80473ca8 | 0xffffffff80474008 |
| icc_hdmi | 0xffffffff82b0d278 | 0xffffffff80472770 | 0xffffffff804751e0 | 0xffffffff80473e58 | 0xffffffff804741b8 |
| icc_button | 0xffffffff827a4330 | 0xffffffff80472688 | 0xffffffff804750f8 | 0xffffffff80473de8 | 0xffffffff80474148 |
| icc_thermal | 0xffffffff82430958 | 0xffffffff80472268 | 0xffffffff80474cd8 | 0xffffffff80473b78 | 0xffffffff80473ed8 |
| icc_floyd | 0xffffffff82764470 | 0xffffffff80472498 | 0xffffffff80474f08 | 0xffffffff80473c98 | 0xffffffff80473ff8 |
| icc_nvs | 0xffffffff82b16218 | 0xffffffff804727e0 | 0xffffffff80475250 | 0xffffffff80473ea0 | 0xffffffff80474200 |
| a53io | 0xffffffff81d278b0 | 0xffffffff80472200 | 0xffffffff80474c70 | 0xffffffff80473b30 | 0xffffffff80473e90 |
| a53mm | 0xffffffff82780ca0 | 0xffffffff804724e8 | 0xffffffff80474f58 | 0xffffffff80473cc8 | 0xffffffff80474028 |
| a53mmsys | 0xffffffff82780d80 | 0xffffffff804724f8 | 0xffffffff80474f68 | 0xffffffff80473cd0 | 0xffffffff80474030 |
| dipsw_dev | 0xffffffff82b0c0d8 | 0xffffffff80472750 | 0xffffffff804751c0 | 0xffffffff80473e48 | 0xffffffff804741a8 |
| deci5_tty_out | 0xffffffff82434408 | 0xffffffff80472288 | 0xffffffff80474cf8 | NULL | 0xffffffff80473f78 (default) |
| gbase | 0xffffffff827817b0 | 0xffffffff80472518 | 0xffffffff80474f88 | 0xffffffff80473ce0 | 0xffffffff80474040 |
| mp1base | 0xffffffff82789918 | 0xffffffff80472590 | 0xffffffff80475000 | 0xffffffff80473d30 | 0xffffffff80474090 |
