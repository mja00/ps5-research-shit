# swarm-PrxPath: module (prx) loading after exec, stock kstuff vs no-TF P3

Scope: what stock kstuff does around FSELF loading (syscall hooks for execve / dynlib_load_prx /
get_self_auth_info / get_sdk_compiled_version, `aslr_fix_start`, the 0xdeb7 header poison, authinfo)
versus what the no-TF P3 build does. Focus: modules loaded after exec. Addresses are 14.22
`kernel.elf` VAs unless marked 14.00. Tags: **[V]** read in 14.22 disassembly, the 14.00 .data dump or
a log; **[I]** inference.

Deliverables: `dist/swarm/PrxPath.patch`, `elfldr-bootstrap/kstuff_1400_prxpath.elf`
(sha256 `4ecbf3d1b496072134c4c932d5abeac588ad62c37f3629e199940f7582848d90`, built with
`KSTUFF_FSELF_P3_NOXO=1` on top of the standard P2+P3 flags).

## 1. Verdict

* Every SAMU call made while loading a module goes through the same authmgr functions and the same
  `auth sm sx` sites P3 hooks. The prx path adds no new SAMU entry point **[V]** (§3).
* The stock syscall hooks only arm debug registers. Their actual FSELF work (mailbox and IsLoadable2
  emulation) is done globally by P3. On no-TF those syscalls are not hooked at all
  (`core_main.c` no-TF list: getppid, plus nmount/unmount for ShellCore). For get_self_auth_info and
  the SDK-version syscalls that loses nothing.
* Missing stock behaviours on no-TF: (a) `aslr_fix` (forces a 0x400000 base for ET_SCE_DYNEXEC eboots),
  (b) `fix_app_wire_flag`, (c) the mprotect/mdbg_call max_prot skip. None of these is module-specific.
  (b) is a no-op on 14.x even in stock, because it writes the wrong appinfo offset (§5). None explains a
  hard hang.
* The one prx-relevant hazard is the **XO route**. A module whose SELF header passes
  `sceSblAuthMgrIsPS5Title` is loaded through a SAMU-reserved load area that is then pinned
  execute-only. P3 would emulate its block loads with CPU copies into that area, and the
  `ReserveMemory` / `PinExecutableMemory` commands (sites 9/10) would go to SAMU natively for an FSELF
  context. Stock kstuff has no protection against this either. The kernel has a per-load decision
  point for it (the XO fallback PAID list), and this patch uses it.
* Blue Prince's eboot and Katamari's eboot both took the non-XO route (no `reserve-memory`, `pin-exec`
  or `load-area-map` stats at their exec) **[V]**. **Blue Prince does ship four XO-capable FSELF
  modules; Katamari ships none** **[V pkg scan, §1a]**. Those four modules are the strongest candidate
  so far for the hang: on the XO route an emulated FSELF load either writes with the CPU into a
  SAMU-reserved load area or sends `PinExecutableMemory` to SAMU for a context SAMU never verified. A
  failed `nptxo_load_area_map_and_pin` sends `vm_fault_wire_range` to its crash-dump/panic tail **[V]**.
  The prxpath build closes the XO route for every XO-capable FSELF.

## 1a. Package evidence (raw scan of both .pkg files for SELF magic)

Both packages store the SELFs uncompressed and in plaintext, so each SELF header was read in place
(magic `54 14 f5 ee` PS5 / `4f 15 3d 1d` PS4; dword+8; ELF e_type; extended-info PAID and ptype at
`align16(elf+0x40+56*phnum)`; module name from the strings inside the blob) **[V]**:

| pkg offset | magic | dword+8 | IsPS5Title XO? | size | e_type | ptype | module |
|---|---|---|---|---|---|---|---|
| Blue Prince 72024064 | PS5 | 0x10000101 | **yes** | 23924 (hdr file_size 22080) | 0xfe18 | 1 (fself) | PS5Util.prx (Unity, `Media/Modules`) |
| Blue Prince 2230386688 | PS5 | 0x10000101 | **yes** | 326648 | 0xfe18 | 1 | `fakelib/libSceAgc.sprx` |
| Blue Prince 2230714368 | PS5 | 0x10000101 | **yes** | 122420 | 0xfe18 | 1 | `fakelib/libSceAgcDriver.sprx` |
| Blue Prince 2230845440 | PS5 | 0x10000101 | **yes** | 1524318 | 0xfe18 | 1 | `fakelib/libScePsml.sprx` |
| Blue Prince, 10 others (eboot 0xfe10 32.5 MB, Il2CppUserAssemblies, CommonDialog, PSN, SaveData, PS5AudioSpatializer, Burst, right.prx, 2 sce_module libs) | PS4 | 0x101 | no | | | 1 | |
| Katamari, 12 fselfs (eboot 37 MB + 11 prx) | PS5 | 0x101 | no | | | 1 | |
| Katamari 65536 | PS5 | 0x10000201 | yes | 12752 | 0xfe18 | 5 (signed, not FSELF) | SAMU decrypts it for real; P3 leaves it alone |

Paths and sizes in the four XO rows come from PkgDiff's PFS parse (the sizes I first had were the
SELF header `file_size` fields). The three Agc/Psml libs sit in `fakelib/` (system-library
replacements shipped with the backup), not in `sce_module/`. Every Blue Prince FSELF uses PAID
`0x3100000000000002`. That PAID is not in the 14.00 fallback list (count 10, all 0x44.../0x45...
entries) **[V]**, so without NOXO nothing stops the XO route for these four. The four XO-capable ones have 0x530-byte headers
(original SDK headers kept, ptype set to 1); the others have 0x560-byte make_fself-style headers. The
eboot's 0x101 matches the observed non-XO exec. The four modules are loaded after exec (the fakelib
system-library replacements via the module loader's path redirection [I], Unity's module loader for
PS5Util), i.e. exactly when the P3
relay has gone silent. libSceAgc/AgcDriver loading right after exec also fits the hang following the
first GFX queue lines **[I]**.

## 2. What the stock hooks really do

| Stock piece | Mechanism | no-TF P3 status |
|---|---|---|
| execve, dynlib_load_prx, get_self_auth_info, get_sdk_compiled_version, get_fpkg_sdk_compiled_version (`main.c handle_syscall` -> `handle_fself_syscall`) | `start_syscall_with_dbgregs(dbgregs_for_fself)`: DR0=`sceSblServiceMailbox`, DR1=`sceSblAuthMgrSmIsLoadable2`, DR2=`aslr_fix_start`, DR7=0x415, for the syscall's duration only | Not hooked on no-TF (`core_main.c:2058-2069`). On no-TF `write_dbgregs_checked` refuses any enabled DR7 (`utils.c:816`), so even a hooked call would only pay a trap. DR0/DR1 work is replaced by the always-armed `auth sm sx` poison. |
| IsLoadable2 emulation (`try_handle_fself_trap`) | Copies authinfo (from the FSELF header, else `s_auth_info_for_{exec,dynlib}[_ps4]` by e_type 0xfe18) to `r8`. **Poisons ctx+62 with 0xdeb7**, the top 16 bits of the header pointer at ctx+0x38. | `fself_p3_emulate_loadable` writes the same authinfo into the response buffer (`r14+0x88`), and the stock tail copies it to the caller. Keyed by SAMU context id, not ctx pointer. |
| 0xdeb7 poison | The next `get_info` (0x80bd2930) on that ctx faults at `loadSelfSegment_watchpoint` (0x80bd294c). The handler restores RAX and arms nested DR sets for LS / decrypt / DM (`set_dbgregs_for_watchpoint`). **This is how stock catches loads outside the hooked syscall** (lazy page-ins, modules loaded by syscall 599). | Not needed. Every LS / decrypt / DM takes `auth sm sx`, so P3 sees all of them in any context. |
| verifyHeader (mailbox DR, lr `sceSblServiceMailbox_lr_verifyHeader`) | Swaps the header for mini-syscore and restores it via TRAP_FSELF 1 | `fself_p3_verify_header`: same swap. The backup lives in the shared area (fself5). |
| `aslr_fix_start` (DR2, also in `dbgregs_for_syscall_fix`) | RIP := `aslr_fix_end` (non-ASLR base 0x400000), plus `fix_app_wire_flag` | Missing. §5. |
| mprotect / mdbg_call (`dbgregs_for_syscall_fix`, DR0=`mprotect_fix_start`) | Skips the `max_prot` `jnz` once (14.22 0x804d45dd) | Missing for game processes. Only kstuff's own remote mprotects are widened (`kstuff_widen_max_prot`, core_main.c). §6. |

## 3. Call graphs (14.22, direct calls; CFI stubs resolved)

Sysent: table at kdata+0x1ba950 = 0x810aa950, 0x30 per entry, `sy_call` at +8 **[V]**.

| nr | stub -> handler |
|---|---|
| 59 execve | 0x8046dc60 -> 0x808ef1c0 |
| 594 dynlib_load_prx | 0x8046d8f0 -> 0x80553070 (`pcb_onfault_call` -> stub 0x804655c0 -> body 0x805530d0) |
| 599 (needed objects / relocate) | -> 0x805556a0 |
| 607 get_self_auth_info | 0x8046e1d8 -> 0x80ce41f0 |
| 647 get_sdk_compiled_version | 0x8046e2d8 -> 0x80ce6290 |
| 713 | 0x8046e7f8 -> 0x80ce6310 (same helper 0x80ce5d40 as 647) |
| 74 mprotect | 0x8046dc78 -> 0x80ce0850 |

### 3.1 dynlib_load_prx (594) and needed objects (599)

```
0x805530d0 sys_dynlib_load_prx body (copyinstr path, policy, sx_xlock dynlib)
 -> 0x80d50ac0 dynlib_load_prx_find_or_create_obj
  -> 0x80d50d70 dynlib_load_prx_resolve_path_and_map
   -> 0x80d554f0 dynlib_load_object
    -> 0x80593570 rtld_load_shared_object
       0x80593fe2 call selfpager_authmgr_activate_object 0x8083c940
                    -> sceSblAuthMgrAuthHeader 0x8049a9f0 -> 0x80bd1f90 -> SmVerifyHeader 0x80540540 (site 3)
                    -> on failure sceSblAuthMgrFinalize 0x8049b090 -> SmFinalize (site 1)
       0x8059401c call selfpager_authmgr_query_forward 0x8083d3b0
                    -> sceSblAuthMgrIsLoadable 0x8049a6a0 -> 0x80bd1f30 -> SmIsLoadable2 (site 2)
       0x80594040 call prx_resolve_load_path_policy 0x80595a10 (authinfo/path policy, §4)
       ...        prx_check_abi_version_and_map 0x80595d40, prx_segment_mode_flags 0x80596ae0,
                  self_load_section_validate_segment 0x80596c10 (reads vm_map+0x244 bit 4)
    segment mapping / relro: rtld_change_relro_protection 0x80d56bf0 -> vm_map_protect 0x804d4170
      -> vm_map_wire_entry_locked 0x804d0eb0 -> vm_fault_wire_text_range 0x80916720
       -> vm_fault_wire_range 0x80915c10   ("vm_fault_wire_xo")
           gate 0x8083be50 -> 0x8049b7d0 IsPS5Title (§3.3)
           XO:  vm_map_wire_pages_batch 0x809165b0 -> sceSblAuthMgrLoadMultipleBlocks 0x8049b420
                -> 0x80bd2530 -> 0x80541220 -> SmDecryptMultipleSelfBlocks 0x805414c0 (site 6)
                vm_page_iommu_nptxo_load_area_map_and_pin 0x80db81c0 -> 0x80db8090
                -> sceSblAuthMgrReserveMemory 0x8049bc50 -> SmReserveMemory 0x80541d60 (site 9, cmd 0x600)
                -> 0x8049bca0 -> SmPinExecutableMemory 0x80541f60 (site 10, cmd 0x601)
           not XO: LABEL_72, ordinary wire -> self pager getpages (below)
self pager getpages: stub 0x80475d90 -> sceSblAuthMgrLoadBlock_wrapper 0x8083a490
   0x8083a624 activate_object; 0x8083a681 NPTXO-enabled check; 0x8083a70f -> 0x8049b7d0 IsPS5Title
   0x8083ab42 sceSblAuthMgrLoadBlocks 0x8049b1d0 -> 0x80556940 -> 0x80540b10 -> SmDecryptSelfBlock 0x80540e00 (site 5)
   0x8083b52b sceSblAuthMgrLoadMultipleBlocks -> site 6   (stats index 2 recorded at 0x8083b598)
   XO-in-pager: hv_iommu_nptxo_load_area_map_timed, vm_page_sbl_reserve_and_pin_exec_memory (sites 9/10)
```

Syscall 599 reaches the same `vm_fault_wire_range` through `dynlib_relocate_dag_objects` 0x80d4fb60
-> `rtld_change_relro_protection`. Needed modules (DT_NEEDED from `/app0/sce_module`) are therefore loaded
by the same functions as dlopen-style loads. P3 handles them because it is not scoped to a syscall.
Stock catches them only through the 0xdeb7 poison.

### 3.2 get_self_auth_info (607), SDK version (647/713)

* 607 `0x80ce41f0`: opens the self vnode object (`bdev_strategy_dispatch_sw`), calls
  `selfpager_authmgr_activate_object` (verifyHeader, site 3), then
  `selfpager_authmgr_query_forward` -> `sceSblAuthMgrIsLoadable` -> site 2, then copies authinfo
  out, then finalize (site 1) **[V]**.
* 647 / 713: `sceKernelCopyinstr_mp1Query` 0x80ce5d40 -> `selfpager_authmgr_activate_object` plus a
  segment read for the SCE proc param. That reaches sites 3/4/5 and finalize **[V callee set; I order]**.
* fself5 Blue Prince launch (`klogtail/fself5launch_klog.txt.cumulative`, from line ~1036150) **[V]**:
  ShellCore's pre-spawn probe is `ev 3180 verify swapped`, `3182 loadable emulated`,
  `3183 finalize return`. That is the 607 pattern. Inside exec, `3184..3188` is verify, segment, block
  (n=216), finalize, which is the SDK/param read pattern **[I]**. Then `3189..3192`
  (verify/loadable/finalize), then the eboot itself (`3193..3199`: verify, loadable, segment, multi x3).
  All of them were emulated, with `deny=0 native=958` unchanged. No fixup beyond P3 is needed.

### 3.3 The XO decision: 0x8049b7d0 (logs as `sceSblAuthMgrIsPS5Title`; names_apply1.json mislabels it AuthHeader)

Decompile **[V]**:
```
slot = ctx index (<=3); hdr = slot_table[kdata+0x20a4d10 + 0x60*i + 0x38]
w = *(u32*)(hdr+8)
xo = ((w>>8)&0xf) + ((w>>20)&0xf00) - 0x101 <= 1          // PS5 app-type header
if xo && 1 <= list.count <= 200:                           // list = kdata+0x20a4690
    paid = *(u64*)align16(elf + 0x40 + 56*e_phnum)         // SELF extended info +0 (PAID)
    if paid in list.paid[0..count): xo = 0                 // "xo_fallback_list_contains_paid"
```
* Callers: the wire gate 0x8083be50 (`vm_fault_wire_range`) and the pager wrapper 0x8083a490. The
  list global is used only by IsPS5Title and its filler 0x8049b070 (-> `SmGetXOFallbackList`
  0x80542070, cmd 0x700, 0x648-byte copy = 8 + 200*8, site 11 under `auth sm sx`) **[V]**.
* mini-syscore header dword+8 = `0x10000301` (3 + 0x100 = 0x103), so it is not XO **[V]**.
* 14.00 .data dump, file offset = kdata offset + 8: kdata+0x20a4690 holds count=10 followed by 10
  PAIDs (`0x4400001084c21638`, `0x4500001084c21638`, ... `0x4500001084d85a49`) **[V]**. The list sits
  0x48 above `auth sm sx` (kdata+0x20a4648, whose name pointers also match in the dump).

## 4. Authinfo / PAID checks for a fake prx

* `prx_resolve_load_path_policy` 0x80595a10 (called with the IsLoadable2 authinfo): PS4-ABI processes
  (proc+0xc81 == 0) use authinfo byte 7 (PAID top byte) low nibble 4..7 / 1 plus system lib path rules
  (libc.sprx, libSceFios2.sprx). PS5 processes use only path prefixes (`/system/`, `/system_ex/`,
  `common/lib/libc.sprx`, sandbox root). The result is compared with the proc budget (`proc+0x5d0`).
  On mismatch the object is deactivated and the path is re-resolved (budget 2), so a wrong PAID makes
  the load fail or resolve elsewhere. It cannot hang. P3 and stock feed the same authinfo (the FSELF
  header's own authinfo, else the kstuff default), so the outcome is identical **[V]**.
* `prx_segment_mode_flags` 0x80596ae0 panics (`prx_unknown_2mb_mode_panic`) only for a mode argument
  above 3, and that argument comes from the 2 MB mode configuration, not from authinfo **[V]**.
* `prx_xo_rx_transition_check` 0x80596b50 only maps PF_X-only segments to XO or RX protection, with
  debug prints behind dipsw 226 **[V]**.

## 5. aslr_fix and the wire flag (stock, execve-only)

* `aslr_fix_start` 14.22 0x8059869a is the ASLR arm of `exec_self_imgact` for e_type 0xfe10.
  `aslr_fix_end` (0x8059868c) stores 0x400000 into `[[rbp-0x58]+0x30]` **[V]**. On no-TF, fself eboots
  keep ASLR. Katamari runs under no-TF P3 with ASLR, so ASLR is not a blocker **[V log]**. Emulating
  the skip would need a code redirect (DR) or poisoning the getter slots `[rbp-0x48]/[rbp-0x50]`. Not done.
* `fix_app_wire_flag` writes `appinfo+0x140 |= 0x100` for fw >= 0x900 (`syscall_fixes.c`). The 14.22
  consumer `application_on_exec_switched_vmspace` (eventhandler registered by 0x80c12b70, body
  0x80c12bb0) reads `mov rbx,[rsi+0x578]` and then `mov ecx,[rbx+0x150]; shr ecx,6` into `vmspace+0x244`
  bit 4 **[V]**. So stock kstuff on 14.22 sets the wrong field, and its wire fix is a no-op on 14.x
  [I for 14.00: same handler assumed]. Natively the bit is set by `sysctl_fgc_memory...` 0x80c0ae50
  from the app memory category (`or byte [appinfo+0x151],1`). Fpkg and retail get the same category,
  so that path is not FSELF-specific. With bit 4, `exec_self_imgact` 0x805982d6 sets `vm_map+0x1ca |= 5`
  (wire future), `rtld_load_shared_object` and `self_load_section_validate_segment` wire module
  segments **[V]**. Blue Prince (196 multi-loads at exec) and Katamari (223) show the same exec-time
  wiring pattern **[V log]**.
* Not implemented: the stock fix is ineffective on 14.x, and the native category already decides wiring.

## 6. mprotect max_prot skip (stock, every process)

The no-TF build does not hook mprotect for games. An mprotect beyond `max_prot` returns EACCES in user
space, which can at most crash the game process. It cannot hang the console, and the module loader
does not use it (relro and text protection changes are kernel-internal via `vm_map_protect`).
Not implemented. A UELF S+D variant (widen `entry+0x66` before the real call, like
`kstuff_widen_max_prot`) is possible if a game needs it. It would add an int3 round trip to every
mprotect in the system.

## 7. Implemented: `KSTUFF_FSELF_P3_NOXO`

`src/uelf/fself.c` `fself_p3_deny_xo()`. It is called from `fself_p3_verify_header` for every header
P3 classifies as FSELF, before the mini-syscore swap, while UELF holds `auth sm sx`:

1. Read header dword+8 (`w`), `n_entries` (+24), `e_phnum` (elf+0x38), and the PAID at
   `align16(elf+0x40+56*phnum)`, exactly as IsPS5Title does. Every read is bounds-checked against the
   header size.
2. If `w` is XO-capable: `xo_eligible++`. Read the list at `lock + 0x48`. Count > 200 sets fail bit
   0x800. If the PAID is already present: `xo_present++`. Otherwise write `paid[count]`, then
   `count+1`; on success `xo_listed++`, on a full list or write error fail bit 0x800.
3. Trace event `verify xo`: id = PAID low 32 bits, n = list count afterwards (65535 = header not
   XO-capable or list unusable), v = `w`.

Effect: IsPS5Title (0x8049b7d0) returns 0 for every XO-capable FSELF, so the module or eboot takes the plaintext
pager route that P3 emulates. Sites 9/10 never see an FSELF load. Both writers of the list (SAMU
refresh at site 11, and us) run under `auth sm sx`. The PAID is stored before the count covers it, so
the lock-free reader never sees an unwritten slot. A SAMU refresh (boot/resume) drops our entries; the
next verifyHeader of that file re-adds them.

Relay: `DIAG P3 relay start (deny=0 noxo=1 ...)`, the extra outcome name `xo`, and under NOXO a line
`DIAG P3 xo eligible= listed= present=` printed with each `fself` line once `eligible > 0`.

Default builds: `KSTUFF_FSELF_P3_NOXO ?= 0`. With the flag off, no code runs; the shared-area struct gains three
counters, the relay start line prints `noxo=0`, and the `fself` line change detector also watches the
(always zero) counters. P2-only and default-P3 builds compile **[V]**.

## 8. Expected log signature (Blue Prince, kstuff_1400_prxpath.elf)

Every FSELF verifyHeader now produces two trace lines, the `xo` line first:
```
DIAG P3 ev N   t=..  verify xo      id=<paid lo32> n=65535 v=0x<w>   # not XO-capable: unchanged behaviour
DIAG P3 ev N+1 t=..  verify swapped id=0 n=0 v=0xa70
```
* Katamari (all FSELF headers 0x101): every `xo` line is `id=2 n=65535 v=0x101`, no `DIAG P3 xo`
  status line appears, and the behaviour equals fself7.
* Blue Prince eboot, the pre-spawn probes and the PS4-magic modules: `verify xo id=2 n=65535 v=0x101`.
* Blue Prince XO-capable modules (PS5Util and the three fakelib libs; `verify swapped` v = header
  0x530 + meta 0x510 = 0xa40 [I, by analogy with 0x560+0x510 = 0xa70 for the eboot]), first one:
  ```
  DIAG P3 ev N   verify xo      id=2 n=11 v=0x10000101
  DIAG P3 ev N+1 verify swapped id=0 n=0 v=0xa40
  DIAG P3 xo eligible=1 listed=1 present=0
  ```
  The other three share PAID `0x3100000000000002`: `n=11`, and `present` counts up (expected final
  `eligible=4 listed=1 present=3`, more if a file is verified again). Their loads then show as ordinary
  `segment`/`block`/`multi emulated` events. No `[XO] reserve-memory`, `pin-exec` or `load-area-map`
  stats should appear for that process. If they do, the list write did not take effect; check
  `last_fail`.
* Success: Blue Prince gets past the GFX queue lines and stays up. Because those modules load after
  exec, the lines above may only reach the ring after the relay resumes (suspend the game). If the
  console still hangs, `/data/kstuff_p3.log` should already hold the `n=11` line when any of them was
  verified before the relay stalled.
* Failure: `last_fail` has bit `0x800` (list count > 200, list full, or a read/write fault), and
  `n=65535` on an eligible header (`eligible` > `listed + present`).
* Module loads after the game takes focus are not visible, because the userland status loop stalls.
  Those started during exec or before focus show up in the ring.

## 9. Risks

* Writes kernel .bss only for XO-capable FSELF headers. The list is at a verified 14.00 location with
  the verified layout, the count is capped at the kernel's own 200, and writes go through the same DMEM
  path as every other P3 write.
* A retail (signed) copy of a title whose fself was loaded in the same boot also loses XO. It then
  takes the non-XO route, which the kernel supports for listed PAIDs.
* Two trace events per FSELF verify instead of one. The 128-slot ring can lose events faster during
  bursts (`trace lost` line).
* Not covered: an object already activated, then a SAMU list refresh (rest mode resume), then a page-in
  without a new verifyHeader. It could take the XO route until the next verify **[I]**.

## 10. Open

* Not proven on console that the XO route is what hangs. The differential (Blue Prince: four
  XO-capable FSELF modules, Katamari: none) and the static path make it the leading hypothesis. The
  prxpath run tests it directly.
* Which of the two failure modes kills the console (CPU write into the load area vs SAMU pin of an
  unverified context) is unknown. With NOXO both are avoided.
* The 14.00 `.text` for IsPS5Title and the wire handler is unreadable; the 14.22 logic is assumed.
* Suggested follow-up for Main: if the prxpath run boots Blue Prince, make `KSTUFF_FSELF_P3_NOXO`
  the P3 default.
