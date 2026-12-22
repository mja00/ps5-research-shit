# kstuff 14.00: the first run_in_kernel wall is #DB, not int9 (RIK probe, 2026-12-20)

## Probe
`elfldr-bootstrap/kstuff_1400_rik.elf` (sha256 1f665030...dc8b), built with
`make FPKG_FW_14_PLUS=1 KSTUFF_RIK_PROBE=1` (new Makefile flag; `r0gdb_rik_probe()` in r0gdb.c,
early-return hook in core_main before H2). Steps, each klog-flushed:

| Step | What runs in kernel | Result |
|---|---|---|
| RIK0 | r0gdb_setup (IDT 1/9/179 gates, TSS IST3/4/6) | OK |
| RIK1 | `int 9` → IST3 → add_rsp_iret → tframe → doreti iretq → kframe rip=doreti_iret, rsp=uretframe, **no TF** → straight back to user | **OK** |
| RIK2 | same, rip=`cli` (doreti_iret-11), rflags=0x102 (**TF**) → expect #DB via vec1/IST4 back to user | **PANIC** (last line = RIK1) |
| RIK3-6 | cr3 / rdmsr / wrmsr / restore | not reached |

Klog: `elfldr-bootstrap/klogtail/rik_klog.txt`. Live values: kstack=0xffffff8001f0bfc8,
kframe=0xffffdf2b00a651c8, uretframe=0xffffdf2b00a652b0, iret=0xffffffffcfc7f76d.

## Conclusion
- int9 → arbitrary kernel RIP/RSP with IF=0 **works on 14.00** (r0gdb_setup, the IDT/TSS offsets,
  add_rsp_iret and doreti_iret are all correct).
- A **CPL0 TF single-step #DB never comes back**. RIK1 and RIK2 are mechanically identical
  (same handler, same frame layout; only vector 1/IST4 vs vector 9/IST3 and the #DB itself), and
  `cli` cannot fault at CPL0. So the kernel-mode #DB is the wall, and MSR_SF_MASK was never reached.
- CORRECTED by `swarm-hv-db-semantics.md`: on retail the HV rewrites a CPL0 #DB into an injected #SX
  (vector 30, error -22); guest DR writes get the same #SX and are not performed. The text below is
  the original (wrong) dev-mode reading.
- [INFERENCE] Cause is the hypervisor: the 14.22 HV (`hypervisor.elf`) VMEXIT handler case 0x41
  (#DB) belongs to an "NMI emulation" feature (gated by `qword_63200+0x24 & 0x20`,
  `+0x38 & 1`); it logs `[#DB] RIP = %lx ... NMI emu state %d`, clears event injection and, unless
  its own trace latch == 2, resumes the guest **without reflecting the #DB**. The guest keeps TF,
  the next iretq at doreti runs on kstack garbage, and the kernel panics. The intercept bits
  `or dword [vmcb+8], 0x227842` (#DB|#UD|#NP|#SS|#GP|#PF|#AC|#CP) are at HV 0x44f5c. Not verified
  that #DB is intercepted by default on 14.00 (no 14.00 HV image).

## Impact
Everything in r0gdb that relies on TF/#DB is dead on 14.00: `run_in_kernel` result capture,
r0gdb_rdmsr/wrmsr/read_cr3, r0gdb_trace, r0gdb_instrument, r0gdb_kfncall/kmalloc (getpid trace).
kstuff's **runtime** also installs its own int1 handler (core_main.c ~1894, `INT1_IST_INDEX`); if
kernel #DB is swallowed, its debug-register hooks are dead too. int13 (#GP) hooks are unaffected
by this finding.

## Way forward (no #DB)
RIK1 already proves a kernel-exec primitive: int9 → iretq to chosen RIP with chosen RSP. Return to
user via ROP instead of #DB: put `doreti_iret` at `[rsp]` followed by the uretframe, and GPRs
survive the iretq so `.int1_return` still captures results. E.g. wrmsr: rip=wrmsr_ret
(`wrmsr; ret`), rsp=uretframe-8 with `[uretframe-8]=doreti_iret`. Kernel function calls (malloc)
need kernel GS (swapgs gadget) and a real stack; `cli; swapgs; add rsp,0xe8; iretq` at
doreti_iret-11 is a ready-made "swap back + return to user" tail.
## Fire 2 (kstuff_1400_rik2.elf, klog `klogtail/rik2_klog.txt`): ROP return WORKS
- RIK2 `ret` → `add_rsp_iret` → user, no #DB: **OK** (rax=0x1111 preserved).
- RIK3 `set_user_gsbase(pcpu)` (cpu=6, pcpu curthread == our thread): **OK**.
- RIK4 same ROP return with kernel GS: **OK**.
- RIK5 `malloc(0x100, M_ip6opt, M_NOWAIT)` with rsp on the old IST4 stack (kstack-0x800), IF=0: **PANIC**.
- M_something (0x153db90) checked in the dump: real `malloc_type` "ip6opt", magic 0x3454f8e9.
- Leading suspect [INFERENCE]: FreeBSD #DB IST stacks are one page, so ~2 KB below the chain is
  too shallow for malloc+uma → guard-page double fault. Other candidates: IF=0 for the call,
  stack-bounds checks on a non-td stack.

## Fire 3 (kstuff_1400_rik3.elf, klog `klogtail/rik3_klog.txt`): leaf kfn PANIC → .text is NOT identical
RIK0-4 OK again; RIK5 (a 9-instruction leaf at the 14.22 address) panicked. Cause: **14.00 .text
is not byte-identical to 14.22 above the low entry/exception region.** Upstream headers show it:
everything near doreti/copyin/cpu_switch (~-0xa5f000 and below) matches across 14.00/14.20/14.22,
but malloc is -0xbeb40 / -0xbdc30 / -0xbb430 and every other higher function shifts the same way.
So the earlier "4 offset fixes" (malloc, mov_rax_cr3, syscall_before/after copied from 14.22) were
**wrong**; reverted to upstream 14.00 values. `14.22/kernel.elf` is only a valid .text proxy for
the low entry region. Fire 2's malloc panic was therefore most likely the wrong (14.22) address.

## Fire 4 (kstuff_1400_rik4.elf): KERNEL CALLS WORK, console survived
malloc x2 at upstream -0xbeb40 with the chain at rsp0-0x2000 (rsp0=0xffffff80a4c8fa40) returned
0xffffa01e3fc03e00 / 0xffffa01e3fc02c00; gates restored, loader stayed up.

## ROP port (r0gdb.c, active when fw >= 0x1400)
- `run_in_kernel_rop`: int9 → rip=fn, rsp=chain, [chain]=add_rsp_iret, user iret frame at chain+0xf0.
- `rop_kfncall`: chain at our thread's rsp0-0x2000 (from TSS), user gsbase = our pcpu (set once).
  `r0gdb_kfncall` dispatches to it.
- `r0gdb_read_cr3`: calls savectx at kdata_base-0xa95c0d (entry region, `mov rax,cr0` onward, stores
  cr0..cr4 / FS/GS/KGS/EFER/STAR/LSTAR/SFMASK / gdt/idt into rdi, ret) and reads cr3 at +0x68.
- SFMASK rdmsr/wrmsr skipped in ROP mode (TF never cleared).

## Fire 5 (kstuff_1400_rop.elf, full chain, `klogtail/rop_klog.txt`)
H2 kmalloc loop (384 calls) OK → H6 cr3=0x18b59000 → H7 pml4 256/257 → H8 kelf/uelf for all CPUs →
H9 IDT/TSS runtime hooks installed → PANIC after H9 (no further markers existed).
Known #DB users in the runtime: kelf.asm "fast CR0 enter" single-steps `mov rax,cr0` (rflags 0x102),
and uelf handles intno==1 (DR watchpoints for SELF loading). Those are next suspects.

## Fire 6b (kstuff_1400_rop2.elf via scripts/fire_kstuff.sh, `klogtail/rop2b_klog.txt.cumulative`)
H10 sysent copies (ps4=32496 ps5=35280, jmp_int3=kdata-0xa7e300) → H11 → H12 sysentvec swapped →
own hooked `getppid()` → PANIC (no H13). Unhooked syscalls through the fake tables work (klog after H11).
Cause: KELF's trap path itself single-steps. `main` reads CR3 by TF-stepping `mov rax,cr3`, then
`after_read_cr3` and `after_userspace` write CR3 by TF-stepping `mov cr3,rax` (resumectx), each
expecting a #DB. Every hooked syscall/trap goes through all three → same swallowed #DB.

## KELF no-TF port (`make KSTUFF_KELF_NO_TF=1`, yasm -DKELF_NO_TF)
- read CR3: `savectx` entered at its CR0 read (kdata-0xa95c0d) with rdi=per-KELF `cr3_ctx`; it rets
  into the next chain element.
- write CR3: `resumectx` entered at `mov rax,[rdi+0x68]; mov cr3,rax` (kdata-0xa95a28, 14.22
  0xffffffff8045a5d8): lidt/lldt/ltr from the savectx snapshot (same CPU), DR reload skipped
  (ctx+0x110=0), then rsp=[ctx+0x28], ret into [ctx+0x38]=pop_all_iret = resume the chain at rsp.
  after_userspace takes its continuation from [ist_after_restore_cr3_rsp] so the UELF CR0 hook works.
- pokeq rewritten as memcpy-from-constant (drops the high-region store_rax_rdi from the trap path).
- Still TF-based (not ported): UELF run_gadget users (rdmsr/wrmsr kekcalls, DR install for FSELF,
  CR0/FPU chain for FPKG crypto) and the #DB (intno 1) DR-watchpoint path.
- Fire 7 (`kstuff_1400_notf.elf`, klog `klogtail/notf_klog.txt.cumulative`): H9 → H10 → H11 → PANIC
  before H12. Died earlier than rop2b (which printed H12). Once sysentvec is swapped every process's
  hooked syscalls (mprotect, execve, getppid...) go jmp_int3 → KELF, so the first hooked call from any
  process can win the race. Does not separate "KELF no-TF path broken" from "jmp_int3 (contributed,
  unverified 14.00 offset kdata-0xa7e300) wrong".
- **Fire 8 (`kstuff_1400_notf2.elf`, `klogtail/notf2_klog.txt.cumulative`): NO-TF KELF WORKS.**
  H9a→H9b `SIGTRAP seen=1` (user int3 round trip through KELF/UELF), H12→H13 hooked `getppid`
  returned 82 (jmp_int3 kdata-0xa7e300 is correct), H14 ShellCore sysentvec swapped (pid 58), H15
  crypt #GP poison live, H16 int9/179 closed → PANIC with no further line, inside patch_shellcore
  (35 inline 14.00 ShellCore patches + fpkg hook + power hooks; contributed offsets, unverified) or a
  background process hitting a still-TF path. Fire 7's early death was background-trap timing.
- Fire 9 staged: `kstuff_1400_notf3_noshell.elf` (KSTUFF_DIAG_SKIP_SHELLCORE=1: hooks live, no
  ShellCore patching; separates hook stability from the patch set) then `kstuff_1400_notf3_shell.elf`
  (S1-S6 markers per patch). Before firing: pull `/system/vsh/SceShellCore.elf` over ftpsrv to
  verify the 35 patch sites statically (not in the 12-19 module dump).
- ShellCore 14.00 pulled over ftpsrv (`dumps/14.00/system/vsh/SceShellCore.elf`, sha256 53e74b2c...;
  header comment's 0bedc820... is a different form). All 35 retail patch sites disassemble as the
  expected targets (jcc → jmp, function entries → ret, int3-padding caves, rel32 → clean boundary).
- **Fire 9 (`kstuff_1400_notf3_shell.elf`): died between H13 and H14**, before ShellCore patching.
  Death point moves (H11/H16/H13) = background processes hitting hooks. Every hook except the getppid
  kekcall arms kernel DR breakpoints (`start_syscall_with_dbgregs`: mprotect/mdbg_call fix, fself
  execve/dynlib_load_prx/get_self_auth_info/get_sdk_compiled_version, npdrm ioctl, fpkg
  nmount/unmount) and the crypt #GP handlers clear CR0.TS via the TF CR0 chain. DR hits raise #DB
  too → [INFERENCE] same swallowed #DB. mprotect is called constantly, so the panic is immediate.
  **kstuff's DR-watchpoint design cannot work on 14.00 as is.**
- Fire 10 (`kstuff_1400_safe.elf`, `klogtail/safe_klog.txt.cumulative`): with only the getppid hook,
  **the whole core install ran**: H13 kekcall, H14 ShellCore sysentvec, S1-S2 (remote
  dynlib_get_info_ex via kekcall works), all 35 ShellCore patches written (S3 x35, S4) → PANIC in
  `install_shellcore_fpkg_hook` (remote mmap/mprotect/writes into ShellCore via the REMOTE_SYSCALL
  kekcall). Suspect: kekcall trap paths call `snapshot_current_dbgregs_checked` /
  `install_dbgregs_checked` / `read_dbgregs_checked` (TF gadgets, kekcall.c:107,210,215).
- Old Fire 8 plan: after H9, before any sysent swap, our own user `int3`
  (vector 3 gate is DPL3) → KELF entry → savectx → resumectx to UELF CR3 → UELF ring 3 → back →
  restore CR3 → SIGTRAP to our handler. H9b printed = KELF/UELF round trip works without TF and the
  remaining suspect is jmp_int3; panic after H9a = the KELF no-TF path itself.

## Fire 6 staged (kstuff_1400_rop2.elf)
Adds H10 (sysent copies) → H11 → sysentvec swap (hooks live) → H12 → own hooked `getppid()` (int3 →
kelf → uelf round trip) → H13 → H14 shellcore p_sysent → H15 crypt #GP poison → H16 int9/179 closed.

## Fire 3 staged (kstuff_1400_rik3.elf, not fired yet)
Same RIK0-4, then: RIK5 leaf kfn (0xffffffff8081fc70, reads one global) on the IST chain →
RIK6 critical_enter/critical_exit (gs + curthread writes) → RIK7 log TSS rsp0 → RIK8 malloc x2
with the chain at `rsp0-0x2000` on our own thread's kernel stack. The last line splits
"any kernel call" vs "gs/curthread" vs "stack depth".
