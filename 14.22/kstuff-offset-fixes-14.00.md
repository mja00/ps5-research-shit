# kstuff 14.00 offset fixes — verified corrections + crash localization

**Date:** 2026-12-20 · Loader-driven kstuff FPKG bring-up. Crash was the first `r0gdb_kmalloc`
(H2a prints, H2b never) in `core_main.c`'s kmalloc loop. Localized offline + via live klog.

## Method: .text is byte-identical 14.00==14.22 → every .text offset must be delta=0

Delta histogram of all negative (.text) offsets in `offsets/14_00.h` vs `14_22.h`:
- **Majority delta = 0x0 (21 offsets)** incl. doreti_iret, copyin, copyout, cpu_switch, dr2gpr_start,
  gpr2dr_1/2_start, rdmsr_start, wrmsr_ret — these are CORRECT (and r0gdb_init/kekcall use them, so proven).
- **37 outliers with nonzero delta = wrong 14.00 values** (independently mis-sourced).
- CAUTION: clustered deltas (-0x360 ×12 decrypt/sceSbl fns, -0x420 ×3 fpkg, -0x2a50 ×2) COULD be
  genuine regional shifts, not sourcing errors — a 14.22-only proxy can't disprove that. FPKG offsets
  also bail gracefully (memcmp-validated), so they don't panic. Only fix verified exec-path singletons.

## Verified fixes applied to offsets/14_00.h (rizin-confirmed against 14.22 proxy)

kdata_base (proxy, unslid) = 0xffffffff80ef0000 (end of .text). corrected addr = kdata_base + DEF.

| offset | was (14.00) | fixed to | proxy disasm at fixed addr |
|---|---|---|---|
| malloc | -0xbeb40 | **-0xbb430** | `push rbp; mov rbp,rsp; push r15...` (prologue) ✓ |
| mov_rax_cr3 | -0x3ef421 | **-0x3edd51** | `mov rax, cr3; mov cr3, rax` ✓ |
| syscall_after | -0x8f79fa | **-0x8f758a** | `mov r12d, eax; test eax,0x1000000` (syscall epilogue) ✓ |
| syscall_before | -0x8f7a1c | **-0x8f75ac** | `cmp r13,0x3a5; call r12` (syscall dispatch) ✓ |

The old malloc (-0xbeb40) pointed at `invalid; rorx...` (mid-instruction garbage) — that was the
original H2a panic (first r0gdb_kmalloc jumps into garbage).

## Crash STILL at H2a after the malloc fix → it's NOT malloc, it's earlier

Fired fixed build: H2 shows `malloc=...851b4bd0` (offset -0xbb430 confirmed live) but STILL panics at H2a.
The first `r0gdb_kfncall` runs `r0gdb_instrument(0)` → `r0gdb_trace` → `r0gdb_setup` (IDT-handler install +
first trace) BEFORE malloc is ever called. All .text offsets in that path verified correct
(doreti_iret=iretq, add_rsp_iret=`add rsp,0xe8;iretq`, dr2gpr/gpr2dr=dr moves, rdmsr/wrmsr correct).

### .data offsets in the path (14_00 vs 14_22)
Only **sysents/sysents_ps4 differ** (-0x120); idt, tss_array, gdt_array, pcpu_array, M_something, allproc
are all delta=0 (identical). idt+tss already proven (TSS read ok, IDT int1/3/13 read ok pre-H2).
A wrong `sysents` would NOT panic (trace just wouldn't match getpid → H2b prints ans=0). So sysents
is not the panic cause.

**Conclusion:** the panic is in r0gdb's trace-setup MECHANISM (first IDT-int1-handler install +
single-step trace), not a simple offset — every offset in the path is verified. Possibly a 14.00
mitigation (CFI) or kernel-structure layout difference in the single-step/debug-register path.
Note: `run_in_kernel` (via r0gdb_read_cr3) is used at core_main.c:314/427 and may already work pre-H2,
which would narrow it to the TRACE-specific (int1 single-step) machinery.

## Staged diag builds (elfldr-bootstrap/)
- `kstuff_1400_h2diag.elf` — offset fixes + H1/H2/H2a/H2b/H2loop/H3 markers (coarse).
- `kstuff_1400_kfdiag.elf` — + finer r0gdb markers: SET_OK (setup done) → TRC_SETUP_OK → TRC_MSR_OK
  (first run_in_kernel) → KF_INSTR_OK (instrument+trace returned) → H2b. Next fire pinpoints the sub-step.

## Next steps
1. (non-destructive) dump .data via `elfldr-bootstrap/DUMP-KERNEL.sh` (kdump v2, 24MB from DATA_BASE,
   safe kernel_copyout) → verify sysents/gdt/pcpu against real 14.00 .data. Keeps the loader.
2. Fire `kstuff_1400_kfdiag.elf` → read which marker is last:
   - no SET_OK → crash installing IDT gates (r0gdb_setup).
   - SET_OK, no TRC_MSR_OK → crash in first run_in_kernel.
   - TRC_MSR_OK, no KF_INSTR_OK → crash in the single-step trace of getpid (the int1 path).
   - KF_INSTR_OK, no H2b → crash capturing the fncall return.
3. Fix the pinpointed mechanism/offset; rebuild; retest.

## klog capture
recv_klog.py on :9099 (klogtail.c sends to 192.168.48.64:9099). Sequence: start recv, send
klogtail.elf (safe streamer), then fire the kstuff diag. Last klog line before reboot = failing step.

## .data dump verification (non-destructive, 50MB from kdata_base=0xffffffffe04c0000)

Dumped via DUMP-KERNEL.sh (kdump SPAN bumped to 0x3200000). Base confirmed aligned: real sysent
tables sit exactly at the DEF offsets (entry narg pattern exit=1,fork=0,read=3,write=3,open=3,
close=1,wait4=4 matches FreeBSD at kd+0x1b1fa8 native and kd+0x1ba838). So **sysents is correct**.

Descriptor tables (idt 0x2f04300, tss 0x2f07000, gdt 0x2f05600, pcpu 0x2f18f80) read 0xff in the
dump — a kdump copyout limitation for that mapping, NOT a base mismatch (low offsets aligned). But
idt+tss are already verified via live pre-H2 reads (int1/3/13 ok, TSS read ok), and gdt/pcpu are
delta=0 (same cluster). So every verifiable crash-path offset is CORRECT.

## VERDICT: crash is a mechanism issue, not an offset

All .text offsets (proxy-verified) and all verifiable .data offsets (dump + live reads) in the first
r0gdb_kfncall path are correct. The H2a panic is therefore in r0gdb's trace-setup MECHANISM — the
first IDT-int1-handler install + single-step trace of getpid, first exercised here — likely a 14.00
kernel difference (CFI / int1 path / debug-register handling), not a bad offset.

Decisive localization = fire kstuff_1400_kfdiag.elf (markers SET_OK -> TRC_SETUP_OK -> TRC_MSR_OK ->
KF_INSTR_OK -> H2b). This PANICS the console (loses elfldr + HEN). Last marker printed = failing step.

## kfdiag fire result (2026-12-20): crash is the FIRST run_in_kernel

Marker trail (klog):
```
H1 past-fwver ✓
H2 kmalloc loop start ✓ (malloc=...e0404bd0 = corrected -0xbb430, live)
H2a calling first r0gdb_kmalloc ✓
SET_OK r0gdb_setup done (idt gates installed) ✓   <- setup fully works
TRC_SETUP_OK calling first run_in_kernel (wrmsr MSR_SF_MASK)   <- LAST LINE, panic
(TRC_MSR_OK never printed)
```

**The panic is in the first `run_in_kernel`** (`r0gdb_rdmsr/wrmsr(MSR_SF_MASK)` in r0gdb_trace).

### Mechanism (r0run.asm)
run_in_kernel plants a kframe/uretframe then does **`int 9`** -> the IDT gate r0gdb_setup installed
at idt+9*16 (handler = add_rsp_iret, IST 3) -> `add rsp,0xe8; iret` into the kframe rip (rdmsr_start).
ret2trace/kmemcpy similarly use `int 9` / `int 179`.

### Ruled out
- All offsets verified correct (.text via proxy, .data via dump+live reads). malloc/syscall_*/mov_rax_cr3
  fixed and confirmed live. rdmsr_start/wrmsr_ret gadgets verified (`rdmsr;shl` / `wrmsr;ret`).
- NOT SMAP: r0gdb's kmalloc (r0gdb.c:111) is a KERNEL allocator (IPV6_RTHDR spray), so gadget/IST
  stacks are kernel memory, not user. r0gdb_setup (which uses this kmalloc) succeeded (SET_OK).
- NOT r0gdb_setup (SET_OK printed: gadget stacks, IDT gates, TSS all OK, incl. pcpu_array active-CPU).

### The real wall
r0gdb's core int9-based kernel-execution primitive fails on its FIRST use on 14.00. Never exercised
before H2 (earlier steps are pipe R/W + kekcall). Works on 10.x-13.x (headers exist). So 14.00 changed
the interrupt/IST/CFI path this mechanism relies on. Candidate causes to investigate next session:
1. 14.00 kernel CFI on the iret/interrupt-return target (kcfi added at fw 2.00 per core_main comment).
2. Vector 9 / IST 3 now used by 14.00 (hijacking a live vector/IST breaks the kernel).
3. The `add rsp,0xe8` offset assumes a 14.00 interrupt-frame layout that changed.
Needs live testing (each costs a loader). Suggest instrumenting r0run.asm / testing an alternate
unused vector, or comparing 14.00 vs 13.x IDT/interrupt handling in the kernel dump.

### Durable artifacts
- offsets/14_00.h: 4 verified fixes committed to source (malloc -0xbb430, mov_rax_cr3 -0x3edd51,
  syscall_after -0x8f758a, syscall_before -0x8f75ac).
- dumps/14.00/kernel_14.00.bin: 50MB real .data (base 0xffffffffe04c0000).
- elfldr-bootstrap/kstuff_1400_{h2diag,kfdiag}.elf: instrumented diag builds.
