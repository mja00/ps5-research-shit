# HV (14.22) NPTXO protocol machine has NO guest-CPL check — candidate userland→HV surface

> **UPDATE 2026-12-09 (decisive #2 check): NPT target is VALIDATED — not an arbitrary primitive.**
> Both remap ops (`sub_40540` lines 225/310/444; `sub_38120` lines 157-158) range-check the
> host-physical target: `reject if target < qword_57180+0x200000 || target > qword_57180+0x3600000`
> (a fixed ~52MB HV-managed window), plus canonical (`>=0x800000000000`) and PTE-value
> (`<0x100000001`) bounds, at every page-table level. The guest — even with no CPL check — cannot
> map arbitrary host-physical memory. The clean "userland→HV arbitrary R/W" hope is DEFUSED.
> Remaining narrow angle only: the dev-flagged TLB-flush race (`sub_45270`/case 43), confined to
> the sanctioned window and race-based. XO→RW within-window is also blocked by design
> ("Userland NPT XO ... never use RW sequence"). Net: HV NPT surface is well-defended like the
> rest of the 14.x platform.


Binary: `14.22/hypervisor.elf` (475KB, AMD SVM+SEV/SEV-ES,
single RWE seg @VA0, "PS Hypervisor", src `J:/src/svm/{vm,hypercall,vmcb,iommu,npt_xo}.cpp`).
IDB: `~/.omp/agent/idbs/78f7223d...KIMUNAKI_hypervisor_14.22.elf`.

## Why this matters
The hardened kernel syscall/ioctl surface gives no initial kernel R/W (converged audit).
The HV was assumed "post-kernel-exec only" (hypercalls from ring 0). This finding challenges
that: the HV's vmmcall handler has **no guest-CPL check**, so WebKit userland (CPL 3, where we
already have arb R/W + ROP) is a *candidate* caller of HV page-table (NPT/XO) operations —
potentially bypassing the kernel entirely. It is also the XOM seam (the HV's NPT execute-only
is exactly what makes WebKit `.text` unreadable).

## SOLID (directly observed, static)
1. **vmmcall → sub_45DD0, no CPL guard.** Main VMEXIT handler `sub_47EA0`: `case 0x81` (SVM
   VMEXIT_VMMCALL) → `sub_45DD0(a1=v535, a2=v534&1, ...)` (line ~2060). SVM delivers an
   intercepted vmmcall VMEXIT from ANY cpl; hardware does not gate by CPL. The guest CPL
   (VMCB save +0xCB) is only READ for a debug register-dump (`aCplX`, sub_3BED0 logger), never
   as a guard. Full-function scans of `sub_45DD0` and `sub_46C70` contain **zero**
   `+203`/`0xCB`/`cpl` tokens.
2. **sub_45DD0 = NPTXO userland execute-only load protocol state machine.** Switch on
   `*(v8+1528)` (v8=*(a1+8)=VM struct). Cases 4..45 call NPT/IOMMU/XO handlers. Notable:
   - case 20 → reads guest regs via `sub_44C70(a1,3/1/2)` (reg3=num, reg1/2=args) → `sub_46C70`.
   - case 43 → `byte_62AE4 = 1; sub_45270(...)` (NPTXO load_area_unmap; the dev-flagged TLB seam).
   - case 45 → `byte_62AE4 = 1; ...` (other NPTXO load_area; lockdown).
   - case 27/28 → sub_47880/47980 (guest-reg driven; gated by `qword_63200+36 &0x20` / `+56 &1`).
   `sub_44C70` = guest-reg reader (bounds reg<0x11; GPRs @ a1+8*n+16; special 4→+1496, 16→+1400).
3. **sub_46C70 = NPT/XO page-table hypercall core.** Resolves guest `a2` (hcall num) via a C++
   vtable method call, then does NPT remap + IOMMU update + per-CPU TLB flush
   (sub_40540/sub_38120; per-CPU sync spin on `qword_62B40..62BB8 +16`; strings DumpNpt,
   PageTableHash, IommuF). **Guest regs 1,2 (a3,a4) flow as address args into the NPT ops.**
4. **Gating is NOT privilege.** `sub_46C70`: `if (a2>0x3F) reject;` then if `byte_62AE4==1`
   (lockdown): require `a2<=0x29` AND `_bittest64(0x3E1E0040000, a2)` — whitelist
   `{18,33,34,35,36,41,42,43,44,45}`. `byte_62AE4` init = 0 in image; set to 1 by sub_45DD0
   cases 43/45 (the NPTXO load_area ops) — i.e. once userland XO is set up at app-load the HV
   locks to the whitelist = steady state. The outer sub_45DD0 major-selector switch is NOT
   whitelist-gated; only the sub_46C70 sub-hypercalls are.
5. **Dev-flagged bug in-surface.** Strings in sub_45270 / neighbors: "load_area_unmap: Previous
   NPTXO HVCALL forgets to flush TLBs", "failed to mark TLB st", "invalid args to
   load_area_unmap", "Userland NPT XO for SDK 14.00 never use RW sequence". A stale-TLB after an
   XO remap could leave an execute-only page readable/writable, or desync NPT.

## OPEN (needed before this is an exploit path)
- **State-machine semantics.** `*(v8+1528)` is used as both protocol-step (sub_45DD0 switch) and
  status (handlers write result codes -16/-12/-22/0 to +1528, e.g. sub_426A0 line 332). Unclear
  whether userland can DRIVE the machine to a chosen step (clean hypercall invocation) or only
  PERTURB the kernel's in-progress NPTXO protocol (state-confusion / race). This is the crux and
  needs full reversal of the step transitions + the initial/reset state.
- **NPT address validation.** Do sub_40540/sub_38120 let the guest map an ARBITRARY host-physical
  target (= arbitrary phys R/W) or is the target range-checked? Determines primitive strength.
- **Practical trigger.** Executing `vmmcall` (0F 01 D9) from userland needs those 3 bytes in a
  userland-executable page. Userland libs don't normally contain vmmcall → likely need a JIT
  immediate spray (JS constant 0xD9010F → bytes land in a JIT region → jump mid-instruction).
  Requires assessing JSC constant-blinding on 14.00.
- **On-console test is risky.** A bad hypercall / NPT op can panic the HV → console POWERS OFF
  (physical restart). Must prove userland dispatch with a benign/observable step first.

## Next steps (static-first, no console risk)
1. Reverse the sub_45DD0 step-transition graph + initial state: can userland reach case 20 (or
   case 43/45) independent of the kernel's protocol position?
2. Audit sub_40540/sub_38120 for host-physical target validation.
3. Audit sub_45270 (case 43) TLB-flush ordering vs the dev warning: is there a window where an XO
   page is mapped RW and the TLB isn't flushed (readable stale translation)?
4. Only then: JIT-immediate vmmcall feasibility + a benign on-console probe.
