# Hypervisor (14.22 hypervisor.elf)

This covers the static analysis of the PS5 hypervisor image as shipped in 14.22 (`hypervisor.elf`, 475 KB, rizin). It records two lines of work: the NPT/XO load-protocol hypercall path (the "NPTXO" finding), and how the retail hypervisor handles guest #DB and debug-register accesses (the guest #DB semantics). The current verdict is that every claim here is static-only. The NPT path is range-checked, so arbitrary host-physical read/write is not available from it except through a race in the dev-flagged TLB flush. The retail #DB and DR path turns CPL0 #DB and all DR writes into #SX, so DR-based kstuff and hardware breakpoints are dead on 14.xx. The one viable single-step route is TF through the kernel IDT[30] stub, which is itself unverified on console.

## Status

| Finding / approach | Status | Reason |
|---|---|---|
| `vmmcall` (exit 0x81) reaches NPTXO state machine without a CPL check | static only | Read from `sub_45DD0` dispatch; no console test. |
| NPT lockdown whitelist `{18,33,34,35,36,41,42,43,44,45}` | static only | Bitmask decode of `0x3E1E0040000`; not exercised on console. |
| Arbitrary host-physical R/W through NPT targets | superseded | Range check to `qword_57180` HV window (~52 MB) found in `sub_40540` and `sub_38120`. Earlier hope of general R/W is withdrawn. |
| XO to RW transition inside the HV window | dead (by design) | Blocked; string "Userland NPT XO for SDK 14.00 never use RW sequence" in the image. |
| Race in dev-flagged TLB flush (`sub_45270`, case 43) | open | Race-based, inside the window; no console test. |
| Guest CPL3 #DB reflected to guest as vector 1 (retail R0) | static only | Read from dispatch at `0x48608`; consistent with the retail path. |
| Guest CPL0 #DB rewritten to #SX (retail R1) | static only | Via `0x44dc0`; EVENTINJ `0x80000b1e`; matches the observation in `kstuff-rik-probe-result.md` that TF/DR at CPL0 does not work on console. |
| All guest DR writes become #SX (EC -22), DR not written | static only | Exit 0x30-0x3f path at `0x48345`; DR reads not intercepted. |
| DR-breakpoint #DB at CPL0 | dead | Retail #DB rewrite plus DR write trapping; no viable path. |
| Native vector-1 #DB at CPL0 | dead | Rewritten to #SX by R1. |
| TF single-step at CPL0 through kernel IDT[30] stub | open | Only viable route; `[INFERENCE]` that the RIK2 TF wall is a #DB delivered as vector 30. Needs on-console check. |
| Dev-mode swallow path (`0x48623`) | static only, dev-only | Clears VMCB clean bits and sets TLB control `+0x5c = 7`; no EVENTINJ write. Retail not affected. |
| 14.00 HV has the same behaviour | open | `[INFERENCE]` only; no 14.00 hypervisor image in the sources. |

## Confirmed facts

All values below are from the 14.22 `hypervisor.elf` static analysis. Nothing here is confirmed on a 14.00 console. Labels "static only" apply to every row.

### NPTXO load-protocol path

| Item | Value | Source note |
|---|---|---|
| Hypercall entry | `vmmcall`, exit 0x81 | routes to `sub_45DD0` |
| CPL check before NPTXO dispatch | none | CPL is read at VMCB save +0xCB only for a debug dump (`aCplX`, `sub_3BED0`) |
| State variable | `*(v8+1528)` | used as both step and status; cases 43 and 45 set `byte_62AE4 = 1` |
| Lockdown flag | `byte_62AE4` (`0x62AE4`) | `1` = lockdown |
| Hypercall core | `sub_46C70` | rejects `a2 > 0x3F`; in lockdown requires `a2 <= 0x29` |
| Lockdown whitelist test | `_bittest64(0x3E1E0040000, a2)` | whitelist `{18,33,34,35,36,41,42,43,44,45}` |
| NPT target range check | `sub_40540` (lines 225, 310, 444), `sub_38120` (lines 157-158) | reject targets outside `qword_57180+0x200000 … qword_57180+0x3600000` |
| HV window size | `0x3600000 - 0x200000` = `0x3400000` (~52 MB) | derived from the bounds above |
| Race surface | `sub_45270` (case 43, TLB flush) | dev-flagged; inside the window |
| Static string | "Userland NPT XO for SDK 14.00 never use RW sequence" | design statement in image |

Practical trigger: a `vmmcall` needs a JIT-immediate encoding (`0F 01 D9`). An on-console probe risks an HV panic, which powers the console off.

### Guest #DB and debug-register path

| Item | Value | Source note |
|---|---|---|
| VMEXIT dispatch loop | `0x47ea0` | |
| Exit 0x41 (#DB) handler | `0x48608` | gate qword at `0x63200` |
| Dev-mode test | byte `+0x24` bit `0x20` set AND byte `+0x38` bit 0 clear | `0x63200` gate |
| DR write exits | 0x30-0x3f, handler `0x48345` | all become #SX |
| Exit 0x5e (#SX) handler | `0x48957` | base bitmap bit 30 also intercepted |
| Exit 0x74 (IRET) handler | `0x485d9` | |
| EVENTINJ write (vector 1 reflect, CPL3 #DB) | `[vmcb+0xa8]` at `0x4838a`, `ecx = 0x80000301` | retail R0 |
| CPL0 #DB rewrite | `0x44dc0`, EVENTINJ `0x80000b1e` | vector 0x1e (#SX), EC `0xffffffea` (-22) |
| DR intercept creation | descriptor `0x67dc0` (file `0x68dc0`) | set at VM creation |
| Retail DR patch (DR write word) | `0x4b050`, value `0xffff` | |
| Retail exception-bitmap patch | `0x4ba50`, sets bit 1 | |
| Kernel IDT[30] gate (14.00 dump, not 14.22) | selector `0x20`, IST 5, type `0x8e`, handler `0xffffffffdfa39288` | 16-byte gates; read at `kdata+0x2f04300` |

### Cheap on-console checks suggested by the source (not run)

1. Install a logging stub at IDT[30]. Execute RIK2 TF at cli. Expect vector 30, EC `0xffffffea`, with TF and DR6.BS set.
2. Execute `mov dr7` and expect #SX at RIP with no TF.

Risk: HV also intercepts #SX (exit 0x5e). Whether injected events are re-intercepted is `[INFERENCE per AMD APM]`.

## Dead ends

- **Arbitrary host-physical R/W through NPT.** Targets are range-checked (`sub_40540`, `sub_38120`) to the HV window. Ruled out by static reading (superseded hope).
- **XO to RW inside the HV window.** Blocked by design per the image string. Dead.
- **Hardware breakpoints (DR) at CPL0.** Every DR write becomes #SX with EC -22 and the DR is not written. Dead on retail.
- **Native vector-1 #DB at CPL0.** Rewritten to #SX by `0x44dc0`. Dead on retail.
- **Relying on the dev-mode swallow path.** It needs dev-mode flags (`+0x24` bit 0x20 set, `+0x38` bit 0 clear), which retail does not have. Not a retail route.
- **Treating `kstuff-rik-probe-result.md`'s case 0x41 as a source of EVENTINJ clears.** That doc says its case 0x41 does not clear EVENTINJ. The swallow path that clears clean bits and sets `+0x5c = 7` is dev-only and does not change that retail claim.

## Open questions

1. Is the RIK2 TF wall a #DB delivered as vector 30 to kernel IDT[30]? `[INFERENCE]`. Needs the on-console IDT[30] logging check above.
2. Does the 14.00 hypervisor behave the same as 14.22 for the #DB and DR paths? Only the 14.22 image is analysed. `[INFERENCE]` only.
3. Does the TLB-flush race in `sub_45270` (case 43) give a usable window inside the HV range? Not analysed beyond the race surface.
4. Practical use of `+1528` as both step and status: unresolved from static reading.
5. Are injected #SX events re-intercepted by the HV (exit 0x5e)? `[INFERENCE per AMD APM]`, not confirmed.
6. Any on-console probe of the NPTXO path risks an HV panic. Safe probing procedure not yet defined.

## Sources

Git paths: `git show d2b502e:14.22/<name>`. Confirmed with `git ls-tree -r --name-only d2b502e`.

- `finding-hv-nptxo-no-cpl-check.md` (`14.22/finding-hv-nptxo-no-cpl-check.md`): NPTXO state machine, `vmmcall` path with no CPL check, lockdown whitelist, NPT range check and its 2026-12-09 correction, and the TLB-flush race lead.
- `swarm-hv-db-semantics.md` (`14.22/swarm-hv-db-semantics.md`): guest #DB and DR dispatch addresses, retail R0/R1 paths, EVENTINJ values, DR intercept setup and patch sites, dev-mode swallow path, IDT[30] gate values, and the cheap console checks.

Related topic docs in 14.22/: `kstuff-fpkg-fself.md`, `kstuff-offset-fixes-14.00.md`, `kstuff-rik-probe-result.md` (the retail #DB and TF claims), `swarm-synthesis-nondr.md`.
