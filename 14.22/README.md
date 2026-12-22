# Research index

One document per topic: status, confirmed facts and offsets, dead ends, open questions, sources.
For current state and next steps, read [`HANDOFF.md`](../HANDOFF.md) first.

## Topics

| Document | Covers |
|---|---|
| [gpu-stale-pte.md](gpu-stale-pte.md) | GPU stale-PTE primitive, GPU DMA, FloodWrite, page reclaim, KASLR slide |
| [cap62-rop-wake.md](cap62-rop-wake.md) | cap-62 kernel ROP, plant delivery, wake and return epilogue, ucred patch |
| [webkit-calibration.md](webkit-calibration.md) | bmalloc calibration, WebKit n-day hunts, localStorage DB, run-time speedups |
| [firstdup17-hitrate.md](firstdup17-hitrate.md) | firstDup=17, fd-table reclaim, donor freshness, hit-rate data |
| [jit-elfldr-hen.md](jit-elfldr-hen.md) | jitshm code execution, ELF loader, elfldr, AniketosHEN, debug-menu persistence |
| [kstuff-fpkg-fself.md](kstuff-fpkg-fself.md) | kstuff-ng on 14.00, FPKG, FSELF, licensing, klog capture |
| [hypervisor.md](hypervisor.md) | hypervisor NPTXO protocol, guest #DB and debug-register behaviour |
| [kernel-audits.md](kernel-audits.md) | numbered findings list; cred, fd, dmem, uninit, TOCTOU and OOB audits |
| [attack-surface.md](attack-surface.md) | sandbox-reachable devices, syscalls, network and IPC |
| [findings-1-and-6.md](findings-1-and-6.md) | blockpool/dmem (Finding 1) and dce EOP race (Finding 6) |
| [findings-7-f12-s1.md](findings-7-f12-s1.md) | dce knote UAF (Finding 7), F12 leak, S1 syncache UAF |
| [external-notes.md](external-notes.md) | third-party research: wooluo, ZigZagBoi1 |

## Detailed documents kept in full

| Document | Covers |
|---|---|
| [fself-notf-14.00.md](fself-notf-14.00.md) | FSELF P3 design without debug registers |
| [swarm-synthesis-nondr.md](swarm-synthesis-nondr.md) | kstuff without #DB: plan and work log |
| [kstuff-rik-probe-result.md](kstuff-rik-probe-result.md) | on-console `run_in_kernel` probe results |
| [swarm-KlogKernel.md](swarm-KlogKernel.md) | combo6 kernel-side logging through the `kern.msgbuf` PRIVLOG ring |
| [kstuff-offset-fixes-14.00.md](kstuff-offset-fixes-14.00.md) | the four offset "fixes", since reverted as wrong |
| [npdrm-license-14.00.md](npdrm-license-14.00.md) | FPKG license failure and emulation plan |
| [fd17-reclaim-conversion-diagnosis.md](fd17-reclaim-conversion-diagnosis.md) | why `ready=1` runs miss |
| [CVE-2024-44308-PORT-STATUS.md](CVE-2024-44308-PORT-STATUS.md) | race-free entry port, dead because JIT is off |
| [hackerone-report.md](hackerone-report.md) | kernel audit report |

## Original notes

The 242 notes these were written from were removed on 2026-12-21. They are all at commit `d2b502e`:

```
git ls-tree -r --name-only d2b502e | grep <name>
git show d2b502e:<path>
git grep <pattern> d2b502e -- '14.22/*.md'
```
