# dmem / GPU physical-memory mapping re-audit (named DB) — 2026-12-12

Authorized Sony HackerOne audit. Hunt: a reachable flaw letting an unprivileged process map
physical memory it doesn't own (kernel physmem) → a DIRECT arbitrary kernel write → cap-62, no
corruption bug needed. The largest surface never audited on the named DB. 3-agent swarm.

## Result: SAFE/GATED. The dmem/GPU physmem surface is confined.

| Sub-surface | Verdict | Decisive fact | Report |
|---|---|---|---|
| CPU-side dmem map (offset→phys, prot, cross-proc) | SAFE/GATED | offset bounded `[cursor_start,cursor_end)`, `a3<2^39`, 16KB-aligned, no overflow; `phys = seg_phys_base + (off-seg_base)` from a kernel-populated segment table; prot gated by per-proc `vm_map_entry_prot_for_thread` (requested W not in grant → EACCES); cross-proc needs the dmem-object capability; memtype index-validated (<0x15) | `dmem-audit-mapbounds.md` |
| dmem handle / pool / bitmap | SAFE/GATED | carve-out = kernel-reserved contiguous physical slice (`dmem_reserve_system_direct_memory`, arena-floor panic); region table immutable (privileged app-manager reconfig only); owned cursor is a splay-tree segment seeded to `[0,size)` of the region, only ever split — can't exceed region; bitmap tracks offset-occupancy only, never supplies a phys base. The hypothesized "extend range via `sys_dmem_*_handle_attr`" vector **does not exist** — those DB names are mislabeled HID device-handle ops | `dmem-audit-handle.md` |
| GPU VM mapping (PDE walk, VMID, DMA) | SAFE | GPU VM is a confined mirror of the owned vm_map; every PDE phys page is from a bounds-checked owned source (dmem carve-out / own vm_page / fixed kernel scratch / a53mm region PTE keyed by kernel-set region id); prot = bounded `agc_memory_type_to_prot` table. dmem pages never return to the general allocator → even a stale GPU PDE lands on another carve-out page, not kernel | `dmem-audit-gpuvm.md` |

## One residual (being chased)
The GPU agent flagged ONE unproven path: the **non-dmem gvmsw path** — a normal mlock'd `vm_page`
mapped GPU-visible — is the *only* GPU phys source that can return to the general allocator. If a GPU
PTE for such a page can survive the page's free (unmap-before-free ordering gap across
`vmspace_fork` COW / entry-split / munmap / exit-with-GPU-running), the GPU could DMA-write a reused
kernel page = arbitrary kernel write. Being audited in `finding-gpu-stale-pte.md`.

## Bottom line
The dmem/GPU mapping surface — the most direct route to a kernel write — is confined by kernel-set
physical bounds and per-proc prot grants. No arbitrary-physmem map on the reachable surface. The only
open question is the GPU stale-PTE-on-reclaimed-page ordering (separate finding).
