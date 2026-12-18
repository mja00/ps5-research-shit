# R2: can a reachable lane drive the GPU to observe/weaponize the stale-PTE UAF? — 2026-12-12

Context: the GPU stale-PTE UAF (`finding-gpu-stale-pte.md`) needs the GPU to execute a DMA that
touches the victim mapping (to observe the stale PTE, and to read/write the reclaimed page). R4
(`finding-gpu-uaf-r4-reclaim.md`) showed kernel reach needs a **container-0** process (the WebProcess).
R2 asks: can a reachable lane actually make the GPU execute our command.

## Preconditions — MET from the WebProcess (prior webview recon, UA PlayStation 5/14.00)
- `/dev/gc` opens **rw** (beacon `DV-OPEN /dev/gc OPENED rw`); `/dev/dmem0/1/2`, `/dev/dce` too.
- `sceKernelGetDirectMemorySize()` (GOT `kb+0x17810`) → `0x150000000` (5.2 GB GPU dmem).
- `sceKernelAllocateDirectMemory(0,0x150000000,0x4000,0x4000,0,&pa)` (GOT `kb+0x17EF0`) → ret 0,
  `physOut=0x110010000` — **dmem allocation works from the webview** (§2.15 sandbox report).
- `/dev/dmem0` mmaps RW; the allocated dmem is CPU read/written through kernel copyin/readv.
- The gc **submit ioctl `0x80888123`** accepts a 136-byte buffer → ret 0.
- `libSceGnmDriverForNeoMode` imports `sceKernelAllocateMainDirectMemory`, `sceKernelMapDirectMemory`,
  `sceGnmSubmitCommandBuffers` (resolvable).

## THE WALL — GPU does not EXECUTE our submits (gc "submitting mode")
From the gc-ioctl campaign (`artemis/GC_IOCTL_SURFACE_14_00.md`, 834y/834z), measured in the game
Lua-loader context: the submit ioctl returns 0 but the **address-write / command execution gates on
the gc context mode** `ctx+0x36c & 0x1f ∈ {2,3}`. Live proof: `ioctl(/dev/gc, 0x4004813e) → EPERM`
(same mode gate). Our injected/idle context is **not** in mode {2,3}: "that mode is what the game's
live rendering sets up, not our injected Lua thread." So the command processor accepts but does not
run our DMA. Open (unproven): whether a `_IOW` command (ctx+0x24/0x28 writers near line 349) can
transition our context into mode 2/3; whether the `0xa7` global feature bit is set.

## Net R2 verdict: BLOCKED by the two-context mismatch
The two capabilities needed for a kernel-R/W weaponization live in **mutually exclusive** contexts:

| Capability | Where it exists | Missing the other |
|---|---|---|
| Container-0 reach (freed page → kmem/ucred) | WebProcess | not a graphics app → gc context never in submitting mode |
| GPU in submitting mode (executes our DMA) | the game's live **rendering** thread | container 1–3 → freed page stays in-game (cross-process only) |

So the GPU stale-PTE UAF is a **real, validated kernel bug that is not currently weaponizable to kernel
R/W from the reachable lanes** — the GPU won't execute a DMA for a container-0 context, and the
GPU-capable context is cross-process. This matches the project's standing pattern: real bug, walled
weaponization.

## Open research paths to break the wall (both unproven)
1. **Transition a reachable gc context into submitting mode {2,3}** via a `_IOW` gc ioctl (the gc
   campaign's open question). If the WebProcess's gc context can be put in submitting mode, the UAF
   is a full kernel-R/W jailbreak. This is the single highest-value unknown.
2. **A game process moving to container 0** via `set_vm_container(0)` (priv 685, unchecked) — then the
   game has both GPU-submit (rendering context) and container-0 reach.
3. Use the **game's own rendering gc context** (already in mode {2,3}) from the injected Lua thread —
   if the rendering context's fd/handle is reachable, GPU execution works, but only proves the
   in-game (container 1–3) cross-process UAF, not kernel.

Note: the gc surface itself carries sibling primitive candidates the campaign is already chasing — C1
(`0xc0488131`, unvalidated submit) and C2 (`0xc008811b`, caches a DMAP alias of a user page with no
vm_page hold) — which, if the submit-mode is solved, may give a more direct GPU-DMA primitive than the
stale-PTE UAF.

> **SUPERSEDED 2026-12-12.** The "submitting mode" wall was a misdiagnosis. See `finding-gpu-exec-CONFIRMED.md`: the real submit is `0xc0108102` (we were firing `0x80888123`, a debug-ctx setup). GPU execution of an unprivileged DMA_DATA is now hardware-confirmed. `ctx+0x36c` is the GPU generation, not a submit gate.
