# Finding 6-β — Is the dce "app comm area" (GPU VA 0xc80004000, 0x4000) writable from the WebKit sandbox?

2026-12-03 · Static RE only, read-only. Addresses are **unslid link addresses** (base `0xffffffff80210000`). Short `0x80…` = `0xffffffff80…`. Verified with capstone 5.0.7 against `14.22/kernel.elf` and cross-checked on `13.60/kernel.elf`. Ghidra was NOT used. The console runs **14.00** (no 14.00 kernel exists here), so address-dependent claims carry an RVA caveat; the structural facts below are firmware-stable.

## VERDICT

- **Physical aliasing (slot DMAP ptr ⇔ user/GPU VA): PROVEN.** `EOP+0x20` = `pool_base_DMAP + idx*0x200` is the kernel direct-map alias of the exact same physical bytes as user/GPU VA `0xc80004000 + idx*0x200`. Writing that VA writes the bytes `+0x20` points at.
- **CPU user mapping — WRITABLE: CONSOLE-ONLY-UNKNOWN (leans WRITABLE).** The region is proven **user-READABLE** (the init helper `copyin`s from it). No kernel code in this ELF creates the CPU mapping at `0xc80004000` by literal, so its prot bits are **not statically derivable from this ELF** — they are set by the Gnm/GPU-memory flow the sandbox itself drives (prot chosen by the mapper, stored in the process `vm_map`). Circumstantial evidence (Finding 1: these GPU apertures map `prot=0x33` = R|W|GPU_R|GPU_W, `maxprot=0x3f7`) leans writable, but this is **not proof for this specific comm aperture**, which could be mapped RO on purpose.
- **GPU side — WRITABLE: CONSOLE-ONLY-UNKNOWN (leans WRITABLE if the sandbox can submit GPU work to this VM).** `0xc80004000` resolves through the **per-process gvmsw GPU page table** (walker `0x80afd680`). If that leaf PTE carries GPU_WRITE, a Gnm GPU command (CP write / DMA / compute store) targeting `0xc80004000+idx*0x200` writes the backing physical page = controls `+0x20`'s target. The leaf PTE's permission bit is live state, not in this ELF.

Bottom line: the **aliasing that makes the attack work is proven**; the **writability** of the slot page from the sandbox is the single open gate, and it can only be settled by a minimal on-console probe (§5). Do not overclaim it as writable until that probe passes.

## 1. The init helper — what it proves (0x80e1c170; 13.60 0x80e00400)

First-create-per-open path. Byte-for-byte structurally identical across 13.60/14.22 (only call targets relocate). Key instructions (14.22):

```
0x80e1c1bc  movabs r15, 0xc80004000            ; fixed GPU-VA / comm-area base
0x80e1c1c6  lea    rdi, [rbp-0x34]             ; dst = kernel stack local
0x80e1c1ca  mov    edx, 4                      ; len = 4
0x80e1c1d6  mov    rsi, r15                     ; src = 0xc80004000
0x80e1c1d9  call   0x80991330                  ; copyin(src=0xc80004000, dst, 4)
0x80e1c1e0  test   eax, eax
0x80e1c1e2  je     0x80e1c278                   ; success -> translate; else log err 0x29a
...
0x80e1c278  mov    edi, 0x2e8
0x80e1c27d  add    rdi, [r14+0x200]            ; rdi = gvmsw_ctx + 0x2e8 (holds GPU PT root)
0x80e1c284  mov    rsi, r15                     ; rsi = 0xc80004000
0x80e1c287  call   0x80afd680                  ; GPU page-table walk -> rax = phys frame
0x80e1c28c  mov    ecx, [rip+0x2f6d002]        ; dmap selector hi
0x80e1c292  mov    edx, [rip+0x2f6d000]        ; dmap selector lo
0x80e1c298  movabs r14, 0xffff800000000000     ; DMAP base
0x80e1c2a7  shl    rcx, 0x27
0x80e1c2ab  shl    rdx, 0x1e
0x80e1c2af  or     rdx, rcx
0x80e1c2b2  or     r14, rdx                     ; r14 = DMAP_base
0x80e1c2b5  add    r14, rax                     ; r14 = DMAP alias of phys(0xc80004000)
0x80e1c2a2  mov    esi, 0x4000
0x80e1c2bb  call   0x80460c20                  ; bzero(r14, 0x4000) through the DMAP alias
0x80e1c2c0  mov    [r13+8], r15                ; pool+0x08 = 0xc80004000  (GPU VA base)
0x80e1c2c4  mov    [r13],   r14                ; pool+0x00 = DMAP base of the comm area
0x80e1c2c8  mov    byte [r13+0x12], 1          ; pool ready
0x80e1c2cd  mov    word [r13+0x10], 0x4000     ; pool length
```

`0x80991330` is a fault-protected `copyin` wrapper: it sets the pcb on-fault (`call 0x80915bc0`), does the user→kernel `memcpy` (`call 0x80460e00`, src=`rsi`=`0xc80004000`), then clears it (`call 0x80915bf0`). That the source is passed to a copyin wrapper (and that an EFAULT at `0x29a` is a handled error) establishes **`0xc80004000` is a user-space CPU address in the calling (WebKit) process and is READABLE** at this point. It does not establish write permission.

Note the gvmsw open at `0x80bfaea0` (13.60 `0x80bfba00`) is invoked first only when the per-open gvmsw handle `[r14+0x200].+0x1ec` is still negative; after it returns 0 the code re-enters the `copyin`. So the mapping is a **prerequisite** the GPU-VM open establishes, not something dce creates by address.

## 2. Who creates the 0xc80004000 CPU mapping — and why its prot isn't in this ELF

I searched the entire kernel for the 8-byte immediate `0xc80004000`. In **executable** text (segment `0x80210000–0x80ef0000`, R-X) there are exactly **two** hits in each kernel:

- `0x80e1c1be` (14.22) / `0x80e0044e` (13.60): the init helper `movabs` above — the only *genuine* reference.
- `0x804b48d4` (14.22) / `0x804bc974` (13.60): a **false positive** — the instruction is `movabs rax, 0x8000400000000034` (a GPU descriptor/prot word, low byte `0x34`), whose middle bytes coincidentally match. Not a reference to `0xc80004000`.

All other matches live in the R-- and RW- data segments (tables/strings), not code.

**Consequence:** no kernel routine maps a CPU page at `0xc80004000` using that literal. The mapping is created by the Gnm/GPU-direct-memory flow (a `sceKernelMapDirectMemory`/gvmsw map with a caller-supplied VA) that the sandbox drives before using dce — the prot/maxprot live in the process `vm_map_entry`/`pmap`, chosen at map time, and are **outside what this dce code can tell us**. `copyin` succeeding only bounds it to "present + user-readable". The gvmsw map helper `0x80bf3df0` (called from `0x80bfaea0` with `rdx=0x1000000000000`) builds the **GPU** page table (allocates a 0x200-entry table via `0x8070cb90`, inits every PTE to the not-present default `0x40000000000000`); it manages the GPU VM, not the CPU user prot of this aperture.

This is the honest static boundary: **CPU-write permission of `0xc80004000` cannot be proven or refuted from `kernel.elf` alone.**

## 3. Physical identity / aliasing — PROVEN

From §1: the init helper takes the **same numeric address** `0xc80004000`, walks it through the per-process GPU page table (`0x80afd680`) to a physical frame `rax`, forms `DMAP_base + rax`, and stores that as `pool+0x00`. It also stores `0xc80004000` as `pool+0x08`. The 0x4000 `bzero` is done once, at the single translated DMAP address — which only makes sense if the whole 0x4000 comm region is one physically-contiguous block (it is, by construction of the aperture). Therefore:

- `pool_base_DMAP = DMAP(phys(0xc80004000))`.
- Slot allocator (`dce_alloc_eop`, 0x80e1c5ae+, idx in `r12`):
  ```
  0x80e1c5b1  mov  rbx, [rdi]                 ; rbx = pool+0x00 = pool_base_DMAP
  0x80e1c5bf  shl  r13d, 9                    ; r13 = idx*0x200
  0x80e1c5c3  add  rbx, r13                    ; rbx = slot DMAP = pool_base_DMAP + idx*0x200
  0x80e1c5c6  add  r13, [rdi+8]                ; r13 = slot GPU VA = 0xc80004000 + idx*0x200
  0x80e1c5cd  call 0x80460c20 (esi=0x200)      ; bzero(slot DMAP, 0x200)
  0x80e1c5d6  mov  [r15], r13                   ; EOP+0x18 = slot GPU VA
  0x80e1c5d9  mov  [rax], rbx                   ; EOP+0x20 = slot DMAP ptr   (rax = EOP+0x20)
  ```

Since DMAP is a linear direct map of physical memory and the GPU aperture is physically contiguous, `DMAP(phys(0xc80004000)) + idx*0x200 == DMAP(phys(0xc80004000 + idx*0x200))`. So **`EOP+0x20` (slot DMAP ptr) and user/GPU VA `0xc80004000 + idx*0x200` are the same physical bytes.** The kernel's own `bzero` at `0x80e1c5cd` writes those bytes through the DMAP alias, proving the physical page is writable *from the kernel*; whether it is writable *from the sandbox* is §2/§5.

The walker `0x80afd680` is a 4-level page-table walk rooted at `[gvmsw_ctx+0x2e8].+0x20`, i.e. a **per-process** GPU VM the sandbox configures; its leaf masks to the phys frame (`and rcx, 0xffffffffff000`) and checks a permission bit per level (`test al,al; js`). The root being per-process is why GPU writability is a live, attacker-influenced property, not a global constant.

## 4. Exploit write sequence and timing window (conditional on §5 passing)

If the slot page is sandbox-writable (CPU and/or GPU):

1. Pre-arm: ensure the per-open comm area exists (one benign dce create triggers the init helper, establishing `0xc80004000` + gvmsw).
2. Run the Finding-6(a) single-free race: a create (which bzeros the target slot at `0x80e1c5cd` and writes `EOP+0x20 = slot DMAP`) racing a destroy/free, then win the reclaim so the freed 0x840 chunk is a controlled victim whose `+0x20` is the planted slot DMAP ptr.
3. **Write slot `idx`'s 0x200 bytes** at `0xc80004000 + idx*0x200`:
   - CPU path: a normal store, or (safer, non-crashing) a syscall that `copyout`s into that VA (e.g. `read(pipe_fd, 0xc80004000+idx*0x200, N)`).
   - GPU path: a Gnm submit whose command writes GPU VA `0xc80004000+idx*0x200`.
4. Invoke the dce op that deref's `EOP+0x20` (the query/getter op established elsewhere) → it now reads/uses the attacker-controlled bytes as the fake sub-object.

**Window:** the slot is zeroed at `0x80e1c5cd` *inside the racing create*. The controlled write must land **after** that `bzero` and **before** the victim deref. Because the comm area is a persistent per-open region (not reallocated per create), the write is not destroyed by chunk reuse — only by a subsequent create that re-selects the same `idx` (which re-bzeros). So the robust ordering is: let the create finish (bzero done, `+0x20` planted, reclaim won) → write the slot page → trigger the deref. CPU/GPU writes are far faster than an ioctl round-trip, so if the page is writable the window is comfortable and does not itself need to be raced.

## 5. What only the console can settle, and the minimal probe

Static analysis cannot read the live CPU `vm_map` prot nor the live GPU leaf PTE permission bit for this aperture. Two decisive, minimal probes, to append to a known-reliable payload (e.g. the F12 beacon payload); keep each self-contained and avoid reusing chain global names:

**Probe A — CPU writability (minimal, non-crashing).** Prefer a `copyout`-style syscall over a raw store so an RO page returns EFAULT instead of faulting the WebKit process:
1. One dce create to force the init helper (confirm `0xc80004000` becomes readable — read 4 bytes and beacon them; expect 0 after bzero).
2. Create a pipe, write N≤0x200 marker bytes into it.
3. `read(pipe_rfd, 0xc80004000, N)` and beacon the return value + errno.
   - return N and a readback of the marker at `0xc80004000` ⇒ **CPU-WRITABLE**.
   - return -1 / EFAULT (0xe) ⇒ **CPU RO** (page present but not user-writable).
   This never dereferences a bad address from the JS thread, so a RO result degrades gracefully (no pivot loss).

**Probe B — GPU writability (larger, optional).** Build a Gnm GPU command (CP `WRITE_DATA`/DMA) targeting GPU VA `0xc80004000`, submit it, then CPU-read `0xc80004000` back and beacon. Success ⇒ **GPU-WRITABLE** (sufficient on its own even if Probe A says RO). This needs Gnm submit plumbing and is heavier; only pursue if Probe A fails.

Recommended order: Probe A first (cheap, decisive, safe). If A passes, Finding-6(a)'s reclaim-into-fake-subobject is viable with no further mapping work.

## 6. Firmware stability

- Init helper, copyin, gvmsw open, GPU walker, DMAP derivation, bzero, pool field writes, and the `dce_alloc_eop` slot write (`[EOP+0x20]=slot DMAP`): **structurally byte-identical 13.60 ↔ 14.22** (only call targets relocate: copyin `0x80991330`/`0x809921a0`, gvmsw open `0x80bfaea0`/`0x80bfba00`, walker `0x80afd680`/`0x80afd620`, init helper `0x80e1c170`/`0x80e00400`).
- The comm-area VA `0xc80004000`, length `0x4000`, slot stride `0x200`, pool layout (`+0x00` DMAP, `+0x08` GPU VA, `+0x10` len, `+0x12` ready) are identical in both. These are the firmware-stable facts the PoC depends on; no 14.00 RVA is needed to drive the comm area or the probe (the dce/Gnm ABI is stable). 14.20+ patches the race itself (per prior notes), not this mapping.

## 7. Adversarial caveats (do not overclaim)

- "copyin works" proves **readable only**. It is tempting but wrong to infer writable from it.
- Finding 1's `prot=0x33` applies to the blockpool/garlic apertures it studied; applying it to the dce comm aperture is an analogy, not a proof. A security-conscious design could map the GPU→CPU comm/doorbell region **RO on the CPU** precisely to stop this class of tamper.
- The GPU leaf PTE could be mapped GPU-read-only for the same reason; the per-level permission check in `0x80afd680` shows the HW enforces per-page GPU perms.
- The CPU mapping's creation is **outside this ELF's reach** (driven by Gnm/direct-memory map with runtime-chosen prot). Static analysis bounds it to "present + user-readable in the WebKit process at dce-ioctl time"; everything beyond that requires Probe A/B on 14.00.
