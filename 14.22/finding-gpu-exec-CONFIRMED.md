# GPU DMA execution: SOLVED and HARDWARE-CONFIRMED (supersedes the R2 "wall")

**Status: CONFIRMED LIVE on PS5 14.00 (loader lane), 2026-12-12.**

For weeks the GPU-UAF campaign was walled on "the GPU won't execute our submitted DMA."
The diagnosis (`finding-gpu-uaf-r2-gpu-submit.md`) was **wrong**: it blamed a gc-context
"submitting mode" `ctx+0x36c & 0x1f ∈ {2,3}`. That was a red herring. The real cause:
**we were submitting with the wrong ioctl.**

## Root cause
- `ioctl(/dev/gc, 0x80888123, ...)` — what every prior probe used — is **debug/CWSR context
  SETUP** (copies 0x88 bytes into `ctx+0x4c8`, enables ddid). It never touches a ring. Returning
  0 and executing nothing is its *correct* behavior.
- `ctx+0x36c` is the **GPU generation** (PS4-compat = 0/1, PS5-native = 2/3), written only in gc
  `d_open` from a global; no ioctl changes it, and only the cap-62–gated gbase `0xc0044512` can.
  The `0x4004813e → EPERM` we saw was just "this cmd needs PS5-gen"; it never gated execution.

## The real submit (RE: `gc-exec-ioctl-map.md`, `gc-exec-queue-init.md`)
`ioctl(/dev/gc, 0xc0108102, {u32 0, u32 count, u64 ib_desc_ptr})`
- Each 16-byte IB descriptor = `{0xC0023F00 (INDIRECT_BUFFER), cmdbuf_va_lo (low 2 bits 0),
  cmdbuf_va_hi, size_dwords}` pointing at the real PM4 command buffer.
- The kernel forces the descriptor's VMID to ours, writes the doorbell **in the same call**, and
  the CP fetches `cmdbuf` and runs it. **It does not inspect the IB.**
- Gate = generation ≤ 3 → **always true**, unprivileged. (Alt path `0xc020810c` needs gen ≤ 1;
  works from a PS4-title loader. Compute-queue path = `0xc0408121` create + `0xc010811c` doorbell.)
- Do NOT pair with wait ioctls `0xc0048125` / `0xc0108139` (can hang the console; sets ring-staging
  which defers the doorbell).

## Live proof (`artemis/payload/probe_gc_exec.lua`, loader on 192.168.48.93:9026)
Pure syscall — NO dlsym/jailbreak/dmem:
1. `mmap(0, 0x4000, PROT_READ|PROT_WRITE|GPU_READ|GPU_WRITE (0x33), MAP_ANON|MAP_PRIVATE, -1, 0)`
   for cmd / src / dst — **all succeed** (`0x311b04000 …`). GPU-prot anon mmap IS allowed.
2. CPU writes sentinel `0x3C3C3C3C5A5A5A5A` into `src`, zeroes `dst`.
3. Build `DMA_DATA` (hdr `0xC0055000`, src→dst, 8 bytes) via `gpu.pm4_dma_data` into `cmd`.
4. IB desc → cmd; `ioctl(/dev/gc(fd=22), 0xc0108102, {0,1,&ib}) → rc=0`.
5. Poll `dst` → **`0x3c3c3c3c5a5a5a5a`** = the exact sentinel.

Nothing CPU-side copies src→dst; the only operation between zeroing and reading `dst` is the
submit. **The GPU CP executed our unprivileged DMA_DATA.**

## What this establishes
1. **`0xc0108102` executes user-controlled GPU DMA, unprivileged, any generation.** No "mode"
   setup, no gc-context privilege.
2. **GPU-prot `mmap` is GPU-mapped at GPU-VA == CPU-VA** — the core stale-PTE premise, now proven.
3. **The CP does not validate DMA_DATA addresses** → arbitrary GPU-VA read/write primitive once a
   GPU-VA aliases target physical memory.
4. The **GPU stale-PTE UAF (`finding-gpu-stale-pte.md`) is observable and weaponizable**: a DMA to a
   GPU-mapped VA whose pages were freed+reclaimed reads/writes the reclaiming object's memory.

## Lane note
This proof is the **loader lane** (PS4 title, container 1–3 → cross-process per `finding-gpu-uaf-r4-reclaim.md`).
The **kernel-reach lane is the WebProcess (container 0)**. The mechanism is lane-independent; next
step is to run the same `0xc0108102` submit + the stale-PTE free/reclaim from galberik (container 0)
so the DMA lands on `kmem_object`/ucred-zone reclaimed pages → kernel R/W → cap-62.

## Next
1. Loader: run the full stale-PTE free→reclaim→GPU-DMA to prove the UAF read mechanism (cross-process).
2. Webview (galberik `p1229-galberik-1400.html`, native_call/poc_syscall harness): port the
   `0xc0108102` submit; it already has libkernel base + arb R/W. Container-0 reclaim = kernel memory.

---

# UPDATE: full stale-PTE UAF READ also HARDWARE-CONFIRMED (loader, 2026-12-12)

`artemis/payload/probe_gc_uaf.lua` ran the complete free→reclaim→GPU-read chain using the proven
`0xc0108102` submit (pure syscall, no jailbreak):
```
UAF GPU read p (pre)  = 0x4141414141414000  (PAT)   -- GPU session, GPU-VA==CPU-VA confirmed
UAF mlock=ok  CPU read p (post-COW) lo=0x41414000   -- CPU holds private COW copy B
UAF reclaim spray done (96x QAT SHARED-anon)
UAF GPU read p (post) = 0x4242424242424000  (QAT)   -- GPU reads the FREED+RECLAIMED page
*** STALE-PTE UAF CONFIRMED ***
```
At one VA `p`: CPU reads its private copy; the GPU's stale gvmsw PTE reads a physical page that
`ftruncate(0)` freed and the QAT spray reclaimed. The UAF read primitive is real.

Both halves proven: (1) unprivileged GPU DMA exec via `0xc0108102`; (2) GPU-DMA read of
freed+reclaimed memory. Loader lane = cross-process; porting to galberik (container-0) makes the
reclaimed page kernel memory -> kernel R/W -> cap-62.

Remaining for weaponization:
- GPU-DMA **write** (same stale PTE with GPU_WRITE): mprotect the stale mapping +GPU_WRITE and
  DMA controlled src -> reclaimed page. (Read direction proven; write is the symmetric DMA_DATA.)
- Container-0 port: run the identical shm free/reclaim + `0xc0108102` submit from the WebProcess so
  the reclaiming pages are kernel 512-zone / kmem_object, then DMA-read a ucred and DMA-write cap-62.

---

# UPDATE 2: BOTH primitives HARDWARE-CONFIRMED IN CONTAINER-0 (WebProcess) 2026-12-12

Ported to the galberik User's-Guide webview (served by `.../galberik-userland/host.py`; the loaded
probe file is `src/poc/dce_cap62.js`). Harness facts: imperative `native_call` is broken in this fork
(`NATIVE_RETURN_ADDRESS`) everywhere incl. `poc_main`; everything is a static `poc_run` batch of
`{rax,address,args}` with `store_rax` arb-write and `call.forward`/`store_abs` result-forwarding;
`poc_main()` runs post-pivot and `read_memory` works there; MAP_FIXED GPU-prot buffers work at
`0x6xx`; WebKit rejects duplicate top-level `const` (reuse core.js `O_RDWR`/`MAP_*`).

- **Phase 1 — GPU exec:** `GCX_STATE cmd_hdr=0xc0055002|src_lo=0x5a5a5a5a|dst=0x3c3c3c3c5a5a5a5a` ->
  `GPU_EXEC_CONFIRMED_CONTAINER0`. The WebProcess ran our `DMA_DATA` via `0xc0108102`.
- **Phase 2 — stale-PTE UAF read:** full shm fill/mmap-PRIVATE+GPU_READ/mlock/mprotect+W/ftruncate(0)/
  spray then GPU-DMA read of the victim -> `GUAF dst=0x4242424242424242` -> `STALE_PTE_UAF_CONFIRMED_
  CONTAINER0`. The GPU read the freed+reclaimed page in the kernel-reach lane.

Remaining = weaponization grooming only:
- **Phase 3 (kernel reclaim):** replace the userland QAT spray with a *kernel* allocation so a ucred
  (`crget`=`malloc(0x168,M_cred)`, 512-zone) lands on the freed vm_page, then GPU-DMA-read it for
  `cap-62` at `ucred+0x60`. Constraint: the static batch has no memory->register load gadget, so the
  reclaim spray must use syscalls whose handle returns in `rax` (socket/kqueue/open, forwardable),
  not `pipe()` (writes fds to memory). Must exhaust the 512-zone to force it onto the freed pages.
- **Phase 4 (cap-62 write):** mprotect the stale victim +GPU_WRITE and GPU-DMA-write `1<<62` into the
  reclaimed ucred's `+0x60`.

## Phase 3 reclaim mechanism — resolved (asm-grounded, 2026-12-13)

10+ on-console reclaim runs (socket, file, setuid-churn, RTHDR-exhaust) all read PAT/ZERO, never a
kernel pointer. Root-caused in the 14.22 kernel:

1. **No pool separation (my earlier "UMA=container 2" was a MISREAD of `pmap_alloc_range_free_wrapper`
   — `*a3=2` is a pool/type arg, not the container).** R4 is correct and asm-confirmed: `kmem_object`,
   the ucred slab (`crget`->`malloc(0x168,M_cred,0x102)`, normal zone, kmem_object backing), `struct
   file` slabs, and NOOBJ UMA ALL draw **container-0** pages. Kernel objects CAN reclaim the freed page.
2. **Sub-2MB object -> no reservation.** The freed shm object is 4-64 pages; a reservation needs 512
   (2MB). `vm_reserv_page_free_check` returns false, so `ftruncate(0)` frees the pages straight to the
   container-0 **buddy** list (`pmap_page_link_into_bucket` order-0) where order-0 slab imports draw.
   (R4's "page stays in reservation until close()" applies only to >=2MB objects.)
3. **The real failure was HIT RATE** — 4 freed pages vs the 16GB container-0 pool with buddy
   coalescing lifting them to higher orders. R4's explicit fix: "free many GPU-mapped pages and spray
   many slabs."

Current probe (`dce_cap62.js`, awaiting host.py): **64 freed GPU-mapped pages** (one mmap+mlock+
mprotect+ftruncate over 256KB) + **120 `open()`->struct file** sprays + GPU-DMA-read all 64 pages,
scan for `file.f_ops` (`0xffffffff8...` at `+0x8`). No PAT marking (fresh shm pages are zero-filled:
unreclaimed=ZERO, reclaimed=kernel pointers) to save ROP budget (~140 calls, cap ~150).

**Two traps avoided:** (a) do NOT `munmap` the wired victim P — `vm_map_unwire_range`(0x804d13d0)
calls `gbase_gvmsw_unmap`(0x80c00ec0), tearing the stale GPU PTE. Drain only drops the fd + the FILL
shared mapping (neither wired nor GPU-mapped). (b) reclaim spray must return its handle in `rax`
(open/socket, forwardable) — no mem->reg load gadget in the static batch.

## Phase 4 weaponization — design (file-slab path, sidesteps socket contiguity)

`struct socket`/`inpcb` are multi-page slabs (socket item 0x568 ppera>1, inpcb 472B ppera=2) and
reclaim poorly. `struct file` is a **single-page slab (ppera=1)** and reclaims best. Chain:
1. Reclaim freed page with `struct file` (open). GPU-DMA-READ it -> leak `f_ops@+0x8` (KASLR base) and
   `f_cred@+0x10` (pointer to OUR ucred). **This alone is kernel-read + KASLR = Phase 3 done.**
2. GPU-DMA-WRITE the file in-place: craft a fake socket+inpcb+pktopts in the SAME reclaimed page, set
   `f_data` -> fake socket and `f_ops` -> `soo_fileops` (resolved from the KASLR base).
3. `getsockopt/setsockopt(fd, IPPROTO_IPV6, IPV6_PKTINFO/RTHDR)` -> kernel walks fake socket->so_pcb->
   pktopts -> 20-byte arbitrary kernel R/W (data-only, CFI-free; per the swarm RE).
4. Point it at `ucred+0x60`, set `1<<62`. Jailbreak.

BLOCKER: host.py (DNS-hijack server, :443/:53, needs sudo) keeps dying; console test pending its
restart. Probe is syntax-clean and ready.

## Phase 3 reclaim — ON-CONSOLE RESULTS (2026-12-13, host.py up, cold boot)

Ran the full matrix on the live webview (User's Guide, container-0 lane). All used the confirmed
GPU-read (PAT sentinel visible on every freed page => stale PTE + GPU DMA work at 0x600xxxxxx).

| reclaim object | pool | result |
|---|---|---|
| open()->struct file (x100-120) | kmem/UMA buddy | NOT_RECLAIMED (PAT) |
| socket, setuid-churn, RTHDR, pipe()-buffer | kmem/UMA/pipe-map | NOT_RECLAIMED (PAT) |
| **MAP_SHARED\|MAP_ANON (x48 separate small mmaps)** | **swap-pager object pool** | **QAT_CONTROL_PASS** (1 QAT + 3 ZERO = all 4 freed pages reclaimed) |

**Decisive wall (evidence-backed, overturns the "just hit rate" theory):** the freed shm pages return
to the **swap-pager object free pool**, NOT the kmem/vm_phys buddy list. Proof: userland
`MAP_SHARED|MAP_ANON` (same swap pager) reclaims every freed page; 6 kernel object types (all
kmem/UMA/buddy-backed) reclaim none. The pages stay in the swap pool because the shm object is **never
terminated** — the wired, GPU-mapped victim P holds a ref, and P must stay mapped to preserve the
stale gvmsw PTE (munmap(P) -> vm_map_unwire_range 0x804d13d0 -> gbase_gvmsw_unmap 0x80c00ec0 tears it).

Two probe-method facts nailed down: (a) reclaim needs **many separate small `MAP_SHARED|MAP_ANON`
mmaps**, not one big region (a big region pulls a fresh contiguous run; small ones grab freed pages
off the free-list head). (b) `MAP_PRIVATE` anon draws a different pool and never reclaims.

**Consequence:** the webview GPU stale-PTE UAF, as constructed, is a **swap-pool (userland-reclaimable)
UAF** — the attacker reclaims with their OWN controlled memory (no privilege gain), because kernel
structs never land in the swap pool. To make it kernel-reachable the freed pages must reach the buddy
list, which needs the shm object terminated, which needs P unmapped, which kills the GPU PTE. This is
the exact tension to break.

Candidate next steps (unproven): (1) decouple the GPU-mapped victim from the object-holding ref so the
object can terminate while the gvmsw PTE survives; (2) induce swap-pool->buddy flush via memory
pressure between free and a kmem spray; (3) find a kernel allocation that draws from the container-0
swap/object pool (GPU command buffers / gvmsw blockpool?) rather than kmem; (4) re-verify whether the
WebProcess is truly container-0 vs a bigapp container (would make even buddy reclaim cross-process).

## 4-AGENT RE SWARM SYNTHESIS (2026-12-13) — WALL BROKEN (static proof; one on-console test left)

Four parallel RE agents resolved the wall. Findings: finding-webview-container.md,
finding-swap-pool-kernel-objects.md, finding-swap-to-buddy-flush.md, finding-imperative-call-fix.md.

1. **WebProcess IS container-0** (finding-webview-container.md). Only ONE bigapp mounts at a time
   (app_mgr_begin_app_mount panics otherwise); the WebProcess is an `SceWebCore` content process with
   p_vm_container==0 (app->container is set ONLY by gc_fgc_launch_bigapp_setup_memory_table 0x80c0a5f0,
   tzcnt over bitmap 0x0E => containers {1,2,3}, never 0). gvmsw/app-category do NOT imply bigapp
   (gbase_gvmsw_open accepts category 0 / no-app-struct). Confirmed by the live uma_reclaim measurement
   (vm_lowmem_handler 0x8089faa0 fires only for container-0 domain qword_83FC1780). **Lane is viable.**

2. **The real discriminator is the PAGE-SOURCE POOL, not swap-vs-buddy or container**
   (finding-swap-pool-kernel-objects.md). The working MAP_SHARED|MAP_ANON reclaimer pulls a fresh page
   via vm_page_grab(container-0 object, pindex, **pool 0**); the 6 failing kmem objects use
   kmem_malloc_arena_back => **pool 2**. Same container, different pool => no reclaim.
   finding-swap-to-buddy-flush.md's reservation analysis is consistent: pool-0 allocs are
   reservation/object-first (reclaim the freed page), pool-2 (kmem/buddy) are reservation-blind.

3. **KERNEL THREAD STACKS match the pool-0 reclaimer signature EXACTLY and carry KASLR.**
   vm_thread_new 0x80743450 -> vm_object_alloc_type(0,size,container=0,2) + vm_page_grab(kstack_obj, i,
   **0x220** => pool 0, no VM_ALLOC_ZERO). Identical args to a MAP_SHARED anon fault =>
   reclaims the freed page the same way. Kstack pages keep attacker bytes until the thread runs, then
   fill with **saved kernel return addresses (KASLR image base) + trapframe/thread/proc/ucred ptrs**.
   Reachable via thr_new (0x1c7) in the WebProcess, no priv. Gate: drain the kstack LIFO cache
   (qword_837C9DC8, vm_thread_kstack_cache_free 0x80743650) via thread churn, or use a non-default
   kstack page count (dword_81D13F98). Ranked #1; PV chunks (pmap_pc_list_alloc_page 0x80af3620, pool0,
   stores pc_pmap kernel ptr) are #2 but NOOBJ (needs own on-console check).

4. **Imperative native_call is NOT fixable** (single-shot UAF re-groom per call); but a **second static
   batch IS feasible** (finding-imperative-call-fix.md: extend boot.js 3-pass loop to a 4th pass with a
   poc_run2 built from batch-1 results, reusing the in-loop validated c1, RESULT_OFF2=0x15000). Enables
   phase1-measure -> phase2-spray data flow if kstack reclaim needs it.

### THE PLAN (Phase 3 kernel read + KASLR)
Swap the reclaim spray for a **thr_new kstack spray**: free the GPU-mapped page, spray thr_new to drain
the kstack cache + import a fresh kstack onto the freed page, keep the threads alive, GPU-DMA-read the
page -> saved kernel return addresses (KASLR) + ucred pointer. Recipe (thr_param layout, crash-safe
entry, cache-drain count, keep-alive ordering, scan offsets) requested from the SwapPoolKernelObj agent.

## PHASE 3 — KERNEL READ CONFIRMED ON HARDWARE (2026-12-13)

`GKPTR_VERDICT KSTACK_RECLAIM_OK ... => kernel read + KASLR CONFIRMED`. The GPU-DMA read a page
reclaimed by a kernel thread stack (blocked `select(0,0,0,0,0)`), containing saved kernel return
addresses + kernel object pointers. This DEFEATS the swap-pool wall: a kernel allocation (kstack,
pool-0) lands on the freed GPU-mapped page, and the GPU reads it.

Working recipe (`dce_cap62.js`): free 4 GPU-mapped shm pages (stale PTE) -> spray **64x thr_new**
(0x1c7) to drain the warm kstack cache and import fresh kstacks onto the freed pages -> threads park
BLOCKED in select -> GPU-DMA-read via 0xc0108102 -> scan for kernel pointers.

thr_param (0x68): off0 start_func=t.ret, off8 arg=0(=>rdi=0=nfds), off0x10 stack_base=park, off0x18
stack_size=0x80, off0x20 tls_base=park (NOT 0 -> avoids %fs fault), off0x28 tls_size=0x400, off0x48
rtp=0 (skips priv), child/parent_tid=0. **Park = ret-sled** (fill park+0x40..0x200 with t.ret to
absorb tf_rsp alignment) then select ROP chain (pop_rax=0x5d, pop_rsi/rdx/rcx/r8=0, syscall_wrapper).
A bare spin park FAULTS the WebProcess (this was the "OOM"/silent-death cause the user correctly
flagged). Reclaim is probabilistic: RECLAIM<=16 reuses the warm cache (PAT/zero), RECLAIM=64 drains it.

Sample leak (one reclaimed kstack page, offsets): saved return addrs 0xffffffff8c24aa84 (x2),
8bef23a7, 8ba89e23, 8c473bb7, 8c4739fc, 8bd269bd, 8bc27f5b, 8bc28606 (.text, cluster 0x8b-0x8c);
kernel object ptrs 0xffffffff8f18c310 (x3 = likely curthread/td), 8f65c428/8f65c420 (adjacent struct
fields), 8d33a270; guard 0xffffffffffffffff at +0x618; thread USER-stack ptr 0x10001ff7f0 at +0x8f8.
CORRECTION: PS5 14.00 kernel .text extends to ~0x8f (running, slid), NOT 0x81f00000.

KASLR slide: large (leaked .text 0x8b-0x8c vs DB static 0x80), 16KB-aligned, in [0xB7DB9A0, 0xB889E23].
NOT yet pinned (brute-force scoring is ambiguous with 25k named funcs; needs instruction-level
post-call matching of one return address, or a known-global data anchor). Derivable, pending.

## PHASE 4 path (cap-62) — GPU-DMA WRITE the kstack saved return address
The GPU maps the reclaimed kstack RW (0xc0108102 can DMA-WRITE). The kstack holds **saved kernel
return addresses**. Overwrite one (GPU-DMA-write) with a kernel ROP pivot / function, then WAKE the
parked thread (signal it, or have it block in a timed/interruptible wait) -> on return the kernel
executes our RIP -> ROP chain -> `ucred+0x60 |= 1<<62`. Note: ucred itself can't reclaim the pool-0
page (it's kmem/pool-2), so the write primitive is RIP-control via the kstack, not a direct ucred write.

## CONFIRMED on hardware (2026-12-13): GPU-DMA WRITE + KASLR slide

**GPU-DMA WRITE to the UAF page works.** `GKPTR_WRITE DMA_WRITE_LANDED` — wrote 0xcafebabedeadbeef to
P+0x3418 and read it back. BUG FIX: a write-then-read in one static batch needs **separate PM4 command
buffers** (CMDW for write, CMD for read); reusing one CMD clobbers the write packet before the GPU
processes the async submit (= DMA_WRITE_MISS). Victim mapped GPU_R|GPU_W from the start (mmap
PROT_READ|GPU_R|GPU_W, mprotect PROT_RW|GPU_R|GPU_W; changing prot after establishment tears the PTE).
Write lands even on a still-freed page. So BOTH stale-PTE primitives (read + write) are proven.

**KASLR slide = 0xB62C8F0** (finding-kaslr-slide.md). running = DB-static + 0xB62C8F0. Running .text
base 0xffffffff8B82C8F0. Pinned byte-exact via the deterministic blocked-select sleep chain: three
leaked RAs (sleepq_wait_sig->catch_signals->switch, mi_switch->cpu_switch) all yield the identical
slide and sit right after their `call`s. Running: kern_select 0x8bd22e70, mi_switch 0x8c45f320,
cpu_switch 0x8beee6a0, sleepq_catch_signals 0x8c473a70, sleepq_switch 0x8c4738c0,
subr_trap_return_to_user 0x8bd1fb80. CAVEAT: DB is 14.22, console is 14.00 — slide is exact for
UNDRIFTED functions (the sleepq/mi_switch anchors matched byte-exact); a drifted ROP gadget would give
a wrong 14.00 address and crash. Verify non-anchor gadgets against a leak or anchor off the 3 frames.

### Phase 4 remaining (all mechanically enabled now)
1. Make kstack reclaim + the write coincide on the SAME page (reclaim is probabilistic at RECLAIM=64;
   went noisier after adding the GPU_W victim + WBUF/CMDW mmaps — heap perturbation or noise).
2. The saved-RIP slot to overwrite = the cpu_switch-return on the mi_switch frame (leak offset ~0x4b8,
   value 0x8c45f414). Overwrite it (GPU-DMA-write) with a stack-pivot gadget -> pivot RSP into the
   kstack (we GPU-write a ROP chain there) -> ROP: get td_ucred, `ucred+0x60 |= 1<<62`, clean return.
3. WAKE the thread: use select WITH A TIMEOUT (not NULL) so it returns through the corrupted RA.
4. KEY RISK: kernel ROP gadgets in 14.00 (DB is 14.22). Use undrifted-function gadgets (static+slide),
   verify against leaked anchors. This is the one remaining research problem.
