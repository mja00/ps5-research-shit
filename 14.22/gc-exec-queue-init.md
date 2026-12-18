# gc: how a context gets "submitting mode", and how to make the CP execute a user IB (14.22 static)

Sources: named DB scratch `/tmp/knw_A.i64` (Hex-Rays), rizin over `KIMUNAKI_PS5_kernel_1422.elf`.
The gc `d_open` at `0xffffffff8092eab0` (reached via thunk `0xffffffff80472430`) had no function
in the named DB; I re-created it in scratch and decompiled it (`gc_open_internal` per its own log string).

## TL;DR

1. **`ctx+0x36c` is not a submit/arm state.** It is the **GPU generation** ("gpu gen") copied into the
   context **once, in `d_open`**. No ioctl writes it. Values: 0/1 = PS4-compat GPU modes, 2 = PS5 native,
   3 = native on SoC 5082/5084.
2. The **Artemis loader runs inside a PS4 title (CUSA27389)**. The system-wide gen is 0/1 while it is in
   the foreground. That is why `0x4004813e` returned EPERM in 834y. "Our thread isn't in submitting mode"
   really means "our process is a PS4 backcompat process".
3. `0x80888123` is **not a submit**. It is context setup: a 0x88-byte memcpy to ctx+0x4c8, the
   wfdebug area, CWSR init, and ddid enable. It never touches the ring, so ret=0 with nothing executed is expected.
4. **The actual submit is `0xc0108102`** (`gc_submit_ring_work_count` → `gc_insert_indirect_buffer`).
   Its only gate is gen ≤ 3, which always holds. It copies 16-byte INDIRECT_BUFFER descriptors into the
   kernel's pipe0 GFX ring. It forces the IB's VMID to the caller's VMID and **commits wptr to the doorbell
   in the same call**. You do not need a separate init, arm, or doorbell ioctl.
   In gen 0/1 (the loader), `0xc020810c` does the same plus an EOP fence (gate gen ≤ 1).
5. Alternative route: a user compute HQD. Create it with `0xc0408121`, write PM4 into your own ring buffer,
   then ring its doorbell with `0xc010811c`. The only gates are "not a system authid" and the triple
   bounds.

## 1. Writers of `ctx+0x36c` (complete)

- Two stores in the whole kernel, both in `d_open` `0x8092eab0`:
  - `0x8092f343`: `mov [r14+0x36c], soc_get_model_class_index()`. Compositor branch (`ctx+0x30==1`,
    i.e. authid 0x4800000000000009 / 0x480100000000002c): log `"### HP3D(pipe1) Agc/Gnm Compositor.
    proc gen:%d gpu gen:%d vmid:%lu"`.
  - `0x8092f442`: `mov [r14+0x36c], [0x83bc1cac]`. Every other caller: log `"### GFX(pipe0) Game.
    proc gen:%d gpu gen:%d ub:%d vmid:%lu pid:%d"`. `ctx+0x370 = [0x83bc1cb0]` ("ub").
- `decomp_all.jsonl` grep for `+ 876) =` / `+ 219) =`: every other hit is a different struct
  (getnewvnode, mdbg, a53io, …). The gc rizin sweep 0x80920000–0x80940000 found only these two stores.
- `soc_get_model_class_index` 0x80682c10 = `((model-5082)&0xFFFD)==0 ? 3 : 2`. It always returns 2 or 3.
- The global `0x83bc1cac` is written only by:
  - `gc_driver_attach_init` 0x8092a5ab: boot. The value is the soc class, or dipsw 141 if dipsw 140 is set.
  - `gbase_mode_switch` 0x8092cc60. Its only caller is `gbase_set_output_mode` 0x80a40810, through ioctl
    `0xc0044512` of a gbase device (d_ioctl around 0x80a40610). On a base PS5 the mode→gen table
    `0x819b95e8` = {0:0, 1:1, 2:1, 4:1}, and mode 3 → 2.
  - **Gate:** both that device's `d_open` (0x80a40580) and its ioctl check `ctx_flag_test_bit62(ucred)`
    (`ucred+0x60` bit 62). The ioctl returns EPERM without it. This is the same cap-62 that game and
    WebProcess creds lack, so **an unprivileged process cannot change the gen.** ShellCore changes it.
- Gate idiom in `gc_ioctl_internal`: `_bittest(&0xFFFFFFF3, ctx->gen)`. It is true when gen ∉ {2,3},
  and the command then returns EPERM (or status 92 in the output buffer).

**Consequence:** a context's gen is fixed at `open("/dev/gc")` to whatever the system-wide mode is at that
moment. A WebProcess that opens `/dev/gc` while no PS4 title is in the foreground gets gen 2 (native), so
M23 is satisfied `[INFERENCE: the foreground native UI sets output mode 3; not observed live]`. The Lua
loader reuses the PS4 game's existing context (`gfx_find_queue_by_me_pipe(proc)` looks it up by pid), so
it is gen 0/1 and M23 can never be satisfied there.

## 2. What `open("/dev/gc")` does (the "queue context init")

`gc_open_internal` 0x8092eab0 (`a4` = td):

| step | code | gate / outcome |
|---|---|---|
| a | `gc_enter_exit_driver(pid,1)` 0x809301c0 | Open/teardown serialization only. Fails only if this pid's ctx is being torn down. SATISFIABLE |
| b | `ctx_desc_type_eq_0x4800000000000003(ucred)` → return 1 | One specific authid is refused (EPERM). WebProcess and games: SATISFIABLE |
| c | existing ctx for this pid (`gfx_find_queue_by_me_pipe` = search of the 6-slot table `softc+0x411d8..`) → refcount++ and `devfs_set_cdevpriv` | The same process reuses one ctx (the loader shares the game's) |
| d | vmspace+0x1ec (VMID) < 0 → `gbase_gvmsw_open()` (open the GPU VA space); failure → 2 | SATISFIABLE |
| e | `malloc(0x620)`; fields: `+0x30` = sys-authid (0x48..09/0x4801..2c), `+0x34` = !that, `+0x38` = authid 0x21/0x2d, `+0x3c` = `ctx_desc_type_is_default` | — |
| f | gen → `ctx+0x36c`; rings: `ctx+0x10 = 0x83b80b80` (pipe0 game GFX ring), `ctx+0x18 = 0x83b80b88`; `gc_gfx_queue_init_ring_buffer` on both, `ring+0xa0 = 0` | — |
| g | `ctx+0 = VMID`, `ctx+8 = softc` | — |
| h | `devfs_set_cdevpriv(ctx)` (`cdpd_list_insert_and_register`); `ctx+0x2c = pid` | — |
| i | `gc_check_async_suspend_timeout` 0x8053b990: **registers ctx in the 6-slot table** `softc+0x411d8 + 8*slot`, `ctx+0x168 = softc+0x1f8+slot*0x200` (compute-queue pointer table) | **7th distinct process → `panic("GC too may softc")`** (side note: kernel DoS if a sandbox could open from 7 pids) |

- Every ioctl goes through d_ioctl → `gc_enter_exit_driver(pid,3)`. That call **requires the step-(i) slot**
  (`gc_find_ctx_by_id(pid)` 0x8053ddd0); without it the ioctl returns 1.
- `gc_ioctl_internal` gets the ctx from the fd's cdevpriv: `thread_get_current_cpdd_list_head`
  = `td->td_fpop->f_cdevpriv->data`. **The ctx is per-file/per-process, not per-thread** (this corrects
  GC_IOCTL_SURFACE).
- So open() alone creates and arms everything kernel-side. No later ioctl "transitions" a ctx.

## 3. Execution recipe A: GFX ring IB submit (recommended)

Dispatch `0xc0108102` (= 3222307074) in `gc_ioctl_internal`:
`LABEL_32` → `LABEL_130` (dev sx lock) → `if (gen > 3) EPERM` → `gc_submit_ring_work_count` 0x80928c80 →
`gc_insert_indirect_buffer(ctx->ring(+0x10), arg.count, arg.ptr, ctx->vmid)` 0x80e264d0.

Before the switch, `LABEL_32` runs:
- `gc_wait_system_call_queue`: for a non-compositor ctx, this only takes the per-ctx busy flag `ctx+0x318`.
- `gfx_own_ring`: runs only if `ctx+0x188` (SQM) is set. It arbitrates pipe0 ownership with other processes
  and may sleep ("GCOW").

**arg (16 B, _IOWR):**
```
+0  u32  ignored (Gnm writes 0)
+4  u32  count            1..0xFFF   (0 → returns 0, no-op; >0xFFF → 0x804C000F)
+8  u64  user ptr → count × 16-byte IB descriptors (copyin; fault → 0x804C000E)
```
**IB descriptor (16 B), validated per entry:**
```
dw0  0xC0023F00 (INDIRECT_BUFFER) or 0xC0023300 (INDIRECT_BUFFER_CNST)   else 0x804C0010
dw1  IB GPU VA [31:0]                                                     (unchecked)
dw2  IB GPU VA [63:32]                                                    (kept as-is)
dw3  IB size in dwords [19:0], must be != 0                               else 0x804C0011
     kernel: qword(dw2|dw3) = bzhi(52) | (vmid & 0xF) << 56   → dw3[31:20] cleared, VMID forced
```
Then `gc_ring_commit_wptr` 0x805b2f50:
- `ring+0xc0 == 0`: `*(ring->doorbell + 8*(ring+0xc/2)) = wptr` → **the CP fetches and runs the IB.**
- `ring+0xc0 != 0`: the ring is bound to a suspend buffer (`gc_ring_bind_buffer`, set only by
  `gc_suspend_request_handle` / `gc_accept_suspend_locked`). The wptr goes to the shadow and runs
  later. **Precondition: the submitting process is not suspended (it is in the foreground).**
- Ring full → 16 (EBUSY).

**IB contents are not inspected by the kernel.** Put DMA_DATA in it:
`PACKET3(DMA_DATA=0x50, 5)` = `0xC0055000`, then CONTROL, SRC_LO, SRC_HI, DST_LO, DST_HI, COMMAND
(byte count | RAW_WAIT). Add WRITE_DATA (0x37) of a sentinel to a GPU-writable page as an execution
witness. `[INFERENCE: public AMD gfx10 PM4 encoding; CP firmware filtering not verified]`

**Memory requirements:**
- The IB, DMA src and DMA dst must be mapped in the caller's GPU VM. Map them with GPU prot bits:
  `PROT_GPU_READ` 0x10 for the IB and src, `PROT_GPU_WRITE` 0x20 for dst.
- `vm_map_insert_entry_locked` wires the entry and mirrors it into the gvmsw page tables
  (see finding-gpu-stale-pte.md §0).
- `[INFERENCE]` GPU VA = CPU VA under the process VMID.
- The IB runs with **our VMID** (forced), unprivileged. This is exactly the VMID whose stale PTEs the
  finding needs.

**Gen-0/1 alternative (the Lua loader):** `0xc020810c` (`gc_submit_cmd_buffer` 0x80928d80).
- Gate: gen ≤ 1. Also needs fewer than 16 pending fences (`softc+0x41130 ≤ 15`), else 0x804C0012.
- arg (32 B): +4 count, +8 descriptor ptr (same format as above), +16 u64 tag, +24 u32.
- After the IB it emits EOP, WAIT_REG_MEM and EOP into the kernel fence ring, which gives a kernel-side
  completion. Do NOT use the wait ioctl `0xc0048125` (blocking pair).

### Gates summary for recipe A

| gate | where | WebProcess (native UI foreground) | Lua loader (PS4 title) |
|---|---|---|---|
| open authid ≠ 0x4800000000000003 | d_open | SATISFIABLE | SATISFIABLE (already open) |
| slot registered (≤6 processes) | d_ioctl `gc_enter_exit_driver(pid,3)` | SATISFIABLE (open registers it) | SATISFIABLE |
| gen ≤ 3 (`0xc0108102`) | dispatch | SATISFIABLE (gen 2) | SATISFIABLE (gen 0/1) |
| gen ≤ 1 (`0xc020810c`) | dispatch | BLOCKED (gen 2 → EPERM) | SATISFIABLE |
| ring not suspend-bound (`ring+0xc0==0`) | commit | foreground required | foreground required |
| `gfx_own_ring` arbitration (only if ctx+0x188 set) | LABEL_32 | n/a for a fresh ctx | game's ctx has it; may sleep while another pid owns pipe0 |
| IB/data GPU-mapped in own VMID | CP | needs `mmap(..., prot\|0x10/0x20)` to succeed in that process | same |
| CP firmware PM4 filtering of DMA_DATA in a non-priv IB | HW | unknown | unknown |

## 4. Execution recipe B: user compute HQD

1. **`0xc0408121`** → `gc_init_queue_context` 0x80929260.
   - Dispatch gate: `gen >= 4 || sys-authid` → EPERM.
   - arg (64 B):
     ```
     +0  me     (1|2)            +4 pipe (<4)   +8 queue (<8)   (2,3,*) reserved → 0x804C000B
     +12 VQID   → CP_HQD_VMID[25:16]
     +16 u64 ring (PQ) base GPU VA → CP_HQD_PQ_BASE(_HI) (>>8)
     +24 u64 rptr-report GPU VA    → CP_HQD_PQ_RPTR_REPORT_ADDR(_HI)
     +40 u32 queue-size code       → CP_HQD_PQ_CONTROL.QUEUE_SIZE = v-1; also the doorbell value bound
     +44 u32 ≤1 (else EINVAL)      → reg 0x320F (queue priority/quantum area)
     +48 u64 EOP buffer GPU VA     → CP_HQD_EOP_BASE_ADDR(_HI) (>>8)
     +56 u32 EOP size (power of 2) → CP_HQD_EOP_CONTROL
     ```
   - Register identities come from the gfx10 offset delta 0x1260
     (`0x320B` = HQD_ACTIVE, `0x3211` = PQ_BASE, `0x3218` = PQ_DOORBELL_CONTROL, …).
   - HQD_VMID = ctx VMID.
   - PQ_CONTROL priv bits are set only when VMID==0, so a user queue is unprivileged.
   - The MQD is kernel-allocated (`gbase_map_to_vmid0_fixed_flags`).
   - Silent no-op (returns 0, nothing created) if `ctx+0x5b0==1` and another ctx owns `softc+0x41338`.
   - Slot already in use in this ctx → 0x804C0012. Allocation failure → 12.
   - An optional magic-triple path (keys 0x0769C766… / 0xAF1E80B7…) is entered only when
     `(acpi_cmp && dipsw0 clear) || ctx_desc_type_is_default(cred)`.
2. CPU-write PM4 (DMA_DATA …) into the ring at +16.
3. **`0xc010811c`** (`gc_query_queue_slot` 0x809296d0 → `nvme_queue_pair_set_doorbell_index` 0x807f7ea0).
   - Gate: not sys-authid.
   - arg {me, pipe, queue, wptr}: the slot must exist in this ctx, else 0x804C0001.
   - `wptr >> code == 0`, else EINVAL.
   - Writes `wptr` to the queue's doorbell, and **the MEC runs the ring**.
4. `0xc00c810e` (`gc_release_queue_slot`) frees it.

**Observation `[needs live check]`:** the "slot free" check in step 1 is per ctx (`ctx+0x64` flags), but
the hardware (me,pipe,queue) is global. `nvme_queue_hw_configure` 0x807f77f0 dequeues an active HQD
("Queue is still active") and reprograms it. So one process may be able to take over an HQD that another
process is using.

## 5. M23-gated commands (only useful for a gen-2/3 ctx)

PS5-native (Agc) frame path:
- `0xc0488131` `gc_update_queue_ptr` → `frame_open_emu`
- `0xc0188132` `gc_queue_write_data` → `gc_frame_submit_internal` (≤0x104 entries)
- `0xc0088133` frame close
- `0x80048127` `gc_set_queue_state` (sets `ring+0xa0` on both rings)
- `0xc010813b` `gc_get_queue_info` (version ids, out[8] = -1)

None of these are needed for recipe A.

## 6. Side notes

- `d_open` re-initializes the **shared** pipe0 rings (`gc_gfx_queue_init_ring_buffer` at 0x8092f544 and
  0x8092f567) for every *new* process context. Effect on a concurrently running game's ring is unverified
  (possible GPU DoS).
- `0x4004813a` returned 0 for the loader because it shares the game's ctx, whose `ctx+0x188` (SQM) is set.

## Next steps

1. Live: run recipe A from the **WebProcess** with a WRITE_DATA sentinel IB on a `mmap(PROT_READ|0x10|0x20)` page.
   - Compare the sentinel before and after `ioctl(gc, 0xc0108102, {0,1,&desc})`.
   - If the sentinel changes, swap in DMA_DATA.
2. In parallel, the same from the Lua loader (gen 0/1), where `0xc020810c` is also legal.
3. If the sentinel never lands, decompile `gc_ring_reserve_dwords` 0x805b2ed0 and `gc_gfx_queue_init_ring_buffer`
   0x805b2610 to confirm pipe0's HQD is active for a non-game opener. Also check whether `mmap` with GPU prot is
   allowed in that container (`proc+1472` gate per finding-gpu-stale-pte.md R3).
