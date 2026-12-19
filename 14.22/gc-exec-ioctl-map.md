# /dev/gc execution path: ioctl → handler → gate map (14.22, named DB, Hex-Rays)

Goal: get the gfx CP to actually fetch and run a user PM4 `DMA_DATA`. Every row below comes from
decompiling `gc_ioctl_internal` (0xffffffff80926970) and the workers it calls (scratch
`/tmp/knw_B.i64`; raw dumps in `/tmp/gcB/*.c`). Decimal constants in the pseudocode were mapped
back to command hex.

## 0. Headline

- **`0x80888123` is not a submit.** Its case body (dispatcher, before the busy/arbitration block)
  does: `ctx+0x550 = 1`; `memcpy(ctx+0x4c8, arg, 0x88)` (`hv_vcpu_state_copy_wrapper` 0x8059a4c0);
  `gc_prepare_wfdebug_data_area`; `gc_acq_cwsr_initialize`; optional DDID address write from
  `arg+0x40` (`gc_set_ddid_enable`, cached at ctx+0x588); then `cwsr_trap_handler_configure`.
  It sets up the process's GPU debug/CWSR info and never touches a ring, so `ret=0`
  with no execution is the expected result.
- **The real submits are `0xc020810c` (`gc_submit_cmd_buffer`) and `0xc0108102`
  (`gc_submit_ring_work_count`).** Both copy user INDIRECT_BUFFER packets straight into the shared
  gfx primary ring (`ctx+0x10`), force VMID = this process's VMID, and **ring the doorbell
  inside the kernel** (`gc_ring_commit_wptr` 0x805b2f50: `*(u64*)(ring+0x98)[ring+0xc/2] = wptr`).
  No queue-create or "arm" ioctl is needed first. `gc_open` already bound the context to the gfx
  pipe0 ring and cleared its staging mode.
- **Mode `ctx+0x36c` is the GPU generation, not a submit state.** `gc_open` (0x8092eab0, the
  d_open) copies it from the global `dword_83BC1CAC`, which only `gbase_mode_switch` (called by
  `gbase_set_output_mode`) and `gc_driver_attach_init` write. Values: 0/1 = PS4 legacy (base/Pro),
  2/3 = PS5 native (Agc); `gbase_mode_switch` clamps it to 0..3. No ioctl writes it.
  The `{2,3}` commands are the **Agc frame path**. The `≤1` commands are the **legacy Gnm path**.
  Live `0x4004813e → EPERM` means our game ctx is in mode 0/1, so the loader is in a PS4-mode
  title. Because the legacy path is gated `mode ≤ 1`, it is open to us.

## 1. Entry gates (every gc ioctl)

| # | where | check | unprivileged container-0 / game |
|---|---|---|---|
| G0 | `0x809300a0` cdev d_ioctl → `gc_enter_exit_driver(p_pid, 3)` 0x809301c0 | `gc_find_ctx_by_id(pid)` must exist (created by d_open of /dev/gc) and not be closing (`ctx+0x5c8==0`, state `ctx+0x5c0 != 2`); else 1 (EPERM). Takes an in-ioctl refcount. | **SATISFIABLE**: open /dev/gc first. The ctx is **per-PID**. The Lua loader therefore shares the game's own ctx. |
| G0' | `gc_ring_match_active_pid` 0x80926940 | Its only caller is `sched_cpu_mutex_dequeue`, so it is **not on the ioctl path**. | n/a |
| G1 | `gc_ioctl_internal` top | `dword_83BC1B08` (system suspend) → 1 | SATISFIABLE (not suspended) |
| G2 | `thread_get_current_cpdd_list_head` 0x806a4c60 | `td+0x2b8`→`+0x38`→`+8` cdevpriv → ctx | SATISFIABLE (call on the gc fd) |
| G3 | `proc_is_kind_0x4800_0009_or_0x4801_002c(td_ucred)` | `ucred+0x58 ∈ {0x4800000000000009, 0x480100000000002c}` = **A** (system) | We are **!A**. Some commands *require* !A. |
| G4 | LABEL_32: `gc_wait_system_call_queue(ctx,cmd,0)` 0x8053b6b0 | For !A: per-ctx busy flag `ctx+0x318`; it only waits for another in-flight ioctl on the same ctx | SATISFIABLE |
| G5 | LABEL_32: `if (ctx+0x188) gfx_own_ring(ctx)` 0x80b17860 | gfx-ring ownership arbitration (`dev+0x41294`). If another process owns gfx, we sleep up to about 10 s ("The other pcocess(%d) uses gfx") and then fail. | **Game loader: SATISFIABLE** (same process/ctx as the gfx owner). **WebProcess while a game renders: may time out or contend**, so test with no game running. |

## 2. Command → handler → gate → callee table (cmds relevant to queue/submit)

`M` = `ctx+0x36c` (GPU gen). The EPERM test is `_bittest(0xfffffff3, M)`, which passes only for M∈{2,3}.
"→status" means ioctl returns 0 but writes the error into the out buffer (**trap for live tests**).

| CMD | IOC size | handler | gate (beyond G0–G5) | calls | role |
|---|---|---|---|---|---|
| **0xc020810c** | 32 | `gc_submit_cmd_buffer` 0x80928d80 | **M ≤ 1** (else 1) ; `ctx+0x10 != 0` ; outstanding fences `dev[66636] ≤ 15` (else 0x80b40012) | `gc_insert_indirect_buffer` → doorbell; then EOP + WAIT_REG_MEM + WAIT_REG(0x306d) + EOP(fence slot, `seq|vmid<<32`) + NOP | **legacy Gnm submit with fence** |
| **0xc0108102** | 16 | `gc_submit_ring_work_count` 0x80928c80 | **M ≤ 3** (always true; mode is clamped to 0..3) | `gc_insert_indirect_buffer(ctx->ring, arg+4, arg+8, vmid)` → doorbell | **bare IB submit, no fence** |
| 0xc018810a | 24 | `gc_submit_with_pid` 0x80928cb0 | **A** + M∈{2,3} | IB insert with *target pid's* VMID | BLOCKED (system authid) |
| 0xc0408121 | 64 | `gc_init_queue_context` 0x80929260 | `M ≥ 4 or A` → EPERM, so effectively **!A**; runs `gfx_drain_ring_queue` first; silently returns 0 without creating a queue if `ctx+0x5b0==1 && dev+0x41338 ∉ {0, ctx}` | `nvme_queue_pair_alloc` 0x807f70f0 (MEC HQD/MQD), `nvme_queue_pair_setup` 0x807f7770 | create **compute HQD** (me/pipe/queue), not needed for gfx |
| 0xc010811c | 16 | `gc_query_queue_slot` 0x809296d0 | !A (+ suspend-pending flush if M≥2) | `nvme_queue_pair_set_doorbell_index(q, arg+0xc)` | bind doorbell index to a created HQD |
| 0xc00c810e | 12 | `gc_release_queue_slot` 0x80929520 | !A | | destroy HQD |
| 0x80048127 | 4 | `gc_set_queue_state` 0x80929190 | M∈{2,3} | writes `ring+0xa0 = (arg!=0 or ctx+0x20)` on ctx+0x10/0x18 | Agc flag, not exec |
| 0xc010813b | 16 | `gc_get_queue_info` 0x809291e0 | M∈{2,3} | `gbase_get_cg_ids` | version shorts |
| 0xc0488131 | 72 | `gc_update_queue_ptr` 0x809290a0 → `frame_open_emu` 0x8096bf50 | busy/arb + **M∈{2,3} → status `arg[16]=92`** | | Agc FRAME_OPEN |
| 0xc0188132 | 24 | `gc_queue_write_data` 0x809290f0 → `gc_frame_submit_internal` 0x8096c190 | **M∈{2,3} → status `arg[4]=92`**; needs `ring+0xd0==1` (frame open) | | Agc in-frame IB list |
| 0xc0088133 | 8 | `frame_close_emu_ring_submit` 0x8096c610 | **M∈{2,3} → status `arg[1]=92`** | `gc_ring_commit_wptr` | Agc FRAME_CLOSE |
| 0x80448124 | 68 | `gc_wait_update_label` 0x80928f70 | M∈{2,3} | | Agc label |
| 0xc0088101 | 8 | `gc_pm4_gc_switch_buffer` 0x80e266a0 | M ≤ 3 (drains ring first) | 2-dword `0xc0008b00` SWITCH_BUFFER → doorbell | legacy |
| 0x80888123 | 136 | inline (see §0) | none for the copy; the DDID write needs !A & (dipsw 0xa7 \| M∈{2,3}) & slot empty | `gc_set_ddid_enable` 0x809285a0 | **init/debug info, NOT a submit** |
| 0x8004813f | 4 | `gc_set_ddid_slot_mask` 0x809283d0 | !A + M∈{2,3} | | |
| 0x4004813e | 4 | inline `gc_is_any_pending` | M∈{2,3} | | live EPERM ⇒ our M∈{0,1} |
| 0x4004813a | 4 | inline `gc_suspend_try_acquire` | `ctx+0x188 != 0` else EINVAL | | live ret 0 |
| 0xc008811b | 8 | inline | busy only | `gc_copyout_vtotal_stats`, `pmap_extract_pte_frame` | comm-area DMAP alias (C2) |
| 0xc0048125 / 0xc0108139 | 4 / 16 | `gfx_drain_ring_queue` + `gc_suspend_request_handle` | busy | `gc_ring_bind_buffer` (the **only** setter of ring staging `ring+0xc0=1`) | **suspend/WAIT: never send.** It switches the ring into staged mode, so submits would stop reaching the doorbell. |

Not called by any ioctl: `gc_ring_init_queues` (0x80aa00e0, ring bring-up at attach/reset).

## 3. Why the IB path executes (ring/doorbell facts)

- `gc_open` (Game branch, `### GFX(pipe0) Game.`) sets `ctx+0x10 = qword_83B80B80` (gfx pipe0
  primary ring) and `ctx+0x18 = qword_83B80B88`, `ctx+0x36c = dword_83BC1CAC`,
  `ctx+0 = vmid` (`vmspace+0x1ec`, created by `gbase_gvmsw_open` if absent). It also writes
  `ring+0xc0 = 0` and `ring+0xc8 = 0` on both rings (0x8092f4f0..f531), which means **direct mode**.
- `gc_ring_reserve_dwords` 0x805b2ed0: with `ring+0xc0==0` it reserves in the real HW ring
  (`as_ring_loc_alloc_entries(ring+0x88)`).
- `gc_ring_commit_wptr` 0x805b2f50: with `ring+0xc0==0` it advances the ring head and writes the
  **doorbell**: `*(u64*)(*(ring+0x98) + 8*(ring+0xc / 2)) = wptr`. This runs inside the submit
  ioctl. No user doorbell is needed.
- Staged mode (`ring+0xc0=1`) is set **only** by `gc_ring_bind_buffer` 0x805b32e0. Its callers are
  `gc_suspend_request_handle` / `gc_accept_suspend_locked` and one more inside the suspend cluster
  (byte-scan: the only nonzero `mov dword [r+0xc0],imm` in the gc/ring range is 0x805b3317). Do
  not send 0xc0048125/0xc0108139.

## 4. `gc_insert_indirect_buffer` (0xffffffff80e264d0): what the kernel accepts

```
count = arg+4 (u32), 1..0xfff          (0 -> return 0 no-op; >0xfff -> 0x80b4000f)
reserve 4*count dwords in ring
copyin(user=arg+8, ring_slot, 16*count)            // straight into the ring
for each 16-byte entry e:
    e.dw0 must be 0xC0023F00 (INDIRECT_BUFFER) or 0xC0023300 (INDIRECT_BUFFER_CONST)
          else rollback, 0x80b40010
    q = e.dw2 | (u64)e.dw3<<32
    (q & 0x000FFFFF00000000)==0 -> rollback, 0x80b40011      // IB_SIZE (dw3[19:0]) != 0
    q = bzhi(q,52) | (vmid&0xf)<<56     // keeps dw2 (IB_BASE_HI) + dw3[19:0]; clears dw3[31:20]
                                        // (CHAIN/VALID/PRIV/cache) and forces VMID = ctx+0
commit wptr -> doorbell
```
`e.dw1` (IB_BASE_LO) is copied unmodified, so keep its low 2 bits zero. The CP fetches the IB at
`dw2:dw1` **in our VMID**. Every address inside (including DMA_DATA src/dst with
src_sel/dst_sel = 0) is translated through our process's GPU page tables.

## 5. The recipe

### 5a. Preferred: `0xc0108102` (gate M≤3, so it works in any GPU gen; no fence)
```
fd = open("/dev/gc", O_RDWR)                  // G0: creates/attaches this PID's ctx
// GPU-visible memory in OUR VMID (see 5c): cmdbuf (IB), src, dst
cmdbuf[0..6] = PM4 DMA_DATA:
   0xC0055000                                 // PACKET3(DMA_DATA=0x50, count=5)
   ctl  = (1u<<31)                            // CP_SYNC ; engine=ME(0); src_sel=0 DAS; dst_sel=0 DST_ADDR
   src_lo, src_hi, dst_lo, dst_hi             // GPU VAs in our VMID
   cmd  = byte_count & 0x03ffffff             // (+ RAW_WAIT bit30 if desired)
pad with type-3 NOPs (0xC0001000 | ...) or type-2 0x80000000 to 8-dword multiple
ib[0] = { 0xC0023F00, (u32)cmdbuf & ~3, (u32)(cmdbuf>>32), ndw /*IB_SIZE, dwords*/ }
struct { u32 pad0; u32 count=1; u64 ib_ptr=&ib; } a;   // 16 bytes
ioctl(fd, 0xc0108102, &a)   // ret 0 => packet is in the gfx ring and the doorbell was rung
poll dst until it changes
```
### 5b. Legacy-with-fence: `0xc020810c` (gate **M ≤ 1**; our game ctx passes per live 0x4004813e EPERM)
```
struct {                 // 32 bytes, _IOWR
  u32 +0x00  unused by worker
  u32 +0x04  count (1..0xfff)
  u64 +0x08  user ptr -> count x 16-byte IB packets (same rules as §4)
  u64 +0x10  user tag, stored in the dev fence-log slot (+8)
  u32 +0x18  passed as last arg of the 2nd EVENT_WRITE_EOP (flags)
  u32 +0x1c  unused
}
```
The kernel appends EOP → WAIT_REG_MEM → WAIT_REG(0x306d, mask 0x4000000) → EOP(fence slot,
`seq | vmid<<32`, int=1) → NOP. A 16-slot fence ring is shared device-wide, and at most 15 fences
can be outstanding. It also invokes a CFI-checked trace hook at `dev+0x40e88`.

### 5c. Not in the gc handlers: GPU mapping
The IB and its DMA addresses must be mapped in this process's **GPU VA space** (VMID = `ctx+0`,
`gbase_gvmsw`). On PS5 that means dmem mapped with GPU read/write protection
(`SCE_KERNEL_PROT_GPU_READ|GPU_WRITE`, 0x10|0x20) at the same VA the CPU sees.
`[INFERENCE: not decompiled here; the gc ioctls never map memory; they consume GPU VAs]`.
If an IB or DMA address is unmapped in our VMID, the result is a GPU page fault / ring hang,
which the game shares.

### 5d. Optional: compute HQD path (not needed)
`0xc0408121` (create MEC queue, !A) → `0xc010811c` (set doorbell index) creates a compute queue
whose ring lives in user memory. It can only execute once the wptr/doorbell is driven. The next
handler to decompile for that path is `nvme_queue_hw_configure` (called by `nvme_queue_pair_setup`
0x807f7770): it holds the MQD wptr-poll and doorbell fields. The gfx-ring route above already
gives in-kernel doorbell execution, so this is only a fallback.

## 6. Gate verdicts for an unprivileged process

| gate | game Lua loader (PS4-mode title, M∈{0,1}) | WebProcess (container 0) |
|---|---|---|
| G0 ctx exists | SATISFIABLE (game's ctx) | SATISFIABLE (its own open creates ctx + GPU VA space) |
| G3 authid | !A: fine for 0xc0108102/0xc020810c (no A needed) | same |
| G5 gfx ownership | SATISFIABLE (own process) | **RISK**: sleeps ≤ ~10 s and fails if a game owns gfx. Run with no game active. |
| 0xc0108102 M≤3 | **PASS** | **PASS** (mode is clamped to 0..3) |
| 0xc020810c M≤1 | **PASS** (live 0x4004813e EPERM ⇒ M∉{2,3}) | depends on `dword_83BC1CAC` at its open time; at shell with no PS4 game it is likely 2/3 ⇒ EPERM `[INFERENCE]`. Use 0xc0108102. |
| 0xc018810a | BLOCKED: requires A (`ucred+0x58` ∈ {…0009, …002c}) | BLOCKED |
| Agc frame cmds (0xc0488131/32/33) | BLOCKED by M∈{2,3} (status 92) | only if its M∈{2,3} |
| IB content | header must be IB/IB_CONST; VMID forced to ours, PRIV cleared | same |

Live-test hygiene: check `ret` **and** the in-buffer status for the frame commands. Never send
0xc0048125/0xc0108139: they enter suspend and switch the ring to staged mode. A faulting IB hangs
the shared gfx ring.
