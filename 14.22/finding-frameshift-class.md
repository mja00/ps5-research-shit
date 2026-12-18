# Frameshift-class primitive hunt — PS5 14.22 kernel (static only)

2026-12-06. Authorized Sony HackerOne audit. Static analysis of `14.22/kernel.elf` (unslid base
`0xffffffff80210000`) via the shared IDA 14.22 DB. Scope: find a **pin-and-advance** kernel write
primitive — a facility that (1) pins/translates a user buffer **once** (vm_fault_quick_hold_pages /
vslock / vm_map_wire / sf_buf_alloc / pmap_qenter), caching a raw kernel pointer, (2) **advances that
cached pointer writing records** from a submit loop / callout / interrupt, and (3) **re-validates the
bound incompletely** so an attacker-controlled stride/length lets the writes walk PAST the pinned
region into adjacent (groomable) kernel memory via the direct map. Goal: an N-byte kernel write with
**no freed-object reclaim**.

## Bottom line

**No clean frameshift-class primitive was found in the analyzable + sandbox-reachable surface.** Every
pin site I enumerated re-validates per bounded chunk, writes only into the user's own pinned pages, or
is not reachable from the WebKit sandbox. The device "ring" writes reachable from the sandbox are
either cap-62-gated, IOMMU/VMID-confined, or bounded copyout. The reachable timer facilities don't
write records into a user-configured buffer.

The hunt did surface **one adjacent, DIFFERENT-class lead worth a follow-up** (AJM fragment-queue
global-array copy, §4) and reconfirms the already-recorded cached-DMAP lead (device-sweep L4). Neither
is a pin-and-advance primitive.

| ID | Site | Pin mech | Reachable? | Advances cached ptr past pinned region? | Verdict |
|---|---|---|---|---|---|
| A | all 12 `vm_fault_quick_hold_pages` callers | qhp | mixed | No — qhp rejects over-pin; writes stay in pinned user pages | **Cleared** |
| B | `vm_fault_wire`/`vm_map_wire`/`vslock` callers | wire | mlock*/exec/mp3 | No — just wires existing user pages / not reachable | **Cleared** |
| C | `pmap_qenter` (0x80aeed00) | qenter | via A | No — only the map step inside bounded vmapbuf helpers | **Cleared** |
| D | `sendfile`/sf_buf | sf_buf | yes | No — per-page, copyout to socket | **Cleared** |
| E | dce flip-control ring (0x80a751e0 / ioctl_flip_control_raw) | — | yes | No — interesting writes cap-62 gated; ungated = 8-byte copyout / flag | **Cleared** |
| F | ajm batch (0x809006f0 / 0x80901a00) | copyin/DSP DMA | yes | No pin-advance; DSP I/O is IOMMU. **But** see §4 global-copy lead | Lead (diff. class) |
| G | gc submit / label write (wait_update_label 0x80928f70) | — | yes | No — VMID-forced GPU writes / internal ring-ctx fields | **Cleared** |

---

## 1. vm_fault_quick_hold_pages — enumerated and cleared

`vm_fault_quick_hold_pages` is at **0xffffffff80915430** (IDA auto-named
`msg_vm_fault_quick_hold_pages_count_max_coun` from its KASSERT string; confirmed by prologue +
semantics below). It is the FreeBSD transient page-pinner: pin a user VA range, return the held
`vm_page_t` array, caller uses them, then `vm_page_unhold_pages`.

**Why it cannot over-pin (the structural reason the class fails here).** Prologue
0x80915430–0x809154a0:

```asm
80915441 mov [rbp-30h], ecx                 ; prot
80915444 test rdx,rdx ; jz ...              ; len==0
8091544d lea rcx,[rsi+rdx+3FFFh]            ; addr+len+PAGE-1
8091545d and r14, ~3FFFh                    ; start = trunc_page(addr)
80915467 and rdx, ~3FFFh                    ; end   = round_page(addr+len)
80915472 cmp r14,rdx ; ja  fail             ; start>end
8091547b cmp r14,[rdi+20h] ; jb fail        ; start < map->min_offset
80915489 cmp rdx,[rdi+28h] ; ja fail        ; end   > map->max_offset
80915493 sub rcx,r14 ; shr rcx,0Eh          ; count = (end-start)/0x4000
8091549d cmp rcx, r9 (max_count) ; ja 80915621  ; count>max_count -> return -1
```

So qhp (a) forces the range to lie inside the target map's `[min_offset,max_offset]` (a real user
map), and (b) **returns -1 — not a panic — when the page count exceeds the caller's `max_count`
array size**. A caller can therefore never be made to pin more pages than its `ma[]` holds, and the
pinned region is always a genuine user VA range. The "count > max_count" string is a separate
assertion that the reject path pre-empts.

**All 12 call sites and their reachability / direction:**

| Caller | Subsystem | Sandbox-reachable | Why not frameshift |
|---|---|---|---|
| `extract_and_hold_user` 0x80526230 ← `decrypt_pup_header` 0x80525300 | PUP decrypt | No (secure boot) | — |
| `ppr_pfs_assetid_read_usepbuf` 0x80574130 | PFS asset read | via file read | copyout; writes user's own pages, block-bounded |
| `ppr_pfs_pmap_qenter` 0x80581bd0 | PFS crypto map | via file I/O | `max_count = ceil(len/0x4000)` (0x80581c87) → exact fit; crypto R/W into the pinned user pages, bounded by FS block (naps 256k) |
| `createChunkDesc`-cluster 0x80842fe0/a60/cf0 ← `pltauth_ioctl_nolock` 0x807f9b60 | SBL platform-auth DMA | No (authid-gated) | — |
| `sub_808bc4f0` ← bfs/m2b/ufs VFS helpers | filesystem DMA | via file I/O | DMA to/from the pinned user pages (b_bcount), not kernel memory |
| `0x80a110bd` (func-None chunk loop) | vmapbuf-style chunker | — | **prot=1 (READ)**; chunk = min(remaining,[rbx+0Ch]), `max_count=5`; re-pins each chunk, advances the *user* descriptor {ptr,remaining}, reads user data only |
| `sub_80c2f890` / `0x80c2f030` (`vm_page_hold_pages`) ← `bfs_ringbuffer_read`, `bound_nsid2_read_uio`, "session push buf" | BFS/NVMe block DMA | No (block dev) | device→pinned user pages |
| `sub_80cc8ce0` ← `cam_periph_mapmem`, `nvmecv` | CAM/NVMe vmapbuf | No (raw disk) | pmap_qenter exactly `count` pages (`max_count=8`), I/O within pinned pages |
| AIO 0x80da8830 | AIO | yes | **already audited & closed** (do not re-report) |
| `0x80eaac80` (func-None) | vmapbuf-style map | — | same as 0x80cc8ce0: pin `count` pages → pmap_qenter (0x80aeed00) → KVA used within the mapped window |

The two vmapbuf helpers (0x80cc8ce0, 0x80eaac80) *do* cache a KVA (`base = pmap_qenter(KVA_window,
ma, count); cursor = base + (addr & 0x3FFF)`), which is the right shape — but the KVA window is sized
to exactly `count` pages that were just pinned, the consumer (CAM/NVMe physio, read-direction DMA)
walks only `b_bcount` bytes inside it, and the whole helper is behind block-device fds the WebKit
sandbox can't open. No stride field lets the cursor leave the window.

**Conclusion:** qhp is not a frameshift vector on 14.22. Every consumer either re-pins per bounded
chunk, writes into the user's own pinned pages, or isn't reachable.

## 2. vm_map_wire / vm_fault_wire / vslock — cleared

- `vm_fault_wire` 0x80916720 ← only `vm_map_wire`(0x804d6ff0, the FreeBSD `vm_map_wire` /
  "unwire timeout" fn) and the mlock limiter 0x804d0eb0.
- `vm_map_wire` 0x804d6ff0 callers that touch user VAs: `sys_mlockall` 0x80ce1060, `mp3_ioctl_open_session_0`
  0x80c286c0 (the `aMp3VslockFaile` path), the app-comm-area setup 0x804ce580, SELF loader
  (`self_load_*`, `map_wired_relro_segment`), `process_exec`. mlock/mlockall merely user-wire pages
  already owned by the process (no kernel write). The SELF/exec/comm-area paths aren't content-reachable.
  The mp3 session wires a user buffer but `/dev/*mp3*` is **not** in the sandbox-openable device set
  (dce,gc,hid,ajm,ajmi,sce_zlib,camera,hmd_*,notification0,null,zero) and the decode output is DSP DMA.

None advance a cached kernel pointer writing records; user-wiring pins the user's own pages in place.

## 3. Reachable device "rings" — cleared

**dce flip control** (`sub_80a751e0` → `ioctl_flip_control_raw` 0x80a75e60, serving the flip-control
ioctls). Subcommands 3/6/8/9/10/11 are gated behind `sub_80811680` (= cap-62, cred+0x60 bit62) which
the WebKit process does not hold; the ungated subcommands (1,5,7) are an 8-byte `copyout`
(`dce_telemetry` → `sub_80460E00(...,8)`) or pure argument validation. The flip-done notification to
userland is delivered via a knote (the dce kqueue path), not a kernel write into a user buffer.
`dce_finfo_ioctl_set_flip_event_broadcast` 0x809ab5e0 only toggles a global byte
(`byte_83C111F0 = a1` for `a1<=1`), not a buffer registration.

**gc GPU submit / labels.** `wait_update_label` 0x80928f70 (← `gc_ioctl_internal`) writes only to
GPU-ring-context fields (`*(ctx+176)`, `*(ctx+184)`) and feeds `gc_insert_indirect_buffer`; there is no
user-indexed CPU write. Per the device sweep, submit/insert-IB force the VMID
(`& 0xdfbffffc | vmid<<23`) so GPU writes are confined to the process's GPU VM (IOMMU). Not a CPU
pin-and-advance.

**hid / camera / hmd / notification / sce_zlib.** Already cleared by `finding-sweep-devices.md`
(bounded count×record copies, dedicated single-page mmaps the kernel never indexes with values from
them, correct notification-ring arithmetic, zlib wires the user range for the job). Not re-derived here.

## 4. Lead (DIFFERENT class, not frameshift): AJM fragment-queue global copy

`/dev/ajm`/`/dev/ajmi` are sandbox-openable and were **not** covered by the device sweep. The ioctl
dispatcher is `sub_808b00b0` (group test `(cmd & 0x1FFF0000)==0x280000`, cmds 0xC0188200+). Batch-start
is `0x809006f0` (cmd 0xC0188207); it validates the user batch with only a **userspace-range** check
(`a2>>47==0 && 0x7FFFFFFFFFFF - a2 + 1 >= size`, 0x809008xx) and copies status out with explicit sizes
(`sub_80460E00(...,32)`), i.e. no pinned-pointer advance — the audio I/O itself is DSP/ACP DMA
(IOMMU, `bus_dmamap`).

However, the fragment-queue `0x80901a00` performs a fixed-slot copy into a **global BSS table** that
is worth a bounds trace:

```asm
; r12 = &byte_FFFFFFFF83CD3BB0 (fragment table), r13 = 344 * fragment_id
80901b0d lea rdi,[r12+r13+88h]        ; dst = frag_table + 344*id + 136  (slot is 344 B)
80901b15 lea rsi,[rbx+180h]           ; src = batch_struct + 384
80901b49 movsxd rdx,dword[rbx+120h]   ; n   = batch_struct[0x120]
80901b50 add rdx,rdx                  ; size = 2 * n
80901b53 call sub_FFFFFFFF80460CE0    ; memcpy(dst, src, size)
80901b6f cmp r15w, 0C800h             ; fragment-id bound (51200) checked AFTER, not the size
```

The slot is 344 bytes; offset 136 leaves **208 bytes** of headroom, so a size `2*batch_struct[0x120] >
208` (i.e. `[0x120] > 104`) walks into the adjacent fragment slot / adjacent globals — a **linear
global-array overflow**, not a pin-and-advance. The only visible bound here is on the *fragment id*
(`<0xC800`), not on the word count. Whether `batch_struct[0x120]` is attacker-controlled and unbounded
depends on the batch-parse that populates the 1264-byte `batch_struct` (`v43`) before this point; that
parse was not fully traced. **Follow-up:** trace who writes `v43+0x120` / `v43+0x180` in `0x809006f0`
and the parse it calls; if `[0x120]` comes from an unbounded user "command/param count", this is a
deterministic, reclaim-free global overflow (different class, but also no heap reclaim needed). Route to
an AJM-focused pass.

## Cleared (checked, no frameshift)

- vm_fault_quick_hold_pages: all 12 call sites (§1).
- vm_fault_wire / vm_map_wire / vslock: all user-VA callers (§2).
- pmap_qenter (0x80aeed00): used only as the map step inside the bounded vmapbuf helpers.
- sf_buf / sendfile (0x80a41e70): per-page map, copyout to socket.
- dce flip-control, gc submit/labels, and (for the pin-and-advance question) ajm batch (§3–4).
- hid/camera/hmd/notification/sce_zlib: deferred to `finding-sweep-devices.md`.

## Not fully covered (honesty)

- `callout_reset`/`taskqueue_enqueue` are not symbolized in this DB, so I could not machine-enumerate
  every callout handler. Rationale for deprioritizing: the timer facilities the sandbox can actually
  drive (`EVFILT_TIMER`, `setitimer`) only mark a knote ready or raise a signal — neither writes
  records into a user-configured buffer via a cached cursor, which is the shape required. A periodic
  "sample into my buffer" service (pmc/GPU-perf/sensor streams) sits behind cap/authid gates.
- The `trace_ctrl` sc734 handler (0x8030edd0) lives in the 0x80210090–0x80450d7b int3 region and is
  **absent from this ELF** — unanalyzable here. If any build ships a user-registered trace-record ring
  there, it is exactly the frameshift shape and must be audited from a different image.

## Follow-up findings (main agent, 2026-12-06)

- **trace_ctrl (sc 734) direct frameshift analog is DEAD on retail.** Its sysent thunk `0x8046e890` targets `0x8030edd0`, inside the 2.36MB `0x80210090..0x80450d7b` region that is 100% int3 (0xCC) **both on-disk and in the 13.60 LIVE RAM capture** (text fully captured; this range is CC, not zero/unmapped). So the whole region is disabled/dev-only code stubbed to int3 on retail; the ~593 calls into it are disabled paths. A periodic-tracer-class facility, if Sony ships one, lives here and is not reachable.
- **AJM reachability CORRECTION:** `/dev/ajm` and `/dev/ajmi` are **EPERM in the WebKit sandbox** (on-console devsweep 2026-12-02: ajm/ajmi sandbox-blocked). The static d_ioctl has no cap gate, but the devfs ruleset blocks the *open*. So the §4 AJM global-overflow lead is **game-process-only**, not WebKit-reachable.
- **AJM overflow still unverified:** the frag-fn `0x80901a00` has NO copyin; the memcpy src `v43+384` and count `v43[0x120]` are filled by the batch-start parser `0x809006f0` (bzeroes the 1264-byte `v43`, sets header `+0`/`+8`/`+16`, userspace-range-checks the user batch ptr at `a2>>47==0`). The command parse that would populate `v43[0x120]` from a user field was not fully traced; needs an AJM-focused pass to confirm user-control + unboundedness before it is a real primitive.
- **Net:** no sandbox-reachable no-reclaim write primitive of the frameshift (pin-and-advance) class exists; the one reclaim-free candidate (AJM global overflow) is game-process-only and unverified. Reinforces the game-process entry as the realistic path (same conclusion as the F7 work).

## AJM overflow verification (AjmVerify, 2026-12-06) — VERDICT: NOT AN OVERFLOW

Full trace of the batch-start `0x809006f0` → parser `0x80900be0` → frag-fn `0x80901a00` path.
The suspected frag-fn memcpy is, in asm:
```
0x80901af4  imul r12, r14, 158h            ; r12 = 344 * v16   (v16 = slot = r14)
0x80901b0d  lea  rdi, [r12+r13+88h]         ; dst = byte_FFFFFFFF83CD3BB0 + 344*v16 + 136
0x80901b15  lea  rsi, [rbx+180h]            ; src = v43 + 384
0x80901b49  movsxd rdx, dword ptr [rbx+120h]; count = *(int*)(v43+0x120)
0x80901b50  add  rdx, rdx                   ; size = 2 * count
0x80901b53  call sub_FFFFFFFF80460CE0       ; memcpy
0x80901b6f  cmp  r15w, 0C800h / jnb ...D9A  ; 0xC800 check — on v11 (frag id), POST-copy, PRINT-ONLY (no abort)
```
All four premises fail. This is **not** a reachable attacker-controlled reclaim-free overflow.

**(1) Size `2*v43[0x120]` is NOT a user word-count — it is an allocator page-count hard-capped at 64.**
`v43+0x120` (offset 288) is the first dword (`iFragmentCount`) of a bump-allocator control block, initialized by the 2nd of two `sub_FFFFFFFF806346C0` calls in the parser:
```
0x809010b8  call sub_FFFFFFFF806346C0
   rdi = [rbx+120h]  (a1 = v43+288)
   esi = 40h         (a2 = iMaxFragmentCount = 64  ← the cap)
   edx = 1           (a3 = initial count, stored to *(a1+0))
```
The allocator `msg_error_p_icurrentfragment_p_imaxfragmentc` (`0xffffffff806347d0`) grows the count by 1 per page, and sets its "full" flag (`*(a1+9)=1`) once `current+1 == iMaxFragmentCount (64)`, refusing further growth. So `v43[0x120] <= 64` ⇒ **memcpy size <= 128 bytes**. Slot headroom after +136 is 344−136 = **208 bytes**. 128 < 208: the copy always lands inside the destination slot (ends at slot+264, exactly where the count field is written next). **No size overflow is possible.** `v43+384` is that allocator's page-id array (`a1+96` of the +288 block), holding 16-bit kernel-assigned page indices — not raw user content (Q3: NO).

**(2) Slot index `v16` is drawn from a device-init free-id ring, not user batch data, and the array is partitioned.**
`v16 = (u16)(v15 + u8(softc+122))`, where `v15 = *(u16)(ring + 2*tail + 76)`, `ring = *(softc+112)`. The ring is a kernel SPSC free-list of **physical slot ids**; `ajmIdAllocatorRelease` (`0xffffffff8081c730`) pushes `slot − base(softc+122)` back, frag-fn pops and re-adds base. `ajmBatchQueueGameTerminate/SystemTerminate` (`0xffffffff80a898c0`) prove the global array `byte_FFFFFFFF83CD3BB0` is exactly **256 slots** of 344 B: **GAME = slots 0–207** (base 0, ring length 208), **SYSTEM = slots 208–255** (base 208, 48 ids). The partition and ring length are device-init constants, independent of the user batch. Before the copy, the frag-fn's ring-empty test (`if (tail == head)` → error `2157117447` "fragment already linked") blocks handing out an id when the pool is exhausted, so `v16` is always in the caller's partition. The `0xC800`/`v16>=0xD0(208)` logic only remaps the *parallel bitmap* index; it is not the physical-slot bound. **The slot index cannot be driven out of the 256-slot array from userspace.**

**(3) The post-copy `cmp r15w,0C800h` is a no-op.** `r15w = v11 = msg_error_pcontext_is_null(softc)` = an id popped from a **free-list allocator** `sub_FFFFFFFF80882EF0` (`0xffffffff80882ef0`), which only ever returns ids pre-populated at init (returns `0xFFFFFFFF` when empty). The other `v11`-indexed write (`*(u16)(qword_FFFFFFFF83B80458 + (v11<<10) + …)`) is therefore also bounded by the pool capacity (sized to the 0xC800 bitmaps), not by the user batch. The `0xC800` compare is a redundant debug assert that merely prints (`...D9A` falls through).

**(4) Sibling 136-byte copy in `0x809006f0`** (`dst = byte_FFFFFFFF83CD3BB0 + 344*v40 + 280`, `src = &v52`, size 136) uses the same `v40 = v16` free-list slot and a fixed size from kernel-local data (`sub_FFFFFFFF80882C30/BF0` results). In-partition, fixed size ⇒ not a primitive.

**User batch (`ioctl 0xC0188207`) influence is confined to:** which valid instance/fragment is referenced (14-bit `uInstanceIndex`, parser-validated `>= 0x3FFF` reject at `0x80900c…`), the opcode, and payload bytes that flow through the 64-page-capped stream allocator. There is **no** batch encoding that makes `v43[0x120] > 104` (cap is 64) or drives `slot`/`v11` out of range (both come from init-time kernel free-lists with empty-checks).

**Stopping bounds (addresses):** size cap `esi=0x40` at `0xffffffff80901094` enforced by `0xffffffff806347d0`; slot bound by the 208/48 partition rings (`ajmIdAllocatorRelease 0xffffffff8081c730`, terminate `0xffffffff80a898c0`) + empty-check error `2157117447` before the copy in `0xffffffff80901a00`; id bound by free-list allocator `0xffffffff80882ef0`.

**Conclusion: the AJM batch frag-queue is NOT a reclaim-free kernel write primitive. This last standing no-reclaim lead is closed.** The §4 candidate was based on the (incorrect) assumption that `v43[0x120]` is a raw user word-count with only a post-copy `0xC800` guard; it is actually a 64-capped allocator page-count, and the slot index is a kernel-managed partitioned free-list id.
