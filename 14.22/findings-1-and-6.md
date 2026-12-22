# Findings 1 and 6: blockpool/DMEM aliasing and dce EOP create/destroy race

This document consolidates the research on two kernel leads for the PS5 14.00/14.22 chain. Finding 1 is a blockpool entry-split desync that aliases DMEM; its static primitive is real, but console tests show the WebKit sandbox cannot reach the blockpool aperture, so the verdict is blocked. Finding 6 is a race in the dce EOP create/destroy path. The static primitive (a fixed write or a leaked slot) is real, but the arbitrary kernel read it was meant to give is dead in the game process because the 166-entry dce-event table caps live EOPs at about 17. No sandbox-reachable 4096-zone victim or holder has been found. The late verdict (2026-12-05) governs Finding 6; the late console verdict (2026-12-02) governs Finding 1.

## Status

| Finding or approach | Status | Reason |
|---|---|---|
| F1 entry-split desync (`blockpool_map`/`unmap` slot math omits `entry->offset`) | static only | Disassembly of 14.22 and a 13.60 cross-check agree. No console test of the stale-PTE trigger. |
| F1 DMEM physical UAF to kernel backing | open | Hinge unproven: whether a freed DMEM 64 KiB block can be recycled into kernel-owned memory. |
| F1 reserve-then-expand path from WebKit | superseded / blocked | Earlier static claim of "reachable with zero privileged calls" refuted on console (2026-12-02): expand returns -1 with free count 0 for WB_ONION and WC_GARLIC. |
| F1 expand errno | open (measurement artifact) | Console `ret=-1, errno=0`; no static return path yields errno 0. Errno read is masked; real code unknown. |
| F1 `/dev/dmem` credential gate in sandbox | open | Static gate at `0x805dac60`; whether the WebKit sandbox clears it is unknown statically. |
| F6 EOP fast-path UAF (window hit) | static only, plus game-process observations | 97 "window hits" in 103 creates (game process, 14.00). A hit does not prove the destroy landed in the post-unlock window. |
| F6 arbitrary read via op-2 gadget | dead (game process) | Needs a double-free, which needs the 32-slot pool to fill; the 166-entry dce-event table panics at 18 live EOPs (on console). |
| F6 double-free | dead | Pool ceiling, console bisect N=17 ok, N=18 panic. |
| F6 single-free write (path a) | static only | Fixed DMAP leak plus fixed `{+0x18,+0x20,+0x28}` write; not an arbitrary read. The reclaim must be a 4096 general-kmem allocation. Redundant with F12. |
| F6 arena leak campaign (steer-F1) | static only, untested | Design only. Relies on destroy racing the allocator's VA/occupancy writes. |
| F6 error-path re-walk double free (rewalk 4.3) | static only, untested | Armed only at 32/32 occupancy; cannot be reached given the event-table ceiling. |
| F6 getter candidates A2, A2-B, G2 | dead | No 4096-zone, offset-0, ungated, blocking, IOC_OUT getter among 9 sandbox devices. Largest ioctl argument is 273 bytes (`hmd_cmd` `0x81110103`); gc's largest is 136 (`0x80888123`). `hmd_dist` and `notification0` have no ioctl handler. |
| F6 IPv6 sticky-option getter | dead (static, fully read) | Ext-header buffers cap at 2048; the 4096 bucket is unreachable via sticky options. |
| F6 IPv6 RTHDR reclaim (C1, C2, F2) | dead (static) | RTHDR max non-priv 2040; priv gates on HOPOPTS/DSTOPTS/RTHDRDSTOPTS/NEXTHOP. |
| F6 holders H1, H2, I1, I2 | dead (static) | gc cannot be held blocked from user space, and the camera, hid and hmd sweep found no viable holder. The 13.60 gc handler `0x809322c0` matches 14.22 `0x809300a0`. zlib is the row below. |
| F6 `/dev/sce_zlib` IOC_IN holder (E1, H2) | static only; arming unresolved | Blocks on `softc+0xa8` with a verbatim 4096-zone chunk (static), but returns EINVAL, so it is not a getter. E1 (static) says a WebKit submit `0xc0305a01` arms the flag; H2 says only power-path suspend/resume arms it. Unresolved conflict. |
| F6 victim search for beta (V1, V2) | dead in WebKit (static) | No sandbox-reachable 4096-zone victim with `+0x20` dereferenced as a function pointer. CFI and W^X block control. The screen can miss pointers stored by another function, so this is a bound, not proof. |
| F6 comm-area aliasing | confirmed static | DMAP and GPU VA alias proven by layout. |
| F6 comm-area CPU/GPU writability | console-only unknown | Probes A and B not run. |
| F6 socket-zone reclaim (F2) | dead | Single-type zone, no controllable read getter. Earlier NOFREE premise was wrong. |
| F6 dce v0 shakedown (pid 80, 14.00) | confirmed on console | open fd 18; create(0x10)=0; query=0; destroy=0; re-query=-1. |
| F6 `dce_f6_race` (game process, 14.00) | confirmed on console (observations) | 103 creates ok; 97 window hits; does not prove post-unlock landing. |
| F6 bespoke non-dce 4096 getter on console | open | Not excluded; to find on console. |

## Confirmed facts

Firmware labels: "14.22" and "13.60" entries are static, from `kernel.elf` (14.22) and the 13.60 image. "14.00" entries are on-console or static-byte-identical as stated. No 14.00 kernel image exists; `kernel_14.00.bin` in `dumps/14.00/` is a 50 MB live `.data` dump only.

### Finding 1: blockpool and DMEM

**Syscalls and handlers (14.22, static; base `0xffffffff810aa950`, stride 0x30)**

| Item | Value |
|---|---|
| `blockpool_open` | syscall 653, handler `0x80bb7590` |
| `blockpool_map` | syscall 654, narg 5, handler `0x80bb8de0` |
| `blockpool_unmap` | syscall 655, narg 3, flags 0, handler `0x80bb9680` |
| `vm_map_clip_start` | `0x804d38a0` (shifts tail `offset += clippoint - start`) |
| `mtypeprotect` | `0x804d56c0` (correct) |
| minherit / madvise / mlock clip | `0x804d69f0` / `0x804d6590` / `0x804d6ff0` (no `OBJT_BLOCKPOOL` guard) |

**vm_map_entry offsets (static)**

| Field | Offset |
|---|---|
| `start` | +0x20 |
| `end` | +0x28 |
| `object` | +0x50 |
| `offset` | +0x58 |
| `eflags` | +0x60 |
| `inheritance` | +0x68 |
| object type byte | obj+0x9d; `0xb` = OBJT_BLOCKPOOL |

**Desync (static)**: map and unmap compute slot as `(addr - entry->start) >> 16`, omitting `entry->offset`.

**F1 trigger (static)**: `blockpool_open(0)`; `blockpool_map`; minherit or madvise to split at a 64 KiB-aligned M with M > S; `blockpool_unmap(M, 0x10000)` frees slot 0 and removes PTEs at M, leaving a writable PTE at S that points at the freed DMEM block. Freed blocks return to the free list `0x80aff320`.

**DMEM reserve ioctl (static, 14.22 `0xffffffff805db093`; 13.60 `0xffffffff805e21e3`)**

| Item | Value |
|---|---|
| Command | `0xc0288001` = `_IOWR(0x80,1,0x28)`; no-range variant `0xc0288011` |
| Core | `0x805cc730`; writes physical offset to `args[0x00]` |
| Device dispatch | `/dev/dmem` d_ioctl `0x805dac60` |
| Cap check | `0x80811680` for `0xc0288010`, `0xc028801b`, `0xc028801c` |

| Arg field | Offset | Note |
|---|---|---|
| searchStart | +0x00 | |
| searchEnd | +0x08 | clamped to 0x5000000000 |
| len | +0x10 | 64 KiB multiple |
| alignment | +0x18 | at least 0x10000 |
| memoryType | +0x20 | 0..0x14 |

Return codes: 0 success; 0x16 EINVAL; 0x23 no free region (ENOMEM after fo_ioctl remap); 0x10 GPU-VM sub-step failed.

**DMEM map ioctls (static)**: `0xc028801b` / `0xc028801c`, 40-byte arg: `+0x00` OUT GPU-VA start; `+0x08` OUT GPU-VA end; `+0x10` IN length; `+0x18` IN alignment; `+0x20` u32 type index 0..0x14 (not -1). No physOffset field. The handler forces VA into the `0x2500000000` band; caller's +0x00/+0x08 are overwritten. Binding helper `0x805cd020` walks `container+0x98`.

**DMEM container (static)**: global container array `0xffffffff83710e60`, stride 0x138, ids 0..4. `container = containers[proc+0x5c4]` when arg is -1. Free-space red-black tree: root +0x48, start +0x50, size +0x58, key +0x60. `dmem_container(N)` (syscall 586, `0x805d6ef0`, `priv_check(td,0x2ad)`) is needed only to switch containers.

**/dev/dmem credential gate (static, `0x805dac60`)**: `0x80811c50` / `0x80811c90` return EPERM under certain ucred bits; then container match; else capability `ucred[0x60] bit 0x3e` or `proc+0x588 & 0x10`. Whether the WebKit sandbox clears it: unknown statically.

**Blockpool ABI (static)**

| Item | Value |
|---|---|
| softc+0x60 | `proc+0x5c4` |
| GPU-VA window base | `(container==0) ? 0x4000000000 : 0`, at softc+0x38 |
| window end | softc+0x40 |
| free-block count | softc+0x4c |
| fo_mmap | `0x80bbc360`; requires `(prot & maxprot) ⊇ 0x33`; maxprot fixed 0x3f3; prot=0x03 gives EINVAL |
| mmap args | addr=0 valid; size 2 MiB-aligned; file offset 0 |
| open flags | bits 20/22 merged into f_flag only; do not affect CPU mappability |
| pool reserve | `0x80bbb590`; ENOMEM when free blocks < requested (0x20 blocks for 2 MiB) |
| expand ioctl | `0xc020a801`, handler `0x80bbbfb0`, no priv_check; arg `{size +0x00, gpuva_lo +0x08, gpuva_hi +0x10, enc +0x18, pad}` |
| query ioctl | `0x4010a802`; `free1`, `free2`, `total_free_blocks` |

**Expand failure (static)**: `0x805cc730` returns 0x23 at `0x80cc881` / `0x80cc89b` when `window_hi - window_lo < size`. Blockpool maps 0x23 to ENOMEM (0xc) at `0x80bbc10f`–`0x80bbc119`. Reserve does not create a GPU-VA region, so the container region table stays empty. The aperture (`container+0x98`, count `+0x8e`) is built only by a separate container VA-reservation routine (`0x805d0800`) on a graphics/init path.

**Expand return paths (static, `finding1-mmap-abi.md` 5c)**: success 0 (xp+0x08 written); window fail errno 12; pmap/insert fail 16; early arg reject 22; wrong cmd 25.

**Userland sequence (as designed)**: `blockpool_open(0)`; `ioctl(dmem_fd, 0xc0288011, ...)` reserve; `ioctl(bp_fd, 0xc020a801, {size=0x200000, gpuva_lo=0, gpuva_hi=0x5000000000, enc=0})` expand; `mmap(0, 0x200000, 0x33, MAP_SHARED, bp_fd, 0)`.

**Console results (2026-12-02, governs over static)**

| Step | Result |
|---|---|
| `blockpool_open(0)` | fd 5 or 8 (varies by run) |
| reserve `0xc0288011` | succeeded for WB_ONION (memType 0) and WC_GARLIC (memType 3); phys `0x2027a00000` |
| expand | -1 with free count 0, for both memory types |
| query after open | `free1=0 free2=0 total_free_blocks=0` |

**13.60 cross-check (F1, static)**: fo_mmap prot gate `0x80bbcacc` (14.22 `0x80bbc3cc`); query `0x4010a802` at `0x80bbc6a5` (14.22 `0x80bbbfd2`); expand `0xc020a801` at `0x80bbc6b6` (14.22 `0x80bbbfe0`). ABI firmware-stable.

**Static gap**: decimal-to-`sceKernel*` names are inferred (MEDIUM confidence). Numbers and struct layouts are kernel-derived (HIGH).

### Finding 6: dce EOP

**dce ioctl (14.22 and 13.60 identical layout, static)**

| Item | Value |
|---|---|
| Create/destroy/query command | `0xc0588212` = `_IOWR`, length 0x58, group 0x82, num 0x12 |
| Dispatcher | `0x808a1cf0` |
| Handler | `0x808a0ee0(softc, arg)`; no cred gate |
| Sibling ioctls | `0xc0188213` → `0x80a777c0`; `0x40d08214` → `0x80a74d30`; `0x9ce88211` → `0x80a76dc0`; all cred-gated (`0x80811680` at td+0x140); none touch the EOP list |
| `0x9ce88211` buffer | 7400 bytes → 8192 zone (not 4096) |

**Arg layout**

| Field | Use |
|---|---|
| arg+0x00 opcode | 0 create; 1 destroy; 2 query; else EINVAL (0x16) |
| arg+0x04 F | `F & 0x3000` nonzero → EINVAL; id = `(F>>8)&0x3F`; valid range [0x10, 0x3F] |
| create output | arg+0x08 = GPU VA; arg+0x10 = 0x170 |
| query output | arg+0x08..+0x20 |
| destroy output | none |

Encodings (steer-F1 4): CREATE = dword0 0, dword1 `id<<8`; DESTROY = dword0 1, dword1 `id<<8`; QUERY = dword0 2. Minimal create arg bytes `00 00 00 00 00 10 00 00`.

**EOP entry (0x840 bytes; identical 13.60 and 14.22)**

| Offset | Field |
|---|---|
| +0x08 | backpointer (softc) |
| +0x10 | 6-bit id |
| +0x18 | GPU VA |
| +0x20 | DMAP pointer |
| +0x28 | size 0x170 |
| +0x830 | pointer to 0x18-byte sub-object |
| +0x838 | list next |

List head `softc+0x68`. Sub-object: dword[0] capacity 0x40; dword[+4] head; dword[+8] tail; qword[+0x10] = 0.

**Query op-2 read gadget (byte-identical 13.60 and 14.22; 14.22 gate `0x808a10e0`, ring copy `0x808a12a2`)**

- `mov rcx,[rax+0x830]`; `mov edx,[rcx+4]`; `cmp edx,[rcx+8]`; `jne` ring path.
- Ring: `movsxd rdx,[rcx+8]`; `shl rdx,5`; `mov rbx,[rax+rdx+0x30]` then +0x38, +0x40, +0x48; `idiv dword [rcx]` (#DE if capacity 0); `mov [rcx+8],edx`.
- Copyout: user+0x08 = [A+0x18]; +0x10 = [A+0x00]; +0x18 = [A+0x08]; +0x20 = [A+0x10].
- Read target `A = EOP + 0x30 + sext(idx) * 0x20`. Relative read only.

**Destroy (op 1, static)**: `mov rax,[EOP+8]`; `mov rdi,[rax+0x18]`; `dce_free_eop(rdi, [EOP+0x18], [EOP+0x28])`; then `free([EOP+0x830], 0x18)`. Arbitrary free lever, not a read.

**Create path (14.22 addresses; 13.60 in parentheses, static)**

| Step | Address |
|---|---|
| gate | `0x808a0ef6` |
| malloc(0x840) | call `0x808a0f3c`, return `0x808a0f55` (13.60 `0x808a4a65`) |
| bzero | `0x808a0f65` |
| malloc(0x18) | `0x808a0f8a` |
| lock | `0x808a0fd1` (`0x808a4ae1`) |
| dup check (EBUSY 0x10) | `0x808a0fe0` |
| publish | `0x808a0ffd` / `0x808a1004` |
| unlock (opens window) | `0x808a1008` (`0x808a4b18`) |
| post-unlock write `qword[r15+0x28] = 0x170` | `0x808a100d` (`0x808a4b1d`) |
| dce_alloc_eop call | `0x808a1026` (`0x808a4b36`) |
| alloc-OK copyout | `0x808a11a2` |
| dce-event registrar call | `0x808a11bb` (`0x808a4ccb`) |
| fatal ud2 | `0x808a1247` (13.60 `0x808a4d57`) |

Panic format strings: `"%s[%d]:panic:"` and `"dce-usereop"`; line 215; output `dce-usereop[215]:panic: 0xc, pid, id`.

**dce-event registrar (`0x80e755e0`, static)**: global 166-entry table (0xa6) at BSS `0xffffffff840312d0`, 0x20-byte entries; registers 5 entries per EOP with type constants `0x6400000010`, `0x6500000011`, `0x6600000012`, `0x6000000013`, `0x6700000014`; failure returns 0xc. Source string `dce-event` at `0xffffffff814f14b3`. Unregister (destroy tail-call) `0x80e75860`, match on (state==3, +4==pid, +0x10==id); close bulk-clears a pid via `0x80e75960`.

**Allocator facts (static)**: malloc buckets are powers of two (`kz_size[] = 14, 30, 62, 126, 254, 510, 1022, 2046, 4094, ...`). 0x840 EOP goes to the 4096 zone; 0x18 sub-object to the 32 zone. `malloc(0x840)` and `malloc(0x18)` are M_WAITOK. Allocator 0xc returns at `0x80e1c5a7` (full) and `0x80e1c562` (size/ready). Event-table 0xc at `0x80e757fd` is the panic source.

**dce_alloc_eop (`0x80a74680`, 0xb7 bytes, no sleep, malloc, or lock; 13.60 `0x80a74820`)**: pool = ctx+0x98; one-time init `0x80e1c170` (13.60 `0x80e00400`); slot allocator tail-call `0x80e1c300` (13.60 `0x80e00590`). Per open: 32 slots, stride 0x200, region 0x4000, VAs `0xc80004000 + k*0x200`. Error return 0xc.

**Comm area and pool layout (static)**

| Field | Value |
|---|---|
| GPU VA base | `0xc80004000`, size `0x4000` |
| +0x00 | DMAP base |
| +0x08 | GPU VA base |
| +0x10 | length 0x4000 |
| +0x12 | ready byte |
| +0x14..+0x33 | occupancy[32] |

Aliasing: proven static. CPU and GPU writability: console-only unknown.

**Race helper addresses (14.22 / 13.60)**

| Helper | 14.22 | 13.60 |
|---|---|---|
| spin_lock | `0x808a13b0` | `0x808a4ec0` |
| spin_unlock | `0x808a13d0` | `0x808a4ee0` |
| global mutex | `0xffffffff83b44428` | `0xffffffff83b13698` |
| malloc | `0x80e1c6e0` | `0x80e00970` |
| free | `0x80e1c6f0` | `0x80e00980` |
| memset | `0x80460c20` | `0x80468ff0` |
| alloc inner | `0x80e1c170` | `0x80e00400` |

**Arena leak mechanism (steer-F1 3, static)**: destroy reads GPU VA and size before `dce_free_eop` at `0x80a74740`. If destroy's scan runs before the allocator writes VA (`0x80e1c5d6`) or before the occupancy mark (`0x80e1c5de`), the slot is never freed and one occupancy byte is burned while the creator still returns 0. Each win also leaves 5 dce-event entries, recovered by the next create/destroy pair on the same id.

**Observables (rewalk 5, static)**

| Observable | Meaning |
|---|---|
| after CREATE(X)=0, concurrent DESTROY(X)=0, immediate QUERY(X)=-1 (`0x808a10d6`) | fast-path window hit |
| zero live EOPs, fresh CREATE(probe) returns `0xc80004000 + m*0x200` | m = leaked slot count |
| CREATE(probe) = -1 | arena full |

13.60 cross-check: 74 of 74 addresses matched byte-for-byte (rewalk 6).

**Error-path re-walk (rewalk 4.3, static)**: armed only at occupancy 32/32. Re-walk check at `0x808a103f` (`cmp rax,r15`); NULL-deref panic at `0x808a1053` if the walk runs off the tail. Double free of one 0x840 chunk needs a destroy inside `0x808a1008`–`0x808a1036`, a same-address reuse create, and the relink. Not tested on console.

**IPv6 getter (static, fully read; firmware-stable 13.60 and 14.22)**

| Item | Value |
|---|---|
| ext-header buffer cap | 2048 (`(buf[1]+1)*8`, one-byte ext-len) |
| PKTINFO | 0x14 (32 zone) |
| NEXTHOP | at most 256 |
| `ip6_pktopts` struct | 0xd0 (256 zone); kernel pointers at +0x60, +0x68, +0x70, +0xb8 |
| content indirection | none (no `(ptr,len)`) |
| priv_check 0x1f9 | gates HOPOPTS, DSTOPTS, RTHDRDSTOPTS; not RTHDR, PKTINFO, NEXTHOP |
| `ip6_setpktopt` | 0x808419e0 (14.22) / 0x808467f0 (13.60) |
| `ip6_clearpktopts` | 0x808413f0 / 0x80846200 |
| `ip6_optlen` | 0x80842090 |
| malloc | 0x80e34bd0 / 0x80e18b50 |

**RTHDR (C1, C2, F2; static)**: RTHDR max non-priv 2040 (even length and type-0 enforced at store). 13.60 RTHDR path byte-identical.

**Socket zone (F2, static)**: `uma_zcreate("socket", 0x568, ...)` at `0x80716780` (14.22; 13.60 socket size 0x588). Fixed 2-byte write (`so_error = 0xa5`); no controllable read.

**Victim geometry (V1, V2, static)**: 39 fixed-immediate sites enumerated, all subsystem-only. CFI guards ops-table sinks (6461 `ror r64,3` in 14.22; 6436 in 13.60). Two unguarded direct `call [reg+0x20]` sites: `0x806a776f` and `0x80dc5808`. W^X blocks a DMAP data pointer.

**Console-observed F6 facts (game process, pid 80, 14.00)**: open `/dev/dce` O_RDWR = fd 18. create(id 0x10) = 0 (GPU VA `0xc80004200`, size 0x170). query = 0; destroy = 0; re-query = -1. Race run: child core 5 (500 unrolled destroys), main core 0 (tight create/query), respawned 6 times; 103 creates ok, 97 window hits.

**Ceiling on console (late verdict)**: N=17 ok, N=18 panic (`0x808a1247` path, dce-usereop panic).

## Dead ends

**Finding 1**
- Static "reachable with zero privileged calls" path: refuted on console (2026-12-02). Expand returns -1 with free count 0 from WebKit.
- Reserve-then-expand without an aperture: the container region table stays empty; expand fails.
- Changing memoryType to GARLIC as a fix for expand -1: static (window check fails first) and console (GARLIC also -1).

**Finding 6**
- Double-free via pool exhaustion: the dce-event table panics at 18 live EOPs (console N=18 panic). Cap is about 17.
- Pre-creating 32 live EOPs to fill the arena: invalid on 14.00. The arena must be filled by leaked occupancy, not live creates.
- Arbitrary read via single free: the free gives a fixed write (`{+0x18,+0x20,+0x28}`), not a read.
- IPv6 pktopts as a 4096 getter: struct lives in the 256 zone; content buffers cap at 2048.
- IPv6 RTHDR, HOPOPTS, DSTOPTS, NEXTHOP as 2047–4094 reclaim: RTHDR max 2040; priv gates block the rest (C1, C2, F2).
- IP_MSFILTER, SO_ACCEPTFILTER, SysV msg, `/dev/zlib` ioctl, mqueue as 4096 getters: rejected (A2, A2-B, G2). The `/dev/zlib` ioctl is only a blocking holder.
- ioctl M_IOCTLOPS and setsockopt M_TEMP as reclaim sources: closed.
- Socket-zone reclaim for a controllable read: single-type zone, no read getter (F2).
- β victim in the 4096 zone: no sandbox-reachable victim with `+0x20` dereferenced as a function pointer; CFI and W^X block control (V1, V2).
- Path (a) corrupting a 4096 victim in WebKit: no victim found.

## Open questions

**Finding 1**
- Exact errno of the failed expand. Console `ret=-1, errno=0`; static return-path table (12, 16, 22, 25) does not yield 0. The probe must recover the raw kernel return. Recorded as unresolved.
- Whether any container has an aperture covering the pool base (`0x805d0800` region not verified for the sandbox path).
- Whether the WebKit sandbox clears the `/dev/dmem` credential gate.
- Whether a DMEM allocation from the sandbox succeeds (`allocate_direct_memory2`); not run.
- Whether a freed DMEM 64 KiB block is recyclable into kernel-owned backing.
- Whether blockpool requires a GPU (GARLIC) memoryType; static unverified; console memType 3 also failed.
- Decisive probes pending: expand errno (ENOMEM means blocked; other means an aperture existed); DMEM allocation; expand with a real DMEM offset.

**Finding 6**
- Full `open("/dev/dce")` from the WebKit sandbox. Only `stat` confirmed.
- CPU and GPU writability of the comm aperture `0xc80004000` (Probe A: dce create, pipe write, `read(pipe_rfd, 0xc80004000, N)`; Probe B: Gnm WRITE_DATA). Not run.
- Path (a) fixed write (`+0x28 = 0x170`, `+0x20 = DMAP`) corrupting a game-process 4096 victim: unsearched.
- Whether `close()` really resets the dce-event table (`0x80e75960`), and so whether a fresh fd still panics at the 18th live EOP (`0x808a1247`). Not run on console.
- Winnability on retail SMP; whether steering to (c) rather than (b) is feasible.
- Usable dce id range, and whether the gate/id overlap is intentional.
- EOP pool cap and exact error code (about 0xc; not re-derived).
- Bespoke Sony `/dev` ioctl getter: not excluded; to find on console.
- IPv6 `setsockopt(IPPROTO_IPV6, IPV6_HOPOPTS or IPV6_DSTOPTS, buf, 2048)` from WebKit: expected EPERM, unverified on console.
- IPv6 kmem bucket boundaries and per-chunk overhead on 14.00: the one measurement that could overturn the 2048-cap argument. Not measured.
- 14.00 offsets: pending a self-dump once a read primitive exists.
- Whether a WebKit zlib submit (`0xc0305a01`) drives `softc+0xa8` to 1 and holds it (E1), or whether the flag is power-path only (H2). On-console test needed.
- G1 getter: a sandbox-open device command that is large `IOC_IN|IOC_OUT`, blocks, and returns 0 (so the `0x806f6125` copyout fires). Not found in the enumerated devices; console sweep item.
- Socket zone and `netcontrol(99)` sandbox reachability; `uk_flags` on the live keg (F2).

## Unresolved conflicts

- **F6 framing**: earlier WebKit-era "reliable double-free" framing vs late verdict (`finding-f6-game-read.md`, 2026-12-05, pool ceiling). Late verdict governs; both recorded.
- **F6 pool ceiling**: `finding6-alloc-eop-and-steering` gives 33 EOPs system-wide (16 pre-existing, 80 records, 17 more possible). Late verdict: N=17 ok, N=18 panic on console. `finding6-steer-F1` gives 17 live = 85 entries, so F in [85, 89] free at run start (77–81 pre-used). The code has no 17 constant. All recorded; none derived from a source constant.
- **F6 IPv6 bucket**: earlier plan (`kernel-audit-findings.md` Finding 6 section and `finding-6-vs-2-kernel-read-bootstrap.md` 2/5) assumed IPv6 RTHDR gives a 4096-bucket readback. The IPv6 getter analysis refutes this. Both recorded; later static analysis governs for bucket size.
- **F1 reachability**: static "reachable with zero privileged calls" vs console refutation (LIKELY BLOCKED). Later console result governs; static claim superseded.
- **F1 expand errno**: console `ret=-1, errno=0` vs static return-path table (12/16/22/25 only). Unresolved; the probe must recover the raw kernel return.
- **zlib device name**: the console opens `/dev/sce_zlib` (fd 10) and not `/dev/zlib` (H1). Notes that use `/dev/zlib` are wrong on this point.
- **F6 zlib holder arming**: E1 (submit arms `softc+0xa8`; on-console to confirm) vs H2 (flag is power-path only, not sandbox-armable). Both recorded; unresolved.

## Sources

All source files below are in git history. Original paths are recoverable with `git show d2b502e:<original path>`; original paths are found via `git ls-tree -r --name-only d2b502e | grep <name>`. Topic files live at `14.22/archive/<name>`, except `finding-f6-game-read.md` at `14.22/finding-f6-game-read.md`.

- `finding-f6-game-read.md`: late F6 verdict (2026-12-05); pool ceiling; v0 shakedown; race run; dead double-free plan.
- `finding6-getter-A2-B.md`: getter search; rejected candidates; fallback B.
- `finding6-getter-G2.md`: getter search continuation; excluded devices.
- `finding6-path-a-reaudit.md`: path (a) single-free reaudit; ioctl and setsockopt closed.
- `finding6-dce-ioctl-arg-layout.md`: dce ioctl command, arg layout, handler and create/destroy/query addresses.
- `finding6-race-dynamics.md`: race timing; post-unlock window; occupancy effects.
- `finding6-beta-commarea-writability.md`: comm-area aliasing; writability probes A and B (not run).
- `finding-6-vs-2-kernel-read-bootstrap.md`: F6 vs F2 bootstrap comparison; superseded IPv6 plan.
- `finding1-blockpool-analysis.md`: blockpool entry-split desync; offsets; trigger.
- `finding6-persist-E2.md`: persistence and holder candidates (E2 pass).
- `finding6-rthdr-reach-C2.md`: RTHDR reach (C2 pass); priv gating.
- `finding6-steer-F2.md`: socket-zone reclaim (F2); so_error write; no read getter.
- `finding6-victim-V1.md`: victim search for beta; sites enumerated.
- `finding6-victim-V2.md`: victim search continuation; CFI and W^X.
- `finding6-ipv6-getter-analysis.md`: IPv6 getter; 2048 cap; 256-zone struct; priv gates.
- `finding1-dmem-alloc-abi.md`: DMEM reserve ioctl ABI; container and credential gate.
- `finding1-mmap-abi.md`: map/expand ABI, return paths, console sequence and verdict.
- `finding1-dmem-path.md`: reserve/expand path.
- `finding6-steer-F1.md`: arena leak design and encoding, lines 1–468.
- `finding6-alloc-eop-and-rewalk.md`: error-path re-walk and observables, lines 1–242.
- `finding6-alloc-eop-and-steering.md`: ceiling record (33 EOPs), lines 1–275.
- `finding6-eop-fielduse-D1.md`: EOP field use, lines 1–204.
- `finding6-eop-fielduse-D2.md`: EOP field use, lines 1–235.
- `finding6-getter-A2.md`: getter search, lines 1–188.
- `finding6-rthdr-reach-C1.md`: RTHDR reach, lines 1–218.
- `finding6-holder-H1.md`: holder via generic `sys_ioctl` M_IOCTLOPS buffer, lines 1–204.
- `finding6-holder-H2.md`: zlib holder and power-path arming, lines 1–225.
- `finding6-holder-I1.md`: holder search continuation, lines 1–236.
- `finding6-holder-I2.md`: holder search continuation, lines 1–266.
- `finding6-getter-G1.md`: blocking `_IOWR` getter search, lines 1–233.
- `finding6-persist-E1.md`: `sys_ioctl` bracket, zlib head wait loop, candidate sweep, lines 1–231.

Other:
- `HANDOFF.md` (repo root): read lines 1–130 (status, chain, kstuff and hardware notes).

