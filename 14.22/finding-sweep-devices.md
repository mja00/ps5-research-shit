# Device-surface sweep (sandbox-openable /dev nodes), PS5 14.22: static only

2026-12-05. Authorized Sony HackerOne audit. Static analysis of `14.22/kernel.elf` (unslid base `0xffffffff80210000`): IDA 14.22 DB for asm and xrefs, plus Ghidra 12.2 headless decompiles for the functions Hex-Rays would not decompile (MERR_BADCALL). Scope: d_open/close/read/write/ioctl/mmap/kqfilter of gc, camera, hmd_cmd, hmd_3da, hmd_snsr, hmd_dist, hmd2_cmd, notification0, sce_zlib, hid (except 0xc0484851 sub-op 2 = F14) and dce (except 0xc0588212 = F6 and filter -13 = F7). Gate facts used: cap62 = `0x80811680`, system-authid = `0x80811e10`, WebKit = proc type 2 and fails both.

## Bottom line

I found **no new sandbox-reachable kernel memory-corruption bug** in this surface. The one finding I can back with instruction-level evidence is a **user-triggerable kernel panic (DoS)**: munmap of the app comm area. Several inventory facts used by earlier work were wrong and are corrected below. The most valuable leads are the gc `d_mmap` (nprot is not checked and the physical window it maps is unidentified) and the stale DMAP pointers that gc and dce keep to the comm area.

| ID | Item | Class | Primitive | Reachable from WebKit | Confidence | Jailbreak-relevant? |
|---|---|---|---|---|---|---|
| D1 | munmap(app comm area 0xc80000000..0xc80048000) → `vm_map_delete` waits 5×hz on a system wiring that is never released → `"unwire timeout"` panic | logic / DoS | kernel panic | Yes (munmap is ungated; WebKit has the comm area per the F6 shakedown) | Medium-high (control flow verified; the per-entry "expected" wired count is inferred) | No (DoS). It also matters because it is the only thing keeping L4 from being a physical UAF. |
| L1 | gc `d_mmap` ignores nprot; maps a global 16 KiB physical window *(gc softc+0x41148)+0x4000 as uncached RW into any non-system process | possible privilege/integrity bug | user RW mapping of an unidentified physical range | Yes (gate only *denies* system authids) | Code: high. Impact: unknown | Possibly. If the range is MMIO or kernel-consumed memory, yes. |
| L2 | HID raw-device reads by user slot index with no ownership check (sub-ops 1/3/5, ioctl 0x80204829); sub-ops 1/3 also advance the device's shared read index | info leak / interference | read any connected pad's input, steal its reports | Yes (all ungated) | High | No |
| L3 | hmd_dist / hmd2_cmd `d_mmap` ignore offset and prot (user can write kernel-produced pages) | integrity | write the HMD distortion/IMU shared page | Yes for hmd_dist (opens in the sandbox). hmd2_cmd shares the pattern | High | No (dedicated page; the kernel never indexes with values from it) |
| L4 | gc ioctl 0xc008811b and dce pool init `0x80e1c170` cache DMAP pointers to the comm-area pages without holding them | latent physical UAF | write a fixed dword / bzero 0x200 slots in a freed physical page | Only if a VM path can free those pages (munmap panics, see D1) | Medium (latent) | Yes, if paired with a page-freeing VM path (hand-off to VmDmemAudit) |
| L5 | camera `luke_mmap` exposes the 32 MiB frame buffer read-only to any process; the buffer is freed at camera detach while dev-pager mappings persist | privacy / physical read-after-free | read camera frames; stale read on unplug | Read: yes. Unplug: physical action | Medium | No |

## D1 — munmap of the app comm area panics the kernel (DoS)

**How the area is created.** The `vmid_assigned` eventhandler `0x804deed0` runs `vm_map_create_app_comm_area` (`0x804ce580`). It is invoked on GPU VMID assignment from `gbase_gvmsw_open 0x80bfaea0`, which gc open calls at `0x8092ee9e` and dce pool init calls at `0x80e1c224`. It does:

```
local_30 = 0xc80000000
80ce1790(map,&local_30,0x48000,prot 0x33,maxprot 0x33,flags 0x3011,0,0,0)   ; vm_mmap anon, MAP_FIXED
804d6ff0(map, 0xc80000000, 0xc80048000, 0)                              ; vm_map_wire, flags 0 = SYSTEM wiring
```

`0x804d6ff0` with `(flags & 1) == 0` bumps `entry->wired_count` (`+0x6c`) without setting USER_WIRED (Ghidra lines 124–128). The anonymous insert goes through the container-charge path (`0x804cf9c0`, `bVar26=true`), so the entry's `+0x140` "GPU-wired" bit 0x20 is not set (lines 367–372, 404–423).

**The munmap path.** `sys_munmap 0x80ce06e0` only checks `[addr,end)` against the map's min/max and then calls `vm_map_delete 0x804d13d0`. For a user map, `vm_map_delete` compares the system-wired count against Sony's expected value:

```asm
804d1794 movzx esi, byte [r15+140h] ; and sil,20h ; shr sil,5
804d17ac test ecx,20000h ; setz cl ; and cl,sil      ; expected = !(eflags&0x20000) && (+0x140&0x20)
804d179e ... add edx,eax                              ; system_wired = wired_count - USER_WIRED
804d17bd cmp edx,ecx ; jnz 804d164a                   ; mismatch -> wait path
804d1712 cmp ecx,eax ; lea esi,[hz*5] ; cmovz esi,0   ; mismatch -> timo = 5*hz
804d1729 call 0x804ced50                              ; _sleep(map+0x1d0,...,"vmmaps", timo)
804d1730 test eax,eax ; jnz 804d1ca1
804d1ca5 "[KERNEL] ERROR: unwire timeout at %#lx of pid %d..."
804d1ceb call 0x80ec8050 (panic "stop") ; ud2
```

For the comm-area entry, system_wired is 1 and expected is 0 (or 2 vs 1 if the insert path did wire it), so the counts never match. Nothing ever unwires the area: the only unwire is the VMID teardown `0x804dbb80`, called from exec/exit paths `0x808f1950` and `0x80e13100`. The sleep therefore times out and the kernel panics.

**Gates on the path:** sys_munmap has none. vm_map_delete only rejects splits of blockpool (type 0xb) entries and the `+0x128` alignment check. WebKit passes both.

**Trigger sketch (described only):** from WebKit, `munmap((void*)0xc80004000, 0x4000)`. Expected result: the call blocks for about 5 s, then the kernel panics. Same behaviour for any range overlapping the comm area. Console confirmation needed. The remaining uncertainty is the exact expected count, but both candidate values give a mismatch.

## Corrections to earlier inventory (finding6-getter-A2.md / holder-I2)

- **Camera.** The real cdevsw is **`"luke"` at `0x82ac92a0`**: open `0x80cd6730`, close `0x80cd67d0`, read `0x80cd67f0`, write `0x80cd6a50`, **ioctl `0x80cd6ef0`**, **mmap `0x80cd9210`**, **kqfilter `0x80cd9300`**. It is created by `make_dev_p(…, 0666)` at `0x80ccf5e0` and `0x80cd5399`. The struct at `0x82ac91e0` is not a cdevsw. `0x80cd5470` is a frame-completion callback, not `d_ioctl`, so the earlier "camera = two IN-only commands" is wrong. The real ioctl has about 40 commands and only two gates (`0x80811820` near line 755, cap62 near line 1037).
- **hmd_3da (`0x80c196b0`) has no capability gate at all.** All four commands are ungated. Its 0x8010a03c handler, hmdTempBuff, is bounded (see Cleared).
- **gc `d_mmap 0x80930150` does not check nprot.** The audit table's "PROT_READ only" holds for devstat, not gc (see L1).
- **HID `d_close 0x808a5050` passes the *closing* thread's pid** (`mov rax,[rcx+8]; mov edi,[rax+0BCh]; jmp 0x80c74a90`), not the opener's. Effect: a fd passed to another process leaks or tears down the wrong per-pid context. DoS only, and it needs a second process.

## Leads (not proven bugs)

**L1 — gc d_mmap.** Code at `0x80930150`:

```asm
80930177 call 0x80811e10      ; system authid?
80930183 test ecx,ecx ; jnz ret EPERM
8093018c cmp r15,3FFFh ; ja EINVAL
80930195 mov rax,[r12+0A8h] ; mov rax,[rax+41148h] ; lea rax,[rax+r15+4000h]
809301ac mov [r14],rax ; xor eax,eax ; mov byte [rbx],0   ; memattr 0 = UC; nprot (ecx) never read
```

All non-system processes map the same global window, uncached and with whatever protection they ask for. I found no direct writer of `softc+0x41148` (byte search for disp 0x41148 hits only this read). Next step: dump `softc+0x41148` from the 13.60 live image or on console, then decide whether the range is GPU MMIO (doorbells or registers), a kernel-consumed shared page, or harmless.

**L2 — HID raw-device reads.** The 0xc0484851 sub-dispatcher `0x808a6f50` routes these with no gate:
- sub-op 1: `0x80c7b7d0` → `0x80995f10`
- sub-op 3: `0x80c7ba90` → `0x80cf0d50`
- sub-op 5: `0x80c76410` → `0x80df26a0`
- ioctl 0x80204829: `0x80c76530` → `0x80df26a0`

Each takes a **user device slot index** (bounded <0x10 via `0x805b03d0`), not a per-process handle. Sub-ops 1 and 3 write `dev+0x108 = dev+0x104`, so they consume reports meant for other readers. Bounds are fine (count ≤0x10 or ≤0x40, allocation = count × record size). Net: cross-process controller-input sniffing and DoS.

**L3 — hmd_dist and hmd2_cmd mmaps.** `0x80c19760` and `0x808dcfb0` return `kextract(global)` regardless of offset or prot. The buffers come from contigmalloc(0x400, align 0x4000): `0x80d3e6d9` (hmd_dist) and `0x80e0a084` (hmd2). Each is a dedicated page with no kernel data beside it. The kernel only writes these pages. The read-back sites (`0x80d3d5c0`, `0x80d3f0f0` for hmd_dist; `0x80e0a2d0` for hmd2) take status and preserve values, with no indexing.

**L4 — comm-area DMAP pointer caching.** Two places cache a DMAP pointer from a CPU page walk (`0x80afd680`) without holding the page:
- gc 0xc008811b (no gate; `0x8053b6b0` is a per-context busy lock, not a privilege check): copyout probe `0x80928c40` → walk of 0xc80000000 → stored at ctx+0x180. Later code writes `*ptr = 0/1` through it: `0x8053c2b0`, `0x8053aca0`, `0x8053d2a0`, `0x80ec6700`, `0x80ec6940`, `0x80ec72d0`.
- dce `0x80e1c170`: probe → walk 0xc80004000 → `bzero(DMAP,0x4000)` → caches the pool base. Every create then bzeroes a 0x200 slot at an index the attacker can pick (slots are handed out lowest-free-first).

Today only the system wiring (D1) stops the pages being freed. Any Sony VM operation that releases or replaces wired anonymous pages under 0xc80000000 would turn this into a physical-page UAF write. There is also a probe→walk TOCTOU: a walk that returns 0 makes the code bzero physical page 0. Hand-off: VmDmemAudit.

**L5 — camera mmap.** `luke_mmap 0x80cd9210` requires `(prot & ~0x10) == 1` (read-only) and offset ≤0x1ff0000 into the 0x2000000 buffer `0x82ac77b8`, allocated at `0x80ccf2e6` and freed in the detach path at `0x80cd1de8` (`0x8070c4b0`). Any process can read camera frames. If the camera is unplugged while mapped, the process keeps reading freed physical pages.

**Minor:**
- notification0 `0x80787c30` / `0x80787d80` lets any process consume or inject records in the 64 KiB ring. The ring arithmetic is correct. Logic issue only.
- zlib submit system-wires the user range (`0x804d6ff0`) for the duration of the job, so munmap during a job longer than 5 s would hit the D1 panic path. Speculative.

## Cleared (checked, no bug)

- **HID, every ungated ioctl.** List: 0x80084803/485b/4864, 0x8010480f/481d/4821/482d/482f/4837/4839/4841/4842(a1=0)/4850/485a, 0x800c4802, 0x80184822(b4=0)/4836/483a/4845/4861(b4=0)/4863, 0x80204829, 0x8020484d, 0xc0104878, 0xc00c4877, 0xc0184852/4853, 0xc0204834, and 0xc0484851 sub-ops 0/1/3/4/5/6/7. Specific checks:
  - copy lengths are fixed or bounded: `0x80c7c090` len ∈[1,11] into 11 B; `0x80dfb900` len ∈[1,0x36] into a 0x38 B stack buffer, and the device is re-validated after the unlock via `0x805b04c0`; `0x80c778f0` count <5.
  - count×record allocations match the leaf's return.
  - the F14-like ring leaf `0x80df2830` only gets constant endpoint indices {0..3}, from `0x80df3d40`, the `0x80df3ee0` wrappers, `0x80dfb570` and `0x80df26a0`.
  - class (un)register `0x80c75390` rebinds every non-suspended context's handles.
  - the suspend (state 2) and resume handlers `0x80c7c370` and `0x80c7c4b0` deregister and re-register handles.
  - the myMalloc allocator `0x8054f8c0` zeroes on both fresh and reused chunks, so there are no uninitialized leaks.
  - nearly all other HID commands sit behind cap62.
- **dce.**
  - 0x80088209 is a knote drop by udata through `0x8051d120`, and it is well formed.
  - 0x80288208 issues at most 4 KNOTEs while holding the knlist mutex `0x84032830` (the knlist was initialized with it at `0x80e755a4`).
  - 0x40d08214, 0x9ce88211 and 0xc0188213 are cap62-gated.
  - Open and the cdevpriv destructor are serialized by the dceopen flag `0x83b44490` (`0x808a1edf`–`0x808a1f29`), so there is no open-vs-last-close refcount race beyond F7.
  - `0x80a751e0`, which serves 0x80208218, 0xc0208219 and 0x80308217, relies on the earlier audit's coverage. I did not re-derive it fully.
- **gc (not exhaustive).** The only variable-length copyins within depth 4 of the dispatcher are:
  - frame submit `0x8096c190`: at most 0x20×0x10 into a 0x200 stack buffer.
  - insert-IB `0x80e264d0`: fewer than 0x1000 packets, opcode check, VMID forced, upper dword3 bits cleared.
  - clearstate patch `0x80e26740` → `0x808032b0`: at most 0x400 entries, register <0x400, size <0x2000.

  Register programming with user values forces the VMID (`& 0xdfbffffc | vmid<<23`).
- **camera.** The ioctl copies are table-bounded (`0x81b132e8` gives ≤0x18 into a 0x78 B region). Register R/W takes len <0xf into a 0x40 B field, serialized by a busy flag. Write takes wLength ≤0x40 into a 72 B buffer. Read returns 4 B. The kqfilter attaches EVFILT_READ knotes tied to the fd, and the destructor `0x80cd94c0` unlinks under its lock and then calls knlist_destroy.
- **hmd.**
  - `0x80d3b490`: len ≤0x108, heap-allocated.
  - `0x80d3b970`: the global length is clamped to 0x122 by both writers (`0x80d3f66a`, `0x80d3ff7f`).
  - hmdTempBuff `0x80d3def0`: at most 0xa000 into 0xa000-byte buffers (`0x80d3e8a9`; `0x80d409d0` lines 107–125).
  - the hmd_cmd read is 4 static bytes.
  - hmd_snsr: fixed-size copies only.
- **sce_zlib.** No copyin or copyout. Register checks that the direct memory is contiguous. Submit wires the user range before translating it, so DMA-after-free is mitigated.
- **notification.** Read and write ring bounds are correct.

## Suggested console checks (non-destructive except D1)

1. `mmap(/dev/gc fd, 0x4000, PROT_READ, MAP_SHARED, 0)` and dump it to identify the L1 range. Then test whether PROT_WRITE is accepted. Do not write to it.
2. D1: only on a disposable boot. `munmap(0xc80004000, 0x4000)` should block for about 5 s, then panic.
3. L2: open /dev/hid and call 0xc0484851 sub-op 5 with slot 0..15. A nonzero return means pad state is readable.
