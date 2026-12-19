# PS5 14.22 Kernel Audit Findings

2026-12-02 · Mirror of the Claude Doc: https://claude.ai/artifact/JxbSrmnkr1uAb1dWwB98bm

## Summary

Four validated bugs so far are worth reporting: a blockpool mapping-split bug that likely leaves a writable mapping to a freed physical block, two /dev/dce lifetime races (EOP create/destroy, and kevent attach vs. last close), and an unlocked socket partner pointer that races with socket free. A routing-socket stack leak from a missing upstream FreeBSD fix (Finding 12) gives the KASLR and canary leak any of them would need; it is now confirmed on-console from the WebKit sandbox (2026-12-02). All are unchanged since 13.60. The rest is static analysis of the 14.22 kernel ELF.

Audit status: all 6 areas complete (VM/memory, networking, stale driver ioctls, IPC/sync, Sony service syscalls, upstream FreeBSD backports). A regmgr_call stack overflow (Finding 8) is a further candidate that hinges on boot-time registry data.

A WebKit reachability sweep (see that section) maps each finding to its sandbox gate. Reusing the Finding-12 primitive, the WebKit process cred was read on-console (2026-12-02): proc type 2, **no system capability** (`ucred+0x68` bit 62 clear), ordinary app authid — which confirms Finding 5 and all privileged device opens are unreachable and Finding 10 (ipmimgr) is blocked. An appended `stat("/dev/dce")` returned `PRESENT`, confirming Findings 6/7's device gate is reachable. The sweep is now empirically grounded for every high-value finding.

> **CORRECTION (2026-12-11):** `get_proc_type_info(612)` bit 0 comes from `0x80811cb0`, which tests `ucred+0x68` bit 62. The cap-62 gate used by the privileged paths (`0x80811680`) tests `ucred+0x60` bit 62, a different word. So the on-console read measured `+0x68`; the `+0x60` gate state is inferred, not directly read. Both offsets are correct for what they test; they are not the same bit.

Findings are ordered by on-console test priority: the non-destructive route leak first, then /dev/dce, blockpool and socket pairing reachability, then the rest.

| # | Finding | Class | Reachable via | Confidence | Validated by me |
| --- | --- | --- | --- | --- | --- |
| 12 | Routing socket RTM_GET over-read (missing SA-26:05 fix) | Kernel stack leak: canary, text and heap pointers | PF_ROUTE socket, RTM_GET | Confirmed on console | Yes: disassembly + on-console PoC |
| 14 | /dev/hid ioctl 0xc0484851 sub-op 2 unchecked user index | Unprivileged aimable OOB read + write-back off a heap endpoint object (×4, unbounded) — magazine-free in principle, but **GATED** | ioctl 0xc0484851 sub-op 2 is **type-0-only** (forwarder `0x80c7bb80` hardcodes the handle lookup to type-0); type-0 deref needs a live `0x83e30978` class = **cap-62-gated**. Type-3 unlock **tested on-console 2026-12-05 and FALSIFIED** (`0x803b0002` before the leaf) — see finding-14-type3-unlock.md | High (both FWs); privileged-capability-gated, confirmed by console falsification of the type-3 route | Yes: full call-trace + forwarder type-0 hardcode + on-console type-3 probe (2026-12-05) |
| 6 | /dev/dce user-EOP create/destroy race | UAF write of kernel pointers | ioctl 0xc0588212, ungated open | Medium | Yes: publish-then-init, unsynchronised free |
| 7 | dce-event knote attach races /dev/dce last close | Dangling kn_knlist, CFI-limited indirect call + interior free | kevent filter -13 + close | Medium | Yes: unreferenced lookup, drop-then-free order |
| 1 | Blockpool entry split desyncs slot index from address | Stale PTE to freed block (physical UAF) | blockpool_open/map/unmap + minherit or madvise | Medium-high | Yes: clip paths, unmap indexing |
| 2 | Socket partner pointer at so+0x448 read without lock or ref | UAF race | netcontrol 0x20000024 + close | Race high, exploit low | Yes: setter, sofree, reader 0x80b2ee90 |
| 8 | regmgr_call bin/str length uncapped vs 0x800 stack buffer | Stack overflow / stack leak, if a key > 0x800 exists | regmgr_call cmds 0x1a-0x1d | Low (13.60 table max 2000 bytes) | Yes: disassembly + bound |
| 13a | tcp_pulloutofband in-place edit (missing SA-26:93 fix) | Write into another file's cached pages | Loopback TCP + sendfile | High that fix is missing | Yes |
| 13b | thr_kill2 ignores p_cansignal (missing SA-26:25 fix) | Cross-process signal bypass | thr_kill2 | High | Yes |
| 10 | ipmimgr_call cmd 299 record-header under-count | Heap overflow, kernel-generated data | Specific authids only | High (low value) | Yes |
| 3 | vm_map_delete end-straddle check reads first entry | Logic error, over-unmap | munmap | High (low impact) | Yes |
| 4 | IPV6_2292DSTOPTS cmsg leaks prior allocation | Memory leak (DoS) | setsockopt / sendmsg | High (DoS only) | Yes |
| 9 | apr_submit unchecked type reaches panic | DoS | apr_submit | High (DoS only) | Yes |
| 5 | virtual_query_by_pid / get_map_statistics read foreign map without vmspace ref | UAF race | Privileged syscalls only | Low | Agent only |

## Method

Findings come from decompiling both kernels in full, diffing them, and auditing each area. Every reported line was checked against the decompilation; key claims were checked at the instruction level.

1. Recovered the syscall tables. The native 14.22 sysent is at 0xffffffff810aa950 (735 entries, handlers behind 8-byte jmp thunks), syscallnames at 0xffffffff8278c280. Numbering and arg counts are identical to 13.60.
2. Decompiled all 26,323 (14.22) and 26,086 (13.60) functions with Ghidra 12.2 and recovered about 3,250 names from `__func__` strings, copyin/copyout hooks and syscall handlers.
3. Matched 22,651 functions across versions and diffed normalized decompilation; about 2,900 changed. This marks where Sony has patched, but some pairs are mismatched, so it is used only to steer.
4. Six parallel audits, each by area, from syscall or ioctl entry points inward. Areas Sony has not changed since 13.60 got their own passes (upstream FreeBSD fixes, stale driver code).
5. Validation: I re-read the core evidence for each finding marked validated in the summary table.

Caveats: addresses are unslid link addresses (base 0xffffffff80210000). Struct offsets are inferred from FreeBSD 11 layout plus usage, not from symbols. Sandbox reachability from the WebKit process is confirmed only for Finding 12 (PF_ROUTE); unconfirmed for the rest. On-console validation runs on firmware 14.00 (the galberik chain only boots 13.60–14.10), while every address here is 14.22: Finding 12 ported because its KASLR anchor is a firmware-stable data global and the frame layout matched, but porting the other findings to the console needs the 14.00 kernel's RVAs (only 13.60 and 14.22 kernels are on disk).

## Finding 12: routing socket RTM_GET leaks kernel stack (missing upstream SA-26:05 fix)

An unprivileged RTM_GET with an oversized AF_INET6 sockaddr makes rtsock_msg_buffer copy up to about 100 bytes past a 128-byte stack buffer back to userland, including the stack canary, a return address into kernel text and kernel heap pointers. Validated in disassembly and **confirmed on-console (2026-12-02)** from the WebKit sandbox via the galberik chain: a single PF_ROUTE RTM_GET returns the global stack canary plus multiple kernel text (`0xffffffff…`) and stack (`0xfffff8…`) pointers. This is the releng/11.0 over-read form of FreeBSD-SA-26:05.route. Same in 13.60.

**Evidence** in rtsock_msg_buffer (0xffffffff80d09dd0, validated). The stack buffer ss is at rbp-0xb0, the canary at rbp-0x30; r15d is the padded copy length derived from sa_len (up to 256):

```asm
80d09f15: cmp byte [rbx+1],0x1c        ; AF_INET6
80d09f25: mov edx,0x1c                  ; only 28 bytes copied into ss
80d09f2d: lea rsi,[rbp-0xb0]
80d09f34: call memcpy
80d09f40: call sa6_recoverscope         ; on success rbx = &ss
80d09f51: cmove rbx,rcx
80d09f61: mov rdx,r14                   ; r14 = r15 = SA_SIZE(sa_len)
80d09f64: call memcpy(out, rbx, len)    ; copies len bytes out of 128-byte ss
```

**Reachability.** route_output (0xffffffff80d0a0b0) only checks cp + sa_len <= end when parsing addresses, and checks the family only for DST and GATEWAY. The RTM_GET reply rewrites info slots 0 to 5 but echoes slot 6 (RTA_AUTHOR), and slot 7 unless the interface is point-to-point, from the user's message. RTM_GET (type 4) skips priv_check(0x18c). socket(PF_ROUTE) passes the non-AF_UNIX gate (0x80e63080) for networked processes, per the agent.

**Primitive.** A reliable KASLR, stack-canary and heap-pointer leak through a socket read, which complements every UAF finding below.

**Related lead (not validated).** The same parser calls sa6_embedscope (0x80dacc80) without checking sa_len >= 28; an AF_INET6 sockaddr with sa_len=24 at the end of a malloc bucket reads +0x18 past the allocation and may zero 4 bytes there.

**Confirmed on hardware (2026-12-02).** From the WebKit process (galberik `poc/payload.js`): `socket(PF_ROUTE, SOCK_RAW, 0)` succeeds (fd 5), `prison_if()` passes for the 127/8 host route (`rtm_errno=0`), and the RTM_GET reply returns the over-read bytes. One wrinkle the PoC had to handle: the reply is built in place in the request buffer (no realloc for small messages), so the GATEWAY write clobbers an AUTHOR sockaddr placed right after DST; the PoC pads AUTHOR out past the reply's write extent (`~0x1e0`) with a large RTA_GENMASK sockaddr so slot 6's `sa_len=0xff` survives to the copy. The socket also needs `SO_USELOOPBACK` set or route_output frees the reply instead of delivering it. Leaked in one request: global `__stack_chk_guard` = `0xc6688d51a1718900` (null low byte), kernel text pointers (`0xffffffffc1…`/`c3…`), and kernel direct-map/heap pointers (`0xffffff80a5…`). The PoC extracts the canary cleanly from rtsock_msg_buffer's own guard slot (local_b8+0x80) and cross-checks the duplicate at +0x20 (same global value in every frame); the canary is stable across boots while the pointers vary per boot (live KASLR).

**KASLR base recovered (2026-12-02, firmware 14.00).** rtsock_msg_buffer's frame is `push rbp; mov rbp,rsp; push r15/r14/r13/r12/rbx; sub rsp,0xb8` with the 128-byte buffer at `rbp-0xb0` = the over-read output base (`author`). So saved `r15` sits at `author+0xa8` and the saved return at `author+0xb8`. route_output loads `r15 = &__stack_chk_guard` (unslid `0xffffffff83b5c310`) before calling rtsock_msg_buffer, so `r15` is a fixed data anchor: `slide = leaked_r15 - 0xffffffff83b5c310`. On the measured boot `leaked_r15 = 0xffffffffc454c310` → `slide = 0x409F0000` (exactly 64 KiB-aligned, which self-validates the anchor; the route_output return RVA from the 14.22 image instead gives a bogus unaligned slide, confirming the firmware RVAs differ). Kernel text base = `0xffffffff80210000 + slide = 0xffffffffc0c00000`; cross-check: saved return `0xffffffffc16f8650 - slide = 0xffffffff80d08650` (inside route_output). The PoC computes and stores `KERNEL_SLIDE`/`KERNEL_BASE` every boot. So one unprivileged RTM_GET yields canary **and** full KASLR base. (The guard RVA is read from the 14.22 image and assumed stable on 14.0x; the per-boot 64 KiB alignment check flags it if not.)

## Finding 14: /dev/hid ioctl 0xc0484851 sub-op 2 unchecked user index (aimable OOB read + write-back)

**Class.** Unprivileged, attacker-aimed relative kernel read + write off a heap endpoint object; the index is a user dword scaled ×4 with no bound (offset ∈ [0, ~16 GiB]). Discovered 2026-12-04; the first live read-side lead (the earlier aimable-read sweep had found only dead ends).

**Entry / gate.** `/dev/hid` opens from any process (on-console devsweep 2026-12-02 confirms it opens from the WebKit sandbox). ioctl `0xc0484851` (`_IOWR`, 0x48-byte arg). The d_ioctl dispatcher (14.22 `0x808a5080` / 13.60 `0x808a8bd0`) routes this command with **no privilege gate** — unlike sibling hid commands `0xc020487b` and `0xc0284876`, which call the cap check `0x80811680` (cred+0x60 bit 62) and abort when it is clear. The sub-dispatcher (14.22 `0x808a6f50` / 13.60 `0x808aaaa0`) switches on arg byte[0]; **sub-opcode 2** has no gate either. The caller authid (`*(u32*)(proc+0xbc)`) is used only as a per-process lookup *key*, not a privilege check.

**The bug (14.22 → 13.60 equivalents).**
- sub-op 2 calls `0x80c7bb80` (`0x80c78920`) passing `param_6 = *(u32*)(arg+0x10)` = user index `idx`.
- that forwards `idx` unchanged as `param_5` into `0x80cf0f30` (`0x80cd91c0`).
- there, with **no bounds check**: `iVar7 = *(int*)(endpoint + 0x18 + (ulong)idx*4)` (`:60`, OOB read) and `*(int*)(endpoint + 0x18 + idx*4) = iVar8` (`:123`, OOB write-back), where `endpoint` is the hid queue object matched by the user device-id `arg+4` (lookup `0x805b0a90`: scans client slots `+0x110..+0x188` for `*slot == arg+4`) and `iVar8 = *(int*)(device+0x104)` is the ring head counter. `idx` is a zero-extended u32.

**Primitive.**
- OOB **write** (`:123`): a relative write at `endpoint + 0x18 + idx*4` of the ring-head counter `iVar8 = *(int*)(device+0x104)` — a **controlled-location, kernel-chosen-value** 4-byte write (NOT write-what-where: the value is a kernel counter, not attacker-chosen). It is the cleanest primitive: reached essentially unconditionally once the early-return guards pass, even when the copy loop is skipped (`goto LAB_…1211`). `idx` is zero-extended u32 → **positive-direction OOB only** (offset ∈ [0, ~16 GiB]), no negative offsets.
- OOB **read / info-leak**: the OOB-read dword `D=iVar7` is then used (unmasked, first loop iteration, taken when the requested count `param_4` ≥ available `uVar5 = head − D`) as a ring index `ringbase(device+0x198, +0x90) + D*0x98`, and up to `param_4 ∈ [1,0x40]` records of 0x50 bytes are copied out to the user pointer `arg+0x40`. So `idx` aims a dword `D` anywhere above the endpoint and `D*0x98` off the ring base is disclosed — a two-step aimable read. (When `param_4 < uVar5`, `iVar7` is masked `% 0x41` and the ring read is in-bounds; the wild read needs `param_4 ≥ uVar5`, both attacker-tunable.)
- Everything else is bounded: `param_4 ∈ [1,0x40]` (`param_4 − 0x41U < 0xffffffc0` reject), output buffer `param_4*0x50`, copyout length `≤ param_4*0x50`. **The index is the only unchecked user value.**

**Reachability — the whole path is UNGATED (on-console step 1 done, 2026-12-04).** Step-1 probe `poc/hid_f14reach.js` confirmed on the 14.00 console: `/dev/hid` opens from the WebKit sandbox (`hid_open=7`); sub-op 2 is invokable and returned `0x803b0002` (handle-not-found) with **no crash** — the predicted safe early-return. Static trace of the prerequisites, all ungated:
- hid `d_open` (`0x808a4fe0`) calls the per-process hid-context attach (`0x80c74a30` → allocator `0x80667e40`) **unconditionally** — opening the device auto-creates our context slot (one of 16 globals `DAT_0x8375b8a0…`, keyed by authid; ours is flagged non-privileged since we lack cap62, but it exists).
- the type-0 handle-open is ioctl **`0x800c4802`** (12-byte `_IOW`: `[0]`=class idx, `[4]`=type, `[8]`=devid), handler `0x80c75070`, and it is **ungated** (its siblings `0x80104874/75` gate via `0x80811680`; this case does not). It allocates a 0x78 handle, inserts into `context+0xe8` via `0x80668500`, and — only when class idx `<0x18` has a live class in table `0x83e30978` — device-registers it via `0x805b0590`. That registration (a real HID device, e.g. a DualSense) is what makes sub-op 2's endpoint lookup `0x805b0a90` resolve and reach the deref.
- the returned handle id (`0x805b0cd0`) embeds a global generation byte (`DAT_0x836f9011++`), so it is not predictable and must be captured at runtime.

So the **only** remaining open question is empirical: whether a HID class/device is bindable by the sandbox (does `0x800c4802` with some class idx device-register a handle?). Steps 2–3 on-console (2026-12-04):
- Step 2 (`poc/hid_f14open.js`): `0x800c4802` opened a type-0 handle for **all** class idx 0..0x17 (ids `0x40700..0x1b0717`, gen byte sequential) — the open path works, but a returned id alone does not prove device-registration (an empty class slot still returns an id).
- Step 3 (`poc/hid_f14subop2.js`, classes 0..7): each handle plumbed into sub-op 2 (idx=0, in-bounds) returned **`0x0`** — i.e. the handle resolved and `0x80cf0f30` ran, but bailed at `lVar9==0` (`:38`) because the class slot `0x83e30978[idx]` is **empty**, *before* the `:60` deref. Plumbing was verified (arg.handle/count patched correctly).
- Oracle (CORRECTED 2026-12-04): in the 13.60 live RAM capture the **type-0** table (`0x83e008f8`, == 14.22 `0x83e30978`) and the **type-1** table (`0x83e00898`) are empty, but the **type-3** table (`0x83e00958`) is NOT — slot[0]=`0x00070300`, slot[23]=`0x0002030e`, two live type-3 classes. So HID classes DO register at runtime (via the privileged ioctl below); just not the type-0 the F14 leaf indexes. (The three tables are contiguous at `0x83e00898/8f8/958`; a naive 24-int dump of one overruns into the next.)

- Step 3b (`poc/hid_f14subop2b.js`, classes 8..0x17): same result — every class returned `0x0`. The **full sweep of all 24 type-0 class indices (0..0x17) is empty** on the 14.00 console, matching the all-zero 13.60 capture.

**CONCLUSION (confirmed, privileged-capability-gated precondition — 2026-12-04; refined by the class-registration trace below).** F14 is a real, fully-unprivileged, ungated kernel OOB read + write-back in code: from the WebKit sandbox we open `/dev/hid`, auto-get a context, open a type-0 handle (`0x800c4802`), and drive sub-op 2 all the way into the vulnerable leaf `0x80cf0f30` — stopping **one dereference short** of the `:60`/`:123` OOB. The deref is gated by the final endpoint lookup, which needs a **live HID class** registered in the type-0 table `0x83e30978`; that table is **empty across all 24 class indices** on the 14.00 console and in the 13.60 capture.
**↩ CORRECTION 2026-12-05 — the type-3 "unlock" was TESTED ON-CONSOLE AND FALSIFIED; this verdict STANDS. See [finding-14-type3-unlock.md](finding-14-type3-unlock.md).** `hid_f14type3.js` opened type-3 handles (class 0/23/5) and fired sub-op 2 → all returned `0x803b0002` (handle-not-found), raised **before** the leaf `0x80cf0f30`. Mechanism: the sub-op-2 forwarder `0x80c7bb80` validates the handle via `0x806688a0` with **`xor esi,esi` — type HARDCODED to 0** (`0x80c7bbe2`), which scans only the **type-0** handle list (`ctx+0xe8`). A type-3 handle lives in `ctx+0x1a8` → not found → `0x803b0002`, leaf never reached. So sub-op 2 is structurally **type-0-only**, type-0 needs a live `0x83e30978` entry, and that is cap-62 gated — F14 remains privileged-gated as stated below. (Salvage: the sandbox CAN open+bind a live type-3 HID handle; the type-3 ioctl surface is large and unaudited, but no bug there is proven.)

**How a class becomes live (sole writer, xref-closed in both kernels, two independent agents converged).** The only instruction in the entire kernel that writes a non-zero entry into any of the three class tables (type-0 `0x83e30978`, type-1 `0x83e30918`, type-3 `0x83e309d8`) is `FUN_ffffffff80c75390` (`table[index] = classid`; 13.60 equiv `0x80c720f0`). Its only two callers are the register/unregister entries `0x80c75310`/`0x80c75540`, and *their* only caller is the `/dev/hid` ioctl dispatcher `0x808a5080` — the same handler that services the F14 vuln ioctl. Registration is **ioctl `0x80084805`** (unregister `0x80084806`), and both are hard-gated by `FUN_ffffffff80811680(td_ucred)` = **SCE capability bit 62 of `cred+0x60`** (firmware-stable; 13.60 gate `0x80818f90` byte-identical). There is **no `device_attach`/newbus/boot-init writer** — a physical HID device connect does NOT populate the tables; it can at most prompt a privileged HID-manager daemon (which holds cap bit 62) to issue the register ioctl. By contrast the F14 ioctl `0xc0484851` has no such gate and only reads `table[idx]`.

So the OOB is **reachability-bounded by a privileged-capability-gated precondition**, not by a device attach the sandbox can trigger. The WebKit content process lacks cap bit 62 → the register ioctl returns EPERM; it cannot make any class live. Live registrations observed in the 13.60 capture are **type-3** (`0x00070300`, `0x0002030e`), not the **type-0** F14 needs; type-0 was empty on both the 14.00 console and the 13.60 capture. The bug is **directly fireable only by a process holding the HID register capability** (a system HID service), or on a console where such a service has pre-registered a type-0 class (not observed on stock 14.00). Firmware-stable (identical 13.60/14.22, present on 14.00). All probes non-destructive and console-validated (`poc/hid_f14*.js`). Report at this bounded severity: confirmed unprivileged kernel OOB-r/w, but its trigger precondition is privileged/system-mediated and absent from the WebKit sandbox.

**Firmware stability.** The whole chain is byte-identical in 13.60 and 14.22 (same cmd code, same ungated routing, same `endpoint+0x18+idx*4` read/write at the same decompiled line numbers 60/123). It is therefore present on the 14.00 console; only the RVAs differ (14.22 `0x80cf0f30` / 13.60 `0x80cd91c0`).

**Caveats.** Static only; the write value is the ring-head counter (not fully attacker-controlled) and the read is relative/two-step, not directly arbitrary. Still the first unprivileged, sandbox-plausible kernel OOB r/w on the read side of this audit — a candidate R/W pivot worth console validation.

## Finding 6: /dev/dce user-EOP create/destroy race (UAF write)

The dce ioctl publishes a new EOP object on a per-process list, drops the lock, then initialises it, while a concurrent destroy can unlink and free it. Validated in the decompilation; confidence medium. Unchanged since 13.60 (0x808a49f0).

**Selected as the first-kernel-read bootstrap (2026-12-02).** A head-to-head against Finding 2 picked F6: its freed objects land in the **shared** general-purpose malloc buckets (the 0x840 EOP → "4096", the 0x18 sub-object → "32"), which are sprayable with user-content-controlled objects — the precondition for turning the UAF into a kernel read, which F2's dedicated socket zone lacks. The create path is byte-identical in 13.60/14.22 (0x808a0ee0 / 0x808a49f0) and the trigger/reclaim/read need no 14.00 text RVAs. Caveat: the single-free UAF writes *kernel-chosen* values (+0x18 GPU VA, +0x20 DMAP ptr, +0x28 = 0x170), so the read is built on the **double-free/dup-alloc** outcome of the race, then a same-bucket reclaim of the dup chunk. **Reclaim object resolved (2026-12-02, paired decomp).** IPv6 is **out** for the sandbox: RTHDR (the only non-priv ext-header option) enforces even `ip6r_len`+type-0 at store time → caps at 2040 ("2048" zone); the 2048-capable options (HOPOPTS/DSTOPTS/RTHDRDSTOPTS, NEXTHOP) are `priv_check_cred(…,0x1f9)` gated, which WebKit fails. The reclaim is instead the **generic `ioctl(2)` copyin buffer**: `sys_ioctl` (0x806f5f70) `malloc`s `IOCPARM_LEN` bytes of `M_IOCTLOPS` for an `IOC_IN` command with `IOCPARM_LEN ≥ 0x81` and `copyin`s the user arg — so an unprivileged `ioctl(fd, cmd, buf)` with `IOCPARM_LEN` in 2047–4094 yields a fully user-controlled chunk in the EOP's **4096 zone**. It is **transient** (freed on ioctl return), so it's a *timed write-over-EOP* reclaim (fake the EOP's fields for dce to use), not a persistent `(ptr,len)` read getter. On-console probe (2026-12-02) confirmed the priv gate: `setsockopt(IPV6_HOPOPTS/DSTOPTS, …, 2048)` → **EPERM** from WebKit, while `RTHDR(2040)` → 0 — so no persistent IPv6 getter; the transient ioctl-copyin reclaim is the path. A persistent read getter is still open (lead: `IP_MSFILTER`, or a dce op that copies out from a controlled EOP pointer field — under analysis).

**Read gadget identified (2026-12-02, paired decomp D1/D2, converged).** The kernel read is the dce **query op (op 2)**: forge one EOP field, `[EOP+0x830]` (the sub-object pointer), to point at a controlled `SUB` chunk, then `ioctl(fd, 0xc0588212, {op=2, id})`. The handler (`0x808a10e0` derefs `+0x830`; ring-copy `0x808a12a2`) reads **0x20 bytes from `EOP + 0x30 + (signed int32 [SUB+8])·0x20`** and copies them to the user arg — a **±64 GiB relative read, 0x20-granular, repeatable, frees nothing, no cred gate**; byte-identical 13.60/14.22. Requires `SUB[0]≠0` (divisor, else `#DE`), `SUB[+4]≠SUB[+8]` (non-empty), `SUB[+8]=idx`. **No exec gadget exists off the EOP** (all direct calls; the CFI indirect call at `0x80658740` is Finding 7's separate 0x98 cdevpriv object, CFI-validated). Secondary: destroy/last-close `free()` the controlled `+0x830` → an arbitrary-free into the "32" zone (lever for a stable aliased EOP). Sibling dce ioctls `0xc0188213/0x40d08214/0x9ce88211` are cap-bit-62 gated (WebKit lacks it) — dead.

**Full chain (mapped end-to-end):** pool-exhaust (per-fd, 32 creates) → race create/destroy + dce-create relink → double-free a 0x840 EOP (4096 zone) → reclaim with controlled content → forge `+0x830` → `ioctl(op2)` relative read → sweep to dump the kernel → self-dump 14.00. Remaining gaps are console-side, not unknowns: (1) make the relative read absolute via the EOP's kaddr (create leaks a GPU VA + the `+0x20` DMAP ptr; or relative-sweep + the Finding-12 heap/dmap anchors); (2) a **persistent** controlled reclaim — the transient `ioctl`-copyin frees on return, so the forged EOP+SUB must be held live at op-2 time. Reports: [finding6-eop-fielduse-D1.md](archive/finding6-eop-fielduse-D1.md), [finding6-eop-fielduse-D2.md](archive/finding6-eop-fielduse-D2.md).

**Persistent-holder resolved (2026-12-02, paired decomp E1/E2, converge + E1 concrete).** `sys_ioctl` mallocs+copyins the verbatim `IOC_IN` buffer *before* `fo_ioctl` and frees it only *after* (free `0x806f613d`), so a **blocking** ioctl handler holds a full-content 4096-zone chunk for its whole sleep. E1's concrete blocker: **`/dev/zlib`** (handler `0x80a9a000`/13.60 `0x80a9a180`) has a command-independent `msleep` at its head (`softc+0xa8==1` busy-wait, `pri 0x1000` no `PCATCH`), reached by any unrecognized large `IOC_IN` command, open-to-any, no priv gate — so an `ioctl(/dev/zlib, cmd, buf)` with `IOCPARM_LEN` 2047–4094 holding a forged EOP (carrying `+0x10=id`, `+0x830=SUB`) parks and holds it. The **SUB** (0x18) is held by a blocking `readv(iovcnt=129)` → `copyinuio` one `malloc(0x840)` (4096 zone, verbatim, held on an empty pipe; `readv` can't hold the EOP — uio header forces `[+0x10]=-1`). `IP_MSFILTER` rejected (per-source 0x30 "64"-zone nodes, address-only). Reports: [finding6-persist-E1.md](archive/finding6-persist-E1.md), [finding6-persist-E2.md](archive/finding6-persist-E2.md).

**Weaponization design (fully static; next step is the first destructive on-console build).** Threads: (A) zlib submit cmd to set `softc+0xa8=1`; (B) blocking `/dev/zlib` ioctl holding the forged-EOP copyin buffer; (R) blocking `readv` holding the SUB; (C) race create/destroy + dce-create relink → double-free the 0x840 EOP, reclaimed by B's buffer; (M) `ioctl(op2)` → relative read; sweep → self-dump 14.00. Remaining unknowns are all runtime (zlib busy-duration overlapping the read, reclaim landing on the dup chunk, the EOP kaddr leak for an absolute read, malloc-header premise) — on-console, not static. Reports: [finding6-rthdr-reach-C1.md](archive/finding6-rthdr-reach-C1.md), [finding6-rthdr-reach-C2.md](archive/finding6-rthdr-reach-C2.md). Full construction and the console-only unknowns (winning/steering the race to double-free vs NULL-deref panic, getter field-overlap, full `open` not just `stat`) are in [finding-6-vs-2-kernel-read-bootstrap.md](archive/finding-6-vs-2-kernel-read-bootstrap.md). The concurrency prerequisite for the race is met: `thr_new` is console-confirmed usable (2026-12-02) to run a child ROP thread from the WebKit sandbox (recipe: start_func = pop_rsp gadget, `tf_rsp = ((stack_base+stack_size)&~0xf)-8`).

**PoC construction (decomp, byte-identical 13.60/14.22; see [finding6-dce-ioctl-arg-layout.md](archive/finding6-dce-ioctl-arg-layout.md) and [finding6-race-dynamics.md](archive/finding6-race-dynamics.md)).** ioctl `0xc0588212` (`_IOWR`, 0x58-byte arg, dispatcher `d_ioctl 0x808a1cf0` → handler `0x808a0ee0`, no cred gate). Arg: `+0x00` u32 opcode (0=create, 1=destroy, 2=query); `+0x04` u32 flags/id `F` with gate `test F,0x3000` and id `=(F>>8)&0x3f` — the gate bits overlap the id, so **valid id ∈ [0x10,0x3f]**; `+0x08`/`+0x10` are create OUT (GPU VA, size 0x170). Minimal race args on id 0x10 (`F=0x1000`): create `00000000 00100000`+zeros, destroy `01000000 00100000`+zeros. The race window is `spin_unlock (0x808a1008)` → end of `dce_alloc_eop (0x808a1026)`, widened by a first-create copyout/gvmsw-open and a sleepable GPU-VM alloc. Outcomes: (a) alloc succeeds → lost write into freed-but-still-free memory (benign); (b) alloc fails, no reuse → NULL-deref panic at `0x808a1053 mov rax,[rax+0x838]`; (c) alloc fails + a concurrent `malloc(0x840)` create reused the chunk → double-free (unlink `0x808a105f`, frees `0x808a127a/1295`). **(b)/(c) require pool exhaustion**, so an observational harness that races a single id (≤1 live EOP) and sprays nothing stays in (a) and cannot panic or double-free. Non-destructive observables: op 2 (query) reads only; create ret `0`/`0x10`(dup)/`0x16`/`~0xc`(pool full→avoid); destroy ret `0`/`0x16`. Weaponization (later) deliberately exhausts the 32-slot pool across ids and sprays `malloc(0x840)` to steer (c). Console-unknowns: the pool cap/alloc-fail errno, SMP window winnability + `cpuset` pinning reachability, op2 read-safety mid-race.

**v0 shakedown confirmed on-console (2026-12-02).** A sequential (non-racing) `open → create(0x10) → query → destroy → query` ran from the WebKit sandbox: full **`open("/dev/dce", O_RDWR)` succeeds (fd 5)** — F6's last reachability unknown, now closed — `create → 0` populating the OUT fields (GPU VA `0xc80004000` = the fixed app-comm area, size `0x170`), `query → 0` (found), `destroy → 0` (freed), re-`query → -1` (EPERM, i.e. gone; not the predicted EINVAL, immaterial). The arg layout and object lifecycle are validated live and non-destructively (single id → alloc always succeeds → benign region only).

**v1 observational race confirmed on-console (2026-12-02).** `poc/dce_race.js`: main opens the fd, `thr_new`-spawns a child running an unrolled destroy-spam ROP chain (fd injected via the new `rop.js` `store_abs` forwarding on the open call), then main runs a concurrent create/query loop. Result (12 rounds, 16 child destroys, no CPU pinning): `child_done=1` (child completed and exited cleanly → concurrent create/destroy on one fd works), with `window_hits=1`, one `query→gone`, two `create→fresh` — the race window is genuinely exercised, non-destructively (single id, no pool exhaustion, no reclaim). Win rate is low only because the short child loop barely overlaps main and threads aren't pinned. **v2 confirmed on-console (2026-12-02):** a sustained 48-destroy child + raw logging took ioctl-level interleaving on the id to **~7–9 of 10 rounds** (v1 was 1/12) — nearly every `create` succeeds fresh and is destroyed before the paired `query`, both runs non-destructive and crash-free. Findings: the dce error return is **`-1` (EPERM)** for not-found/busy (not the guessed `0x10`/`0x16`); and **`cpuset_setaffinity` is EPERM-gated** from the sandbox (`pin_main=-1`) but unneeded — the sustained child alone gives the overlap. Caveat: `window_hits` measures ioctl-granularity interleaving (a necessary condition), not yet the sub-ioctl unlock→init UAF window, which is observable only once weaponized. Next: weaponization — exhaust the **per-fd** 32-slot EOP pool (ids `0x10–0x2f`) to force `dce_alloc_eop` failures into the error re-walk, and steer to the double-free (c) — which requires a concurrent **dce** create to relink the freed chunk via `+0x838` (a generic spray gives the NULL-deref panic (b) instead). The reclaim object for the freed 4096-zone chunk is still open (IPv6 viability pending the on-console bucket-alias test; if it aliases it's a write-over-EOP control primitive, not a read getter). First destructive step — expect panics/reboots.

**Reachability.** ioctl 0xc0588212 on /dev/dce. The dce open handler has no authid or system-capability gate, cdevsw flags are 0 (no Giant), and the handler takes no per-softc lock. Two threads sharing one fd suffice. The 6-bit object id is chosen by the caller.

**Create path** in 0xffffffff808a0ee0 (dispatcher 0x808a1cf0), cmd word 0:

```c
entry->next = sc->eop_list;          // +0x838
sc->eop_list = entry;                // published under spin mutex 0x83b44428
spin_unlock();                       // 0x808a13d0
entry->size = 0x170;                 // +0x28, after publish
err = dce_alloc_eop(sc->ctx, entry + 0x18, entry + 0x20, 0x170);   // 0x80a74680, writes GPU VA + DMAP ptr
if (err == 0) { out[2] = entry->gpu_va; out[4] = entry->size; }    // read back to user
```

**Destroy path**, cmd word 1, same id: under the spin lock it unlinks the entry, unlocks, calls 0x80a74740, then frees +0x830 (0x18 bytes) and the 0x840-byte entry via 0x80e1c6f0. It does not wait for an in-progress create.

**Effect.** If destroy wins, the creator writes 0x170, a GPU VA and a kernel direct-map pointer into freed memory at +0x18/+0x20/+0x28, then copies +0x18/+0x28 back to the user. If dce_alloc_eop fails (exhaust the 32-slot pool, error 0xc), the creator re-walks the list for its entry; if destroy already unlinked it, the walk dereferences NULL+0x838 (panic). If another create reused the chunk, the creator frees a live object (double free / UAF for the third thread).

**Primitive.** Repeatable kernel-pointer writes into a freed 0x840-byte object plus a 16-byte read-back. The first create after open runs 0x80e1c170, which does a copyout and opens gvmsw; both can sleep and widen the window.

**Confirm on hardware:** the race is winnable; which allocator 0x80e1c6f0 frees into (the agent reports the general-purpose malloc zone, not re-verified) and whether it can be reclaimed with controlled data.

**Live-EOP ceiling is 17, not 32 (on-console, 2026-12-02).** `poc/dce_exhaust.js` creates N EOPs on distinct ids `0x10..` from one fd, no free path, and run-survival is the only signal (a panic drops the pivot's beacons). Bisect: N=16 ok, N=18 panic, N=17 ok, N=20 panic, N=32 panic. So **18 concurrent live EOPs panic**, capping the "fill the per-fd 32-slot pool" step at 17 — the 32-slot array at `ctx+0x98` is not the first limit hit. Candidates: a count guard on live objects (the dce event table is 166 slots and its exhaustion is a *deliberate panic*, so a related guarded table is plausible), or GPU-VM/app-comm-area pressure (v0's create returned a fixed `0xc80004000` VA with size `0x170`). Per-create beacons from `poc_main` are not available: `poc/dce_live_probe.js` tried one `native_syscall` per create there and hit `NATIVE_RETURN_ADDRESS` (the stack capture in `poc_main` yields a bogus return slot), so syscalls must stay in the plan and `poc_main` can only read results. Either way, pool exhaustion by count is unreachable, so the double-free must be reached at ≤17 live EOPs (the v2 create/destroy interleave already hits the window ~80% of the time without filling anything).

**VA map of 17 live EOPs (on-console, `poc/dce_ceiling.js`).** All 17 creates return 0 with `size=0x170` and densely packed VAs `0xc80004000 + k*0x200` (17th at `0xc80006000`, span `0x2000`) — i.e. the `0x4000/0x200 = 32`-slot array at `ctx+0x98` is exactly the app-comm-area VA pool at `0xc80004000..0xc80007e00`. The 18th create would use `0xc80006200`, far from the pool end, so the 17-live ceiling is **not** VA-space exhaustion; a count/table guard is the working hypothesis, and `poc/dce_reuse.js` tests it (17 live → destroy → create #18, live stays ≤17: survives ⇒ live-count limit + slot reuse; panics ⇒ the 18th allocation itself is fatal and every harness must stay within 17 total creates per fd).

**Ceiling is live count; slots are handed out lowest-free-index (on-console, `poc/dce_reuse.js`).** 17 creates → destroy `0x10` → create `0x21` → destroy `0x11` → create `0x22`: all return 0, live never exceeds 17, **19 allocations on one fd survive**, and the two late creates get the *exact* freed VAs (`0xc80004000`, then `0xc80004200`). So (a) the panic at 18 creates is a guard on **simultaneous live EOPs**, not on allocations, slot index, VA watermark, or cumulative resource use — a create/destroy harness can cycle ids indefinitely as long as live ≤17; and (b) the allocator hands out the **lowest free slot index** (not LIFO — after freeing slot 0 the next create takes 0; free two slots and the next two take them in index order), so freeing the lowest busy id and creating again reuses that exact VA.

**Cause of the 17-live ceiling (paired decomp, `finding6-steer-F2.md`).** There is no live-count counter and no `17`/`0x11` constant in the create path. The create success path (`0x808a11bb → 0x80e755e0`) appends **5 records per EOP** into a **global 166-entry `dce-event` table** (`0xffffffff840312d0`, stride 0x20, scans bounded by `cmp …,0xa6`); exhaustion makes `0x80e755e0` return `0xc` (`0x80e757fd`) and the handler treats that as fatal — panic log `dce-usereop[215]:panic:12, 0,21` then **`ud2` at `0x808a1247`** (13.60 `0x808a4d57`). 166/5 = 33 live system-wide; 17 fit only because the console already holds 16 (80 records). Confidence: panic site high, the "16 pre-existing" arithmetic medium. The pool (32 slots) is never the limit at ≤17 live, and a pool-full alloc failure takes the head-case branch (`0x808a103f → 0x808a1249`) and self-cleans **without panicking**.

**Reset route is unreachable (verified against the ELF; corrects `finding6-steer-F2.md` §4.2/§5).** `0x80e75960` (unit-wide record clear) has exactly **one** reference in `.text`: a tail `jmp` at `0x808a0caf` inside `destroy-all 0x808a0c00`, which only runs when the device open-refcount `dec dword [softc+0x28]; jne 0x808a2014` reaches **0** (`0x808a1f3e`). The 16 pre-existing EOPs imply another holder, so closing our fd — or opening a second fd and closing it — never reaches 0 and clears nothing. Hence **pool exhaustion (32 live) and the (b)/(c) error re-walk are unreachable on this console**, and fast path (a) is the only primitive: race destroy into the create's post-unlock window (`0x808a1008` → copyout `0x808a11a2..0x808a11b0`), where the winning create writes `+0x28=0x170` (`0x808a100d`), `+0x18`=GPU VA and `+0x20`=DMAP kernel pointer (`0x80e1c5d6/0x80e1c5d9`) into the freed 0x840 chunk and copies `+0x18/+0x28` back to `arg+0x08/+0x10` — a UAF write of a kernel pointer plus a 16-byte UAF read, at ≤17 live. Also note: destroy's own record removal (`0x80e75860` call at `0x808a134f`) runs only after a successful unlink, so it cannot free another process's records.

**Slot-leak route to the error re-walk at ≤17 live (paired decomp `finding6-steer-F1.md`).** Destroy reads the EOP's `+0x18` at `0x808a12f4` to compute the slot, but the slot is only marked busy later, inside the creator's post-unlock `dce_alloc_eop` (`0x80e1c5de`). If the destroy wins that gap it reads `[E+0x18]==0`, `dce_free_eop(0,0x170)` matches no slot, so nothing is freed; the create then marks a *fresh* slot busy and registers its records (`0x808a11bb`, after the copyout) → that slot stays **busy with no owner** (one leaked occupancy byte) and leaves **+5 orphan records** for `(unit,id)`. 32 such early-window wins fill the 32-slot arena at ≤17 live, which is what arms the error re-walk without the (unreachable) close-reset; orphan records are drained by a `create(id)`/`destroy(id)` pair on the same id, because the destroy record pass clears every `state==3 && unit && id` entry. Non-destructive detector: a probe create returns the **lowest free slot**, so one leaked slot makes its VA index skip (`0xc80004000 + k*0x200`) — that is what `poc/dce_leak.js` measures (warm init outside the race, 6 create/query rounds against a 48-destroy `thr_new` child, settle-destroy of the raced id, then two probe creates whose VA indices are logged). Runtime unknowns: early-window hit rate, and whether orphan records accumulate faster than the natural drains (each batch of 5 eats ceiling headroom, so rounds must stay interleaved with drains).

**Slot-leak route is effectively unwinnable on this console; both pool-exhaustion routes now closed (on-console `poc/dce_leak.js` + ELF, 2026-12-02).** The leak probe returned `leaked_slots=0` (probe VAs `0xc80004000`/`0xc80004200`, slots 0/1 — arena empty), with no panic (`VERDICT 85`). The race itself landed — `gone=4` of 6 rounds (`query_raw=[-1,-1,-1,-1,0,0]`, child destroy killed the freshly-created EOP; `settle=-1`, the raced id already gone) — but **always in the normal-teardown window, never the early (leak) window**. Static disproof of a widener: the create's post-unlock span (`spin_unlock 0x808a13d0` at `0x808a1008` → the `+0x18` store) contains only the allocator wrapper `0x80a74680`→`dce_alloc_eop`, whose only call before the store is `bzero 0x80460c20` (`rep stosq`/`rep stosb` of the 0x200 slot) — **no sleepable call anywhere in the window**. So the early window is a non-sleepable sub-µs span; the "sleepable GPU-VM alloc" widener (line 84) is the one-time first-create-per-VM `gvmsw-open`, already paid by the 16 pre-existing EOPs and not re-triggerable. With `cpuset` pinning EPERM-gated (line 88), an unpinned SMP destroy cannot reliably hit it. **Consequence: combined with the unreachable reset route (above), both routes to filling the 32-slot arena at ≤17 live are closed, so the (b)/(c) error re-walk — and the double-free (c) the controlled read in the line-82 weaponization was built on — are not reachable on 14.00's console state.** What remains confirmed and repeatable is single-free **fast path (a)**: the 4 "gone" rounds are exactly destroy-frees-the-0x840-chunk followed by the creator UAF-writing `+0x18`/`+0x20`(DMAP)/`+0x28` into it. Pivot (needs confirmation before building): weaponize (a) directly — reclaim the freed 0x840 chunk (4096 zone) so the kernel's `+0x20` DMAP write lands in a user-readable object → KASLR/heap leak — which still hinges on the open **persistent read getter** (line 74), not on exhaustion.

**Persistent read getter for the path-(a) leak (paired decomp `finding6-getter-G1.md`/`finding6-getter-G2.md`, 2026-12-02; `sys_ioctl` gate ELF-verified here).** Goal: reclaim the freed 0x840 EOP (4096 zone) with a user-readable object so the creator's `+0x20` DMAP write can be read back. Both passes agree no unprivileged *sockopt* gives a persistent, offset-0, 4096-zone readback: IPv6 ext-headers are `priv_check_cred(…,0x1f9)`-gated (`0x80840b14`, console-EPERM) and RTHDR caps at 2040 (2048 zone); IP_MSFILTER stores per-source 0x30 `ip_msource` nodes (64 zone, address-only readback); mqueue, SCTP, SO_ACCEPTFILTER, SysV msg are absent/wrong-zone. Two readers survive:
- **(A) Blocking-ioctl getter — CLOSED/dead (A2 paired decomp `finding6-getter-A2.md`/`A2-B.md`, both NEGATIVE, + ELF spot-check, 2026-12-02).** The mechanism is real but has no carrier: to reclaim the 0x840 (2112-byte) EOP the reclaim buffer must hit the same 4096 zone (alloc >2048 bytes, i.e. native `IOCPARM_LEN` > 0x800) — NOT the `≥0x81` sys_ioctl-malloc threshold I first used. Both passes independently enumerated every command in all 9 sandbox-open devices' `d_ioctl` (via the `0x17122009` cdevsw magic → `d_ioctl` +0x38 thunk table) and the largest `IOC_OUT` command anywhere is gc `0xc0848119` (len 0x84 = 132B, 256 zone), ~16× below the floor; `hmd_cmd`/`hmd2_cmd`/`camera`/`hid` have no large `IOC_OUT` command (the big ones like hmd2 `0x8108bc32` len 0x108 are `IOC_IN`-only → holders, not readers, since the copyout needs `IOC_OUT` at `0x806f60f5`); `hmd_dist`/`notification0` have `d_ioctl == NULL`. gc can block but is also authid/cap-gated (`0x80811e10`/`0x808116e0`). Firmware-stable (13.60 identical device set, magic, thunk scheme, gc inventory). ELF spot-check here confirmed gc's only apparent len>0x800 IOC_OUT value is an `and` bitmask (`0xdfbffffc` at `0x8092829d`), a false positive. So the self-contained getter is not realizable — the reader must be (B).
  <details><summary>(A) mechanism, for the record (ELF-verified but unusable)</summary> `sys_ioctl` (`0x806f5f70`) `malloc`s `IOCPARM_LEN` bytes of `M_IOCTLOPS` when `IOCPARM_LEN ≥ 0x81` (`0x806f602a`), verbatim `copyin`s the arg (`0x806f608b`), runs the handler (`fo_ioctl 0x806f60ea`), and copies the **whole buffer back out** at `0x806f6125` — but only if **the handler returns 0** (`test eax,eax; jne` at `0x806f60ef/f1`) **and** IOC_OUT is set (`test r14d,0x40000000; je` at `0x806f60f5/fc`); copyout length = full `IOCPARM_LEN` (spans `+0x20`), then free at `0x806f613d`. No `priv_check` in the bracket. So any sandbox-open `_IOWR` command with `IOCPARM_LEN ∈ [0x81,0xffe]` (4096 zone) that **blocks** (holds the chunk across the dce race) **and returns 0** is a complete getter — no forged SUB, no prior leak. Open item is console-only: *which* sandbox device has a block-and-return-0 command at that length. `/dev/zlib` blocks but its large path returns EINVAL (copyout gated off → holder, not getter); its return-0 commands use 0x18/0x30 args (64 zone). Needs a sandbox `/dev` allowlist enumeration.</details>
- **(B) dce op-2 query reader (reader OK; its holder is BROKEN — see below).** op 2 with `idx=-1` copies `[EOP+0x20]→arg+0x20` (DMAP). The reader gadget (op2 relative-read, handler `0x808a10e0`, no cred gate) is fine and needs one prior kernel-address leak (Finding 12) to aim the forged `+0x830` SUB. But it needs a controlled 4096-zone **holder** to reclaim the freed EOP with forged content, and the assumed holder (sce_zlib blocking IOC_IN) does not exist — so (B) is currently blocked on finding a holder.

**HOLDER STATUS: sce_zlib blocking-holder is DEAD (paired decomp `finding6-holder-H1.md`/`H2.md`, H2 correct; ELF-verified here 2026-12-02). Corrects the committed `dcda50e` "F6 persistent-holder resolved".** Handler `0x80a9a000` (cdevsw `0x82786c70`, d_name "zlib", node `/dev/sce_zlib`) has a pre-dispatch block at its head (`0x80a9a070` loop, `_sleep 0x80a9a091`), so an unrecognized `IOC_IN` cmd with caller-chosen len 0x840 *would* hold a 4096-zone copyin buffer across the block — **but the block only fires while `obj+0xa8==1`, and `obj+0xa8` is a device SUSPEND/FREEZE flag armed ONLY by the newbus suspend power method (`0x80a99a80`, write at `0x80a99ac7`; cleared+woken by resume `0x80a99b50`/`0x80a99b97`). A full `.text` scan found the only zlib-driver writer of `1` to `[reg+0xa8]` is that suspend method; no ioctl (submit `0xc0305a01`, reap `0xc0305a02`, register `0xc0185a03`) touches it.** Suspend is not ioctl-reachable (device-auth `0x80811f80`, power-path only). So after a normal open the flag is 0, the head block is skipped, the oversized `IOC_IN` returns `-3`, and the copyin buffer is freed sub-µs — no hold. (H1's "submit sets a busy flag" model conflated the job lifecycle with this suspend flag and is wrong.) The three commands' own args are 0x18/0x30 (32/64 zone), never 4096. Firmware-stable (13.60 handler `0x80a9a180`, same three cmds, same suspend-gated block). **Consequence: path (B) needs a different sandbox-reachable 4096-zone holder (persistent controlled-content object, or another device that blocks pre-dispatch) — open problem.**

**(A1) Sandbox `/dev` openability sweep — on-console (`poc/devsweep.js`, 2026-12-02, no panic `VERDICT 95`).** `open(O_RDWR|O_NONBLOCK)` of 34 candidates; 13 opened. Controls `null`/`zero` opened (probe valid). **Name correction: the sandbox zlib node is `/dev/sce_zlib` (opened fd 10); `/dev/zlib` returns -1** — the E1/E2 "zlib" holder references should read `sce_zlib`. New sandbox-reachable devices beyond dce/zlib: **`/dev/gc`, `/dev/camera`, `/dev/hmd_cmd`, `/dev/hmd_3da`, `/dev/hmd_snsr`, `/dev/hmd_dist`, `/dev/hmd2_cmd`, `/dev/notification0`, `/dev/hid`.** EPERM (-1, sandbox-blocked): av_control, notification1, gbase, bt, wlanbt, bluetooth_hid, ajm/ajmi, s3da, scanin, uvd_bgt, sdma, bdemuctl, a53, mixer, spk, shm, urandom, cloudsd, hmd_mmap. These 9 new devices are the A2 search space for getter (A): a `d_ioctl` command whose native arg struct is 0x81–0xffe bytes (4096 zone) that blocks and returns 0.

Both reports independently recommend: build (B) now, run the (A) device sweep on-console in parallel. The sockopt-exhaustion, IPv6/mqueue/MSFILTER-OUT, and `sys_ioctl` copyout-gate facts are byte-stable across 13.60/14.22 (no 14.00 kernel needed to trust them).

**HOLDER SWEEP CLOSED — no 4096-zone holder anywhere in the sandbox ioctl surface (paired decomp `finding6-holder-I1.md`/`I2.md`, both DEAD, convergent, 2026-12-02).** With sce_zlib dead (H2), the two surviving holder candidates were gc's pre-dispatch `msleep` and the remaining 6 sandbox-open devices. Both passes independently killed gc the same way: top handler `0x809300a0` does call the context-acquire `0x809301c0` (mode 3) *before* the dispatcher `0x80926970`/authid gate `0x80811e10` and holds the live `M_IOCTLOPS` copyin buffer across it (so the pre-dispatch sleep and buffer-hold are both real, and an inflated-LEN IOC_IN `[0x801,0x1000]` cmd reaches it) — **but it is not sandbox-armable:** the mode-3 sleep fires only while the per-process ctx state word `[ctx+0x5c0]==1`, and the *only* writer of `state=1` is gc's own `d_open` (`0x8092eab0`), which is a bounded non-blocking open-serialization lock that **unconditionally clears it + `wakeup 0x80e329b0` on every exit** (`0x8092eb69`). There is no path to pin `state==1` across a chosen dce op-2 read and no attacker-driven release — same failure class as sce_zlib (the gating state is set by a path we cannot stall, not by our own ioctl). The sleep is otherwise PCATCH/indefinite and the buffer is the raw chunk (not copied to softc). Secondary sweep DEAD for all six: camera (`0x80cd5470`), hid (`0x808a5080`), hmd_cmd (`0x80c18f70`), hmd_snsr (`0x80c19580`), hmd_3da (`0x80c196b0`), hmd2_cmd (`0x808dc430`) each dispatch on the full cmd within a few bytes (inflated-LEN → ENOTTY, no pre-dispatch block), none calls general `malloc 0x80e34bd0` (no persistent attacker-content 4096-zone softc retention), and their pre-switch readiness checks (camera sub-calls, hmd2 `0x80e0c830`) are bail-not-block. gc is instruction-identical on 13.60 (`0x809322c0`), so DEAD is structure-stable for 14.00. **Net: both the reader (getter A, A2) and the holder (sce_zlib H2 + gc/6-device I1/I2) ioctl routes for path (B) are closed. A 4096-zone reclaim object for the freed 0x840 EOP — needed by BOTH path (B) and path-(a) direct weaponization — must now come from a non-ioctl sandbox-reachable primitive (setsockopt already surveyed/closed in C1/C2/G1/G2), or the bug is not WebKit-weaponizable into a leak (an audit-relevant severity ceiling in its own right). Open: enumerate non-ioctl 4096-zone allocators reachable from the WebKit sandbox.**

**PATH (a) RE-AUDITED — it is a LEAK + fixed WRITE, not an arbitrary read (verified disasm, `finding6-path-a-reaudit.md`, 2026-12-02).** The create's post-unlock success path only *writes* the freed chunk at `+0x18`(GPU VA)/`+0x20`(DMAP kernel ptr)/`+0x28`(`0x170`) and *reads back* `+0x18`/`+0x28` to the caller — it never dereferences any field of the chunk as a pointer (the only `+0x838` list-walk is the alloc-failure branch, unreachable at ≤17 live). So **the reclaim object needs no content control and cannot crash the dce code** — strictly simpler than path (B)'s holder. BUT the DMAP pointer lands at `+0x20`, which the create never returns to userland (self-copyout gives only the boring GPU VA + `0x170`), and its *value is fixed* (the comm-slot direct-map address, not attacker-chosen) — so path (a) cannot be coerced into an arbitrary read. Its products are a **DMAP/physmap info-leak** (read a reclaim object's `+0x20`) and a reliable **UAF write** of a known kernel pointer at fixed offsets. (Also corrects F2 line-388: its `IPV6_RTHDR` reclaim is zone-wrong — RTHDR is 2048 zone; the EOP is 4096 general kmem.) **DECISION: pursue path (a) as a WRITE primitive (β).** Plan: reclaim the freed chunk with a 4096-general-kmem *victim* struct whose `+0x20` is a dereferenced pointer (ideally ops/vtable → control flow via a fake sub-object), `+0x28` a length, or `+0x18` otherwise exploitable. Pivotal gate (RESOLVED, on-console 2026-12-03, `poc/dce_wprobe.js`): the comm slot **IS CPU-writable from the WebKit sandbox** — `WPROBE VERDICT CPU-WRITABLE`, `comm_ret=0` on a `gettimeofday` copyout into `0xc80004000` (armed_va correct, control write returned 0). So the planted `victim+0x20 = DMAP(comm slot)` points at bytes we control; β is a genuine **fake-sub-object → control-flow** primitive (populate a fake ops table at `0xc80004000+idx*0x200`, aim it with F12's text-KASLR, trigger the victim's indirect call). Writability aliasing was proven statically (`finding6-beta-commarea-writability.md`); this probe closes the one console-only unknown. **β VICTIM HUNT CLOSED — no sandbox-reachable victim; β-as-PC-control is dead (paired passes `finding6-victim-V1.md`/`V2.md`, both negative, convergent, 2026-12-03).** Two independent walls, either alone fatal:
- **Wall 1 — reachability (both passes).** The 4096 general kmemzone (2049–4096 B) is fed only by `malloc 0x80e34bd0` with size ∈[0x801,0x1000]. V2 censused all ~2384 malloc callers → 39–45 fixed-size in-zone sites, **every one non-sandbox** (nvme, m2storage, swapdev, fs/pfs/UDF mount, USB, regmgr/appmgr SCE services, kproc-init temp). The only in-zone allocations the WebKit sandbox can drive are attacker-**content** buffers: ioctl `M_IOCTLOPS` (closed), setsockopt `M_TEMP` (closed), and readv/writev `M_IOV` iov arrays (iovcnt 129–256 → 0x810..0x1000; open but useless). Decisive: a content buffer's pointer-shaped fields are interpreted by the kernel as **userspace** addresses, so the planted `+0x20` DMAP kernel pointer fails the `VM_MAXUSER_ADDRESS` check → EFAULT, never dereferenced/called; `+0x28` there is a transient re-validated transfer length, not stored capacity. No sandbox-reachable in-zone struct uses `+0x20` as a function/ops pointer.
- **Wall 2 — CFI (V1), independent of F6 and audit-wide.** The kernel ships **Clang forward-edge CFI** (idiom `lea table; sub tgt; ror tgt,3; cmp count; ja bail`; ~6461 sites in 14.22, ~6436 in 13.60). Every register-indirect `+0x20` ops-dispatch sampled is CFI-guarded, so even a forged ops pointer in the (writable) comm slot yields only a CFI-legal (COOP-style) call, not arbitrary PC. The sole 2 *unguarded* direct `call [reg+0x20]` (`0x806a776f`, `0x80dc5808`) call the `+0x20` value **as code**, but β plants a DMAP **data** pointer (NX) → fault.

Residual angles both also gated on the (empty) 4096-zone inventory: data-invariant corruption via `+0x28=0x170` (bypasses CFI, but needs a reachable victim with a stored length/bounds/refcount there — none found), and the α DMAP leak (needs a readable in-zone reclaim object — none sandbox-reachable).

**FINDING 6 CONCLUSION (for the HackerOne writeup).** A genuine, reachable kernel UAF on /dev/dce EOPs: confirmed single-free (destroy-frees-then-create-writes) yielding a content-free UAF write of {GPU VA @+0x18, DMAP kernel ptr @+0x20, 0x170 @+0x28} into a freed 0x840 (4096-zone) chunk, plus a 16-byte UAF read. **Not weaponizable from the WebKit sandbox** into either an arbitrary read (path B — no 4096-zone holder) or control flow / memory corruption (path a/β — no sandbox-reachable in-zone victim, and CFI blocks `+0x20`→PC regardless). Every route bottlenecks on the scarcity of sandbox-reachable 4096-general-kmem objects. The ceiling is **WebKit-entrypoint-bound**: a native/game process with a wider syscall surface could reach in-zone structural victims the sandbox cannot — but CFI still constrains any `+0x20`→PC path there. Report F6 as a confirmed kernel UAF with a demonstrated (on-console) single-free primitive and this reachability/CFI-bounded impact analysis.

**Related leads (not validated).** 0x80e1c170 and gc ioctl 0xc008811b translate the fixed app comm area (0xc80004000) through the GPU page table (0x80afd680) and use the result with no zero check, bzero'ing 0x4000 bytes at DMAP+result. If an app can unmap or remap 0xc80000000 to 0xc80048000, that becomes a physical-memory write; unverified. A full dce event table (166 slots) triggers a deliberate panic (DoS).

## Finding 7: dce-event knote attach races /dev/dce last close (dangling kn_knlist)

The dce-event kevent filter (-13) attaches knotes to a per-process dce object with no lock or reference, so a knote can attach after close has dropped knotes and before the object is freed. Validated in the decompilation; confidence medium. Same code in 13.60 (0x808a59d0, 0x80e58f70).

**Reachability.** kevent (363) EV_ADD with filter -13, plus close() of a /dev/dce fd. No privilege check on attach. Needs /dev/dce, whose open is ungated (see Finding 6).

**Attach** (0xffffffff80e76370, validated) looks up the object by the caller's pid and adds the knote to its knlist at O+0x30:

```c
O = dce_lookup_by_pid(pid);          // 0x808a1400: spin lock, walk list, unlock, return raw pointer
if (O != 0) knlist_add(O + 0x30, kn, 0);     // 0x8051c6d0: kn->kn_knlist = &O->knlist
```

The lookup takes no reference and does not skip an object whose refcount has already hit 0.

**Last close** (cdevpriv dtor 0xffffffff808a1ec0, validated):

```c
if (--O->refcnt == 0) {
  ...
  dce_drop_knotes(O->proc);          // 0x80e755c0 -> 0x8051d120(proc, -13, pid): one pass over p_fd kqueues
  mtx_lock(0x83b44408); mtx_lock_spin(0x83b44428);
  /* unlink O from global list 0x83b44488 */
  unlock; unlock;
  free(O, 0x98);                     // knlist never cleared or destroyed
}
```

**Race.** T1 does the last close; T2 loops kevent(EV_ADD, -13) on a kqueue the drop pass has already scanned. Between the drop pass and the unlink, the lookup still returns O, and the knote attaches to an object about to be freed. A simpler variant: the lookup returns O, then O is freed before knlist_add runs. Many -13 knotes in later-scanned kqueues widen the window.

**Use.** A later EV_ADD on the stale knote goes through kqueue_register (0x8051ac90), which loads kl_lock and kl_unlock from the freed knlist and calls them with kl_lockarg, behind a CFI range check (about 2,250 valid void(void*) targets), and can free(O+0x30). Reclaiming the 0x98-byte allocation (malloc type 0x82434c60) gives a CFI-constrained indirect call with a controlled argument and an interior-pointer free.

**Confirm on hardware:** /dev/dce openable from the target sandbox; race winnable; what a CFI check failure does (0x80658740). Avoid reopening /dev/dce: detach (0x80e76450) looks the object up by current pid and a new object makes knlist_remove NULL-deref (panic).

**CHARACTERIZED (`finding7-primitive-analysis.md`, 2026-12-03) — a live lead, structurally better than F6.** Race **REAL** (adversarial re-verify): lookup `0x808a1400` takes global spin mutex `0x83b44428`, walks `0x83b44488` testing only `cmp [rax+0x80],pid`, **releases the lock at `0x808a1454` before returning the raw pointer at `0x808a1459`** — no refcount bump, no refcnt==0 skip. Dtor `0x808a1ec0` holds that mutex in three disjoint sections (never across lookup→knlist_add): releases at `0x808a1f39`, `dec [rbx+0x28]` refcnt outside the lock, drops knotes `0x80e755c0`→`0x8051d120` (never knlist_clear/destroy), re-acquires at `0x808a1f91` to unlink, `free(O,0x98)` at `0x808a200f`. Both windows open (re-attach a doomed O; knlist_add into freed O). **Object:** `malloc(0x98,type 0x82434c60)`, generic free `0x80e34e80` — **256 kmem bucket (129–256 B), not a dedicated UMA zone** (the F6 4096-zone wall does NOT apply). **knlist @ O+0x30** (`knlist_init_mtx 0x8051c9d0`): kl_lock=**O+0x38**, kl_unlock=**O+0x40**, kl_lockarg=**O+0x58**, kl_autodestroy=**O+0x60**, SLIST head=O+0x30; legit lockarg = mtx `0x82432830`. **Use site** `kqueue_register 0x8051ac90` @ `0x8051b31f`: `r15=[kn+0x10]` (=freed O+0x30), `rbx=[r15+8]` (kl_lock=O+0x38), CFI `ror rax,3; cmp 0x8ca` (2250 void(void*) targets, table `0x8046d260`), `rdi=[r15+0x28]` (lockarg=O+0x58), `call rbx`. Interior free in `knlist_remove 0x8051c7b0` @ `0x8051c82a`→`free(O+0x30)` @ `0x8051c891` (gated on O+0x60 autodestroy + empty SLIST). **Primitive:** CFI-bounded `target(controlled_arg)` indirect call + controlled interior free on a 256-zone UAF; arbitrary write/exec NOT proven. **CFI miss = PANIC** (`0x80658740` → `call 0x80ec8050` + ud2), so forged kl_lock/unlock must land inside the 2250-entry table. 13.60↔14.22 structurally identical (attach `0x80e58f70`, lookup `0x808a4f10`, knlist_add `0x80523fc0`, same O+0x30/0x98/0x8ca). **Two open sub-questions (both decomp):** (1) **GO/NO-GO — reclaim residency:** a sandbox-reachable way to keep a forged 129–256 B controlled-content chunk resident across one attacker-timed `kevent` — transient M_IOCTLOPS copyin (IOC_IN len 129–256, abundant/ungated since copyin precedes the handler) needs either a blocking handler or a tight spray-race; a *persistent* 256-zone controlled object would be cleaner. (2) **ESCALATION — CFI-target triage:** among the 2250 `void(void*)` targets at `0x8046d260`, is there one that, given a fully controlled argument (we have the writable comm area + arbitrary userland data), yields memory corruption (write/free/refcount-dec)? Tackle (1) first — it is the F6-style reachability gate.

**GATE (1) RECLAIM — ACHIEVABLE; the F6 reachability wall does NOT apply to F7 (`finding7-gate1-reclaim.md`, 2026-12-03).** Winner = persistent-object groom via **`setsockopt(IPPROTO_IPV6=41, IPV6_RTHDR=51, buf, L)` on an AF_INET6 socket**: `ip6_setpktopt` RTHDR handler `0x80841bc2` → `malloc(L, M_IP6OPT, WAITOK)` @ `0x80841c40`, stored persistently at `ip6_pktopts+0x70` (`0x80841c45`), filled by verbatim `bcopy 0x80461810`. `L=(ip6r_len+1)*8`; `ip6r_len ∈ {16..30 even}` → `L ∈ {136..248}`, the **254/"256" kmem bucket** (`kmemzones[] 0x82e3c390`, kz_size[4]=0xfe=254 serves 127–254; the dce softc `malloc(0x98=152)` lands here — pick **L=152**). Content: buffer offsets 0–3 constrained (nxt/even-len/type=0/segleft), **offsets ≥8 arbitrary verbatim** — covers every knlist field (O+0x30/0x38/0x40/0x58/0x60), no validation on the fn-pointers. **Non-privileged** (RTHDR has no `priv_check_cred`, unlike HOPOPTS/DSTOPTS/NEXTHOP which are `0x1f9`-gated). **Residency indefinite** (sticky option, never mutated/sent) → fill-and-hold, not a race: spray N AF_INET6 sockets, all stay forged across any number of kevents. Why RTHDR was dead for F6 but alive here: F6 needed the 4096 zone (RTHDR's even-length rule caps at 2040, one bucket short); F7 needs 256, hit natively. Verified negative: the F6 `readv`/`copyinuio` reclaim is DEAD for F7 — `copyinuio 0x80991a30` validates iov_len ≤ SSIZE_MAX, and kl_lock@O+0x38 aliases `iov[0].iov_len`; a CFI pointer (high bit set) > SSIZE_MAX → EINVAL. Backups if AF_INET6 is sandbox-blocked: gc blocking hold (WEAK — same non-pinnable timed msleep as I1/I2), transient M_IOCTLOPS spray (probabilistic LIFO race). Structure-stable 13.60↔14.22 (RTHDR handler `0x808469dd`, kmemzones byte-identical). **Remaining:** gate (2) CFI-target triage (does a `void(void*)` target at `0x8046d260` escalate the controlled-arg call to corruption?), and console validation — including the one-call reclaim-reachability probe `setsockopt(s, 41, 51, buf, 136)` to confirm AF_INET6+setsockopt is sandbox-permitted (socket() itself works — F12 uses PF_ROUTE).

**GATE (2) CFI-TARGET TRIAGE — IMPACT GATE CLEARED (write-what-where), CONDITIONAL on one kernel-data-VA leak (`finding7-gate2-cfi-triage.md`, 2026-12-03).** The `0x8046d260` "table" is the HIGH bound of a Clang cfi-icall **jump table**: valid targets = the 2251 8-byte jmp-stub slots in `[0x80468c10 .. 0x8046d260]` (check `sub rax,tgt; ror rax,3; cmp 0x8ca; ja fail`; the kernel CFI-checks the SLOT address, tail-jumping to the real fn). Validated against the legit value (knlist_init_mtx `0x8051c9d0` stores slots `0x80469310`/`0x80469318` → real `knlist_mtx_lock 0x8051c970`, lockarg `&mtx 0x82432830`). Among the 2251 `void(void*)` slots: **24 write-what-where gadgets** (both address and value sourced from controlled memory — strongest slot `0x8046c870`→`0x80d076d0`: unconditional `*(P+0x130)=V`, `P=*(rdi+0x140)`, `V=*(rdi+0x130)`), **≥3 arbitrary-free wrappers** (`free(kl_lockarg)` rdi-untouched — slot `0x8046bc28`→`0x80ad1220`, twin `0x8046b880`→`0x80a407f0`; `free` derives the zone from the slab, ignoring the type tag → arbitrary free of any kernel pointer), and ~95 constant/zeroing/refcount writes. EV_ADD then EV_DELETE yield **two** distinct controlled `target(kl_lockarg)` calls (kl_lock @ use-site; kl_unlock @ `0x8051c860`), plus the interior `free(O+0x30)` mid-256-slab. **GO/NO-GO: impact CLEARED for controlled-write — CFI is not a wall here — but every useful chain needs ONE kernel DATA/heap VA pointing at memory whose contents we control** (so `kl_lockarg`'s `+0x130`/`+0x140` derefs are controlled). F12 gives TEXT KASLR only; this is a LEAK gate, not a CFI gate. Scheme is 13.60↔14.22 stable (13.60 class base `0x804752d0`, count `0x8bc`) but membership/indices differ → **all concrete slot/target addresses are 14.22-specific and relocate** (console is 14.00, no 14.00 kernel — re-derive class base/count and chosen gadget slots on a 14.00 image; treat as proof-of-existence, not console offsets).

**F7 CRITICAL PATH — two open dependencies (as of 2026-12-03):**
1. **Reclaim carrier (RTHDR ALIVE on console — CONFIRMED 2026-12-03, corrects the earlier "DEAD" claim).** Gate-1's static "non-priv RTHDR" was RIGHT. The earlier `poc/dce_f7probe2.js` "RTHDR DEAD (EPERM)" verdict was a **measurement artifact, now retracted**, from two compounding bugs: (i) the galberik `syscall_wrapper` is `libkernel close()+7`, a cerror stub, so **every** syscall error returns `-1` with errno only in TLS (never read) — so "-1 == EPERM" was unfounded; (ii) probe2 wrote `segleft=0`, but `ip6_setpktopt` (validator `0x80841c03`–`0x80841c12`, disassembled) **requires `segleft == ip6r_len/2`** else EINVAL, and there is **no `priv_check` in the RTHDR path** — so both probe2 buffers were malformed → EINVAL, masked as EPERM. The corrected probe `poc/dce_f7probe3.js` (valid `segleft` + `errno_fn` readback) returns **`rthdr152=0` (ACCEPTED)** on 14.00: `setsockopt(IPPROTO_IPV6, IPV6_RTHDR, buf, 152)` succeeds, allocating a persistent 152-byte `M_IP6OPT` chunk in the **256 zone** = the dce 0x98 softc's bucket. **The clean persistent fill-and-hold carrier is confirmed live** (spray N AF_INET6 sockets, each holds a forged knlist across any number of kevents). Fallbacks (transient `M_IOCTLOPS` spray, other persistent 256 objects) are no longer needed. Lesson carried forward: the `-1` collapse invalidates every prior "dead on console (-1)" negative (F6 destroy, F1 expand) until re-run with the `errno_fn` readback.
2. **Kernel-data-VA leak (the gate-2 condition).** Need the kernel VA of controlled-content memory to aim the write gadget. Candidate sources: the F6-β comm area (`0xc80004000`, proven CPU-writable — but its kernel DMAP VA leak needed a 4096-zone reader we could not reach), or an F12 over-read heap pointer (leaks pointers, but to uncontrolled memory). This is now F7's make-or-break and reconnects to F6's shelved leak problem.

**GATE (2b) — KASLR-only escalation assessed: STOPS-SHORT of privesc/arbitrary-RW, but a strong write floor (`finding7-gate2b-escalation.md`, 2026-12-03).** F12 leak audit = firm **NO** controlled-content VA (it yields only KBASE/slide, text return addrs, the canary secret, and *uncontrolled* KPTRs — none is the VA of memory whose bytes we control; the 24 write-what-where gadgets load P/V from `*kl_lockarg` so an uncontrolled-object VA doesn't satisfy them). So we are **KASLR-only**. What that unlocks: a **repeatable, non-crashing write of a fixed constant (menu: 0/1/2/0x2d/0xdead/bit-set/clear) to any chosen static-global VA** — cleanest slot `0x8046cea0`→`0x80e23a90` (`mov dword [rdi+0x18],0; ret`, gated no-op on boot byte `0x83c09440`; set `kl_lockarg=target-0x18` → zero an arbitrary dword). It is NOT a controlled-*value* write, so it cannot synthesize a fake struct in BSS to bootstrap the WW gadgets. Adversarial dead-ends: `free(&static_global)` panics (`.data`/`.bss` is not a UMA slab — `free 0x80e34e80` does `and ~0x3fff` + zone walk → garbage); the scalar `free(kl_lockarg)` wrappers need a real heap-object VA we can't name KASLR-only; sysent overwrite is CFI-checked → DoS only; leak-bootstrap DEAD (no gadget writes a kernel ptr into a userland-readable place; comm area's DMAP VA computed per-boot `0x80e1c2b5`, never leaked). **Net F7 severity (KASLR-only, console-pending): reliable kernel DoS + repeatable targeted constant/zero/bit write; privesc RULED OUT (not just unproven).** All slot/target/global addresses are 14.22-specific and relocate on 14.00.

**GATE (2b) FOLLOW-UP — escalating-global hunt: NOT-FOUND, privesc ruled out (`finding7-escalating-global.md`, 2026-12-03).** Enumerated all writable-global gate sites (42,597 RW-global refs, 9,267 cmp/test gates; RW data/bss `[0x81c95000,0x84072040)`). Classes checked: sandbox/authid toggles DEAD (the authid helpers `0x80811e10`/`0x808116e0`/`0x80811680` are pure per-cred reads of `ucred+0x58`/`+0x68` vs baked constants — no `cmp [rip+global]`; the AF_INET6/RTHDR-EPERM asymmetry is per-cred authid, not a writable dword). priv_check: the ONE writable per-priv override is `0x82b0dcb0` (read at `0x80d07870`, nonzero→grant) but it gates only privs 0x169/0x16a = **PRIV_VM_MLOCK/MUNLOCK** (stock FreeBSD unprivileged-mlock special-case) → page-wiring only, benign. MAC wholesale-bypass (NULL the policy-list head) DOES NOT APPLY — Sony stripped TrustedBSD (no `security.mac`/`mac_policy`/`mac_late` strings, no iterable policy list). W^X is hypervisor-backed (not a kernel dword); no bounds/refcount global surfaced. **So F7's fixed-constant write does not reach a provable escalation; F7 is DoS-only.** Full arbitrary-RW remains gated on the shared linchpin (one controlled-content kernel VA).

**LINCHPIN across F6+F7:** both reach full arbitrary-RW iff we obtain **one kernel VA of controlled-content memory** — F6-β's control-flow and F7's 24 write-what-where gadgets both unlock from it. F6 supplies proven CPU-writable memory (the comm area) whose kernel VA we cannot leak; F7 supplies the write/call primitives. Solving that single leak is the highest-payoff open problem in the audit.

## Finding 1: blockpool entry split leaves a stale mapping to a freed block

Splitting a blockpool map entry with minherit or madvise makes blockpool code free one slot but tear down the page-table entries of a different address. Confidence medium-high on root cause; the end primitive needs hardware confirmation. Code is identical in 13.60 (0xffffffff804de330, 0xffffffff804e1e50), so this is long-standing.

**Sony knows these entries must not be split.** vm_map_protect (0xffffffff804d4170), vm_map_delete (0xffffffff804d13d0) and the mname helper (0xffffffff804d2640) skip clipping when the entry's object type byte (+0x9d) is 0xb (blockpool):

```c
else if (((((*(byte *)(entry + 0x60) & 2) != 0) || (*(long *)(entry + 0x50) == 0)) ||
         (*(char *)(*(long *)(entry + 0x50) + 0x9d) != '\v')) && (*(ulong *)(entry + 0x20) < start)) {
  vm_map_clip_start(map, entry, start);   // 0xffffffff804d38a0, non-blockpool only
```

**Two paths clip with no type check.** The minherit helper (0xffffffff804d69f0, validated) and vm_map_madvise (0xffffffff804d6590; clip calls at 0x804d68ab and 0x804d694e). The mlock wire path (0x804d6ff0) also clips. Neither clip routine (0x804d38a0, 0x804d3b30) rejects type 0xb:

```c
if (*(ulong *)(entry + 0x20) < start) vm_map_clip_start(map, entry, start);
for (; entry != map && entry->start < end; entry = entry->next) {
  if (end < entry->end) vm_map_clip_end(map, entry, end);
  *(byte *)(entry + 0x68) = inheritance;
  vm_map_simplify_entry(map);             // only merges if +0x68 and eflags match
}
```

Setting a different inheritance or advice on part of a reservation therefore keeps the split permanent.

**After a split, blockpool code ignores the entry offset.** clip_end adds the split distance to the tail's offset (+0x58), but sys_blockpool_unmap (0xffffffff80bb9680, validated), sys_blockpool_map (0xffffffff80bb8de0), blockpool_batch and blockpool_move compute the slot from entry->start alone:

```c
slot = (int)(addr - *(long *)(entry + 0x20) >> 0x10);      // no + entry->offset
blockpool_unmap_slots(map, obj, entry->start, slot, slot + (len >> 0x10));   // 0xffffffff80bb7ae0
```

mtypeprotect's blockpool path (0x804d56c0) does it correctly (`start - offset`), which shows the intended semantics. vm_map_delete (0x804d15d7 to 0x804d15ef) also unmaps all slots of the shared object using the tail's start as base.

**Effect.** Map a block at reservation start S (slot 0); split at a 64 KiB-aligned M with minherit; blockpool_unmap(M, 64K). Slot 0's block returns to the pool, but PTEs are removed at M, not S. S keeps a live writable mapping to a freed block; the next blockpool_map hands it out again (aliasing).

**Reachability.** blockpool_open (653) has no capability check; then mmap the reservation, blockpool_map (654), minherit (250) or madvise (75), blockpool_unmap (655) or munmap (73). **Confirmed reachable on-console (2026-12-02): `blockpool_open(0)` from the WebKit sandbox returns handle 8**, so the open path is permitted; the map/split/unmap mechanics are the next on-console step.

**Confirm on hardware:** initial entry offset of a blockpool reservation is 0; whether freed blocks can leave the process (pool decommit, close) while the stale PTE remains; whether GPU (gvmsw) mappings go stale the same way.

**Deeper decomp (2026-12-02).** The desync is confirmed at the instruction level and is **byte-for-byte identical in 13.60 and 14.22**, so the trigger is fully firmware-stable and buildable on 14.00 with no text RVAs. `sys_blockpool_unmap` (0x80bb9680) computes `slot = (addr - entry->start[+0x20]) >> 0x10` (0x80bb9762) and never reads `entry->offset[+0x58]`; `sys_blockpool_map` (0x80bb8de0 @0x80bb8f82) and the move/batch range handler (~0x80bbabc7) do the same; `mtypeprotect` (0x804d56c0 @0x804d592b) does it correctly as `addr + (offset - start)`. `clip_start` (0x804d3a34) shifts the tail's offset by the split distance; the split-inducing `minherit` helper (0x804d69f0) and `vm_map_madvise` (0x804d6590) clip with no `obj+0x9d==0xb` guard. Every dependent offset (vm_map_entry start+0x20 / end+0x28 / object+0x50 / offset+0x58 / eflags+0x60 / inherit+0x68, OBJT_BLOCKPOOL byte at obj+0x9d, 64 KiB slot) is identical across both kernels and FreeBSD-11-derived.

ABI (sysent 0xffffffff810aa950, stride 0x30): **blockpool_open 653 narg=1** `(uint32 flags; only bits 20/22 valid; no cap check — `blockpool_open(0)` is benign)`; **blockpool_map 654 narg=5** `(addr, len, prot, flags, block_index; addr/len 64 KiB-aligned)`; **blockpool_unmap 655 narg=3** `(addr, len, flags==0)`.

**Crucial caveat — the block is DMEM, not kernel heap.** A blockpool block is 64 KiB of Direct Memory; freed blocks return to the blockpool's own free list (0x80aff320) and are dual-mapped into the GPU gvmsw. So F1 is a **DMEM/GPU physical-aliasing** primitive. It becomes a kernel-*read* bootstrap only if a freed DMEM page can be recycled into kernel-owned memory — one unproven, console-testable physical fact (no text-RVA dependence either way). If that holds, F1 is a complete RVA-free kernel-read bootstrap (dump a reused page, pattern-match); if not, it reads DMEM/GPU memory only. Remaining on-console questions: (1) reservation initial offset == 0; (2) the DMEM→kernel-page recycling hinge; (3) GPU gvmsw staleness. ((4) `blockpool_open` sandbox reachability is now **confirmed** — `blockpool_open(0)` returned handle 8.) Full analysis: [finding1-blockpool-analysis.md](archive/finding1-blockpool-analysis.md).

## Finding 2: socket partner pointer used after free

Sony's socket pairing stores raw, unreferenced pointers at so+0x448, and 36 wakeup sites read them without the lock that guards them. The race is real (validated); exploitability beyond DoS is unproven. Code is identical in 13.60.

**Set** by netcontrol (99), cmd 0x20000024, buf {fd_a, fd_b, timeout_ms}, ifindex < 0, via 0xffffffff80738ef0 (validated). No socket reference is taken:

```c
mtx_lock(&partner_mtx);   // 0xffffffff837c8128
if (a->partner) a->partner->partner = NULL;
if (b->partner) b->partner->partner = NULL;
b->partner = a;  a->partner = b;     // +0x448
mtx_unlock(&partner_mtx);
```

**Cleared** by sofree (0xffffffff80710d90, validated) under the same mutex before the socket is destroyed.

**Read** without that mutex at 36 sites in 24 functions, including soisconnected (0x80716110), sonewconn (0x80710770), tcp_do_segment (0x809e9b40), tcp_reass (0x80c5f8f0) and uipc_send (0x80b9d2c0). Example, 0xffffffff80b2ee90 (validated):

```c
partner = *(long *)(so + 0x448);           // own sb lock only
sowakeup(so, &so->so_rcv);                 // drops own lock; runs knotes, selwakeup, upcalls
if (partner == 0 || (so->so_state & 1)) return;
mtx_lock(partner + 0xf0);                  // partner may be freed by now
*(short *)(partner + 0x76) = 0xa5;
sowakeup(partner, partner + 0x88);
```

**Why it is a bug.** Between the load and the partner lock, another thread can close the partner; sofree clears the back-pointer, but the reader already holds the stale value. Many knotes or select waiters on the first socket widen the window. The callout path (0x8046a348 to 0x80739120) runs with the mutex held and is safe.

**Primitive.** The socket zone is created as uma_zcreate("socket", 0x568, ..., flags 0x420). **Correction (2026-12-02): 0x420 = UMA_ZONE_MTXCLASS (0x20) | UMA_ZONE_MAXBUCKET (0x400); NOFREE (0x10) is NOT set** — the earlier "type-stable via NOFREE" inference was wrong. The zone is nonetheless dedicated/single-type, so a won race can only reclaim with another `struct socket` (contents not attacker-controlled): it yields a fixed 2-byte write (so_error=0xa5 at +0x76) or a locked-destroyed-mutex panic plus a sockbuf-call surface — **not a controllable (ptr,len) read-back**. There is no in-zone getter, and the cross-cache reuse a read would need was not found. So F2 is a corruption/DoS lead, not a kernel-read bootstrap. Note `struct socket` shrank 0x588→0x568 between 13.60 and 14.22, so so+0x448 must be re-confirmed on 14.00. See [finding-6-vs-2-kernel-read-bootstrap.md](archive/finding-6-vs-2-kernel-read-bootstrap.md).

**Confirm on hardware:** pairing works from an app process; a won race panics on retail (DoS at minimum); the socket zone's free behaviour.

## Finding 8: regmgr_call bin/str length not capped to the 0x800-byte stack buffer

For regmgr_call cmds 0x1a to 0x1d, the copy length comes from inside the user struct and is bounded only by the registry entry's declared size, not by the 0x800-byte kernel stack buffer. Validated in disassembly; whether it overflows depends on registry entries larger than 0x800 bytes, which the static image can't show. Same code in 13.60.

**Reachability.** regmgr_call (532). When the privilege check 0x80d079b0(td, 0x2aa) fails, cmds 0x18 to 0x1e, 0x20 and 0x2f remain allowed; each key then passes a per-key permission check (0x80d19540).

**Evidence** in sys_regmgr_call (0xffffffff80d181d0, validated):

```asm
80d18942: mov edx,0x818           ; copyin(uap->ptr, rbp-0x850, 0x818)
80d1899e: mov rcx,[rbp-0x840]     ; 64-bit length from the copied struct, no clamp
80d189a5: lea rdx,[rbp-0x838]     ; 0x800-byte data buffer, ends just below the canary
80d189af: call 0x80d0f9b0         ; get-bin (0x1d); 0x1b -> 0x80d0f450 get-str
```

In 0x80d0f9b0 (validated) the only bound is the entry size from the boot-time table at 0x83f382b0:

```c
size = *(ushort *)(table + idx * 0x14 + 6);
if (size <= len - 1) return 0x800d0208;           // requires len <= size
if (len == size) regmgr_read(1, key, stack_buf, size);    // direct into 0x800-byte buffer
else { tmp = malloc(size); regmgr_read(1, key, tmp, size); bcopy(stack_buf, tmp, len); }
```

**Effect, if any caller-accessible bin/str key has size > 0x800.** Get writes up to size - 0x800 bytes past the buffer, through the stack canary and return address. Set (0x80d0f7a0 / 0x80d0f1e0) reads the same amount of kernel stack (canary, return addresses) into the persistent registry, which is an info leak.

**Confirm on hardware:** dump the parsed registry table (entries at 0x83f382b0, size at +6, flags at +0x12 / +0x1c) and look for bin or str keys over 0x800 bytes accessible from a sandboxed process.

**Offline check against the 13.60 live dump (2026-12-02).** The 13.60 capture holds the populated table at 0xffffffff83f07e50 (1,008 non-empty entries). The largest declared size is 2000 bytes (eight keys), below the 2048-byte buffer, so on 13.60 no key overflows. Finding 8 is likely not exploitable unless 14.22 added a larger key; downgraded to low.

## Finding 13: other missing upstream fixes

Two more upstream FreeBSD fixes are absent in 14.22 (both validated); neither is memory corruption on its own.

**thr_kill2 ignores its permission check (SA-26:25.thr).** In sys_thr_kill2 (0xffffffff80641570), the single-thread branch computes p_cansignal (0x804b2a70) and then sends the signal regardless of the result:

```c
iVar3 = p_cansignal(td, p, sig);     // result overwritten below
if (sig != 0 && sig < 0x81) tdksignal(target_td, sig, &ksi);   // 0x8076a240
```

The tid == -1 branch checks the result correctly. Effect: SIGKILL or SIGSTOP to any thread of any process given its thread id, which could kill or freeze daemons that broker sandbox decisions.

**tcp_pulloutofband edits mbuf data in place without a writability check (SA-26:93.tcp).** At 0xffffffff809ecc10, called from tcp_do_segment when th_urp <= tlen and SO_OOBINLINE is off:

```c
tp->t_iobc = *(m_data + off);                        // +0xfd
memcpy(m_data + off, m_data + off + 1, m_len - off - 1);   // no M_WRITABLE check
```

Per upstream, with sendfile over loopback the received mbufs can reference the sent file's cached pages, so removing the urgent byte shifts data in a file the receiver can't otherwise write. Needs hardware confirmation that sendfile (393) and loopback share page-backed buffers end to end here.

**Missing but gated or unreachable:** EN-24:03.kqueue filt_sigdetach (0x807652b0) is unfixed but needs rfork with a shared fd table, which requires the system capability. Absent attack surface: pdfork, posix_openpt, kmq_* and SysV IPC, lio_listio, accept filters and netmap are nosys or missing. Fixed: SA-26:29 multicast source filters (copyin before lock), EN-19:05.kqueue (KN_DISABLED at creation), SA-17:09.shm (jail path prefix).

## Lower-severity findings

These are real but unlikely to give kernel R/W on their own; 3, 4, 9 and 10 are validated.

**3. vm_map_delete end-straddle check reads the first entry's object (validated).** At 0xffffffff804d13d0 the loop checks the current entry's end and flags but the first entry's object type (confirmed in disassembly at 0x804d14cb, `mov rcx,[r15+0x50]`):

```c
if ((end < *(ulong *)(cur + 0x28)) && ((*(byte *)(cur + 0x60) & 2) == 0) &&
    (*(long *)(first + 0x50) != 0 && *(char *)(*(long *)(first + 0x50) + 0x9d) == '\v'))
```

munmap from a normal entry into the middle of a blockpool entry passes the check, and the blockpool branch deletes the whole blockpool entry. Over-unmap, consistent internally; not corruption alone. Same in 13.60 (0x804d9370). vm_map_protect (0x804d4170) has the same slip, but only on a path mprotect and batch_map don't use.

**4. IPV6_2292DSTOPTS leaks the earlier buffer (validated).** ip6_setpktopt (0xffffffff808419e0) handles optname 0x17 by calling ip6_clearpktopts (0xffffffff808413f0) with 0x17, which has no case for it and returns without freeing. The new malloc then overwrites dest1/dest2. Repeated 0x17 cmsgs via setsockopt(IPV6_2292PKTOPTIONS) or sendmsg leak up to 0x800 bytes each (DoS). The agent reports upstream FreeBSD has the same leak; not re-verified.

**5. Foreign vmspace read without a reference (agent only).** virtual_query_by_pid (0xffffffff80ce3140) and get_map_statistics (0xffffffff80ce55b0) read the target's map (p+0x200) under a process hold only; a concurrent exec could free it. Both are gated by privilege checks (0x80811680, 0x80d2f990), so not reachable from a sandbox. get_map_statistics also copies out the low 32 bits of a vm_object pointer XOR 0x83e37278.

**9. apr_submit panics on an unchecked user type (validated).** sys_apr_submit (0x8084d4d0) passes uap+0x18 to _apr_submit_with_completion (0x8084d5d0), which compares it to 1 and 2 at 0x8084d741 and otherwise falls through to a no-return assert (0x80ec8050, "Invalid type. %d") followed by ud2. Reachable by processes whose app-info id is below 0x1000 or equal to 0x10300. User-triggerable panic (DoS); same in 13.60.

**10. ipmimgr_call cmd 299 report builder under-counts record headers (validated).** In 0xffffffff80e2ee70 the space check is n*0x30+0x10 (0x80e2f4ca to 0x80e2f4ed), but each record written is 0x40 bytes (8-byte tag, 8-byte length, 0x30 data), so it overflows by up to (n-1)*0x10 past malloc(uap_size-0x28); types 4, 6 and 7 repeat the pattern. Contents are kernel-generated, and only authids 0x4800000000000006 / 0x4800000000000007 can call it. Real heap overflow, low practical value from a sandbox; same in 13.60 (0x80e12e10).

**11. Service-syscall notes (agent only).** dl_get_metadata (0x807002a0) copies out from module metadata after dropping the dynlib sx lock (UAF read on concurrent unload; debugger/SysCore authids only). apr_wait (0x8084ece0) matches completions globally by id, so one apr-capable process can consume another's completion (logic bug, memory-safe).

## WebKit reachability sweep (2026-12-02)

With Finding 12 confirmed, the exploit context from the WebKit process is: arbitrary userland read/write plus synchronous syscall execution via the returning ROP pivot (`native/rop.js` `build_call_sequence`). Reachability of every other finding therefore reduces to one question — can the **entry resource** (fd, device node, or syscall) be acquired inside the WebKit sandbox? The bug code is already proven present by disassembly; the only gate left is the sandbox.

**Gate classes.** Each entry falls into one of five:

1. *Generic FreeBSD syscall, no cred gate* — always reachable; the chain already issues read/write/socket/ioctl/setsockopt/mmap/munmap/kevent.
2. *Device open* — governed by the sandbox devfs ruleset (see "Device open gating" below): dce/gc/hid/ajm/zlib are open to any process.
3. *Sony syscall, no capability check* — reachable if the sandbox doesn't nosys it (blockpool_open, netcontrol).
4. *Sony syscall, authid/privilege gated* — reachable only if the WebKit cred passes the handler's check (regmgr_call priv_check(0x2aa), ipmimgr_call authid, apr_submit app-info id).
5. *System-capability gated* (cred+0x60 bit 62) — privileged-only; not reachable from WebKit.

**Per-finding verdict:**

| # | Entry resource | Gate class | WebKit verdict | Basis |
| --- | --- | --- | --- | --- |
| 12 | `socket(PF_ROUTE)` + RTM_GET | 1 generic | **REACHABLE (confirmed)** | On-console 2026-12-02 |
| 4 | `socket(AF_INET6)` + `setsockopt(IPV6_2292DSTOPTS)` | 1 generic | **REACHABLE** | Chain already opens AF_INET6; DoS only |
| 3 | `munmap(73)` | 1 generic | **REACHABLE** | Plain syscall; low impact |
| 13b | `thr_kill2(481)` | 1 generic | **REACHABLE** | Plain syscall; bug is the skipped `p_cansignal`. Value hinges on a useful signalable target |
| 13a | `sendfile(393)` + loopback TCP | 1 generic | **Entry REACHABLE; primitive unconfirmed** | Syscall callable; whether loopback+sendfile share page-backed mbufs needs a console |
| 6 | `/dev/dce` ioctl 0xc0588212 | 2 device | **REACHABLE (confirmed)** | On-console `stat("/dev/dce")` → ret 0 PRESENT; node in sandbox devfs, open handler ungated |
| 7 | `/dev/dce` kevent filter -13 + close | 2 device | **REACHABLE (confirmed)** | Same on-console `/dev/dce` presence |
| 1 | `blockpool_open(653)` + map/unmap + minherit | 3 Sony, no cap | **REACHABLE (confirmed); trigger firmware-stable; DMEM not heap** | On-console `blockpool_open(0)` → ret 8 (handle), so reachable from the sandbox; split desync byte-identical 13.60/14.22 so buildable on 14.00 without RVAs, but the block is DMEM — kernel-read bootstrap hinges on DMEM→kernel-page recycling (console-testable) |
| 2 | `netcontrol(99)` cmd 0x20000024 | 3 Sony | **LIKELY REACHABLE** | No authid gate noted on the setter; bounded safe-cmd path exists |
| 8 | `regmgr_call(532)` cmds 0x1a–0x1d | 4 priv | **REACHABLE but INERT** | priv_check(0x2aa) fails in sandbox → cmds 0x18–0x1e/0x20/0x2f stay allowed behind a per-key check, but the overflow needs a key > 0x800 bytes and the 13.60 table maxes at 2000 (downgraded) |
| 10 | `ipmimgr_call(622)` cmd 299 | 4 authid | **BLOCKED (confirmed)** | Needs system authids …0006/…0007; on-console cred read shows WebKit has an ordinary app authid (no privileged-authid bits), so it cannot call it |
| 9 | `apr_submit(700)` | 4 app-info id | **PENDING** | Allowed if app-info id < 0x1000 or == 0x10300; DoS only; not live-probed (invalid type panics) |
| 5 | `virtual_query_by_pid` | 5 cap bit 62 | **NOT REACHABLE (confirmed)** | On-console cred read: WebKit `ucred+0x68` bit 62 (system capability) is clear, so this and all privileged device opens are gated off |

**The pivot is the WebKit process cred.** Classes 1, 2 and 3 are already settled by the table above and the device-open gating. Only classes 4–5 turn on the cred — its authid, its app-info id, and system-capability bit cred+0x60 #62. Three non-corrupting ways to pin it: (a) the errno the acquire itself returns (ground truth — what the attempted probe below tried, so far unsuccessfully); (b) `get_authinfo(587)` / `get_proc_type_info(612)`, if those are not themselves gated on this process; (c) the Finding-12 KASLR leak plus the chain's arbitrary read to walk curproc → `p_ucred`, reading authid at ucred+0x58 and caps at ucred+0x60. Of these, (c) is the most promising next step since it reuses the already-working Finding-12 primitive and does not depend on getting new syscalls through the finicky pivot.

**On-console cred read — confirmed (2026-12-02).** Appending one `get_proc_type_info(612)` call (narg=1, self, no pid) to the working Finding-12 payload runs cleanly and returns `ret=0 value=0x2 cap_flags=0x60`. Decoding the handler (`0xffffffff80555aa0`), the flag bits are predicates on `td_proc->p_ucred`: bit0 = cap word `ucred+0x68` bit 62 (system capability), bit2/bit3 = specific privileged authids at `ucred+0x58`, bit5 = ordinary app-authid set, bit6 = attribute `ucred+0x83` high bit. So the WebKit process has **proc type 2 (app), no system capability (bit 62 clear), and an ordinary app authid** (bit5 set; privileged-authid bits clear). This empirically confirms:
- **Finding 5 and every privileged device open (av_control/gbase/mp1base/idata, process_terminate, mdbg_call, virtual_query_by_pid) are UNREACHABLE** — WebKit lacks the system capability they require.
- **Finding 10 (ipmimgr) is BLOCKED** — it needs system authids `0x48…0006/0007`; WebKit's authid is an app authid, not one of those.

Reading the raw authid value (to pin F9's app-info-id gate exactly) would need `get_authinfo(587)`, which is narg=2 and takes a pid, so it needs a second forwarded value — a small `build_call_sequence` extension, not done yet. F9 is DoS-only regardless.

**On-console `/dev/dce` reachability — confirmed (2026-12-02).** Appending `stat("/dev/dce", statbuf)` (syscall 188, namei only — no driver open, non-blocking) to the working Finding-12 payload returns `ret=0 → PRESENT`: the dce devfs node is exposed and permission-accessible from the WebKit sandbox. This confirms Findings 6/7's device gate is reachable. (`stat` success proves the node is visible and passes `namei`/permission; the dce `open` handler itself is separately ungated by static analysis, so the full open path is reachable.)

Method note: a standalone `poc/reach_probe.js` built first for this never ran — every variant hard-crashed during the pivot for a cause never isolated (ruled out offline: a `verdict` global-name collision [real, fixed], blocking `open`, groom variance, `stat` validity, stage/ROP collision), and `sendBeacon` loss on crash gave no diagnostics. The fix was to stop writing standalone probes and instead **append the probe syscall to the proven Finding-12 payload** (keeping all its calls); both the cred read and this `stat` ran first try that way. The reusable lesson: extend the working payload, don't replace it.

Consequently **`/dev/dce` reachability rests on static analysis**, which is firm: the dce `open` handler has no authid/capability gate and dce is listed open-to-any-process in the device-open gating below, so Findings 6/7's device gate is reachable. The cred-dependent classes (4–5) likewise rest on the static verdicts above. The only on-console reachability actually confirmed is Finding 12 (PF_ROUTE), which the shipped payload demonstrates.

## Checked and looks safe

These areas were reviewed by the audits and showed no memory-safety bug; none were re-verified by me. No security patches were found between 13.60 and 14.22 in any finished area; every finding above is long-standing.

| Area | What was checked | Notes |
| --- | --- | --- |
| VM | mprotect, munmap, batch_map mprotect op | addr+len carry checks, page rounding |
| VM | jitshm_create / jitshm_alias / jitshm mmap | alias prot must be subset; write stripped when exec set |
| VM | virtual_query, query_memory_protection, get_paging_stats_* | buffers zeroed, copyout clamped |
| Net | netcontrol buffer, socket event slots, cmd 0x20000012 | len <= 0xa0, refs held under lock, index bounded |
| Net | getsock, socketex | DTYPE mask excludes jitshm; no fd type confusion |
| Net | ip6_ctloutput, ip6_pcbopts, sticky options | old in6p_outputopts UAF fixed: replace under INP wlock |
| Net | UNIX sockets: internalize, externalize, unp_gc | matches FreeBSD 11, cmsg_len and DFLAG_PASSABLE checked |
| IPC | evf/osem create/open/close/wait/cancel, process dtor | per-entry sx, refcounts under gnt rwlock |
| IPC | namedobj_create/delete | type forced to have bit 0x1000; cannot reach evf/sem |
| IPC | _umtx_op | SHM op (26) returns ENOSYS; umtx shm double free (SA-24:14) unreachable |
| IPC | thr_get_name, thr_*_ucontext | bounded copies, re-lookup by pid after sleep |
| IPC | other Sony kevent filters | attach to static, never-freed knlists |
| Drivers | ajm 0xc028890c/0d, dce flip/attr getters, hid (sampled), zlib, sdma | indices bounded in callee, sizes fixed or clamped |
| Drivers | devstat and gc mmap handlers | PROT_READ only / offset < 0x4000 |

**Device open gating (for reachability).** Open to any process: dce, gc, hid, ajm/ajmi, zlib. System capability (cred+0x60 bit 62) required: av_control, gbase, mp1base, idata. Specific authid required: sshot (0x480000000000000f), cloudsd2 (0x4800000000000010, shell_core). Privileged-only (cap bit 62): process_terminate, suspend/resume_process, mdbg_call, virtual_query_by_pid.

**Sony service syscalls (looks safe):** the aio family, including the Lapse-class aio_multi_delete path (per-id sx locks, generation counter re-validation, delete refuses while waiters are linked), aio debug info 726/727, apr_stat / apr_resolve / apr_ctrl bounds, acinfo / fgcinfo, dynlib get_info2 / get_info_ex / get_obj_member, cffmgr_call, and the mdbg_service cases read. workspace_ctrl and fsc2h_ctrl are gated off on retail.

**Minor items not elevated to findings:** evf/osem delete re-lookup does not recheck the not-opened flag (3-bit generation, DoS at most); mdbg_call type confusion reads past a 0x18-byte namedobj but needs privilege; dce event table exhaustion triggers a deliberate panic.

## Open questions and next steps

Most open questions can be settled offline, mainly by reading code and the runtime state preserved in the 13.60 live RAM capture (zones, sysctls, tables; slid by 0x1e1e0000). Only race winnability, controlled-data reclaim and final WebKit-sandbox reachability truly need a console. One question is already closed: the registry table (Finding 8).

| Question | Findings | Offline? | How to settle it |
| --- | --- | --- | --- |
| Registry keys larger than 0x800 bytes | 8 | Done | 13.60 dump table at 0xffffffff83f07e50: max declared size 2000 bytes, so no overflow on 13.60; Finding 8 downgraded to low |
| Blockpool reservation starts at offset 0; freed block can leave the process while the stale PTE remains | 1 | Yes | Read the blockpool mmap path and its decommit/close paths |
| CFI check failure in kqueue_register (0x80658740): panic or log | 7 | Yes | Read the handler; check any log-only flag against its value in the 13.60 dump |
| "socket" zone created NOFREE (flags 0x420) | 2 | Done | Resolved: 0x420 = MTXCLASS \| MAXBUCKET, NOFREE clear. Zone is dedicated/single-type regardless, so F2 has no controllable reclaim → not a read bootstrap |
| Allocator behind 0x80e1c6f0; reclaimability of the 0x840 / 0x98 objects | 6, 7 | Mostly | Allocator and zone size from code and 13.60 zone structs; same-zone neighbours listed statically. Winning a reclaim needs a console |
| sendfile (393) and loopback share page-backed mbufs end to end | 13 | Mostly | Trace sendfile mbuf construction, loopback and TCP receive. Placing the urgent pointer inside sendfile data is worth a console test |
| WebKit process can open /dev/dce and create a blockpool reservation | 1, 6, 7 | Partly | Static verdict in the WebKit reachability sweep: dce device gate is open; blockpool_open has no cap check. Confirm empirically with `poc/reach_probe.js` (reads the errno of each acquire) — one run closes classes 2–4 at once |
| WebKit process can create a PF_ROUTE socket, and RTM_GET returns the over-read bytes | 12 | Done | Confirmed on-console 2026-12-02: PF_ROUTE opens from WebKit, prison_if passes for 127/8, reply returns canary + KASLR + stack pointers |
| Races can be won | 2, 6, 7 | No | Console only |

**Not yet covered statically:** mmap_dmem, mmap2, physhm internals, reserve_2mb_page, set_vm_container and dmem_container; kqueue socket filters, Sony socket level 0xfffe options, multicast imo/im6o, socketclose tail; 60 of 61 ipmimgr_call handlers; trace_ctrl, dynlib_get_lid_mid_info, app_save/app_restore; upstream SA-26:13 exec, SA-26:92 O_CREAT|O_DIRECTORY and core-dump advisories. (SA-26:85 EVFILT_TIMER audited CLEAN — drain-before-free intact; see finding-ftimer-evfilt-timer.md. The two selrecord callers identified as vn_pollrecord 0x807556e0 + per-sockbuf sopoll helper 0x80b31750, both CLEAN — selinfo drained before free; see finding-fsel-selrecord-callers.md.)

---

## Quiet-band (2048/4096) UAF trifecta sweep — VERDICT: NO trifecta; quiet-band knlist-fire R/W avenue CLOSED

2026-12-04, static read-only on `14.22/kernel.elf`. Independent systematic sweep for a sandbox-reachable
UAF/double-free/dangling victim that is a **shared** general-malloc object in the quiet 2048 or 4096
band, paired with a **persistent same-band** controlled-content carrier and a CFI-permissible fire. Goal:
relocate F7's solved write+fire out of the busy, randomized 256 zone into a quieter zone.

**Band boundaries (kmemzones `0xffffffff82e3c390`, 0x30 entries, kz_size inclusive):** entry6 kz=0x3fe,
entry7 kz=0x7fe, entry8 kz=0xffe. So **2048 band = malloc(size) 1023..2046 (0x3ff..0x7fe)**; **4096 band
= 2047..4094 (0x7ff..0xffe)**. (F6's 0x840/2112 = 4096 band; F7's 0x98/152 = 256 band.)

**Axis 1 — CARRIER (persistent, non-priv, same-band, fully-controlled content):**
- **2048 band: LIVE.** `ip6_setpktopt` (`0xffffffff808419e0`) case `0x33` = **IPV6_RTHDR**. It has **no
  `priv_check_cred(…,0x1f9)` gate** — unlike its siblings cases 0x16/0x31 (HBH/dstopts) and 0x17/0x23/0x32,
  which all call the `0x1f9` gate at entry and which WebKit fails. RTHDR validates a type-0 routing header
  (`ip6r_len` even & nonzero, `ip6r_type`=0, `segleft`=len/2), `malloc(param_3, M_IP6OPT)` where
  `param_3 = ip6r_len*8+8`, stores it persistently at `ip6_pktopts+0x70` (held in the PCB until the socket
  closes or the option is re-set), and `bcopy`s the user option verbatim (`0xffffffff80461810`). Max even
  `ip6r_len`=254 → **2040 bytes = 2048 band**. Only bytes [1][2][3] are constrained; offsets >=8 (the
  segment-address area) are fully attacker-controlled — enough to forge any `O+0x38`/`O+0x58`-style field.
  Non-priv, console-accepted (reclaim-plan: "RTHDR … accepts on console").
- **4096 band: DEAD (no persistent non-priv carrier).** Every ext-header option that can exceed 2046 bytes
  (cases 0x16/0x31/0x17/0x23/0x32) is `0x1f9`-gated; RTHDR caps at 2040. `setsockopt` IPv6/IP `ctloutput`
  clamps valsize to exactly 0xffff but per-option storage is <=2048. The only 4096-band content allocator
  is the transient `ioctl` M_IOCTLOPS copyin (freed on handler return); the one holding (blocking) ioctl,
  gc, is authid/cap-gated (`0x809301c0`); camera/hid/hmd handlers show no pre-dispatch malloc+sleep. So a
  4096-band victim has no way to be reclaimed with controlled content → carrier-dead regardless of victim.

**Axis 2 — FIRE (the dispositive axis).** The only sandbox-drivable, CFI-valid write-what-where in the
corpus is F7's dangling-**knlist** `kl_lock([O+0x38])(kl_lockarg=[O+0x58])` indirect call. `knlist_init`
is `0xffffffff8051d120`; `knlist_init_mtx` `0xffffffff80e755a0` tail-jumps to it. **Kernel-wide, `knlist_init`
has exactly TWO references:** (1) `jmp` from knlist_init_mtx, whose **sole** caller is the **dce** open
path (`0xffffffff808a1bfb`, softc+0x30, 256-band — this is F7); (2) one `call` at `0xffffffff80e7629b`,
which initializes a knlist inside a **boot-time global** (`lea rdx,[rip+0x31bb077]` → static data,
lockarg = proc+0xbc), never heap-allocated and never freed. **Therefore the F7 knlist fire has NO
heap instance in any quiet band — it is dce-only and 256-band.** The proven write+fire cannot be relocated.

**Axis 3 — VICTIM.** Full capstone sweep of 1517 malloc-immediate sites: 127 land in the 2048 band, 31 in
the 4096 band. None is a sandbox alloc/free-on-demand object embedding a knlist (axis 2 proves knlist is
dce-only). The 2048-band hits inspected are driver-init/thread-internal (e.g. `sceCameraDriverThread`
`0xffffffff80ccf3b8` 0x440 "luke_mthread_elem", a boot-thread list node — not sandbox on-demand) or
transient copyinstr temps (e.g. `physhm_open` `0xffffffff80b2c800` 0x400, freed before return, content is
a pathname). The dce per-open softc (the one openable device that mallocs per-open) is 0x98 = 256-band.
No 4096-band candidate survives axis 1 anyway.

**NET VERDICT:** No quiet-band victim+carrier+fire trifecta exists. The 2048 band has a clean persistent
non-priv carrier (RTHDR, <=2040) but **no knlist/ops heap victim**; the 4096 band has neither a carrier nor
a victim. The randomized-magazine wall (2048=cap8/wm6 ~1/8, 4096=cap4/wm3 ~1/4 per magazine-served alloc)
would have improved reclaim odds ~2x over the 256 zone, but there is nothing in those bands to reclaim into
the fire. **This closes the "relocate F7 to a quieter zone" R/W avenue.** Best remaining paths are unchanged:
bank F7 at proven severity (256-zone probabilistic ~1/8–1/15 reclaim) and pursue Finding 14 (hid OOB r/w,
magazine-independent). Addresses: knlist_init `0x8051d120`, knlist_init_mtx `0x80e755a0`, dce-only caller
`0x808a1bfb`, boot-global knlist `0x80e7629b`, RTHDR carrier `0x808419e0` case 0x33 (store at pktopts+0x70).
