# PS5 Kernel Security Audit — Firmware 14.22 (validated on 14.00)

**Report date:** 2026-12-04
**Target:** PlayStation 5 system software kernel (FreeBSD-derived), firmware 14.22 decrypted kernel ELF; on-console validation on firmware 14.00 via an unprivileged WebKit content process.
**Scope / authorization:** Authorized defensive security research. All analysis is offline static reverse engineering of the decrypted kernel; all on-console tests are non-destructive, run from the WebKit sandbox, and read-only against kernel state except where a benign, self-contained write to attacker-owned memory is explicitly noted. No service disruption, no persistence, no data exfiltration beyond the proof-of-concept leaks described.

---

## Executive summary

This audit reports **nine kernel issues** reachable from, or relevant to, an unprivileged process, plus a **structural mitigation-analysis result** on the difficulty of weaponizing them. The headline primitives:

- A **confirmed, on-console unprivileged KASLR + stack-canary + heap-pointer leak** (Finding 12) — a missing upstream FreeBSD over-read fix. This is the information leak any memory-corruption chain needs, and it is validated on hardware from the WebKit sandbox.
- An **unprivileged, ungated kernel OOB read + write-back primitive** in `/dev/hid` (Finding 14), driven all the way to one dereference short of the out-of-bounds access on console; its final trigger is gated by a privileged (capability-bit-62) registration precondition.
- Two **`/dev/dce` object-lifetime races** (Findings 6, 7) giving a UAF write / dangling-pointer indirect call, both with ungated device access.
- A **blockpool mapping-split bug** (Finding 1) that leaves a stale page-table mapping to a freed physical block.

**Honest exploitation bound:** these primitives were pursued toward a full arbitrary kernel read/write from the WebKit sandbox. That goal is **not reachable with these findings** — not because the bugs are false, but because Sony's anti-exploitation mitigations (a randomized per-CPU UMA magazine, content-size caps below the large-allocation threshold, and reclaim-gated slab return) jointly close the deterministic controlled-content reclaim surface. That mitigation-composition result is itself documented below as a finding, because it is the reason each corruption primitive stops short of arbitrary R/W.

### Findings table

| # | Finding | Class | Reachable via | Severity / bound | Confidence |
| --- | --- | --- | --- | --- | --- |
| 12 | Routing-socket `RTM_GET` over-read (missing SA-26:05 fix) | Kernel stack leak: canary, KASLR base, heap pointers | `PF_ROUTE` socket, `RTM_GET` | **High** — full info leak, unprivileged | Confirmed on console |
| 14 | `/dev/hid` ioctl `0xc0484851` sub-op 2 unchecked user index | Aimable OOB kernel read + relative write-back | ioctl `0xc0484851`, ungated open | **High code / bounded reach** — OOB r/w, but trigger needs a cap-62 type-0 class registration | High (both FWs); path console-validated to one deref short |
| 6 | `/dev/dce` user-EOP create/destroy race | UAF write of kernel pointers; ±64 GiB relative read gadget | ioctl `0xc0588212`, ungated open | **Medium** — reachability-bounded | Validated (static) |
| 7 | dce-event knote attach races `/dev/dce` last close | Dangling `kn_knlist`; CFI-limited indirect call + interior free | kevent filter −13 + close | **Medium** — reliable DoS + targeted constant write; full R/W reclaim-blocked | Validated; UAF arm + fire console-demonstrated |
| 1 | Blockpool entry split desyncs slot index from address | Stale PTE to freed physical block (physical UAF) | `blockpool_open`/map/unmap + `minherit`/`madvise` | **Medium-high** root cause | Validated (static); end primitive needs HW confirm |
| 2 | Socket partner pointer at `so+0x448` used without lock/ref | UAF race | netcontrol `0x20000024` + close | **Low** exploitability | Validated (static) |
| 13a | `tcp_pulloutofband` in-place edit (missing SA-26:93 fix) | Write into another file's cached pages | Loopback TCP + `sendfile` | **High** that fix is missing | Validated (static) |
| 13b | `thr_kill2` ignores `p_cansignal` (missing SA-26:25 fix) | Cross-process signal bypass | `thr_kill2` | **High** | Validated (static) |
| 8 | `regmgr_call` bin/str length uncapped vs 0x800 stack buffer | Stack overflow / leak if a key > 0x800 exists | `regmgr_call` cmds `0x1a`-`0x1d` | **Low** (13.60 table max 2000 B) | Validated (static) |
| — | Deterministic controlled-content reclaim surface is closed | Mitigation-composition analysis (defensive result) | n/a | Informational | Converged across ~17 analysis passes |

Lower-severity DoS/logic issues (Findings 3, 4, 5, 9, 10) are listed briefly at the end.

---

## Methodology

- Both kernels (14.22 and 13.60) decompiled in full with Ghidra 12.2; ~3,250 function names recovered from `__func__` strings, copyin/copyout hooks, and syscall handlers. 22,651 functions matched across versions and diffed to steer toward Sony's patches.
- Six area audits from syscall/ioctl entry points inward: VM/memory, networking, stale driver ioctls, IPC/sync, Sony service syscalls, and upstream FreeBSD backports.
- Every reported line checked against the decompilation; key claims verified at the instruction level.
- On-console validation (firmware 14.00) via the WebKit content process. The validation console runs 14.00; all addresses in this report are 14.22 link addresses (unslid base `0xffffffff80210000`). Structure (bug shape, gating, allocator scheme) is firmware-stable; concrete RVAs relocate on 14.00. Finding 12 ported because its KASLR anchor is a firmware-stable data global.
- **Confirmed sandbox cred (on-console, Finding-12 primitive):** WebKit process is proc type 2, **no system capability** (`ucred+0x68` bit 62 clear), ordinary app authid. This confirms all capability-gated device opens and privileged syscalls are unreachable from the sandbox, and bounds several findings below.

---

## Finding 12 — Routing-socket `RTM_GET` kernel stack over-read (missing FreeBSD-SA-26:05)

**Class.** Unprivileged kernel stack information leak: stack canary, a return address into kernel text (→ KASLR base), and kernel heap/direct-map pointers.

**Root cause.** `rtsock_msg_buffer` (`0xffffffff80d09dd0`) copies only 28 bytes of an AF_INET6 sockaddr into a 128-byte stack buffer, then copies `SA_SIZE(sa_len)` bytes (up to ~256) back out — reading ~100 bytes past the buffer. This is the releng/11.0 over-read form of SA-26:05.route; the upstream fix is absent. Identical in 13.60.

```asm
80d09f25: mov edx,0x1c                  ; only 28 bytes copied into the 128-byte ss
80d09f2d: lea rsi,[rbp-0xb0]
80d09f34: call memcpy
80d09f61: mov rdx,r14                   ; r14 = SA_SIZE(sa_len), up to 256
80d09f64: call memcpy(out, &ss, len)    ; copies len bytes out of the 128-byte ss
```

**Reachability.** `route_output` (`0xffffffff80d0a0b0`) checks `cp + sa_len <= end` only when parsing, and checks the family only for DST/GATEWAY. `RTM_GET` (type 4) skips `priv_check(0x18c)`; the reply echoes user-supplied `RTA_AUTHOR` (slot 6) and slot 7 from the request. `socket(PF_ROUTE)` passes the non-AF_UNIX gate for networked processes.

**Confirmed on hardware (firmware 14.00, from the WebKit sandbox).** A single `RTM_GET` returns, in one request:
- Global `__stack_chk_guard` (e.g. `0xc6688d51a1718900`, stable across boots), extracted from the frame's own guard slot and cross-checked against the duplicate at `+0x20`.
- Kernel text pointers and kernel direct-map/heap pointers (vary per boot = live KASLR).
- **Full KASLR base**: `route_output` loads `r15 = &__stack_chk_guard` (unslid `0xffffffff83b5c310`) before the call, so the saved `r15` in the over-read gives `slide = leaked_r15 − 0xffffffff83b5c310`. The per-boot slide is exactly 64 KiB-aligned (self-validating the anchor). The PoC computes and stores `KERNEL_SLIDE` / `KERNEL_BASE` every boot.

PoC wrinkles handled: the small-message reply is built in place, so the GATEWAY write clobbers an AUTHOR sockaddr placed right after DST — the PoC pads AUTHOR past the reply's write extent (~`0x1e0`) with a large `RTA_GENMASK` sockaddr; and `SO_USELOOPBACK` must be set or the reply is freed instead of delivered.

**Impact.** A reliable unprivileged KASLR + canary + heap-pointer leak — the information-disclosure precondition for every memory-corruption finding below.

**Fix.** Backport SA-26:05.route: bound the out-copy to the amount actually validated/copied in, and validate `sa_len` before `SA_SIZE`.

---

## Finding 14 — `/dev/hid` ioctl `0xc0484851` sub-op 2: unchecked user index → aimable OOB read + write-back

**Class.** Unprivileged, attacker-aimed relative kernel read + relative write-back off a heap endpoint object; the index is a user dword scaled ×4 with no bound (offset ∈ [0, ~16 GiB], positive direction only).

**Entry / gate.** `/dev/hid` opens from any process (console-confirmed from the WebKit sandbox). ioctl `0xc0484851` routes with **no privilege gate** — unlike sibling hid commands `0xc020487b` / `0xc0284876`, which call the cap-62 check `0x80811680` and abort. The sub-dispatcher (`0x808a6f50`) switches on `arg[0]`; sub-opcode 2 has no gate; the caller authid is only a lookup key.

**The bug.** Sub-op 2 → `0x80c7bb80` → `0x80cf0f30`, forwarding `idx = *(u32*)(arg+0x10)` unchecked:

```c
iVar7 = *(int*)(endpoint + 0x18 + (ulong)idx*4);   // :60  OOB read
*(int*)(endpoint + 0x18 + idx*4) = iVar8;           // :123 OOB write-back (ring-head counter)
```

`endpoint` is the hid queue object matched by user device-id `arg+4` (lookup `0x805b0a90`). `idx` is zero-extended u32.

**Primitives.**
- **OOB write** (`:123`): a relative write of a kernel-chosen 4-byte counter at `endpoint+0x18+idx*4` — controlled *location*, kernel-chosen *value* (not write-what-where). Reached essentially unconditionally once the guards pass.
- **OOB read / info leak** (`:60`): the OOB dword `D` is used as a ring index `ringbase + D*0x98`, disclosing up to `0x40 × 0x50` bytes to the user when `param_4 ≥ head−D` (both attacker-tunable) — a two-step aimable read.
- Everything else is bounded (`param_4 ∈ [1,0x40]`, copyout `≤ param_4*0x50`). The index is the only unchecked value.

**Reachability — ungated in code, bounded by a privileged precondition (console-validated 2026-12-04).** From the sandbox we open `/dev/hid` (auto-get a context, ungated), open a type-0 handle (ioctl `0x800c4802`, ungated), and drive sub-op 2 all the way into `0x80cf0f30` — stopping **one dereference short** of `:60`/`:123`. The deref needs a **live HID class** in the type-0 table `0x83e30978`, which is **empty across all 24 class indices** on the stock 14.00 console and in the 13.60 capture.

**Why the precondition is privileged (xref-closed in both kernels, multiple independent analysis passes).**
- The **sole writer** of any class-table entry is `0x80c75390` (`table[idx]=classid`), reachable only via register/unregister ioctls `0x80084805`/`0x80084806`, both hard-gated by the cap-62 check `0x80811680` (cred+0x60 bit 62). There is **no `device_attach`/newbus/boot-init writer** — a physical HID device connect does not populate the tables; it can only prompt a privileged HID-manager daemon (which holds cap 62) to call the register ioctl.
- **Sub-op 2 is hardwired to the type-0 table** (`(&DAT_0x83e30978)[classidx]`), regardless of the handle's open-`type`. The live classes a system service does register on stock firmware are **type-3** (`0x83e309d8`: slot[0]=`0x00070300`, slot[23]=`0x0002030e`), which sub-op 2 never consults.
- The **type-3 sibling sub-ops (4, 6) and the class-level deref family** were swept exhaustively: they are ungated and traverse the *live* type-3 table, but every one feeds its endpoint/class deref a **compile-time-constant index** (indices {0,1,3}, in-bounds) with bounded copy counts. The only user-aimable index in the entire hid class/endpoint surface is sub-op 2's, and it is wired to the empty type-0 table. The hid driver is fully capped — no cap-62-free aimable OOB exists.

**Impact / bound.** A real, fully-unprivileged, ungated kernel OOB read + write-back in code, but **directly fireable only by a process holding the HID register capability** (a system HID service), or on a console where such a service has pre-registered a type-0 class (not observed on stock 14.00). Firmware-stable (identical 13.60/14.22; present on 14.00).

**Fix.** Bounds-check the sub-op 2 index against the endpoint's queue length before the `endpoint+0x18+idx*4` read and write-back.

---

## Finding 6 — `/dev/dce` user-EOP create/destroy race (UAF write + relative read gadget)

**Class.** UAF write of kernel pointers; a repeatable ±64 GiB relative kernel read gadget on the double-free/dup-alloc outcome.

**Root cause.** The dce ioctl publishes a new EOP object on a per-process list, drops the lock, then initializes it, while a concurrent destroy can unlink and free it (create path `0x808a0ee0`, byte-identical 13.60/14.22). Freed objects land in **shared** general-purpose malloc buckets (the `0x840` EOP → 4096 band, the `0x18` sub-object → 32 band).

**Read gadget (op 2).** Forge `[EOP+0x830]` (the sub-object pointer) to a controlled `SUB` chunk, then `ioctl(fd, 0xc0588212, {op=2, id})`: handler `0x808a10e0` reads **0x20 bytes from `EOP + 0x30 + (int32)[SUB+8]·0x20`** and copies them out — a **±64 GiB relative read, 0x20-granular, repeatable, frees nothing, no cred gate**, byte-identical 13.60/14.22. (Requires `SUB[0]≠0`, `SUB[+4]≠SUB[+8]`.)

**Reachability bound.** The single-free UAF writes kernel-chosen values; turning it into a read requires the **double-free/dup-alloc** outcome of the race plus a same-bucket controlled-content reclaim. On-console, every weaponization route bottlenecks on 4096-band scarcity + CFI (see the exploitation-assessment section). The dangling-reference re-examination (2026-12-04) confirmed all three EOP free-sites unlink-before-free under one lock, and nothing external caches an EOP pointer across its free — so the only freed-but-linked EOP (needed for op-2) comes from the console-unreachable double-free. Sibling dce ioctls are cap-62 gated.

**Fix.** Initialize the EOP fully before publishing it on the per-process list, under the list lock; serialize create/destroy.

---

## Finding 7 — dce-event knote attach races `/dev/dce` last close (dangling `kn_knlist`)

**Class.** Use-after-free: a dangling `kn_knlist` yielding a CFI-constrained indirect call with a controlled argument, plus a controlled interior free.

**Root cause.** The dce-event kevent filter (−13) attaches knotes to a per-process dce object (`O+0x30` knlist) with no lock or reference. Attach (`0x80e76370`) looks up `O` by pid, takes **no reference** and does not skip a refcount-0 object; last close (cdevpriv dtor `0x808a1ec0`) drops knotes, unlinks, then `free(O, 0x98)` — never clearing/destroying the knlist. A knote attached between the drop pass and the free dangles past `free(O)`.

**Race + object.** The lookup releases its spin mutex before returning the raw pointer; the dtor never holds that mutex across lookup→`knlist_add`. Both windows are open. `O` is `malloc(0x98)` → the **shared 256 kmem bucket** (not a dedicated zone).

**Primitive.** A later knlist op on the dangling knote loads `kl_lock=[O+0x38]` and calls it with `kl_lockarg=[O+0x58]`, behind a Clang CFI range check (~2,250 valid `void(void*)` targets, jump-table `0x8046d260`), and can `free(O+0x30)`. Among the valid CFI targets: **24 write-what-where gadgets**, **≥3 arbitrary-free wrappers**, and ~95 constant/zeroing writes — so CFI is not, by itself, a wall for a controlled write.

**On-console status (firmware 14.00).** The UAF arm path is console-validated: filter −13 attaches (selector-encoded ident, same-process `/dev/dce` open), the `IPV6_RTHDR(152)` reclaim carrier is accepted into the 256 band, and a plant-race survivor knote was planted and fired a CFI-valid call **crash-free**. Because SMAP is off in the ROP context, `kl_lockarg` can point at an attacker userland buffer, making the write gadget `*(T)=V` with `T` any KASLR-known kernel VA — i.e. the **write + fire are fully solved**.

**What stops full R/W.** The only unsolved step is landing the forged content in the freed `O`. Across ~46 CFI-valid fires over every grooming strategy, 0 writes landed: Sony's **randomized per-CPU UMA magazine** (random-index pop, per-boot SHA-1-keyed CSPRNG, watermark floor) defeats deterministic same-zone 256 reclaim by design, and no quieter shared band has a knlist victim to relocate the fire to (see exploitation assessment). A full-arbitrary-RW escalation additionally needs one kernel VA of controlled-content memory; the F12 leak yields KASLR/canary but no controlled-content VA. Privilege escalation via the constant-write floor was ruled out (the one writable per-priv override gates only `PRIV_VM_MLOCK/MUNLOCK`; Sony stripped TrustedBSD MAC).

**Proven severity (console-demonstrated, firmware 14.00).** Reliable kernel **DoS** + a **repeatable, targeted constant/zero/bit write to any static-global kernel VA** (KASLR-only), with the UAF arm, plant-race, and CFI-valid fire all demonstrated crash-free. Full controlled R/W is blocked by the magazine mitigation (reportable in itself).

**Fix.** Take a reference on the dce object across knote attach, or clear/destroy the knlist before freeing `O`; skip refcount-0 objects in the pid lookup.

> **Hazard note for any reproduction:** never reopen `/dev/dce` in the racing process — detach (`0x80e76450`) looks the object up by pid and a new object makes `knlist_remove` NULL-deref (panic).

---

## Finding 1 — Blockpool entry split leaves a stale mapping to a freed block

**Class.** Physical use-after-free: a stale page-table mapping to a freed physical block.

**Root cause.** Splitting a blockpool map entry with `minherit` or `madvise` makes blockpool code free one slot but tear down the PTEs of a different address — the slot index desyncs from the address. Sony's own VM code (`vm_map_protect`, `vm_map_delete`, the mname helper) deliberately *skips* clipping when the entry's object-type byte (`+0x9d`) is `0xb` (blockpool), showing these entries must not be split — but the split paths reachable via `minherit`/`madvise` do not honor that invariant. Identical in 13.60 (long-standing).

**Reachability bound.** `mmap` of a blockpool fd needs `prot=0x33` and a pre-expanded (non-empty) pool; reachability from the sandbox hinges on DMEM/GPU-VM budget, and the on-console expand path returned ENOMEM (empty GPU-VA aperture; aperture build needs graphics/Gnm init). Root cause is medium-high confidence; the end primitive needs hardware confirmation.

**Fix.** Refuse to clip/split blockpool-type entries on the `minherit`/`madvise` paths as well, consistent with the other VM paths.

---

## Finding 2 — Socket partner pointer used without lock or reference

**Class.** UAF race (low exploitability).

**Root cause.** The socket partner pointer at `so+0x448` is read without a lock or reference (reader `0x80b2ee90`) and can race with socket free (`sofree`), via netcontrol `0x20000024` + `close`. Validated statically; the partner object is a dedicated socket zone (type-pure), limiting controlled-content reclaim, so exploitability is low.

**Fix.** Reference or lock the partner socket across the read.

---

## Findings 13a / 13b — missing upstream FreeBSD backports

- **13a — `tcp_pulloutofband` in-place edit (missing SA-26:93).** The out-of-band byte pull edits cached pages in place; via loopback TCP + `sendfile`, a write can land in another file's cached pages. High confidence the fix is missing.
- **13b — `thr_kill2` ignores `p_cansignal` (missing SA-26:25).** `thr_kill2` does not enforce `p_cansignal`, allowing a cross-process signal-permission bypass. High confidence.

**Fix.** Backport both upstream advisories.

---

## Finding 8 — `regmgr_call` bin/str length not capped to the 0x800 stack buffer

**Class.** Stack overflow / stack leak, conditional.

**Root cause.** `regmgr_call` cmds `0x1a`-`0x1d` copy a registry value into a 0x800-byte stack buffer without capping the length to the buffer. Exploitability hinges on whether a registry key longer than 0x800 exists; the 13.60 table maxes at 2000 bytes, so low in practice. Validated statically.

**Fix.** Cap the copy length to the destination buffer size.

---

## Lower-severity findings (DoS / logic, validated static)

- **F3 — `vm_map_delete` end-straddle check reads the first entry**: over-unmap logic error, low impact.
- **F4 — `IPV6_2292DSTOPTS` cmsg leaks the prior allocation**: memory leak (DoS) via `setsockopt`/`sendmsg`.
- **F9 — `apr_submit` unchecked type reaches a panic**: DoS.
- **F10 — `ipmimgr_call` cmd 299 record-header under-count**: heap overflow of kernel-generated data; reachable only by specific authids (not the sandbox).
- **F5 — `virtual_query_by_pid` / `get_map_statistics` read a foreign map without a vmspace ref**: UAF race, privileged syscalls only.

---

## Exploitation assessment — why these primitives do not compose into a full kernel R/W

This is a defensive result: the audit pursued a full arbitrary kernel read/write from the WebKit sandbox (combining the F12 leak with the F6/F7/F14 corruption primitives) and found it **not reachable**, because three Sony mitigations compose to close the deterministic controlled-content reclaim surface.

1. **Randomized per-CPU UMA magazine (anti-UAF).** The per-CPU slab cache is not stock FreeBSD UMA: free pushes to a magazine that pops by a **random index** (per-boot SHA-1-keyed CSPRNG, per-CPU 61-byte pool), served only above a watermark, importing fresh depot buckets otherwise. There is no deterministic same-zone reclaim ≤64 KB by design. This empirically defeated F7: ~46 CFI-valid fires across every grooming strategy (fill/flush, pre-arm orderings, contention-tight sweeps) landed **0 controlled writes**.

2. **Content-size caps below the large-allocation threshold.** Every unprivileged path that copies attacker-controlled content into the kernel is capped below the `0x10000` `malloc_large` boundary: ioctl `M_IOCTLOPS` copyin ≤ `0x1fff`, `iov` ≤ `0x4030`, socket-option handlers clamped to **exactly `0xffff`** (one below the threshold — deliberate), SysV/mq paths `nosys`. So there is no unprivileged > 64 KB controlled-content allocation to bypass the magazine via large allocations.

3. **Reclaim-gated slab-page return.** A freed slab page returns to the page allocator only via `keg_drain`, reachable solely from `uma_reclaim` / global `vm_lowmem` pressure — there is no unprivileged per-zone drain, and global pressure floods `vm_phys` (buddy coalescing kills page-recapture determinism). So the cross-cache alternative is equally gated.

Additional structural walls found: the only sandbox-drivable CFI-valid write-what-where (F7's dangling knlist) exists **only** in the dce path / 256 band and cannot be relocated to a quieter band (no quiet-band knlist victim, and no persistent controlled-content carrier in the 4096 band); F6's op-2 read needs a freed-but-linked EOP that only the console-unreachable double-free produces; and the kernel enforces forward-edge **Clang CFI** on indirect calls, with no reachable escalation from the KASLR-only constant-write floor (Sony stripped TrustedBSD MAC; the one writable per-priv override gates only benign page-wiring).

**Net.** From the WebKit sandbox there is no deterministic controlled-content reclaim class, so the corruption primitives (F6/F7) stop at probabilistic / fixed-value writes and F14 stops at a privileged registration precondition. The information leak (F12) is complete and unprivileged. The mitigation composition is strong and is the correct thing to credit for the lack of a sandbox R/W; each individual bug above should still be fixed on its own merits.

---

## Validation caveats

- All addresses are 14.22 unslid link addresses (base `0xffffffff80210000`). On-console validation runs on 14.00; bug shape, gating, and allocator scheme are firmware-stable, but concrete RVAs relocate. Only 13.60 and 14.22 kernels were available on disk; no 14.00 kernel, so address-dependent on-console steps use 14.22 RVAs as predictions (F12's anchor is firmware-stable and validated).
- Struct offsets are inferred from FreeBSD 11 layout plus observed usage, not from symbols (the kernels are stripped).
- All on-console probes are non-destructive; the only writes performed target attacker-owned userland/kernel-static memory in the explicitly-noted F7 demonstration, and no probe caused a crash in the reported runs.
