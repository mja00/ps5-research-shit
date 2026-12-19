# Syscall memory-corruption hunt (no-page-pressure class) — 2026-12-17

Authorized Sony HackerOne audit. Goal: a NEW WebProcess-sandbox-reachable kernel memory-corruption
bug that does NOT need GB-scale page pressure (unlike `imo_grow`). Static only, 14.22 `kernel.elf`
(unslid base `0xffffffff80210000`), rizin+rz-ghidra at instruction level, named map `knw_names.txt`.
Lane: **syscall handlers** (ioctl / sandbox-surface are sibling agents).

## VERDICT: no clean NEW deterministic primitive on the deep-reachable syscall surface.

Every socket-option / umtx / cpuset / POSIX+web shm / multicast lifetime path audited this pass is
refcount-balanced, bound-checked, faithfully ported (KASSERTs intact), or unreachable. This CONFIRMS
and EXTENDS the prior cred/fd/type-confusion/OOB/uninit/TOCTOU sweeps. The only no-page-pressure
*trigger* found (N1's counter cap) yields a **DoS primitive only** — re-verified below. The realistic
place a new bug still survives is a **race / async-triggered** free-while-referenced that the static
sweeps structurally cannot model (see §Recommendation).

---

## What I verified clean this pass (so nobody re-spends here)

### 1. `ip6_setpktopt` dispatcher `0x808419e0` — the historically bug-prone IPv6 option path — CLEAN
Reached from `setsockopt(IPPROTO_IPV6, ...)`; N5's allowlist bypass (`optname|0x00800000`) opens every
option. Called under the inp WLOCK via `ip6_pktopts_init_and_set 0x80841110` (lock `0x809e4af0` /
`0x809e52f0`); **no copyin or sleep inside** (sooptcopyin runs before), so no CVE-2020-7456-style
dropped-lock window.
- **Refcount balanced.** `ifnet_index_to_ifp 0x806c2c80` takes **no** ref (returns the pointer under
  IFNET_RLOCK only) → the `return 0x32` early-outs in the PKTINFO case (`0x13`/`0x2e`) leak nothing.
  The addr branch's `in6_ifaddr_lookup_by_ident 0x80ca8f00` returns an ifaddr **with** a ref, released
  exactly once by `ifnet_release_ref_free 0x806c3fa0` (ifa_refcnt @ +0x44, frees at 1→0). Balanced.
- **No OOB.** Every option buffer is `malloc(size, M_IP6OPT=0x8242db90, M_NOWAIT)` and the common copy
  tail `0x80841fe6` = `bcopy(src=arg2, dst=buf, len=uVar7)` with **len == the malloc size** on every
  case (RTHDR/DSTOPTS `uVar7=optlen=malloc size`; NEXTHOP `uVar7=sa_len=malloc size`, guarded
  `sa_len==0x1c` & `optlen>=sa_len`; PKTINFO `0x14`/`0x14`). No desync.
- **M_NOWAIT failure is safe:** each case frees the old field then `field = malloc(...)`; on fail the
  field is set to the NULL result (no dangling). So even an induced NOWAIT fail leaves no UAF — the
  `imo_grow` dangling pattern is **absent** here.

### 2. Multicast `inm_merge 0x80b1cc20` (N1) — re-characterized: **DoS only, firmly**
N1's trigger is deterministic & page-pressure-free (`inm_nsrc == in_mcast_maxgrpsrc = 512`, a shared
counter at `inm+0x58`, not an alloc failure). I traced the rollback (`0x80b1d090`) to settle whether
the uninit `nims` (callee-saved `r12`) is a write primitive:
- The uninit pointer is only **read/traversed** (`*(r12+0)` left, `*(r12+8)` right, `*(r12+0x10)`
  parent) → faults → #GP. The ±1 counter writes in the rollback land on **real own-group nodes**
  (`piVar13` walked from `*piVar11 = &imf sources`), matched by key `*(r12+4)`, at node+0x28/+0x2a —
  **not** through the controlled pointer.
- Only reachable caller is `inp_set_source_filters 0x80b1ee00` (IP_MSFILTER), where `r12 =
  &__stack_chk_guard` (a fixed global) at the call `0x80b1f053`. So the value is **not attacker-
  controlled**; the deref of a fixed global panics. The outer cleanup (`imf_rollback 0x80b1fd50` +
  `imf_reap 0x80b1fe40`) is correct. → **deterministic panic, no exploitable write.** Matches prior.

### 3. `umtx` PI + SHM — faithful FreeBSD, KASSERTs intact — CLEAN
`umtx_pi_release 0x8058e930` (refcount `pi+8`, atomic dec, free at 1→0), `umtx_pi_alloc/free`,
`umtx_pi_claim/unlink` — standard `umtxq`/pi_refcount with the upstream witness/lock assertions present
(the `invalidInstructionException` tails). `umtx_shm_lookup_or_alloc_obj 0x8058b1c0` and the reg
cleanup are fully mutex-serialized (`0x806cf8d0`/`0x806cfe70`). No imbalance visible statically.

### 4. `cpuset_rel 0x80a4b5c0` — faithful — CLEAN
Standard `refcount_release` cmpset loop on `cs_ref @ cpuset+8`, final free under the cpuset lock.

### 5. POSIX + `sce_web_core` shm — correct 2-reference design — CLEAN
`sce_web_core_shm_open_handler 0x80a1ce60` (WebProcess-reachable by name). The shm object is
`shm_range_lock_alloc 0x80a1c9f0` = `malloc(0xC0=192, 0x8277fd80, M_WAITOK|M_ZERO)` → **256 kmem
bucket** (the F7/RTHDR-reclaimable zone), refcount @ obj+0x10 init 1. `shm_dict_insert 0x80a1cdd0`
does `LOCK; *(obj+0x10) += 1` (dict holds its own ref); the alloc ref goes to the fd's `f_data`.
`shm_range_lock_release 0x80a1cba0` (atomic dec, vm_object_deallocate + `free(obj,0x8277fd80)` at 1→0)
drops on both fd-close and `shm_item_remove_locked 0x80a1d4b0` (unlink under dict lock). **Two refs,
two drops — balanced**, so no deterministic free-while-referenced. `shm_truncate_object_pages
0x80a1c540` resizes under the vm_object wlock (atomic vs faults).

### 6. Sony udpp2p link object (72B → **128 bucket**, async-reachable) — CLEAN (snapshot design)
The strongest structural candidate: a Sony-custom `malloc(0x48, M_type 0x81d0e650, M_NOWAIT)` →
**128 kmem bucket** (F7-class in-zone reclaim, NO cross-cache unlike S1), mutated from the **async UDP
input path** `net_pcb_rx_handle_ctrl_packet +0x99b 0x8080893b` → `udpp2p_link_add_or_ref 0x80c42a90`,
with a non-standard "refcount" at link+0x38 (incremented on same-id re-add, **reset to 1** on
different-addr re-add, decremented in `udpp2p_link_release 0x80c42d90`, `link_free 0x80c42e40` at <1).
I chased the obvious UAF (output path holding a raw link pointer across the blocking `ip6_output`) and
**refuted it**:
- Raw-pointer path `udpp2p_link_find_by_id 0x80c42c10` is only called by `add_or_ref`/`release`, both of
  which hold the pcb lock (`pcb+0x50`, `0x806cf8d0`/`0x806cfe70`) across the entire ref/dec/free — the
  raw pointer never outlives the lock.
- Cross-context output path `udp6_p2p_build_and_output_ip6 0x808071e0` uses `udpp2p_link_find_by_addr
  0x80c428a0` with a non-NULL copy-out buffer (`arg6=&stack`): under the link-table lock (`pcb+0x78`)
  it `memcpy(dst, link, 0x50)` into the caller's stack and returns the **stack snapshot**, then unlocks
  (`arg7=1`). Every later deref (`+0x30`,`+0x40`,`+0x14`) is on the stack copy — the heap link can be
  freed concurrently with no effect. (Minor: the copy is 0x50=80B from a 0x48=72B object → 8-byte
  heap over-read into the stack snapshot, internal-only, not user-observable.)
So the link lifetime is lock-correct and the cross-context user is snapshot-isolated. No UAF.
### 7. Reachability exclusions (re-confirmed)
- **SCTP: not compiled** — no inetsw/inet6sw entries (`0x82e378c0`/`0x827939c0`); only ipfw-NAT/stub
  `sctp_*` remain. Unreachable as a socket protocol.
- **aio: GATED** (jail/cap, syscall 683) + cred-clean (prior).
- `sys_ipc_shm_range_set/addr_translate 0x805a7870/0x805a7890` = trivial global set/translate helpers
  (mislabeled "sys_"), no object surface. `sys_mmap_ctl_queue_ifl_*` = graphics flip-queue control,
  spin-mutex-wrapped, GPU-authority territory (defer to ioctl/GPU lane).

---

## Why the no-page-pressure *deterministic* class is empty here
The `imo_grow` wall (needs a `M_NOWAIT` realloc to fail → GB pressure in the uncapped malloc bucket)
is the ONLY dangling-on-fail bug in the reachable set. I checked for the task's two escape hatches:
- **Capped-zone dangling-on-fail:** no reachable `M_NOWAIT`-fail-dependent dangling site whose alloc is
  a small `uk_maxpages>0` uma zone was found; the dangling patterns (pktopts, membership) are all plain
  `malloc` (uncapped) AND they overwrite-with-NULL on fail (no dangle) — so the hatch has no occupant.
- **Counter-cap trigger (no alloc fail):** the one instance (`inm_nsrc==512`, N1) deterministically
  panics but gives no controlled write (§2). No other cap-hit path leaves a dangling/double-free
  (the imf cap paths leak at worst — N7).

## Ranked remaining leads (all need the race/async angle the static sweeps can't model)

1. **`sce_web_core_shm` range-lock concurrency (RACE — but userland-thread, low drivability).** The
   192B→256-bucket shm object is WebProcess-reachable and in-zone-reclaimable (no cross-cache, unlike
   S1's pcb). Its refcount is balanced on the simple paths, but the embedded rangelock (obj+0xB0)
   mediating `ftruncate`/`mmap`/read overlap is the classic shm UAF spot and was NOT fully traced for a
   lifetime slip under concurrent access. Caveat: driving it needs two concurrent userland threads on
   the same shm range, which the single-thread static batch can't interleave tightly (unlike S1's
   kernel-async trigger). **Next:** audit the range-lock acquire/wait/split for a node freed while a
   waiter/mapping holds it; reclaim with a 256-bucket RTHDR body.

2. **A different async free-while-referenced on a malloc-bucket object (S1-class, in-zone) — still the
   best-fit class, not yet located.** S1 proved a network-async free-while-referenced is drivable from
   the batch (SYN injection); the open target is the same shape where the freed object is a `malloc`
   128/256/512-bucket object (in-zone reclaim), NOT a pcb. The two richest async objects I checked are
   now closed: the P2P link (snapshot-isolated, §6) and the syncache listener (S1, pcb/cross-cache).
   **Next:** widen to per-connection/control `malloc` blobs with a timer or global-list reference and a
   distinct async free path (e.g. P2P comid entries `0x28`→32-bucket, udp6_p2p route-cache nodes).

3. **`inm_merge` N1 — report as a DoS** (unauth remote-ish/local kernel panic). Deterministic, no
   pressure, cross-app (shared group counter). Low jailbreak value but a clean reportable bug.

## Recommendation
The deep-reachable syscall surface is hardened; a NEW *deterministic* corruption primitive is unlikely
to exist there. The one bug class that still fits every constraint — a **malloc-bucket (128/256/512)
free-while-referenced driven by a kernel-async trigger** (S1's drivability, but an in-zone object so no
cross-cache wall, and no page pressure since the free is unconditional) — converts directly to cap-62
with zero gadget/CFI/RVA via the already-solved RTHDR reclaim. It is exactly what the static sweeps are
blind to. The two obvious carriers (P2P link, syncache) are now closed; the productive next move is a
dedicated **async-lifetime** pass over the remaining Sony per-connection `malloc` objects (P2P comid
`0x28`, route-cache nodes, control blobs) rather than more static refcount reading, which keeps
returning "balanced."

Tooling: `tools/dec.sh` (rizin+pdg; note `-c` must precede the ELF path — stripped sections).
