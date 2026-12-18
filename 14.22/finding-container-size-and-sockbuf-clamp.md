# FINDING: default-container domain = boot-fixed PHYSICAL partition (not a WebProcess sub-container); socket-buffer clamp root cause

Target: `14.22/kernel.elf`, unslid base `0xffffffff80210000`, FreeBSD 11.0-based (PS5 14.22).
All addresses UNSLID (add KASLR slide). Instruction-level, verified this session (GapSizeOpus, 2026-12-17).
PAGE_SIZE = 0x4000 (16 KiB).

================================================================================
## Q1 — Is the default container's domain WHOLE RAM or a per-process (WebProcess sandbox) cap?
================================================================================

### VERDICT
The default container (index 0 of `vm_dom[]` @`0xffffffff83775EA0`, stride 0x88) is **ONE OF 11
BOOT-FIXED PHYSICAL MEMORY PARTITIONS**, NOT a per-process / WebProcess sandbox container. The
WebProcess has **no private `vm_dom[]` entry at all** — it shares container 0 with the whole system.
`v_page_count[0]` is the count of 16 KiB physical pages assigned to partition 0 at boot; it is a fixed
physical quantity, multi-GB scale. **The gap is partition-0-wide and must be read at runtime.**

### EVIDENCE 1 — container index comes from the ALLOCATION OBJECT's domain field, not the caller
`vm_page_alloc` @`0xffffffff80db4a40` top:
```c
v5 = sub_FFFFFFFF8066E170(a1 /*obj*/, a2 /*pindex*/, a3 /*req*/);   // container index
if (!sub_FFFFFFFF8081FC70(v5)) panic("invalid container %d ...");
...
free = v12 + v13;                                   // v_free_count + v_cache_count of vm_dom[v5]
... reserve gate on *(0x83775EA0 + 136*v5 + 116/156) ...
```
Container selector `sub_FFFFFFFF8066E170(obj, pindex, req)`:
```c
if (obj != 0) {
   if ((req & 4) || obj->[+157] != 7) return obj->[+336];   // <-- domain id stored ON THE VM OBJECT
   else                               return sub_FFFFFFFF8083D3F0(); // policy (first-touch/RR)
} else { return (valid(10) ? 10 : 0); }
```
→ The container index is **`obj->field_0x138` (byte +336) of the backing VM object**, set when the object
is created, NOT derived from the calling thread/process/jail. The 2048 malloc zone's slab fetch
(`pmap_alloc_range_free_wrapper 0x80646f60 → kmem_malloc_arena_back 0x8070ce20 → vm_page_alloc`) passes
the **kernel malloc arena's backing object**, whose domain field = 0. Any WebProcess syscall that forces a
2048-zone fresh slab lands on the SAME kernel arena object → the SAME container 0. **Not per-process.**

### EVIDENCE 2 — there are exactly 11 containers, created once at boot (vm_page_startup)
`sub_FFFFFFFF80DB26D0` (vm_page_startup) pagequeue init loop:
```c
for (i = 0; i != 11; ++i) {                         // 11 vm_dom[] containers
   ... init vm_dom[i] inactive/active pagequeues at 0x83775EA0 + 136*i + {136,144} ...
}
```
Containers observed in use: 0 (default kernel-object pool), 8 (FS cache — `dword_83776350 =
vm_dom[8].v_page_count`, the "file system cache memory almost exhausted" warning path), 10 (2nd
phys-segment array). These are Sony physical-memory partitions, boot-fixed, system-wide.

### EVIDENCE 3 — v_page_count[domain] = count of physical pages added at boot (whole partition RAM)
`vm_phys_add_page` @`0xffffffff8081db30` is called once per 16 KiB page while walking the phys_avail
arrays (`sub_FFFFFFFF80DB26D0`: `for (n=seg.start; n<seg.end; n+=0x4000) add_page(domain, n)` — domain 0
for array @0x83E08BA0, domain 10 for @0x83E08CA0). First line of add_page:
```c
++*((_DWORD *)&unk_FFFFFFFF83775EA0 + 34 * a1 + 28);   // ++vm_dom[a1].v_page_count  (dword idx28 = +112)
...
++*(_DWORD *)((char *)&unk_FFFFFFFF83775EA0 + 136*a1 + 128);   // ++v_free_count too
```
→ `v_page_count[0]` is literally **incremented once per physical page of partition 0** at boot. It is the
whole-partition page count, set once, never a per-process cap. In the static image it reads 0xFFFFFFFF
(boot-computed) — **the real value MUST be read at runtime.**

### THE RESERVE / GAP FORMULA (confirmed, `vm_pageout_compute_thresholds` @0xffffffff8089ee10)
```c
dword_83775F3C /*+156 v_interrupt_free_min, SYSTEM floor*/ = 2;                 // CONSTANT
v1 = v_page_count/0x300 + dword_82434B48(=16);                                  // page_count/768 + 16
dword_83775F14 /*+116 v_free_reserved, NORMAL floor*/ = v1 + 10;                // = page_count/768 + 26
```
(`vm_pageout_container_init_thread` @0xffffffff8089e6f0 recomputes the identical bands per container and
spawns one `ScePagedaemon%d` per container — confirming per-partition design.)

**GAP (what socket stuffing must drain, from the mlock-NORMAL floor down to the SYSTEM floor):**
```
gap_pages = v_free_reserved − v_interrupt_free_min = (page_count/768 + 26) − 2 = page_count/768 + 24
gap_bytes = gap_pages × 16384
```

### EXACT RUNTIME GPU-DMA READ (decisive — resolves the whole approach)
Read the **32-bit little-endian dword at slid KVA `0xffffffff83775F14 + KASLR_slide`** — that IS
`v_free_reserved` directly (no division needed). Then `gap_pages = (that dword) − 2`.
Cross-check with `v_page_count` dword at `0xffffffff83775F10 + slide` (expect `v_free_reserved ==
v_page_count/768 + 26`).

### GAP vs partition-0 size (the number that decides everything)
| partition-0 size | page_count | v_free_reserved | **gap** | <1 MB sockets suffice? |
|---|---|---|---|---|
| 256 MB | 16 384  | 47   | 45 pg = **0.70 MB** | **YES** |
| 512 MB | 32 768  | 68   | 66 pg = **1.03 MB** | borderline |
| 1 GB   | 65 536  | 111  | 109 pg = **1.7 MB** | no |
| 2 GB   | 131 072 | 196  | 194 pg = **3.0 MB** | no |
| 4 GB   | 262 144 | 367  | 365 pg = **5.7 MB** | no |
| 5.3 GB | 346 030 | 476  | 474 pg = **7.4 MB** | no |
| 8 GB   | 524 288 | 708  | 706 pg = **11.0 MB** | no |
| 12 GB  | 786 432 | 1050 | 1048 pg = **16.4 MB** | no |

**Threshold: the clamped (~<1 MB) socket budget suffices ONLY if partition 0 ≤ ~512 MB.** If partition 0
is the general multi-GB kernel pool (the likely case for the default kernel-object container), the gap is
7–17 MB and clamped socket buffers do NOT suffice. **One GPU-DMA read of +0x83775F14 settles it.**

================================================================================
## Q2 — Why are SO_SNDBUF/SO_RCVBUF clamped <1 MB, why did setrlimit(RLIMIT_SBSIZE,{64M,64M}) not lift it, any unclamp path?
================================================================================

### The user setsockopt path = `soreserve` @`0xffffffff80b2f140` (reached by sosetopt SO_SNDBUF/RCVBUF)
```c
soreserve(so=a1, sndcc=a2, rcvcc=a3):
  if (a2 > qword_827927F0 /*sb_max*/)  goto FAIL(ENOBUFS=55);               // GATE 1
  v7 = INT64_MAX;
  if (curthread != 0) v7 = lim_cur(curthread, 9 /*RLIMIT_SBSIZE*/);        // reads rlim_cur (hooked)
  if (chgsbsize(*(*(so+792)+32) /*uip=cr_ruidinfo*/, &so->snd_hiwat[+668], a2, v7) == 0) goto FAIL; // GATE 2
  sb_mbmax = min(8*a2, 0x600000);                                          // 6 MiB ceiling
  if (a3 <= sb_max) { v10=lim_cur(curthread,9); chgsbsize(uip,&rcv_hiwat[+340],a3,v10); ... }
  ...
```
`curthread = __readgsqword(0)` — always non-zero on a syscall → **the rlimit check is ALWAYS applied on
the user path. No privileged bypass, no SO_SNDBUFFORCE (that is Linux-only; absent here).**

### Caps, exactly
- **GATE 1 — `sb_max` @`0xffffffff827927F0` = `0x555555` = 5 592 405 (5.33 MiB).** Request > this ⇒
  `sbreserve` returns 0 ⇒ setsockopt ENOBUFS, size NOT applied. (A 6 MiB SO_SNDBUF fails here; 1 MiB passes.)
  So GATE 1 is NOT the <1 MB clamp.
- **GATE 2 — `chgsbsize` @`0xffffffff806ab850`, the <1 MB clamp, and it is PER-UID CUMULATIVE:**
  ```c
  chgsbsize(uip, hiwat*, to, max):
     delta = to - *hiwat;
     if (delta>0 && max!=0 && delta + atomic_fetchadd(uip+56 /*ui_sbsize*/, delta) > max) {
         atomic_sub(uip+56, delta); return 0;   // FAIL — would exceed rlimit
     }
     *hiwat = to; return 1;
  ```
  `uip = *(*(so+792)+32)` = `so_cred->cr_ruidinfo` → **`ui_sbsize` (uidinfo+56) is the SUM of every socket
  buffer high-water reservation for that REAL UID**, bounded by `lim_cur(RLIMIT_SBSIZE)`.
  **CRITICAL CONSEQUENCE: spreading across more sockets does NOT raise the total.** Every socket (incl. the
  default sendspace/recvspace reserved at connect/accept) draws from one shared per-uid number. The total
  wired socket-cluster memory reachable for the WebProcess uid ≤ effective `RLIMIT_SBSIZE.rlim_cur`
  (~<1 MB, per the on-console observation). **The socket lever is capped by ~1 MB TOTAL, not per-fd — fd
  count is irrelevant.**

### Why `setrlimit(RLIMIT_SBSIZE, {64 MB, 64 MB})` is ignored
`lim_cur` @`0xffffffff806ab330` does NOT return the raw `plimit` value:
```c
lim_cur(td, which):
   plim = *(td + 328);                       // td->td_limit (cached plimit)
   pair = { plim->rlim[which].rlim_cur, plim->rlim[which].rlim_max };
   hook = *(*(td+8 /*td_proc*/) + 2568) + 144;   // Sony per-process BUDGET-OVERRIDE hook (proc+0xA08)->[+144]
   if (hook) hook(&pair);                    // CFI-checked; REWRITES {rlim_cur, rlim_max}
   return pair.rlim_cur;                      // possibly-clamped value
```
Two mutually-reinforcing reasons `setrlimit` can't help:
1. **Sony budget-override hook** `((proc->budget_ops @+0xA08)->clamp @+144)` post-processes the rlimit pair
   on EVERY `lim_cur` call (this hook does not exist in stock FreeBSD — it is a Sony addition and also runs
   for RLIMIT_NOFILE etc.). If it clamps SBSIZE to the sandbox budget, the raised `plimit` value never
   reaches `chgsbsize`. This is the primary suspect.
2. Standard FreeBSD: an unprivileged process cannot RAISE `rlim_max`; `setrlimit({64M,64M})` is clamped to
   the inherited hard limit. If the WebProcess inherited a sub-1 MB SBSIZE hard limit, both cur and max are
   pinned there.
Either way the **effective** `lim_cur(RLIMIT_SBSIZE)` stays at the sandbox value regardless of `setrlimit`.

### Unclamp / alternative wired-SYSTEM paths — evidence
- **SO_SNDBUFFORCE / privileged setsockopt:** DOES NOT EXIST (Linux-only). No user path in `soreserve`
  skips the rlimit. ✗
- **Socket type/domain exempt:** none. AF_UNIX/AF_INET all funnel through `soreserve`→`chgsbsize` with
  `curthread`'s cred. ✗
- **TCP receive-buffer AUTOTUNING — the one genuine rlimit bypass:** `sub_FFFFFFFF809ec810` (called from
  tcp_input region `0xffffffff80ae9100` and tcp_output `0xffffffff80549540`) grows `sb_hiwat` via
  `sbreserve(..., cred = 0)` — **cred NULL ⇒ `lim_cur` path skipped ⇒ `chgsbsize` max = INT64_MAX ⇒ RLIMIT_SBSIZE
  NOT enforced.** It is capped only by `sb_max` (5.33 MiB), `sb_mbmax` (6 MiB), and `tcp_autorcvbuf_max`.
  A loopback TCP receiver that lets autotuning ramp while data stays queued could park up to ~5 MiB of
  SYSTEM/container-0/wired clusters PER CONNECTION, rlimit-free. **Fragile** (loopback flow-control vs the
  >64 KB write hang; autotuning needs the window to advance), but it is the only reachable large wired-SYSTEM
  buffer that escapes the per-uid cap — worth an on-console test.
- **Pipes (BIG_PIPE):** SYSTEM/wired, bounded by pipe-KVA accounting NOT RLIMIT_SBSIZE → a parallel ~4 pages
  (64 KiB) per pipe lever that stacks with sockets, but still only ~3–4 MB combined under the ~100-fd ceiling.

### Q2 BOTTOM LINE
Clamp = `sb_max` (GATE 1, 5.33 MiB) + **per-UID cumulative `RLIMIT_SBSIZE` via `chgsbsize`** (GATE 2, the
<1 MB one). `setrlimit` is defeated by the Sony `lim_cur` budget-override hook (and/or the unprivileged
inability to raise the hard limit). Because the cap is cumulative per-uid, **the clamped socket budget is
~1 MB TOTAL regardless of fd count.** The only rlimit-free large wired-SYSTEM path is **TCP receive
autotuning (cred=0)**, capped at ~5 MiB/conn — the candidate to validate if the gap exceeds ~1 MB.

================================================================================
## COMBINED VERDICT
================================================================================
- **Gap (Q1)** = `(*(uint32@0x83775F14+slide)) − 2` pages × 16 KiB = `page_count/768 + 24` pages. For a
  multi-GB partition 0 this is **7–17 MB**; only if partition 0 ≤ ~512 MB is it ≤ ~1 MB.
- **Do clamped buffers suffice?** The socket lever is **cumulatively capped at ~1 MB total per uid** (not
  per-fd) by `chgsbsize`/RLIMIT_SBSIZE, with `setrlimit` neutralized by the budget hook. So clamped sockets
  suffice ONLY if partition 0 ≤ ~512 MB (gap ≤ ~1 MB). For any multi-GB partition 0 they fall ~7–17× short,
  and adding fds/pipes (≤ ~3–4 MB combined) still cannot cross it.
- **Decisive next step:** GPU-DMA read `*(uint32)(0xffffffff83775F14 + slide)`. If it is ≲ 66 → gap ≤ 1 MB →
  clamped sockets work. If it is in the hundreds → multi-MB gap → pivot to **TCP receive-autotuning (cred=0)
  rlimit bypass** (≤ ~5 MiB/conn) as the only sandbox-reachable lever that escapes the per-uid cap.
