# ObjWrite — best DATA-ONLY reclaim object for the GPU stale-PTE frame: **struct pipe → arbitrary kernel R/W**

Target: `14.22/kernel.elf`, base `0xffffffff80210000`, .text delta 0 vs 14.00. READ-ONLY static analysis.
Question: which kernel object, landed on the GPU-controlled 16 KB frame and GPU-corrupted **data-only** (no fptr call),
yields an arbitrary kernel WRITE/READ or credential elevation.

## VERDICT (confidence: HIGH on the primitive, MEDIUM on landing)

**Winner: `struct pipe` — GPU-corrupt `pipe_buffer.buffer` at `pipe+0x10`.**
- Corrupting `[pipe+0x10]` (+ the 16-byte control block `cnt/in/out/size` at `pipe+0x00..0x0f`, all on the same frame)
  turns `read(readfd)` into an **arbitrary kernel READ of a controlled KVA** and `write(writefd)` into an
  **arbitrary kernel WRITE of controlled bytes to a controlled KVA**. Repeatable, full-width.
- **No function pointer is dereferenced through the corrupted object** — the only call is to `uiomove` (a fixed `.text`
  address reached by a direct `call`, not via the pipe struct). This is pure data corruption + a normal syscall path →
  does NOT trip H5.
- This is the SAME primitive a working 14.00 exploiter already runs (`collab-notes-14.00.md`): they install the pipebuf
  via a UAF overlap; **our GPU frame-write installs it directly, eliminating their "circular dependency" bootstrap**
  (their BUG 2). Our GPU write *is* the pipebuf installer.

Weakness vs the parking-syscall angle: `struct pipe` is a small UMA-zone object, so landing needs a **bulk `pipe()`
spray** to force fresh pipe-zone slabs (probabilistic — per-boot-randomized per-CPU magazines), whereas the kstack
parking angle already lands ~40%/fire. But the pipe PRIMITIVE is the gold standard and has **zero existence risk**,
unlike the parking angle (needs a syscall handler that happens to `mov [callee_saved+disp],val` on the woken path —
`select` already failed). See §6 for the head-to-head.

---

## 1. Primitive proof (all verified in this image)

`struct pipe` field offsets (recovered from `pipe_read`/`pipe_write` disasm + `finding-fsel-selrecord-callers.md` +
`collab-notes-14.00.md`):

| off | field | evidence |
|----|----|----|
| `+0x00` | `pipe_buffer.cnt`  (u32, bytes available) | `mov eax,[rbx]` gate `cnt!=0` @0x80a103c8; `sub [rbx],r13d` @0x80a1044d |
| `+0x04` | `pipe_buffer.in`   (u32, write cursor)   | `mov edi,[rbx+0x04]` @0x80a10b24 (pipe_write); zeroed with out by `mov qword[rbx+0x04],0` @0x80a10456 |
| `+0x08` | `pipe_buffer.out`  (u32, read cursor)    | `mov edi,[rbx+0x08]` @0x80a10405 (pipe_read) |
| `+0x0c` | `pipe_buffer.size` (u32, buffer len)     | `mov ecx,[rbx+0x0c]; sub ecx,[rbx+0x08]` = size-out @0x80a103d2 |
| **`+0x10`** | **`pipe_buffer.buffer` (caddr_t KVA)** ← **CORRUPT THIS** | `add rdi,[rbx+0x10]` (read) @0x80a10408, (write) @0x80a10b27 |
| `+0x18` | `pipe_buffer.object` (direct-write VM obj) | `mov rcx,[rbx+0x18]`; gated by state&0x400 (PIPE_DIRECTW) @0x80a10470 — avoid triggering |
| `+0xe8` | `pipe_pair` (→ containing pipepair; mtx at pair+0x228) | `mov edi,0x228; add rdi,[rbx+0xe8]; call mtx_lock` @0x80a10268 |
| `+0xf0` | `pipe_state` flags | `[rbx+0xf0]` tested 0x100/0x400 @0x80a102a0 |
| `+0xf4` | busy/present counter | `inc dword[rbx+0xf4]` @0x80a10283 |

Functions (this image): `pipe_read = 0xffffffff80a10250`, `pipe_write = 0xffffffff80a10760`,
`pipe_poll = 0xffffffff80a117c0`, `pipeclose = 0xffffffff80a11ef0`, `pipespace = 0xffffffff80a127f0`,
`uiomove = 0xffffffff809916b0`, selinfo at `pipe+0x58`.

### READ path (pipe_read) — arbitrary kernel read
```
0xa10405  mov edi,[rbx+0x08]        ; out
0xa10408  add rdi,[rbx+0x10]        ; rdi = buffer + out
0xa10410  mov esi,r13d              ; len = min(size-out, cnt, uio_resid)
0xa10413  call 0x809916b0           ; uiomove(buffer+out, len, uio)  -> copyout to userland
```
GPU-write `buffer=A, out=0, cnt=N, size>=N` → `read(readfd, ubuf, N)` copies **N bytes from kernel KVA A to user**.

### WRITE path (pipe_write) — arbitrary kernel write of controlled value
```
0xa10b24  mov edi,[rbx+0x04]        ; in
0xa10b27  add rdi,[rbx+0x10]        ; rdi = buffer + in
0xa10b31  call 0x809916b0           ; uiomove(buffer+in, len, uio)   -> copyin from userland
```
GPU-write `buffer=A, in=0, size>=N` → `write(writefd, data, N)` copies **N controlled bytes from user to kernel KVA A**.
→ flip `ucred+0x60` (cap62), `+0x58` (authid), `+0x04` (uid) = root, or patch a sysctl/`sys_*` table, etc.

`0x809916b0` is `uiomove` (same routine services both the copyout above and the copyin here, direction from
`uio->uio_rw`) — it is NOT reached through any pipe-struct field, so this is purely data corruption.

---

## 2. Allocation path & landing (the only hard part)

Two distinct allocations — **only the struct carries the pointer**:

- **pipe DATA buffer** (`pipespace` 0x80a127f0): `vm_map_find(pipe_map @0x837a0ab0, NULL, 0, &addr, size=0x4000, …,
  1,3,3,0,0)` — a page-backed region in the `pipe_map` submap. This is the 16 KB buffer that was **observed landing**
  on the frame, but it is **pure data** → corrupting it gives nothing we don't already control by `write()`-ing the
  pipe. **Not the target.**
- **struct pipe / pipepair** (UMA `pipe_zone`, allocated in `pipe_paircreate` via `uma_zalloc`): holds the `buffer`
  pointer at `+0x10`. **This is what must land.**

`sizeof(struct pipepair) ≈ 0x260–0x280` (two `struct pipe` of ~0x118 each — pair mutex sits at `pair+0x228` per the
`pipe_read` lock site — plus the `mtx`). On PS5 **PAGE_SIZE = 0x4000**, so a fresh `pipe_zone` slab is **exactly one
16 KB page** holding **~25 pipepairs**. That is ideal: a fresh pipe-zone slab *is* a frame-sized page, and one `pipe()`
syscall creates one pipepair (2 fds).

**Spray plan (zone, needs fresh slabs — NOT page-grabbed like kstacks):**
1. Free the GPU frame (existing groom). Keep the gvmsw PTE live.
2. Drain pipe-zone per-CPU magazines + keg free list, then keep allocating: `pipe()`×(a few thousand). ~25 pipes fill
   one fresh 16 KB slab; ~80 fresh slabs per 2000 pipes (~1.3 MB). Landing odds track page-count the same way the
   kstack spray hits ~40%.
3. **Self-verify landing by GPU-READING the frame first** (robustness): a landed pipe slab shows a repeating
   ~0x268-stride pattern with `[+0x0c]==0x4000` (size) and `[+0x10]` a `pipe_map`-range KVA. If present, a pipe slab is
   on the frame.
4. GPU-WRITE `buffer/cnt/in/out/size` for **all ~25 structs** on the page, then probe all held read/write fds:
   whichever returns the target bytes is the corrupted pipe. (Corrupting all 25 removes the "which fd?" problem.)

**fd budget:** keep only the landed wave alive (25 pipes = 50 fds) to use the primitive; spray in waves and GPU-detect,
so RLIMIT_NOFILE pressure is a non-issue.

**Why landing is credible here:** the assignment confirms UMA/page objects (mbufs, network data, pipe buffers) already
land on the *current* frame — i.e. the current free path reaches the pool that kmem/UMA fresh slabs draw from (unlike
the older shm-victim matrix in `finding-swap-pool-kernel-objects.md`, where single-alloc-from-cached-slab never pulled
a fresh page). pipe-zone fresh slabs are the same allocation class as those observed landers.

---

## 3. Coherence caveat (shared with the whole GPU-write primitive)

GPU DMA is non-snooping. `pipe_buffer.buffer/size` are written at `pipespace()` time; if that cache line is still
**clean-resident in the CPU** when we GPU-write, the CPU reads its stale-clean copy and the GPU write is lost (RAM≠CPU,
line marked clean). Mitigation, and why mass spray *helps*: by the time we corrupt a pipe, thousands of later pipe
structs (MBs) have evicted the early structs' lines → CPU re-fetches our GPU-written value from RAM. Corrupt pipes from
an **early** spray wave (cold lines), and the GPU-read-confirms step (§2.3) proves the line is RAM-resident. This is the
same coherent-cell discipline the kstack path already uses; it is surmountable, not a blocker.

---

## 4. Ranked alternatives (all inferior to pipe)

| object | land | corrupt field | syscall | primitive | verdict |
|----|----|----|----|----|----|
| **struct pipe** | zone spray (~25/slab, 1 slab=1 frame) | `buffer` @+0x10 (+ cnt/in/out/size) | read()/write() | **arb R + arb W of controlled value** | **BEST** |
| mbuf header | **observed landing** (256-zone, bulk) | `m_data` @+0x10 / `m_len` @+0x18 (std FreeBSD mbuf; not re-verified byte-for-byte here) | recv() | **arb READ** (copyout from m_data); write side is consumed per-syscall → not a clean arb write | strong *read* only; redundant with F12 read we already have |
| ip6_pktopts | ~256-zone spray | `ip6po_rthdr` ptr → getsockopt(IPV6_RTHDR) copyout from `*ptr`, len = `[ptr+1]<<3` | getsockopt | **arb READ** (the "pktopts kread" the collab exploiter already has) | read only; also setsockopt-write of an `ip6po_*` ptr (collab note) but more fiddly than pipe |
| ip6_rthdr (512-zone) | zone spray | `ip6r_len` @+1 | getsockopt(IPV6_RTHDR) | **relative over-read** only | weak |
| struct file | file-zone spray | `f_data` | any fd op | interpreted via `f_ops` **fptr** | **H5 risk — reject** |
| knote / aio_job | zone spray | `kn_fop` / completion ptr | kevent / aio | **fptr call** | **H5 risk — reject** |

The pointer-bearing structs are all small zone objects (same landing class). The reliably-page-grabbed objects
(kstack, pipe *buffer*, mbuf clusters, network data) are **pure data buffers with no embedded control pointer** — so
there is no page-grabbed object that beats pipe's zone-spray requirement. That is a structural fact: bulk 16 KB
page-grab allocations exist precisely to hold bulk data, not control structs.

---

## 5. Why pipe over mbuf/pktopts, concretely
We already hold an arbitrary kernel **READ** (F12) + KASLR. What the chain lacks is a controlled **WRITE**. mbuf and
pktopts give only arbitrary *read* (redundant). **pipe uniquely gives a clean, repeatable, controlled-value /
controlled-address WRITE** (plus read), which is exactly the missing piece, and it bootstraps for free from our GPU
frame-write (no first-kwrite chicken-and-egg).

## 6. pipe-object angle vs parking-syscall angle — decision
- **Parking (ParkWrite):** landing reliable (kstack ~40%/fire, repeatable). Primitive uncertain/constrained — needs a
  handler doing `mov [callee_saved+disp],val` on the woken no-signal path; `select` had no such write; `poll`/`kevent`
  unknown. If found, likely a *constrained* write (fixed disp, value from another coherent cell).
- **Pipe (this):** landing less reliable (zone spray, magazine-randomized) but a well-understood heap-spray with
  self-verifying GPU-read detection + corrupt-all-on-page. Primitive **certain and maximal** (full controlled R/W),
  **proven on this platform**.

**Recommendation:** pursue **both in parallel**. Pipe is the higher-value target (its primitive is the gold standard
and risk-free to exist); make it the primary once the pipe-zone spray landing rate is measured on-console. Keep the
parking angle as the reliable-landing fallback in case the pipe-zone fresh-slab reclaim rate proves too low.

## Next step (decisive, on-console)
Measure the pipe-zone fresh-slab landing rate: spray `pipe()`×N after the free, GPU-read the frame, and count frames
showing the pipepair signature (`[+0x0c]==0x4000`, `[+0x10]`∈pipe_map). If ≥ the kstack ~40% class, promote pipe to the
primary write primitive; wire `GPU-write {buffer=&ucred+0x58, in=0, size=0x18}` then `write(writefd, {authid,...,cap62})`
for the root flip.
