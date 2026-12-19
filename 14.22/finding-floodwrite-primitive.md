# FloodWrite — a FLOOD-LANDING data-only arbitrary kernel WRITE for the GPU stale-PTE frame

Target: `14.22/kernel.elf`, base `0xffffffff80210000`, .text delta 0 vs 14.00. READ-ONLY static analysis.
Question (assignment): find a WebKit-sandbox-reachable kernel object that gives a **data-only arbitrary kernel WRITE**
through the GPU 16 KB frame-reclaim primitive, **within the landing wall** — i.e. the spray must flood container-0
pool-0 with many *direct* page grabs (kstack class), not be a small zone object that loses to ambient pressure.

All full VAs below are at the banked static base; add this boot's slide (`running_base − 0x80210000`,
= `0xB61C8F0` this boot) for live addresses.

---

## VERDICT

**WINNER (confidence HIGH on every mechanical step; MEDIUM only on the shared GPU cache-coherence step):**

> **FloodWrite = corrupt the PCB-saved `rbx` (a *data* pointer) of a thread parked in `pipe_write`/`pipe_read`,
> on the thread's own 16 KB kstack, which flood-lands exactly like the proven thr_new kstack spray.**

This is the answer to assignment item **#4**'s own hint ("*is there any per-thread pool-0 allocation OTHER than the
pure stack that carries a write-through pointer, e.g. the pcb?*"). **Yes — the PCB.** The kstack is one 16 KB page
(`kstack_pages = 1`, verified), and the **PCB sits at the top of that same page**. When a thread voluntarily sleeps,
`cpu_switch` spills the callee-saved registers into the PCB. For a thread blocked inside `pipe_read`/`pipe_write`, the
**pipe-struct pointer lives in `rbx`**, so `pcb_rbx` on the landed frame **is a write-through pointer** that the kernel
dereferences as a *store/copyin destination* on wake — **without touching the saved return address (`pcb_rip`), so no
ROP, no CFI jump-table, no H5 HV trap.**

Because the carrier is the **kstack** (direct `vm_page_grab`, 1 page per `thr_new`), FloodWrite inherits the proven
~40 %/fire landing of the kstack spray — it does **not** depend on a small-zone reclaim. It simultaneously delivers the
**gold-standard pipe R/W primitive** (full controlled-value, controlled-address kernel write via `pipe_write`'s
`copyin`), but bootstrapped off the *flooding* kstack instead of the *non-flooding* pipe struct that ObjWrite required.

**Bottom line on the cheap options the assignment flagged:**
- **item #3 (mbuf jumbo16): floods perfectly but is WRITE-DEAD.** Say so loudly — see §4. Read-only, redundant with F12.
- **item #5 (pipe flood): buffer IS lazy (verified), which removes the 25:1 buffer competition, but the pipe *struct*
  is a 0x238 zone object (~28/slab) and still does NOT flood like a kstack.** Marginal, not a true flood-lander — §5.
- **item #1 (large struct zones): none exist.** The complete zone census (§1) shows the only ≥8 KB zones are mbuf
  data buffers + one kernel-internal `mt_zone`. No large pointer-bearing struct zone is sprayable.

FloodWrite is strictly better than all of them: it reuses the one object we already know floods, and turns its PCB into
a pointer we control.

---

## RANKED list of flood-landing write primitives

| # | primitive | flood-lands? | write? | verdict |
|---|-----------|--------------|--------|---------|
| **1** | **FloodWrite: `pcb_rbx` on a parked `pipe_write`/`pipe_read` kstack** | **YES — kstack, 1 direct page-grab/thr_new, ~40 % proven** | **YES — full controlled-value arb kernel WRITE (pipe_write copyin) + arb READ (pipe_read copyout)** | **BUILD THIS** |
| 2 | struct `thread` `td_ucred` redirect (huge thr_new spray) | ~flood (0x688 zone, ~9/slab; same spray that floods kstacks produces these, 9× less dense) | no write needed — pointer redirect to a pre-planted fake root cred = instant root | strong alt; needs fake-cred@knownKVA bootstrap; lands ~9× rarer than the kstack from the same fire |
| 3 | pipe *struct*, no-I/O spray (lazy buffer) | **NO** (0x238 zone, ~28/slab, magazine-cached) | yes (gold pipe R/W) if it lands | marginal — lazy buffer removes competition but struct still can't flood |
| 4 | mbuf jumbo16 cluster | **YES** (0x4000, 1 item/slab) | **NO — pure payload; the only pointers (m_data/ext_buf) live in the un-landable 256 B header** | read-only, reject for write |
| — | any large UMA *struct* zone | n/a | n/a | **none exist** (§1 census) |

---

## 1. Large-zone census — proves no sprayable large struct zone exists (assignment item #1)

Enumerated every `uma_zcreate` call site (alias `umtx_wait_enqueue_async_request` @`0x80643f40`) and its size arg.
Every zone with item size ≥ 0x2000 (i.e. ≤ 2 per 16 KB slab → flood density):

| item size | zone | owner | nature |
|----|----|----|----|
| `0x4000` | **mbuf_jumbo_16k** | `mbuf_init` @0x80634101 | external data buffer (1/slab) |
| `0x2400` | mbuf_jumbo_9k | `mbuf_init` @0x80634081 | external data buffer (1/slab) |
| `0x2018` | **mt_zone** | malloc_type metadata @0x80e35b39 | **kernel-internal** malloc-type stats; allocated at init per malloc type — **NOT sandbox-sprayable** |
| `0x2000` | mbuf_jumbo_page | `mbuf_init` @0x80634014 | external data buffer (2/slab) |

Next largest are all **< 0x1000** small zones: `PROC` `0xCE8` (fork EPERM anyway), `THREAD` `0x688`,
pipepair `0x238` (@0x80a1268b), tcpcb `0x458`, vmspace `0x570`, etc.

**Conclusion:** the only flood-density zones are mbuf data buffers (no embedded pointer) and a kernel-internal
accounting zone. **There is no large (≥8 KB) pointer-bearing struct zone reachable from a syscall.** Item #1 is dead.
This is the structural wall ObjWrite hit — bulk page-grab allocations exist to hold *bulk data*, not control structs.

---

## 2. Why the kstack floods, and what rides on it (the key to FloodWrite)

`vm_thread_new` @`0x80743450` (callers: `thread_alloc_*`), decompiled:

```
v2 = kstack_pages (dword_FFFFFFFF81D13F98)         // == 0x1  (VERIFIED: one 16 KB page)
... check kstack_cache (mtx @0x837C9DC0, free list @0x837C9DC8); reuse if present ...
v8 = vm_alloc_page_aligned_zero((v2<<14)+0x4000);  // KVA = 1 stack page + 1 guard page
do { v18 = vm_page_grab(obj, i, 0x220); ... } while (++i != v2);   // <-- DIRECT page grabs, bypass UMA magazines
```

- `kstack_pages == 1` ⇒ **the whole kstack is ONE 16 KB physical page = exactly the GPU frame.**
- The allocation is a **direct `vm_page_grab` loop**, not a UMA zalloc — it **bypasses the randomized per-CPU
  magazines** entirely and pulls straight from pool-0. Once the small `kstack_cache` is drained, **every `thr_new`
  does exactly 1 direct pool-0 page grab** → a tight `thr_new`×256 spray floods the pool-0 LIFO head right after our
  free, which is why the kstack reclaim already lands ~40 %/fire. This is the only object we *know* flood-lands.

**The PCB is on that page.** `cpu_switch` save path @`0x80459d60`:

```
mov r8, [rdi+3F8h]      ; r8 = td_pcb         (td_pcb = td + 0x3F8)
mov [r8+00h], r15
mov [r8+08h], r14
mov [r8+10h], r13
mov [r8+18h], r12
mov [r8+20h], rbp
mov [r8+28h], rsp       ; points INTO this kstack frame
mov [r8+30h], rbx       ; <-- pcb_rbx  == saved callee-saved rbx
mov [r8+38h], rax       ; <-- pcb_rip  == saved return addr (into mi_switch); WE NEVER TOUCH THIS
```

`td_pcb` is the top-of-kstack PCB (FreeBSD `td_kstack + PAGE − sizeof(pcb)`), so `pcb+0x30` and `pcb+0x38` live in the
top ~0x150 bytes of the landed frame.

**Self-verifying PCB signature for the GPU-read detect step:** near the top of the frame look for the save block —
`pcb+0x38` = a fixed `.text` VA + slide (the `mi_switch`/`sleepq_switch` return site), `pcb+0x28`(rsp) and
`pcb+0x20`(rbp) point **into this same frame**, and `pcb+0x30`(rbx) = a pipe-struct KVA (pipepair zone range). rsp/rbp
self-pointing + a known saved RIP is an unambiguous, slide-checkable fingerprint. Confirm it before corrupting (proves
the line is RAM-resident, see §6).

---

## 3. The write site — exact, slide-qualified (assignment requirement b)

We GPU-overwrite **`pcb+0x30` (saved `rbx`)** of a parked pipe thread with a chosen kernel address. We leave
`pcb+0x38` (saved RIP) intact ⇒ `cpu_switch` returns to legitimate code; the thread simply resumes `pipe_read`/
`pipe_write` with a corrupted *pipe pointer*. **No indirect call through corrupted data ⇒ no CFI ⇒ no H5.**

### 3a. Arbitrary WRITE — `pipe_write` @`0x80a10760` (preferred)

`rbx` = write-pipe (`wpipe`, loaded `mov rbx,[r15+0E0h]` @0x80a10788), held across every
`sleepq_wait_timeout_sbt` (@0x80a107fa / 0x80a109ba / 0x80a10a36 / …). On resume, the data copy is:

```
0x80a10b24  mov edi,[rbx+04h]          ; in
0x80a10b27  add rdi,[rbx+10h]          ; rdi = pipebuf.buffer + in
0x80a10b31  call uiomove_iov_copy      ; copyin(user -> [buffer+in], len)   <-- ARBITRARY KERNEL WRITE
0x80a10b7f  mov rdi,[rbx+10h]          ; wraparound chunk, second copyin to [buffer]
0x80a10b8d  call uiomove_iov_copy
0x80a10bb6  mov [rbx+04h], eax         ; in  += len   (store through rbx)
0x80a10bc7  add [rbx], r15d            ; cnt += len   (store through rbx)
```

Point `rbx` at a **fake `pipe_buffer` control block** (0x18 bytes: `cnt / in / out / size / buffer`) whose
`buffer = &ucred`, `in = 0`, `size ≥ N`. Then `write(victimFd, rootbytes, N)` executes
`copyin(rootbytes → ucred, N)` = **controlled-value, controlled-address arbitrary kernel write** → flip
`ucred+0x58` authid `0x480100000000002c`, `+0x60 |= cap62`, `+0x04` uids=0, `cr_prison = prison0` (banked recipe).

### 3b. Arbitrary READ + zero-write — `pipe_read` @`0x80a10250`

Same mechanism (`rbx` = pipe, held across `sleepq_wait_timeout_sbt` @0x80a102da). Resume:

```
0x80a10408  add rdi,[rbx+10h]          ; buffer+out
0x80a10413  call uiomove_iov_copy      ; copyout([buffer+out] -> user)   <-- ARBITRARY KERNEL READ
0x80a1044a  mov [rbx+08h], eax         ; out = ...   (store)
0x80a1044d  sub [rbx], r13d            ; cnt -= len  (arbitrary-address DECREMENT)
0x80a10456  mov qword [rbx+04h], 0     ; <-- clean 8-byte ZERO write at [rbx+4]  (arbitrary-address zero)
```

Useful fallback even without a fake struct: pointing `rbx = X−4` gives a controlled **8-byte zero write at X**
(zero a refcount/flag/`cr_prison` low word), and `sub [rbx],len` gives an arbitrary-address subtract.

### Fake-struct bootstrap (no write-primitive chicken-and-egg)

The fake `pipe_buffer` must sit at a **known kernel KVA with controlled content**. Cheapest source: a normal pipe's
own **data buffer** — `write(B, {cnt,in,out,size,buffer=&ucred}, 0x18)` places exactly those 0x18 bytes at B's
`pipe_map` buffer page (a stable KVA leakable with the existing F12 arb-read). Then aim the parked thread's `pcb_rbx`
at that address. No prior kernel write is needed to install it (the content arrives via an ordinary `write()`), so
ObjWrite/collab BUG-2's circular dependency does not apply.

---

## 4. Item #3 — mbuf jumbo16 FLOODS but is WRITE-DEAD (said loudly)

`mbuf_jumbo_16k` zone (`mbuf_init`, size `0x4000`, ctor `mbuf_attach_external_buf`): item = exactly one 16 KB page,
**1 per slab** ⇒ once its magazine is drained, every cluster alloc = 1 pool-0 page grab ⇒ **flood-lands as well as a
kstack** (arguably the best zone lander: 1/slab vs pipe's 28/slab).

**But it yields no write.** The cluster is **pure payload**. The only pointers associated with an mbuf —
`m_data`, `m_ext.ext_buf`, `m_ext.ext_free`, `m_ext.ext_arg*` — live in the **256 B `struct mbuf` header**
(the small `mbuf` zone, 64/slab), **which does not flood-land**. Corrupting the landed *cluster* corrupts bytes we
already control via `send()`; it does **not** redirect any `m_data`/`ext_buf`, because those live off-frame in the
header. Every write path (`sosend`/`m_uiotombuf`/`m_copyback`/`sbappend`) computes its destination as
`header.m_data + off` — the header is what carries the pointer, and the header isn't on our frame.

⇒ mbuf jumbo16 gives at most an arbitrary **READ** (copyout from a corrupted cluster is moot; the read primitive would
again need the header). It is **redundant with the F12 arb-read we already hold** and **cannot produce a kernel write**.
Reject for FloodWrite. (This is the same structural fact as §1: flood-landers are buffers, pointers are in small zones —
*except* the kstack/PCB, which is why FloodWrite works.)

---

## 5. Item #5 — pipe flood: lazy buffer VERIFIED, but struct still can't flood

`kern_pipe` @`0x80a122c0` calls `pipespace_new(pipe, 0x4000)` @`0x80a127f0` at pipe()-creation time. But
`pipespace_new` only does `vm_map_findspace_aslr_default(pipe_map @0x837A0AB0, …, 0x4000, 0,1,3,3,0,0)` + insert — it
**reserves VA in the pipe_map submap and does NOT prefault or memset the buffer**. The 16 KB buffer page is therefore
**demand-faulted on first `read`/`write`**, i.e. **lazy**.

Consequence: a **`pipe()`-only spray with NO I/O allocates only the pipepair struct and ZERO buffer pages** → it
removes the 25:1 buffer competition that drowned ObjWrite's attempt. Good, but **not enough**:

- the pipepair **struct is a `0x238` (568 B) UMA zone object ⇒ ~28 per 16 KB slab**, magazine-cached.
- to match the kstack's flood (≈256 direct pool-0 grabs in a tight window) you need **≈ 28 × 256 ≈ 7 000 pipes
  (~14 000 fds)**, and even with the keg pre-drained those ~256 fresh-slab grabs are spread across 7 000 relatively
  slow `pipe()` syscalls and are interleaved by the **randomized magazine** — you cannot land them in the microsecond
  ROP-tight window the kstack spray uses. RLIMIT_NOFILE raising only lets you *hold* the fds; it does not make the
  struct grabs *dense*.

⇒ #5 is a real improvement over the prior failed pipe attempt (no buffer competition), but it is **still a small-zone
reclaim, not a flood-lander**. Keep it only as a low-confidence fallback. FloodWrite obtains the *same* pipe R/W
primitive from a carrier that actually floods, so #5 is obsoleted.

---

## 6. Caveats (shared GPU-write coherence + specifics)

- **GPU DMA is non-snooping (shared with the whole primitive).** `pcb_rbx` is written by `cpu_switch` on the CPU that
  parked the thread; if that line is still clean-resident when we GPU-write, the restore reads a stale value.
  Mitigations, all already in the kstack toolkit: (a) flood (256 kstacks) + ambient activity evicts early frames'
  lines — corrupt an **early-wave** parked thread; (b) the **GPU-read PCB-signature verify** (§2) proves RAM-residency
  before we corrupt; (c) **advantageously**, `cpu_switch` restore often runs on a *different* CPU than the one that
  parked (thread migration), whose cache lacks the line ⇒ forced RAM read of our GPU value. Pin the waker to a
  different core to make this deterministic — this is *more* robust than the pipe-struct case, where the same thread
  touches the struct.
- **Parking/waking control:** `pipe_write` blocks when the pipe is full (fill it first); wake it by `read()`ing the
  pipe (frees space → `wakeup`). `pipe_read` blocks on an empty pipe with no writer; wake by `write()`. The new
  threads run *our* userland entry, so we choose the exact parking syscall and keep them parked as long as we groom.
- **Offsets are firmware-stable 14.00↔14.22** for these structs (pipe layout per ObjWrite/collab; PCB/`cpu_switch`
  layout is FreeBSD-amd64 ABI and verified byte-for-byte in this image). `pcb_rbx=pcb+0x30`, `pcb_rip=pcb+0x38`,
  `td_pcb=td+0x3F8`, `kstack_pages=1`, all verified above.
- **Slide:** every VA here is static-base; add this boot's slide `0xB61C8F0` for live addresses, and re-leak the slide
  (F12 / PF_ROUTE) before any slide-dependent GPU-read of the frame — the PCB signature's saved RIP cross-checks it.

---

## 7. Next step (decisive, on-console)

1. Create the fake `pipe_buffer` block in a normal pipe's buffer (`write(B,{0,0,0,0x4000,&ucred_authid},0x18)`); leak
   that pipe_map KVA with F12.
2. Spray `thr_new`×256, each new thread immediately `write()`s into a pre-filled pipe → parks in `pipe_write`.
3. Free the GPU frame; GPU-read it; match the PCB signature (self-pointing rsp/rbp + known saved RIP + pipe-KVA rbx).
4. GPU-write `pcb+0x30 = FAKE_BUF_KVA` on **all** PCBs present on the frame (removes the "which thread?" problem).
5. Wake the parked threads (`read()` the filled pipes); the one whose kstack landed executes
   `copyin(rootbytes → &ucred)` = root flip. Verify via `getuid()==0` / cap62.

Measure the parked-kstack landing rate the same way as the bare kstack spray; it is the *same* carrier, so it should
match the proven ~40 %/fire — the only added requirement is that the landed kstack belong to a *parked pipe thread*,
which the whole spray guarantees.

## 2026-12-14 WRITE-LANDING CONFIRMED (validated config, on hardware)
With PCBLAND=false TERMTEST=false PIPEPARK=false WRITEPATH=true (the committed validated select-park config):
  GKPTR_WRITE off=0x34b8 val=cafebabedeadbeef DMA_WRITE_LANDED
  GKPTR_VERDICT KSTACK_RECLAIM_OK data(ucred)=29 => kernel read + KASLR CONFIRMED
  WEAPON S@0x34b8=cafebabedeadbeef rbp=ffffff80af047530 (kstack KVA) S_kern=ffffff80af0474b8 SP80(RA)=ffffffff9f0539fc
=> The GPU-DMA WRITE mechanism (set_attr LATEGPUW flip) WORKS: precise 8-byte kernel write + simultaneous
   read + reclaim all coincide on the select-park kstack. The write code is NOT the regression.
=> SOLE blocker: the PCBLAND pipe-park (pipe() + thr_new pipe_read park, 822 lines before victim setup)
   PERTURBS the reclaim/GPU state so the write misses. WriteRegress isolating the exact perturbation.
NOTE: select-park writes 0x34b8 = cpu_switch saved-RIP slot (RA control possible). FloodWrite wants
   0x36a8=rpipe on the PIPE-park. Same frame, different offset+park; fix the pipe-park perturbation.
