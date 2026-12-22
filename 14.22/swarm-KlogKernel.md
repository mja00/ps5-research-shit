# swarm-KlogKernel: P2/P3 events written into kern.msgbuf from UELF

**Variant:** `elfldr-bootstrap/kstuff_1400_klogkernel.elf` (sha256 `ef0a9dd5…ef840a85`), patch
`dist/swarm/KlogKernel.patch`, which applies to `kstuff-ng/src` as it is now (HEAD 1b4e0d9 plus the uncommitted
fself8 `src/main.c`). Build flag `KSTUFF_KLOGK` defaults to 1 whenever `KSTUFF_FPKG_P2` or `KSTUFF_FSELF_P3` is set,
and `KSTUFF_KLOGK=0` gives the old build. Builds checked: P2+P3 (shipped), P2 only, P3 only, and P2+P3 with
`KSTUFF_KLOGK=0`.

**Why:** kstuff's userland relay stops running while a game is in the foreground, so there are no kstuff lines from
gameplay. klogtail (sysctl `kern.msgbuf`) keeps streaming. UELF now appends a short line to the kernel message
buffer when each P2/P3 event happens, so the last events before the Blue Prince hang reach klogtail.

## 1. Verified msgbuf layout and addresses

### 14.22 code (`14.22/kernel.elf`, VA = file offset + 0xffffffff80200000)
| function | VA | evidence |
|---|---|---|
| `msgbuf_reinit` | 0xffffffff80e61900 | `cmp dword [rdi+8], 0x63062`; `[+0x1c] = size<<4`; normalises `+0x10`/`+0x14` mod seqmod; cksum loop compared to `+0x18`; `[+0x20] = -1`; `or byte [+0x24], 1` |
| `msgbuf_init` (tail) | 0xffffffff80e619cf | `[+0]=ptr [+0xc]=size [+0x1c]=size<<4`, bzero ring, `qword [+0x10]=0`, `[+0x18]=0`, `[+8]=0x63062`, `qword [+0x20]=0xffffffff`, `bzero(+0x28, 0x20)`, `mtx_init(+0x40, "msgbuf"@0x8155db55, NULL, MTX_SPIN=1)` (0x806d0c80) |
| `msgbuf_getcount` | 0xffffffff80e61a40 | `(wseq - rseq + seqmod) % seqmod`, capped at size |
| `msgbuf_addchar` | 0xffffffff80e61a60 | lock(+0x40); `pos = wseq % size`; `cksum += c - ptr[pos]`; `ptr[pos] = c`; `wseq = (wseq+seqmod+1) % seqmod`; unlock |
| `msgbuf_addstr` | 0xffffffff80e61ad0 | strlen, lock(+0x40) via 0x806d0060, `"<%d>"` prefix only if pri != -1, NEEDNL newline only on priority change, per-char addchar inline, optional timestamp (flag 0xffffffff840309c8), then `[+0x10]=seq`, `[+0x20]=pri`, unlock via 0x806d03f0 |
| `_mtx_lock_spin_flags` | 0xffffffff806d0060 | spinlock_enter (0x80c1cf40), `cmp [m],4`, `lock cmpxchg [m], curthread` from 4; recursion if `[m]==curthread` (`inc [m-0xc]`); contention loop spins reading `[m]` with `pause`, prints at 45M spins, `_mtx_lock_spin_failed` (0x806d0700, panic) at 60M |
| `__mtx_unlock_spin_flags` | 0xffffffff806d03f0 | if `lo_data` (recursion) != 0, decrement; else `mov qword [m], 4`, spinlock_exit |

Every code reference to `msgbufp` (0xffffffff83e08a80): 0x806b65f7/6ba9/6cfc/6d4c/9ff2 (msgbuf_addstr callers in
subr_prf), 0x806ba14d…0x806ba208 (addchar callers), 0x806b9843/56/70 (msgbufinit), 0x806ba2fa (msgbuf_clear
sysctl), 0x80c1bee9/0x80c1cd0d (machdep setup), 0x80db2b99 (minidump, read only), 0x80e38f25/9147/9183/9399
(/dev/log, readers via getcount/getbytes). Nothing writes the ring without `msg_lock`, except `msgbuf_clear` (the
`kern.msgbuf_clear` sysctl), which nobody runs.

### struct msgbuf (0x48 bytes, FreeBSD `sys/msgbuf.h`)
| off | field | notes |
|---|---|---|
| 0x00 | `msg_ptr` | ring, sits right below the struct (`ptr + size == &msgbuf`) |
| 0x08 | `msg_magic` u32 | **0x063062** (not 0x063061: `klogtail_krw.c` and `klog-capture-method.md` use the wrong value, and they also scan kdata, where the struct is not) |
| 0x0c | `msg_size` u32 | ring bytes |
| 0x10 | `msg_wseq` u32 | kept `< seqmod`, position = `wseq % size` |
| 0x14 | `msg_rseq` u32 | `/dev/log` reader only; writers never touch it |
| 0x18 | `msg_cksum` u32 | sum of ring bytes; checked only by `msgbuf_reinit` after a warm reboot |
| 0x1c | `msg_seqmod` u32 | `size * 16` |
| 0x20 | `msg_lastpri` int | `addstr` stores `pri` (-1 for plain printf) |
| 0x24 | `msg_flags` u32 | bit0 `MSGBUF_NEEDNL` |
| 0x28 | `msg_lock` (struct mtx) | +0x28 `lo_name` → "msgbuf", +0x30 `lo_flags` (class 1 = spin in bits 24-27), +0x34 `lo_data` (recursion), +0x38 witness, **+0x40 owner word, 4 = unowned** |

### 14.00 translation
- `msgbufp` = **kdata+0x2f18a80**, the same .bss offset as 14.22. The 14.00-14.23 offset files agree on the
  surrounding .bss (`pcpu_array` 0x2f18f80, `allproc` 0x28d9ea0, `kernel_pmap_store` 0x2e98ff8).
- 14.00 dump (`dumps/14.00/kernel_14.00.bin`, file offset = 8 + kdata offset):
  - kdata+0x2f18a80 = **0xffffb8787f2fffb8**: a DMAP pointer. `+0x48` = 0xffffb8787f300000, so the struct ends exactly
    on a page boundary, which is the layout `msgbufinit` produces when it carves the struct off the end of the
    msgbuf area.
  - kdata+0x2f18a70 = 0xffffffffe33d8f80 = live kdata+0x2f18f80 = `pcpu_array`, the expected .bss neighbour.
  - Scanning the whole dump for magic 0x063062/0x063061 finds nothing. That is expected: the struct is in DMAP RAM,
    not in .data.
- The dump only holds .data; 14.00 .text is execute-only. So the field offsets come from the 14.22 code, and the
  console checks them again at runtime (below) before anything is written.

## 2. Runtime proof before any write

`core_main.c` (userland, kernel R/W still available) runs only on fw 0x1400-0x1423 and only if the pointer is in the
upper half and 8-byte aligned. It reads the 9 header qwords and publishes `shared_area.klogk.mbuf` only if **all**
of these hold:
`magic == 0x63062`, `0x1000 <= size <= 0x400000`, `ptr + size == mbuf`, `seqmod == size*16`,
`wseq, rseq < seqmod`, `lo_name` inside kdata and spelling `"msgbuf\0"`, `lo_flags` class == 1 (spin), and the owner
word is 4 or an upper-half td.

UELF resolves the struct lazily on the first line (`klogk_resolve`). It walks `[msg_ptr, mbuf+0x48)` page by page
with `virt2phys` and requires one physically contiguous run inside the 2^39 DMEM aperture. It caches the DMEM offsets
and checks the header again. Any failure sets `state=2` (refused) for good.

Under the lock, every write checks `ptr`, `magic`, `size` and `seqmod` against the cached values and requires
`wseq < seqmod`. A mismatch releases the lock, writes nothing and refuses all later lines.

## 3. Locking argument

- The kernel serialises every msgbuf writer and reader on the spin mutex word at +0x40, using
  `lock cmpxchg 4 → curthread`. UELF does exactly the same thing: `cmpxchg(word, 4, td)` from DMEM. Hardware
  atomicity does not depend on the virtual alias.
- **This CPU cannot deadlock.** UELF runs with IF=0. `kelf.asm` enters it through an iret frame
  `{uelf_entry, CS 0x43, RFLAGS 2, 0, SS 0x3b}`, and no `sti` exists in the UELF sources. So no interrupt can run a
  kernel printf on this CPU while UELF holds the lock. This is what `spinlock_enter` gives kernel writers.
- **The owner is the trapped thread.** The thread is a real `td`, so the 60M-spin "held too long" report can safely
  dereference it. No UELF entry point (int3 syscall hook, #GP on a poisoned sx, doreti #GP, user faults) is reachable
  while that thread holds `msg_lock`: spin mutexes disable interrupts, and no sx is taken under them. If it ever were
  reachable, the cmpxchg would just fail and the line would be dropped.
- **Wait is bounded.** If the word is still not 4 after 4096 `pause` attempts (tens of µs), the line is dropped and
  `busy` is incremented. UELF never waits indefinitely on a kernel writer. Kernel writers never wait on anything UELF
  holds, apart from this lock.
- **Hold time.** At most 1 + 192 bytes, two `div` per byte, no calls and no faults (all DMEM addresses were checked
  at resolve). That is a few µs, far below the 10M spins after which kernel contenders slow down.
- **Release.** The lock was taken from unowned, so recursion stays 0. The release is the same plain store of 4 that
  `__mtx_unlock_spin_flags` does, with release ordering after all ring, header and cksum stores.
- **Bytes written.** Exactly what `msgbuf_addstr(msgbufp, -1, line, 0)` writes: `ring[seq % size]`, cksum delta,
  `seq = (seq+1) % seqmod`, then `wseq`, `lastpri = -1`, `NEEDNL` cleared (the line ends in `\n`). One deliberate
  difference: if `NEEDNL` was set because a kernel printf stopped mid-line, a `\n` is written first so our line is
  never glued to theirs.
- **Several CPUs.** UELF images run per CPU. The msgbuf mutex serialises them, `seq` is `fetch_add`, and the rate
  buckets use CAS.

Host check (gcc, same source): ring wrap, cksum invariant, the NEEDNL newline, a busy drop that leaves a gap in the
`#` numbers, owner released to 4, `lastpri = -1`. Output:
```
kstuff-k: #0 t=146973496 P3 multi emulated id=2 n=8 v=0x0
kstuff-k: #1 t=146973497 P2 arm locks=0x3 td=ffff8000deadbeef sbl=1 kms=0 d=-5
```
(#2 was dropped as busy.)

## 4. Failure modes: what breaks if an assumption is wrong

| assumption wrong | effect |
|---|---|
| msgbufp slot (kdata+0x2f18a80) differs on the console | header proof fails → `DIAG klogk msgbuf not found…; UELF lines off`, nothing written. Residual risk: if the slot holds an upper-half pointer to unmapped memory, the 9 `kread8`s in core_main could fault. This is gated to fw 14.00-14.23, and the 14.00 dump shows a valid DMAP pointer there. |
| owner word not at +0x40 / not a spin mutex | name and class checks fail → off. If it were wrong anyway, writing `td` to a non-lock field would corrupt that field. Writing to the real lock word while not honouring it: concurrent kernel printfs could interleave bytes, so lines get garbled. Memory outside the ring is never touched, because pos is always `% size`. |
| `wseq`/`seqmod` misread | `wseq >= seqmod` or a header mismatch → refused. If not caught, our text lands at a wrong position inside the ring, and the kernel continues from our `wseq`. Only log text is lost. |
| cksum wrong | `msgbuf_reinit` clears the ring after a warm reboot. Cosmetic. |
| UELF faults inside the critical section | the lock stays owned, the next kernel printf spins, and after 60M spins it **panics "spin lock held too long"**. All accesses are pre-validated DMEM, so this is not expected. |
| NMI on this CPU printing while UELF holds it | owner == curthread, so the NMI takes the recursion path and writes concurrently. Garbled text, no hang. |
| heavy kernel printf traffic | `busy` drops, shown as gaps in `#n` plus the `busy=` counter. |
| TSC rate [INFERENCE ~1.6 GHz] | changes the line budget only (below). |

## 5. Rate limiting

There are three token buckets, refilled from rdtsc. Every line gets a sequence number before any drop decision, so
**every gap in `#n` is a dropped line**. The reason shows in the counters.

| class | burst | refill | approx at 1.6 GHz [INFERENCE] | used for |
|---|---|---|---|---|
| ROUTINE | 64 | 1 per 2^24 ticks | ~95 lines/s | P3 trace events, P3 lock counters, all P2 events |
| URGENT | 64 | 1 per 2^21 ticks | ~760 lines/s | P3/P2 failures, P3 `denied`, verify returns with nonzero status, P2 heals |
| BULK | 32 | 1 per 2^25 ticks | ~48 lines/s | every signed SAMU call kstuff passes through (`mailbox`) |

Counters that can storm (`spin`, `acquired`, `copy`, `handover`, `rearm`) are logged only at n = 1, 2, 4, 8, ….

## 6. Line format (what klogtail shows)

```
kstuff-k: #<seq> t=<rdtsc>>20> <event>
```
`t` is in units of 2^20 TSC ticks (about 0.65 ms at 1.6 GHz [INFERENCE]). Only differences between lines matter.

P3 events (site names: barrier finalize loadable verify segment block multi x400 x401 x600 x601 x700; outcomes:
native emulated denied swapped return):
```
kstuff-k: #41 t=… P3 verify mailbox swapped td=ffff… req=ffff…   (swapped verifyHeader sent to SAMU)
kstuff-k: #42 t=… P3 verify swapped id=0 n=0 v=0x<hdr size>
kstuff-k: #43 t=… P3 verify return id=<samu id> n=1 v=0x0         (URGENT if v != 0)
kstuff-k: #44 t=… P3 loadable emulated id=<id> n=… v=0x0
kstuff-k: #45 t=… P3 segment emulated id=<id> n=… v=0x0
kstuff-k: #46 t=… P3 block emulated id=<id> n=… v=0x0
kstuff-k: #47 t=… P3 multi emulated id=2 n=8 v=0x0
kstuff-k: #48 t=… P3 finalize return id=<id> n=0 v=0x…
kstuff-k: #49 t=… P3 segment native id=<id> …                     (only while an FSELF ctx is live)
kstuff-k: #50 t=… P3 block denied id=…                             (URGENT, DENY builds)
kstuff-k: #51 t=… P3 x401 mailbox td=ffff… req=ffff…              (BULK: signed call passed to SAMU)
kstuff-k: #52 t=… P3 sleep n=3 holder=ffff…                        (also wake / restart / handoff / heal / alias)
kstuff-k: #53 t=… P3 spin n=64 holder=ffff…                        (sampled 2^k; also acquired/copy/handover/rearm)
kstuff-k: #54 t=… P3 fail 0x<FSELF_P3_FAIL_* bits>                 (URGENT)
```
P2 events:
```
kstuff-k: #n t=… P2 arm locks=0x<SBL=1|IDX=2> td=… sbl=<armed> kms=<idx_armed>
kstuff-k: #n t=… P2 gp sbl td=… foreign=0|1        / P2 gp kms td=… foreign=0|1
kstuff-k: #n t=… P2 hijack tag=0xdeb5c0ffee000000|…01|deb3…1/2 slot=… td=…
kstuff-k: #n t=… P2 verify emulated td=… fail=0x0  / P2 verify failed td=… fail=0x…   (URGENT)
kstuff-k: #n t=… P2 idx xts|cmac emulated td=…     / P2 idx fail 0x…                  (URGENT)
kstuff-k: #n t=… P2 idx rereserve bit=0|1|2
kstuff-k: #n t=… P2 clear stock td=…  / P2 clear emulated td=… fail=0x… / P2 clear fail 0x… td=…
kstuff-k: #n t=… P2 cleanup planted td=… / P2 cleanup emulated td=… / P2 cleanup fail 0x…
kstuff-k: #n t=… P2 heal sbl|kms word=0x…  / P2 heal kms-held word=0x…              (URGENT)
kstuff-k: #n t=… P2 disarm locks=0x… td=…
kstuff-k: #n t=… P2 exit flags=0x…
```

### Expected klog on load (userland, as before)
Success:
```
kstuff-ng: DIAG klogk msgbuf 0xffffb878…fffb8 ring=0x… size=0x<S> wseq=0x… (UELF lines: kstuff-k:)
kstuff-ng: DIAG klogk state=1 seq=… lines=… busy=0 rate=0 bad=0      (relay, whenever a counter changes, at most 1/s)
```
`mbuf` should end in `…fffb8` with `ring = mbuf - S`. [INFERENCE] S = 0xfffb8 if msgbufsize is 1 MiB.
Failure: `kstuff-ng: DIAG klogk msgbuf not found at kdata+0x2f18a80 (ptr=… magic=… size=…); UELF lines off`, or
`state=2` with `bad` rising (refused at resolve). In both cases there are no `kstuff-k:` lines and P2/P3 behave as in
fself8.

The persisted `/data/kstuff_p3.log` and the relay's `kstuff-ng: DIAG P3 ev …` lines are unchanged. They carry the
same P3 events whenever the relay runs. The `kstuff-k:` copies are the ones that survive a stalled relay.

## 7. Reading a Blue Prince capture

Deduplicate the cumulative capture (the receiver repeats chunks) and order the lines by `#`:
```
grep -ao 'kstuff-k: #[0-9]* .*' fselfX_launch_klog.txt.cumulative | sort -u | sort -t'#' -k2,2n
```
How to read the last `kstuff-k:` lines before the stream stops:
- **`P3 <site> mailbox …` with no following event for that site**: the hang is inside a SAMU call kstuff passed
  through (signed, or a swapped verify). The site name and td say which.
- **`P3 sleep` with no `wake`, or a `spin n=` that keeps doubling**: an "auth sm sx" handoff wedge.
- **`P2 gp sbl` / `heal` / `arm` during gameplay**: PFS key activity (for example an addcont or patch mount) while
  armed.
- **`P3 fail` / `P2 … fail`**: an emulation went off its expected path. Decode the bits with the `FSELF_P3_FAIL_*` /
  `FPKG_P2_*_FAIL_*` enums.
- **Seconds of other kernel lines after the last `kstuff-k:` line and before the hang, with no gap in `#`**: no
  kstuff hook ran in the lead-up. That points away from P2/P3 emulation (toward GPU or HV), since every hooked path
  logs.

Ranked hypotheses that this variant can tell apart for the hang:
1. A late FSELF/PRX load (Unity loads modules after boot) whose emulated or denied block feeds bad plaintext. This
   would show `P3 segment/block/multi emulated` shortly before the hang.
2. An "auth sm sx" lock wedge during a gameplay SAMU call: sleep/spin lines.
3. Nothing from kstuff in the final seconds, so the hang is unrelated to the hooks.

## 8. Panic and behaviour risks of this variant

- New kernel reads at load: 9 `kread8` on the msgbufp target, only on 14.00-14.23.
- New kernel writes: msgbuf ring, `wseq`, `cksum`, `lastpri`, `flags`, owner word, all under the real lock. Nothing
  else is written.
- Extra UELF time per event: about 1-5 µs while the lock is held. A dropped line (busy or rate) costs a few atomics.
- A logging problem cannot change P2/P3 decisions. Every `KLOGK` call comes after the counter or state update it
  reports, and its result is ignored. The `fself_p3_count` change turns `fetch_add` into `add_fetch` to pass the new
  value.
- `shared_area` grows by `sizeof(struct kstuff_klogk)` (136 bytes), appended after `fself_p3`. The static_asserts are
  updated, and the area still fits in 16 KiB (the build asserts this).

## 9. Files changed (patch)

- `src/uelf/klogk.c`, `src/uelf/klogk.h` (new): the writer, formatter and rate buckets.
- `src/uelf/shared_area.h`: `KSTUFF_KLOGK`, msgbuf offsets, `struct kstuff_klogk`.
- `src/uelf/fself.c`: lines from `fself_p3_trace`, `fself_p3_fail`, selected `fself_p3_count` counters, and the
  mailbox pass-through.
- `src/uelf/fpkg.c`: lines at every P2 counter or failure site.
- `src/core/core_main.c`: msgbuf proof and publish.
- `src/main.c`: `DIAG klogk` counter relay.
- `Makefile`: `KSTUFF_KLOGK` (default 1 with P2 or P3; requires NO_TF).
