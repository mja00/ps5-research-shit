# PS5 14.00 — Persistence of the debug-settings patch, and the road to an ELF loader

Date: 2026-12-18
Static target: `14.22/kernel.elf` (unslid base `0xffffffff80210000`, FreeBSD 11.0 base, `.text` == 14.00)
Runtime reference: `probe714` (`/tmp/motosquid/document/en/ps5/src/poc/payload.probe714.js`) + its host log
(`/tmp/motosquid/evidence/14.00-debug-settings-host.log`), successful run at `slide = 0x5bda0000`.

**Read-only deliverable.** Nothing here was fired on console. Every address below is *unslid*; runtime
address = unslid + `slide`. Claims are tagged:

* unmarked = byte-verified against `kernel.elf` or against probe714's own beacons,
* `[INFERENCE]` = reasoned, not proven,
* `[RUNTIME-LEAK]` = must be measured on console with the primitives we already have.

---

## 0. Primitive vocabulary (what probe714 actually gives us)

Recovered by cross-checking the forged-`struct file` slot table (`payload.probe714.js:575-586`,
`:890-995`) against the host-log beacons and the FreeBSD `struct ucred` layout. The slot `f_data`
values and the observed reads agree on three fixed offsets:

| Primitive | Call | Effect | Evidence |
|---|---|---|---|
| **kread32** | `ioctl(fd, 0x4004a101, out)` | reads `u32` at `f_data + 0xbc` | slots `(cred+8)-0xbc → cr_ruid`, `(cred+0xc)-0xbc → cr_svuid`, `cred-0xbc → cr_ref=112`, `(cred+0x14)-0xbc → cr_rgid`; all four match FreeBSD `ucred` |
| **kwrite64** | `fchown(fd, lo32, hi32)` | writes `uid` at `f_data+0x14`, `gid` at `f_data+0x18` (8 contiguous bytes) | probe714 header comment + `:739-740` (`slot40 = testAlias-0x14`, read back via `slot39 = testAlias-0xbc`) |
| **kwrite8** | `fchmod(fd, mode)` | writes one byte `= mode` at `f_data + 0x1c` | `fchmodSvuid`: `f_data=cred-0x10`, mode 0 → `cr_svuid`(+0xc) cleared; `fchmodCap62`: `f_data=cred+0x4b`, mode `0x60` → byte at `cred+0x67` went `0x20 → 0x60` (log: `capsHi 0x20000380 → capHiSet 0x60000380`) |
| **PTE walk** | kread32 ×2 against `dmapBase + table + idx*8` | read any PML4/PDPT/PD/PT entry | `P714W` beacons |
| **PTE borrow** | rewrite a *user* page's leaf PTE to an arbitrary PFN with `U` set, `mprotect` to flush, `memcpy`, restore | read/write any physical frame from userland | `P714RA`: `copyLeaf=0x800000002ef3cc67`, `newPteTest=0x800000089da34125` |
| **GPU-DMA** | stale `PROT_GPU_W` PTEs + PM4 submit | write a reclaimed physical page | `updSubmit` path |

Note the kwrite8 **overwrites** the byte; it does not OR. Read first, OR in userland, write back.

---

# PART A — Making the debug-settings change survive WebContent

## A.1 Why today's remap is WebContent-local

### A.1.1 What the target page is

```
RO LOAD segment : file 0x00cf0000  vaddr 0xffffffff80ef0000  filesz = memsz = 0x00da5000
                  → covers [0xffffffff80ef0000, 0xffffffff81c95000)
S               = 0xffffffff81c94064   (sec_flags)
```

So **`S` sits in the last 4 KiB page of the kernel's read-only LOAD segment**
(`0xffffffff81c94000`–`0xffffffff81c95000`), not in the RW segment. Two further byte-verified facts
about that page:

1. **It is all zero in the ELF.** File offset `0xcf0000 + (0x81c94000-0x80ef0000) = 0x1a94000`; all
   4096 bytes are `00`. The previous page (`0xffffffff81c93000`) has 139 non-zero bytes, so the zero
   fill is real, not a parsing artifact. ⇒ the contents (`0x0100000000000003`, `0x0000000422009002`,
   …) are **written at boot by the secure loader / hypervisor**, not by the kernel image.
2. **No kernel code ever writes it.** A scan of the full IDA listing for
   `mov (cs:)(byte|word|dword|qword)_FFFFFFFF81C94xxx, …` returns **zero** stores; 282 references
   across 88 functions are all reads/`lea`. A scan of the whole file for 8-byte pointers whose value
   lies in `[0xffffffff81c94000, 0xffffffff81c94100)` also returns **zero** — nothing in data points
   at it either.

That is exactly why it is NPT/HV write-protected and why probe713's direct-map write killed the
console: it is a read-only, boot-initialised page of the kernel image.

### A.1.2 The field map (and it matches elfldr exactly)

Consumers read the page through three RIP-relative anchors:

| Anchor | Meaning | How it is read |
|---|---|---|
| `0xffffffff81c94064` | `sec_flags` (u32) | `test byte ptr cs:dword_FFFFFFFF81C94064, 4` / `, 10h` |
| `0xffffffff81c94088` | `qa_flags[16]` | `lea rsi, qword_FFFFFFFF81C94088` → `memcpy(local,src,0x10)` (`sub_FFFFFFFF80460CE0`, `edx=0x10`) |
| `0xffffffff81c940f0` | `utoken[16]` | same shape |
| `0xffffffff81c9406d` | `target_id` (byte) | probe714 masks `0xff00` at `+0x6c` → byte `+0x6d` `[INFERENCE]` |

The canonical consumer shape (`sub_FFFFFFFF807ADCB0`, 30+ clones at `0x807ADxxx`/`0x807AExxx`):

```asm
test byte ptr cs:dword_FFFFFFFF81C94064, 4      ; sec_flags & 0x04  -> QA-flags gate
jz   deny
lea  rsi, qword_FFFFFFFF81C94088                ; qa_flags
lea  rdi, [rbp+var_20]
mov  edx, 10h
call sub_FFFFFFFF80460CE0                       ; memcpy 16
test byte ptr [rbp+var_20], 10h                 ; qa_flags[0] & 0x10
mov  eax, 1
jnz  allow
deny: xor eax, eax
```

`sec_flags & 0x10` selects the `utoken` variant instead. probe714's four writes
(`sec |= 0x14`, `target_id = 0x82`, `qa[1] |= 0x03`, `qa[2] |= 0x01`, `utok[0] |= 0x01`) are
**bit-for-bit `elfldr`'s `enable_debug_mode()`**
(`ps5-payload-dev/elfldr/main.c`, verified by fetching the source): same `0x82`, same `0x14`, same
`qa_flags[1] |= 0x03; qa_flags[2] |= 0x01`, same `utok |= 0x01`. So the change we are trying to make
persistent is precisely the scene-standard "enable ptrace / debug mode" patch — Part A and Part B are
the same lever.

### A.1.3 What is persistent today, and what is not

This distinction is the whole of Part A and probe714's write-up blurs it:

* **S's PTE write IS already persistent.** `pteSAddr = 0xffffdb429fe321a0` is a *direct-map* address
  of a **kernel page-table page**. On amd64 the kernel half of every pmap shares the same PML4
  entries, and the PT pages backing the kernel image VA range are allocated at `pmap_bootstrap` and
  never freed while the kernel runs. Tearing down WebContent's `vmspace` frees *its* user PT pages —
  never the kernel ones. The modified PTE at `0xffffdb429fe321a0` survives WebContent's death.
* **The frame it points at does NOT.** `newPteS = 0x800000002ef3c121` → PFN `0x2ef3c000`, which is
  the physical page backing the *user* VA `P714_COPY = 0x601704000` in WebContent. On process exit:
  `exit1 → vmspace_exit → vm_map_remove → vm_object_deallocate` drops the last reference to the
  anonymous object, `vm_object_terminate` frees its pages to the free list, and `0x2ef3c000` is
  handed to the next allocator that asks. `S`'s PTE then aliases whatever lands there.

So the failure mode after WebContent exits is not "the patch reverts" — it is **worse**: the kernel
keeps reading `sec_flags`, `qa_flags`, `utoken` and ~20 other offsets in that page out of a recycled
page of arbitrary kernel/user data. Bits flip at random on every read; `0xffffffff81c94004`,
`…0c`, `…158`, `…18c`, `…1f4`, `…208`, `…220-258` are read by other subsystems
(`sub_FFFFFFFF808E6820`, `sub_FFFFFFFF80BEE090`, `sub_FFFFFFFF8069E800`, …). Treat the current state
as *actively unsafe to leave running*, not merely temporary.

> **Hard rule that follows:** `P714_COPY`'s own PTE **must** be restored before WebContent dies
> (probe714 already does this at `:1227`). If it is ever left pointing at a frame WebContent does not
> own, `vm_object_terminate`/`pmap_remove_pages` will free a frame belonging to someone else. That is
> a latent, delayed panic. Any new variant of this code inherits the rule.

## A.2 Option (a) — point `S`'s PTE at a kernel-owned, kernel-writable frame

Requirements on the donor frame D:

* **R1 — never freed**: no allocator may ever hand D to anyone.
* **R2 — kernel-writable in NPT**: so our write actually lands (the RO/RX image segments are out).
* **R3 — contents are nobody's business**: because the whole 4 KiB becomes the kernel's `sec_flags`
  page, *and* D's original owner (if any) keeps seeing our flag bytes at its own offsets.
* **R4 — physical address obtainable** with the PTE walker we already have.

### a-1 (recommended): a dead page of the kernel's own `.bss`

```
RW LOAD segment : file 0x01a95000  vaddr 0xffffffff81c95000
                  filesz 0x012dcc28  (file-backed to 0xffffffff82f71c28)
                  memsz  0x023dd040  (.bss to 0xffffffff84072040)
```

Kernel-image `.bss` satisfies R1 (part of the image mapping, wired, never freed), R2 (the kernel
writes globals there constantly — it is the only segment the HV must leave writable), R4 (walk its
PTE like any other VA). R3 is the only open question, and it is answerable.

**Selection evidence.** I built the set of every `FFFFFFFF8xxxxxxx` token in the full IDA listing
(472 807 distinct addresses; the listing includes both code and the data segments with their
`DATA XREF` annotations) and intersected it with the RW segment, then parsed the data listing to
attribute every byte to its declaring object. Results:

| Region | Verdict |
|---|---|
| `0xffffffff830aa000–0xffffffff8368a000` (1504 pages, zero refs) | **REJECT.** Covered by one declared object: `qword_FFFFFFFF830A92F0 dq 0BC248h dup(?)` — a 5.88 MB array whose base is taken by `sub_FFFFFFFF805244A0`. Interior pages are reachable by index. |
| `0xffffffff83933b58–0xffffffff83a13b00` (≈896 KB, `dq 1BFF5h dup(?)`, no label, no xref of any kind) | candidate C2 |
| `0xffffffff83e372f0–0xffffffff83efa5f0` (≈780 KB, no label, no xref) | candidate C3 |
| `0xffffffff83f04bb0–0xffffffff83f37bb0` (`dq 6600h dup(?)`, 204 KB, no label, no xref) | **candidate C1 (preferred)** |

C1 is preferred because it is bounded on both sides by small, individually-named scalars
(`qword_FFFFFFFF83F04BA8`, `dword_FFFFFFFF83F37BB0`) rather than by array-looking structures, and it
is deep in true `.bss` (above the file-backed end `0xffffffff82f71c28`), so it is zero at boot by
construction. Suggested donor VA: **`D = 0xffffffff83f20000`** (middle of C1, ≥ 25 pages of slack on
each side).

**What static analysis can and cannot prove.** It proves *no code anywhere in the kernel takes the
address of any byte in D*. It cannot exclude D being the interior of an array reached through a base
pointer plus a runtime index. Therefore the following runtime protocol is **mandatory**, not
optional:

1. kread32 the whole 4 KiB at `D + slide` (1024 reads, or one PTE-borrow + userland `memcmp`) →
   require **all zero**.
2. Do something load-bearing on the console (launch a game, open Settings, stream a video), re-read
   → still all zero.
3. Only then remap. After remapping, re-read `S` periodically; a non-zero delta in bytes we did not
   write means D is live and the remap must be reverted immediately.

Confidence that C1 is dead: **moderate-high** `[INFERENCE]`; the runtime protocol converts it to
empirical.

### a-2 (stronger ownership, more work): deliberately leak a kernel heap frame

Rather than hoping a page is dead, *make* one dead. Two vectors, both reachable with the primitives
in §0:

* **Retired fd-table leak.** probe714 already grows the fd table to 8220 entries, which makes the
  kernel `malloc()` tables far larger than a page — i.e. page-aligned, wired `kmem` frames — and
  already identifies their physical addresses (that is how the GPU-DMA reclaim works). FreeBSD's
  `filedesc0` keeps retired tables on a free list that is drained in `fdescfree()` at process exit.
  Unlinking one entry with a single **kwrite64** on the list's `next` pointer leaks those frames
  permanently: wired, kernel-owned, referenced by nothing. `[INFERENCE]` on the exact
  `filedesc0`/free-list offsets for this kernel — they are statically recoverable from `fdescfree`
  but I have not pinned them here.
* **`vm_page.wire_count` bump.** Locate D's `vm_page` (`vm_page_array + (pa>>12 − first_page)`),
  bump `wire_count` with a kwrite64, and the page survives its object's teardown as an orphan.
  Requires verifying this kernel's `vm_object_terminate` honours `wire_count` before freeing
  `[RUNTIME-LEAK]`/static TODO.

a-2 dominates a-1 on *correctness* (R3 is guaranteed, not argued) and loses on *implementation cost*
(new struct surgery vs. a two-line change to probe714). Recommendation: ship a-1 now behind the
verification protocol; move to a-2 if the zero-check ever fails or if this becomes a long-lived tool.

### a-3 (rejected): named POSIX shm / SysV shm donor

A named `shm_open` object outlives the creating process, so R1 looks satisfied. But its pages are
`OBJT_SWAP` and **pageable** — if the pagedaemon launders the page, the physical frame changes and
`S` ends up aliasing a stale frame, i.e. exactly the failure we are trying to fix, but silently and
later. `mlock` does not help because the wiring is torn down with the process's `vm_map`. **Reject.**

## A.3 Option (b) — patch a persistent gate instead of remapping

**Verdict for the global flags: impossible.** Three independent reasons, all byte-verified:

1. There is **no pointer indirection to patch**. A full-image scan for 8-byte values in
   `[0xffffffff81c94000, 0x81c94100)` finds nothing — no `sysctl_oid.oid_arg1`, no table entry, no
   cached pointer. Every consumer reaches the flags with a RIP-relative `lea`/`test` baked into
   `.text`.
2. There is **no writable cache of the decision**. The `sceSblRcMgrIsAllow*` family recomputes from
   the page on every call and stores nothing; the functions are leaf, stack-only
   (`sub_FFFFFFFF807ADCB0`, `…AEA80`, `…ADF50`, 30 clones). Nothing memoises into RW data.
3. The code that reads it is in the RX LOAD segment, which the HV protects at least as strongly as
   the RO one.

**Viable variant of (b): patch the consumer's `ucred` instead of the global.** The gates are not
purely global. The real decision function has the shape (`sub_FFFFFFFF80811CB0`):

```asm
mov  rax, [rdi+68h]          ; ucred.caps[1]
bt   rax, 3Eh                ; caps[1] bit 62          -> allow
jb   allow
bt   rax, 38h                ; caps[1] bit 56
jnb  .chk_authid
call sub_FFFFFFFF807ADCB0    ; sec_flags&4 && qa_flags[0]&0x10
...
.chk_authid:
cmp  byte ptr [rdi+5Fh], 41h ; authid class byte
jnz  deny
call sub_FFFFFFFF807AEA80    ; sec_flags&0x10 && utoken[0]&2
```

i.e. **`caps` short-circuit the global flags entirely**. A `ucred` lives in the kernel heap and
belongs to a *process*, so patching the ucred of a long-lived system process (SceShellUI /
SceShellCore) is persistent for that process's lifetime and uses only **kwrite8**, with no PTE
surgery at all. Whether the ★Debug Settings row specifically is gated by a per-process check of this
family is **not established** `[INFERENCE]` — but it is a one-shot, cheap, fully reversible
experiment: patch the Shell process's `ucred+0x6f`, then look at the Settings list *without* touching
`sec_flags`. If it works, Part A collapses to "one byte in a heap object" and option (a) becomes
unnecessary. **This is the cheapest thing to try and it should be tried first.**

## A.4 Option (c) — NPT / hypervisor

Out of scope, and (a) dominates. Evidence and reasoning:

* The HV owns the NPT. The kernel image's RO/RX segments are read-only *in the NPT*, which is why a
  direct-map write to `S`'s frame kills the box (probe713) even with full kernel write.
* There is **no kernel-reachable re-permission path** visible: the kernel never writes that page
  (zero stores, §A.1.1), so no `vmmcall`-backed "make this page writable" helper is exercised for it.
* But the HV does **not** protect the kernel's page tables — proven empirically: probe714's write to
  `0xffffdb429fe321a0` succeeded and `match=1`. This is the key asymmetry of 14.00:

  > We cannot make the original frame writable, but we can repoint **any** kernel VA at **any**
  > frame. Redirection is the sanctioned-by-reality substitute for patching.

  (This generalises well beyond `sec_flags` — see §B.5.)

Touching the HV itself means a separate HV exploit. Not needed for anything in this document.

## A.5 Concrete recipe for the top option (a-1), in probe714's own vocabulary

Changes relative to the current `remap_read` / `remap_write` / `verify` state machine:

```
 0. (unchanged) root + slide + forged fds + staged copy of S's page in q.sPage,
    with the four field edits applied (q.flagsNew).

 1. NEW  walk D = 0xffffffff83f20000 + slide with p714StartWalk(q,'donor',D).
         Expect a 4 KiB leaf (if the walk reports ps=1 at the PDE, the kernel maps .bss with a
         2 MiB superpage — then donorPhys = (PDE & ~0x1fffff) + (D & 0x1fffff), still fine).
         q.donorPhys = leaf & 0x000ffffffffff000

 2. NEW  liveness gate: PTE-borrow P714_COPY -> donorPhys with the *user* bit and NO write bit
         (newPte = donorPhys | 0x125, NX set), mprotect-flush, read 4096 bytes, require all zero,
         restore P714_COPY's PTE. Abort the whole phase if non-zero.

 3. NEW  write the staged page into D: PTE-borrow P714_COPY -> donorPhys with U|RW
         (newPte = donorPhys | 0x167, NX set), mprotect-flush, memcpy(q.sPage, 4096),
         RESTORE P714_COPY's original PTE (0x800000002ef3cc67) and prot.   <-- non-negotiable

 4. CHG  remap S:  newPteS = q.donorPhys | (origPteS & 0xfff) | NX
                 = donorPhys | 0x121 | 0x8000000000000000
         (orig S PTE 0x800000089da34121 -> P|A|G, no RW, no U, NX — keep exactly those bits)
         write it at q.pteSAddr with kwrite64, then the existing 32 MiB /dev/zero TLB thrash.

 5. (unchanged) verify via the static read slots: sf/t/qa/ut must equal q.flagsNew; readMatch=1.

 6. NEW  post-check: re-read the 4 KiB at S and confirm the bytes we did NOT write still match
         q.sPage (i.e. D is not being used by anyone).

 7. (unchanged) restore tableB, close forged fds, cleanup.  P714_COPY stays mapped but is now
    IRRELEVANT to the patch — WebContent may die freely.
```

Caveats to carry into the implementation:

* **TLB on other cores.** The 32 MiB `/dev/zero` read only thrashes the core the probe runs on. The
  `match=1` verification happens to go through the kernel on some core, which is why it works today,
  but a stale entry on another core means a reader there still sees the *old* frame. Mitigation:
  after the remap, loop the static verification read a few dozen times (the scheduler will migrate
  it), or pin-and-sweep. `[INFERENCE]` that this has been masking no problem so far.
* **14.22 vs 14.00 for `D`.** `.text` is identical; the RW/`.bss` layout is *corroborated* identical
  because probe714's 14.00-derived `P714_SHMOPS = 0xffffffff8277fc98` resolves in 14.22 to a clean
  fileops table of ten `.text` pointers (`0xffffffff804760b8`, `…60c0`, `…75f28`, …). That is strong,
  not conclusive. The step-2 zero-check also doubles as the 14.00 sanity check `[RUNTIME-LEAK]`.
* **Do not pick a donor in the file-backed part of the RW segment** (`< 0xffffffff82f71c28`): those
  pages carry initialised `.data`.

## A.6 Reboot persistence

Not achievable with anything in this document, and it is worth saying plainly so nobody burns time on
it: every artefact we can reach lives in DRAM. The flags page is re-materialised at each boot by the
secure loader, the kernel image is re-verified, and the page tables are rebuilt. Surviving a reboot
requires either (i) modifying something on flash that the bootchain trusts — i.e. breaking secure
boot — or (ii) re-running the chain automatically after boot, which is a *host-side* convenience
(auto-serving the payload from the User's Guide host) and not kernel persistence. Treat "persistent"
in this document as **"survives WebContent exit and app launches, until power-off"**.

---

# PART B — From kernel R/W + root to an ELF loader

## B.1 The syscall table, and the surprise in it

`sysent` located at **`0xffffffff810aa940`**, 737 entries, stride **48**, layout recovered
empirically:

```
+0x00  (u64)   reserved/0           (entry 0 holds 0xffffffff80469da8)
+0x08  u32,u32 flags pair
+0x10  u64     sy_narg
+0x18  u64     sy_call  -> CFI thunk (e9 rel32) -> real handler
+0x20  u64     sy_auevent
+0x28  u64     0
```

Verified against known arities: 3=read(3), 4=write(3), 6=close(1), 26=ptrace(4), 54=ioctl(3),
73=munmap(2), 202=__sysctl(6), 477=mmap(6). Handlers of interest (thunk → real):

| # | thunk | handler | note |
|---|---|---|---|
| 26 | `0xffffffff8046e470` | `0xffffffff80c47ab0` | `sys_ptrace` |
| 477 | `0xffffffff8046e010` | `0xffffffff80cdfef0` | `sys_mmap` (wrapper → `0xffffffff80cdff60`) |
| 533 | `0xffffffff8046e080` | `0xffffffff80911d20` | `sys_jitshm_create` |
| 534 | `0xffffffff8046e088` | `0xffffffff80912100` | `sys_jitshm_alias` |
| 612 | `0xffffffff8046d970` | `0xffffffff80555aa0` | dynlib info/debug family `[INFERENCE]` |

**`sysent` is at `0xffffffff810aa940`, i.e. inside the RO LOAD segment** (`<0xffffffff81c95000`).
So the PS4-era "write a custom syscall into an unused `sysent` slot" trick is **dead** on 14.x with a
plain kernel write — the write will behave exactly like probe713's write to `S` and kill the console.
It is still reachable via the §A.4 redirection trick (copy the 4 KiB `sysent` page, edit, repoint the
PTE), but as §B.3 shows, we do not need it.

## B.2 `ucred` layout (byte-verified) and what we already have

| Offset | Field | Evidence |
|---|---|---|
| +0x00 | `cr_ref` | probe714 slot read = 112 |
| +0x04 | `cr_uid` | `priv_check_cred` tests `[r14+4]`; probe714 read/write |
| +0x08 | `cr_ruid` | `priv_check_cred` tests `[r14+8]` |
| +0x0c | `cr_svuid` | probe714 `fchmodSvuid` |
| +0x14 | `cr_rgid` | probe714 `rdGid` |
| **+0x58** | `cr_sceAuthID` (u64) | compared against `0x4800000000000021`, `0x480000000000100E`, `0x4800000000001010`, `0x480000001000000F`, `0x4800800000000024` in `sub_FFFFFFFF80811xxx`; top byte observed `0x48` on console (`crossVal=0x48` read at `cred+0x5f`) |
| **+0x60** | `cr_sceCaps[0]` (u64) | `sub_FFFFFFFF80811680`: `mov rax,[rdi+60h]; shr rax,3Eh; and eax,1` |
| **+0x68** | `cr_sceCaps[1]` (u64) | `sub_FFFFFFFF80811CB0`: `mov rax,[rdi+68h]; bt rax,3Eh` |
| +0x6f | top byte of `caps[1]` | `sub_FFFFFFFF80811C30/C50`: `test byte ptr [rdi+6Fh], 20h / 40h` |
| +0x82 | attribute byte | `test byte ptr [rdi+82h], 80h` (same functions; `rdi` is `td_ucred`) ⇒ Sony's `ucred` is ≥ 0x90 bytes |

Also: `td_ucred` = **thread + 0x140** (`sys_jitshm_create`: `mov rdi,[rbx+140h]` with `rbx = td`);
`td_proc` = thread + 0x8; `curthread` = `gs:[0]`.

**What probe714 already achieved**, read straight out of the host log:

```
capsLo (cred+0x60) = 0x00000000        capsHi (cred+0x64) = 0x20000380
                                       capHiSet           = 0x60000380   <- after the write
```

⇒ `caps[0] = 0x2000038000000000` before, `0x6000038000000000` after: **`caps[0]` bit 62 set**, plus
pre-existing bits 61, 41, 40, 39. Combined with `uid=euid=gid=egid=0`.

**What is still missing**, and this is the single most important Part B finding:

```
cross67 (cred+0x6b) = 0x0     ->  caps[1] bits 24..55 are clear
caps[1] byte at +0x6f         ->  NEVER READ by probe714            [RUNTIME-LEAK]
ucred+0x82                    ->  NEVER READ by probe714            [RUNTIME-LEAK]
```

`caps[0]` and `caps[1]` are **different words with different consumers**. probe714 set the one that
governs `priv_check`; the JIT path reads the other one.

## B.3 The unsigned-code path: `jitshm`, gated only by `caps[1]`

`sys_jitshm_create` (`0xffffffff80911d20`), first 0x4d bytes:

```asm
mov  rdi, [rbx+140h]              ; td_ucred
call sub_FFFFFFFF80811CB0         ; caps[1] bit 62  (or caps[1] bit56 + qa_flags, or authid 0x41 + utoken)
test eax, eax
jnz  ok
mov  rdi, [rbx+140h]
call sub_FFFFFFFF80811D10         ; caps[1] bit 61  (same alternates)
test eax, eax
jz   .deny                        ; -> eax = 1 (EPERM)
ok:
mov  r12, [r14+8]                 ; uap[1] = size
test r12d, 3FFFh                  ; must be 16 KiB aligned, else EINVAL (0x16)
jnz  .err
mov  r15d, [r14+10h]              ; uap[2] = prot
test r15d, 0FFFFFFC8h             ; only bits 0x37 allowed: R=1 W=2 X=4 GPU_R=0x10 GPU_W=0x20
jnz  .err
...                               ; allocator; NULL -> ENOMEM (0xC)
and  eax, 4                       ; PROT_EXEC requested?
jnz  .exec_caps
.exec_caps:
call sub_FFFFFFFF80811C30         ; (ucred[0x6f] & 0x20) && (ucred[0x82] & 0x80)
call sub_FFFFFFFF80811C50         ; (ucred[0x6f] & 0x40) && (ucred[0x82] & 0x80)
```

`sys_jitshm_alias` (`0xffffffff80912100`) has the identical gate at `+0x2d`/`+0x3d`.

A complete census of callers of the two gate helpers (capstone scan of `.text` for
`e8 rel32` landing on them):

| helper | tests | call sites |
|---|---|---|
| `sub_FFFFFFFF80811CB0` | `caps[1]` bit 62 | `sys[533]+0x2d`, `sys[534]+0x2d`, `sys[534]+0x670`, `sys[612]+0x8e`, `sys[90]+0x28` |
| `sub_FFFFFFFF80811D10` | `caps[1]` bit 61 | `sys[533]+0x3d`, `sys[534]+0x3d`, `sys[534]+0x67f`, `sys[612]+0x9e`, `priv_check_cred+0x123` |
| `sub_FFFFFFFF80811680` | `caps[0]` bit 62 | **508 sites**, including the default `priv_check_cred` case |

**Consequence: there is a Sony-sanctioned W^X-bypass (`jitshm` RWX aliasing) whose entire
authorisation is three bits in the calling thread's `ucred`, all of which we can set with the
primitives we already have.** No `sysent` patch, no `.text` patch, no SELF/dynlib patch, no
`vm_map_protect` hack. The exact writes:

```
B-write-1 : byte at ucred+0x6f  |= 0x60     -> caps[1] bits 61 AND 62
            kwrite8 with a forged slot whose f_data = cred + 0x53   (0x6f - 0x1c)
            read ucred+0x6c first (kread32, f_data = cred+0x6c-0xbc) and OR, do not clobber.

B-write-2 : byte at ucred+0x82  |= 0x80     -> required by both PROT_EXEC checks
            kwrite8 with f_data = cred + 0x66                        (0x82 - 0x1c)
            read ucred+0x80 first (kread32, f_data = cred+0x80-0xbc).
            `mode` is masked to ALLPERMS (0xFFF) so 0x80 passes through.

B-write-3 (optional, if the authid alternates are preferred or something else wants it):
            ucred+0x58 = 0x4801000000000013  (or elfldr's 0x4800000000010003)
            kwrite64 via fchown with f_data = cred + 0x44           (0x58 - 0x14)
```

## B.4 `ptrace` and process hijack

`sys_ptrace` (`0xffffffff80c47ab0`) gates on `priv_check(td, 0x2a7)`:

```asm
mov  rdi, r14            ; td
mov  esi, 2A7h           ; priv 679
call 0xffffffff80d079b0  ; priv_check -> priv_check_cred(td->td_ucred, priv)
test eax, eax
je   .continue           ; 0 == granted
```

`priv_check_cred` (`0xffffffff80d07800`) decision chain, byte-verified:

1. `prison_priv_check` (`0xffffffff80e16820`) must return 0 `[RUNTIME-LEAK]` (jail/prison state of
   WebContent is unknown; probably unjailed).
2. `cmp dword [rip+0x3230340], 0` → the global at **`0xffffffff83f37bc0`**. That global is
   `security.bsd.suser_enabled`: its `sysctl_oid` is at `0xffffffff82b0db00` with
   `oid_number = OID_AUTO (0xffffffff)`, `oid_kind = 0xc00c0002` (`CTLTYPE_INT | RW | TUN | MPSAFE`),
   `oid_arg1 = 0xffffffff83f37bc0`, `oid_name = "suser_enabled"`, `handler = 0xffffffff80478758`,
   `descr = "processes with uid 0 have privilege"` (all read out of the image at the FreeBSD 11
   `struct sysctl_oid` offsets, which all line up).
   **It lives in `.bss` (above the file-backed end `0xffffffff82f71c28`) and the entire kernel
   contains exactly one code reference to it — the read in `priv_check_cred`; no store anywhere.**
   ⇒ its boot value is **0** unless something writes it through `oid_arg1` generically, i.e. the
   `CTLFLAG_TUN` fetch from a loader kenv at `sysctl_register_oid` time, or a userland
   `sysctl security.bsd.suser_enabled=1`. Neither produces a direct xref, so static analysis cannot
   settle it: **`[RUNTIME-LEAK]` read `0xffffffff83f37bc0 + slide` with kread32 — one extra slot.**
   If it reads 0, the generic "`cr_uid == 0` ⇒ privilege" shortcut at `0xffffffff80d078ad` is dead
   code and *being root buys nothing through `priv_check`*.
3. If the shortcut is dead (or the priv is not reached through it), the privilege goes through the
   per-priv jump table at `0xffffffff81b14c08` (indexed by `priv − 2`). For `priv = 0x2a7`, the entry
   resolves to `0xffffffff80d078d8`:

   ```asm
   mov  rdi, r14
   call sub_FFFFFFFF80811680      ; caps[0] bit 62
   cmp  ecx, 1
   jne  .deny
   -> granted
   ```

**So `sys_ptrace`'s privilege check is satisfied either way with what we already hold:** if
`suser_enabled != 0` the `cr_uid == 0` shortcut grants it (we are uid 0), and if `suser_enabled == 0`
the per-priv case grants it on `caps[0]` bit 62 (probe714 already sets it). Both branches are green.
That is why we can plan on a process-hijack loader without further credential work for the `ptrace`
entry itself. (`elfldr` swaps `authid` to `0x4800000000010003` around each `ptrace` call instead;
different route to the same gate.) What `ptrace` *additionally* needs is for the **target** to be
debuggable, which is governed by the `sec_flags`/`qa_flags`/`utoken` triad — i.e. exactly the
`enable_debug_mode()` patch of Part A. The qa bits map to concrete gates:

| elfldr bit | gate function | consumers |
|---|---|---|
| `qa_flags[1] & 0x01` | `sub_FFFFFFFF807AE070` | `sub_FFFFFFFF80811F80`, which is called from `sys[59] execve`, `sys[612]`, `sys[374]`, `sys[456]`, `sys[535]`, `sys[563-566]`, `sys[603]`, `sys[724]` |
| `qa_flags[1] & 0x02` | `sub_FFFFFFFF807ADEE0` | `sub_FFFFFFFF80812030` → `sys[59] execve`, `sys[55]`, `sys[586]`, `sys[705]`, … (53 sites) |
| `qa_flags[2] & 0x01` | `…807AE2A0 / …AE310 / …AE380 / …AEA10 / …AEB60` | |
| `qa_flags[0] & 0x10` | `sub_FFFFFFFF807ADCB0` | `sys[533]`, `sys[534]`, `sys[612]` fallbacks |
| `utoken[0] & 0x02` | `sub_FFFFFFFF807AEA80` | same fallbacks |
| `utoken[0] & 0x01` | `sub_FFFFFFFF807AE000`, `…ADF50` | |

`sec_flags |= 0x14` is what makes the `qa_flags` (bit 2) and `utoken` (bit 4) blobs consulted at all —
without it every one of those gates returns 0 unconditionally.

## B.5 What we explicitly do **not** need to patch

* **`sysent`** — RO segment; and unnecessary, because `jitshm` already yields RWX.
* **`.text`** — HV RX. (Note for completeness: the §A.4 redirection trick could in principle point a
  `.text` PTE at an attacker-filled frame, since ordinary DRAM is RWX in the NPT and the guest PTE
  decides X. That would be kernel code execution. **Unverified and high-risk** `[INFERENCE]`; nothing
  in the ELF-loader plan requires it, and it should not be attempted before the loader exists.)
* **SELF/dynlib authentication** — only needed to load *signed-format* modules. A self-contained
  static PIE payload that we relocate ourselves (`R_X86_64_RELATIVE` only, as `elfldr.c` does) never
  touches that path.
* **`vm_map_protect` / mmap W^X** — bypassed by the `jitshm` RX + RW alias pair.

## B.6 Milestones, smallest first

| # | Milestone | Kind | Done when |
|---|---|---|---|
| **M0** | kernel R/W, uid 0, `caps[0]` bit 62, `sec/qa/utoken/target_id` patched | ✅ already achieved | `rootOk=1`, `readMatch=1`, ★Debug Settings visible |
| **M1** | Gate map: which bits gate `jitshm`, `ptrace`, `execve` | ✅ static, this document | — |
| **M2** | Leak `ucred+0x68..0x6f`, `ucred+0x80..0x87`, and `suser_enabled` (`0xffffffff83f37bc0`) | runtime, 3 extra read slots | know whether `caps[1]` bits 61/62 and attr `0x80` are already set, and which `priv_check` branch is live |
| **M3** | Set `ucred+0x6f \|= 0x60` and `ucred+0x82 \|= 0x80`; read back | runtime, 2 extra kwrite8 slots | verified read-back |
| **M4** | `sysent[533] jitshm_create(0, 0x4000, 0x7)` from the existing ROP syscall harness | runtime | retval ≥ 0 (not 1=EPERM / 0x16=EINVAL / 0xC=ENOMEM) |
| **M5** | `mmap(NULL,0x4000,R\|X,MAP_SHARED,jitfd,0)` + `jitshm_alias(jitfd,R\|W)` + `mmap` the alias; write `mov eax,0x41414141; ret` through RW, call through RX | runtime | the ROP chain returns `0x41414141` — **first unsigned code execution** |
| **M6** | Minimal in-process ELF loader (PT_LOAD mapping + `R_X86_64_RELATIVE`), payload runs inside WebContent | runtime + host tooling | payload beacons back over the existing host channel |
| **M7** | Persistence, cheap route: patch the Shell process's `ucred` and check ★Debug Settings without `sec_flags` (§A.3 variant) | runtime, 1 kwrite8 | menu visible with the flags page untouched |
| **M8** | Persistence, robust route: donor-frame remap (§A.5) with the zero-check protocol | runtime, small probe714 diff | `readMatch=1`, donor still pristine after a game launch, patch survives WebContent exit |
| **M9** | Process hijack: `ptrace` (syscall 26) attach to a long-lived daemon, inject a loader stub, run payloads there | runtime | payload alive after the User's Guide is closed |
| **M10** | Payload server (listening socket, `/dev/klog` stdout) in the hijacked process; re-apply M8 from there with a donor page the daemon owns | runtime | console stays patched across WebContent restarts |

M1 is pure static RE (done). M2–M5 need only on-console leaks and are each a handful of extra slots
in the existing probe — they are the highest value-per-risk steps in this whole document. M6 onward
is ordinary payload engineering.

## B.7 Adapting the public `elfldr` design to our entry

`ps5-payload-dev/elfldr` (John Törnblom) is the reference implementation and its structure maps
cleanly onto what we have (source read directly for this document):

* `main.c :enable_debug_mode()` — **identical flag edits to probe714** (`target_id=0x82`,
  `utok|=0x01`, `sec|=0x14`, `qa[1]|=0x03`, `qa[2]|=0x01`). Our Part A is literally "make this
  stick". Their comment — *"Flip kernel flags to enable ptrace syscalls"* — independently confirms
  the §B.4 reading that these flags gate debuggability.
* `main.c :main()` — backs up `rootdir` / `ucred.caps` / `ucred.authid`, raises privileges, finds
  `SceRedisServer` by name, `pt_attach()`es it, `elfldr_exec()`s a bootstrap ELF inside it, then
  **restores its own credentials**. The restore discipline matters for us too: leaving an elevated
  `ucred` on a system process is a good way to destabilise the console.
* `pt.c` — wraps every `ptrace` call in `kernel_set_ucred_authid(mypid, 0x4800000000010003)` /
  restore. We can use `caps[0]` bit 62 instead (§B.4), which we already hold; keep the authid route
  as the fallback if `prison_priv_check` bites.
* `elfldr.c` — plain ELF64 sanity check, `PT_LOAD` mapping, relocation, entry jump. Nothing
  PS5-specific beyond the mapping call, which on our side is the `jitshm` RX/RW alias pair.
* Daemon listens on TCP 9021 for payloads.

Differences to plan for: their chain enters from a full userland jailbreak with libc and
`kernel_*` helpers available; ours enters from a sandboxed WebContent with a ROP syscall harness and
no libc. So M5/M6 must build the ELF loader *as the payload itself* (a static PIE blob written into
the JIT RW alias by the harness) rather than as a C program calling `mmap`. Everything after M9 can
reuse the public design verbatim, because by then we are running real code in a real process.

---

## Summary of verdicts

* **Why the patch is WebContent-local:** not the PTE (that lives in a kernel page-table page and is
  already persistent) — the *frame*. `S`'s PTE points at the physical page behind WebContent's
  `P714_COPY`, which `vm_object_terminate` returns to the free list at process exit. The resulting
  state is not "reverted", it is "aliasing a recycled page", which is worse.
* **Best fix:** repoint `S`'s PTE at a kernel-owned frame. Ranked: **(1)** a dead kernel `.bss` page
  (`0xffffffff83f20000`, candidate region `0xffffffff83f04bb0–0xffffffff83f37bb0`, zero xrefs in the
  entire image) behind a mandatory runtime all-zero + stability check; **(2)** a deliberately leaked
  wired kernel-heap frame (stronger, more surgery); **(3)** named shm — rejected, pageable.
* **Option (b):** impossible for the global flags (no pointer, no cache, code in RX). Viable and
  *cheapest of all* in its per-process form: the same gates short-circuit on `ucred.caps`, so patching
  a long-lived Shell process's `ucred` may reproduce the effect with one byte and no PTE work — test
  this before building (a).
* **Option (c):** HV out of scope; (a) dominates. The exploitable asymmetry is that the HV protects
  kernel image pages but not kernel page tables.
* **ELF loader:** no kernel patch is required. `sys_jitshm_create`/`alias` (533/534) are the
  sanctioned RWX path and are gated solely on `ucred.caps[1]` bits 61/62 plus `ucred+0x82 & 0x80`;
  `sys_ptrace`'s `priv_check(679)` passes on either branch of `priv_check_cred` with what we already
  hold (uid 0, or `ucred.caps[0]` bit 62). Note that `security.bsd.suser_enabled`
  (`0xffffffff83f37bc0`) is `.bss` with no store anywhere in the kernel, so the uid-0 shortcut may
  well be dead on retail — read it once to find out. **Two one-byte writes stand between the current
  state and unsigned code execution.**
* **Reboot:** out of reach without breaking the bootchain. Say so and move on.
