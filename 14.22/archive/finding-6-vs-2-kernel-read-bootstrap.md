# First kernel-READ bootstrap: Finding 6 vs Finding 2

2026-12-02 · Static evaluation for the 14.00 first-kernel-read keystone (Sony HackerOne audit). Read-only; addresses are unslid link addresses (base `0xffffffff80210000`). Verified against `14.22/kernel.elf`, `13.60/kernel.elf`, and the 13.60 live RAM capture.

> **CORRECTION (2026-12-02, later).** Two independent decomp agents + a direct read of the `kmemzones[]` table (byte-identical 13.60/14.22) corrected this report's malloc-bucket claims:
> - **Malloc buckets are pure powers of two** — `kz_size[] = 14,30,62,126,254,510,1022,2046,4094,8190,…` (each `2ⁿ−2`). **There is no 768 or 1536 malloc bucket** (those strings are separate *UMA* zones). The 0x840 EOP → the **4096** zone, confirmed; the 0x18 sub-obj → **32**.
> - **The "2048" zone's cutoff is `kz_size`=2046**, and nothing sits between 2048 and 4096. So a `malloc` of **2047–4094** also lands in the 4096 zone. Whether a *sandbox-reachable* IPv6 option can produce such an alloc (RTHDR is non-priv; DSTOPTS/HOPOPTS are priv-gated via `0x1f9`, which WebKit can't pass) is unresolved statically and is being settled **on-console** (free an EOP, spray `setsockopt`, detect alias).
> - **The §2/§5 `getsockopt(IPV6_PKTOPTIONS)` "forge (ptr,len)" model is wrong**: that getter copies the option buffer **verbatim** (no embedded pointer deref). The pointer-deref read gadget lives in the separate `ip6_pktopts` struct (`malloc 0xd0` → 256 zone), not fed by F6. So IPv6-over-EOP, if the bucket aliases, is a **controlled-content reclaim / write-over-EOP** primitive (fake the EOP's fields for dce to use), not a one-shot read getter. See `finding6-ipv6-getter-analysis.md` and `finding6-alloc-eop-and-steering.md`.

## VERDICT (conclusion first)

**Finding 6 (/dev/dce EOP create/destroy race) is the better first kernel-read bootstrap, and it is not close.** The deciding fact is settleable statically and confirmed in both kernels:

- **F6 frees into the shared general-purpose kmem malloc zones** — the 0x840 (2112-byte) EOP lands in the **"4096" bucket** and the 0x18 sub-object in the **"32" bucket**. Both are sprayed by hundreds of unrelated allocation types, so the freed chunk **can be reclaimed by a user-content-controlled object that has a read-back getter** — the necessary condition for turning a heap UAF into a kernel read. The allocator is plain `malloc(9)`/`free(9)` (the wrappers at `0x80e1c6e0`/`0x80e1c6f0` are one-instruction trampolines: `jmp 0x80e34bd0` / `jmp 0x80e34e80`), and PS5's kmem buckets are `16/32/64/128/256/512/768/1024/1536/2048/4096/8192` (from the 13.60 live dump) — so 2112 → **4096**, 24 → **32**.
- **F2 frees into the dedicated "socket" zone.** A won race can *only* ever reclaim with **another `struct socket`**, whose contents you don't control. It yields a fixed 2-byte write (`so_error = 0xa5`) plus a sockbuf-processing indirect call on reused memory — **not** a controllable `(pointer, length)` read-back. There is no in-zone getter object. Converting it to a read needs a cross-cache reuse that the audit already searched for and did not find.

F6 is the only one of the two that even admits a controllable-reclaim → kernel-read construction from stable ingredients. It also has the better reachability evidence (on-console `stat("/dev/dce")` → PRESENT; F2's `netcontrol` path is only "likely reachable") and needs **no 14.00 text RVAs** for trigger, reclaim, or read.

**Honesty caveat carried throughout:** F6's UAF *write* plants kernel-chosen values (a GPU VA, a DMAP pointer, the constant `0x170`), not attacker-chosen ones. The plain single-free UAF therefore does *not* by itself aim a read. The arbitrary read is built on F6's **double-free / dup-alloc** variant (§5), which is the part that needs on-console confirmation.

---

## 1. Per finding: UAF'd object, zone, free path, race window

### Finding 6 — confirmed at `0x808a0ee0` (14.22) and byte-identically at `0x808a49f0` (13.60)

**Object layout** (EOP entry, 0x840 bytes; all offsets confirmed in disassembly, identical in both kernels):

| off | field | set by |
|---|---|---|
| +0x08 | back-pointer to softc/ctx (`r14`) | create, under lock |
| +0x10 | caller-chosen 6-bit id (`ebx` = `bextr(cmdword, 0x608)`) | create, under lock |
| +0x18 | GPU VA | `dce_alloc_eop` (`0x80a74680`), **after unlock** |
| +0x20 | kernel DMAP pointer | `dce_alloc_eop`, **after unlock** |
| +0x28 | size = `0x170` | create, **after unlock** |
| +0x830 | pointer to a separate 0x18-byte sub-object | create, under lock |
| +0x838 | list `next` | create, under lock |

List head is `softc+0x68`. Key quoted sequence (14.22):

```asm
808a0ff9: mov rax,[r14+0x68]            ; publish under spin lock
808a0ffd: mov [r15+0x838],rax           ; entry->next = head
808a1004: mov [r14+0x68],r15            ; head = entry
808a1008: call 0x808a13d0               ; >>> spin_unlock <<<
808a100d: mov qword [r15+0x28],0x170    ; size written AFTER unlock
808a1015: lea rsi,[r15+0x18]
808a1019: lea rdx,[r15+0x20]
808a101d: mov ecx,0x170
808a1022: mov rdi,[r14+0x18]
808a1026: call 0x80a74680               ; dce_alloc_eop -> writes +0x18,+0x20 (can sleep)
```

**Free path** (destroy, cmd word 1, same id → `0x808a12eb`): under the spin lock it unlinks (`[rcx+0x838] = [entry+0x838]`), unlocks (`0x808a13d0`), calls `dce_free_eop` (`0x80a74740`), then frees **both** allocations via `free` (`0x80e1c6f0`): the 0x18 sub-object at `[entry+0x830]` and the 0x840 entry itself. It never waits for an in-progress create.

**Race window:** between the create's `spin_unlock` at `0x808a1008` and its writes at `0x808a100d`/`0x808a1026`. It is **wide** — the first create per open runs `0x80e1c170` (copyout + `gvmsw` open), and `dce_alloc_eop` itself can sleep. Two threads sharing one `/dev/dce` fd, same id, suffice. Three outcomes: destroy wins (creator writes into freed memory, the UAF write); `dce_alloc_eop` fails and the creator re-walks a list its entry was unlinked from (NULL+0x838 → panic); or a third thread's create reused the chunk and the first creator frees a live object (**double-free**).

### Finding 2 — confirmed: setter `0x80738ef0`, reader `0x80b2ee90`, sofree `0x80710d90` (14.22; reader/`so_error` pattern identical in 13.60)

**Object:** `struct socket`, in the dedicated **"socket" UMA zone**. `uma_zcreate("socket", 0x568, NULL×4, align=7, flags=0x420)` confirmed at `0x80716780` (14.22). Relevant fields, **identical offsets in both kernels** (verified via the `so_error=0xa5` site and the ~100 `+0x448` accesses in both): partner at **so+0x448**, a paired 4-byte field at so+0x444, so_error at **so+0x76**, a per-socket mutex at **so+0xf0**, sockbuf at **so+0x88**, state/flag bytes at so+0x10/+0x12/+0x118, flag word at so+0x178.

**Free path:** `sofree` (`0x80710d90`) takes `partner_mtx` (`0xffffffff837c8128`) and clears the back-pointer before destroy:

```asm
80710eab: mov rax,[rbx+0x448]
80710eba: mov qword [rax+0x448],0        ; partner->partner = NULL
80710ecc: mov qword [r14+0x448],0        ; this->partner   = NULL
```

**Read (the bug), `0x80b2ee90`:**

```asm
80b2eea1: mov rbx,[rdi+0x448]            ; partner loaded under own sb lock only
80b2eec0: call 0x80b2ed20                ; sowakeup -> drops own lock, runs knotes/selwakeup/upcalls
80b2eef7: call 0x806cf8d0                ; mtx_lock(partner+0xf0)  <-- partner may be freed
80b2eeff: mov word [rbx+0x76],0xa5       ; so_error = 0xa5
80b2ef1d: jmp  0x80b2ed20                ; sowakeup(partner, partner+0x88)
```

**Race window:** between the `[so+0x448]` load and `mtx_lock(partner+0xf0)`, across a `sowakeup` that drops the socket lock and runs knote/selwakeup/upcall callbacks — also wide. The partner is unreferenced, so a concurrent close→`sofree` frees it inside the window.

---

## 2. Reclaim → readback candidates

### Finding 6 — reclaim is possible; read is via double-free/dup-alloc

The 0x840 EOP → **"4096" kmem bucket** (shared by every 2049–4096-byte `malloc`). The 0x18 sub-object → **"32" bucket** (one of the hottest zones). Both are freely sprayable with foreign, user-content-controlled objects — exactly what F2's zone forbids.

Because the UAF *write* values are kernel-chosen, the clean read uses the **double-free** outcome to get the chunk owned by two live allocations, then overlays a **getter object** whose internal `(ptr, len)` you forge and read back. Firmware-stable candidate getter classes reachable from the WebKit sandbox with generic syscalls:

- **IPv6 sticky/ancillary options in the 4096 bucket** — `setsockopt(IPV6_RTHDR / IPV6_2292PKTOPTIONS)` has `ip6_setpktopt` (`0x808419e0`) `malloc` a routing-header/dest-opt buffer with **fully user-controlled contents**; a sized routing header reaches the 2049–4096 range, and `getsockopt(IPV6_PKTOPTIONS)` copies the stored buffers back out. This gives controlled bytes *into the right bucket with a readback*; overlaying it on the dup-alloc'd EOP lets a forged `(ptr,len)` be copied out → kernel read.
- **The 0x18 sub-object (32 bucket)** is the easier lever: a tiny controlled object whose first qword is a kernel pointer dereffed by some getter. Many 32-byte structs qualify; the small size and traffic make reclaim reliable.

No single perfect gadget is asserted: the exact field-overlap that yields a one-shot `copyout(target, N)` depends on the 14.00 layout of whichever getter object is chosen, and that alignment is the thing to settle on-console (see §5).

### Finding 2 — no controllable reclaim exists

The socket zone is single-type. A won race reclaims with a fresh `struct socket` whose contents are not attacker-authored. The bug's "use" is `so_error=0xa5` (a fixed 2-byte write at +0x76) and `sowakeup(partner+0x88)` (treats reused memory as a sockbuf, running its `sb_sel`/knote/upcall machinery — a CFI-bounded indirect-call surface, not a read). **There is no in-zone object exposing a controllable `(ptr,len)` to a get path.** A kernel read would require cross-cache reuse of a freed socket slab by a getter object — not found by the audit and not constructible from stable offsets alone.

---

## 3. Offset stability (13.60 vs 14.22) and RVA dependence

- **Finding 6:** the entire create path is **byte-identical** across `0x808a0ee0` (14.22) and `0x808a49f0` (13.60) — same `0x840`/`0x18` sizes, same `+0x08/+0x10/+0x18/+0x20/+0x28/+0x830/+0x838` offsets, same `softc+0x68` head, same publish-unlock-then-init ordering. Only call targets differ. ⇒ trustworthy on 14.00.
- **Finding 2:** the partner field **so+0x448**, `so_error` **so+0x76**, mutex **so+0xf0**, sockbuf **so+0x88**, and flag words all appear identically in both kernels (verified via the `66 c7 43 76 a5 00` `so_error` write — 14 sites each — and ~99–100 `+0x448` accesses each). **Divergence to flag:** the socket *object size* differs — **0x588 in 13.60 vs 0x568 in 14.22** (the struct shrank by 0x20). The *relevant* offsets are below both and are stable, but the size change proves Sony edits this struct between releases, so on 14.00 **so+0x448 should still be re-confirmed** rather than assumed.
- **Neither finding's offsets are pure FreeBSD-11 ABI.** F6's are Sony dce-driver internals; F2's are Sony-added socket fields (upstream `struct socket` ends ~0x2d0, far below 0x448). Both are "stable" only in the interpolation sense the audit already uses (identical across the two versions on disk) — not an ABI guarantee.
- **14.00 text-RVA dependence:** none required for F6's trigger (`ioctl 0xc0588212`, ungated `/dev/dce` open), reclaim (generic `setsockopt`/`getsockopt`), or readback. The KASLR base is already known on 14.00, so even pointer-bearing steps don't force unknown RVAs. F2 likewise needs no RVAs to trigger, but has no read to build.

---

## 4. Finding 2 specifics: setter reachability and NOFREE

**Setter from a sandboxed app:** plausible but unconfirmed. `netcontrol(99)` cmd `0x20000024` reaches the setter at `0x80738ef0`; it resolves both fds via a `getsock` with rights mask `0x0200004000000000` (`0x807387d0`) and takes **no authid/capability check** — class 3 in the audit's taxonomy (Sony syscall, no cred gate). So it's gated only by whether the sandbox `nosys`-es `netcontrol`, which is the single item to probe on-console. It takes **no socket reference** before storing the raw pointers (stores at `0x80739029`/`0x8073903a` have no preceding refcount bump), which is exactly why the pointer goes stale.

**NOFREE — the finding's premise is wrong.** Flags `0x420` = **UMA_ZONE_MTXCLASS (0x20) | UMA_ZONE_MAXBUCKET (0x400)**; **UMA_ZONE_NOFREE (0x10) is clear.** (0x20 is MTXCLASS, not NOFREE as the finding guessed.) Consequences for reclaim:
- Either way, the zone is **dedicated/single-type**, so *in-zone* reclaim is socket-only and uncontrollable — the real obstacle.
- NOFREE being *absent* means empty socket slabs *can* be returned to the page layer, so cross-cache reuse by a controllable zone is at least *not categorically blocked* (it would be if NOFREE were set). So NOFREE's absence marginally **helps** a cross-cache attempt — but that attempt is the hard, unfound part, and the dedicated-zone property still **hinders** any straightforward reclaim.
- The `0x420` argument is certain from the `uma_zcreate` call; the bit decode is standard FreeBSD-11 `uma.h`. The live 13.60 keg walk did not cleanly confirm it (the UMA keg is not at the naive `zone+0x38`; the walk hit a string table), so on-console it's confirmable by reading `uk_flags` of the live socket keg.

---

## 5. The F6 read primitive, step by step, and what still needs a console

**Trigger → reclaim → read (all from stable ingredients; KASLR already known on 14.00):**

1. `open("/dev/dce")` (ungated; node confirmed present on-console). Share one fd across two threads.
2. **Thread A** issues create (`ioctl 0xc0588212`, cmd word 0) with a chosen 6-bit id; **Thread B** issues destroy (cmd word 1) with the same id. Loop to win the window between the create's unlock (`0x808a1008`) and its post-unlock writes, driving toward the **double-free** outcome (destroy frees; a third create reuses; first creator frees the live chunk) so the 0x840 chunk is owned twice.
3. Immediately **spray the "4096" bucket** with a user-content-controlled getter object (e.g. a sized `IPV6_RTHDR`/`IPV6_2292PKTOPTIONS` buffer) to reclaim the dup-owned chunk; use the second alias to forge the getter's internal `(ptr = target, len = N)`.
4. Invoke the getter's read path (`getsockopt(IPV6_PKTOPTIONS)`) → `copyout(target, N)` → **first kernel read**. Repeat to self-dump 14.00.

**Facts that still require on-console confirmation (cannot be settled statically):**
- Winning the create/destroy race on retail, and reliably steering it to the double-free rather than the NULL-deref panic.
- That the dup-alloc'd 0x840 chunk can be reclaimed by the chosen getter object *before* the slow creator's kernel-chosen writes clobber the forged `(ptr,len)` — i.e. field-overlap of the specific 14.00 getter vs offsets +0x18/+0x20/+0x28.
- `/dev/dce` full `open` (not just `stat`) succeeding from the WebKit sandbox (static analysis says the open handler is ungated; the on-console check so far is `stat` → PRESENT).

For **F2**, the only thing a console would add is a DoS confirmation (a won race locks a destroyed mutex at partner+0xf0 → likely panic) and the `uk_flags` read — neither advances a kernel read, which is why it is the weaker bootstrap.

---

**Bottom line:** pursue Finding 6. It is the only candidate whose freed object lives in a shared, sprayable zone, which is the precondition for a controllable reclaim and thus a kernel read; its offsets are byte-stable across the two kernels on disk; its entry point is the best-confirmed of the two; and nothing in the trigger/reclaim/read path depends on unknown 14.00 RVAs. Finding 2's dedicated, non-NOFREE socket zone caps it at a fixed 2-byte write plus a sockbuf-call surface — useful as a corruption/DoS or a later step, not as the first read.
