# Finding 6 — path (a) re-audit under the "readable reclaim" model (2026-12-02)

Static, read-only, authorized Sony HackerOne audit. Addresses are **unslid link addresses**,
base `0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. Disassembled with capstone 5.x
directly against `14.22/kernel.elf` (the window below was dumped and verified in this pass);
13.60 parity per F1/F2.

## Why this pass
After the ioctl holder surface closed (getter-A2 reader DEAD; sce_zlib H2 + gc/6-device I1/I2
holder DEAD) path (B)'s arbitrary read has no reclaim carrier. The question put here: does
**path (a)** (single-free fast path, confirmed and repeatable at ≤17 live) give a usable
primitive under a *weaker* reclaim model — an object that is merely **readable**, with **no
content control**? Answer below, from the actual instructions.

## Verified post-unlock sequence (success path, E = r15 = the 0x840 EOP chunk)

```
808a1008  call 808a13d0            ; spin_unlock  -> FREE WINDOW opens (a racing destroy frees E here)
808a100d  mov  qword [r15+0x28], 0x170        ; WRITE E+0x28
808a1015  lea  rsi, [r15+0x18]                ; &E+0x18 ─┐ write targets handed to the allocator
808a1019  lea  rdx, [r15+0x20]                ; &E+0x20 ─┘
808a1022  mov  rdi, [r14+0x18]                ; ctx (per-open), NOT E
808a1026  call 80a74680 -> dce_alloc_eop (80e1c5xx)
            80e1c5b1  mov rbx,[rdi]           ; rbx = comm base (DMAP)         (reads CTX only)
            80e1c5c6  add r13,[rdi+8]         ; r13 = GPU VA base + idx<<9     (reads CTX only)
            80e1c5cd  call 80460c20           ; bzero(slot=rbx, 0x200)  -> comm SLOT, not E
            80e1c5d6  mov [r15], r13          ; WRITE E+0x18 = GPU VA   (r15 here = &E+0x18)
            80e1c5d9  mov [rax], rbx          ; WRITE E+0x20 = DMAP ptr (rax = &E+0x20)
            80e1c5de  mov byte [r14+r12+0x14], 1   ; pool busy byte (ctx), not E
808a102b  test eax,eax ; je 808a11a2         ; success (alloc ok at <=17 live)
808a11a2  mov  rax,[r15+0x18] ; [r13+8]  = rax   ; copyout arg+0x08 = E+0x18 (GPU VA)
808a11ac  mov  rax,[r15+0x28] ; [r13+0x10]= rax   ; copyout arg+0x10 = E+0x28 (0x170)
```

Chunk layout (both kernels): `+0x08` softc · `+0x10` id · `+0x18` GPU VA · `+0x20` **DMAP ptr**
· `+0x28` size `0x170` · `+0x830` sub-object · `+0x838` list-next.

## Result 1 — path (a) is content-free (confirmed)
On the success path the creator **only writes** `E+0x18/+0x20/+0x28` and **reads back**
`E+0x18/+0x28`; it never dereferences any field of `E` as a pointer. `dce_alloc_eop` reads only
the ctx (`[rdi]`, `[rdi+8]`) and writes through the caller-passed `&E+0x18`/`&E+0x20`; its
`bzero` targets the comm **slot**, not `E`. The sole code that derefs `E+0x838` (the list-walk
at `808a1053` / `808a1133`) is the **alloc-failure** branch, which at ≤17 live never executes.

**⇒ The reclaim object may hold ARBITRARY content.** No forged `+0x830` SUB, no benign-value
constraints, no crash-avoidance. This is strictly simpler than path (B)'s holder requirement.

## Result 2 — path (a) is a LEAK + fixed WRITE, not an arbitrary read
- The DMAP kernel pointer is written at **`E+0x20`**, but the create's own copyout returns only
  `E+0x18` (GPU VA — a known `0xc80004000 + idx*0x200`) and `E+0x28` (`0x170`). **`+0x20` is
  never handed back to userland by the create path.** Reading it requires a reclaim object with
  its own read API covering offset `+0x20`.
- The written pointer **value is fixed** (the comm-slot direct-map address), **not
  attacker-chosen**. So you cannot turn a "{pointer@+0x20, length@+0x28} descriptor" victim's
  getter into an *arbitrary* read — it would copy from the comm slot, not from memory you pick.
- Net primitive from path (a): **(i)** a DMAP/physmap **info-leak** (read `+0x20` of a reclaim
  object), and **(ii)** a reliable **UAF write** of `{GPU VA, DMAP ptr, 0x170}` into a freed
  4096-zone chunk at fixed offsets `+0x18/+0x20/+0x28`. **Not** the arbitrary read that lived in
  path (B).

## Minimal reclaim-object spec (for the leak, result 2-i)
1. **Zone:** `malloc(size, M_*)` with `size ∈ [2049, 4096]` → the general **4096 kmemzone**
   (0x840 = 2112 B lands here). UMA cluster/mbuf zones (2K mcl, 4K jumbo) do **not** alias this
   bucket and are useless as reclaim.
2. **Readback:** a userland path that returns ≥ `0x28` bytes of the object (so offset `+0x20` is
   visible). Offset-0 readback of a ≥0x28-byte buffer suffices — read index `+0x20` of the result.
3. **Survival:** must tolerate the three 8-byte writes at `+0x18/+0x20/+0x28` between reclaim and
   read without the kernel faulting on the object itself (object-specific).
4. **Persistence:** stay allocated from the reclaim (inside the `808a1008→808a11b0` preemption
   gap) until the read syscall. **No content control required.**

**Correction to F2 §line-388:** its suggested `setsockopt IPV6_RTHDR` reclaim is **zone-wrong**
— RTHDR caps at 2040 B = the **2048** zone (per G2) — and IPv6 ext-headers are `priv_check`
(0x1f9)-gated anyway. Any path-(a) reclaim must be a **4096 general-kmem** allocation.

## Strategic consequence
"Reframe onto path (a)" as a route to a **read primitive** does not reach an arbitrary read: the
read lived in path (B), gated on the (now-exhausted) holder. Path (a) is real and reliable but
its products are a **DMAP info-leak** and a **fixed-value UAF write**. Two forward options, both
distinct from "another read":
- **(α) Leak:** pursue a 4096-general-kmem readable reclaim object → DMAP/physmap KASLR leak to
  complement Finding 12 (which already leaks text KASLR + canary). Additive only if the physmap
  base is not already derivable from F12.
- **(β) Write:** treat path (a)'s UAF write as a **write primitive** — reclaim with a victim
  object whose `+0x18/+0x20/+0x28` are security-relevant, corrupting it with a known kernel
  pointer + `0x170`. A controlled write generally bootstraps R/W more directly than a relative
  read, and may be the stronger lead — but it is a write-oriented exploitation strategy, not the
  read we set out to find.

Both (α) and (β) still bottleneck on the same scarce ingredient — a sandbox-reachable **4096
general-kmem** object (readable for α, or a useful victim for β). ioctl (M_IOCTLOPS) and
setsockopt (M_TEMP) are both surveyed and closed; the open search is other general-`malloc`
sites in the sandbox syscall surface.
