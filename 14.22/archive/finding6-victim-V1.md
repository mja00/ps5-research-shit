# Finding 6 path (a) strategy β — victim-struct hunt (V1)

2026-12-03 · Static, read-only, authorized Sony HackerOne audit. Disassembled with
capstone 5.x / pyelftools **directly against `14.22/kernel.elf`** (primary) and
`13.60/kernel.elf` (cross-check). Addresses are **unslid link addresses**, base
`0xffffffff80210000`; short `0x80…` = `0xffffffff80…`. Ghidra was not used.

## Question put here
β needs a **victim struct** satisfying ALL of:
1. general `malloc(size, M_*)` with `size ∈ [2049,4096]` (the 4096 kmemzone, same bucket as
   the 0x840 EOP) — not a UMA cluster/mbuf zone;
2. **allocatable from the WebKit sandbox** (a reachable side effect of a sandbox syscall),
   excluding the already-closed ioctl `M_IOCTLOPS` copyin and setsockopt `M_TEMP` option buffers;
3. a pointer at **+0x20** that the kernel later **dereferences as a function/ops pointer**
   (indirect `call`/`jmp` reaching +0x20, directly or via a one-hop ops table) — the control-flow
   sink that β's `+0x20 ← DMAP(comm slot)` write would hijack.

## Verdict (up front)
**No victim satisfies all three.** Two independent walls stop β-as-PC-control on 14.22, and
either alone is fatal:

- **Binding constraint = #2 (reachability).** Every fixed-layout general-`malloc`
  2049–4096 struct that installs a **pointer at +0x20** belongs to a **storage / USB /
  filesystem-mount / swap** subsystem that the WebKit sandbox cannot drive. The
  sandbox-plausible allocations in this bucket are `M_TEMP` scratch buffers and
  credential/`appmgr` objects whose +0x20 is **not** a function/ops pointer.
- **Independent wall = #3 is defeated by CFI + W^X even where a +0x20 sink exists.** The
  14.22 (and 13.60) kernels ship **Clang forward-edge CFI**: ~6.4k indirect-call range
  checks. Every ops-table +0x20 dispatch I sampled is CFI-guarded, so a forged
  ops pointer in the comm slot yields at most a **CFI-legal call** (COOP-style), not
  arbitrary PC. The only **unguarded** +0x20 indirect branches are two *direct*
  `call [reg+0x20]` sites, and those call the raw +0x20 value **as code** — β writes a
  **DMAP data pointer** there, which is non-executable (W^X) ⇒ fault, not control.

Details, evidence and the ranked closest-candidates below.

---

## 1. Exemplar / allocator shape (confirmed)
- General malloc wrapper: `0x80e34bd0` (`malloc(size=rdi, type=rsi, flags=edx)`); public
  trampoline `0x80e1c6e0 → jmp 0x80e34bd0`. free trampoline `0x80e1c6f0 → jmp 0x80e34e80`.
- EOP allocation: **`0x808a0f55`** `call 0x80e1c6e0`, `edi=0x840` (2112 B, 4096 zone),
  `edx=0x102` = M_WAITOK|M_ZERO, type id 0x13. Bzeroed at `0x808a0f65`. Freed via the
  size-tagged free at `0x808a1341` (`edx=0x840`). The 0x18 sub-object (`0x808a0f8a`,
  `edi=0x18`) is a different bucket. Matches `finding6-path-a-reaudit.md`.

## 2. Indirect-call sink universe for +0x20 (whole kernel)
Reliable resyncing linear sweep of the single executable PT_LOAD
(`0x80210000–0x80ef0000`, 5,351,212 insns):

- **`call [mem]` total in the entire kernel: 201.** Indirect calls are overwhelmingly
  `call reg` after loading the pointer — the kernel is CFI-instrumented (see §3).
- **Register-indirect calls whose target is sliced back to a `[base+0x20]` load: 88.**
  (file `/tmp/pa_check/slice20.txt`.) These are the real +0x20 control-flow sinks
  (one-hop `mov rax,[obj+0x20]; call [rax+k]` and two-hop variants).
- **Direct `call qword [reg+0x20]`: exactly 2** — `0x806a776f` (`call [r13+0x20]`) and
  `0x80dc5808` (`call [rdx+0x20]`). (`0x80cfc9b4`, `0x80dbda95`, the `jmp ptr [rax+0x20]`
  lines were byte-scan misdecodes, confirmed by aligned disasm.)

## 3. Wall A — forward-edge CFI guards the ops-table sinks
Every register-indirect +0x20 sink sampled carries the Clang CFI idiom immediately before
the call: `lea <tablebase>[rip]; sub <tgt>; ror <tgt>,3; cmp <tgt>,<count>; ja <bail>`.
Exact evidence (14.22):

```
804cc17e  lea rax,[rip-0x56675]; sub rax,r15; ror rax,3; cmp rax,6;     ja ..; 804cc192 call r15
8055fa08  lea rax,[rip-0xf7167]; sub rax,rbx; ror rax,3; cmp rax,0x703; ja ..; 8055fa25 call rbx
804f149c  ror rcx,3; cmp rcx,0x3a5; ja ..;   804f14af call r14
805296f1  ror rax,3; cmp rax,0x703; ja ..;   80529700 call r15
805fbd0d  ror r12,3; cmp r12,4;     ja ..;   805fbd22 call rbx
8061ce83  ror rax,3; cmp rax,0x703; ja ..;   8061ce93 call r14
80650582  ror rax,3; cmp rax,0x8ca; ja ..;   80650592 call r14
806a819c  ror rax,3; cmp rax,0xf;   ja ..;   806a81b2 call r13
80751543  ror rax,3; cmp rax,0x72;  ja ..;   80751555 call r14
80817731  ror rax,3; cmp rax,0xa1;  ja ..;   80817741 call r12
808355c5  ror rax,3; cmp rax,1;     ja ..;   808355d9 call ...
```

The check forces the called value to be one of `count+1` consecutive 8-byte-aligned
entries of a fixed function table. In β's two-hop case the attacker controls
`[comm_slot+k]` and therefore the called value fully — but it must still land inside that
table, so β buys a **type-confusion / counterfeit-object call to a whitelisted function**,
**not** arbitrary PC. Build-wide: the `ror r64,3` CFI idiom occurs **6461× in 14.22** and
**6436× in 13.60** — the scheme is present and parity-stable in both images.

## 4. Wall B — the two unguarded +0x20 sinks need a code pointer
`0x806a776f call [r13+0x20]` and `0x80dc5808 call [rdx+0x20]` have **no CFI range check**
(confirmed by aligned disasm of the preceding bytes). But they call `*(obj+0x20)` **as
code**. β's write deposits `DMAP(comm slot)` — a direct-map **data** address — at +0x20.
The direct map is W^X / NX, so the call faults. Useful only if the comm-slot page were
kernel-executable, which it is not. (Both are also not obviously sandbox-reachable; moot.)

## 5. Wall C / binding constraint — reachability of the +0x20-pointer structs
All 45 fixed-immediate general-`malloc` sites with `edi ∈ [0x801,0x1000]` were enumerated
(file `/tmp/pa_check/malloc_sites.txt`) and their `M_*` type names resolved:

| size | site | type | +0x20 at init | sandbox-reachable? |
|---|---|---|---|---|
| 0x898 | 0x80ed902b | **UDF temp** | ptr `lea [r15+0xd0]` (sub-obj) | no — UDF FS mount |
| 0x998 | 0x80e6d4ce | **USB** | self-ptr `rbx`; +0x10/+0x38 code ptrs | no — USB attach |
| 0x9a0 | 0x80778e0e | **pfs_mount** | owner back-ptr `r13` | no — PFS mount (priv) |
| 0x9f8 | 0x806fb3eb | **swapdev** | sub-obj from `0x80adef80` | no — swap/admin |
| 0x9a0 | 0x80c4caf4 | ps5_pfs_mount | — | no — PFS mount |
| 0x800–0x1000 | nvme×3, m2storage×3 | nvme / m2storage | — | no — NVMe/SSD driver |
| 0x1000 | 0x80525a61 | pupupdater | — | no — firmware updater |
| 0x800/0x1000 | regmgr×5 | regmgr | — | no — system registry mgr |
| 0xf20/… | madt_table, a53mmheap, a53io | ACPI / secure-proc | — | no — boot / SP |
| 0xcc8 | 0x805af74d | IpFw/IpAcct | — | no — ipfw (priv) |
| 0x800–0x1000 | temp×7 | **M_TEMP** (other sites) | none (scratch) | maybe — but no +0x20 ptr |
| 0xa00×2 | 0x80588169/0x805880f2 | ucobj | **immediates** (-1, 0) | maybe — but +0x20 not a ptr |
| 0xa00 | 0x80c17a1b | appmgr | — | dubious; no +0x20 ptr seen |
| others | kobj, g_notification, devbuf×2, subproc, acl | newbus/GEOM/dev/VFS | — | no |

The **only** sites that install a **pointer** at +0x20 near allocation are the four at the
top — UDF / USB / pfs / swap — none of which the WebKit sandbox can allocate (they require
a filesystem mount, USB enumeration, or swap/admin action). The sandbox-plausible entries
(`M_TEMP` scratch, `ucobj`, `appmgr`) either carry **no** +0x20 pointer or write an
**immediate** there, failing #3. Hence #2∩#3 is empty.

## 6. Ranked closest candidates (none qualifies — failing constraint named)
1. **USB object — `0x80e6d4ce` (0x998, M_WAITOK, flags 0x8102).** Richest layout: locks
   (`sx_init`/`mtx_init`), **code pointers at +0x10 and +0x38**, **self-pointer at +0x20**
   (`mov [rbx+0x20],rbx` @ `0x80e6d559`). If reachable, the self-ptr-at-+0x20 pattern is
   exactly a β target (`[obj+0x20]→DMAP`, later `call [[obj+0x20]+k]`). **Fails #2** (USB
   attach, not a sandbox syscall) — and any such call is CFI-guarded (#3/Wall A).
2. **pfs_mount — `0x80778e0e` (0x9a0).** +0x20 = owner back-pointer (`mov [r12+0x20],r13`);
   dispatch through the owner is plausible. **Fails #2** (PFS mount is privileged).
3. **UDF temp — `0x80ed902b` (0x898).** +0x20 = pointer into a sibling struct. **Fails #2**
   (UDF filesystem mount).
4. **swapdev — `0x806fb3eb` (0x9f8).** +0x20 = freshly-allocated sub-object that itself
   holds code pointers (+0x20/+0x58). **Fails #2** (swap configuration / admin).

## 7. Stability & caveats
- **13.60 ↔ 14.22:** the allocator shape, the CFI scheme (§3 counts), and the subsystem
  mix are build-stable; CFI is present in both images. Individual site RVAs differ between
  builds (relink), so any address above is 14.22-specific unless rechecked.
- **Console is 14.00, no 14.00 kernel dump exists.** CFI is a compiler-wide property and is
  present in both 13.60 and 14.22, so it is overwhelmingly likely present on 14.00 as well,
  but the exact CFI table bounds and the per-site RVAs are **console-only unknowns**.
- **Method limits (do not over-read the negative):** (a) the +0x20-pointer screen used an
  ~80-instruction init-window with simple alias tracking, so a struct that stores its
  +0x20 ops pointer in a *separate* function is not captured — this cannot manufacture a
  sandbox-reachable candidate, but means §5's "+0x20 pointer" column is a lower bound.
  (b) Register-sized (non-immediate) mallocs were deliberately excluded: they are
  length-controlled scratch/copyin buffers (the already-closed `M_IOCTLOPS`/`M_TEMP`
  surfaces), not fixed-layout structs with a +0x20 ops pointer. (c) Device-*create* ioctl
  handlers on sandbox-accessible devices (the EOP exemplar and the gc/6-device set already
  swept DEAD for path-B read in `finding6-holder-I1/I2`): the EOP's own +0x20 is the
  content-free DMAP field (never called), and no device-create object appears among the
  four +0x20-pointer writers, so none installs a called +0x20 pointer — stated with that
  hedge rather than proven per-device.

## 8. Consequence for β
β's `{GPU VA, DMAP(comm slot), 0x170}` UAF write into a 4096-zone chunk remains real, but as
a **PC-control** primitive via a +0x20 ops hijack it is blocked on 14.22 by (i) no
sandbox-reachable victim with a +0x20 function/ops pointer and (ii) forward-edge CFI + W^X
over the sinks that do exist. The productive reframings are **not** "+0x20 → arbitrary PC":
- treat +0x20 (and the +0x18 pointer / +0x28 length write) against a victim whose fields are
  **data** security-invariants (e.g. a length, a bounds pointer, a refcount/flags word) —
  a corruption-of-invariant route that does not pass through a CFI-guarded indirect call;
- or pursue the DMAP info-leak (α) to complement Finding 12.
Both still require the same missing ingredient — a sandbox-reachable 4096-general-kmem
object — so the reachability search (§5) is the gating work, now narrowed: the fixed-size
bucket is exhausted of sandbox-reachable structural victims; any remaining hope is a
length-controlled sandbox malloc landing a *forgeable* data field at +0x18/+0x20/+0x28.
```
Artifacts: /tmp/pa_check/{scan_calls.py,slice20.py,sweep.py,cfi_check.py,alltypes.py,initfields.py}
           /tmp/pa_check/{malloc_sites.txt,slice20.txt}
```
