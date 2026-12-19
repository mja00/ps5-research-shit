# Finding 6 — how /dev/dce uses the EOP's fields after creation (field-use map for a kernel read)

2026-12-02 · Static RE only, read-only. Addresses are **unslid link addresses** (base `0xffffffff80210000`);
short `0x808a…` form = `0xffffffff808a…`. Verified with capstone 5.0.7 against `14.22/kernel.elf` and
`13.60/kernel.elf` only — the Ghidra project was not opened. No 14.00 image exists; 14.00 text RVAs are
unknown (console runs 14.00). "Byte-identical" below means the exact opcode bytes were found once in each
ELF (only call targets / rip-displacements differ).

## CONCLUSION (first)

**The read primitive is the QUERY op (op 2) ring read. Forge one field — `entry+0x830` (the sub-object
pointer) — point it at controlled bytes, and call `ioctl(fd, 0xc0588212, {op=2, id})`. Query turns a
controlled signed-32-bit index into a relative kernel read and copies 0x20 bytes of the target back to
userland.**

Mechanism (handler `0x808a0ee0`, query branch `0x808a10a8`; 13.60 handler `0x808a49f0`):

1. Lookup finds the EOP by id in `softc+0x68` (needs `entry+0x10 == id`).
2. `0x808a10e0  mov rcx, [rax+0x830]` — **dereferences the EOP's `+0x830` sub-object pointer (the field we forge)**.
3. Empty-check `[rcx+4]` vs `[rcx+8]`; if unequal, the ring-copy path runs.
4. Ring-copy (`0x808a12a2`): `idx = (int32)[rcx+8]` is **sign-extended**, `<<5`, then four qwords are loaded
   from `[rax + idx*0x20 + 0x30 .. +0x48]` where `rax = entry` (the chunk base), and copied out.

So the **read address = entry + 0x30 + (sign-extended idx)·0x20**, with `idx` a fully-controlled signed
32-bit value read from the forged sub-object. That is a ±~64 GiB relative read from the chunk's kernel
address, in 0x20-byte steps → **effectively arbitrary read of 0x20 bytes once the chunk's kernel address
is known** (leak via Finding 12 / the DMAP ptr written at create). The data is read straight from the
target (not re-fetched through another pointer), reordered into the arg, and copied out by the `_IOWR`
framework.

No dce EOP operation does a clean call-through-an-EOP-function-pointer. The exec gadget the task cites
(CFI site `0x80658740`) lives in the **kqueue/knlist path of Finding 7's separate 0x98-byte dce-event
object**, not the EOP; dce-event attach/detach never touch an EOP field. The three other dce ioctls
(`0xc0188213`, `0x40d08214`, `0x9ce88211`) are **system-capability gated** (cred check `0x80811680`,
which WebKit fails) and, even if reached, operate on unrelated structures — none walks the EOP list.

Destroy (op 1) and close/teardown each dereference the controlled `entry+0x08` back-pointer
(`→ +0x18 → dce_free_eop`) and **`free()` the controlled `entry+0x830` pointer** — a write-side /
arbitrary-free pair, useful but second to the query read.

---

## 0. Reachability recap of the operations in scope

`sys_ioctl` copies the full fixed-size arg into/out of a kernel buffer; the dce `d_ioctl` dispatcher is
`0x808a1cf0`. From it:

| userland op | cmd | handler | cred gate (`0x80811680`, cap bit 62) | touches EOP (`softc+0x68`) object? |
|---|---|---|---|---|
| create/destroy/**query** | `0xc0588212` | `0x808a0ee0` | **none** | **yes** (this is the EOP object) |
| other ioctl | `0xc0188213` | `0x80a777c0` | **required** | no (global registration table) |
| other ioctl | `0x40d08214` | `0x80a74d30` | **required** | no (different global list, +0xe0/+0x50) |
| other ioctl | `0x9ce88211` | `0x80a76dc0` | **required** | no (bzero arg 0x1ce8, index lookup `0x80501e10`) |
| dce-event kevent attach (filter -13) | — | `0x80e76370` | none | **no** (0x98 dce-event object via `dce_lookup_by_pid 0x808a1400`) |
| dce-event detach | — | `0x80e76450` | none | **no** (same 0x98 object) |
| close / last-close teardown | — | dtor `0x808a1ec0` → EOP sweep `0x808a0c00` | n/a | **yes** (frees every EOP) |

Cred check `0x80811680`: `mov rax,[rdi+0x60]; shr rax,0x3e; and eax,1` — returns ucred bit 62 (system
capability). The dispatcher branches (`0x808a1e1c`, `0x808a1e44`, `0x808a1e6e`) require it **set** or
return EINVAL. WebKit cred has it clear (per audit), so `0xc0188213 / 0x40d08214 / 0x9ce88211` are
**unreachable from the sandbox** and are irrelevant to the EOP-forge plan.

---

## 1. Operations that DEREFERENCE a controlled EOP pointer field and COPYOUT → kernel-read gadgets

### 1a. QUERY op 2 — the read gadget (best). Forge `entry+0x830`; the ring data comes from `entry` with a controlled signed index.

Branch at `0x808a0f11 cmp ecx,2 ; je 0x808a10a8`. Lookup (`0x808a10a8`): `spin_lock`, walk `[r14+0x68]`
for `[rax+0x10]==ebx (id)`; `r15 = rsi = arg`. On match → `0x808a10e0`:

```
808a10e0  mov   rcx, [rax + 0x830]     ; rcx = sub-obj ptr   <<< CONTROLLED FIELD DEREF (+0x830)
808a10e7  mov   edx, [rcx + 4]         ; producer idx        (deref of forged pointer)
808a10ea  cmp   edx, [rcx + 8]         ; vs consumer idx
808a10ed  jne   0x808a12a2             ; producer!=consumer -> ring non-empty -> COPY
          ; equal -> empty: spin_unlock; zero arg+8/+0x10/+0x18/+0x20; return 0
```

Ring-copy (`0x808a12a2`, rax=entry, rcx=sub-obj ptr):

```
808a12a2  movsxd rdx, dword ptr [rcx + 8]   ; idx = (int32) sub[+8]   <<< SIGN-EXTENDED, CONTROLLED
808a12a6  shl    rdx, 5                      ; idx * 0x20
808a12aa  mov    rbx, [rax + rdx + 0x30]     ; slot+0x00   <<< READ FROM entry + 0x30 + idx*0x20
808a12af  mov    r14, [rax + rdx + 0x38]     ; slot+0x08
808a12b4  mov    r12, [rax + rdx + 0x40]     ; slot+0x10
808a12b9  mov    r13, [rax + rdx + 0x48]     ; slot+0x18
808a12be  mov    eax, [rcx + 8]              ; idx advance:
808a12c1  inc    eax
808a12c3  cdq
808a12c4  idiv   dword ptr [rcx]             ; idx = (idx+1) % sub[0]   (sub[0]==0 -> #DE panic)
808a12c6  mov    [rcx + 8], edx
808a12c9  call   spin_unlock
808a12ce  mov    [r15 + 8],    r13           ; arg+0x08 = *(slot+0x18)
808a12d2  mov    [r15 + 0x10], rbx           ; arg+0x10 = *(slot+0x00)
808a12d6  mov    [r15 + 0x18], r14           ; arg+0x18 = *(slot+0x08)
808a12da  mov    [r15 + 0x20], r12           ; arg+0x20 = *(slot+0x10)
808a12de  jmp    0x808a1354                  ; return 0 ; _IOWR copies the 0x58 arg back to user
```

- **Which field to forge:** `entry+0x830` → point it at controlled memory (in the double-free/alias
  scenario, anywhere inside the aliasing ioctl-copyin buffer). In that forged sub-object set:
  `sub[0]` = nonzero capacity (divisor — must be ≠0 or the `idiv` faults), `sub[+4] != sub[+8]`
  (non-empty → take the copy path), `sub[+8] = idx`.
- **Read target:** `A = entry + 0x30 + (int32)idx · 0x20`. Solve `idx = (A - entry - 0x30) / 0x20`
  (A must be 0x20-aligned relative to `entry+0x30`; |idx| < 2^31, so A within ±64 GiB of the chunk).
- **Copyout length:** fixed **0x20 bytes** (4 qwords), reordered into arg `+0x08/+0x10/+0x18/+0x20`,
  then the `_IOWR` framework copies the 0x58-byte arg out. The 32 bytes at A map to user offsets as:
  `user+0x08 = [A+0x18]`, `user+0x10 = [A+0x00]`, `user+0x18 = [A+0x08]`, `user+0x20 = [A+0x10]`.
- **Op to invoke:** `ioctl(fd, 0xc0588212, {u32 op=2 at +0x00, u32 F at +0x04 with id in bits 8..13})`.
- **Is the ring data a pointer deref or straight EOP bytes? (task q3):** the *data* is read **straight
  from the EOP body** `entry+0x30+idx*0x20` — NOT via a pointer in the sub-object. The forged `+0x830`
  sub-object supplies only the **index and capacity**, not the output bytes. So op2 is a read gadget
  **only because `idx` is a signed 32-bit scaled displacement off the chunk base** — i.e. a relative
  read, which becomes arbitrary once the chunk's kernel address is known. (With `idx=0` it just echoes
  the chunk's own controlled bytes — useless; the power is entirely in the out-of-bounds `idx`.)

**Precondition (construction, console-side):** query only fires if the forged EOP is (a) linked in
`softc+0x68` and (b) has `+0x10 == id`. The route is the Finding-6 double-free: a reused 0x840 chunk is
simultaneously a *linked* dce EOP (created with id=Y) and the *aliasing* controlled buffer (the transient
`ioctl(2)` copyin chunk in the "4096" zone, per the audit's resolved reclaim) that supplies `+0x10=Y`,
`+0x830`, and the ring/index bytes while the query runs. This is the standard double-free → type
confusion; the field-use map above is what that alias must satisfy.

### 1b. CREATE op 0 copyout — kernel-chosen values only (not a read gadget)

Success tail `0x808a11a2`: `arg+0x08 = [entry+0x18]` (GPU VA), `arg+0x10 = [entry+0x28]` (size). Both were
just written by `dce_alloc_eop` with kernel-chosen values, so this copyout leaks GPU VA + size, not an
attacker address. (In the raw UAF-write race it leaks whatever landed in the freed chunk — the existing
Finding-6 write primitive, not a controlled read.)

---

## 2. Operations that CALL through an EOP field → exec gadgets

**None via an EOP field.** Checked every call in the EOP paths:

- **Create** calls `dce_alloc_eop(rdi = [softc+0x18], …)` (`0x808a1026`) and event-register
  `0x80e755e0(edi=[softc+0x80])` — both take **softc** fields, not EOP fields.
- **Destroy / teardown** call `dce_free_eop` (`0x80a74740`) = `add rdi,0x98 ; jmp 0x80e1c600`. `0x80e1c600`
  uses its pointer as **data** (byte `[rdi+0x12]`, qword `[rdi+8]`, bitmap at `[rdi+0x14]`), not as a
  function pointer. So the controlled `entry+0x08 → +0x18` chain reaches a bitmap walk, not an indirect
  call (see §3).
- `dce_alloc_eop` likewise only reads data from its softc-ctx argument.

**The cited CFI indirect call `0x80658740` is a kqueue knlist-lock wrapper for Finding 7, not an EOP
path.** `0x80658740` begins with a CFI type-check (`call 0x80d2f990; test eax,eax`), a global enable
byte, then the gated indirect call of `kl_lock`/`kl_unlock` loaded from a (possibly freed) knlist with
`kl_lockarg`. It is reached through **`dce_lookup_by_pid` (`0x808a1400`) → the 0x98-byte dce-event object’s
knlist at `O+0x30`** (attach `0x80e76370`: `call 0x808a1400; add rax,0x30; call knlist_add 0x8051c6d0`).
That object is a *different* allocation (0x98-byte, M-type `0x22`…, global list with pid@`+0x80`,
next@`+0x70`) from the 0x840 EOP. **dce-event attach/detach dereference zero EOP fields.** Finding 7's
exec primitive is therefore orthogonal to forging an EOP — it is its own bug.

---

## 3. Secondary EOP-field primitives (write / free side) — destroy (op 1) and close/teardown

Both the destroy handler and the last-close EOP sweep dereference the same two controlled EOP fields.

**Destroy op 1** (match `0x808a111d`, unlink, `0x808a12eb`):
```
808a12f0  mov rax, [r15 + 8]     ; backptr = entry+0x08          <<< CONTROLLED FIELD DEREF (+0x08)
808a12f4  mov rsi, [r15 + 0x18]  ; GPU VA  (controlled)
808a12f8  mov rdx, [r15 + 0x28]  ; size    (controlled)
808a12fc  mov rdi, [rax + 0x18]  ; ctx = *(backptr + 0x18)        <<< DOUBLE DEREF of controlled +0x08
808a1300  call dce_free_eop      ; (ctx, GPU VA, size) -> ctx+0x98 -> 0x80e1c600 bitmap free
808a1305  mov rdi, [r15 + 0x830] ; free(controlled +0x830, 0x18)  <<< ARBITRARY FREE (32 zone)
808a127a  ... free(entry, 0x840)
```
`0x80e1c600` (gvmsw free), if `rdx<=0x200` and `[ctx+0x98+0x12]==1`, scans a bitmap at `ctx+0x98+0x14`
for an entry whose `[ctx+0x98+8]+offset == GPU VA` and does `mov byte [match],0` — a **conditional single
1→0 byte write** at a ctx-derived address, plus controlled-pointer **reads**. Not a copyout, not an
indirect call. The stronger piece here is the **`free()` of the fully controlled `entry+0x830`
pointer** (into the 0x18/"32" bucket) → an arbitrary-free / second type-confusion lever.

**Close / last-close teardown** (dtor `0x808a1ec0`, refcnt `[softc+0x28]`→0 → `0x808a1f51 call 0x808a0c00`
with `rdi=softc+0x68`). EOP sweep `0x808a0c00` walks the whole list and, per entry (`0x808a0c40`), runs
the identical sequence: `rax=[e+8]; rsi=[e+0x18]; rdx=[e+0x28]; rdi=[rax+0x18]; call dce_free_eop`, then
`free([e+0x830],0x18)` (`0x808a0c58`) and `free(e,0x840)` (`0x808a0c7d`). So **closing the fd replays the
destroy derefs over every forged EOP at once** — same controlled `+0x08`→`+0x18` chain and controlled
`+0x830` free, no id needed. Useful if you cannot win the op-1 race but can control a linked entry.

---

## 4. Ranking (best kernel-read first)

| rank | field to forge | op to invoke | primitive | notes |
|---|---|---|---|---|
| **1** | `entry+0x830` (+ its `sub[0]`,`sub[+4]`,`sub[+8]`) | **query, `ioctl(fd,0xc0588212,{op=2,id})`** | **relative read of 0x20 bytes at `entry+0x30+idx·0x20`, signed-32-bit idx** → arbitrary read once chunk kaddr known | pure read, frees nothing; `sub[0]≠0` to avoid `#DE`; 0x20-granular; data reordered into `arg+0x08..+0x27` |
| 2 | `entry+0x830` (ptr) | destroy (op 1) or **close** | **arbitrary `free()` of a controlled pointer** (0x18/"32" zone) | second type-confusion; close replays it over all entries |
| 3 | `entry+0x08` (back-ptr) → `+0x18` | destroy (op 1) or close | controlled double-deref → `dce_free_eop`: controlled-pointer reads + conditional 1-byte-zero write | gated by `rdx≤0x200`, `[ctx+0x98+0x12]==1`; narrow |
| 4 | `entry+0x18`/`+0x28` | create (op 0) raw UAF race | 16-byte read-back of **kernel-chosen** values | the pre-existing Finding-6 write primitive; not attacker-addressed |
| — | (any EOP field) | — | **no exec gadget via an EOP field** | the CFI call `0x80658740` belongs to Finding 7's 0x98 object |

**Recommended path to a kernel read:** forge `entry+0x830` → controlled sub-object (nonzero cap,
`producer≠consumer`, `idx = (A−entry−0x30)/0x20`) on a double-free-aliased, list-linked EOP, then issue
op 2. Primitive #2 (arbitrary free via `+0x830`) is the natural lever to *build* that aliased, linked
EOP if the raw race alone is not enough.

---

## 5. Firmware stability (13.60 ↔ 14.22) and on-console unknowns

Byte-identical opcode bytes confirmed (each pattern found exactly once per ELF; addresses differ only by
link layout):

| construct | 14.22 | 13.60 |
|---|---|---|
| query sub-obj deref (`mov rcx,[rax+0x830]; mov edx,[rcx+4]; cmp edx,[rcx+8]`) | `0x808a10e0` | `0x808a4bf0` |
| query ring-copy (`movsxd rdx,[rcx+8]; shl rdx,5; mov …[rax+rdx+0x30/38/40/48]`) | `0x808a12a2` | `0x808a4db2` |
| query idx advance (`mov eax,[rcx+8]; inc; cdq; idiv [rcx]; mov [rcx+8],edx`) | `0x808a12be` | `0x808a4dce` |
| destroy free-seq (`[e+8];[e+0x18];[e+0x28];[rax+0x18]`) | `0x808a12f0` | `0x808a4e00` |
| teardown free-seq (same, r12) | `0x808a0c40` | `0x808a4750` |

Handler `0x808a0ee0`/`0x808a49f0`, dispatcher, EOP sweep `0x808a0c00`, `dce_free_eop 0x80a74740`,
gvmsw-free `0x80e1c600`, cred check `0x80811680`, `dce_lookup_by_pid 0x808a1400`, knote attach
`0x80e76370`, CFI site `0x80658740` — all present and structurally identical in both ELFs. High
confidence the same on 14.00; **no 14.00 image exists to prove it** and the query read needs the 14.00
`0x808a0ee0`-equivalent text RVA (console KASLR base known) — derive it by self-dump once any read exists,
or by pattern-matching these byte signatures in a 14.00 text slice.

**Must be confirmed on-console (cannot be settled statically):**
- That the double-free can be steered so a reused 0x840 chunk is *both* a list-linked EOP (id=Y) *and*
  the aliasing controlled buffer at the instant op 2 runs (the whole read rests on this alias).
- Knowing the EOP chunk's kernel address `entry` (needed to turn the relative read into an absolute one):
  the create copyout leaks GPU VA + the `+0x20` DMAP pointer — check whether either, or a Finding-12
  heap-address leak, yields `entry`.
- That op 2 is safe to issue mid-race (it reads `entry+0x830` → can UAF-*read* if the alias is stale, but
  never frees).
- `sub[0]` divisor must be non-zero on the forged sub-object (else `idiv` → divide-error panic); confirm
  the alias write lands before the query reads it.
- The op-1 arbitrary-free (`+0x830`) and close-sweep free behavior under a forged pointer (expect
  panics/reboots on the first destructive attempt).
